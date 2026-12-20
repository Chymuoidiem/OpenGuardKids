// Nordic Winter Snow Canvas Controller (Vanilla ES6+, zero external dependencies)
// Smooth anti-aliased bottom snowbank + scroll-responsive parallax snowfall (dt normalized).
// Guarantees 0% CPU usage when season !== "christmas", document is hidden,
// or prefers-reduced-motion: reduce is active.

const MIN_FLAKES = 22;
const MAX_FLAKES = 42;
const BURST_CAP = 32;
const BIN_SIZE = 18;
const RESIZE_DEBOUNCE_MS = 150;
const AXIS_ANGLES = [0, Math.PI / 3, (2 * Math.PI) / 3];

export function createFestiveSnowController() {
  const scrollTrack = new WeakMap();
  let canvas = null;
  let ctx = null;
  let rafId = 0;
  let resizeTimer = null;
  let width = 0;
  let height = 0;
  let dpr = 1;
  let flakes = [];
  let burstPool = [];
  let bokehs = [];
  let binCount = 0;
  let binDx = BIN_SIZE;
  let snowMap = null;
  let snowScratch = null;
  let snowCap = null;
  let scrollVel = 0;
  let windVel = 0;
  let lastTs = 0;
  let lastScrollTs = 0;
  let snowColor = "rgba(92, 124, 145, 0.28)";
  let goldColor = "#CFA85C";
  let pineGlow = "#52AD8E";
  let currentTheme = "light";
  let destroyed = false;

  const reducedMotionMq =
    typeof window !== "undefined" && typeof window.matchMedia === "function"
      ? window.matchMedia("(prefers-reduced-motion: reduce)")
      : null;

  function isReducedMotion() {
    return Boolean(reducedMotionMq && reducedMotionMq.matches);
  }

  function isChristmasActive() {
    return document.documentElement.dataset.season === "christmas";
  }

  function readTheme() {
    return document.documentElement.dataset.theme === "dark" ? "dark" : "light";
  }

  function shouldRun() {
    return !destroyed && isChristmasActive() && !document.hidden && !isReducedMotion();
  }

  function ensureCanvas() {
    if (canvas && ctx) return true;
    if (typeof document === "undefined" || !document.body) return false;
    let existing = document.getElementById("festive-snow-canvas");
    if (!existing) {
      existing = document.createElement("canvas");
      existing.id = "festive-snow-canvas";
      existing.setAttribute("aria-hidden", "true");
      existing.hidden = true;
      document.body.appendChild(existing);
    }
    const context = existing.getContext("2d");
    if (!context) return false;
    canvas = existing;
    ctx = context;
    return true;
  }

  function refreshPalette() {
    currentTheme = readTheme();
    try {
      const styles = getComputedStyle(document.documentElement);
      const val = styles.getPropertyValue("--festive-snow").trim();
      const goldVal = styles.getPropertyValue("--festive-gold").trim();
      const accentVal = styles.getPropertyValue("--accent").trim();
      snowColor =
        val ||
        (currentTheme === "dark"
          ? "rgba(255, 255, 255, 0.84)"
          : "rgba(92, 124, 145, 0.36)");
      goldColor = goldVal || (currentTheme === "dark" ? "#CFA85C" : "#825E18");
      pineGlow = accentVal || "#52AD8E";
    } catch (_e) {
      snowColor =
        currentTheme === "dark"
          ? "rgba(255, 255, 255, 0.84)"
          : "rgba(92, 124, 145, 0.36)";
      goldColor = currentTheme === "dark" ? "#CFA85C" : "#825E18";
      pineGlow = "#52AD8E";
    }
  }

  function computeFlakeCount(w, h) {
    const areaCount = Math.round((w * h) / 28000);
    return Math.max(MIN_FLAKES, Math.min(MAX_FLAKES, areaCount));
  }

  function createFlake(w, h, randomY, isBurst) {
    const roll = Math.random();
    return {
      x: Math.random() * w,
      y: randomY ? Math.random() * h : -8 - Math.random() * 24,
      dotRadius: isBurst ? 1.2 + Math.random() * 1.6 : 1.1 + Math.random() * 1.4,
      crystalRadius: isBurst ? 3.3 + Math.random() * 2.2 : 3.1 + Math.random() * 2.1,
      starRadius: 2.6 + Math.random() * 1.7,
      speedY: isBurst ? 0.55 + Math.random() * 0.65 : 0.24 + Math.random() * 0.42,
      depth: isBurst ? 0.9 + Math.random() * 0.6 : 0.6 + Math.random() * 0.65,
      swayAmp: 0.16 + Math.random() * 0.34,
      swayFreq: 0.006 + Math.random() * 0.008,
      phase: Math.random() * Math.PI * 2,
      rot: Math.random() * Math.PI,
      rotSpeed: (Math.random() - 0.5) * 0.012,
      alphaScale: isBurst ? 0.65 + Math.random() * 0.35 : 0.52 + Math.random() * 0.48,
      kind: isBurst ? (roll < 0.38 ? "crystal" : "dot") : roll < 0.34 ? "crystal" : roll < 0.54 ? "star" : "dot",
      burst: Boolean(isBurst),
      active: !isBurst,
    };
  }

  function createBokeh(w, h, idx) {
    const onLeft = idx % 2 === 0;
    const band = Math.max(36, w * 0.20);
    return {
      x: onLeft ? Math.random() * band : w - Math.random() * band,
      y: Math.random() * h,
      r: 9 + Math.random() * 13,
      speedY: 0.06 + Math.random() * 0.08,
      phase: Math.random() * Math.PI * 2,
      gold: idx % 3 === 0,
      alpha: 0.036 + Math.random() * 0.03,
    };
  }

  function smoothSnowStep(passes) {
    if (!snowMap || !snowScratch || binCount < 3) return;
    for (let p = 0; p < passes; p += 1) {
      snowScratch.set(snowMap);
      for (let i = 0; i < binCount - 1; i += 1) {
        const diff = snowScratch[i] - snowScratch[i + 1];
        if (diff > 1.8) {
          const move = (diff - 1.8) * 0.24;
          snowScratch[i] -= move;
          snowScratch[i + 1] += move;
        } else if (diff < -1.8) {
          const move = (-diff - 1.8) * 0.24;
          snowScratch[i] += move;
          snowScratch[i + 1] -= move;
        }
      }
      for (let i = 0; i < binCount; i += 1) {
        const cap = snowCap[i];
        snowMap[i] = snowScratch[i] > cap ? cap : snowScratch[i];
      }
    }
  }

  function initSnowGrid(w, h) {
    const nextCount = Math.max(24, Math.ceil(w / BIN_SIZE) + 1);
    const oldMap = snowMap;
    const oldCount = binCount;
    const nextMap = new Float32Array(nextCount);
    const nextScratch = new Float32Array(nextCount);
    const nextCap = new Float32Array(nextCount);
    const maxCenter = Math.min(36, Math.max(20, h * 0.044));
    const maxEdge = Math.min(72, Math.max(40, h * 0.088));

    for (let i = 0; i < nextCount; i += 1) {
      const u = i / (nextCount - 1);
      const edgeBoost = Math.pow(Math.cos(u * Math.PI), 2);
      const hill = 0.86 + 0.14 * Math.sin(u * Math.PI * 3.0 + 0.6);
      const cap = (maxCenter + (maxEdge - maxCenter) * edgeBoost) * hill;
      nextCap[i] = cap;
      if (oldMap && oldCount >= 2) {
        const pos = u * (oldCount - 1);
        const i0 = Math.floor(pos);
        const i1 = Math.min(oldCount - 1, i0 + 1);
        const t = pos - i0;
        const val = oldMap[i0] * (1 - t) + oldMap[i1] * t;
        nextMap[i] = Math.min(cap, val);
      } else {
        nextMap[i] = 0;
      }
    }
    binCount = nextCount;
    binDx = w / (binCount - 1);
    snowMap = nextMap;
    snowScratch = nextScratch;
    snowCap = nextCap;
    smoothSnowStep(2);
  }

  function sampleSnowAt(x) {
    if (!snowMap || binCount < 2) return 0;
    const pos = Math.max(0, Math.min(binCount - 1, x / binDx));
    const i0 = Math.floor(pos);
    const i1 = Math.min(binCount - 1, i0 + 1);
    const t = pos - i0;
    return snowMap[i0] * (1 - t) + snowMap[i1] * t;
  }

  function depositSnowAt(x, amount) {
    if (!snowMap || !snowCap || binCount < 3) return;
    const idx = Math.max(0, Math.min(binCount - 1, Math.round(x / binDx)));
    const spread = [[-2, 0.10], [-1, 0.22], [0, 0.36], [1, 0.22], [2, 0.10]];
    for (let k = 0; k < spread.length; k += 1) {
      const b = idx + spread[k][0];
      if (b < 0 || b >= binCount) continue;
      const cap = snowCap[b];
      const headroom = Math.max(0.18, 1 - snowMap[b] / cap);
      snowMap[b] = Math.min(cap, snowMap[b] + amount * spread[k][1] * headroom);
    }
  }

  function settleSnowOnScroll(amountRatio) {
    if (!snowMap || !snowCap || binCount < 2 || amountRatio <= 0) return;
    for (let i = 0; i < binCount; i += 1) {
      const floor = snowCap[i] * 0.72;
      if (snowMap[i] > floor) {
        snowMap[i] = floor + (snowMap[i] - floor) * (1 - amountRatio * 0.45);
      }
    }
  }

  function resizeCanvas() {
    if (!canvas || !ctx) return;
    width = Math.max(1, window.innerWidth || 1);
    height = Math.max(1, window.innerHeight || 1);
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    initSnowGrid(width, height);

    const targetCount = computeFlakeCount(width, height);
    while (flakes.length < targetCount) {
      flakes.push(createFlake(width, height, true, false));
    }
    if (flakes.length > targetCount) {
      flakes.length = targetCount;
    }
    for (const f of flakes) {
      if (f.x > width) f.x = Math.random() * width;
      if (f.y > height) f.y = Math.random() * height;
    }

    if (burstPool.length === 0) {
      burstPool = Array.from({ length: BURST_CAP }, () =>
        createFlake(width, height, false, true)
      );
    }

    const bokehTarget = width >= 920 ? 8 : 4;
    if (bokehs.length !== bokehTarget) {
      bokehs = Array.from({ length: bokehTarget }, (_, idx) =>
        createBokeh(width, height, idx)
      );
    }
  }

  function drawStar4(x, y, radius, rot) {
    const inner = radius * 0.34;
    ctx.save();
    ctx.translate(x, y);
    ctx.rotate(rot * 0.35);
    ctx.beginPath();
    for (let k = 0; k < 8; k += 1) {
      const ang = (k * Math.PI) / 4;
      const r = k % 2 === 0 ? radius : inner;
      const px = Math.cos(ang) * r;
      const py = Math.sin(ang) * r;
      if (k === 0) ctx.moveTo(px, py);
      else ctx.lineTo(px, py);
    }
    ctx.closePath();
    ctx.fill();
    ctx.restore();
  }

  function drawCrystal(x, y, radius, rot) {
    ctx.save();
    ctx.translate(x, y);
    ctx.rotate(rot);
    ctx.beginPath();
    for (let i = 0; i < AXIS_ANGLES.length; i += 1) {
      const a = AXIS_ANGLES[i];
      const cosA = Math.cos(a);
      const sinA = Math.sin(a);
      ctx.moveTo(-cosA * radius, -sinA * radius);
      ctx.lineTo(cosA * radius, sinA * radius);

      if (radius >= 3.3) {
        const bx = cosA * radius * 0.62;
        const by = sinA * radius * 0.62;
        const tip = radius * 0.28;
        const leftA = a + Math.PI / 3;
        const rightA = a - Math.PI / 3;
        ctx.moveTo(bx, by);
        ctx.lineTo(bx + Math.cos(leftA) * tip, by + Math.sin(leftA) * tip);
        ctx.moveTo(bx, by);
        ctx.lineTo(bx + Math.cos(rightA) * tip, by + Math.sin(rightA) * tip);
        ctx.moveTo(-bx, -by);
        ctx.lineTo(-bx - Math.cos(leftA) * tip, -by - Math.sin(leftA) * tip);
        ctx.moveTo(-bx, -by);
        ctx.lineTo(-bx - Math.cos(rightA) * tip, -by - Math.sin(rightA) * tip);
        if (radius >= 4.0) {
          const ix = cosA * radius * 0.36;
          const iy = sinA * radius * 0.36;
          const tip2 = radius * 0.19;
          ctx.moveTo(ix, iy);
          ctx.lineTo(ix + Math.cos(leftA) * tip2, iy + Math.sin(leftA) * tip2);
          ctx.moveTo(ix, iy);
          ctx.lineTo(ix + Math.cos(rightA) * tip2, iy + Math.sin(rightA) * tip2);
          ctx.moveTo(-ix, -iy);
          ctx.lineTo(-ix - Math.cos(leftA) * tip2, -iy - Math.sin(leftA) * tip2);
          ctx.moveTo(-ix, -iy);
          ctx.lineTo(-ix - Math.cos(rightA) * tip2, -iy - Math.sin(rightA) * tip2);
        }
      }
    }
    ctx.stroke();
    ctx.restore();
  }

  function traceSnowSpline(scale, ripplePhase, closeBottom) {
    const getY = (idx) => {
      const hVal = snowMap[idx];
      if (hVal <= 0.08) return closeBottom ? height + 1 : height + 2.6;
      const baseH = hVal * scale;
      const ripple = ripplePhase
        ? Math.sin(idx * 0.42 + ripplePhase) * Math.min(1.4, hVal * 0.22)
        : 0;
      return height - Math.max(0, baseH + ripple);
    };
    const n = binCount;
    const x0 = 0;
    const y0 = getY(0);
    ctx.beginPath();
    if (closeBottom) {
      ctx.moveTo(-2, height + 2);
      ctx.lineTo(-2, y0);
      ctx.lineTo(x0, y0);
    } else {
      ctx.moveTo(-2, y0);
      ctx.lineTo(x0, y0);
    }
    for (let i = 0; i < n - 1; i += 1) {
      const xi = i * binDx;
      const yi = getY(i);
      const xNext = (i + 1) * binDx;
      const yNext = getY(i + 1);
      const midX = (xi + xNext) * 0.5;
      const midY = (yi + yNext) * 0.5;
      ctx.quadraticCurveTo(xi, yi, midX, midY);
    }
    const yLast = getY(n - 1);
    ctx.quadraticCurveTo(width, yLast, width + 2, yLast);
    if (closeBottom) {
      ctx.lineTo(width + 2, height + 2);
      ctx.closePath();
    }
  }

  function renderSnowbank(isLight) {
    if (!snowMap || binCount < 3) return;
    let peak = 0;
    for (let i = 0; i < binCount; i += 1) {
      if (snowMap[i] > peak) peak = snowMap[i];
    }
    if (peak < 0.22) return;

    ctx.globalAlpha = 1;
    traceSnowSpline(1.22, 1.35, true);
    ctx.fillStyle = isLight ? "rgba(156, 210, 246, 0.58)" : "rgba(116, 206, 255, 0.44)";
    ctx.fill();

    traceSnowSpline(1.0, 0, true);
    const grad = ctx.createLinearGradient(0, Math.max(0, height - peak * 1.15), 0, height);
    if (isLight) {
      grad.addColorStop(0, "rgba(255, 255, 255, 0.99)");
      grad.addColorStop(1, "rgba(226, 243, 255, 0.97)");
    } else {
      grad.addColorStop(0, "rgba(255, 255, 255, 0.99)");
      grad.addColorStop(0.55, "rgba(244, 251, 255, 0.97)");
      grad.addColorStop(1, "rgba(206, 236, 255, 0.94)");
    }
    ctx.fillStyle = grad;
    ctx.fill();

    traceSnowSpline(1.0, 0, false);
    ctx.lineWidth = isLight ? 2.0 : 2.3;
    ctx.lineCap = "round";
    ctx.lineJoin = "round";
    ctx.strokeStyle = isLight ? "rgba(66, 168, 232, 0.95)" : "rgba(115, 222, 255, 1)";
    ctx.stroke();
  }

  function renderParticle(f, isLight, dt) {
    f.phase += f.swayFreq * dt;
    const scrollDrop =
      scrollVel > 0 ? scrollVel * 0.28 * f.depth : scrollVel * 0.08 * f.depth;
    f.y += (f.speedY + scrollDrop) * dt;
    f.x += (Math.sin(f.phase) * f.swayAmp + windVel * 0.22 * f.depth) * dt;
    f.rot += (f.rotSpeed + scrollVel * 0.0018) * dt;

    if (f.x < -12) {
      f.x = width + 10;
    } else if (f.x > width + 12) {
      f.x = -10;
    }

    if (f.kind === "star") {
      if (f.y > height + 10) {
        f.y = -10;
        f.x = Math.random() * width;
      }
      ctx.globalAlpha = (isLight ? 0.34 : 0.50) + 0.22 * Math.sin(f.phase * 1.4);
      ctx.fillStyle = goldColor;
      drawStar4(f.x, f.y, f.starRadius, f.rot);
      return;
    }

    const rHit = f.kind === "crystal" ? f.crystalRadius * 0.45 : f.dotRadius;
    const surfaceY = height - sampleSnowAt(f.x) * 0.92;
    if (f.y + rHit >= surfaceY) {
      depositSnowAt(f.x, (f.burst ? 3.8 : 2.9) * (f.kind === "crystal" ? 1.25 : 0.95));
      if (f.burst) {
        f.active = false;
        return;
      }
      f.y = -10;
      f.x = Math.random() * width;
    }

    if (isLight || f.kind === "crystal") {
      ctx.globalAlpha = isLight ? f.alphaScale : Math.min(1, f.alphaScale * 1.15);
      ctx.strokeStyle = snowColor;
      drawCrystal(f.x, f.y, f.crystalRadius, f.rot);
    } else {
      ctx.globalAlpha = Math.min(1, f.alphaScale * 1.12);
      ctx.fillStyle = snowColor;
      ctx.beginPath();
      ctx.arc(f.x, f.y, f.dotRadius, 0, Math.PI * 2);
      ctx.fill();
    }
  }

  function renderFrame(ts) {
    if (!shouldRun() || !canvas || !ctx) {
      stop();
      return;
    }

    const now = typeof ts === "number" ? ts : performance.now();
    const dt = lastTs ? Math.min(Math.max((now - lastTs) / 16.6667, 0.2), 2.5) : 1;
    lastTs = now;

    scrollVel *= Math.pow(0.90, dt);
    if (Math.abs(scrollVel) < 0.01) scrollVel = 0;
    windVel *= Math.pow(0.95, dt);
    if (Math.abs(windVel) < 0.01) windVel = 0;

    ctx.clearRect(0, 0, width, height);
    ctx.fillStyle = snowColor;
    ctx.strokeStyle = snowColor;
    ctx.lineWidth = 0.9;
    ctx.lineCap = "round";

    const isLight = currentTheme !== "dark";

    if (!isLight) {
      for (let i = 0; i < bokehs.length; i += 1) {
        const b = bokehs[i];
        b.y += (b.speedY + Math.max(0, scrollVel) * 0.04) * dt;
        b.phase += 0.005 * dt;
        if (b.y > height + b.r) b.y = -b.r;
        ctx.globalAlpha = b.alpha * (0.75 + 0.25 * Math.sin(b.phase));
        ctx.fillStyle = b.gold ? goldColor : pineGlow;
        ctx.beginPath();
        ctx.arc(b.x, b.y, b.r, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    for (let i = 0; i < flakes.length; i += 1) {
      renderParticle(flakes[i], isLight, dt);
    }
    for (let i = 0; i < burstPool.length; i += 1) {
      if (burstPool[i].active) {
        renderParticle(burstPool[i], isLight, dt);
      }
    }

    smoothSnowStep(1);
    renderSnowbank(isLight);

    ctx.globalAlpha = 1;
    rafId = window.requestAnimationFrame(renderFrame);
  }

  function spawnScrollBurst(count) {
    let spawned = 0;
    for (let i = 0; i < burstPool.length && spawned < count; i += 1) {
      const bf = burstPool[i];
      if (!bf.active) {
        bf.active = true;
        bf.x = Math.random() * width;
        bf.y = -8 - Math.random() * (height * 0.12);
        bf.phase = Math.random() * Math.PI * 2;
        bf.speedY = 0.65 + Math.random() * 0.75;
        spawned += 1;
      }
    }
  }

  function applyScrollImpulse(dy) {
    if (!shouldRun() || !rafId || !width) return;
    if (dy > 1.5) {
      const clamped = Math.min(dy, 110);
      scrollVel = Math.min(18, scrollVel + clamped * 0.085);
      windVel = Math.max(-2.2, Math.min(2.2, windVel + (Math.random() - 0.5) * 0.45));
      spawnScrollBurst(Math.min(6, Math.max(1, Math.round(clamped / 18))));
      settleSnowOnScroll(Math.min(0.015, clamped * 0.00014));
    } else if (dy < -1.5) {
      scrollVel = Math.max(-2.2, scrollVel + Math.max(dy, -60) * 0.025);
    }
  }

  function onScroll(event) {
    if (!shouldRun() || !rafId) return;
    const t = event.target;
    const isRoot = !t || t === document || t === document.documentElement || t === document.body;
    const key = isRoot ? document.documentElement : t;
    const top = isRoot
      ? (window.scrollY || document.documentElement.scrollTop || 0)
      : typeof t.scrollTop === "number"
        ? t.scrollTop
        : 0;
    const prev = scrollTrack.get(key);
    scrollTrack.set(key, top);
    if (prev !== undefined) {
      const dy = top - prev;
      if (Math.abs(dy) < 480) {
        lastScrollTs = performance.now();
        applyScrollImpulse(dy);
      }
    }
  }

  function onWheel(event) {
    if (!shouldRun() || !rafId) return;
    if (performance.now() - lastScrollTs < 45) return;
    applyScrollImpulse((event.deltaY || 0) * 0.65);
  }

  function start() {
    if (rafId || !shouldRun()) return;
    if (!ensureCanvas()) return;
    refreshPalette();
    resizeCanvas();
    lastTs = 0;
    scrollVel = 0;
    canvas.hidden = false;
    rafId = window.requestAnimationFrame(renderFrame);
  }

  function stop() {
    if (rafId) {
      window.cancelAnimationFrame(rafId);
      rafId = 0;
    }
    lastTs = 0;
    scrollVel = 0;
    if (ctx && canvas) {
      ctx.clearRect(0, 0, width || canvas.width, height || canvas.height);
      canvas.hidden = true;
    }
    if (!isChristmasActive()) {
      snowMap = null;
      snowScratch = null;
      snowCap = null;
      binCount = 0;
    }
  }

  function sync() {
    refreshPalette();
    if (shouldRun()) {
      start();
    } else {
      stop();
    }
  }

  function onResize() {
    if (!rafId) return;
    if (resizeTimer) clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      resizeTimer = null;
      if (rafId) resizeCanvas();
    }, RESIZE_DEBOUNCE_MS);
  }

  function onVisibilityChange() {
    sync();
  }

  function onReducedMotionChange() {
    sync();
  }

  window.addEventListener("resize", onResize, { passive: true });
  document.addEventListener("scroll", onScroll, { passive: true, capture: true });
  window.addEventListener("wheel", onWheel, { passive: true });
  document.addEventListener("visibilitychange", onVisibilityChange);
  if (reducedMotionMq) {
    if (typeof reducedMotionMq.addEventListener === "function") {
      reducedMotionMq.addEventListener("change", onReducedMotionChange);
    } else if (typeof reducedMotionMq.addListener === "function") {
      reducedMotionMq.addListener(onReducedMotionChange);
    }
  }

  function destroy() {
    destroyed = true;
    if (resizeTimer) {
      clearTimeout(resizeTimer);
      resizeTimer = null;
    }
    stop();
    window.removeEventListener("resize", onResize);
    document.removeEventListener("scroll", onScroll, true);
    window.removeEventListener("wheel", onWheel);
    document.removeEventListener("visibilitychange", onVisibilityChange);
    if (reducedMotionMq) {
      if (typeof reducedMotionMq.removeEventListener === "function") {
        reducedMotionMq.removeEventListener("change", onReducedMotionChange);
      } else if (typeof reducedMotionMq.removeListener === "function") {
        reducedMotionMq.removeListener(onReducedMotionChange);
      }
    }
  }

  return {
    sync,
    refreshPalette,
    destroy,
  };
}

const FESTIVE_MUSIC_VOLUME = 0.56;

/** Volume in 0..1; accepts 0..1 or a 0..100 percentage. */
export function clampVolume(value, fallback = FESTIVE_MUSIC_VOLUME) {
  let n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  if (n > 1) n /= 100;
  return Math.min(1, Math.max(0, n));
}
const FESTIVE_UNLOCK_EVENTS = ["pointerdown", "keydown", "click", "touchstart"];

export function createFestiveMusicController(options = {}) {
  const getApi = typeof options.getApi === "function" ? options.getApi : () => null;
  const onExternalSeasonChange =
    typeof options.onExternalSeasonChange === "function"
      ? options.onExternalSeasonChange
      : () => {};

  let audio = null;
  let localTracks = [];
  let currentUrl = "";
  let currentEpoch = 0;
  let pendingSeekSec = 0;
  let reportedEpoch = 0;
  let lastAppliedServerSeq = 0;
  let lastStreamVer = 0;
  let serverOnline = false;
  let leaseGranted = false;
  let activeThemeHasTracks = false;
  let syncTimer = 0;
  let watchActive = false;
  let syncInFlight = false;
  let queuedAction = null;
  let intendedPlaying = false;
  let switchingTrack = false;
  let pendingUnlock = false;
  let unlockBound = false;
  let resumeScheduled = false;
  let retryTimer = 0;
  let retryCount = 0;
  let destroyed = false;
  let pendingUserSeason = null;
  // The parent's own volume and mute choice. Muting only silences this player: it keeps the
  // playback lease, so the web dashboard on the same machine does not start playing instead.
  let userVolume = clampVolume(options.volume, FESTIVE_MUSIC_VOLUME);
  let userMuted = Boolean(options.muted);

  function applyLevels(el) {
    if (!el) return;
    if (el.muted !== userMuted) el.muted = userMuted;
    if (Math.abs(el.volume - userVolume) > 0.001) el.volume = userVolume;
  }

  function isChristmasActive() {
    if (typeof document === "undefined") return false;
    const ds = document.documentElement.dataset.season;
    if (pendingUserSeason !== null) {
      if (ds === pendingUserSeason) pendingUserSeason = null;
      else return pendingUserSeason === "christmas";
    }
    return ds === "christmas";
  }

  function hasPlayableAudio() {
    return activeThemeHasTracks || isChristmasActive();
  }

  function pickRandomUrl(excludeUrl) {
    if (!localTracks.length) return "";
    if (localTracks.length === 1) return localTracks[0];
    const pool = localTracks.filter((u) => u !== excludeUrl);
    if (!pool.length) return localTracks[0];
    return pool[Math.floor(Math.random() * pool.length)];
  }

  function clearRetryTimer() {
    if (retryTimer) {
      clearTimeout(retryTimer);
      retryTimer = 0;
    }
  }

  function clearSyncTimer() {
    if (syncTimer) {
      clearTimeout(syncTimer);
      syncTimer = 0;
    }
  }

  function schedulePoll(ms) {
    clearSyncTimer();
    if (destroyed) return;
    const api = getApi();
    if (!api || typeof api.sync_festive_audio !== "function") return;
    if (watchActive && serverOnline && !leaseGranted) return;
    const delay = Math.max(250, Math.min(2800, ms));
    syncTimer = setTimeout(() => {
      syncTimer = 0;
      if (!destroyed) syncWithBackend("sync");
    }, delay);
  }

  function sleepMs(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  function handleOfflineFallback(res = null) {
    serverOnline = false;
    leaseGranted = false;
    if (res && Array.isArray(res.tracks)) {
      localTracks = res.tracks.slice();
    }
    activeThemeHasTracks = localTracks.length > 0;
    if (!activeThemeHasTracks) {
      stopAudioOnly();
      return;
    }
    startLocalPlayback();
  }

  async function handleServerSnapshot(res, action) {
    if (destroyed) return;
    const api = getApi();
    serverOnline = true;
    if (typeof res.state_ver === "number") {
      lastStreamVer = res.state_ver;
    }
    if (Array.isArray(res.tracks)) {
      localTracks = res.tracks.slice();
    }
    const srvSeq = Number(res.season_seq || 0);
    if (action === "set_season") {
      lastAppliedServerSeq = Math.max(lastAppliedServerSeq, srvSeq);
    } else if (
      (res.season === "christmas" || res.season === "default") &&
      srvSeq > lastAppliedServerSeq
    ) {
      lastAppliedServerSeq = srvSeq;
      if (res.season !== (isChristmasActive() ? "christmas" : "default")) {
        onExternalSeasonChange(res.season);
      }
    }

    if (res.yield_requested) {
      leaseGranted = false;
      stopAudioOnly();
      if (api && typeof api.sync_festive_audio === "function") {
        try {
          await api.sync_festive_audio({ action: "release", season: res.season || "christmas" });
        } catch (_e) {
          // ignore release failure
        }
      }
      return;
    }

    const srvUrl = res.track_rel_url || "";
    const hasTracks = Number(res.track_count || localTracks.length || 0) > 0 && Boolean(srvUrl);
    activeThemeHasTracks = hasTracks;

    if (!hasTracks) {
      leaseGranted = false;
      stopAudioOnly();
      clearSyncTimer();
      return;
    }

    if (!res.granted) {
      leaseGranted = false;
      stopAudioOnly();
      if (action === "watch" && !res.lease_owner && !res.handoff_target) {
        syncWithBackend("sync");
      } else if (!watchActive) {
        schedulePoll(1300);
      }
      return;
    }

    leaseGranted = true;
    const srvEpoch = Number(res.track_epoch || 1);
    const srvPos = Number(res.position_sec || 0);
    const el = ensureAudio();
    if (!el || currentUrl !== srvUrl || currentEpoch !== srvEpoch || !el.getAttribute("src")) {
      loadAndPlayTrack(srvUrl, srvEpoch, srvPos);
    } else if (el.paused && !pendingUnlock) {
      tryPlayCurrent();
    }
    schedulePoll(watchActive ? 2400 : 650);
  }

  async function ensureWatchLoop() {
    if (watchActive || destroyed) return;
    const api = getApi();
    if (!api || typeof api.watch_festive_audio !== "function") return;
    watchActive = true;
    try {
      while (!destroyed) {
        const res = await api.watch_festive_audio(lastStreamVer, 12.0);
        if (destroyed) break;
        if (!res || !res.server_online || res.standalone) {
          handleOfflineFallback(res);
          await sleepMs(1800);
          continue;
        }
        await handleServerSnapshot(res, "watch");
      }
    } catch (_e) {
      // fall back silently if bridge watch fails
    } finally {
      watchActive = false;
    }
  }

  function onUnlockGesture() {
    if (destroyed || !hasPlayableAudio()) {
      disarmUnlock();
      pendingUnlock = false;
      return;
    }
    pendingUnlock = false;
    disarmUnlock();
    if (leaseGranted || !serverOnline) {
      startLocalPlayback();
    } else {
      syncWithBackend("sync");
    }
  }

  function armUnlock() {
    if (unlockBound || destroyed || !hasPlayableAudio()) return;
    if (typeof document === "undefined") return;
    unlockBound = true;
    for (const evt of FESTIVE_UNLOCK_EVENTS) {
      document.addEventListener(evt, onUnlockGesture, { capture: true, passive: true });
    }
  }

  function disarmUnlock() {
    if (!unlockBound || typeof document === "undefined") return;
    unlockBound = false;
    for (const evt of FESTIVE_UNLOCK_EVENTS) {
      document.removeEventListener(evt, onUnlockGesture, true);
    }
  }

  function syncMediaSession(active) {
    if (
      typeof navigator === "undefined" ||
      !navigator.mediaSession ||
      typeof navigator.mediaSession.setActionHandler !== "function"
    ) {
      return;
    }
    try {
      const keepPlaying = active
        ? () => {
            if (!destroyed && intendedPlaying && isChristmasActive()) {
              tryPlayCurrent();
            }
          }
        : null;
      navigator.mediaSession.setActionHandler("pause", keepPlaying);
      navigator.mediaSession.setActionHandler("stop", keepPlaying);
    } catch (_e) {
      // Ignore platforms without full MediaSession handler support
    }
  }

  function onLoadedMetadata() {
    if (!audio || destroyed) return;
    const dur = audio.duration;
    if (Number.isFinite(dur) && dur > 1.0) {
      if (pendingSeekSec > 0.35 && pendingSeekSec < dur - 0.35) {
        try {
          audio.currentTime = pendingSeekSec % dur;
        } catch (_e) {
          // ignore seek failure if stream not seekable yet
        }
      }
      pendingSeekSec = 0;
      if (serverOnline && currentEpoch && reportedEpoch !== currentEpoch) {
        reportedEpoch = currentEpoch;
        syncWithBackend("report_duration", { track_epoch: currentEpoch, duration_sec: dur });
      }
    }
  }

  function onTrackEnded() {
    if (destroyed || !intendedPlaying || !activeThemeHasTracks) return;
    retryCount = 0;
    if (serverOnline) {
      const dur = audio && Number.isFinite(audio.duration) ? audio.duration : undefined;
      syncWithBackend("advance", { track_epoch: currentEpoch, duration_sec: dur });
      return;
    }
    playRandomNext();
  }

  function onAudioPause() {
    if (destroyed || switchingTrack || !intendedPlaying || !activeThemeHasTracks) return;
    if (serverOnline && !leaseGranted) return;
    if (!audio || audio.ended || resumeScheduled) return;
    resumeScheduled = true;
    const schedule =
      typeof queueMicrotask === "function"
        ? queueMicrotask
        : (fn) => setTimeout(fn, 0);
    schedule(() => {
      resumeScheduled = false;
      if (destroyed || switchingTrack || !intendedPlaying || !activeThemeHasTracks) return;
      if (serverOnline && !leaseGranted) return;
      if (audio && audio.paused && !audio.ended && !pendingUnlock) {
        tryPlayCurrent();
      }
    });
  }

  function onVolumeChange() {
    // Something other than the volume controls changed the element: put the parent's choice back.
    if (destroyed || !audio) return;
    applyLevels(audio);
  }

  function onAudioError() {
    if (destroyed || switchingTrack || !intendedPlaying || !activeThemeHasTracks) return;
    if (retryCount >= 4) return;
    retryCount += 1;
    clearRetryTimer();
    retryTimer = setTimeout(() => {
      retryTimer = 0;
      if (!destroyed && intendedPlaying && activeThemeHasTracks) {
        if (serverOnline) syncWithBackend("sync");
        else playRandomNext();
      }
    }, 900);
  }

  function ensureAudio() {
    if (audio) return audio;
    if (typeof Audio !== "function") return null;
    audio = new Audio();
    audio.preload = "auto";
    audio.loop = false;
    applyLevels(audio);
    audio.addEventListener("loadedmetadata", onLoadedMetadata);
    audio.addEventListener("ended", onTrackEnded);
    audio.addEventListener("pause", onAudioPause);
    audio.addEventListener("volumechange", onVolumeChange);
    audio.addEventListener("error", onAudioError);
    return audio;
  }

  function tryPlayCurrent() {
    const el = ensureAudio();
    if (!el || destroyed || !intendedPlaying || !activeThemeHasTracks) return;
    if (serverOnline && !leaseGranted) return;
    applyLevels(el);
    try {
      const p = el.play();
      if (p && typeof p.then === "function") {
        p.then(() => {
          pendingUnlock = false;
          disarmUnlock();
          retryCount = 0;
        }).catch(() => {
          if (!destroyed && intendedPlaying && activeThemeHasTracks) {
            pendingUnlock = true;
            armUnlock();
          }
        });
      } else {
        pendingUnlock = false;
        disarmUnlock();
      }
    } catch (_e) {
      if (!destroyed && intendedPlaying && activeThemeHasTracks) {
        pendingUnlock = true;
        armUnlock();
      }
    }
  }

  function loadAndPlayTrack(nextUrl, epoch, seekSec) {
    const el = ensureAudio();
    if (!el || destroyed || !nextUrl) return;
    intendedPlaying = true;
    activeThemeHasTracks = true;
    syncMediaSession(true);
    switchingTrack = true;
    currentUrl = nextUrl;
    currentEpoch = epoch;
    pendingSeekSec = Math.max(0, Number(seekSec || 0));
    el.src = nextUrl;
    switchingTrack = false;
    tryPlayCurrent();
  }

  function playRandomNext() {
    if (!intendedPlaying || !localTracks.length) {
      stopAudioOnly();
      return;
    }
    const nextUrl = pickRandomUrl(currentUrl);
    loadAndPlayTrack(nextUrl, currentEpoch + 1, 0);
  }

  function startLocalPlayback() {
    if (destroyed || !localTracks.length) {
      stopAudioOnly();
      return;
    }
    intendedPlaying = true;
    activeThemeHasTracks = true;
    syncMediaSession(true);
    const el = ensureAudio();
    if (!el) return;
    if (!currentUrl || !localTracks.includes(currentUrl) || !el.getAttribute("src")) {
      playRandomNext();
    } else if (el.paused) {
      tryPlayCurrent();
    }
  }

  function stopAudioOnly() {
    intendedPlaying = false;
    pendingUnlock = false;
    retryCount = 0;
    resumeScheduled = false;
    pendingSeekSec = 0;
    switchingTrack = true;
    disarmUnlock();
    clearRetryTimer();
    syncMediaSession(false);
    if (audio) {
      try {
        audio.pause();
      } catch (_e) {
        // ignore pause errors
      }
      try {
        audio.removeAttribute("src");
        audio.load();
      } catch (_e) {
        // ignore reset errors
      }
    }
    currentUrl = "";
    currentEpoch = 0;
    switchingTrack = false;
  }

  async function syncWithBackend(action = "sync", extra = null) {
    if (destroyed) return;
    const api = getApi();
    if (!api || typeof api.sync_festive_audio !== "function") {
      serverOnline = false;
      leaseGranted = false;
      if (activeThemeHasTracks) startLocalPlayback();
      else stopAudioOnly();
      return;
    }

    if (syncInFlight) {
      if (action === "set_season" || action === "advance" || action === "release") {
        queuedAction = { action, extra };
      } else if (!queuedAction) {
        queuedAction = { action: "sync", extra: null };
      }
      return;
    }
    syncInFlight = true;
    clearSyncTimer();

    try {
      const active = isChristmasActive();
      const payload = Object.assign(
        {
          action,
          season: active ? "christmas" : "default",
          season_hint: active ? "christmas" : "default",
          want_play: true,
          track_epoch: currentEpoch || undefined,
        },
        extra || {}
      );
      const res = await api.sync_festive_audio(payload);
      if (destroyed) return;

      if (!res || !res.server_online || res.standalone) {
        handleOfflineFallback(res);
        if (!watchActive) schedulePoll(2000);
        return;
      }

      await handleServerSnapshot(res, action);
    } catch (_e) {
      handleOfflineFallback(null);
      if (!watchActive) schedulePoll(2200);
    } finally {
      syncInFlight = false;
      if (queuedAction && !destroyed) {
        const nextReq = queuedAction;
        queuedAction = null;
        syncWithBackend(nextReq.action, nextReq.extra);
      }
    }
  }

  function notifyUserSeasonToggle(nextSeason) {
    if (destroyed) return;
    const normalized = nextSeason === "christmas" ? "christmas" : "default";
    pendingUserSeason = normalized;
    leaseGranted = false;
    stopAudioOnly();
    const api = getApi();
    if (api && typeof api.sync_festive_audio === "function") {
      syncWithBackend("set_season", { season: normalized });
    }
  }

  function releaseNow() {
    leaseGranted = false;
    stopAudioOnly();
    const api = getApi();
    if (api && typeof api.sync_festive_audio === "function") {
      try {
        api.sync_festive_audio({ action: "release" });
      } catch (_e) {
        // ignore unload errors
      }
    }
  }

  function sync() {
    if (destroyed) return;
    const api = getApi();
    if (api && typeof api.sync_festive_audio === "function") {
      ensureWatchLoop();
      syncWithBackend("sync");
    } else if (activeThemeHasTracks) {
      startLocalPlayback();
    } else {
      stopAudioOnly();
    }
  }

  function destroy() {
    destroyed = true;
    clearSyncTimer();
    stopAudioOnly();
    if (audio) {
      audio.removeEventListener("loadedmetadata", onLoadedMetadata);
      audio.removeEventListener("ended", onTrackEnded);
      audio.removeEventListener("pause", onAudioPause);
      audio.removeEventListener("volumechange", onVolumeChange);
      audio.removeEventListener("error", onAudioError);
      audio = null;
    }
  }

  function setVolume(level) {
    userVolume = clampVolume(level, userVolume);
    if (userVolume > 0 && userMuted) userMuted = false;
    applyLevels(audio);
    return getLevels();
  }

  function setMuted(muted) {
    userMuted = Boolean(muted);
    applyLevels(audio);
    return getLevels();
  }

  function getLevels() {
    return { volume: userVolume, muted: userMuted };
  }

  return {
    sync,
    notifyUserSeasonToggle,
    releaseNow,
    destroy,
    setVolume,
    setMuted,
    getLevels,
  };
}
