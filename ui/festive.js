// Nordic Winter Snow Canvas Controller (Vanilla ES6+, zero external dependencies)
// Guarantees 0% CPU usage when season !== "christmas", document is hidden,
// or prefers-reduced-motion: reduce is active.

const MIN_FLAKES = 22;
const MAX_FLAKES = 40;
const RESIZE_DEBOUNCE_MS = 150;
const AXIS_ANGLES = [0, Math.PI / 3, (2 * Math.PI) / 3];

export function createFestiveSnowController() {
  let canvas = null;
  let ctx = null;
  let rafId = 0;
  let resizeTimer = null;
  let width = 0;
  let height = 0;
  let dpr = 1;
  let flakes = [];
  let bokehs = [];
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
          ? "rgba(241, 245, 249, 0.40)"
          : "rgba(92, 124, 145, 0.28)");
      goldColor = goldVal || (currentTheme === "dark" ? "#CFA85C" : "#825E18");
      pineGlow = accentVal || "#52AD8E";
    } catch (_e) {
      snowColor =
        currentTheme === "dark"
          ? "rgba(241, 245, 249, 0.40)"
          : "rgba(92, 124, 145, 0.28)";
      goldColor = currentTheme === "dark" ? "#CFA85C" : "#825E18";
      pineGlow = "#52AD8E";
    }
  }

  function computeFlakeCount(w, h) {
    const areaCount = Math.round((w * h) / 28000);
    return Math.max(MIN_FLAKES, Math.min(MAX_FLAKES, areaCount));
  }

  function createFlake(w, h, randomY) {
    const roll = Math.random();
    return {
      x: Math.random() * w,
      y: randomY ? Math.random() * h : -8 - Math.random() * 24,
      dotRadius: 1.1 + Math.random() * 1.4,
      crystalRadius: 3.1 + Math.random() * 2.1,
      starRadius: 2.6 + Math.random() * 1.7,
      speedY: 0.24 + Math.random() * 0.42,
      swayAmp: 0.16 + Math.random() * 0.34,
      swayFreq: 0.006 + Math.random() * 0.008,
      phase: Math.random() * Math.PI * 2,
      rot: Math.random() * Math.PI,
      rotSpeed: (Math.random() - 0.5) * 0.012,
      alphaScale: 0.52 + Math.random() * 0.48,
      kind: roll < 0.34 ? "crystal" : roll < 0.54 ? "star" : "dot",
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

  function resizeCanvas() {
    if (!canvas || !ctx) return;
    width = Math.max(1, window.innerWidth || 1);
    height = Math.max(1, window.innerHeight || 1);
    dpr = Math.min(window.devicePixelRatio || 1, 2);

    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const targetCount = computeFlakeCount(width, height);
    if (flakes.length === 0) {
      for (let i = 0; i < targetCount; i += 1) {
        flakes.push(createFlake(width, height, true));
      }
    } else if (flakes.length < targetCount) {
      while (flakes.length < targetCount) {
        flakes.push(createFlake(width, height, true));
      }
    } else if (flakes.length > targetCount) {
      flakes.length = targetCount;
    }

    for (const f of flakes) {
      if (f.x > width) f.x = Math.random() * width;
      if (f.y > height) f.y = Math.random() * height;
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

  function renderFrame() {
    if (!shouldRun() || !canvas || !ctx) {
      stop();
      return;
    }

    ctx.clearRect(0, 0, width, height);
    ctx.fillStyle = snowColor;
    ctx.strokeStyle = snowColor;
    ctx.lineWidth = 0.9;
    ctx.lineCap = "round";

    const isLight = currentTheme !== "dark";

    if (!isLight) {
      for (let i = 0; i < bokehs.length; i += 1) {
        const b = bokehs[i];
        b.y += b.speedY;
        b.phase += 0.005;
        if (b.y > height + b.r) b.y = -b.r;
        ctx.globalAlpha = b.alpha * (0.75 + 0.25 * Math.sin(b.phase));
        ctx.fillStyle = b.gold ? goldColor : pineGlow;
        ctx.beginPath();
        ctx.arc(b.x, b.y, b.r, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    for (let i = 0; i < flakes.length; i += 1) {
      const f = flakes[i];
      f.phase += f.swayFreq;
      f.y += f.speedY;
      f.x += Math.sin(f.phase) * f.swayAmp;
      f.rot += f.rotSpeed;

      if (f.y > height + 10) {
        f.y = -10;
        f.x = Math.random() * width;
      }
      if (f.x < -12) {
        f.x = width + 10;
      } else if (f.x > width + 12) {
        f.x = -10;
      }

      if (f.kind === "star") {
        ctx.globalAlpha = (isLight ? 0.34 : 0.44) + 0.22 * Math.sin(f.phase * 1.4);
        ctx.fillStyle = goldColor;
        drawStar4(f.x, f.y, f.starRadius, f.rot);
      } else if (isLight || f.kind === "crystal") {
        ctx.globalAlpha = f.alphaScale;
        ctx.strokeStyle = snowColor;
        drawCrystal(f.x, f.y, f.crystalRadius, f.rot);
      } else {
        ctx.globalAlpha = f.alphaScale;
        ctx.fillStyle = snowColor;
        ctx.beginPath();
        ctx.arc(f.x, f.y, f.dotRadius, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    ctx.globalAlpha = 1;
    rafId = window.requestAnimationFrame(renderFrame);
  }

  function start() {
    if (rafId || !shouldRun()) return;
    if (!ensureCanvas()) return;
    refreshPalette();
    resizeCanvas();
    canvas.hidden = false;
    rafId = window.requestAnimationFrame(renderFrame);
  }

  function stop() {
    if (rafId) {
      window.cancelAnimationFrame(rafId);
      rafId = 0;
    }
    if (ctx && canvas) {
      ctx.clearRect(0, 0, width || canvas.width, height || canvas.height);
      canvas.hidden = true;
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
