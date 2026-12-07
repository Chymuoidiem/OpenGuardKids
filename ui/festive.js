// Nordic Winter Snow Canvas Controller (Vanilla ES6+, zero external dependencies)
// Guarantees 0% CPU usage when season !== "christmas", document is hidden,
// or prefers-reduced-motion: reduce is active.

const MIN_FLAKES = 24;
const MAX_FLAKES = 36;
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
  let snowColor = "rgba(92, 124, 145, 0.28)";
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
      const val = getComputedStyle(document.documentElement)
        .getPropertyValue("--festive-snow")
        .trim();
      if (val) {
        snowColor = val;
      } else {
        snowColor =
          currentTheme === "dark"
            ? "rgba(241, 245, 249, 0.40)"
            : "rgba(92, 124, 145, 0.28)";
      }
    } catch (_e) {
      snowColor =
        currentTheme === "dark"
          ? "rgba(241, 245, 249, 0.40)"
          : "rgba(92, 124, 145, 0.28)";
    }
  }

  function computeFlakeCount(w, h) {
    const areaCount = Math.round((w * h) / 34000);
    return Math.max(MIN_FLAKES, Math.min(MAX_FLAKES, areaCount));
  }

  function createFlake(w, h, randomY) {
    const isCrystal = Math.random() < 0.22;
    return {
      x: Math.random() * w,
      y: randomY ? Math.random() * h : -8 - Math.random() * 24,
      dotRadius: 1.1 + Math.random() * 1.5,
      crystalRadius: 3.0 + Math.random() * 1.9,
      speedY: 0.25 + Math.random() * 0.43,
      swayAmp: 0.16 + Math.random() * 0.36,
      swayFreq: 0.006 + Math.random() * 0.008,
      phase: Math.random() * Math.PI * 2,
      rot: Math.random() * Math.PI,
      rotSpeed: (Math.random() - 0.5) * 0.012,
      alphaScale: 0.52 + Math.random() * 0.48,
      darkCrystal: isCrystal,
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

      if (radius >= 3.8) {
        const bx = cosA * radius * 0.62;
        const by = sinA * radius * 0.62;
        const tip = radius * 0.3;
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

      ctx.globalAlpha = f.alphaScale;
      if (isLight || f.darkCrystal) {
        drawCrystal(f.x, f.y, f.crystalRadius, f.rot);
      } else {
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
