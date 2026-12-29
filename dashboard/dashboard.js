'use strict';

const compactLayout = matchMedia('(max-width: 1023px)');
const navigation = [...$('parentNavigation').querySelectorAll('.nav-item')];
const pages = [...$('main').querySelectorAll('[data-page]')];
const parentPopovers = [$('notifications'), $('accountMenu')];
let sessionRole = null;
let parentScopeState = 'loading';
let scopeVersion = 0;
let savedSchedule;
let connectionState = 'checking';
let toastAnchor;
let parentRecentDays = null;
let parentReportData = null;
let liveSource = null;
let liveChildId = null;
let liveScopeVersion = 0;
let liveReconnectTimer = null;
let liveReconnectDelay = 1000;
let lastLiveDay = null;
let lastLivePendingCount = null;
let lastTaskCounts = null;
let requestCursor = null;
let requestRead = 0;
let lastLiveDevicesKey = null;
let lastLivePauseUntil = null;

function updateConnection(state) {
  connectionState = state;
  const offline = !navigator.onLine;
  const unavailable = state === 'unavailable';
  $('connectionBadge').dataset.tone = !offline && state === 'connected' ? 'success' : 'warning';
  $('connectionText').textContent = offline ? 'Mất kết nối mạng' : unavailable ? 'Chưa kết nối máy chủ' :
    state === 'connected' ? 'Đã kết nối máy chủ' : 'Đang kết nối';
  $('offlineBanner').hidden = !offline && !unavailable;
  $('offlineText').textContent = offline ? 'Thiết bị này đang ngoại tuyến. Hãy kết nối mạng rồi tải lại dữ liệu.' :
    unavailable ? 'Chưa nhận được phản hồi từ máy chủ. Hãy thử lại.' : '';
  if (sessionRole === 'child-view' && (offline || unavailable)) {
    $('childApps').replaceChildren();
    clearChildCategories();
    $('childNoticePanel').hidden = true;
    $('childAppNote').textContent = 'Chưa kiểm tra được quy tắc mới nhất.';
  }
}

window.addEventListener('offline', () => {
  closeLiveStream();
  updateConnection(connectionState);
});
window.addEventListener('online', () => {
  updateConnection('checking');
  startLiveStream();
});
const festiveSnow = (() => {
  const MIN_FLAKES = 22;
  const MAX_FLAKES = 96;
  const BURST_CAP = 32;
  const BIN_SIZE = 18;
  const RESIZE_DEBOUNCE_MS = 150;
  const AXIS_ANGLES = [0, Math.PI / 3, (2 * Math.PI) / 3];
  const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
  const forcedColors = matchMedia('(forced-colors: active)');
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
  let breeze = 0;
  let lastTs = 0;
  let lastScrollTs = 0;
  let snowColor = 'rgba(92, 124, 145, 0.36)';
  let goldColor = '#d4ad62';
  let greenBokeh = '#66c4a3';
  let currentTheme = 'light';

  const isChristmas = () => document.documentElement.dataset.season === 'christmas';
  const readTheme = () => document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
  const shouldRun = () => isChristmas() && !document.hidden && !reducedMotion.matches && !forcedColors.matches;

  function ensureCanvas() {
    if (canvas && ctx) return true;
    if (!document.body) return false;
    let element = $('festiveSnowCanvas');
    if (!element) {
      element = document.createElement('canvas');
      element.id = 'festiveSnowCanvas';
      element.setAttribute('aria-hidden', 'true');
      element.hidden = true;
      document.body.append(element);
    }
    const context = element.getContext('2d');
    if (!context) return false;
    canvas = element;
    ctx = context;
    return true;
  }

  function refreshPalette() {
    currentTheme = readTheme();
    const styles = getComputedStyle(document.documentElement);
    const token = styles.getPropertyValue('--festive-snow').trim();
    const gold = styles.getPropertyValue('--festive-gold').trim();
    const pine = styles.getPropertyValue('--primary').trim();
    snowColor = token || (currentTheme === 'dark' ? 'rgba(255, 255, 255, 0.84)' : 'rgba(92, 124, 145, 0.36)');
    goldColor = gold || '#d4ad62';
    greenBokeh = pine || '#66c4a3';
  }

  function flakeCount(w, h) {
    return Math.max(MIN_FLAKES, Math.min(MAX_FLAKES, Math.round((w * h) / 13500)));
  }

  function createFlake(w, h, randomY, isBurst) {
    const roll = Math.random();
    const depth = isBurst ? 1.3 : [0.55, 0.9, 1.35][Math.floor(Math.random() * 3)];
    return {
      x: Math.random() * w,
      y: randomY ? Math.random() * h : -8 - Math.random() * 24,
      dotRadius: isBurst ? 1.2 + Math.random() * 1.6 : depth * (1.1 + Math.random() * 1.4),
      crystalRadius: isBurst ? 3.2 + Math.random() * 2.1 : 2.9 + Math.random() * 1.9,
      starRadius: 2.6 + Math.random() * 1.7,
      speedY: isBurst ? 0.55 + Math.random() * 0.65 : depth * (0.32 + Math.random() * 0.25),
      depth,
      swayAmp: 0.14 + Math.random() * 0.28,
      swayFreq: 0.006 + Math.random() * 0.008,
      phase: Math.random() * Math.PI * 2,
      rot: Math.random() * Math.PI,
      rotSpeed: (Math.random() - 0.5) * 0.012,
      alphaScale: isBurst ? 0.65 + Math.random() * 0.35 : 0.55 + Math.random() * 0.45,
      kind: isBurst ? (roll < 0.38 ? 'crystal' : 'dot') : (roll < 0.34 ? 'crystal' : roll < 0.54 ? 'star' : 'dot'),
      burst: Boolean(isBurst),
      active: !isBurst,
    };
  }

  function createBokeh(w, h, idx) {
    const onLeft = idx % 2 === 0;
    const band = Math.max(40, w * 0.22);
    return {
      x: onLeft ? Math.random() * band : w - Math.random() * band,
      y: Math.random() * h,
      r: 10 + Math.random() * 14,
      speedY: 0.06 + Math.random() * 0.09,
      phase: Math.random() * Math.PI * 2,
      gold: idx % 3 === 0,
      alpha: 0.038 + Math.random() * 0.032,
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

    const target = flakeCount(width, height);
    while (flakes.length < target) flakes.push(createFlake(width, height, true, false));
    if (flakes.length > target) flakes.length = target;
    for (const flake of flakes) {
      if (flake.x > width) flake.x = Math.random() * width;
      if (flake.y > height) flake.y = Math.random() * height;
    }

    if (burstPool.length === 0) {
      burstPool = Array.from({length: BURST_CAP}, () => createFlake(width, height, false, true));
    }

    const bokehTarget = width >= 960 ? 8 : 4;
    if (bokehs.length !== bokehTarget) {
      bokehs = Array.from({length: bokehTarget}, (_, idx) => createBokeh(width, height, idx));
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
    for (const angle of AXIS_ANGLES) {
      const cosA = Math.cos(angle);
      const sinA = Math.sin(angle);
      ctx.moveTo(-cosA * radius, -sinA * radius);
      ctx.lineTo(cosA * radius, sinA * radius);
      if (radius >= 3.3) {
        const leftA = angle + Math.PI / 3;
        const rightA = angle - Math.PI / 3;
        for (const scale of (radius >= 3.9 ? [0.46, 0.72] : [0.62])) {
          const bx = cosA * radius * scale;
          const by = sinA * radius * scale;
          const tip = radius * 0.27;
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
    }
    ctx.stroke();
    ctx.restore();
  }

  function traceSnowSpline(scale, ripplePhase, closeBottom) {
    const getY = idx => {
      const hVal = snowMap[idx];
      if (hVal <= 0.08) return closeBottom ? height + 1 : height + 2.6;
      const baseH = hVal * scale;
      const ripple = ripplePhase ? Math.sin(idx * 0.42 + ripplePhase) * Math.min(1.4, hVal * 0.22) : 0;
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

  function renderSnowbank() {
    if (!snowMap || binCount < 3) return;
    let peak = 0;
    for (let i = 0; i < binCount; i += 1) {
      if (snowMap[i] > peak) peak = snowMap[i];
    }
    if (peak < 0.22) return;

    ctx.globalAlpha = 1;
    traceSnowSpline(1.22, 1.35, true);
    ctx.fillStyle = 'rgba(116, 206, 255, 0.44)';
    ctx.fill();

    traceSnowSpline(1.0, 0, true);
    const grad = ctx.createLinearGradient(0, Math.max(0, height - peak * 1.15), 0, height);
    grad.addColorStop(0, 'rgba(255, 255, 255, 0.99)');
    grad.addColorStop(0.55, 'rgba(244, 251, 255, 0.97)');
    grad.addColorStop(1, 'rgba(206, 236, 255, 0.94)');
    ctx.fillStyle = grad;
    ctx.fill();

    traceSnowSpline(1.0, 0, false);
    ctx.lineWidth = 2.3;
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';
    ctx.strokeStyle = 'rgba(115, 222, 255, 1)';
    ctx.stroke();
  }

  function renderParticle(flake, isLight, dt) {
    flake.phase += flake.swayFreq * dt;
    const scrollDrop = scrollVel > 0 ? scrollVel * 0.28 * flake.depth : scrollVel * 0.08 * flake.depth;
    flake.y += (flake.speedY * (isLight ? 1 : 0.75) + scrollDrop) * dt;
    flake.x += (Math.sin(flake.phase) * flake.swayAmp + (windVel * 0.22 + breeze) * flake.depth) * dt;
    flake.rot += (flake.rotSpeed + scrollVel * 0.0018) * dt;

    if (flake.x < -12) flake.x = width + 10;
    else if (flake.x > width + 12) flake.x = -10;

    if (flake.kind === 'star') {
      if (flake.y > height + 10) {
        flake.y = -10;
        flake.x = Math.random() * width;
      }
      ctx.globalAlpha = (isLight ? 0.34 : 0.50) + 0.22 * Math.sin(flake.phase * 1.4);
      ctx.fillStyle = isLight ? '#fff' : goldColor;
      drawStar4(flake.x, flake.y, flake.starRadius, flake.rot);
      return;
    }

    const rHit = flake.kind === 'crystal' ? flake.crystalRadius * 0.45 : flake.dotRadius;
    const surfaceY = isLight ? height : height - sampleSnowAt(flake.x) * 0.92;
    if (flake.y + rHit >= surfaceY) {
      if (!isLight) depositSnowAt(flake.x, (flake.burst ? 3.8 : 2.9) * (flake.kind === 'crystal' ? 1.25 : 0.95));
      if (flake.burst) {
        flake.active = false;
        return;
      }
      flake.y = -10;
      flake.x = Math.random() * width;
    }

    if (flake.kind === 'crystal') {
      ctx.globalAlpha = isLight ? flake.alphaScale : Math.min(1, flake.alphaScale * 1.15);
      ctx.strokeStyle = snowColor;
      drawCrystal(flake.x, flake.y, flake.crystalRadius, flake.rot);
    } else {
      ctx.globalAlpha = Math.min(1, flake.alphaScale * 1.12);
      ctx.fillStyle = isLight ? '#fff' : snowColor;
      ctx.beginPath();
      ctx.arc(flake.x, flake.y, flake.dotRadius * (isLight ? 1 : .76), 0, Math.PI * 2);
      if (isLight) {
        ctx.strokeStyle = snowColor;
        ctx.stroke();
      }
      ctx.fill();
    }
  }

  function renderFrame(ts) {
    if (!shouldRun() || !canvas || !ctx) {
      stop();
      return;
    }
    const now = typeof ts === 'number' ? ts : performance.now();
    const dt = lastTs ? Math.min((now - lastTs) / 1000, 0.05) * 60 : 1;
    breeze = .3 * Math.sin(now / 2400) + .16 * Math.sin(now / 860) + .08 * Math.sin(now / 440);
    lastTs = now;

    scrollVel *= Math.pow(0.90, dt);
    if (Math.abs(scrollVel) < 0.01) scrollVel = 0;
    windVel *= Math.pow(0.95, dt);
    if (Math.abs(windVel) < 0.01) windVel = 0;

    ctx.clearRect(0, 0, width, height);
    ctx.fillStyle = snowColor;
    ctx.strokeStyle = snowColor;
    ctx.lineWidth = 0.9;
    ctx.lineCap = 'round';

    const isLight = currentTheme !== 'dark';
    if (!isLight) {
      for (const b of bokehs) {
        b.y += (b.speedY + Math.max(0, scrollVel) * 0.04) * dt;
        b.phase += 0.005 * dt;
        if (b.y > height + b.r) b.y = -b.r;
        ctx.globalAlpha = b.alpha * (0.75 + 0.25 * Math.sin(b.phase));
        ctx.fillStyle = b.gold ? goldColor : greenBokeh;
        ctx.beginPath();
        ctx.arc(b.x, b.y, b.r, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    const count = Math.ceil(flakes.length * (isLight ? .78 : .58));
    for (let i = 0; i < count; i++) renderParticle(flakes[i], isLight, dt);
    for (const bf of burstPool) {
      if (bf.active) renderParticle(bf, isLight, dt);
    }

    if (!isLight) {
      smoothSnowStep(1);
      renderSnowbank();
    }

    ctx.globalAlpha = 1;
    rafId = requestAnimationFrame(renderFrame);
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
      : (typeof t.scrollTop === 'number' ? t.scrollTop : 0);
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
    if (rafId || !shouldRun() || !ensureCanvas()) return;
    refreshPalette();
    resizeCanvas();
    lastTs = 0;
    scrollVel = 0;
    canvas.hidden = false;
    rafId = requestAnimationFrame(renderFrame);
  }

  function stop() {
    if (rafId) {
      cancelAnimationFrame(rafId);
      rafId = 0;
    }
    lastTs = 0;
    scrollVel = 0;
    if (resizeTimer) {
      clearTimeout(resizeTimer);
      resizeTimer = null;
    }
    if (ctx && canvas) {
      ctx.clearRect(0, 0, width || canvas.width, height || canvas.height);
      canvas.hidden = true;
    }
    if (!isChristmas()) {
      snowMap = null;
      snowScratch = null;
      snowCap = null;
      binCount = 0;
    }
  }

  function sync() {
    refreshPalette();
    if (shouldRun()) start();
    else stop();
  }

  window.addEventListener('resize', () => {
    if (!rafId) return;
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      resizeTimer = null;
      if (rafId) resizeCanvas();
    }, RESIZE_DEBOUNCE_MS);
  }, {passive: true});
  document.addEventListener('scroll', onScroll, {passive: true, capture: true});
  window.addEventListener('wheel', onWheel, {passive: true});
  reducedMotion.addEventListener('change', sync);
  forcedColors.addEventListener('change', sync);
  window.addEventListener('ogk-appearance-change', sync);
  sync();
  return {sync, stop};
})();

const festiveMusic = (() => {
  const clientId = 'web-' + (
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID()
      : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`
  );
  const LEASE_URL = '/festive-audio/lease';
  const RELEASE_URL = '/festive-audio/release';
  const STREAM_URL = `/festive-audio/stream?client_id=${encodeURIComponent(clientId)}`;
  const LEADER_LOCK_NAME = 'ogk-festive-audio-leader';
  const LEADER_STORAGE_KEY = 'ogk-festive-tab-lock';
  const DEFAULT_VOLUME = 0.52;
  const LEVELS_KEY = 'ogk-music-levels';
  // The viewer's own volume and mute choice for this browser. Muting keeps the playback lease,
  // so another tab or the desktop launcher on this machine does not start playing instead.
  let userVolume = DEFAULT_VOLUME;
  let userMuted = false;
  try {
    const saved = JSON.parse(localStorage.getItem(LEVELS_KEY) || 'null');
    if (saved && Number.isFinite(Number(saved.volume))) userVolume = Math.min(1, Math.max(0, Number(saved.volume)));
    if (saved) userMuted = Boolean(saved.muted);
  } catch {}
  const playbackGain = () => (userMuted ? 0 : userVolume);
  const UNLOCK_EVENTS = ['pointerdown', 'keydown', 'click', 'touchstart'];

  let audioCtx = null;
  let gainNode = null;
  let activeSource = null;
  let fetchCtrl = null;
  let syncTimer = 0;
  let fallbackLockTimer = 0;
  let festiveSource = null;
  let sseReconnectTimer = 0;
  let currentUrl = '';
  let currentEpoch = 0;
  let loadingUrl = '';
  let loadingEpoch = 0;
  let loadingGen = 0;
  let lastAppliedServerSeq = -1;
  let lastSyncedSeason = isChristmasActive() ? 'christmas' : 'default';
  let activeThemeHasTracks = false;
  let intendedPlaying = false;
  let isLoading = false;
  let pendingUnlock = false;
  let unlockBound = false;
  let isTabLeader = false;
  let leaseGranted = false;
  let lockStarted = false;
  let lockReleaseFn = null;
  let syncInFlight = false;
  let queuedSync = null;
  let suppressAppearanceSync = false;

  function isChristmasActive() {
    return document.documentElement.dataset.season === 'christmas';
  }

  function hasUserActivation() {
    const ua = navigator.userActivation;
    return !ua || ua.isActive || ua.hasBeenActive;
  }

  function canProduceSoundNow() {
    return (audioCtx && audioCtx.state === 'running') || hasUserActivation();
  }

  function clearSyncTimer() {
    if (syncTimer) {
      clearTimeout(syncTimer);
      syncTimer = 0;
    }
  }

  function scheduleNextSync(ms) {
    clearSyncTimer();
    if (!isTabLeader) return;
    if (festiveSource && festiveSource.readyState === EventSource.OPEN && !activeThemeHasTracks) {
      return;
    }
    const delay = Math.max(150, Math.min(3200, ms));
    syncTimer = setTimeout(() => {
      syncTimer = 0;
      if (isTabLeader) syncWithServer('sync');
    }, delay);
  }

  function closeFestiveStream() {
    if (sseReconnectTimer) {
      clearTimeout(sseReconnectTimer);
      sseReconnectTimer = 0;
    }
    if (festiveSource) {
      try { festiveSource.close(); } catch {}
      festiveSource = null;
    }
  }

  function startFestiveStream() {
    if (!isTabLeader || festiveSource || typeof EventSource !== 'function') return;
    if (sseReconnectTimer) {
      clearTimeout(sseReconnectTimer);
      sseReconnectTimer = 0;
    }
    const es = new EventSource(STREAM_URL);
    festiveSource = es;
    es.addEventListener('festive', ev => {
      if (!isTabLeader || festiveSource !== es) return;
      try {
        const data = JSON.parse(ev.data);
        applyServerSnapshot(data, 'stream');
      } catch {}
    });
    es.onerror = () => {
      if (festiveSource === es && es.readyState === EventSource.CLOSED) {
        closeFestiveStream();
        if (isTabLeader) {
          sseReconnectTimer = setTimeout(() => {
            sseReconnectTimer = 0;
            startFestiveStream();
          }, 1500);
        }
      }
    };
  }

  async function applyServerSnapshot(data, action) {
    if (!isTabLeader || !data) return;
    const seq = Number(data.season_seq || 0);
    if (action === 'set_season') {
      lastAppliedServerSeq = Math.max(lastAppliedServerSeq, seq);
    } else if (
      (data.season === 'christmas' || data.season === 'default') &&
      seq > lastAppliedServerSeq
    ) {
      lastAppliedServerSeq = seq;
      if (data.season !== (isChristmasActive() ? 'christmas' : 'default')) {
        if (typeof seasonPreference !== 'undefined' && typeof seasonPreference.setExternal === 'function') {
          suppressAppearanceSync = true;
          try {
            seasonPreference.setExternal(data.season);
          } finally {
            suppressAppearanceSync = false;
          }
        }
      }
    }

    const hasTracks = Number(data.track_count || 0) > 0 && Boolean(data.track_url);
    activeThemeHasTracks = hasTracks;

    if (!hasTracks) {
      if (activeSource || intendedPlaying || isLoading) {
        stopAudioOnly();
      }
      pendingUnlock = false;
      disarmUnlock();
      leaseGranted = false;
      clearSyncTimer();
      return;
    }

    if (!canProduceSoundNow()) {
      pendingUnlock = true;
      armUnlock();
    }

    if (!data.granted) {
      if (activeSource || intendedPlaying || isLoading) {
        stopAudioOnly();
      }
      leaseGranted = false;
      if (action === 'stream' && !data.lease_owner && !data.handoff_target && canProduceSoundNow()) {
        syncWithServer('sync');
        return;
      }
      if (action !== 'stream' || !festiveSource || festiveSource.readyState !== EventSource.OPEN) {
        scheduleNextSync(data.retry_ms || 300);
      }
      return;
    }

    leaseGranted = true;
    intendedPlaying = true;
    const targetUrl = String(data.track_url);
    const targetEpoch = Number(data.track_epoch || 1);
    const posSec = Number(data.position_sec || 0);

    if (!activeSource || currentEpoch !== targetEpoch || currentUrl !== targetUrl) {
      await playTrackSynced(targetUrl, targetEpoch, posSec);
    }
    scheduleNextSync(2400);
  }

  function disarmUnlock() {
    if (!unlockBound) return;
    unlockBound = false;
    for (const evt of UNLOCK_EVENTS) {
      document.removeEventListener(evt, onUnlockGesture, true);
    }
  }

  function onUnlockGesture() {
    if (!activeThemeHasTracks && !isChristmasActive()) {
      disarmUnlock();
      pendingUnlock = false;
      return;
    }
    pendingUnlock = false;
    disarmUnlock();
    const ctx = ensureContext();
    if (ctx && ctx.state === 'suspended') {
      ctx.resume().then(() => {
        if (isTabLeader && (activeThemeHasTracks || isChristmasActive())) syncWithServer('sync');
      }).catch(() => {});
    } else if (isTabLeader) {
      syncWithServer('sync');
    }
  }

  function armUnlock() {
    if (unlockBound || (!activeThemeHasTracks && !isChristmasActive())) return;
    unlockBound = true;
    for (const evt of UNLOCK_EVENTS) {
      document.addEventListener(evt, onUnlockGesture, {capture: true, passive: true});
    }
  }

  function ensureContext() {
    if (audioCtx) return audioCtx;
    const Ctor = window.AudioContext || window.webkitAudioContext;
    if (typeof Ctor !== 'function') return null;
    audioCtx = new Ctor();
    gainNode = audioCtx.createGain();
    gainNode.gain.value = playbackGain();
    gainNode.connect(audioCtx.destination);
    audioCtx.addEventListener('statechange', () => {
      if (!intendedPlaying || !activeThemeHasTracks || !audioCtx) return;
      if (audioCtx.state === 'suspended' && !pendingUnlock) {
        audioCtx.resume().catch(() => {
          pendingUnlock = true;
          armUnlock();
        });
      } else if (audioCtx.state === 'running' && pendingUnlock) {
        pendingUnlock = false;
        disarmUnlock();
        if (isTabLeader) syncWithServer('sync');
      }
    });
    return audioCtx;
  }

  function stopSource() {
    if (!activeSource) return;
    const src = activeSource;
    activeSource = null;
    src.onended = null;
    try { src.stop(0); } catch {}
    try { src.disconnect(); } catch {}
  }

  function stopAudioOnly() {
    intendedPlaying = false;
    loadingGen += 1;
    isLoading = false;
    loadingUrl = '';
    loadingEpoch = 0;
    currentUrl = '';
    leaseGranted = false;
    if (fetchCtrl) {
      fetchCtrl.abort();
      fetchCtrl = null;
    }
    stopSource();
    if (gainNode) gainNode.gain.value = 0;
    if (audioCtx && audioCtx.state === 'running') {
      audioCtx.suspend().catch(() => {});
    }
  }

  async function ensureContextRunning() {
    const ctx = ensureContext();
    if (!ctx) return null;
    if (gainNode) gainNode.gain.value = playbackGain();
    if (ctx.state === 'running') return ctx;
    try {
      await ctx.resume();
    } catch {}
    if (ctx.state === 'running') return ctx;
    pendingUnlock = true;
    armUnlock();
    return null;
  }

  async function playTrackSynced(trackUrl, trackEpoch, offsetSec) {
    if (!isTabLeader || !leaseGranted || !activeThemeHasTracks || !trackUrl) return;
    if (isLoading && loadingEpoch === trackEpoch && loadingUrl === trackUrl) return;

    const gen = ++loadingGen;
    isLoading = true;
    loadingUrl = trackUrl;
    loadingEpoch = trackEpoch;
    const ctx = await ensureContextRunning();
    if (!ctx || gen !== loadingGen || !leaseGranted || !activeThemeHasTracks) {
      if (gen === loadingGen) {
        isLoading = false;
        loadingUrl = '';
        loadingEpoch = 0;
      }
      return;
    }

    if (fetchCtrl) {
      fetchCtrl.abort();
      fetchCtrl = null;
    }
    const ctrl = typeof AbortController === 'function' ? new AbortController() : null;
    fetchCtrl = ctrl;
    const loadStartedMs = performance.now();

    try {
      const fetchOpts = ctrl ? {cache: 'force-cache', signal: ctrl.signal} : {cache: 'force-cache'};
      const resp = await fetch(trackUrl, fetchOpts);
      if (!resp.ok) throw new Error(`Audio HTTP ${resp.status}`);
      const raw = await resp.arrayBuffer();
      if (gen !== loadingGen || !leaseGranted || !activeThemeHasTracks) return;

      const decoded = await ctx.decodeAudioData(raw);
      if (gen !== loadingGen || !leaseGranted || !activeThemeHasTracks) return;
      if (ctx.state !== 'running') {
        pendingUnlock = true;
        armUnlock();
        return;
      }

      const dur = decoded.duration || 0;
      const elapsedCompensation = (performance.now() - loadStartedMs) / 1000;
      const targetOffset = Math.max(0, (offsetSec || 0) + elapsedCompensation);
      if (dur > 1.0 && targetOffset >= dur - 0.35) {
        isLoading = false;
        syncWithServer('advance', {track_epoch: trackEpoch, duration_sec: dur});
        return;
      }

      stopSource();
      if (gainNode) gainNode.gain.value = playbackGain();
      const src = ctx.createBufferSource();
      src.buffer = decoded;
      src.loop = false;
      src.connect(gainNode);
      src.onended = () => {
        if (activeSource === src) activeSource = null;
        if (gen !== loadingGen || !intendedPlaying || !leaseGranted || !activeThemeHasTracks) return;
        syncWithServer('advance', {track_epoch: trackEpoch, duration_sec: dur});
      };
      activeSource = src;
      currentUrl = trackUrl;
      currentEpoch = trackEpoch;
      intendedPlaying = true;
      const seekAt = dur > 0.5 ? (targetOffset % dur) : 0;
      src.start(0, seekAt);

      if (dur > 1.0) {
        reportDurationToServer(trackEpoch, dur);
      }
    } catch (err) {
      if (err && err.name === 'AbortError') return;
    } finally {
      if (fetchCtrl === ctrl) fetchCtrl = null;
      if (gen === loadingGen) {
        isLoading = false;
        loadingUrl = '';
        loadingEpoch = 0;
      }
    }
  }

  function reportDurationToServer(trackEpoch, durationSec) {
    fetch(LEASE_URL, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        client_id: clientId,
        kind: 'web',
        action: 'report_duration',
        track_epoch: trackEpoch,
        duration_sec: durationSec,
        want_play: isTabLeader && activeThemeHasTracks && canProduceSoundNow(),
      }),
    }).catch(() => {});
  }

  async function postSeasonChangeOnly(nextSeason) {
    try {
      const resp = await fetch(LEASE_URL, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          client_id: clientId,
          kind: 'web',
          action: 'set_season',
          season: nextSeason,
          want_play: isTabLeader && canProduceSoundNow(),
        }),
      });
      if (resp.ok) {
        const data = await resp.json();
        if (typeof data.season_seq === 'number') {
          lastAppliedServerSeq = Math.max(lastAppliedServerSeq, data.season_seq);
        }
        return data;
      }
    } catch {}
    return null;
  }

  async function syncWithServer(action = 'sync', extra = null) {
    if (!isTabLeader && action !== 'set_season') return;
    if (syncInFlight) {
      if (action === 'set_season' || action === 'advance') {
        queuedSync = {action, extra};
      } else if (!queuedSync) {
        queuedSync = {action: 'sync', extra: null};
      }
      return;
    }
    syncInFlight = true;
    clearSyncTimer();

    try {
      const active = isChristmasActive();
      const wantPlay = Boolean(isTabLeader && canProduceSoundNow());
      const body = Object.assign({
        client_id: clientId,
        kind: 'web',
        action,
        season: active ? 'christmas' : 'default',
        season_hint: active ? 'christmas' : 'default',
        want_play: wantPlay,
        track_epoch: currentEpoch || undefined,
      }, extra || {});

      const resp = await fetch(LEASE_URL, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(body),
      });
      if (!resp.ok) {
        scheduleNextSync(2200);
        return;
      }
      const data = await resp.json();
      await applyServerSnapshot(data, action);
    } catch {
      scheduleNextSync(2400);
    } finally {
      syncInFlight = false;
      if (queuedSync && (isTabLeader || queuedSync.action === 'set_season')) {
        const nextReq = queuedSync;
        queuedSync = null;
        syncWithServer(nextReq.action, nextReq.extra);
      }
    }
  }

  function releaseServerLeaseBeacon() {
    try {
      const blob = new Blob(
        [JSON.stringify({client_id: clientId, kind: 'web'})],
        {type: 'application/json'}
      );
      if (typeof navigator.sendBeacon === 'function') {
        navigator.sendBeacon(RELEASE_URL, blob);
      } else {
        fetch(RELEASE_URL, {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({client_id: clientId, kind: 'web'}),
          keepalive: true,
        }).catch(() => {});
      }
    } catch {}
  }

  function becomeTabLeader() {
    if (isTabLeader) return;
    isTabLeader = true;
    startFestiveStream();
    syncWithServer('sync');
  }

  function stepDownTabLeader() {
    if (!isTabLeader) return;
    isTabLeader = false;
    clearSyncTimer();
    closeFestiveStream();
    stopAudioOnly();
    releaseServerLeaseBeacon();
  }

  function startFallbackLeaderLoop() {
    const tryAcquireStorageLock = () => {
      try {
        const now = Date.now();
        const raw = localStorage.getItem(LEADER_STORAGE_KEY);
        const parsed = raw ? JSON.parse(raw) : null;
        if (!parsed || !parsed.id || parsed.id === clientId || Number(parsed.exp || 0) <= now) {
          localStorage.setItem(LEADER_STORAGE_KEY, JSON.stringify({id: clientId, exp: now + 4000}));
          becomeTabLeader();
        } else if (isTabLeader) {
          stepDownTabLeader();
        }
      } catch {
        becomeTabLeader();
      }
    };
    tryAcquireStorageLock();
    fallbackLockTimer = setInterval(tryAcquireStorageLock, 1500);
  }

  function startLeaderElection() {
    if (lockStarted) return;
    lockStarted = true;
    if (typeof navigator !== 'undefined' && navigator.locks && typeof navigator.locks.request === 'function') {
      navigator.locks.request(LEADER_LOCK_NAME, () => new Promise(resolve => {
        lockReleaseFn = resolve;
        becomeTabLeader();
      })).catch(() => {
        startFallbackLeaderLoop();
      });
    } else {
      startFallbackLeaderLoop();
    }
  }

  function sync() {
    const curSeason = isChristmasActive() ? 'christmas' : 'default';
    if (curSeason !== lastSyncedSeason) {
      lastSyncedSeason = curSeason;
      stopAudioOnly();
    }
    if (suppressAppearanceSync) return;
    if (isTabLeader) {
      syncWithServer('sync');
    }
  }

  function onUserSeasonToggle(ev) {
    const nextSeason = ev && ev.detail && ev.detail.season === 'christmas' ? 'christmas' : 'default';
    lastSyncedSeason = nextSeason;
    ensureContext();
    if (audioCtx && audioCtx.state === 'suspended') {
      audioCtx.resume().catch(() => {});
    }
    stopAudioOnly();
    if (isTabLeader) {
      syncWithServer('set_season', {season: nextSeason});
    } else {
      postSeasonChangeOnly(nextSeason);
    }
  }

  function onUnload() {
    clearSyncTimer();
    closeFestiveStream();
    if (fallbackLockTimer) {
      clearInterval(fallbackLockTimer);
      fallbackLockTimer = 0;
    }
    stopAudioOnly();
    if (isTabLeader) {
      releaseServerLeaseBeacon();
      try {
        const raw = localStorage.getItem(LEADER_STORAGE_KEY);
        if (raw && JSON.parse(raw).id === clientId) localStorage.removeItem(LEADER_STORAGE_KEY);
      } catch {}
    }
    if (typeof lockReleaseFn === 'function') {
      const rel = lockReleaseFn;
      lockReleaseFn = null;
      rel();
    }
  }

  function applyLevels() {
    // While stopped the gain stays at 0 (stopAudioOnly); it is restored when a track starts.
    if (gainNode && (activeSource || isLoading)) gainNode.gain.value = playbackGain();
    try { localStorage.setItem(LEVELS_KEY, JSON.stringify({volume: userVolume, muted: userMuted})); } catch {}
  }

  function setVolume(level) {
    const n = Number(level);
    if (!Number.isFinite(n)) return getLevels();
    userVolume = Math.min(1, Math.max(0, n));
    if (userVolume > 0) userMuted = false;
    applyLevels();
    return getLevels();
  }

  function setMuted(muted) {
    userMuted = Boolean(muted);
    applyLevels();
    return getLevels();
  }

  function getLevels() {
    return {volume: userVolume, muted: userMuted};
  }

  window.addEventListener('ogk-appearance-change', sync);
  window.addEventListener('ogk-season-user-toggle', onUserSeasonToggle);
  window.addEventListener('pagehide', onUnload);
  startLeaderElection();
  return {sync, stop: stopAudioOnly, setVolume, setMuted, getLevels};
})();

function renderMusicControls() {
  const box = $('musicControls');
  if (!box) return;
  const {volume, muted} = festiveMusic.getLevels();
  const pct = Math.round(volume * 100);
  const silent = muted || pct === 0;
  box.classList.toggle('is-muted', silent);
  const label = silent ? 'Bật tiếng nhạc' : 'Tắt tiếng nhạc';
  $('musicMute').setAttribute('aria-pressed', String(silent));
  $('musicMute').setAttribute('aria-label', label);
  $('musicMute').title = label + ' · Âm lượng ' + pct + '%';
  if (document.activeElement !== $('musicVolume')) $('musicVolume').value = String(pct);
  $('musicVolume').setAttribute('aria-valuetext', silent ? 'Đã tắt tiếng (' + pct + '%)' : pct + '%');
}

if ($('musicControls')) {
  $('musicMute').addEventListener('click', () => {
    const {volume, muted} = festiveMusic.getLevels();
    if (muted || volume === 0) {
      festiveMusic.setMuted(false);
      if (volume === 0) festiveMusic.setVolume(0.52);
    } else {
      festiveMusic.setMuted(true);
    }
    renderMusicControls();
  });
  $('musicVolume').addEventListener('input', () => {
    festiveMusic.setVolume(Number($('musicVolume').value) / 100);
    renderMusicControls();
  });
  renderMusicControls();
}

document.addEventListener('visibilitychange', () => {
  if (document.hidden) closeLiveStream();
  else startLiveStream();
  festiveSnow.sync();
  if (!document.hidden) festiveMusic.sync();
});
updateConnection(connectionState);

function showToast(text, tone = 'info') {
  if (!$('toast').contains(document.activeElement)) toastAnchor = document.activeElement;
  $('toast').dataset.tone = tone;
  $('toast').hidden = false;
  $('status').textContent = text;
}

function dismissToast() {
  const hadFocus = $('toast').contains(document.activeElement);
  $('toast').hidden = true;
  $('status').textContent = '';
  if (hadFocus) {
    const fallback = sessionRole === 'parent' ? $('main') : $('childMode');
    (toastAnchor?.getClientRects().length ? toastAnchor : fallback).focus({preventScroll:true});
  }
}

$('dismissToast').onclick = dismissToast;

function setSessionView(role) {
  sessionRole = role;
  const parent = role === 'parent';
  const child = role === 'child-view';
  document.body.classList.toggle('child-view', child);
  $('parentLayout').hidden = !parent;
  $('mobileToolbar').hidden = !parent;
  $('childMode').classList.toggle('hidden', !child);
  $('loginPanel').hidden = role !== 'guest';
  $('sessionState').hidden = !!role;
  $('skipLink').href = parent ? '#main' : child ? '#childMode' : '#loginPanel';
  $('skipLink').hidden = !role;
  $('notifications').hidden = !parent;
  $('accountMenu').hidden = !parent;
  for (const id of ['regularBrand', 'regularBrandTitle', 'regularTagline']) $(id).hidden = child;
  $('childBrand').hidden = !child;
  $('childPublic').hidden = !child;
  $('accountRole').textContent = parent ? 'Phụ huynh' : child ? 'Xem trước · Chỉ đọc' : '';
  $('accountMenu').querySelector('summary').setAttribute('aria-label', 'Tài khoản · ' + $('accountRole').textContent);
  $('logout').hidden = !parent;
  $('parentSecurityLink').hidden = !parent;
  $('exitPreview').hidden = !child;
  if (!child) $('previewStatus').hidden = true;
  $('childPrivacyLink').hidden = !child;
  if (!parent) $('startChildView').hidden = true;
  if (!parent) {
    closeLiveStream();
    clearTotpSetup();
    clearRecoveryCodes();
    clearPairCode();
  }
  parentPopovers.forEach(popover => { popover.open = false; });
}

function sessionLoading(text) {
  $('sessionState').dataset.state = 'loading';
  $('sessionStatus').textContent = text;
  $('retrySession').hidden = true;
}

async function bootstrap() {
  setSessionView(null);
  childScope = null;
  sessionLoading('Đang kiểm tra phiên đăng nhập…');
  try {
    await init();
    if (sessionRole === 'parent' && location.hash) navigate(currentDestination());
  } catch (error) {
    if (error.status === 401) {
      setSessionView('guest');
    } else {
      setSessionView(null);
      $('sessionState').dataset.state = 'error';
      $('sessionStatus').textContent = errorText(error);
      $('retrySession').hidden = false;
    }
  }
}

$('retrySession').onclick = bootstrap;
$('showPassword').onchange = event => { $('password').type = event.target.checked ? 'text' : 'password'; };
$('loginFactors').onchange = () => {
  const active = $('loginFactors').querySelector(':checked').value;
  for (const id of ['otp', 'recoveryCode']) {
    const input = $(id);
    input.disabled = id !== active;
    input.parentElement.hidden = input.disabled;
    if (input.disabled) input.value = '';
  }
};

function errorText(error) {
  if (childScope) return 'Chưa tải được bản xem trước. Hãy thử lại.';
  return error instanceof TypeError ? 'Chưa kết nối được máy chủ. Hãy thử lại.' : error.message;
}

async function hasExpiredSession() {
  try { await api('/auth/me'); }
  catch (error) { return error.status === 401; }
  return false;
}

function currentDestination(hash = location.hash) {
  const target = $(hash.slice(1));
  return target && $('main').contains(target) && target.closest('[data-page]') ? target : $('overview');
}

function renderNavigation(target = currentDestination()) {
  if (sessionRole !== 'parent') return;
  const page = target.closest('[data-page]');
  const current = navigation.find(link => link.dataset.destination === page.dataset.page);
  for (const link of navigation) {
    if (link === current) link.setAttribute('aria-current', 'location');
    else link.removeAttribute('aria-current');
  }
  const title = current.querySelector('.nav-label').textContent;
  $('mobilePageName').textContent = title;
  const ready = parentScopeState === 'ready';
  for (const view of pages) view.hidden = view !== page || (view.hasAttribute('data-scoped') && !ready);
  $('overviewData').hidden = !ready;
  $('scopeState').hidden = ready || !page.matches('#overview, [data-scoped]');
  const overview = page.id === 'overview';
  $('scopeTitle').hidden = overview;
  $('scopeTitle').textContent = title;
}

function navigate(target) {
  renderNavigation(target);
  const page = target.closest('[data-page]')?.dataset.page;
  if (page !== 'security') {
    clearTotpSetup();
    clearRecoveryCodes();
  }
  if (page !== 'devices') clearPairCode();
  const focusTarget = target.getClientRects().length ? target : $('scopeTitle');
  const heading = focusTarget.matches('h1,h2') ? focusTarget : focusTarget.querySelector('h1,h2');
  if (heading) {
    heading.tabIndex = -1;
    heading.focus({preventScroll:true});
  }
  if (focusTarget.getClientRects().length) focusTarget.scrollIntoView({block:'start'});
}

function syncSidebar() {
  const drawer = $('sidebarDrawer');
  const focusInDrawer = drawer.contains(document.activeElement);
  const activeLink = $('parentNavigation').querySelector('[aria-current]');
  if (drawer.open) drawer.close('resize');
  $('sidebarDesktop').hidden = compactLayout.matches;
  (compactLayout.matches ? drawer : $('sidebarDesktop')).prepend($('sidebarContent'));
  if (focusInDrawer && !compactLayout.matches) activeLink?.focus();
}

compactLayout.addEventListener('change', syncSidebar);
syncSidebar();
$('openSidebar').onclick = () => {
  const drawer = $('sidebarDrawer');
  drawer.returnValue = '';
  drawer.showModal();
  $('openSidebar').setAttribute('aria-expanded', 'true');
  $('closeSidebar').focus();
};
$('closeSidebar').onclick = () => $('sidebarDrawer').close();
$('sidebarDrawer').onclick = event => {
  if (event.target !== event.currentTarget) return;
  const {left, right, top, bottom} = event.currentTarget.getBoundingClientRect();
  if (event.clientX < left || event.clientX > right || event.clientY < top || event.clientY > bottom) {
    event.currentTarget.close();
  }
};
$('sidebarDrawer').addEventListener('close', event => {
  $('openSidebar').setAttribute('aria-expanded', 'false');
  if (!event.currentTarget.returnValue && compactLayout.matches) $('openSidebar').focus();
});

for (const popover of parentPopovers) {
  popover.addEventListener('toggle', () => {
    if (popover.open) for (const other of parentPopovers) if (other !== popover) other.open = false;
  });
  popover.addEventListener('keydown', event => {
    if (event.key === 'Escape' && popover.open) {
      popover.open = false;
      popover.querySelector('summary').focus();
    }
  });
}

document.addEventListener('click', event => {
  for (const popover of parentPopovers) if (!popover.contains(event.target)) popover.open = false;
  const link = event.target.closest('a[href^="#"]');
  if (!link || !['parent', 'child-view', 'guest'].includes(sessionRole) || event.defaultPrevented ||
      event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  const target = $(link.hash.slice(1));
  if (link === $('skipLink')) {
    event.preventDefault();
    target.focus();
    return;
  }
  if (sessionRole !== 'parent' || !target?.closest('[data-page]')) return;
  event.preventDefault();
  parentPopovers.forEach(popover => { popover.open = false; });
  if ($('sidebarDrawer').open) $('sidebarDrawer').close('navigate');
  if (location.hash !== link.hash) history.pushState(null, '', link.hash);
  navigate(target);
});
window.addEventListener('hashchange', () => {
  if (sessionRole === 'parent') navigate(currentDestination());
});

function setScopeState(state, error) {
  parentScopeState = state;
  $('scopeState').dataset.state = state;
  $('scopeStatus').textContent = {
    loading:'Đang đồng bộ dữ liệu của hồ sơ…',
    empty:'Tạo hồ sơ trẻ để xem thời gian sử dụng, lịch và thiết bị.',
    error:error ? errorText(error) : '',
    ready:'',
  }[state];
  $('createProfileLink').hidden = state !== 'empty';
  $('retryScope').hidden = state !== 'error';
  $('reload').disabled = state === 'loading';
  $('startChildView').hidden = state !== 'ready';
  $('notificationLink').hidden = state !== 'ready';
  $('profileDetails').hidden = state !== 'ready';
  $('deleteProfile').disabled = state !== 'ready';
  $('deletionScope').textContent = state === 'ready' ? 'Hồ sơ được chọn · ' + selectedProfileName() :
    'Chọn một hồ sơ để xóa dữ liệu của trẻ.';
  if (state === 'empty') $('profileCreator').open = true;
  if (state !== 'ready') {
    for (const id of ['navRequestCount', 'notificationCount']) $(id).hidden = true;
    $('notifications').querySelector('summary').setAttribute('aria-label', 'Thông báo');
    $('notificationSummary').textContent = state === 'empty' ? 'Yêu cầu sẽ xuất hiện khi hồ sơ của trẻ được tạo.' :
      state === 'error' ? 'Chưa tải được yêu cầu của hồ sơ.' : 'Đang tải yêu cầu của hồ sơ…';
    $('overviewDate').hidden = true;
    $('overviewFacts').hidden = true;
  }
  if (state === 'ready') startLiveStream();
  else closeLiveStream();
  renderNavigation();
}

function renderPendingRequests(requests) {
  const recent = requests.slice(0, 3).map(request => {
    const item = node('li');
    item.append(node('strong', requestTitle(request) + (request.domain ? ' · ' + request.domain : '')),
      node('div', requestState(request) + ' · ' + timestampLabel(request.created_at, policy.timezone)));
    return item;
  });
  $('recentRequests').replaceChildren(...(recent.length ? recent : [node('li', 'Chưa có yêu cầu.')]));
  const count = lastLivePendingCount ?? requests.filter(request => request.status === 'pending').length;
  const label = String(count);
  $('pendingToday').textContent = label;
  for (const id of ['navRequestCount', 'notificationCount']) {
    const badge = $(id);
    badge.textContent = label;
    badge.setAttribute('aria-label', label + ' yêu cầu đang chờ');
    badge.hidden = count === 0;
  }
  $('notificationSummary').textContent = count ? label + ' yêu cầu đang chờ phản hồi.' :
    'Không có yêu cầu chờ trong danh sách đã tải.';
  $('notifications').querySelector('summary').setAttribute('aria-label',
    count ? 'Thông báo · ' + label + ' yêu cầu đang chờ' : 'Thông báo');
}

function compactDuration(seconds) {
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor(seconds / 60) % 60;
  const remainder = seconds % 60;
  return [hours && hours + ' g', minutes && minutes + ' p', remainder && remainder + ' s']
    .filter(Boolean).join(' ') || '0 p';
}

function clockDuration(seconds, remaining = false) {
  if (seconds == null) return 'Không giới hạn';
  if (!remaining && seconds > 0 && seconds < 60) return '<00:01';
  const minutes = (remaining ? Math.ceil : Math.floor)(seconds / 60);
  return String(Math.floor(minutes / 60)).padStart(2, '0') + ':' + String(minutes % 60).padStart(2, '0');
}

function renderTimeRing(id, valueId, remaining, total) {
  const ring = $(id);
  const fraction = total > 0 ? Math.max(0, Math.min(1, remaining / total)) : 0;
  ring.style.setProperty('--remaining', fraction * 100 + '%');
  ring.toggleAttribute('data-unlimited', remaining == null);
  $(valueId).textContent = clockDuration(remaining, true);
}

function progressBar(value, max, label) {
  const bar = node('progress');
  bar.className = 'progress-bar';
  bar.max = max;
  bar.value = value;
  bar.setAttribute('aria-label', label);
  return bar;
}

function timestampLabel(seconds, zone) {
  return new Date(seconds * 1000).toLocaleString('vi-VN', {timeZone:zone, dateStyle:'short', timeStyle:'short'});
}

function clockLabel(seconds, zone) {
  return new Intl.DateTimeFormat('vi-VN', {
    timeZone:zone, hourCycle:'h23', hour:'2-digit', minute:'2-digit',
  }).format(new Date(seconds * 1000));
}

function renderCategoryStatuses(id, {allowed_categories_today:rows, timezone:zone}) {
  const labels = {
    outside_schedule:'Ngoài khung giờ', exhausted:'Hết thời gian', paused:'Tạm dừng giới hạn',
  };
  const timeSources = {
    schedule:'trong khung giờ', common:'theo hạn mức dùng máy chung', group:'theo hạn mức nhóm',
    study:'theo hạn mức học tập riêng',
  };
  const byCategory = new Map(rows.map(row => [row.category, row]));
  const groups = {allowed:[], blocked:[]};
  for (const [key, name, icon] of categoryOptions) {
    const entry = byCategory.get(key);
    if (!entry) continue;

    const item = node('li');
    const title = node('p');
    title.className = 'category-name';
    title.append(node('strong', name));
    if (labels[entry.state]) title.append(badge(labels[entry.state]));
    item.append(featureIcon(icon, 'neutral'), title);

    const details = [];
    if (entry.allowed && entry.state !== 'paused') {
      const source = timeSources[entry.remaining_basis] || 'theo lịch và hạn mức áp dụng';
      details.push(entry.remaining_sec === null ? 'Không có giới hạn riêng theo danh mục web' :
        'Còn ' + clockDuration(entry.remaining_sec, true) + ' ' + source);
    }
    const closesBySchedule = entry.remaining_basis === 'schedule' && entry.closes_at;
    if (closesBySchedule) {
      const day = entry.closes_at === entry.reset_at ? ' ngày mai' : ' hôm nay';
      details.push('Đến ' + clockLabel(entry.closes_at, zone) + day);
    }
    if (entry.opens_at) details.push('Mở lại lúc ' + clockLabel(entry.opens_at, zone) + ' hôm nay');
    else if (entry.state === 'outside_schedule' && entry.reason) details.push(entry.reason);
    if (entry.reset_at && !(closesBySchedule && entry.closes_at === entry.reset_at)) {
      details.push('Đặt lại lúc ' + clockLabel(entry.reset_at, zone) + ' ngày mai');
    }
    if (details.length) {
      const facts = node('p', details.join(' · '));
      facts.className = 'category-time';
      item.append(facts);
    }
    groups[entry.allowed ? 'allowed' : 'blocked'].push(item);
  }
  const panel = $(id);
  for (const group of panel.querySelectorAll('[data-access]')) {
    const items = groups[group.dataset.access];
    const list = group.querySelector('.category-statuses');
    list.replaceChildren(...items);
    list.hidden = !items.length;
    group.querySelector('.category-empty').hidden = !!items.length;
  }
  panel.hidden = false;
}

function clearChildCategories() {
  const panel = $('childCategories');
  panel.hidden = true;
  for (const list of panel.querySelectorAll('.category-statuses')) list.replaceChildren();
  $('childCategoryNote').textContent = 'Chưa cập nhật được các danh mục website.';
}

function renderStats(container, items) {
  $(container).replaceChildren(...items.map(([title, value]) => {
    const item = node('div');
    item.append(node('dt', title), node('dd', String(value)));
    return item;
  }));
}

function statusText(element, label, tone) {
  element.textContent = label;
  element.dataset.tone = tone;
}

let reportedDevices = null;
let reportedPolicyVersion = null;

function renderPolicyStatus() {
  const version = policy.version;
  for (const badge of document.querySelectorAll('[data-policy-version], #overviewVersion')) {
    badge.textContent = 'Phiên bản chính sách ' + version;
  }
  const active = reportedDevices?.filter(device => device.status === 'active');
  const behind = active?.filter(device => device.applied_version < version);
  const newer = reportedPolicyVersion > version;
  const label = newer ? 'Máy chủ đã có phiên bản ' + reportedPolicyVersion + ' · Tải lại dữ liệu' :
    !active ? 'Đang kiểm tra đồng bộ' : !active.length ? 'Chưa ghép đôi thiết bị' :
    behind.length ? behind.length + ' thiết bị chưa áp dụng phiên bản ' + version : 'Thiết bị đã áp dụng phiên bản ' + version;
  const tone = newer || behind?.length ? 'warning' : active?.length ? 'success' : 'neutral';
  for (const badge of document.querySelectorAll('[data-policy-sync], #overviewPolicyBadge')) statusText(badge, label, tone);
  const online = active?.filter(device => device.online).length;
  statusText($('dnsStatus'), active && !active.length ? 'Chưa ghép đôi' : 'Chưa xác minh', 'neutral');
  const presence = active?.length ? online + '/' + active.length + ' Agent trực tuyến. ' : '';
  $('dnsDetails').textContent = presence + 'Kiểm tra trạng thái DNS Proxy trên thiết bị.';
}

function renderOverview(data, recentDays) {
  const today = data.today;
  const date = new Date(today.day + 'T00:00:00Z');
  const dayIndex = (date.getUTCDay() + 6) % 7;
  if (scheduleViewNeedsDate) {
    scheduleViewNeedsDate = false;
    $('scheduleView').dataset.today = String(dayIndex);
    fitScheduleView();
  }
  const dateLabel = new Intl.DateTimeFormat('vi-VN', {dateStyle:'full', timeZone:'UTC'}).format(date);
  $('overviewDate').textContent = dateLabel + ' · Múi giờ hồ sơ ' + data.timezone;
  $('overviewDate').hidden = false;
  const limit = today.quota_sec;
  $('usedToday').textContent = clockDuration(today.used_sec);
  const base = limit === null ? 'Không giới hạn thời lượng' : 'Hạn mức cơ bản ' + clockDuration(limit);
  $('quotaLimit').textContent = base + (today.study_used_sec ? ' · Học riêng ' + clockDuration(today.study_used_sec) : '') +
    (today.reward_sec ? ' · Thưởng ' + clockDuration(today.reward_sec) : '');
  const quota = $('quotaProgress');
  quota.hidden = !(limit > 0);
  if (!quota.hidden) {
    quota.max = limit;
    quota.value = Math.min(limit, today.common_used_sec);
    quota.setAttribute('aria-valuetext', duration(today.common_used_sec) + ' đã dùng từ hạn mức chung · Hạn mức cơ bản ' + duration(limit));
  }
  const total = limit === null ? null : limit + today.reward_sec;
  renderTimeRing('remainingRing', 'remainingToday', today.remaining_sec, total);
  renderTimeRing('timePageRing', 'timePageRemaining', today.remaining_sec, total);
  $('remainingNote').textContent = today.remaining_sec === null ? 'Lịch hôm nay vẫn áp dụng.' :
    today.reserved_sec ? 'Còn có thể cấp ' + clockDuration(today.available_sec) + ' sau khi trừ giờ đã giữ chỗ.' :
      today.remaining_sec === 0 ? 'Đã hết hạn mức dùng máy chung hôm nay.' : 'Số dư theo dữ liệu đã đồng bộ.';
  $('studyRemainingNote').hidden = !data.separate_study;
  renderStats('quotaToday', [
    ['Đã dùng hôm nay', clockDuration(today.used_sec)], ['Giờ thưởng', clockDuration(today.reward_sec)],
  ]);
  renderCategoryStatuses('overviewCategories', data);
  renderStats('overviewBlocks', [['Ứng dụng', today.blocked_apps], ['Website', today.blocked_domains]]);

  if (recentDays) renderOverviewWeek(recentDays, today.day);
  const periods = schedulePeriods(savedSchedule.days[dayIndex]);
  $('overviewSchedule').replaceChildren(...periods.map(period => node('li', period)));
  $('scheduleEmpty').hidden = periods.length > 0;

  reportedDevices = data.devices;
  reportedPolicyVersion = data.policy_version;
  renderPolicyStatus();
  const active = data.devices.filter(device => device.status === 'active');
  const online = active.filter(device => device.online).length;
  statusText($('overviewPresence'), active.length ?
    online + ' trực tuyến · ' + (active.length - online) + ' ngoại tuyến' : 'Chưa có thiết bị',
    online ? 'success' : active.length ? 'warning' : 'neutral');
  const latestHeartbeat = Math.max(0, ...active.map(device => device.last_heartbeat || 0));
  $('overviewLastSync').textContent = latestHeartbeat ?
    'Liên lạc Agent gần nhất ' + timestampLabel(latestHeartbeat, data.timezone) : 'Chưa có tín hiệu Agent';
  $('overviewFacts').hidden = false;
  $('overviewPolicyNote').textContent = data.pause_until ?
    'Đang tạm dừng giới hạn đến ' + timestampLabel(data.pause_until, data.timezone) :
    'Phiên bản đã áp dụng được cập nhật khi Agent xác nhận.';
  $('overviewDevices').replaceChildren(...active.map(device => {
    const item = node('li');
    const summary = node('div');
    summary.className = 'device-summary';
    const badge = node('span');
    badge.className = 'status-badge';
    statusText(badge, device.online ? 'Trực tuyến' : 'Ngoại tuyến', device.online ? 'success' : 'warning');
    summary.append(node('strong', 'Thiết bị · ' + device.id.slice(0, 8)), badge);
    let state = device.applied_version ? 'Đã nhận v' + device.applied_version : 'Chưa xác nhận policy';
    if (device.agent_state === 'fail_open' || device.agent_state === 'waiting_tray') state += ' · Giới hạn chưa áp dụng';
    if (device.queued_events) state += ' · ' + device.queued_events + ' sự kiện chờ gửi';
    if (device.last_heartbeat) state += ' · ' + timestampLabel(device.last_heartbeat, data.timezone);
    item.append(summary, node('small', state));
    return item;
  }));
  $('devicesEmpty').hidden = active.length > 0;
}

function renderOverviewWeek(rows, today) {
  const peak = Math.max(1, ...rows.map(row => row.used_sec));
  const dayName = new Intl.DateTimeFormat('vi-VN', {weekday:'short', timeZone:'UTC'});
  $('weekEmpty').hidden = rows.some(row => row.used_sec);
  $('overviewWeek').replaceChildren(...rows.map(row => {
    const date = new Date(row.day + 'T00:00:00Z');
    const item = node('li');
    item.classList.toggle('today', row.day === today);
    item.append(node('span', clockDuration(row.used_sec)),
      progressBar(row.used_sec, peak, row.day + ' · ' + duration(row.used_sec)),
      node('span', dayName.format(date)));
    return item;
  }));
}

function confirmAction(title, explanation, label, danger = false) {
  const dialog = $('confirmationDialog');
  $('confirmationTitle').textContent = title;
  $('confirmationText').textContent = explanation;
  $('acceptConfirmation').textContent = label;
  $('acceptConfirmation').classList.toggle('danger', danger);
  dialog.returnValue = '';
  dialog.showModal();
  $('cancelConfirmation').focus();
  return new Promise(resolve => dialog.addEventListener('close', () => resolve(dialog.returnValue === 'ok'), {once:true}));
}


const requestStatus = {pending:'Đang chờ', approved:'Đã duyệt', reviewed:'Đã xem xét', rejected:'Đã từ chối'};
const requestKinds = {
  more_time:['Xin thêm giờ', 'clock-3'],
  blocked_by_mistake:['Báo website chặn nhầm', 'globe'],
};
const taskStates = {
  open:'Chưa gửi', submitted:'Chờ duyệt', approved:'Đã thưởng', rejected:'Đã từ chối', expired:'Hết hạn',
};
const duration = seconds => sessionRole === 'parent' ? clockDuration(seconds) : childDuration(seconds);
const empty = 'Chưa có dữ liệu.';
let childScope = null;
let reportSequence = 0;
let childRequestState = new Map();
let requestRows = [];
let taskRows = [];
let requestDecision = null;
let taskCreateScope = null;
const busyTaskIds = new Set();
let taskLoadSequence = 0;

function requestTitle(row) {
  return requestKinds[row.kind]?.[0] || 'Yêu cầu của trẻ';
}

function requestState(row) {
  return requestStatus[row.status] || 'Chưa rõ trạng thái';
}

function decisionTone(state) {
  return ({pending:'warning', submitted:'warning', approved:'success', rejected:'danger'})[state] || 'neutral';
}

function currentParentScope() {
  const id = $('child').value;
  const version = scopeVersion;
  return {id, current:() => id === $('child').value && version === scopeVersion && sessionRole === 'parent'};
}

const remoteActions = {
  lock_now:{title:'Khóa máy ngay', icon:'lock', tone:'danger',
    description:'Khóa máy đã chọn trong thời gian bên cạnh. Nếu trẻ đăng nhập lại trước khi hết giờ, máy tự khóa tiếp. ' +
      'Có thể mở sớm bằng nút Gỡ khóa máy.'},
  cancel_lock:{title:'Gỡ khóa máy', icon:'lock-open', tone:'success',
    description:'Hủy lệnh khóa ngay. Trẻ vẫn cần đăng nhập Windows nếu màn hình đã khóa. Lịch và hạn mức vẫn áp dụng.'},
  unlock:{title:'Mở giới hạn tạm thời', icon:'lock-open', tone:'success',
    description:'Bỏ qua giới hạn thời gian trên máy đã chọn trong 15 phút. Bạn có thể hủy sớm.'},
  cancel_unlock:{title:'Hủy mở giới hạn tạm thời', icon:'lock', tone:'neutral',
    description:'Hủy yêu cầu mở hoặc áp dụng lại lịch và hạn mức trên máy đã chọn. Lệnh này không tự khóa máy.'},
  add_15_minutes:{title:'Cộng thêm 15 phút', icon:'clock-3', tone:'success',
    description:'Cộng 15 phút vào hạn mức chung của hồ sơ hôm nay. Lệnh gửi tới máy đã chọn để theo dõi xác nhận.'},
  pause:{title:'Tạm nghỉ 2 giờ', icon:'hourglass', tone:'warning',
    description:'Tạm dừng giới hạn cho mọi thiết bị của hồ sơ trong 2 giờ. Lệnh khóa ngay vẫn có ưu tiên.'},
  resume:{title:'Hủy tạm nghỉ', icon:'refresh-cw', tone:'neutral',
    description:'Yêu cầu các thiết bị áp dụng lại giới hạn khi nhận cập nhật tiếp theo.'},
};
// Lock length in seconds; the server accepts up to 12 hours for lock_now (agent/protocol.py).
const lockDurations = [[900, '15 phút'], [1800, '30 phút'], [3600, '1 giờ'], [7200, '2 giờ'],
  [14400, '4 giờ'], [28800, '8 giờ'], [43200, '12 giờ']];
const lockDuration = node('select');
lockDuration.id = 'lockDuration';
lockDuration.append(...lockDurations.map(([value, label]) => new Option(label, value)));
lockDuration.value = '3600';
const commandStates = {
  pending:['Đang chờ thiết bị nhận', 'warning'],
  delivered:['Thiết bị đã nhận · Chờ xác nhận áp dụng', 'info'],
  applied:['Agent xác nhận đã áp dụng', 'success'],
  failed:['Agent báo không áp dụng được', 'danger'],
  expired:['Lệnh đã hết hiệu lực', 'neutral'],
};
const sessionCommands = new Map();
const remoteButtons = new Map();
const selectedProfileName = () => $('child').selectedOptions[0]?.textContent || '';
const deviceLabel = device => 'Thiết bị · ' + device.id.slice(0, 8);
let deviceRows = [];
let deviceRead = 0;
let deviceReadError = false;
let deviceDataLoaded = false;
let pauseUntil = null;
let pauseTimer;
let remoteBusy = false;
let commandReadBusy = false;
let pairingTimer;

function badge(text, tone) {
  const element = node('span');
  element.className = 'status-badge';
  statusText(element, text, tone);
  return element;
}

function factList(id, facts) {
  const element = node('dl');
  element.className = 'management-facts';
  if (id) element.id = id;
  for (const [label, value] of facts) {
    const entry = node('div');
    entry.append(node('dt', label), node('dd', value));
    element.append(entry);
  }
  return element;
}

function busyControl(control, action) {
  if (control.disabled) return;
  const hadFocus = control === document.activeElement;
  control.disabled = true;
  return run(async () => {
    try { await action(); }
    finally {
      control.disabled = false;
      if (hadFocus && document.activeElement === document.body && control.getClientRects().length) control.focus();
    }
  });
}

function resetManagement() {
  deviceRows = [];
  deviceReadError = false;
  deviceDataLoaded = false;
  $('remoteDevice').replaceChildren();
  $('deviceStatus').replaceChildren(node('p', 'Đang tải thiết bị…'));
  $('profileConsent').textContent = 'Đang tìm xác nhận ghép đôi trong nhật ký…';
  delete $('profileConsent').dataset.recorded;
  $('auditLog').replaceChildren();
  $('auditStatus').textContent = 'Đang tải nhật ký…';
  $('moreAudit').hidden = true;
  $('commandNotice').textContent = '';
  $('pairForm').reset();
  clearPairCode();
  renderPause(null);
  renderDeviceLinks();
  renderCommandHistory();
}

function renderProfile() {
  const name = selectedProfileName();
  const profile = $('child').selectedOptions[0];
  $('profileName').textContent = name;
  $('editNickname').value = name;
  for (const choice of $('editPresetOptions').querySelectorAll('input')) {
    choice.checked = choice.value === policy.access?.preset;
  }
  $('savePreset').disabled = !policy.access?.preset;
  $('auditProfile').textContent = 'Hồ sơ · ' + name + ' · ' + policy.timezone;
  $('profileFacts').replaceWith(factList('profileFacts', [
    ['Múi giờ hồ sơ', profile.dataset.timezone],
    ['Mức đã áp dụng', presetChoices.find(choice => choice[0] === policy.access?.preset)?.[1] || 'Tùy chỉnh'],
    ['Hạn mức ngày thường', duration(policy.quota.weekday_sec)],
    ['Hạn mức cuối tuần', duration(policy.quota.weekend_sec)],
    ['Chính sách trên máy chủ', 'Phiên bản ' + policy.version],
  ]));
}

function setRemoteAvailability() {
  const select = $('remoteDevice');
  const device = deviceRows.find(row => row.id === select.value);
  const lock = device?.remote_lock;
  const unlock = device?.remote_unlock;
  const unlockStillActive = Boolean(unlock);
  updateRemoteButton('lock_now', lock ? 'cancel_lock' : 'lock_now',
    lock && (lock === 'applied' ? 'Đã áp dụng lệnh khóa' : 'Đang chờ xác nhận khóa máy'));
  lockDuration.parentElement.hidden = Boolean(lock);
  lockDuration.disabled = !device || remoteBusy;
  updateRemoteButton('unlock', unlockStillActive ? 'cancel_unlock' : 'unlock',
    unlock && (unlock === 'applied' ? 'Đang mở giới hạn tạm thời' : 'Đang chờ xác nhận mở giới hạn'));
  updateRemoteButton('pause', pauseUntil ? 'resume' : 'pause', pauseUntil && 'Đang tạm nghỉ');
  select.disabled = !device || remoteBusy;
  $('remoteDeviceStatus').textContent = deviceReadError ? 'Chưa xác minh được danh sách thiết bị. Hãy cập nhật ở mục Thiết bị.' :
    !device ? 'Chưa có thiết bị đang ghép đôi.' :
      (device.online ? 'Trực tuyến' : device.online === false ? 'Ngoại tuyến · Lệnh có thể chờ và hết hạn' :
        'Chưa rõ kết nối · Lệnh có thể chờ và hết hạn') +
      (device.last_heartbeat ? ' · Liên lạc gần nhất ' + timestampLabel(device.last_heartbeat, policy.timezone) : ' · Chưa có heartbeat');
  for (const [kind, control] of remoteButtons) {
    const unavailable = kind === 'pause' ? !policy : !device;
    control.disabled = remoteBusy || unavailable;
  }
}

function renderDeviceLinks() {
  const active = deviceRows.filter(device => device.status === 'active');
  const selected = $('remoteDevice').value;
  $('remoteDevice').replaceChildren(...active.map(device => new Option(deviceLabel(device), device.id)));
  if (active.some(device => device.id === selected)) $('remoteDevice').value = selected;
  const summary = deviceReadError ? 'Chưa tải được thiết bị đã ghép.' : !deviceDataLoaded ?
    'Đang kiểm tra thiết bị đã ghép…' : active.length ?
    active.length + ' thiết bị đang ghép đôi' : 'Chưa có thiết bị đang ghép đôi.';
  $('profileDevices').textContent = active.length ? summary + ' · ' + active.map(deviceLabel).join(', ') : summary;
  $('securityDevices').textContent = $('child').value ? selectedProfileName() + ' · ' + summary : 'Chưa có hồ sơ trẻ.';
  $('securityDevicesLink').hidden = !$('child').value;
  const offlineSelect = $('device');
  const offlineTarget = offlineSelect.value;
  offlineSelect.replaceChildren(...active.map(device => new Option(deviceLabel(device), device.id)));
  if (active.some(device => device.id === offlineTarget)) offlineSelect.value = offlineTarget;
  setRemoteAvailability();
}

function deviceCard(device, version, zone, scope) {
  const box = node('article');
  box.className = 'management-card';
  const heading = node('div');
  heading.className = 'feature-line';
  const revoked = device.status === 'revoked';
  const state = revoked ? ['Đã thu hồi', 'neutral'] : device.online ? ['Trực tuyến', 'success'] :
    device.online === false ? ['Ngoại tuyến', 'warning'] : ['Chưa rõ kết nối', 'neutral'];
  heading.append(node('h3', deviceLabel(device)), badge(...state));
  let sync = 'Đã xác nhận phiên bản hiện hành';
  if (revoked) sync = 'Đã ngừng đồng bộ';
  else if (device.online === undefined) sync = 'Chưa nhận dữ liệu đồng bộ';
  else if (!device.online) sync = 'Chờ kết nối để kiểm tra đồng bộ';
  else if (device.applied_version !== version) sync = 'Chờ xác nhận chính sách mới';
  else if (device.queued_events) sync = device.queued_events + ' sự kiện chờ gửi';
  if (device.agent_state === 'fail_open' || device.agent_state === 'waiting_tray') {
    sync += ' · Giới hạn chưa được áp dụng';
  }
  box.append(heading, factList(null, [
    ['Hồ sơ', selectedProfileName()],
    ['Heartbeat gần nhất', device.last_heartbeat ? timestampLabel(device.last_heartbeat, zone) : 'Chưa ghi nhận'],
    ['Chính sách', (device.applied_version ? 'v' + device.applied_version : 'Chưa xác nhận') + ' / v' + version],
    ['Đồng bộ', sync],
    ['Ngày ghép đôi', new Date(device.enrolled_at).toLocaleString('vi-VN', {timeZone:zone})],
  ]));
  if (!revoked) {
    const control = node('button', 'Thu hồi thiết bị');
    control.type = 'button';
    control.className = 'secondary';
    control.onclick = () => busyControl(control, async () => {
      if (!await confirmAction('Thu hồi ' + deviceLabel(device) + '?',
        'Thiết bị sẽ mất quyền đồng bộ với hồ sơ ' + selectedProfileName() + '.', 'Thu hồi thiết bị', true) || !scope.current()) return;
      const capability = await reauth('device-revoke');
      if (!capability || !scope.current()) return;
      await api('/devices/' + device.id, 'DELETE', capability);
      if (!scope.current()) return;
      message('Máy chủ đã thu hồi thiết bị.');
      await Promise.all([loadDevices(), loadReport(), showAudit(scope.id, false)]);
    });
    box.append(control);
  }
  return box;
}

async function loadDevices(currentReport) {
  const scope = currentParentScope();
  const sequence = ++deviceRead;
  const current = () => scope.current() && sequence === deviceRead;
  const metadata = async () => {
    const rows = [];
    let cursor;
    do {
      const {data} = await api('/devices?child_id=' + scope.id + '&limit=100' + (cursor ? '&cursor=' + cursor : ''));
      rows.push(...data.items);
      cursor = data.next_cursor;
    } while (cursor && current());
    return rows;
  };
  try {
    const [devices, report] = await Promise.all([metadata(), currentReport || api('/reports/' + scope.id)]);
    if (!current()) return;
    const presence = new Map(report.data.devices.map(device => [device.id, device]));
    deviceRows = devices.map(device => ({
      ...presence.get(device.id), ...device,
      applied_version:presence.get(device.id)?.applied_version ?? device.current_policy_version,
    }));
    deviceReadError = false;
    deviceDataLoaded = true;
    const rows = deviceRows.map(device => deviceCard(device, report.data.policy_version, report.data.timezone, scope));
    $('deviceStatus').replaceChildren(...(rows.length ? rows : [node('p', 'Chưa ghép đôi thiết bị cho hồ sơ này.')]));
  } catch (error) {
    if (!current()) return;
    deviceReadError = true;
    deviceRows = [];
    $('deviceStatus').replaceChildren(node('p', 'Chưa tải được thiết bị. ' + errorText(error)));
    if (error.status === 401 && await hasExpiredSession()) location.reload();
  }
  if (current()) renderDeviceLinks();
}

function renderPause(endsAt, cancelled = false) {
  pauseUntil = endsAt || null;
  lastLivePauseUntil = pauseUntil || 0;
  clearTimeout(pauseTimer);
  $('pauseResult').textContent = endsAt ? 'Máy chủ đã ghi tạm nghỉ đến ' +
    timestampLabel(endsAt, policy.timezone) + '. Các máy nhận thay đổi khi đồng bộ.' :
    cancelled ? 'Máy chủ đã hủy tạm nghỉ. Các máy nhận thay đổi khi đồng bộ.' :
      'Máy chủ chưa ghi nhận tạm nghỉ đang hoạt động.';
  if (endsAt) {
    pauseTimer = setTimeout(() => {
      $('pauseResult').textContent = 'Đã đến mốc kết thúc tạm nghỉ. Hãy tải lại hồ sơ để kiểm tra trạng thái máy chủ.';
      pauseUntil = null;
      setRemoteAvailability();
    }, Math.max(0, endsAt * 1000 - Date.now()));
  }
  setRemoteAvailability();
}

function updateRemoteButton(id, kind, heading) {
  const control = remoteButtons.get(id);
  const {title, description, icon, tone} = remoteActions[kind];
  const itemTitle = heading || title;
  const item = control.closest('li');
  if (control.dataset.kind === kind && item.querySelector('h3').textContent === itemTitle) return;
  const left = item.querySelector('.feature-item');
  left.querySelector('.metric-icon')?.remove();
  left.prepend(featureIcon(icon, tone));
  item.querySelector('h3').textContent = itemTitle;
  item.querySelector('.hint').textContent = description;
  control.textContent = {lock_now:'Khóa máy', add_15_minutes:'Cộng 15 phút', pause:'Tạm nghỉ'}[kind] || title;
  control.className = tone === 'danger' ? 'danger' : 'secondary';
  control.dataset.kind = kind;
}

for (const kind of ['lock_now', 'unlock', 'add_15_minutes', 'pause']) {
  const item = node('li');
  item.className = 'management-row';
  const left = node('div');
  left.className = 'feature-item';
  const body = node('div');
  const help = node('p');
  help.id = kind + 'Help';
  help.className = 'hint';
  body.append(node('h3'), help);
  left.append(body);
  const control = node('button');
  control.id = kind;
  control.type = 'button';
  control.setAttribute('aria-describedby', help.id);
  control.disabled = true;
  control.onclick = () => run(() => performRemoteAction(control));
  remoteButtons.set(kind, control);
  if (kind === 'lock_now') {
    const controls = node('div');
    controls.className = 'lock-controls';
    const field = node('label', 'Thời gian khóa');
    field.append(lockDuration);
    controls.append(field, control);
    item.append(left, controls);
  } else item.append(left, control);
  $('remoteActions').append(item);
  updateRemoteButton(kind, kind);
}

async function performRemoteAction(control) {
  const kind = control.dataset.kind;
  if (remoteBusy || parentScopeState !== 'ready' || control.disabled) return;
  const scope = currentParentScope();
  const {title, description, tone} = remoteActions[kind];
  const device = deviceRows.find(row => row.id === $('remoteDevice').value);
  const isPause = kind === 'pause' || kind === 'resume';
  const isLock = kind === 'lock_now';
  const lockSeconds = Number(lockDuration.value);
  const detail = isLock ? 'Máy bị khóa trong ' + lockDuration.selectedOptions[0].textContent +
    ' tính từ bây giờ. Trẻ đăng nhập lại thì máy tự khóa tiếp cho đến khi hết giờ hoặc khi phụ huynh hủy khóa.' : description;
  const context = 'Hồ sơ · ' + selectedProfileName() + '. ' + (isPause ? '' :
    deviceLabel(device) + (device.online ? '. ' : device.online === false ?
      isLock ? ' đang ngoại tuyến. Máy sẽ khóa khi kết nối lại, nếu chưa hết thời gian khóa. ' :
      ' đang ngoại tuyến. Lệnh có thể hết hạn trước khi máy nhận. ' :
      ' chưa rõ kết nối. Lệnh có thể hết hạn trước khi máy nhận. '));
  remoteBusy = true;
  try {
    if (!await confirmAction(title + '?', context + detail, 'Xác nhận', tone === 'danger') || !scope.current()) return;
    if (control.dataset.kind !== kind || (!isPause && device.id !== $('remoteDevice').value)) {
      $('commandNotice').textContent = 'Thiết bị hoặc trạng thái điều khiển đã thay đổi. Hãy kiểm tra lại trước khi gửi lệnh.';
      return;
    }
    setRemoteAvailability();
    if (isPause) {
      const key = 'pause/' + scope.id;
      const body = kind === 'pause' ? {operation_id:operation(key, {})} : undefined;
      const {data} = await api('/children/' + scope.id + '/pause', kind === 'pause' ? 'POST' : 'DELETE', body);
      pending.delete(key);
      if (scope.current()) {
        renderPause(data.ends_at, kind === 'resume');
        $('overviewPolicyNote').textContent = $('pauseResult').textContent;
      }
    } else {
      const body = {device_id:device.id, kind, ttl_seconds:isLock ? lockSeconds : 60};
      const key = device.id + '/' + kind;
      const {data} = await api('/commands', 'POST', {...body, operation_id:operation(key, body)});
      pending.delete(key);
      sessionCommands.set(data.id, data);
      if (scope.current()) {
        const target = deviceRows.find(row => row.id === device.id);
        if (target && ['pending', 'delivered', 'applied'].includes(data.status)) {
          if (kind === 'lock_now' || kind === 'unlock') {
            target.remote_lock = kind === 'lock_now' ? data.status : null;
            target.remote_unlock = kind === 'unlock' ? data.status : null;
          } else if (kind === 'cancel_lock') target.remote_lock = null;
          else if (kind === 'cancel_unlock') target.remote_unlock = null;
          lastLiveDevicesKey = null;
          setRemoteAvailability();
        }
        renderCommandHistory();
      }
    }
    if (scope.current()) {
      await showAudit(scope.id, false);
      if (kind === 'add_15_minutes') await Promise.all([refresh(), loadReport($('week').value)]);
    }
  } finally {
    remoteBusy = false;
    setRemoteAvailability();
  }
}

// "Khóa máy ngay" holds until expires_at unless a later command replaced it.
function lockStillActive(command, commands) {
  if (command.kind !== 'lock_now' || command.result === 'superseded' ||
      !['pending', 'delivered', 'applied'].includes(command.status) ||
      Date.now() / 1000 >= command.expires_at) return false;
  return !commands.some(other => other.device_id === command.device_id && other.created_at >= command.created_at &&
    other.id !== command.id && ['lock_now', 'cancel_lock', 'unlock'].includes(other.kind) &&
    other.status !== 'failed' && commands.indexOf(other) < commands.indexOf(command));
}

function renderCommandHistory() {
  const commands = [...sessionCommands.values()].filter(row => row.child_id === $('child').value).reverse();
  $('refreshCommands').hidden = !commands.some(command => ['pending', 'delivered'].includes(command.status));
  const rows = commands.map(command => {
    const entry = node('li');
    entry.className = 'feature-line';
    const context = node('div');
    const label = policy ? timestampLabel(command.applied_at || command.created_at, policy.timezone) : '';
    context.append(node('strong', remoteActions[command.kind].title),
      node('p', deviceLabel({id:command.device_id}) + (label ? ' · ' + label : '')));
    const locking = lockStillActive(command, commands);
    if (locking && policy) context.append(node('p', 'Khóa đến ' + timestampLabel(command.expires_at, policy.timezone)));
    entry.dataset.commandStatus = command.status;
    const state = command.result === 'superseded' ? ['Lệnh đã được thay thế', 'neutral'] :
      commandStates[command.status] || ['Chưa rõ trạng thái', 'neutral'];
    entry.append(context, badge(...state));
    return entry;
  });
  $('commandHistory').replaceChildren(...(rows.length ? rows : [node('li', 'Chưa gửi lệnh nào trong phiên này.')]));
}

async function refreshCommands() {
  if (commandReadBusy) return;
  const scope = currentParentScope();
  const commands = [...sessionCommands.values()].filter(row => row.child_id === scope.id &&
    ['pending', 'delivered'].includes(row.status));
  if (!commands.length) return;
  commandReadBusy = true;
  let changed = false;
  const results = await Promise.allSettled(commands.map(async row => {
    const {data} = await api('/commands/' + row.id);
    sessionCommands.set(data.id, data);
    changed ||= row.status !== data.status;
  }));
  commandReadBusy = false;
  if (!scope.current()) return;
  const failed = results.find(result => result.status === 'rejected');
  $('commandNotice').textContent = failed ? 'Chưa cập nhật được trạng thái lệnh. Hãy thử lại.' : '';
  if (changed) renderCommandHistory();
  if (failed?.reason.status === 401 && await hasExpiredSession()) location.reload();
}

$('remoteDevice').onchange = setRemoteAvailability;
$('refreshCommands').onclick = () => busyControl($('refreshCommands'), refreshCommands);
$('refreshDevices').onclick = () => busyControl($('refreshDevices'), () => loadDevices());
setInterval(() => {
  if (sessionRole === 'parent' && parentScopeState === 'ready' && !document.hidden && !$('remotePanel').closest('[data-page]').hidden) {
    void refreshCommands();
  }
}, 2500);

function resetParentActivity() {
  const dialog = $('requestDialog');
  if (dialog.open) dialog.close();
  requestDecision = null;
  requestRows = [];
  taskRows = [];
  parentRecentDays = null;
  parentReportData = null;
  lastLiveDay = null;
  lastLivePendingCount = null;
  lastTaskCounts = null;
  requestCursor = null;
  ++requestRead;
  $('moreRequests').hidden = true;
  lastLiveDevicesKey = null;
  lastLivePauseUntil = null;
  $('taskForm').reset();
  $('taskEditor').open = false;
  $('taskFields').disabled = false;
  $('taskTimezone').textContent = 'Nhập hạn theo múi giờ trình duyệt (' + Intl.DateTimeFormat().resolvedOptions().timeZone + ').';
  setPolicyFeedback('taskCreateStatus');
  $('week').value = '';
  $('week').removeAttribute('min');
  $('week').removeAttribute('max');
  $('groupDuration').replaceChildren();
  $('groupDurationNote').textContent = '';
}

function activityCard(title, icon, state, status) {
  const card = node('article');
  card.className = 'card feature-card feature-item';
  card.dataset.tone = decisionTone(state);
  const body = node('div');
  const header = node('div');
  header.className = 'feature-line';
  header.append(node('h3', title), badge(status, decisionTone(state)));
  body.append(header);
  card.append(featureIcon(icon, card.dataset.tone), body);
  return {card, body};
}

function activityActions(body, approve, reject, approvalLabel = 'Duyệt') {
  const actions = node('div');
  actions.className = 'feature-actions';
  const accept = button(approvalLabel, approve);
  accept.className = '';
  actions.append(accept, button('Từ chối', reject));
  body.append(actions);
  return actions;
}

function dateTime(stamp) {
  const time = node('time', timestampLabel(stamp, policy.timezone));
  time.dateTime = new Date(stamp * 1000).toISOString();
  return time;
}

function requestCard(row) {
  const {card, body} = activityCard(requestTitle(row), requestKinds[row.kind]?.[1] || 'messages-square',
    row.status, requestState(row));
  const content = row.kind === 'more_time' ? 'Khi duyệt, con được cộng 15 phút vào hạn mức chung hôm nay.' : row.domain;
  if (content) body.append(node('p', content));
  const meta = node('small', $('child').selectedOptions[0].textContent + ' · ');
  meta.append(dateTime(row.created_at));
  body.append(meta);
  if (row.feedback) {
    const feedback = node('p', 'Phản hồi của phụ huynh: ' + row.feedback);
    feedback.className = 'feature-feedback';
    body.append(feedback);
  }
  if (row.status === 'pending') {
    activityActions(card, async () => openRequestDecision(row, 'approved'),
      async () => openRequestDecision(row, 'rejected'));
  }
  return card;
}

function renderRequestRows() {
  const awaiting = requestRows.filter(row => row.status === 'pending');
  const history = requestRows.filter(row => row.status !== 'pending');
  const cards = awaiting.map(requestCard);
  const unseen = (lastLivePendingCount || 0) - awaiting.length;
  if (requestCursor && unseen > 0) cards.push(node('p', 'Còn ' + unseen + ' yêu cầu chờ trong các trang cũ hơn.'));
  $('pendingRequestCards').replaceChildren(...(cards.length ? cards : [node('p', 'Không có yêu cầu chờ duyệt.')]));
  $('moreRequests').hidden = !requestCursor;
  $('requestHistoryCards').replaceChildren(...(history.length ? history.map(requestCard) : [node('p', 'Chưa có yêu cầu đã xử lý.')]));
  const falseBlocks = requestRows.filter(row => row.kind === 'blocked_by_mistake').map(row => {
    const item = node('li');
    const heading = node('div');
    heading.className = 'feature-line';
    heading.append(node('strong', row.domain), badge(requestState(row), decisionTone(row.status)));
    item.append(heading, dateTime(row.created_at));
    return item;
  });
  $('falseBlockRequests').replaceChildren(...(falseBlocks.length ? falseBlocks : [node('li', 'Chưa có báo cáo chặn nhầm.')]));
  renderPendingRequests(requestRows);
}

async function refreshRequests({silent = false, more = false} = {}) {
  const scope = currentParentScope();
  if (!scope.id || (more && !requestCursor)) return;
  const sequence = ++requestRead;
  const current = () => scope.current() && sequence === requestRead;
  if (!silent || $('childRequests').hidden) {
    $('childRequests').hidden = true;
    $('moreRequests').hidden = true;
    $('falseBlockRequests').replaceChildren(node('li', 'Đang tải yêu cầu…'));
    featureState('request', 'loading', 'Đang tải yêu cầu…');
  }
  try {
    const query = more ? '?cursor=' + encodeURIComponent(requestCursor) : '';
    const {data} = await api('/children/' + scope.id + '/agent-requests' + query);
    if (!current()) return;
    requestRows = more ? requestRows.concat(data.items) : data.items;
    requestCursor = data.next_cursor;
    lastLivePendingCount = data.pending_count;
    renderRequestRows();
    $('childRequests').hidden = false;
    featureState('request', 'ready');
  } catch (error) {
    if (!current()) return;
    if (error.status === 401 && await hasExpiredSession()) return location.reload();
    if (!current()) return;
    const text = 'Chưa tải được yêu cầu.';
    featureState('request', 'error', text + ' ' + errorText(error));
    $('falseBlockRequests').replaceChildren(node('li', text));
    $('recentRequests').replaceChildren(node('li', text));
    $('pendingToday').textContent = '—';
    $('notificationSummary').textContent = text;
    $('notifications').querySelector('summary').setAttribute('aria-label', 'Thông báo');
    for (const id of ['navRequestCount', 'notificationCount']) $(id).hidden = true;
  }
}

function openRequestDecision(row, status) {
  if (row.status !== 'pending' || $('requestDialog').open) return;
  const approve = status === 'approved';
  requestDecision = {row, status, scope:currentParentScope(), busy:false};
  $('requestDecisionTitle').textContent = approve ? 'Duyệt yêu cầu' : 'Từ chối yêu cầu';
  $('requestDecisionDescription').textContent = requestTitle(row) + (row.domain ? ' · ' + row.domain : '') + '. ' +
    (approve && row.kind === 'more_time' ? 'Hạn mức chung sẽ được cộng 15 phút.' :
      approve && row.kind === 'blocked_by_mistake' ?
        'Tên miền ' + row.domain + ' và các tên miền con sẽ được tự động cho phép trong Lọc website, rồi gửi tới máy của con.' : '');
  $('requestDecisionFields').disabled = false;
  $('requestDecisionForm').reset();
  $('submitRequestDecision').textContent = approve ? 'Duyệt' : 'Từ chối';
  setPolicyFeedback('requestDecisionStatus');
  $('requestDialog').showModal();
  $('requestFeedback').focus();
}

$('retryRequests').onclick = () => refreshRequests();
$('moreRequests').onclick = () => busyControl($('moreRequests'), () => refreshRequests({silent:true, more:true}));
$('cancelRequestDecision').onclick = () => $('requestDialog').close();
$('requestDialog').addEventListener('cancel', event => {
  if (requestDecision?.busy) event.preventDefault();
});
$('requestDecisionForm').onsubmit = event => {
  event.preventDefault();
  run(async () => {
    const decision = requestDecision;
    if (!decision || decision.busy || !decision.scope.current()) return;
    const feedback = $('requestFeedback').value.trim();
    if (!feedback) {
      setPolicyFeedback('requestDecisionStatus', 'Nhập phản hồi cho con.', 'danger');
      $('requestFeedback').focus();
      return;
    }
    decision.busy = true;
    $('requestDecisionFields').disabled = true;
    setPolicyFeedback('requestDecisionStatus', 'Đang gửi phản hồi…');
    let updated;
    try {
      updated = (await api('/agent/requests/' + decision.row.id, 'PATCH', {status:decision.status, feedback})).data;
    } catch (error) {
      if (!decision.scope.current()) return;
      if (error.status === 409) {
        $('requestDialog').close();
        await refreshRequests();
        if (decision.scope.current()) showToast('Yêu cầu đã được xử lý ở nơi khác. Đã kiểm tra lại danh sách.', 'danger');
      } else if (error.status === 401 && await hasExpiredSession()) {
        location.reload();
      } else if (decision.scope.current()) {
        setPolicyFeedback('requestDecisionStatus', errorText(error), 'danger');
      }
      return;
    } finally {
      if (requestDecision === decision) {
        $('requestDecisionFields').disabled = false;
        decision.busy = false;
      }
    }
    if (!decision.scope.current()) return;
    $('requestDialog').close();
    if (requestRows.some(row => row.id === updated.id && row.status === 'pending') && lastLivePendingCount > 0) {
      --lastLivePendingCount;
    }
    requestRows = requestRows.map(row => row.id === updated.id ? updated : row);
    renderRequestRows();
    $('requestHistoryTitle').focus({preventScroll:true});
    showToast(requestState(updated) + ' yêu cầu.');
    if (updated.kind === 'more_time' && updated.status === 'approved') await refreshRewardViews();
    if (updated.kind === 'blocked_by_mistake' && updated.status === 'approved') await reloadPolicyAfterRequest(decision.scope);
  });
};

// D95: approving a "blocked by mistake" report adds an allow rule on the server.
async function reloadPolicyAfterRequest(scope) {
  if (!scope.current()) return;
  if (editorIsDirty()) {
    showToast('Đã cho phép tên miền. Bộ lọc đang có thay đổi chưa lưu: hãy bấm Tải lại dữ liệu để xem quy tắc mới.', 'info');
    return;
  }
  const current = await api('/policy/' + scope.id);
  if (!scope.current()) return;
  policy = current.data.payload;
  etag = current.etag;
  initializePolicyEditors();
  renderPolicyStatus();
  renderProfile();
  await Promise.all([loadReport($('week').value), showAudit(scope.id, false)]);
  if (scope.current()) showToast('Đã thêm tên miền vào danh sách cho phép và gửi tới máy của con.', 'success');
}

function taskCard(task) {
  const {card, body} = activityCard(task.title, 'gift', task.state, taskStates[task.state] || 'Chưa rõ trạng thái');
  if (task.description) body.append(node('p', task.description));
  const minutes = clockDuration(task.reward_sec);
  const meta = node('small', minutes + ' thưởng · Hạn ');
  meta.append(dateTime(task.deadline));
  body.append(meta);
  if (task.approved_day) {
    const recorded = node('time', new Intl.DateTimeFormat('vi-VN', {dateStyle:'medium', timeZone:'UTC'})
      .format(new Date(task.approved_day + 'T00:00:00Z')));
    recorded.dateTime = task.approved_day;
    const history = node('small', 'Ghi thưởng ngày ');
    history.append(recorded);
    body.append(history);
  }
  if (task.state === 'submitted') {
    const actions = activityActions(card, () => decideTask(task, true, actions),
      () => decideTask(task, false, actions), 'Duyệt và thưởng');
    actions.dataset.task = task.id;
    setTaskDecisionBusy(actions, busyTaskIds.has(task.id));
  }
  return card;
}

function renderTaskRows() {
  const sections = [
    ['submittedTaskCards', task => task.state === 'submitted', 'Chưa có nhiệm vụ chờ duyệt.'],
    ['activeTaskCards', task => !['submitted', 'approved'].includes(task.state), 'Chưa có nhiệm vụ trong danh sách.'],
    ['rewardHistoryCards', task => task.state === 'approved', 'Chưa có giờ thưởng từ nhiệm vụ.'],
  ];
  for (const [container, include, emptyLabel] of sections) {
    const tasks = taskRows.filter(include);
    if (container === 'rewardHistoryCards') tasks.sort((left, right) =>
      (right.approved_day || '').localeCompare(left.approved_day || ''));
    $(container).replaceChildren(...(tasks.length ? tasks.map(taskCard) : [node('p', emptyLabel)]));
  }
}

async function refreshTasks(background = false) {
  const scope = currentParentScope();
  if (!scope.id) return;
  const sequence = ++taskLoadSequence;
  const current = () => scope.current() && sequence === taskLoadSequence;
  if (!background || $('tasks').hidden) {
    $('tasks').hidden = true;
    featureState('task', 'loading', 'Đang tải nhiệm vụ…');
  }
  try {
    const {data} = await api('/children/' + scope.id + '/tasks');
    if (!current()) return;
    taskRows = data.items;
    renderTaskRows();
    $('tasks').hidden = false;
    featureState('task', 'ready');
  } catch (error) {
    if (!current()) return;
    if (error.status === 401 && await hasExpiredSession()) return location.reload();
    if (current()) featureState('task', 'error', 'Chưa tải được nhiệm vụ. ' + errorText(error));
  }
}

function refreshRewardViews() {
  return Promise.all([refresh(), loadReport($('week').value)]);
}

function setTaskDecisionBusy(actions, busy) {
  if (!actions) return;
  for (const control of actions.querySelectorAll('button')) control.disabled = busy;
  let feedback = actions.querySelector('p');
  if (!feedback) {
    feedback = node('p');
    feedback.className = 'hint';
    feedback.setAttribute('role', 'status');
    actions.append(feedback);
  }
  feedback.textContent = busy ? 'Đang gửi quyết định…' : '';
  feedback.hidden = !busy;
}

async function decideTask(task, approve, actions) {
  const scope = currentParentScope();
  if (busyTaskIds.has(task.id)) return;
  busyTaskIds.add(task.id);
  setTaskDecisionBusy(actions, true);
  let updated;
  try {
    updated = (await api('/tasks/' + task.id + '/decision', 'POST', {approve})).data;
  } catch (error) {
    if (!scope.current()) return;
    if (error.status !== 409) throw error;
    await refreshTasks();
    if (scope.current()) showToast('Không còn xử lý được nhiệm vụ này. Đã kiểm tra lại danh sách.', 'danger');
    return;
  } finally {
    busyTaskIds.delete(task.id);
    const visibleActions = $('tasks').querySelector('[data-task="' + CSS.escape(task.id) + '"]');
    setTaskDecisionBusy(visibleActions, false);
  }
  if (!scope.current()) return;
  taskRows = taskRows.map(row => row.id === updated.id ? updated : row);
  renderTaskRows();
  $(updated.state === 'approved' ? 'rewardHistoryTitle' : 'taskListTitle').focus({preventScroll:true});
  showToast(updated.state === 'approved' ? 'Đã duyệt và ghi giờ thưởng.' : 'Đã từ chối nhiệm vụ.');
  await Promise.all([refreshTasks(true), updated.state === 'approved' ? refreshRewardViews() : null]);
}

$('retryTasks').onclick = () => refreshTasks();
$('taskForm').onsubmit = event => {
  event.preventDefault();
  run(async () => {
    const scope = currentParentScope();
    if (taskCreateScope?.current() || !scope.id || parentScopeState !== 'ready') return;
    taskCreateScope = scope;
    const fields = $('taskFields');
    const key = 'task/' + scope.id;
    try {
      const body = {title:$('taskTitle').value.trim(), description:$('taskDescription').value.trim(),
        reward_sec:seconds('taskMinutes'), deadline:Math.floor(new Date($('taskDeadline').value).getTime() / 1000)};
      if (!body.title) throw Error('Nhập tên nhiệm vụ.');
      if (!Number.isFinite(body.deadline)) throw Error('Nhập hạn hoàn thành hợp lệ.');
      fields.disabled = true;
      setPolicyFeedback('taskCreateStatus', 'Đang giao nhiệm vụ…');
      await api('/children/' + scope.id + '/tasks', 'POST', {...body, operation_id:operation(key, body)});
      pending.delete(key);
      if (!scope.current()) return;
      event.target.reset();
      setPolicyFeedback('taskCreateStatus', 'Đã giao nhiệm vụ.');
      await refreshTasks(true);
    } catch (error) {
      if (!scope.current()) return;
      if (error.status === 401 && await hasExpiredSession()) return location.reload();
      if (scope.current()) setPolicyFeedback('taskCreateStatus', errorText(error), 'danger');
    } finally {
      if (taskCreateScope === scope) {
        taskCreateScope = null;
        if (scope.current()) fields.disabled = false;
      }
    }
  });
};

function featureIcon(name, tone) {
  const wrapper = node('span');
  wrapper.className = 'metric-icon';
  wrapper.dataset.tone = tone;
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('class', 'icon');
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS(svg.namespaceURI, 'use');
  use.setAttribute('href', '#icon-' + name);
  svg.append(use);
  wrapper.append(svg);
  return wrapper;
}

function badge(label, tone = 'neutral') {
  const item = node('span');
  item.className = 'status-badge';
  statusText(item, label, tone);
  return item;
}

function civilDate(value) {
  return new Intl.DateTimeFormat('vi-VN', {day:'numeric', month:'numeric', timeZone:'UTC'})
    .format(new Date(value + 'T00:00:00Z'));
}

function moveDate(value, days) {
  const date = new Date(value + 'T00:00:00Z');
  date.setUTCDate(date.getUTCDate() + days);
  return date.toISOString().slice(0, 10);
}

function featureState(name, state, message = '') {
  const box = $(name + 'LoadState');
  const wasRetryFocused = box.contains(document.activeElement);
  box.hidden = state === 'ready';
  box.dataset.state = state;
  $(name + 'StatusText').textContent = message;
  const retry = box.querySelector('button');
  retry.hidden = state !== 'error';
  if (state === 'loading' && wasRetryFocused) {
    box.tabIndex = -1;
    box.focus({preventScroll:true});
  }
}

function list(container, values, describe, emptyText = empty) {
  $(container).replaceChildren(...(values.length ? values.map(row => node('li', describe(row))) : [node('li', emptyText)]));
}

function chart(container, rows, field, childMode) {
  const chartList = $(container);
  if (rows.every(row => row.used_sec === 0)) {
    const message = node('li', 'Chưa ghi nhận thời lượng trong khoảng này.');
    chartList.className = 'feature-list report-empty';
    chartList.replaceChildren(message);
    return;
  }
  const peak = Math.max(1, ...rows.map(row => row.used_sec));
  const items = rows.map(row => {
    const line = node('li');
    const label = row[field] + ' · ' + duration(row.used_sec);
    line.title = label;
    if (childMode) {
      line.append(node('span', civilDate(row[field])), progressBar(row.used_sec, peak, label),
        node('span', duration(row.used_sec)));
    } else {
      const track = node('span');
      track.className = 'report-plot-track';
      track.setAttribute('aria-hidden', 'true');
      const bar = node('span');
      bar.className = 'report-plot-bar';
      bar.style.height = (100 * row.used_sec / peak) + '%';
      track.append(bar);
      line.append(node('strong', clockDuration(row.used_sec)), track, node('span', civilDate(row[field])));
    }
    return line;
  });
  chartList.className = childMode ? 'chart' : 'report-plot';
  chartList.replaceChildren(...items);
}

function horizontalBars(container, values, measure, label, {distribution = false, icon} = {}) {
  const total = values.reduce((sum, row) => sum + row[measure], 0);
  const max = distribution ? total : Math.max(0, ...values.map(row => row[measure]));
  $(container).className = 'feature-list report-bars';
  $(container).replaceChildren(...(values.length ? values.map(row => {
    const item = node('li');
    const value = label(row[measure]);
    const description = row.name + ' · ' + value;
    item.title = description;
    const summary = node('div');
    summary.className = 'feature-line';
    summary.append(node('strong', row.name), node('span', value));
    const body = node('div');
    body.append(summary, progressBar(row[measure], max || 1, description));
    if (icon) {
      item.className = 'feature-item';
      item.append(featureIcon(icon, 'info'));
    }
    item.append(body);
    return item;
  }) : [node('li', empty)]));
}

function renderGroupDuration({day, pools}) {
  const groups = Object.entries(pools).filter(([key]) => key === 'study' || key.startsWith('group:'))
    .map(([key, row]) => ({name:key === 'study' ? 'Học tập riêng' : groupLabel(key.slice(6)), seconds:row.consumed}))
    .sort((left, right) => right.seconds - left.seconds);
  const total = groups.reduce((sum, row) => sum + row.seconds, 0);
  $('groupDurationNote').textContent = 'Ngày ' + civilDate(day) +
    ' · Tỷ lệ trên tổng thời lượng của các nhóm có hạn mức.';
  horizontalBars('groupDuration', groups, 'seconds',
    seconds => clockDuration(seconds) + (total ? ' · ' + Math.round(100 * seconds / total) + '%' : ''),
    {distribution:true});
}

function renderReportPeriodAndCharts(data, childMode) {
  const appBlocks = data.days.reduce((sum, row) => sum + row.blocked_apps, 0);
  const domainBlocks = data.days.reduce((sum, row) => sum + row.blocked_domains, 0);
  chart('dailyChart', data.days, 'day', childMode);
  chart('weeklyChart', data.weeks, 'week', childMode);
  if (childMode) {
    $('weekBlockCounts').textContent = 'Trong tuần đã chọn · ' + appBlocks +
      ' lượt chặn ứng dụng · ' + domainBlocks + ' lượt chặn website';
  } else {
    renderStats('reportPeriodMetrics', [
      ['Thời lượng trong tuần', clockDuration(data.days.reduce((sum, row) => sum + row.used_sec, 0))],
      ['Lượt chặn ứng dụng', appBlocks], ['Lượt chặn website', domainBlocks],
    ]);
  }
}

function renderReport(data, childMode, childId) {
  const day = data.today;
  const period = civilDate(data.days[0].day) + ' – ' + civilDate(data.days.at(-1).day);
  $('reportZone').textContent = childMode ? 'Tuần ' + period + ' · ' + data.timezone +
    (data.pause_until ? ' · Đang tạm dừng giới hạn' : '') : period + ' · ' + data.timezone;
  $('week').value = data.week;
  const oldest = moveDate(day.day, -90);
  $('week').min = moveDate(oldest, -((new Date(oldest + 'T00:00:00Z').getUTCDay() + 6) % 7));
  $('week').max = data.today.day;
  renderReportPeriodAndCharts(data, childMode);
  $('appRankingTitle').textContent = childMode ? 'Ứng dụng em dùng nhiều hôm nay' : 'Top 10 ứng dụng trong tuần';
  const queries = value => value.toLocaleString('vi-VN') + ' lượt';
  $('recentBlocks').replaceChildren(...(data.recent_blocks.length ? data.recent_blocks.map(row => {
    const app = row.type === 'blocked_app';
    const item = node('li');
    item.className = 'feature-item';
    const details = node('div');
    details.append(node('strong', row.subject), node('small', (app ? 'Ứng dụng' : 'Website') + ' · ' +
      timestampLabel(row.ts, data.timezone)));
    item.append(featureIcon(app ? 'monitor' : 'globe', 'danger'), details);
    return item;
  }) : [node('li', 'Hôm nay chưa ghi nhận lượt chặn.')]));
  if (childMode) {
    renderTimeRing('childReportRing', 'childReportRemaining', day.remaining_sec,
      day.quota_sec === null ? null : day.quota_sec + day.reward_sec);
    renderStats('reportNumbers', [['Đã dùng hôm nay', childDuration(day.used_sec)],
      ['Giờ thưởng', childDuration(day.reward_sec)], ['Lượt chặn hôm nay', day.blocked_apps + day.blocked_domains]]);
    horizontalBars('appRanking', data.today_apps, 'seconds', childDuration, {icon:'monitor'});
  } else {
    csvReport = {childId, week:data.week};
    $('downloadCsv').href = '/api/v1/reports/' + childId + '/weekly.csv?week=' + data.week;
    $('downloadCsv').hidden = false;
    horizontalBars('appRanking', data.top_apps, 'seconds', clockDuration, {icon:'monitor'});
  }
  $('domainRankingTitle').textContent = childMode ? 'Tên miền máy đã hỏi địa chỉ trong tuần' : 'Top 10 tên miền trong tuần';
  horizontalBars('domainRanking', data.top_domains, 'queries', queries, {icon:'globe'});
  const totalQueries = data.today_categories.reduce((total, row) => total + row.queries, 0);
  horizontalBars('webCategories', data.today_categories, 'queries',
    value => queries(value) + (totalQueries ? ' · ' + Math.round(value * 100 / totalQueries) + '%' : ''),
    {distribution:true});
}

// A click is handled with fetch() instead of following the link: an expired session or a server error is reported on the page,
// not saved to disk as a broken file.
let csvReport = null;
async function downloadWeeklyCsv() {
  if (!csvReport) return;
  const {childId, week} = csvReport;
  $('downloadCsvLabel').textContent = 'Đang tải…';
  try {
    const response = await fetch('/api/v1/reports/' + childId + '/weekly.csv?week=' + encodeURIComponent(week));
    if (!response.ok) {
      const detail = await response.json().catch(() => null);
      const error = Error(detail?.message_vi || 'Chưa tải được tệp CSV. Hãy thử lại.');
      error.status = response.status;
      throw error;
    }
    const link = node('a');
    link.href = URL.createObjectURL(await response.blob());
    link.download = 'openguard-' + week + '.csv';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 60000);
    showToast('Đã tải báo cáo tuần bắt đầu ' + civilDate(week) + '.', 'success');
  } finally {
    $('downloadCsvLabel').textContent = 'Tải báo cáo tuần (CSV)';
  }
}
$('downloadCsv').onclick = event => {
  event.preventDefault();
  void busyControl($('downloadCsv'), downloadWeeklyCsv);
};

async function loadReport(week, currentReport, {silent = false} = {}) {
  const id = childScope || $('child').value;
  if (!id) return;
  const sequence = ++reportSequence;
  const version = scopeVersion;
  const path = '/reports/' + id;
  const isCurrent = () => version === scopeVersion && sequence === reportSequence && id === (childScope || $('child').value);
  if (!silent || $('reportData').hidden) {
    $('reportData').hidden = true;
    $('downloadCsv').hidden = true;
    csvReport = null;
    $('downloadCsv').removeAttribute('href');
    $('reportZone').textContent = '';
    featureState('report', 'loading', 'Đang tải báo cáo…');
  }
  try {
    const {data} = await (currentReport || api(path + (week ? '?week=' + encodeURIComponent(week) : '')));
    if (!isCurrent()) return;
    let recentDays;
    if (!childScope && data.days.some(row => row.day === data.today.day)) {
      recentDays = data.days.filter(row => row.day <= data.today.day);
      if (recentDays.length < 7) {
        const previous = await api(path + '?week=' + moveDate(data.week, -1));
        if (!isCurrent()) return;
        recentDays = previous.data.days.concat(recentDays).slice(-7);
      }
    }
    if (!childScope) {
      parentReportData = structuredClone(data);
      if (recentDays) parentRecentDays = recentDays.map(row => ({...row}));
      lastLiveDay = data.today.day;
      lastLiveDevicesKey = JSON.stringify({devices: data.devices, version: data.policy_version});
    }
    renderReport(data, !!childScope, id);
    if (!childScope) renderOverview(data, recentDays || parentRecentDays);
    $('reportData').hidden = false;
    featureState('report', 'ready');
  } catch (error) {
    if (!isCurrent()) return;
    if (error.status === 401 && await hasExpiredSession()) return location.reload();
    if (isCurrent() && (!silent || $('reportData').hidden)) {
      featureState('report', 'error', 'Chưa tải được báo cáo. ' + errorText(error));
    }
  }
}

function renderQuotaData(data, {updateOfflineDay = true} = {}) {
  renderQuotaPools(data.pools);
  renderGroupDuration(data);
  const table = node('table');
  const headers = table.createTHead().insertRow();
  for (const title of ['Ngân sách', 'Hạn mức', 'Thưởng', 'Đã dùng', 'Giữ chỗ', 'Còn có thể cấp']) {
    const heading = node('th', title);
    heading.scope = 'col';
    headers.append(heading);
  }
  const body = table.createTBody();
  for (const [pool, row] of Object.entries(data.pools)) {
    const line = body.insertRow();
    const name = pool === 'common' ? 'Hạn mức chung' : pool === 'study' ? 'Học tập riêng' : groupLabel(pool.slice(6));
    const heading = node('th', name);
    heading.scope = 'row';
    line.append(heading);
    for (const key of ['base', 'reward', 'consumed', 'reserved', 'available']) {
      line.append(node('td', duration(row[key])));
    }
  }
  $('balances').replaceChildren(table);
  const nextPause = data.pause_until || 0;
  if (updateOfflineDay || lastLivePauseUntil === null || lastLivePauseUntil !== nextPause) {
    renderPause(nextPause, Boolean(lastLivePauseUntil && !nextPause));
  }
  lastLivePauseUntil = nextPause;
  $('reservations').textContent = data.reservations.map(row =>
    row.device_id.slice(0, 8) + ' · ' + row.mode + (row.expired_unsettled ? ' · hết hạn, chờ đối soát' : '')).join(' | ');
  if (updateOfflineDay || !$('offlineDay').value || (lastLiveDay && $('offlineDay').value === lastLiveDay)) {
    $('offlineDay').value = data.day;
  }
}

function applyLiveSnapshot(live) {
  if (sessionRole !== 'parent' || parentScopeState !== 'ready' || !policy) return;
  const dayChanged = Boolean(lastLiveDay && live.today.day !== lastLiveDay);
  if (parentRecentDays) {
    const index = parentRecentDays.findIndex(row => row.day === live.today.day);
    if (index >= 0) parentRecentDays[index] = {...parentRecentDays[index], ...live.today};
  }
  renderOverview(live, parentRecentDays);
  if (live.pools) renderQuotaData(live, {updateOfflineDay: false});

  const devicesKey = JSON.stringify({devices: live.devices, version: live.policy_version});
  if (devicesKey !== lastLiveDevicesKey) {
    lastLiveDevicesKey = devicesKey;
    const presence = new Map(live.devices.map(device => [device.id, device]));
    const knownIds = new Set(deviceRows.map(device => device.id));
    const listChanged = live.devices.some(device => !knownIds.has(device.id)) ||
      deviceRows.some(device => {
        const next = presence.get(device.id);
        return !next || next.status !== device.status;
      });
    if (deviceDataLoaded && !listChanged) {
      deviceRows = deviceRows.map(device => ({
        ...device,
        ...presence.get(device.id),
        applied_version: presence.get(device.id)?.applied_version ?? device.current_policy_version,
      }));
      if (!$('deviceStatus').contains(document.activeElement)) {
        const scope = currentParentScope();
        const cards = deviceRows.map(device => deviceCard(device, live.policy_version, live.timezone, scope));
        $('deviceStatus').replaceChildren(...(cards.length ? cards : [node('p', 'Chưa ghép đôi thiết bị cho hồ sơ này.')]));
      }
      renderDeviceLinks();
    } else if (deviceDataLoaded) {
      void loadDevices(Promise.resolve({data: live}));
    }
  }

  if (parentReportData && parentReportData.days.some(row => row.day === live.today.day)) {
    parentReportData.today = live.today;
    parentReportData.pause_until = live.pause_until;
    parentReportData.policy_version = live.policy_version;
    parentReportData.days = parentReportData.days.map(row => row.day === live.today.day ? live.today : row);
    if (parentReportData.weeks.length && parentReportData.weeks.at(-1).week === parentReportData.week) {
      parentReportData.weeks.at(-1).used_sec = parentReportData.days.reduce((sum, row) => sum + row.used_sec, 0);
    }
    renderReportPeriodAndCharts(parentReportData, false);
  }

  if (live.task_counts) {
    const counts = JSON.stringify(live.task_counts);
    if (counts !== lastTaskCounts) void refreshTasks(true);
    lastTaskCounts = counts;
  }
  if (dayChanged) {
    lastLiveDay = live.today.day;
    void Promise.all([loadReport($('week').value, undefined, {silent: true}), refreshRequests({silent: true})]);
  } else {
    lastLiveDay = live.today.day;
    if (typeof live.pending_requests === 'number') {
      if (lastLivePendingCount !== null && live.pending_requests !== lastLivePendingCount) {
        void refreshRequests({silent: true});
      }
    }
  }
}

function closeLiveStream() {
  clearTimeout(liveReconnectTimer);
  liveReconnectTimer = null;
  if (liveSource) {
    liveSource.close();
    liveSource = null;
  }
  liveChildId = null;
}

function startLiveStream() {
  if (sessionRole !== 'parent' || parentScopeState !== 'ready' || document.hidden || !navigator.onLine) return;
  const id = $('child').value;
  if (!id) return;
  if (liveSource && liveChildId === id && liveScopeVersion === scopeVersion &&
      liveSource.readyState !== EventSource.CLOSED) {
    return;
  }
  closeLiveStream();
  const version = scopeVersion;
  const source = new EventSource('/api/v1/reports/' + encodeURIComponent(id) + '/stream');
  liveSource = source;
  liveChildId = id;
  liveScopeVersion = version;
  source.addEventListener('snapshot', event => {
    if (source !== liveSource || sessionRole !== 'parent' || parentScopeState !== 'ready' ||
        id !== $('child').value || version !== scopeVersion) return;
    liveReconnectDelay = 1000;
    if (connectionState !== 'connected') updateConnection('connected');
    try {
      applyLiveSnapshot(JSON.parse(event.data));
    } catch {
    }
  });
  source.addEventListener('unauthorized', async () => {
    if (source !== liveSource) return;
    closeLiveStream();
    if (await hasExpiredSession()) location.reload();
  });
  source.addEventListener('close', () => {
    if (source !== liveSource) return;
    closeLiveStream();
  });
  source.onerror = async () => {
    if (source !== liveSource) return;
    if (!navigator.onLine) {
      closeLiveStream();
      return;
    }
    if (source.readyState === EventSource.CLOSED) {
      closeLiveStream();
      if (await hasExpiredSession()) {
        location.reload();
        return;
      }
      if (sessionRole === 'parent' && parentScopeState === 'ready' && !document.hidden &&
          id === $('child').value && version === scopeVersion) {
        const delay = liveReconnectDelay;
        liveReconnectDelay = Math.min(15000, liveReconnectDelay * 2);
        liveReconnectTimer = setTimeout(startLiveStream, delay);
      }
    }
  };
}

function slotClock(slot) {
  return String(Math.floor(slot / 2)).padStart(2, '0') + (slot % 2 ? ':30' : ':00');
}

function schedulePeriods(day) {
  const periods = [];
  let start = null;
  for (let slot = 0; slot <= day.length; slot++) {
    if (day[slot] && start === null) start = slot;
    if (!day[slot] && start !== null) {
      periods.push(slotClock(start) + '–' + slotClock(slot));
      start = null;
    }
  }
  return periods;
}

function renderChildRules(payload) {
  $('childRulesStatus').textContent = '';
  renderStats('childRuleQuota', [
    ['Ngày thường', childDuration(payload.quota.weekday_sec)],
    ['Cuối tuần', childDuration(payload.quota.weekend_sec)],
  ]);
  $('childRules').replaceChildren(...payload.schedule.days.map((day, index) => {
    const item = node('li');
    const periods = schedulePeriods(day);
    item.append(node('strong', days[index]), node('p', periods.join(', ') || 'Ngày nghỉ dùng máy'));
    if (index >= 5) item.dataset.weekend = 'true';
    return item;
  }));
  $('childRuleCalendar').hidden = false;
  const blocked = payload.domain_rules.filter(rule => rule.action === 'block');
  $('childWebRules').hidden = blocked.length === 0;
  $('childBlockedSites').replaceChildren(...blocked.map(rule => {
    const item = node('li');
    item.className = 'feature-item';
    const details = node('div');
    details.append(node('strong', rule.domain));
    if (rule.include_subdomains) details.append(node('small', 'Áp dụng cả tên miền con.'));
    if (rule.reason) details.append(node('p', rule.reason));
    item.append(featureIcon('globe', 'warning'), details);
    return item;
  }));
}

const auditActions = {
  'policy.updated':'Thay đổi quy tắc', 'policy.applied':'Áp dụng quy tắc',
  'child.created':'Tạo hồ sơ', 'child.updated':'Sửa hồ sơ',
  'enrollment.created':'Tạo mã ghép đôi và ghi nhận đồng ý của phụ huynh',
  'device.enrolled':'Ghép đôi thiết bị', 'device.revoked':'Thu hồi thiết bị',
  'device.uninstall_authorized':'Cho phép gỡ cài đặt', 'agent.command_created':'Gửi lệnh',
  'agent.command_result':'Phản hồi lệnh', 'agent.request_created':'Gửi yêu cầu',
  'agent.request_reviewed':'Phản hồi yêu cầu', 'agent.clock_tamper':'Cảnh báo chỉnh đồng hồ',
  'agent.elapsed_gap':'Thiết bị mất mốc thời gian', 'quota.pause':'Tạm nghỉ 2 giờ',
  'quota.pause_cancelled':'Hủy tạm nghỉ', 'quota.offline_reserved':'Giữ thời gian dùng khi mất mạng',
  'quota.task_created':'Giao nhiệm vụ', 'quota.task_approved':'Duyệt nhiệm vụ và thưởng giờ',
  'quota.task_rejected':'Chưa duyệt nhiệm vụ',
};
let auditCursor = null;
let auditRead = 0;
let childAuditRead = 0;
let childAuditCursor = null;
let childProfileName = '';

function auditValues(action, data) {
  if (!data) return [];
  if (action.startsWith('policy.')) {
    const values = Number.isInteger(data.version) ? ['Phiên bản ' + data.version] : [];
    const filter = data.filters;
    if (!filter) return values;
    if (filter.quota) values.push('Ngày thường · ' + duration(filter.quota.weekday_sec),
      'Cuối tuần · ' + duration(filter.quota.weekend_sec));
    if (filter.schedule?.days) values.push(...filter.schedule.days.map((day, i) =>
      days[i] + ' · ' + (schedulePeriods(day).join(', ') || 'Nghỉ dùng máy')));
    if (filter.safesearch) values.push('SafeSearch · ' + (filter.safesearch.enabled ? 'Bật' : 'Tắt'));
    if (filter.access) {
      const presetLabel = presetChoices.find(([key]) => key === filter.access.preset)?.[1];
      if (presetLabel) values.push('Mức kiểm soát · ' + presetLabel);
      values.push('Lọc theo danh mục · ' + (filter.access.category_filter_enabled ? 'Bật' : 'Tắt'));
      if (filter.access.study) {
        const window = filter.access.study;
        values.push('Học tập dùng hạn mức riêng · ' + (window === 'shared_schedule' ? 'Theo lịch dùng máy' :
          slotClock(window.start_slot) + '–' + slotClock(window.end_slot)));
      }
      for (const [key, window] of Object.entries(filter.access.category_windows || {})) {
        const name = categoryOptions.find(([category]) => category === key)[1];
        values.push(name + ' · ' + slotClock(window.start_slot) + '–' + slotClock(window.end_slot));
      }
    }
    if (Array.isArray(filter.group_budgets)) values.push(...filter.group_budgets.map(group =>
      groupLabel(group.group_id) + ' · ' + duration(group.daily_limit_sec)));
    if (Array.isArray(filter.application_rules)) {
      values.push('Quy tắc ứng dụng · ' + filter.application_rules.length,
        ...filter.application_rules.filter(rule => /^[\p{L}\p{N} ._()-]+\.exe$/iu.test(rule.name))
          .map(rule => actionName(rule.action) + ' · ' + rule.name));
    }
    if (Array.isArray(filter.domain_rules)) {
      values.push('Quy tắc website · ' + filter.domain_rules.length,
        ...filter.domain_rules.filter(rule => /^[a-z0-9.-]+\.[a-z][a-z0-9-]*$/i.test(rule.domain))
          .map(rule => (rule.action === 'category' ? webCategories.find(([key]) => key === rule.category)[1] :
            actionName(rule.action)) + ' · ' + rule.domain + (rule.include_subdomains ? ' và tên miền con' : '')));
    }
    return values;
  }
  if (action.startsWith('child.')) {
    return ['Biệt danh · ' + data.nickname, 'Nhóm tuổi · ' + data.age_band, 'Múi giờ · ' + data.timezone];
  }
  if (action === 'device.revoked' || action === 'device.uninstall_authorized') {
    return data.status === 'active' ? ['Đang ghép đôi'] : data.status === 'revoked' ? ['Đã thu hồi'] : [];
  }
  if (action === 'enrollment.created' || action === 'device.enrolled') {
    return data.consent_version ? ['Đã ghi nhận xác nhận của phụ huynh'] : [];
  }
  const label = action === 'agent.command_created' ? remoteActions[data.kind]?.title :
    action === 'agent.command_result' ? commandStates[data.result]?.[0] :
    action === 'agent.request_created' ? requestKinds[data.kind]?.[0] :
    action === 'agent.request_reviewed' ? requestStatus[data.status] : null;
  return label ? [label] : [];
}

function auditEntry(row, childMode) {
  const box = node('details');
  box.className = 'management-card';
  const when = new Date(row.timestamp).toLocaleString('vi-VN', {timeZone:childMode ? childTimeZone : policy.timezone});
  const actorDevice = !childMode && deviceRows.find(device => device.id === row.actor);
  const actor = row.actor === currentActor.user_id ? (childMode ? 'Bố mẹ' : 'Phụ huynh') :
    childMode ? 'Thiết bị của em' : actorDevice ? deviceLabel(actorDevice) :
    row.action === 'agent.request_created' ? 'Người gửi yêu cầu' : 'Agent';
  const summary = node('summary');
  const stamp = node('time', when);
  stamp.dateTime = row.timestamp;
  const heading = node('span');
  heading.className = 'audit-entry-heading';
  heading.append(node('strong', auditActions[row.action]), ' ', stamp);
  if (childMode) summary.append(featureIcon(row.action.startsWith('policy.') ? 'shield-check' : 'messages-square', 'info'));
  summary.append(heading);
  box.dataset.action = row.action;
  box.append(summary,
    node('p', 'Người thực hiện · ' + actor + ' · Hồ sơ · ' + (childMode ? childProfileName : selectedProfileName())));
  const columns = node('div');
  columns.className = 'audit-values';
  let before = auditValues(row.action, row.old);
  let after = auditValues(row.action, row.new);
  if (childMode && row.action === 'policy.updated') {
    const beforeSet = new Set(before);
    const afterSet = new Set(after);
    before = before.filter(value => !afterSet.has(value));
    after = after.filter(value => !beforeSet.has(value));
  }
  for (const [label, values] of [[childMode ? 'Trước khi đổi' : 'Giá trị cũ', before],
    [childMode ? 'Sau khi đổi' : 'Giá trị mới', after]]) {
    const column = node('div');
    column.append(node('strong', label));
    if (values.length) {
      const items = node('ul');
      items.append(...values.map(value => node('li', value)));
      column.append(items);
    } else column.append(node('p', childMode ? 'Không có mục cần xem.' : 'Chưa có giá trị ghi nhận.'));
    columns.append(column);
  }
  box.append(columns);
  return box;
}

async function showAudit(id, childMode, cursor) {
  const version = scopeVersion;
  const sequence = childMode ? ++childAuditRead : ++auditRead;
  const current = () => version === scopeVersion && id === (childMode ? childScope : $('child').value) &&
    sequence === (childMode ? childAuditRead : auditRead);
  const box = $(childMode ? 'childAudit' : 'auditLog');
  const path = '/audit?child_id=' + id + (cursor ? '&cursor=' + encodeURIComponent(cursor) : '');
  $(childMode ? 'childAuditStatus' : 'auditStatus').textContent = 'Đang tải nhật ký…';
  try {
    const {data} = await api(path);
    if (!current()) return;
    const rows = data.items.filter(row => Object.prototype.hasOwnProperty.call(auditActions, row.action));
    if (!cursor) box.replaceChildren();
    box.append(...rows.map(row => auditEntry(row, childMode)));
    if (!box.childElementCount && !data.next_cursor) {
      box.append(node('p', childMode ? 'Chưa có thay đổi nào để xem.' : empty));
    }
    if (childMode) {
      childAuditCursor = data.next_cursor;
      $('childMoreAudit').hidden = !childAuditCursor;
      $('childAuditStatus').textContent = '';
      return;
    }
    auditCursor = data.next_cursor;
    $('moreAudit').hidden = !auditCursor;
    $('auditStatus').textContent = '';
    const consent = rows.find(row => row.action === 'enrollment.created' && row.new?.consent_version);
    if (consent && (!cursor || !$('profileConsent').dataset.recorded)) {
      $('profileConsent').dataset.recorded = 'true';
      $('profileConsent').textContent = 'Phụ huynh đã xác nhận ghép đôi vào ' +
        new Date(consent.timestamp).toLocaleString('vi-VN', {timeZone:policy.timezone}) +
        '. Hồ sơ hiện chỉ có xác nhận từ phụ huynh.';
    } else if (!cursor && !consent) {
      const status = $('profileConsent');
      delete status.dataset.recorded;
      status.textContent = 'Chưa thấy xác nhận ghép đôi trong phần nhật ký đã tải.';
    }
  } catch (error) {
    if (!current()) return;
    if (childMode) {
      if (error.status === 401) throw error;
      $('childAuditStatus').textContent = 'Chưa tải được nhật ký của em. Em có thể bấm Cập nhật số liệu để thử lại.';
    } else {
      $('auditStatus').textContent = 'Chưa tải được nhật ký. ' + errorText(error);
      if (!cursor && !$('profileConsent').dataset.recorded) {
        $('profileConsent').textContent = 'Chưa kiểm tra được xác nhận ghép đôi.';
      }
      if (error.status === 401 && await hasExpiredSession()) location.reload();
    }
  }
}

$('refreshAudit').onclick = () => busyControl($('refreshAudit'), () => showAudit($('child').value, false));
$('moreAudit').onclick = () => busyControl($('moreAudit'), () => showAudit($('child').value, false, auditCursor));

let childTimeZone = 'Asia/Ho_Chi_Minh';
let childRead = 0;
let childRequestRead = 0;
let childRequests = [];

const childDuration = value => value == null ? 'Không giới hạn' : compactDuration(value)
  .replace(' g', ' giờ').replace(' p', ' phút').replace(' s', ' giây');

function childSchedule(payload, today, now) {
  const local = Object.fromEntries(new Intl.DateTimeFormat('en-CA', {
    timeZone:payload.timezone, year:'numeric', month:'2-digit', day:'2-digit',
    hour:'2-digit', minute:'2-digit', hourCycle:'h23',
  }).formatToParts(now).map(part => [part.type, part.value]));
  const index = (new Date(today + 'T00:00:00Z').getUTCDay() + 6) % 7;
  const slots = payload.schedule.days[index];
  const periods = schedulePeriods(slots).join(', ') || 'Hôm nay không có khung giờ';
  if (today !== `${local.year}-${local.month}-${local.day}`) return {periods, open:null};
  const current = Number(local.hour) * 2 + Math.floor(Number(local.minute) / 30);
  const next = slots.findIndex((enabled, slot) => enabled && slot > current);
  let opening = next > -1 ? slotClock(next) : null;
  for (let offset = 1; opening === null && offset <= 7; offset++) {
    const day = (index + offset) % 7;
    const first = payload.schedule.days[day].indexOf(true);
    if (first > -1) opening = slotClock(first) + (offset === 1 ? ' ngày mai' : ' vào ' + days[day]);
  }
  return {periods, open:slots[current], next:opening};
}

function childGroupRemaining(pool) {
  return pool?.base == null ? null : Math.max(0, pool.base + pool.reward - pool.consumed);
}

function childTimeBadge(remaining, hours, paused, threshold) {
  if (paused) return ['Đang tạm nghỉ giới hạn', 'info', 'Bố mẹ đang tạm dừng giới hạn thời gian.'];
  if (hours.open === null) return ['Chưa cập nhật', 'neutral', 'Em có thể kiểm tra giờ mới nhất ở khay OpenGuard Kids.'];
  if (!hours.open) return hours.next ? ['Chưa đến giờ', 'warning', 'Bố mẹ cho dùng tiếp từ ' + hours.next + '.'] :
    ['Ngoài lịch', 'warning', 'Bố mẹ chưa đặt thêm khung giờ nào cho hôm nay.'];
  if (remaining === 0) return ['Đã hết giờ', 'warning', 'Đã dùng hết thời gian bố mẹ đặt theo số liệu đã đồng bộ.'];
  if (remaining != null && remaining <= threshold) return ['Sắp hết giờ', 'warning', 'Em hãy lưu việc đang làm nhé.'];
  return ['Trong khung giờ', 'success', 'Bây giờ nằm trong giờ bố mẹ cho dùng.'];
}

function renderChildApps(payload, pools, today, hours, now, paused, threshold) {
  const exceptions = new Set(payload.permanent_exceptions.filter(rule => rule.kind === 'application').map(rule => rule.subject));
  const byName = new Map();
  for (const rule of payload.application_rules) {
    if (exceptions.has(rule.name)) continue;
    if (!byName.has(rule.name)) byName.set(rule.name, []);
    byName.get(rule.name).push(rule);
  }
  const rows = [];
  const study = payload.access?.study;
  const studyHours = study && study !== 'shared_schedule' ? childSchedule({
    ...payload, schedule:{days:payload.schedule.days.map(day =>
      day.map((allowed, slot) => allowed && slot >= study.start_slot && slot < study.end_slot))},
  }, today.day, now) : hours;
  const preset = payload.access?.preset;
  const weekday = new Date(today.day + 'T00:00:00Z').getUTCDay();
  const gamesClosed = !paused && (preset === 'strict' || (preset === 'balanced' && weekday >= 1 && weekday <= 5));
  const gameStatus = ['Bị chặn', 'danger', preset === 'strict' ? 'Bố mẹ đang chặn trò chơi.' : 'Bố mẹ cho chơi vào cuối tuần.'];
  function addRow(name, icon, status, budget, ruleReason, availability = hours) {
    const [label, tone, explanation] = status;
    const row = node('li');
    const copy = node('div');
    const time = [budget.remaining === null ? 'Không giới hạn thời lượng' :
      'Còn ' + clockDuration(budget.remaining, true) + ' theo ' + budget.scope, 'Theo lịch · ' + availability.periods];
    if (label === 'Bị chặn') time[0] = 'Không có thời gian được phép';
    const meta = node('p', time.join(' · '));
    meta.className = 'hint';
    copy.append(node('h3', name), meta, node('p', [explanation, ruleReason].filter(Boolean).join(' ')));
    row.append(featureIcon(icon, tone), copy, badge(label, tone));
    rows.push(row);
  }
  const commonBudget = {remaining:today.remaining_sec, scope:'hạn mức dùng máy chung'};
  function balance(group) {
    const groupLeft = childGroupRemaining(pools['group:' + group]);
    if (groupLeft === null || (commonBudget.remaining !== null && commonBudget.remaining <= groupLeft)) return commonBudget;
    return {remaining:groupLeft, scope:'hạn mức nhóm'};
  }
  const groups = new Set(payload.group_budgets.map(row => row.group_id));
  if (preset === 'strict' || preset === 'balanced') groups.add('games');
  for (const group of groups) {
    if (group === 'education' && study) {
      const remaining = childGroupRemaining(pools.study);
      addRow('Ứng dụng học tập được duyệt', 'blocks', childTimeBadge(remaining, studyHours, paused, threshold),
        {remaining, scope:'hạn mức học tập riêng'}, 'Dùng cùng hạn mức với website học tập được tiện ích xác nhận.', studyHours);
      continue;
    }
    const budget = balance(group);
    const status = group === 'games' && gamesClosed ? gameStatus : childTimeBadge(budget.remaining, hours, paused, threshold);
    addRow('Nhóm ứng dụng ' + groupLabel(group), group === 'games' ? 'gamepad' : 'blocks', status, budget,
      'Từng ứng dụng vẫn theo quy tắc riêng.');
  }
  for (const [name, rules] of byName) {
    const named = rules.filter(rule => !rule.sha256);
    const rule = named.find(rule => rule.action === 'block') || named[0] || rules[0];
    const group = study && rule.group_id === 'education' ? null : rule.group_id;
    const budget = balance(group);
    const conditional = rules.some(item => item.sha256);
    const status = conditional ? ['Tùy phiên bản', 'info', 'Bố mẹ đặt quy tắc theo phiên bản ứng dụng. Hãy xem thông báo trên máy.'] :
      rule.action === 'block' ? ['Bị chặn', 'danger', 'Bố mẹ đã đặt quy tắc chặn ứng dụng này.'] :
      childTimeBadge(budget.remaining, hours, paused, threshold);
    if (!conditional && rule.action === 'allow' && !group && payload.group_budgets.length &&
        !paused && hours.open && budget.remaining !== 0) {
      status.splice(0, 3, 'Theo lịch', 'info', 'Máy sẽ kiểm tra ứng dụng có thuộc nhóm giới hạn riêng hay không.');
    }
    addRow(name, group === 'games' ? 'gamepad' : 'monitor', status, budget, conditional ? null : rule.reason);
  }
  if ((!rows.length || (!byName.size && !payload.group_budgets.length)) && payload.f2?.default_app_action !== 'block') {
    addRow('Ứng dụng theo quy tắc chung', 'monitor', childTimeBadge(today.remaining_sec, hours, paused, threshold),
      commonBudget, null);
  }
  $('childApps').replaceChildren(...rows);
  $('childAppNote').textContent = 'Phần này áp dụng cho các ứng dụng trên máy. ' +
    (payload.f2?.default_app_action === 'block' ? 'Ứng dụng chưa được bố mẹ cho phép sẽ bị chặn theo quy tắc mặc định.' :
      'Ứng dụng chưa có quy tắc riêng vẫn theo lịch và thời gian dùng máy chung.');
}

function renderChildOverview(data, payload, quota, now) {
  const today = data.today;
  $('childDate').dateTime = today.day;
  $('childDate').textContent = new Intl.DateTimeFormat('vi-VN', {dateStyle:'full', timeZone:'UTC'})
    .format(new Date(today.day + 'T00:00:00Z'));
  const total = today.quota_sec === null ? null : today.quota_sec + today.reward_sec;
  const fraction = total > 0 ? Math.min(1, today.common_used_sec / total) : total === 0 ? 1 : 0;
  $('childRing').style.setProperty('--used', fraction * 100 + '%');
  $('childRemaining').textContent = clockDuration(today.remaining_sec, true);
  const matching = data.policy_version === payload.version && quota?.day === today.day && data.timezone === payload.timezone;
  renderStats('childStats', [['Đã dùng', childDuration(today.used_sec)], ['Tổng thời gian', childDuration(total)],
    ...(data.separate_study ? [['Học tập riêng đã dùng', childDuration(today.study_used_sec)]] : []),
    ['Đặt lại hạn mức', total === null ? 'Theo lịch dùng máy' : clockLabel(data.day_reset_at, data.timezone) + ' ngày mai']]);
  $('childStudyNote').hidden = !data.separate_study;
  $('childQuotaNote').textContent = today.reward_sec ? 'Hôm nay em có thêm ' + childDuration(today.reward_sec) + ' được thưởng.' : '';
  const paused = data.pause_until > now.getTime() / 1000;
  const hours = childSchedule(payload, today.day, now);
  const threshold = Math.max(0, ...payload.warnings.thresholds_sec);
  $('childSchedule').textContent = matching ? 'Lịch hôm nay · ' + hours.periods + (paused ? ' · Bố mẹ đang tạm dừng giới hạn.' : '') :
    'Đang chờ lịch và thời gian cùng cập nhật.';
  if (navigator.onLine && data.policy_version === payload.version) {
    renderCategoryStatuses('childCategories', data);
    $('childCategoryNote').textContent = data.separate_study ?
      'Tab web học tập đang được xem dùng giờ học riêng khi có tiện ích xác nhận. Các tab khác dùng hạn mức chung.' :
      'Khi mở website, quy tắc từng trang, lịch và hạn mức dùng máy vẫn áp dụng.';
  } else {
    clearChildCategories();
  }
  if (matching && navigator.onLine) renderChildApps(payload, quota.pools, today, hours, now, paused, threshold);
  else {
    $('childApps').replaceChildren();
    $('childAppNote').textContent = 'Chưa kiểm tra được khung giờ và quy tắc ứng dụng mới nhất.';
  }
  const notices = [];
  if (matching && !paused && hours.open === false) {
    notices.push(['warning', 'Ngoài giờ dùng máy theo lịch bố mẹ đặt. ' + (hours.next ? 'Em có thể dùng tiếp từ ' + hours.next + '.' : 'Em có thể xem lịch các ngày khác ở phần Quy tắc.')]);
  } else if (matching && !paused && hours.open && today.remaining_sec === 0) {
    notices.push(['warning', 'Đã hết hạn mức dùng máy chung. ' + (data.separate_study ?
      'Em có thể tiếp tục học nếu còn giờ học riêng hoặc xin thêm giờ dùng máy.' : 'Em có thể xin thêm giờ.')]);
  } else if (matching && !paused && hours.open && today.remaining_sec !== null && today.remaining_sec <= threshold) {
    notices.push(['warning', 'Còn ' + childDuration(today.remaining_sec) + ' theo hạn mức bố mẹ đặt. Em hãy lưu việc đang làm.']);
  }
  for (const [kind, label] of [['blocked_app', 'Ứng dụng'], ['blocked_domain', 'Website']]) {
    const blocked = data.recent_blocks.find(row => row.type === kind);
    if (blocked) notices.push(['info', label + ' ' + blocked.subject + ' đã bị chặn lúc ' +
      timestampLabel(blocked.ts, data.timezone) + '. Xem thông báo ở khay OpenGuard Kids để biết vì sao và ai đặt quy tắc.']);
  }
  notices.push(['info', 'Cho mắt nghỉ nhé! Sau 20 phút dùng máy, hãy nhìn một vật xa khoảng 6 mét trong 20 giây.']);
  const noticeList = $('childNotices');
  if (noticeList.dataset.messages !== JSON.stringify(notices)) {
    noticeList.dataset.messages = JSON.stringify(notices);
    noticeList.replaceChildren(...notices.map(([tone, label]) => {
      const item = node('li', label);
      item.dataset.tone = tone;
      return item;
    }));
  }
  $('childNoticePanel').hidden = !navigator.onLine;
}

function renderChildRequests(rows) {
  if ($('childHistory').childElementCount && JSON.stringify(rows) === JSON.stringify(childRequests)) return;
  childRequests = rows;
  const items = rows.map(row => {
    const item = node('li');
    const {card, body} = activityCard(requestTitle(row) + (row.domain ? ' · ' + row.domain : ''),
      requestKinds[row.kind]?.[1] || 'messages-square', row.status, requestState(row));
    const when = timestampLabel(row.created_at, childTimeZone);
    body.append(node('small', when));
    if (row.feedback) {
      const reply = node('div');
      reply.className = 'child-reply';
      reply.append(node('strong', 'Ba mẹ nhắn em'), node('p', row.feedback));
      body.append(reply);
    }
    item.append(card);
    return item;
  });
  $('childHistory').replaceChildren(...(items.length ? items : [node('li', 'Em chưa gửi yêu cầu nào.')]));
  const changed = rows.filter(row => childRequestState.get(row.id) === 'pending' && row.status !== 'pending');
  if (changed.length) {
    const messages = changed.map(row => {
      const text = row.status === 'approved' && row.kind === 'more_time' ? 'Bố mẹ đã đồng ý cho em thêm giờ.' :
        row.status === 'rejected' ? 'Bố mẹ chưa đồng ý với yêu cầu của em.' :
        row.kind === 'blocked_by_mistake' ? 'Bố mẹ đã xem báo cáo chặn nhầm của em.' : 'Bố mẹ đã xem yêu cầu của em.';
      return text + (row.feedback ? ' Bố mẹ nhắn em · ' + row.feedback : '');
    });
    showToast(messages.join(' '), changed.every(row => row.status === 'approved') ? 'success' : 'info');
  }
  childRequestState = new Map(rows.map(row => [row.id, row.status]));
}

async function loadChildRequests(id) {
  const sequence = ++childRequestRead;
  const {data} = await api('/children/' + id + '/agent-requests');
  if (sequence === childRequestRead && id === childScope) {
    renderChildRequests(data.items);
    $('childHistoryStatus').textContent = '';
  }
}

async function loadChildOverview(id) {
  const sequence = ++childRead;
  const week = $('week').value;
  const [current, profile, report, balance] = await Promise.all([
    api('/policy/' + id), api('/children/' + id), api('/reports/' + id),
    api('/quota/' + id).catch(error => { if (error.status === 401) throw error; return null; }),
  ]);
  if (sequence !== childRead || id !== childScope) return false;
  const payload = current.data.payload;
  childTimeZone = profile.data.timezone;
  childProfileName = profile.data.nickname;
  $('childGreeting').textContent = 'Xin chào, ' + childProfileName + ' 👋';
  renderChildRules(payload);
  renderChildOverview(report.data, payload, balance?.data, report.serverTime || new Date());
  $('previewStatus').hidden = true;
  $('childMode').hidden = false;
  if ($('week').value === week) await loadReport(week, !week || week === report.data.week ? report : null);
  return sequence === childRead && id === childScope;
}

async function refreshChild(includeAudit = true) {
  const id = childScope;
  const sequence = childRead + 1;
  try {
    if (!await loadChildOverview(id)) return;
  } catch (error) {
    if (id !== childScope || sequence !== childRead) return;
    if (error.status === 401) throw error;
    $('childMode').hidden = true;
    $('previewStatus').hidden = false;
    $('previewMessage').textContent = errorText(error);
    $('retryPreview').hidden = false;
    return;
  }
  await Promise.all([loadChildRequests(id).catch(error => {
    if (error.status === 401) throw error;
    if (id === childScope) $('childHistoryStatus').textContent = 'Chưa cập nhật được yêu cầu. Hãy bấm Cập nhật để thử lại.';
  }), includeAudit ? showAudit(id, true) : null]);
}

async function reauth(purpose) {
  const form = $('reauthForm'), dialog = $('reauthDialog');
  const confirmed = new Promise(resolve => {
    form.onsubmit = event => {
      event.preventDefault();
      const credentials = {purpose, password:$('confirmPassword').value};
      const otp = $('confirmOtp').value.trim();
      if (otp) credentials.otp = otp;
      dialog.close('ok');
      form.reset();
      resolve(credentials);
    };
    dialog.onclose = () => {
      form.reset();
      if (dialog.returnValue !== 'ok') resolve(null);
    };
  });
  form.reset();
  dialog.returnValue = '';
  dialog.showModal();
  const credentials = await confirmed;
  return credentials ? {reauth_token:(await api('/auth/reauth', 'POST', credentials)).data.reauth_token} : null;
}

let deletionRead = 0;
let knownDeletionJobs = [];

async function updateDeletionList() {
  const sequence = ++deletionRead;
  $('deletionStatus').textContent = 'Đang kiểm tra tiến độ…';
  try {
    const {data} = await api('/privacy/deletion');
    if (sessionRole !== 'parent' || sequence !== deletionRead) return;
    renderDeletionJobs(data.items);
    $('deletionStatus').textContent = '';
  } catch (error) {
    if (sequence !== deletionRead) return;
    $('deletionStatus').textContent = 'Chưa cập nhật được tiến độ xóa. ' + errorText(error);
    if (error.status === 401 && await hasExpiredSession()) location.reload();
  }
}

function renderDeletionJobs(jobs) {
  knownDeletionJobs = jobs;
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const rows = jobs.map(job => {
    const entry = node('li');
    entry.dataset.job = job.id;
    const title = node('div');
    title.className = 'feature-line';
    const waiting = job.devices.filter(device => !device.acked_at).length;
    title.append(node('strong', 'Yêu cầu ngày ' + timestampLabel(job.requested_at, zone)),
      job.completed_at ? badge('Hoàn tất', 'success') : badge('Chờ thiết bị xác nhận', 'warning'));
    entry.append(title);
    if (job.server_deleted) entry.append(node('p', 'Đã xóa dữ liệu trên máy chủ.'));
    if (waiting) entry.append(node('p', 'Còn ' + waiting +
      ' thiết bị chưa xác nhận xóa. Máy đang ngoại tuyến sẽ xử lý khi kết nối lại.'));
    if (job.completed_at) entry.append(node('p', 'Hoàn tất · ' + timestampLabel(job.completed_at, zone)));
    if (job.devices.length) {
      const devices = node('ul');
      devices.append(...job.devices.map(device => node('li', 'Thiết bị ' + device.number + ' · ' +
        (device.acked_at ? 'Đã xác nhận lúc ' + timestampLabel(device.acked_at, zone) : 'Đang chờ xác nhận'))));
      entry.append(devices);
    }
    return entry;
  });
  $('deletionJobs').replaceChildren(...(rows.length ? rows : [node('li', 'Chưa có yêu cầu xóa.')]));
}

let totpEnabled = null;
let totpSetupSequence = 0;
let totpTimer;

async function updateTotp() {
  const {data} = await api('/auth/totp/status');
  if (sessionRole !== 'parent') return;
  showTotpStatus(data.enabled);
}

function showTotpStatus(enabled) {
  totpEnabled = enabled;
  $('sidebarTotp').textContent = enabled ? 'Đã bật xác thực hai bước' : 'Chưa bật xác thực hai bước';
  $('sidebarTotp').hidden = false;
  statusText($('totpStatus'), enabled ? 'Đã bật TOTP' : 'Chưa bật TOTP', enabled ? 'success' : 'neutral');
  $('startTotp').hidden = enabled || !$('totpVerify').hidden;
  $('stopTotp').hidden = !enabled;
}

async function loadTotpStatus() {
  try { await updateTotp(); }
  catch (error) {
    $('totpStatus').textContent = 'Chưa xác minh được TOTP. Hãy tải lại trang.';
    if (error.status === 401 && await hasExpiredSession()) location.reload();
  }
}

function clearTotpSetup() {
  totpSetupSequence++;
  clearTimeout(totpTimer);
  $('totpVerify').hidden = true;
  $('totpVerify').reset();
  $('totpQr').removeAttribute('src');
  $('totpQrStatus').textContent = '';
  $('startTotp').hidden = totpEnabled !== false;
}

function clearRecoveryCodes() {
  $('recoveryPanel').hidden = true;
  $('recoveryList').replaceChildren();
}

function clearPairCode() {
  clearTimeout(pairingTimer);
  $('pairCode').hidden = true;
  $('pairCodeValue').textContent = '';
  $('pairExpiry').textContent = '';
}

$('week').onchange = $('retryReport').onclick = () => run(() => loadReport($('week').value));
$('closeReauth').onclick = () => $('reauthDialog').close();
$('deleteProfile').onclick = async () => {
  const control = $('deleteProfile');
  await busyControl(control, async () => {
    const scope = currentParentScope();
    if (!scope.id || !await confirmAction('Xóa toàn bộ dữ liệu của ' + selectedProfileName() + '?',
      'Hồ sơ, quy tắc, hoạt động và thông tin ghép đôi sẽ bị xóa vĩnh viễn. Máy ngoại tuyến sẽ xóa khi kết nối lại.',
      'Xóa dữ liệu', true) || !scope.current()) return;
    const capability = await reauth('data-delete');
    if (!capability || !scope.current()) return;
    const {data} = await api('/privacy/deletion', 'POST', {child_id:scope.id, confirm:true, ...capability});
    deletionRead++;
    renderDeletionJobs([data, ...knownDeletionJobs.filter(job => job.id !== data.id)]);
    message(data.server_deleted ? 'Đã xóa dữ liệu trên máy chủ. Xem tiến độ trên từng thiết bị.' : 'Đã nhận yêu cầu xóa.');
    await init();
  });
  control.disabled = parentScopeState !== 'ready';
};
$('createProfile').onsubmit = event => {
  event.preventDefault();
  busyControl($('submitProfile'), async () => {
    if (policySaving || !await canDiscardPolicyDraft()) return;
    const body = {nickname:$('newNickname').value.trim(),
      preset:$('newPresetOptions').querySelector('input:checked').value};
    const {data} = await api('/children', 'POST', body, {'Idempotency-Key':operation('create-profile', body)});
    pending.delete('create-profile');
    event.target.reset();
    await init(data.id);
  });
};
$('editPresetOptions').onchange = () => { $('savePreset').disabled = false; };
$('editPreset').onsubmit = event => {
  event.preventDefault();
  run(async () => {
    const scope = currentParentScope();
    const preset = $('editPresetOptions').querySelector('input:checked')?.value;
    if (policySaving || !preset || !await canDiscardPolicyDraft() || !scope.current()) return;
    const relaxed = preset === 'relaxed' ? ' Lịch sẽ mở cả ngày và hạn mức riêng theo nhóm sẽ được gỡ.' : '';
    if (!await confirmAction('Áp dụng mức ' + presetChoices.find(choice => choice[0] === preset)[1] + '?',
      'Thay hạn mức hằng ngày, mặc định ứng dụng và bộ lọc danh mục. Các quy tắc riêng vẫn được giữ.' + relaxed,
      'Áp dụng') || !scope.current()) return;
    await saveEditor('presetSaveState', null, initializePolicyEditors, {refreshData:true, preset});
  });
};
$('editProfile').onsubmit = event => {
  event.preventDefault();
  busyControl($('saveNickname'), async () => {
    const scope = currentParentScope();
    if (!scope.id || parentScopeState !== 'ready') return;
    const nickname = $('editNickname').value.trim();
    if (nickname === selectedProfileName()) return;
    const {data} = await api('/children/' + scope.id, 'PATCH', {nickname});
    const option = [...$('child').options].find(option => option.value === data.id);
    if (option) option.textContent = data.nickname;
    if (!scope.current()) return;
    $('overviewProfile').textContent = ' — ' + data.nickname;
    $('deletionScope').textContent = 'Hồ sơ được chọn · ' + data.nickname;
    renderProfile();
    message('Đã lưu biệt danh.');
    await Promise.all([loadDevices(), showAudit(scope.id, false)]);
  });
};
$('pairForm').onsubmit = event => {
  event.preventDefault();
  busyControl($('createPairCode'), async () => {
    const scope = currentParentScope();
    if (!scope.id || parentScopeState !== 'ready') return;
    const {data} = await api('/enroll/create', 'POST', {child_id:scope.id, consent_version:'privacy-v1'});
    if (!scope.current()) return;
    event.target.reset();
    if (!$('devices').closest('[data-page]').hidden) {
      clearPairCode();
      $('pairCodeValue').textContent = data.code;
      const expiresAt = new Date(data.expires_at);
      $('pairExpiry').textContent = 'Dùng một lần · Hết hạn ' + expiresAt.toLocaleString('vi-VN', {timeZone:policy.timezone});
      $('pairCode').hidden = false;
      pairingTimer = setTimeout(() => {
        $('pairCodeValue').textContent = '';
        $('pairExpiry').textContent = 'Mã đã hết hạn. Tạo mã mới để ghép đôi.';
      }, Math.max(0, expiresAt.getTime() - Date.now()));
    }
    await showAudit(scope.id, false);
  });
};
$('hidePairCode').onclick = clearPairCode;
$('startTotp').onclick = () => busyControl($('startTotp'), async () => {
  const capability = await reauth('totp-setup');
  if (!capability || sessionRole !== 'parent' || $('security').closest('[data-page]').hidden) return;
  const sequence = ++totpSetupSequence;
  await api('/auth/totp/setup', 'POST', capability);
  if (sequence !== totpSetupSequence) return;
  $('totpQrStatus').textContent = 'Đang tải mã QR…';
  $('totpQr').src = '/api/v1/auth/totp/qr';
  $('totpVerify').hidden = false;
  $('startTotp').hidden = true;
  $('verifyOtp').focus();
  totpTimer = setTimeout(() => {
    clearTotpSetup();
    message('Phiên thiết lập TOTP đã hết hạn. Hãy thiết lập lại.');
  }, 300000);
});
$('totpQr').onload = () => { $('totpQrStatus').textContent = ''; };
$('totpQr').onerror = () => {
  if (!$('totpVerify').hidden) $('totpQrStatus').textContent = 'Chưa tải được mã QR. Hãy hủy rồi thử thiết lập lại.';
};
$('cancelTotp').onclick = () => { clearTotpSetup(); $('startTotp').focus(); };
$('totpVerify').onsubmit = event => {
  event.preventDefault();
  busyControl($('verifyTotp'), async () => {
    const sequence = totpSetupSequence;
    const {data} = await api('/auth/totp/verify', 'POST', {otp:$('verifyOtp').value.trim()});
    if (sessionRole !== 'parent') return;
    const showCodes = sequence === totpSetupSequence;
    showTotpStatus(data.enabled);
    clearTotpSetup();
    if (showCodes) {
      $('recoveryPanel').hidden = false;
      list('recoveryList', data.recovery_codes, code => code);
      $('clearRecovery').focus();
    }
  });
};
$('stopTotp').onclick = () => busyControl($('stopTotp'), async () => {
  if (!await confirmAction('Tắt xác thực hai bước?', 'Các mã khôi phục hiện tại sẽ mất hiệu lực.', 'Tắt TOTP', true)) return;
  const capability = await reauth('totp-disable');
  if (!capability) return;
  await api('/auth/totp', 'DELETE', capability);
  clearRecoveryCodes();
  showTotpStatus(false);
  $('startTotp').focus();
});
$('clearRecovery').onclick = () => { clearRecoveryCodes(); $('stopTotp').focus(); };
$('endCurrentSession').onclick = () => $('logout').click();
window.addEventListener('pagehide', () => {
  closeLiveStream();
  festiveSnow.stop();
  clearTotpSetup();
  clearRecoveryCodes();
  clearPairCode();
});
window.addEventListener('pageshow', () => festiveSnow.sync());
// The parent session stays signed in. Only scoped GET requests run in the preview.
const previewReportTitles = {
  reportTitle:'Báo cáo của em',
  reportWeekLabel:'Chọn tuần em muốn xem',
  dailyChartTitle:'Mỗi ngày em dùng máy bao lâu?',
  weeklyChartTitle:'Thời gian dùng máy qua từng tuần',
  reportWebCategoriesTitle:'Nhóm website máy hỏi địa chỉ hôm nay',
};
let parentReturn = null;

async function enterPreview(id) {
  if (!id || childScope) return;
  if (currentActor.role === 'parent') {
    parentReturn = {week:$('week').value, scroll:window.scrollY};
  }
  childScope = id;
  ++reportSequence;
  childRequestState.clear();
  childAuditCursor = null;
  $('childHistory').replaceChildren();
  $('childAudit').replaceChildren();
  $('childMoreAudit').hidden = true;
  $('childHistoryStatus').textContent = 'Đang tải yêu cầu…';
  $('childAuditStatus').textContent = 'Đang tải thay đổi…';
  $('childReportSlot').append($('reports'));
  for (const [key, title] of Object.entries(previewReportTitles)) {
    $(key).dataset.parentTitle = $(key).textContent;
    $(key).textContent = title;
  }
  $('week').value = '';
  $('reports').tabIndex = -1;
  $('reports').hidden = false;
  $('reportData').hidden = true;
  $('downloadCsv').hidden = true;
  csvReport = null;
  $('downloadCsv').removeAttribute('href');
  dismissToast();
  setSessionView('child-view');
  $('childMode').hidden = true;
  $('previewMessage').textContent = 'Đang tải bản xem trước…';
  $('previewStatus').hidden = false;
  $('retryPreview').hidden = true;
  $('exitPreview').textContent = parentReturn ? '← Quay lại trang phụ huynh' : 'Đăng xuất';
  $('exitPreview').focus({preventScroll:true});
  window.scrollTo(0, 0);
  await refreshChild();
}

$('startChildView').onclick = () => run(async () => {
  if (sessionRole === 'parent' && parentScopeState === 'ready') await enterPreview($('child').value);
});
$('retryPreview').onclick = () => busyControl($('retryPreview'), refreshChild);
$('exitPreview').onclick = () => {
  if (!parentReturn) return $('logout').click();
  const {week, scroll} = parentReturn;
  parentReturn = null;
  childScope = null;
  ++childRead;
  ++childRequestRead;
  ++childAuditRead;
  ++reportSequence;
  dismissToast();
  $('parentReportSlot').append($('reports'));
  $('reports').removeAttribute('tabindex');
  for (const key of Object.keys(previewReportTitles)) $(key).textContent = $(key).dataset.parentTitle;
  $('week').value = week;
  setSessionView('parent');
  $('startChildView').hidden = parentScopeState !== 'ready';
  renderNavigation();
  startLiveStream();
  $('accountMenu').querySelector('summary').focus({preventScroll:true});
  if (parentReportData) {
    renderReport(parentReportData, false, $('child').value);
    $('reportData').hidden = false;
    featureState('report', 'ready');
  } else {
    void loadReport(week);
  }
  window.scrollTo(0, scroll);
};
$('refreshPrivacy').onclick = () => busyControl($('refreshPrivacy'), updateDeletionList);
$('childRefresh').onclick = () => busyControl($('childRefresh'), refreshChild);
$('childMoreAudit').onclick = () => busyControl($('childMoreAudit'), () => showAudit(childScope, true, childAuditCursor));
for (const link of [$('childPrivacyLink'), ...$('childMode').querySelectorAll('a[href^="#"]')]) {
  link.addEventListener('click', event => {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    const target = $(link.hash.slice(1));
    target.focus({preventScroll:true});
    target.scrollIntoView({block:'start'});
  });
}
let childPolling = false;
setInterval(async () => {
  if (sessionRole !== 'child-view' || document.hidden || childPolling) return;
  childPolling = true;
  try { await refreshChild(false); }
  catch (error) {
    if (error.status === 401 && await hasExpiredSession()) location.reload();
    else showToast(errorText(error), 'danger');
  }
  finally { childPolling = false; }
}, 20000);


const quotaGroups = ['education', 'games'];
const editorFields = ['quotaEdit', 'scheduleEdit', 'appRulesEdit', 'appFormFields', 'groupQuotaEdit', 'filterEdit', 'editPresetOptions'];
const saveStates = ['quotaSaveState', 'scheduleSaveState', 'appSaveState', 'appDialogState', 'groupSaveState', 'filterSaveState', 'presetSaveState'];
const scheduleMobile = matchMedia('(max-width: 680px)');
let scheduleDraft;
let scheduleViewNeedsDate = true;
let domainDraft;
let appEditingId;
let appDialogOpener;
let policySaving = false;

function groupLabel(group) {
  return group === 'education' ? 'Học tập' : group === 'games' ? 'Giải trí' : group;
}

function groupBalance(row) {
  return row?.available == null ? 'Dùng hạn mức chung' : 'Còn có thể cấp ' + clockDuration(row.available);
}

function renderQuotaPools(pools) {
  const groups = [...new Set([...quotaGroups, ...Object.keys(pools)
    .filter(key => key.startsWith('group:')).map(key => key.slice(6))])];
  const groupStats = group => group === 'education' && pools.study ?
    ['Học tập riêng', groupBalance(pools.study)] : [groupLabel(group), groupBalance(pools['group:' + group])];
  renderStats('timeGroupSummary', groups.map(groupStats));
  renderStats('appGroupSummary', quotaGroups.map(groupStats));
}

function setPolicyFeedback(id, text = '', tone = '') {
  $(id).textContent = text;
  $(id).dataset.tone = tone;
}

function setPolicySaving(saving) {
  policySaving = saving;
  for (const id of [...editorFields, 'child', 'reload']) $(id).disabled = saving;
  $('savePreset').disabled = saving || !$('editPresetOptions').querySelector('input:checked');
}

function renderQuotaFields() {
  $('weekday').value = minutes(policy.quota.weekday_sec);
  $('weekend').value = minutes(policy.quota.weekend_sec);
  $('grace').value = policy.warnings.grace_mode;
}

function renderGroupFields() {
  for (const group of quotaGroups) {
    $(group).value = minutes(policy.group_budgets.find(row => row.group_id === group)?.daily_limit_sec ?? null);
  }
  const study = policy.access?.study;
  $('studySeparate').checked = study != null;
  $('studyStart').value = study?.start_slot ?? '';
  $('studyEnd').value = study?.end_slot ?? '';
  $('offlineEducation').textContent = study != null ? 'Chỉ hạn mức học tập riêng' : 'Học tập + hạn mức chung';
  updateStudyControls();
}

function updateStudyControls() {
  $('studyWindow').hidden = !$('studySeparate').checked;
}

function initializePolicyEditors() {
  reportedDevices = reportedPolicyVersion = null;
  scheduleViewNeedsDate = true;
  for (const id of saveStates) setPolicyFeedback(id);
  $('timezone').textContent = policy.timezone;
  savedSchedule = structuredClone(policy.schedule);
  scheduleDraft = structuredClone(savedSchedule);
  renderQuotaFields();
  renderGroupFields();
  renderSchedule();
  renderApps();
  renderFilters();
  $('defaultAppAction').value = appDefaultAction();
  renderPolicyStatus();
}

function policyDraft() {
  return Object.fromEntries(fields.map(key => [key, structuredClone(policy[key])]));
}

function editorIsDirty() {
  if (!policy) return false;
  return ['weekday', 'weekend'].some(day => $(day).value !== String(minutes(policy.quota[day + '_sec']))) ||
    ['weekday', 'weekend', ...quotaGroups].some(id => $(id).validity.badInput) ||
    $('grace').value !== policy.warnings.grace_mode ||
    quotaGroups.some(group => $(group).value !== String(minutes(policy.group_budgets.find(row =>
      row.group_id === group)?.daily_limit_sec ?? null))) ||
    $('studySeparate').checked !== (policy.access?.study != null) ||
    ($('studySeparate').checked &&
      ($('studyStart').value !== String(policy.access?.study?.start_slot ?? '') ||
       $('studyEnd').value !== String(policy.access?.study?.end_slot ?? ''))) ||
    JSON.stringify(scheduleDraft) !== JSON.stringify(savedSchedule) ||
    JSON.stringify(domainDraft) !== JSON.stringify(policy.domain_rules) || hasDomainFormInput() ||
    $('unknownDomain').value !== policy.default_unknown_domain_action ||
    $('categoryFilterEnabled').checked !== (policy.access?.category_filter_enabled ?? true) ||
    webCategories.some(([key]) => $('category-' + key).value !== categoryAction(key)) ||
    categoryOptions.some(([key]) => {
      const window = policy.access?.category_windows?.[key];
      return categoryActionInput(key).value === 'timed' &&
        ($('categoryStart-' + key).value !== String(window?.start_slot ?? '') ||
          $('categoryEnd-' + key).value !== String(window?.end_slot ?? ''));
    }) ||
    $('defaultAppAction').value !== appDefaultAction() ||
    $('blockDoh').checked !== (policy.f2?.block_doh ?? true) ||
    Object.entries(providers).some(([provider, id]) =>
      $(id).checked !== (policy.safesearch.enabled && policy.safesearch.providers.includes(provider))) ||
    $('dohEndpoints').value !== (policy.f2?.doh_endpoints || []).join('\n') ||
    $('schools').value !== (policy.f2?.verified_schools || []).join('\n');
}

async function canDiscardPolicyDraft() {
  return !editorIsDirty() || await confirmAction('Bỏ thay đổi chưa lưu?',
    'Các thay đổi hạn mức, lịch hoặc bộ lọc đang chỉnh sẽ bị mất.', 'Bỏ thay đổi');
}

$('child').onchange = () => run(async () => {
  const selected = $('child').value;
  const previous = policy?.child_id;
  if (previous) $('child').value = previous;
  if (policySaving || !await canDiscardPolicyDraft()) return;
  $('child').value = selected;
  await load();
});
$('retryScope').onclick = $('reload').onclick = () => run(async () => {
  if (!policySaving && await canDiscardPolicyDraft()) await load();
});

async function saveEditor(state, update, renderSaved, {refreshData = false, preset} = {}) {
  if (policySaving || sessionRole !== 'parent' || parentScopeState !== 'ready' || !policy) return;
  const childId = policy.child_id;
  const scope = scopeVersion;
  const isCurrent = () => scope === scopeVersion && childId === $('child').value;
  const key = 'policy/' + childId;
  let versionSaved;
  try {
    const draft = preset ? {preset} : policyDraft();
    if (update) update(draft);
    setPolicySaving(true);
    setPolicyFeedback(state, 'Đang lưu chính sách…');
    for (const rules of [draft.application_rules, draft.domain_rules]) {
      for (const rule of rules || []) delete rule.actor;
    }
    const result = await api('/policy/' + childId, 'PUT', draft, {
      'If-Match':etag, 'Idempotency-Key':operation(key, {etag, draft}),
    });
    versionSaved = result.data.version;
    const savedLabel = 'Đã lưu chính sách phiên bản ' + versionSaved + '.';
    setPolicyFeedback(state, savedLabel + ' Đang tải lại dữ liệu…');
    const current = await api('/policy/' + childId + '?version=' + versionSaved);
    pending.delete(key);
    if (!isCurrent()) return;
    policy = current.data.payload;
    etag = current.etag;
    renderSaved();
    renderPolicyStatus();
    renderProfile();
    setPolicyFeedback(state, savedLabel);
    if (state === 'appDialogState') setPolicyFeedback('appSaveState', savedLabel);
    const week = $('week').value;
    const currentReport = api('/reports/' + childId);
    await Promise.all([loadReport(week, week ? undefined : currentReport), loadDevices(currentReport),
      showAudit(childId, false), refreshData ? refresh() : null]);
    if (isCurrent() && state !== 'appDialogState') {
      setPolicyFeedback(state, savedLabel + ' ' + $('overviewPolicyBadge').textContent + '.');
    }
  } catch (error) {
    if (!isCurrent()) return;
    if (error.status === 401 && await hasExpiredSession()) {
      location.reload();
      return;
    }
    const failure = error.status === 412 ?
      'Chính sách đã được cập nhật ở nơi khác. Tải lại dữ liệu trước khi lưu.' : errorText(error);
    const status = versionSaved ?
      'Máy chủ đã lưu phiên bản ' + versionSaved + '. Chưa tải lại được dữ liệu. ' + failure : failure;
    setPolicyFeedback(state === 'appDialogState' && !$('appDialog').open ? 'appSaveState' : state, status, 'danger');
  } finally {
    setPolicySaving(false);
    $('reload').disabled = parentScopeState === 'loading';
    if (policy) updateScheduleButtons();
  }
}

function quotaInputSeconds(id) {
  const input = $(id);
  if (!input.checkValidity()) throw Error('Nhập hạn mức từ 0 đến 1440 phút.');
  return seconds(id);
}

$('quotaForm').onsubmit = event => {
  event.preventDefault();
  saveEditor('quotaSaveState', draft => {
    draft.quota = {weekday_sec:quotaInputSeconds('weekday'), weekend_sec:quotaInputSeconds('weekend')};
    const grace = $('grace').value;
    if (draft.warnings.grace_mode !== grace) {
      draft.warnings.grace_mode = grace;
      draft.warnings.grace_duration_sec = grace === 'disabled' ? 0 : 60;
    }
  }, renderQuotaFields, {refreshData:true});
};

$('studySeparate').onchange = updateStudyControls;
$('groupQuotaForm').onsubmit = event => {
  event.preventDefault();
  saveEditor('groupSaveState', draft => {
    for (const group of quotaGroups) {
      const limit = quotaInputSeconds(group);
      const budget = draft.group_budgets.find(row => row.group_id === group);
      if (budget) budget.daily_limit_sec = limit;
      else if (limit !== null) draft.group_budgets.push({group_id:group, daily_limit_sec:limit});
    }
    const start = $('studyStart').value;
    const end = $('studyEnd').value;
    let study = null;
    if ($('studySeparate').checked) {
      const educationLimit = draft.group_budgets.find(row => row.group_id === 'education')?.daily_limit_sec ?? null;
      if (start || end) {
        if (!start || !end || Number(start) >= Number(end)) {
          throw Error('Đặt đủ giờ học từ và đến. Giờ kết thúc phải sau giờ bắt đầu.');
        }
        if (educationLimit === null) throw Error('Nhập số phút Học tập để dùng khung giờ học riêng.');
        study = {start_slot:Number(start), end_slot:Number(end)};
      } else if (educationLimit !== null) {
        study = 'shared_schedule';
      }
    }
    if (study !== null || draft.access) draft.access = {...draft.access, study};
  }, () => {
    renderGroupFields();
    renderApps();
  }, {refreshData:true});
};

function options(entries) {
  return entries.map(([value, label]) => {
    const option = node('option', label);
    option.value = value;
    return option;
  });
}

const scheduleDays = days.map((label, index) => [String(index), label]);
const allDays = ['', 'Cả tuần'];
for (const id of ['copyFrom', 'copyTo']) $(id).replaceChildren(...options(scheduleDays));
for (const id of ['scheduleView', 'rangeDay']) $(id).replaceChildren(...options([allDays, ...scheduleDays]));
$('copyTo').value = '1';
const slotOptions = Array.from({length:49}, (_, index) => [String(index), slotClock(index)]);
$('studyStart').replaceChildren(...options([['', 'Theo lịch chung'], ...slotOptions.slice(0, 48)]));
$('studyEnd').replaceChildren(...options([['', 'Theo lịch chung'], ...slotOptions.slice(1)]));
$('rangeFrom').replaceChildren(...options(slotOptions.slice(0, 48)));
$('rangeTo').replaceChildren(...options(slotOptions.slice(1)));
$('rangeFrom').value = '14';
$('rangeTo').value = '34';

function renderSchedule() {
  const head = node('thead');
  const header = node('tr');
  const timeHeading = node('th', 'Khung giờ');
  timeHeading.scope = 'col';
  header.append(timeHeading);
  for (const [day, label] of scheduleDays) {
    const cell = node('th', label);
    cell.scope = 'col';
    cell.dataset.day = day;
    header.append(cell);
  }
  head.append(header);

  const body = node('tbody');
  for (let slot = 0; slot < 48; slot++) {
    const line = node('tr');
    const heading = node('th', slotClock(slot) + '–' + slotClock(slot + 1));
    heading.scope = 'row';
    line.append(heading);
    for (const [day, name] of scheduleDays) {
      const cell = node('td');
      cell.dataset.day = day;
      const label = node('label');
      const input = node('input');
      input.type = 'checkbox';
      input.checked = scheduleDraft.days[day][slot];
      input.setAttribute('aria-label', name + ' ' + heading.textContent);
      input.onchange = () => {
        scheduleDraft.days[day][slot] = input.checked;
        announceScheduleDraft();
      };
      label.append(input);
      cell.append(label);
      line.append(cell);
    }
    body.append(line);
  }
  $('schedule').replaceChildren(head, body);
  updateScheduleView();
  updateScheduleButtons();
}

function updateScheduleView() {
  const view = $('scheduleView').value;
  for (const cell of $('schedule').querySelectorAll('[data-day]')) cell.hidden = view !== '' && cell.dataset.day !== view;
}

function updateScheduleButtons() {
  const dirty = JSON.stringify(scheduleDraft) !== JSON.stringify(savedSchedule);
  $('saveSchedule').disabled = $('resetSchedule').disabled = !dirty;
  return dirty;
}

function announceScheduleDraft() {
  setPolicyFeedback('scheduleSaveState', updateScheduleButtons() ? 'Lịch có thay đổi chưa lưu.' : '');
}

function editSchedule(dayIndices, start, end, allow) {
  for (const day of dayIndices) scheduleDraft.days[day].fill(allow, start, end);
  renderSchedule();
  announceScheduleDraft();
}

function fitScheduleView() {
  $('scheduleView').value = scheduleMobile.matches ? $('scheduleView').dataset.today || '0' : '';
  updateScheduleView();
}

$('scheduleView').onchange = updateScheduleView;
scheduleMobile.addEventListener('change', fitScheduleView);
fitScheduleView();
$('copyDay').onclick = () => {
  if ($('copyTo').value === $('copyFrom').value) {
    setPolicyFeedback('scheduleSaveState', 'Chọn hai ngày khác nhau để sao chép.', 'danger');
    return;
  }
  scheduleDraft.days[$('copyTo').value] = [...scheduleDraft.days[$('copyFrom').value]];
  renderSchedule();
  announceScheduleDraft();
};
for (const control of $('scheduleEdit').querySelectorAll('[data-range]')) control.onclick = () => {
  const start = Number($('rangeFrom').value), end = Number($('rangeTo').value);
  if (start >= end) {
    setPolicyFeedback('scheduleSaveState', 'Giờ kết thúc phải sau giờ bắt đầu.', 'danger');
    return;
  }
  const day = $('rangeDay').value;
  editSchedule(day === '' ? [0, 1, 2, 3, 4, 5, 6] : [Number(day)], start, end, control.dataset.range === 'allow');
};
function applySchedulePreset(dayIndices, start, end) {
  for (const day of dayIndices) scheduleDraft.days[day].fill(false).fill(true, start, end);
  renderSchedule();
  announceScheduleDraft();
}
$('school').onclick = () => applySchedulePreset([0, 1, 2, 3, 4], 14, 34);
$('weekendPreset').onclick = () => applySchedulePreset([5, 6], 16, 40);
$('clearSchedule').onclick = () => editSchedule([0, 1, 2, 3, 4, 5, 6], 0, 48, false);
$('resetSchedule').onclick = () => {
  scheduleDraft = structuredClone(savedSchedule);
  renderSchedule();
  setPolicyFeedback('scheduleSaveState', 'Đã khôi phục lịch đã lưu.');
};
$('saveSchedule').onclick = () => saveEditor('scheduleSaveState',
  draft => { draft.schedule = structuredClone(scheduleDraft); }, () => {
    savedSchedule = structuredClone(policy.schedule);
    scheduleDraft = structuredClone(savedSchedule);
    renderSchedule();
  });

function appDefaultAction() {
  return policy.f2?.default_app_action || 'allow';
}

function ruleIcon(group) {
  const tile = node('span');
  tile.className = 'metric-icon rule-icon';
  if (group) tile.dataset.group = group;
  const namespace = 'http://www.w3.org/2000/svg';
  const icon = document.createElementNS(namespace, 'svg');
  icon.setAttribute('class', 'icon');
  icon.setAttribute('aria-hidden', 'true');
  const symbol = document.createElementNS(namespace, 'use');
  symbol.setAttribute('href', group === 'games' ? '#icon-gamepad' :
    group === 'education' ? '#icon-blocks' : '#icon-monitor');
  icon.append(symbol);
  tile.append(icon);
  return tile;
}

function activeAppGroup() {
  return $('appGroupPicker').querySelector('input:checked').value;
}

function renderApps() {
  const filter = $('appListFilter').value;
  const group = activeAppGroup();
  const rules = policy.application_rules;
  const matchesAction = rule => !filter || rule.action === filter;
  const visible = rules.filter(rule => rule.group_id === group && matchesAction(rule));
  for (const id of quotaGroups) {
    $(id + 'AppCount').textContent = rules.filter(rule => rule.group_id === id).length + ' quy tắc';
  }
  $('addApp').textContent = 'Thêm quy tắc ' + groupLabel(group);
  $('appEmpty').hidden = visible.length !== 0;
  $('appEmpty').textContent = filter
    ? 'Không có quy tắc khớp bộ lọc trong nhóm ' + groupLabel(group) + '.'
    : 'Nhóm ' + groupLabel(group) + ' chưa có quy tắc.';
  $('apps').setAttribute('aria-label', 'Quy tắc nhóm ' + groupLabel(group));
  $('apps').replaceChildren(...visible.map(renderAppRule));

  const legacy = rules.filter(rule => !quotaGroups.includes(rule.group_id));
  const visibleLegacy = legacy.filter(matchesAction);
  $('legacyAppRules').hidden = legacy.length === 0;
  $('legacyAppTitle').textContent = 'Quy tắc cũ (' + legacy.length + ')';
  $('legacyAppEmpty').hidden = visibleLegacy.length !== 0;
  $('legacyApps').replaceChildren(...visibleLegacy.map(renderAppRule));
}

function focusAppRule(id) {
  const row = $('appRulesEdit').querySelector('[data-rule-id="' + CSS.escape(id) + '"]');
  if (row && $('legacyApps').contains(row)) $('legacyAppRules').open = true;
  (row?.querySelector('button') || $('addApp')).focus();
}

function renderAppRule(rule) {
  const item = node('li');
  item.className = 'rule-row';
  const identity = node('div');
  identity.className = 'rule-identity';
  const info = node('div');
  info.append(node('strong', rule.name));
  if (rule.sha256) info.append(node('code', 'SHA-256 ' + rule.sha256.slice(0, 8) + '…' + rule.sha256.slice(-6)));
  identity.append(ruleIcon(rule.group_id), info);

  const details = node('div');
  const badge = node('span');
  badge.className = 'status-badge';
  statusText(badge, actionName(rule.action), rule.action === 'allow' ? 'success' : 'danger');
  const limit = policy.group_budgets.find(row => row.group_id === rule.group_id)?.daily_limit_sec;
  const schedule = node('div');
  schedule.className = 'rule-detail';
  if (rule.action === 'block') schedule.append('Bị chặn cả ngày');
  else {
    const link = node('a', 'Theo lịch chung của hồ sơ');
    link.href = '#schedulePanel';
    schedule.append(link);
  }
  const quota = node('div', limit == null ? 'Chỉ áp dụng hạn mức chung' : 'Hạn mức nhóm ' + clockDuration(limit) + '/ngày');
  quota.className = 'rule-detail';
  details.append(badge);
  if (!quotaGroups.includes(rule.group_id)) {
    const legacyGroup = node('div', rule.group_id ? groupLabel(rule.group_id) : 'Chưa gán nhóm');
    legacyGroup.className = 'rule-detail';
    details.append(legacyGroup);
  }
  details.append(schedule);
  details.append(quota);
  if (rule.reason) details.append(node('small', rule.reason));

  const actions = node('div');
  actions.className = 'rule-actions';
  const target = rule.action === 'allow' ? 'block' : 'allow';
  const toggle = button(actionName(target), () => {
    return saveEditor('appSaveState', draft => {
      Object.assign(draft.application_rules.find(row => row.id === rule.id), {action:target, reason:null});
    }, renderApps).then(() => focusAppRule(rule.id));
  });
  toggle.setAttribute('aria-label', actionName(target) + ' ' + rule.name);
  const edit = button('Sửa', () => openAppDialog(rule, edit));
  edit.setAttribute('aria-label', 'Sửa ' + rule.name);
  const remove = button('Xóa', async () => {
    if (await confirmAction('Xóa quy tắc ứng dụng?', 'Xóa quy tắc của ' + rule.name + '.', 'Xóa quy tắc', true)) {
      await saveEditor('appSaveState', draft => {
        draft.application_rules = draft.application_rules.filter(row => row.id !== rule.id);
      }, renderApps);
      $('addApp').focus();
    }
  });
  remove.setAttribute('aria-label', 'Xóa ' + rule.name);
  actions.append(toggle, edit, remove);
  item.dataset.ruleId = rule.id;
  item.append(identity, details, actions);
  return item;
}

function openAppDialog(rule, opener) {
  appEditingId = rule?.id || crypto.randomUUID();
  appDialogOpener = opener;
  $('appDialogTitle').textContent = rule ? 'Chỉnh quy tắc ứng dụng' : 'Thêm quy tắc ứng dụng';
  const groups = quotaGroups.map(group => [group, groupLabel(group)]);
  const selectedGroup = rule ? rule.group_id || '' : activeAppGroup();
  if (rule && !quotaGroups.includes(selectedGroup)) {
    groups.push([selectedGroup, selectedGroup ? 'Nhóm cũ · ' + groupLabel(selectedGroup) : 'Chưa gán nhóm']);
  }
  $('appGroup').replaceChildren(...options(groups));
  $('appGroup').required = selectedGroup !== '';
  $('appGroup').value = selectedGroup;
  $('appName').value = rule?.name || '';
  $('appHash').value = rule?.sha256 || '';
  $('appReason').value = rule?.reason || '';
  $('appAction').value = rule?.action || 'allow';
  $('appName').setCustomValidity('');
  setPolicyFeedback('appDialogState');
  $('appDialog').showModal();
}

$('appGroupPicker').onchange = renderApps;
$('appListFilter').onchange = renderApps;
$('addApp').onclick = () => openAppDialog(null, $('addApp'));
$('cancelApp').onclick = () => $('appDialog').close();
$('appDialog').addEventListener('cancel', event => { if (policySaving) event.preventDefault(); });
$('appDialog').addEventListener('close', () => {
  if (appDialogOpener?.isConnected) appDialogOpener.focus();
});
$('appName').oninput = () => $('appName').setCustomValidity('');
$('appForm').onsubmit = event => {
  event.preventDefault();
  const name = $('appName').value.trim().toLowerCase();
  const nameValid = /^[^\\/:*?"<>|\x00-\x1f]+\.exe$/i.test(name) && name.length <= 64;
  $('appName').setCustomValidity(nameValid ? '' : 'Nhập tên tệp .exe, không nhập đường dẫn.');
  if (!$('appForm').reportValidity()) return;
  const rule = {id:appEditingId, name, sha256:$('appHash').value.toLowerCase() || null,
    group_id:$('appGroup').value || null, action:$('appAction').value, reason:$('appReason').value.trim() || null};
  saveEditor('appDialogState', draft => {
    const existing = draft.application_rules.findIndex(row => row.id === rule.id);
    const old = draft.application_rules[existing];
    if (existing < 0 && draft.application_rules.length >= 200) throw Error('Đã đạt giới hạn 200 quy tắc ứng dụng.');
    if ((!old || old.name !== name || old.sha256 !== rule.sha256) && draft.application_rules.some(row =>
        row.id !== rule.id && (rule.sha256 ? row.sha256 === rule.sha256 : !row.sha256 && row.name === name))) {
      throw Error('Tên tệp hoặc SHA-256 đã có quy tắc. Hãy sửa quy tắc hiện có.');
    }
    if (existing < 0) draft.application_rules.push(rule);
    else draft.application_rules[existing] = rule;
  }, () => {
    $('appDialog').close();
    const filter = $('appListFilter');
    if (filter.value && filter.value !== rule.action) filter.value = rule.action;
    if (quotaGroups.includes(rule.group_id)) {
      $('appGroupPicker').querySelector('input[value="' + rule.group_id + '"]').checked = true;
    }
    renderApps();
  }).then(() => {
    if (!$('appDialog').open) focusAppRule(rule.id);
  });
};

$('appDefaultForm').onsubmit = event => {
  event.preventDefault();
  saveEditor('appSaveState', draft => {
    draft.f2 = {...draft.f2, default_app_action:$('defaultAppAction').value};
  }, () => {
    $('defaultAppAction').value = appDefaultAction();
  });
};
$('saveFilters').onclick = () => saveEditor('filterSaveState', draft => {
  if (hasDomainFormInput()) {
    $('domainEditor').open = true;
    $('addDomain').focus();
    throw Error('Bấm “' + $('addDomain').textContent + '” hoặc “Hủy” trước khi lưu thay đổi.');
  }
  const lines = id => $(id).value.split(/\r?\n/).map(value => value.trim()).filter(Boolean);
  draft.f2 = {...draft.f2, block_doh:$('blockDoh').checked,
    doh_endpoints:lines('dohEndpoints'), verified_schools:lines('schools')};
  draft.domain_rules = structuredClone(domainDraft);
  draft.default_unknown_domain_action = $('unknownDomain').value;
  draft.access = {...draft.access, category_filter_enabled:$('categoryFilterEnabled').checked,
    category_actions:Object.fromEntries(webCategories.map(([key]) => [key, $('category-' + key).value])),
    category_windows:readCategoryWindows()};
  draft.safesearch.providers = Object.keys(providers).filter(key => $(providers[key]).checked);
  draft.safesearch.enabled = draft.safesearch.providers.length > 0;
}, renderFilters);

const webCategories = [
  ['education', 'Học tập', 'layout-dashboard', 'allow'],
  ['entertainment', 'Giải trí', 'monitor', 'timed'],
  ['games', 'Trò chơi', 'gamepad', 'timed'],
  ['social', 'Mạng xã hội', 'users-round', 'block'],
  ['adult', 'Nội dung người lớn', 'shield', 'block'],
  ['gambling', 'Cờ bạc', 'shield', 'block'],
  ['violence', 'Bạo lực', 'shield', 'block'],
  ['age_inappropriate', 'Nội dung khác không phù hợp lứa tuổi', 'shield', 'block'],
];
const categoryOptions = [...webCategories, ['uncategorized', 'Chưa phân loại', 'globe']];
const presetChoices = [
  ['strict', 'Chặt chẽ', 'Gợi ý 6–8 tuổi', '60 phút ngày thường, 90 phút cuối tuần. Ưu tiên ứng dụng và web học tập, chặn trò chơi.'],
  ['balanced', 'Cân bằng', 'Gợi ý 9–11 tuổi', '2 giờ mỗi ngày. Giải trí theo lịch, lọc web theo danh mục và trò chơi vào cuối tuần.'],
  ['relaxed', 'Nới lỏng', 'Gợi ý 12–14 tuổi', 'Mở lịch cả ngày, giới hạn thời gian theo thỏa thuận. Chặn danh mục độc hại và cùng xem báo cáo.'],
];
for (const id of ['newPresetOptions', 'editPresetOptions']) {
  $(id).append(...presetChoices.map(([value, title, age, description]) => {
    const label = node('label');
    label.className = 'preset-option';
    label.dataset.preset = value;
    const choice = node('input');
    choice.type = 'radio';
    choice.name = id;
    choice.value = value;
    choice.defaultChecked = id === 'newPresetOptions' && value === 'balanced';
    label.append(choice, node('strong', title), node('small', age), node('p', description));
    return label;
  }));
}

let editingDomainId = null;

function hasDomainFormInput() {
  return !!(editingDomainId || $('domainName').value.trim() || $('domainReason').value.trim());
}

function categoryAction(key) {
  return policy.access?.category_actions[key] ?? webCategories.find(([id]) => id === key)[3];
}

function categoryActionInput(key) {
  return $(key === 'uncategorized' ? 'unknownDomain' : 'category-' + key);
}

function readCategoryWindows() {
  const windows = {...policy.access?.category_windows};
  for (const [key, name] of categoryOptions) {
    if (categoryActionInput(key).value !== 'timed') continue;
    const start = $('categoryStart-' + key).value;
    const end = $('categoryEnd-' + key).value;
    if (!start && !end) delete windows[key];
    else if (!start || !end || Number(start) >= Number(end)) {
      throw Error(name + ' cần đủ giờ bắt đầu và kết thúc. Giờ kết thúc phải sau giờ bắt đầu.');
    } else {
      windows[key] = {start_slot:Number(start), end_slot:Number(end)};
    }
  }
  return windows;
}

function categoryWindowEditor(key, name) {
  const fields = node('div');
  fields.className = 'category-window';
  const window = policy.access?.category_windows?.[key];
  for (const [labelText, id, choices, value] of [
    ['Từ', 'categoryStart-', slotOptions.slice(0, 48), window?.start_slot],
    ['Đến', 'categoryEnd-', slotOptions.slice(1), window?.end_slot],
  ]) {
    const label = node('label', labelText);
    const select = node('select');
    select.id = id + key;
    select.setAttribute('aria-label', name + ' · ' + labelText.toLowerCase());
    select.append(new Option('Theo lịch dùng máy', ''), ...options(choices));
    select.value = value ?? '';
    label.append(select);
    fields.append(label);
  }
  return fields;
}

function renderWebPolicy() {
  const rows = categoryOptions.map(([category, name, icon]) => {
    const row = node('li');
    const heading = node('div');
    heading.className = 'feature-line';
    const summary = node('div');
    summary.className = 'feature-item';
    const select = node('select');
    const label = node('label', name);
    if (category === 'uncategorized') {
      select.id = 'unknownDomain';
      select.append(new Option('Chặn', 'block_with_review'), new Option('Theo lịch', 'timed'), new Option('Cho phép', 'allow'));
      select.value = policy.default_unknown_domain_action;
    } else {
      select.id = 'category-' + category;
      select.append(new Option('Chặn', 'block'), new Option('Theo lịch', 'timed'), new Option('Cho phép', 'allow'));
      select.value = categoryAction(category);
    }
    label.htmlFor = select.id;
    summary.append(featureIcon(icon, 'info'), label);
    heading.append(summary, select);
    const hours = categoryWindowEditor(category, name);
    select.onchange = () => { hours.hidden = select.value !== 'timed'; };
    select.onchange();
    row.append(heading, hours);
    return row;
  });
  $('webPolicyCategories').replaceChildren(...rows);
}

$('categoryFilterEnabled').onchange = () => {
  $('categoryRules').disabled = !$('categoryFilterEnabled').checked;
};

$('domainCategory').append(...webCategories.map(([key, label]) => new Option(label, key)));
$('domainAction').onchange = () => {
  $('domainCategoryField').hidden = $('domainAction').value !== 'category';
};
// Lời giải thích cũ thuộc về hành động cũ. Khi phụ huynh đổi hành động mà chưa viết lại thì bỏ trống.
function clearStaleReason(rule, actionId, reasonId) {
  if (rule?.reason && $(actionId).value !== rule.action && $(reasonId).value.trim() === rule.reason) $(reasonId).value = '';
}
$('domainAction').addEventListener('change', () =>
  clearStaleReason(domainDraft.find(row => row.id === editingDomainId), 'domainAction', 'domainReason'));
$('appAction').addEventListener('change', () =>
  clearStaleReason(policy.application_rules.find(row => row.id === appEditingId), 'appAction', 'appReason'));

function resetDomainForm() {
  editingDomainId = null;
  $('domainForm').reset();
  $('domainAction').onchange();
  $('domainEditor').open = false;
  $('domainEditorLabel').textContent = 'Thêm quy tắc';
  $('addDomain').textContent = 'Thêm vào danh sách lọc';
}

function renderDomains() {
  for (const [action, container] of [['allow', 'domainAllowlist'], ['block', 'domainBlocklist'],
    ['category', 'domainClassifications']]) {
    const rows = domainDraft.filter(rule => rule.action === action).map(rule => {
      const row = node('li');
      row.dataset.ruleId = rule.id;
      const summary = node('div');
      summary.className = 'feature-line';
      const status = action === 'category' ? webCategories.find(([key]) => key === rule.category)[1] : actionName(action);
      summary.append(node('strong', rule.domain), badge(status, {allow:'success', block:'danger', category:'info'}[action]));
      row.append(summary, node('small', rule.include_subdomains ? 'Gồm tên miền con' : 'Chỉ tên miền này'));
      if (rule.reason) row.append(node('p', rule.reason));
      const actions = node('div');
      actions.className = 'feature-actions';
      if (action !== 'category') {
        const target = action === 'block' ? 'allow' : 'block';
        const label = action === 'block' ? 'Ngưng chặn' : 'Chặn';
        const toggle = button(label, () => toggleDomainRule(rule, target));
        toggle.setAttribute('aria-label', label + ' ' + rule.domain);
        actions.append(toggle);
      }
      actions.append(button('Sửa', async () => {
        editingDomainId = rule.id;
        $('domainName').value = rule.domain;
        $('domainAction').value = rule.action;
        $('domainAction').onchange();
        if (rule.action === 'category') $('domainCategory').value = rule.category;
        $('domainReason').value = rule.reason || '';
        $('domainChildren').checked = rule.include_subdomains;
        $('domainEditorLabel').textContent = 'Sửa quy tắc';
        $('addDomain').textContent = 'Cập nhật danh sách lọc';
        $('domainEditor').open = true;
        $('domainName').focus();
      }), button('Xóa', async () => {
        domainDraft = domainDraft.filter(entry => entry.id !== rule.id);
        if (editingDomainId === rule.id) resetDomainForm();
        renderDomains();
        setPolicyFeedback('filterSaveState', 'Đã xóa quy tắc khỏi danh sách lọc. Bấm “Lưu thay đổi” để áp dụng.');
        $('domainEditorLabel').focus();
      }));
      row.append(actions);
      return row;
    });
    $(container).replaceChildren(...(rows.length ? rows : [node('li', 'Chưa có tên miền.')]));
  }
}

function focusDomainRule(id, label) {
  const row = [...document.querySelectorAll('#domainAllowlist li, #domainBlocklist li')]
    .find(item => item.dataset.ruleId === id);
  (row?.querySelector('button') || $(label)).focus();
}

// "Chặn" / "Ngưng chặn" on a saved website rule saves at once, like the application toggle.
// Other unsaved filter edits stay in the draft; a rule that only exists in the draft is toggled there.
function toggleDomainRule(rule, target) {
  const saved = policy.domain_rules.find(row => row.id === rule.id);
  if (!saved || saved.action !== rule.action) {
    Object.assign(rule, {action:target, reason:null});
    renderDomains();
    setPolicyFeedback('filterSaveState', 'Đã cập nhật danh sách lọc. Bấm “Lưu thay đổi” để áp dụng.');
    focusDomainRule(rule.id, 'domainEditorLabel');
    return;
  }
  const clean = JSON.stringify(domainDraft) === JSON.stringify(policy.domain_rules);
  return saveEditor('filterSaveState', draft => {
    Object.assign(draft.domain_rules.find(row => row.id === rule.id), {action:target, reason:null});
  }, () => {
    if (clean) domainDraft = structuredClone(policy.domain_rules);
    else {
      const pending = domainDraft.find(row => row.id === rule.id);
      if (pending) Object.assign(pending, {action:target, reason:null});
    }
    renderDomains();
  }).then(() => focusDomainRule(rule.id, 'domainEditorLabel'));
}

function renderFilters() {
  const filters = policy.f2 || {};
  renderWebPolicy();
  $('categoryFilterEnabled').checked = policy.access?.category_filter_enabled ?? true;
  $('categoryFilterEnabled').onchange();
  $('blockDoh').checked = filters.block_doh ?? true;
  $('dohEndpoints').value = (filters.doh_endpoints || []).join('\n');
  $('schools').value = (filters.verified_schools || []).join('\n');
  for (const [provider, id] of Object.entries(providers)) {
    $(id).checked = policy.safesearch.enabled && policy.safesearch.providers.includes(provider);
  }
  const exceptions = policy.permanent_exceptions.filter(rule => rule.kind === 'domain');
  $('safetyExceptions').replaceChildren(...exceptions.map(rule => node('li', rule.subject + ' · ' + rule.source)));
  $('safetyExceptions').hidden = !exceptions.length;
  resetDomainForm();
  domainDraft = structuredClone(policy.domain_rules);
  renderDomains();
}

function normalizedDomain(value) {
  const invalid = 'Nhập tên miền hợp lệ, ví dụ example.org.';
  const input = value.trim().replace(/\.$/, '');
  if (!input || /[\s/:?#@%\\]/.test(input)) throw Error(invalid);
  let domain;
  try {
    domain = new URL('https://' + input).hostname;
  } catch {
    throw Error(invalid);
  }
  const labels = domain.split('.');
  if (domain.length > 253 || labels.length < 2 || /^\d+$/.test(labels.at(-1)) ||
      labels.some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) throw Error(invalid);
  return domain;
}

$('cancelDomain').onclick = () => {
  resetDomainForm();
  $('domainEditorLabel').focus();
};
$('domainForm').onsubmit = event => {
  event.preventDefault();
  if (policySaving) return;
  try {
    const domain = normalizedDomain($('domainName').value);
    const existing = domainDraft.find(rule => rule.domain === domain);
    if (editingDomainId && existing && editingDomainId !== existing.id) throw Error('Tên miền đã có trong danh sách lọc.');
    const rule = editingDomainId ? domainDraft.find(row => row.id === editingDomainId) : existing;
    const values = {
      domain, action:$('domainAction').value, include_subdomains:$('domainChildren').checked,
      reason:$('domainReason').value.trim() || null,
    };
    values.category = values.action === 'category' ? $('domainCategory').value :
      rule?.action === 'category' ? 'uncategorized' : rule?.category || 'uncategorized';
    if (rule) Object.assign(rule, values);
    else domainDraft.push({id:crypto.randomUUID(), ...values});
    renderDomains();
    resetDomainForm();
    const message = rule ? 'Đã cập nhật ' + domain : 'Đã thêm ' + domain + ' vào danh sách lọc';
    setPolicyFeedback('filterSaveState', message + '. Bấm “Lưu thay đổi” để áp dụng.');
    $('saveFilters').focus();
  } catch (error) {
    setPolicyFeedback('filterSaveState', error.message, 'danger');
    $('domainName').focus();
  }
};
