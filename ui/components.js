/**
 * Custom Desktop UI Components for OpenGuard Kids (Pure Vanilla ES6+, Zero Native OS Widgets)
 * - EditorialSelect
 * - TactileToggle
 * - NumericStepper
 * - SegmentedControl
 * - PrecisionSlider
 * - createKbdCap
 */

const SVG_NS = "http://www.w3.org/2000/svg";

const ICON_PATHS = {
  shield: [
    "M12 3l7 3v5c0 4.8-3 8.9-7 10-4-1.1-7-5.2-7-10V6l7-3z",
    "M9.5 12.2l1.8 1.8 3.4-3.6",
  ],
  "chevron-down": ["M6 9l6 6 6-6"],
  check: ["M5 12.5l4.2 4.2L19 7"],
  globe: [
    "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z",
    "M3.6 9h16.8",
    "M3.6 15h16.8",
    "M12 3a13.5 13.5 0 0 1 0 18",
    "M12 3a13.5 13.5 0 0 0 0 18",
  ],
  play: ["M7 5.5v13l11-6.5-11-6.5z"],
  stop: ["M6.5 6.5h11v11h-11z"],
  refresh: [
    "M20 11a8 8 0 0 0-13.7-5.3L4 8",
    "M4 4v4h4",
    "M4 13a8 8 0 0 0 13.7 5.3L20 16",
    "M20 20v-4h-4",
  ],
  package: [
    "M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3z",
    "M12 12l8-4.5",
    "M12 12v9",
    "M12 12L4 7.5",
    "M16 5.25L8 9.75",
  ],
  link: [
    "M10 13.5a4.5 4.5 0 0 0 6.4 0l2.1-2.1a4.5 4.5 0 0 0-6.4-6.4l-1.2 1.2",
    "M14 10.5a4.5 4.5 0 0 0-6.4 0l-2.1 2.1a4.5 4.5 0 0 0 6.4 6.4l1.2-1.2",
  ],
  lock: [
    "M6.5 10.5h11a1.5 1.5 0 0 1 1.5 1.5v7a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 5 19v-7a1.5 1.5 0 0 1 1.5-1.5z",
    "M8.5 10.5V7.5a3.5 3.5 0 0 1 7 0v3",
  ],
  "lock-open": [
    "M6.5 10.5h11a1.5 1.5 0 0 1 1.5 1.5v7a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 5 19v-7a1.5 1.5 0 0 1 1.5-1.5z",
    "M8.5 10.5V7.5a3.5 3.5 0 0 1 6.8-1.1",
  ],
  clock: [
    "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z",
    "M12 7.5V12l3 2",
  ],
  sun: [
    "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z",
    "M12 2.5v2",
    "M12 19.5v2",
    "M4.9 4.9l1.4 1.4",
    "M17.7 17.7l1.4 1.4",
    "M2.5 12h2",
    "M19.5 12h2",
    "M4.9 19.1l1.4-1.4",
    "M17.7 6.3l1.4-1.4",
  ],
  moon: ["M19.5 14.2A7.5 7.5 0 0 1 9.8 4.5a7.5 7.5 0 1 0 9.7 9.7z"],
  copy: [
    "M9 9h10v11H9z",
    "M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1",
  ],
  trash: [
    "M4.5 7h15",
    "M9.5 4h5",
    "M7 7l1 12.5a1 1 0 0 0 1 .9h6a1 1 0 0 0 1-.9L17 7",
  ],
  folder: [
    "M3.5 6.5a1.5 1.5 0 0 1 1.5-1.5h4.2l1.8 2h8a1.5 1.5 0 0 1 1.5 1.5v9a1.5 1.5 0 0 1-1.5 1.5H5a1.5 1.5 0 0 1-1.5-1.5v-11z",
  ],
  terminal: [
    "M4.5 6.5h15a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1h-15a1 1 0 0 1-1-1v-9a1 1 0 0 1 1-1z",
    "M7.5 10l2.5 2-2.5 2",
    "M12 14h4",
  ],
  alert: [
    "M12 3.8L21 19H3L12 3.8z",
    "M12 9.5v4.5",
    "M12 16.6h.01",
  ],
  phone: [
    "M6.5 4.5h3l1.5 4-2 1.5a11 11 0 0 0 5 5l1.5-2 4 1.5v3a1.5 1.5 0 0 1-1.6 1.5A14 14 0 0 1 5 6.1 1.5 1.5 0 0 1 6.5 4.5z",
  ],
  x: ["M6 6l12 12", "M18 6l-12 12"],
  minus: ["M5 12h14"],
  plus: ["M12 5v14", "M5 12h14"],
  laptop: [
    "M5 6.5h14a1 1 0 0 1 1 1V16H4V7.5a1 1 0 0 1 1-1z",
    "M2.5 16h19l-1.2 2.5H3.7L2.5 16z",
  ],
  server: [
    "M4 5.5h16a1 1 0 0 1 1 1v4a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-4a1 1 0 0 1 1-1z",
    "M4 13.5h16a1 1 0 0 1 1 1v4a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-4a1 1 0 0 1 1-1z",
    "M7 8.5h.01",
    "M7 16.5h.01",
  ],
};

export function createSvgIcon(name, className = "ui-icon") {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.55");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  if (className) svg.setAttribute("class", className);

  const paths = ICON_PATHS[name] || ICON_PATHS.shield;
  for (const d of paths) {
    const p = document.createElementNS(SVG_NS, "path");
    p.setAttribute("d", d);
    svg.appendChild(p);
  }
  return svg;
}

export function createKbdCap(keys) {
  const kbd = document.createElement("kbd");
  kbd.className = "kbd-cap";
  kbd.textContent = String(keys || "");
  return kbd;
}

export function createEditorialSelect({
  options = [],
  value = "",
  placeholder = "Chọn mục...",
  disabled = false,
  ariaLabel = "Bộ chọn",
  onChange = () => {},
} = {}) {
  let currentOpts = Array.isArray(options) ? options.slice() : [];
  let currentVal = value;
  let isOpen = false;
  let activeIdx = 0;
  let isDisabled = Boolean(disabled);

  const root = document.createElement("div");
  root.className = "editorial-select";

  const trigger = document.createElement("button");
  trigger.type = "button";
  trigger.className = "es-trigger";
  trigger.setAttribute("aria-haspopup", "listbox");
  trigger.setAttribute("aria-expanded", "false");
  trigger.setAttribute("aria-label", ariaLabel);

  const labelWrap = document.createElement("span");
  labelWrap.className = "es-value-wrap";
  const labelSpan = document.createElement("span");
  labelSpan.className = "es-label";
  const metaSpan = document.createElement("span");
  metaSpan.className = "es-meta-pill";
  labelWrap.append(labelSpan, metaSpan);

  const chevron = createSvgIcon("chevron-down", "ui-icon es-chevron");
  trigger.append(labelWrap, chevron);

  const menu = document.createElement("div");
  menu.className = "es-menu";
  menu.setAttribute("role", "listbox");
  menu.setAttribute("aria-hidden", "true");

  root.append(trigger, menu);

  const optionEls = new Map();

  function syncTrigger() {
    const found = currentOpts.find((o) => String(o.value) === String(currentVal));
    if (found) {
      labelSpan.textContent = found.label;
      labelSpan.classList.remove("is-placeholder");
      if (found.meta) {
        metaSpan.textContent = found.meta;
        metaSpan.hidden = false;
      } else {
        metaSpan.textContent = "";
        metaSpan.hidden = true;
      }
    } else {
      labelSpan.textContent = placeholder;
      labelSpan.classList.add("is-placeholder");
      metaSpan.textContent = "";
      metaSpan.hidden = true;
    }
    trigger.disabled = isDisabled;
  }

  function renderOptions() {
    const prevKeys = Array.from(optionEls.keys()).join("|");
    const nextKeys = currentOpts.map((o) => `${o.value}:${o.label}:${o.meta || ""}`).join("|");
    if (prevKeys === nextKeys) {
      for (const opt of currentOpts) {
        const item = optionEls.get(String(opt.value));
        if (item) {
          const sel = String(opt.value) === String(currentVal);
          item.classList.toggle("is-selected", sel);
          item.setAttribute("aria-selected", sel ? "true" : "false");
        }
      }
      syncTrigger();
      return;
    }

    optionEls.clear();
    const frag = document.createDocumentFragment();
    currentOpts.forEach((opt, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "es-option";
      btn.setAttribute("role", "option");
      const sel = String(opt.value) === String(currentVal);
      btn.setAttribute("aria-selected", sel ? "true" : "false");
      if (sel) btn.classList.add("is-selected");

      const left = document.createElement("span");
      left.className = "es-opt-label";
      left.textContent = opt.label;

      const right = document.createElement("span");
      right.className = "es-opt-right";
      if (opt.meta) {
        const pill = document.createElement("span");
        pill.className = "es-meta-pill";
        pill.textContent = opt.meta;
        right.appendChild(pill);
      }
      const chk = createSvgIcon("check", "ui-icon es-check");
      right.appendChild(chk);

      btn.append(left, right);
      btn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        selectIndex(idx);
      });
      optionEls.set(String(opt.value), btn);
      frag.appendChild(btn);
    });
    if (currentOpts.length === 0) {
      const empty = document.createElement("div");
      empty.className = "es-empty";
      empty.textContent = placeholder;
      frag.appendChild(empty);
    }
    menu.replaceChildren(frag);
    syncTrigger();
  }

  function setOpen(next) {
    if (isDisabled) next = false;
    isOpen = Boolean(next);
    root.classList.toggle("is-open", isOpen);
    menu.setAttribute("aria-hidden", isOpen ? "false" : "true");
    trigger.setAttribute("aria-expanded", isOpen ? "true" : "false");
    if (isOpen) {
      const idx = currentOpts.findIndex((o) => String(o.value) === String(currentVal));
      activeIdx = idx >= 0 ? idx : 0;
      highlightActive();
    }
  }

  function highlightActive() {
    currentOpts.forEach((opt, idx) => {
      const el = optionEls.get(String(opt.value));
      if (el) el.classList.toggle("is-active", idx === activeIdx);
    });
  }

  function selectIndex(idx) {
    if (idx < 0 || idx >= currentOpts.length) return;
    const chosen = currentOpts[idx];
    const changed = String(chosen.value) !== String(currentVal);
    currentVal = chosen.value;
    renderOptions();
    setOpen(false);
    trigger.focus();
    if (changed) {
      onChange(chosen.value, chosen);
    }
  }

  trigger.addEventListener("click", (ev) => {
    ev.stopPropagation();
    setOpen(!isOpen);
  });

  trigger.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
      ev.preventDefault();
      if (!isOpen) {
        setOpen(true);
        return;
      }
      const dir = ev.key === "ArrowDown" ? 1 : -1;
      activeIdx = (activeIdx + dir + Math.max(1, currentOpts.length)) % Math.max(1, currentOpts.length);
      highlightActive();
    } else if (ev.key === "Enter" || ev.key === " ") {
      if (isOpen) {
        ev.preventDefault();
        selectIndex(activeIdx);
      }
    } else if (ev.key === "Escape" && isOpen) {
      ev.preventDefault();
      setOpen(false);
    }
  });

  document.addEventListener("click", (ev) => {
    if (isOpen && !root.contains(ev.target)) {
      setOpen(false);
    }
  });

  renderOptions();

  return {
    el: root,
    getValue: () => currentVal,
    setValue(val) {
      currentVal = val;
      renderOptions();
    },
    setOptions(nextOpts, nextVal = currentVal) {
      currentOpts = Array.isArray(nextOpts) ? nextOpts.slice() : [];
      currentVal = nextVal;
      renderOptions();
    },
    setDisabled(flag) {
      isDisabled = Boolean(flag);
      if (isDisabled) setOpen(false);
      syncTrigger();
    },
  };
}

export function createTactileToggle({
  label = "",
  description = "",
  checked = false,
  badge = "",
  badgeTone = "warn",
  disabled = false,
  onChange = () => {},
} = {}) {
  let state = Boolean(checked);
  let isDisabled = Boolean(disabled);

  const row = document.createElement("button");
  row.type = "button";
  row.className = "tactile-toggle-row";
  row.setAttribute("role", "switch");
  row.setAttribute("aria-checked", state ? "true" : "false");

  const textCol = document.createElement("span");
  textCol.className = "tt-text";

  const headline = document.createElement("span");
  headline.className = "tt-headline";

  const lbl = document.createElement("span");
  lbl.className = "tt-label";
  lbl.textContent = label;
  headline.appendChild(lbl);

  const badgeEl = document.createElement("span");
  badgeEl.className = `tt-badge tone-${badgeTone}`;
  if (badge) {
    badgeEl.textContent = badge;
  } else {
    badgeEl.hidden = true;
  }
  headline.appendChild(badgeEl);
  textCol.appendChild(headline);

  if (description) {
    const desc = document.createElement("span");
    desc.className = "tt-desc";
    desc.textContent = description;
    textCol.appendChild(desc);
  }

  const track = document.createElement("span");
  track.className = "tt-track";
  const thumb = document.createElement("span");
  thumb.className = "tt-thumb";
  track.appendChild(thumb);

  row.append(textCol, track);

  function sync() {
    row.classList.toggle("is-checked", state);
    row.setAttribute("aria-checked", state ? "true" : "false");
    row.disabled = isDisabled;
  }

  row.addEventListener("click", () => {
    if (isDisabled) return;
    state = !state;
    sync();
    onChange(state);
  });

  sync();

  return {
    el: row,
    getChecked: () => state,
    setChecked(next) {
      state = Boolean(next);
      sync();
    },
    setDisabled(flag) {
      isDisabled = Boolean(flag);
      sync();
    },
  };
}

export function createNumericStepper({
  value = 8443,
  min = 1024,
  max = 65535,
  step = 1,
  unit = "",
  ariaLabel = "Giá trị số",
  onChange = () => {},
} = {}) {
  let currentVal = clampNum(value, min, max);
  let holdDelay = null;
  let holdTimer = null;

  function clampNum(v, lo, hi) {
    const n = Number.parseInt(String(v), 10);
    if (Number.isNaN(n)) return lo;
    return Math.min(hi, Math.max(lo, n));
  }

  const root = document.createElement("div");
  root.className = "numeric-stepper";

  const decBtn = document.createElement("button");
  decBtn.type = "button";
  decBtn.className = "ns-btn ns-dec";
  decBtn.setAttribute("aria-label", `Giảm ${ariaLabel}`);
  decBtn.appendChild(createSvgIcon("minus", "ui-icon ns-icon"));

  const center = document.createElement("div");
  center.className = "ns-center";

  const input = document.createElement("input");
  input.type = "text";
  input.inputMode = "numeric";
  input.className = "ns-input";
  input.setAttribute("aria-label", ariaLabel);
  input.value = String(currentVal);

  const unitEl = document.createElement("span");
  unitEl.className = "ns-unit";
  unitEl.textContent = unit;
  if (!unit) unitEl.hidden = true;

  center.append(input, unitEl);

  const incBtn = document.createElement("button");
  incBtn.type = "button";
  incBtn.className = "ns-btn ns-inc";
  incBtn.setAttribute("aria-label", `Tăng ${ariaLabel}`);
  incBtn.appendChild(createSvgIcon("plus", "ui-icon ns-icon"));

  root.append(decBtn, center, incBtn);

  function sync() {
    input.value = String(currentVal);
    decBtn.disabled = currentVal <= min;
    incBtn.disabled = currentVal >= max;
  }

  let edgeTimer = null;
  function pulseEdge() {
    root.classList.remove("is-edge-limit");
    void root.offsetWidth;
    root.classList.add("is-edge-limit");
    if (edgeTimer) clearTimeout(edgeTimer);
    edgeTimer = setTimeout(() => {
      root.classList.remove("is-edge-limit");
    }, 160);
  }

  function commit(next, emit = true) {
    const rawNum = Number.parseInt(String(next), 10);
    if (!Number.isNaN(rawNum) && (rawNum < min || rawNum > max)) {
      pulseEdge();
    }
    const clamped = clampNum(next, min, max);
    const changed = clamped !== currentVal;
    currentVal = clamped;
    sync();
    if (emit && changed) {
      onChange(currentVal);
    }
  }

  input.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowUp") {
      ev.preventDefault();
      if (currentVal >= max) pulseEdge();
      else commit(currentVal + step, true);
    } else if (ev.key === "ArrowDown") {
      ev.preventDefault();
      if (currentVal <= min) pulseEdge();
      else commit(currentVal - step, true);
    } else if (ev.key === "Enter") {
      commit(input.value, true);
      input.blur();
    }
  });

  function stopHold() {
    if (holdDelay) {
      clearTimeout(holdDelay);
      holdDelay = null;
    }
    if (holdTimer) {
      clearInterval(holdTimer);
      holdTimer = null;
    }
  }

  function bindHold(btn, delta) {
    btn.addEventListener("pointerdown", (ev) => {
      if (btn.disabled) return;
      ev.preventDefault();
      commit(currentVal + delta, true);
      stopHold();
      holdDelay = setTimeout(() => {
        holdTimer = setInterval(() => {
          commit(currentVal + delta, true);
        }, 65);
      }, 360);
    });
    btn.addEventListener("pointerup", stopHold);
    btn.addEventListener("pointercancel", stopHold);
    btn.addEventListener("pointerleave", stopHold);
  }

  bindHold(decBtn, -step);
  bindHold(incBtn, step);

  input.addEventListener("blur", () => {
    commit(input.value, true);
  });

  sync();

  return {
    el: root,
    getValue: () => currentVal,
    setValue(next) {
      commit(next, false);
    },
  };
}

export function createSegmentedControl({
  options = [],
  value = "",
  ariaLabel = "Bộ chọn phân đoạn",
  onChange = () => {},
} = {}) {
  let currentOpts = Array.isArray(options) ? options.slice() : [];
  let currentVal = value;
  const btnMap = new Map();

  const root = document.createElement("div");
  root.className = "segmented-control";
  root.setAttribute("role", "radiogroup");
  root.setAttribute("aria-label", ariaLabel);

  const thumb = document.createElement("span");
  thumb.className = "seg-thumb is-no-thumb-anim";
  thumb.setAttribute("aria-hidden", "true");
  root.appendChild(thumb);
  let hasPlacedThumb = false;

  function positionThumb() {
    const activeBtn = btnMap.get(String(currentVal));
    if (!activeBtn || root.offsetWidth === 0) {
      thumb.style.opacity = "0";
      return;
    }
    if (!hasPlacedThumb) {
      thumb.classList.add("is-no-thumb-anim");
    }
    const left = activeBtn.offsetLeft;
    const width = activeBtn.offsetWidth;
    thumb.style.width = `${width}px`;
    thumb.style.transform = `translate3d(${left}px, 0, 0)`;
    thumb.style.opacity = "1";
    if (!hasPlacedThumb) {
      void thumb.offsetWidth;
      hasPlacedThumb = true;
      requestAnimationFrame(() => thumb.classList.remove("is-no-thumb-anim"));
    }
  }

  function render() {
    const prevKeys = Array.from(btnMap.keys()).join("|");
    const nextKeys = currentOpts.map((o) => String(o.value)).join("|");
    if (prevKeys === nextKeys) {
      for (const opt of currentOpts) {
        const b = btnMap.get(String(opt.value));
        if (b) {
          const sel = String(opt.value) === String(currentVal);
          b.classList.toggle("is-active", sel);
          b.setAttribute("aria-checked", sel ? "true" : "false");
        }
      }
      requestAnimationFrame(positionThumb);
      return;
    }

    btnMap.clear();
    const frag = document.createDocumentFragment();
    frag.appendChild(thumb);
    for (const opt of currentOpts) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "seg-btn";
      btn.setAttribute("role", "radio");
      const sel = String(opt.value) === String(currentVal);
      btn.setAttribute("aria-checked", sel ? "true" : "false");
      if (sel) btn.classList.add("is-active");
      btn.textContent = opt.label;
      btn.addEventListener("click", () => {
        if (String(opt.value) === String(currentVal)) return;
        currentVal = opt.value;
        render();
        onChange(opt.value, opt);
      });
      btnMap.set(String(opt.value), btn);
      frag.appendChild(btn);
    }
    root.replaceChildren(frag);
    requestAnimationFrame(positionThumb);
  }

  if (typeof ResizeObserver !== "undefined") {
    const ro = new ResizeObserver(() => positionThumb());
    ro.observe(root);
  }

  render();

  return {
    el: root,
    getValue: () => currentVal,
    setValue(next) {
      currentVal = next;
      render();
    },
    setOptions(nextOpts, nextVal = currentVal) {
      currentOpts = Array.isArray(nextOpts) ? nextOpts.slice() : [];
      currentVal = nextVal;
      render();
    },
  };
}

export function createPrecisionSlider({
  value = 45,
  min = 15,
  max = 120,
  step = 5,
  unit = "s",
  ticks = ["15s", "60s", "120s"],
  ariaLabel = "Thanh trượt tinh chỉnh",
  onChange = () => {},
} = {}) {
  let currentVal = snap(value);
  let dragging = false;

  function snap(v) {
    const num = Number(v);
    if (Number.isNaN(num)) return min;
    const clamped = Math.min(max, Math.max(min, num));
    const snapped = Math.round((clamped - min) / step) * step + min;
    return Math.min(max, Math.max(min, snapped));
  }

  const root = document.createElement("div");
  root.className = "precision-slider";

  const track = document.createElement("div");
  track.className = "ps-track";
  track.setAttribute("role", "slider");
  track.setAttribute("tabindex", "0");
  track.setAttribute("aria-label", ariaLabel);
  track.setAttribute("aria-valuemin", String(min));
  track.setAttribute("aria-valuemax", String(max));

  const rail = document.createElement("div");
  rail.className = "ps-rail";

  const fill = document.createElement("div");
  fill.className = "ps-fill";

  const thumbSlot = document.createElement("div");
  thumbSlot.className = "ps-thumb-slot";
  const thumb = document.createElement("div");
  thumb.className = "ps-thumb";
  thumbSlot.appendChild(thumb);

  rail.appendChild(fill);
  track.append(rail, thumbSlot);

  const ticksRow = document.createElement("div");
  ticksRow.className = "ps-ticks";
  const tickLeft = document.createElement("span");
  tickLeft.className = "ps-tick ps-tick-left";
  tickLeft.textContent = ticks[0] ?? `${min}${unit}`;

  const tickMid = document.createElement("span");
  tickMid.className = "ps-tick ps-tick-mid";
  tickMid.textContent = ticks[1] ?? `${Math.round((min + max) / 2)}${unit}`;

  const tickRight = document.createElement("span");
  tickRight.className = "ps-tick ps-tick-right";
  tickRight.textContent = ticks[2] ?? `${max}${unit}`;

  ticksRow.append(tickLeft, tickMid, tickRight);
  root.append(track, ticksRow);

  function syncVisual() {
    const pct = max > min ? (currentVal - min) / (max - min) : 0;
    const clampedPct = Math.max(0, Math.min(1, pct));
    root.style.setProperty("--ps-ratio", clampedPct.toFixed(4));
    track.setAttribute("aria-valuenow", String(currentVal));
    track.setAttribute("aria-valuetext", `${currentVal}${unit}`);
  }

  function updateFromClientX(clientX) {
    const rect = rail.getBoundingClientRect();
    if (rect.width <= 0) return;
    const ratio = Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
    const next = snap(min + ratio * (max - min));
    if (next !== currentVal) {
      currentVal = next;
      syncVisual();
      onChange(currentVal);
    }
  }

  track.addEventListener("pointerdown", (ev) => {
    dragging = true;
    root.classList.add("is-dragging");
    if (track.setPointerCapture) {
      try {
        track.setPointerCapture(ev.pointerId);
      } catch (_err) {
        // ignore synthetic event capture failures
      }
    }
    updateFromClientX(ev.clientX);
  });

  track.addEventListener("pointermove", (ev) => {
    if (!dragging) return;
    updateFromClientX(ev.clientX);
  });

  function endDrag() {
    if (!dragging) return;
    dragging = false;
    root.classList.remove("is-dragging");
  }

  track.addEventListener("pointerup", endDrag);
  track.addEventListener("pointercancel", endDrag);

  track.addEventListener("keydown", (ev) => {
    let next = currentVal;
    if (ev.key === "ArrowRight" || ev.key === "ArrowUp") next = currentVal + step;
    else if (ev.key === "ArrowLeft" || ev.key === "ArrowDown") next = currentVal - step;
    else if (ev.key === "Home") next = min;
    else if (ev.key === "End") next = max;
    else return;
    ev.preventDefault();
    const clamped = snap(next);
    if (clamped !== currentVal) {
      currentVal = clamped;
      syncVisual();
      onChange(currentVal);
    }
  });

  syncVisual();

  return {
    el: root,
    getValue: () => currentVal,
    setValue(next) {
      currentVal = snap(next);
      syncVisual();
    },
  };
}
