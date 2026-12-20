import {
  createEditorialSelect,
  createNumericStepper,
  createPrecisionSlider,
  createSegmentedControl,
  createSvgIcon,
  createTactileToggle,
} from "./components.js";
import {
  createFestiveMusicController,
  createFestiveSnowController,
} from "./festive.js";

const MAX_LOG_NODES = 500;
const MODE_TITLES = {
  localhost: "Chạy đơn máy (Localhost)",
  "lan-parent": "Máy Mẹ — LAN / VM",
  "lan-child": "Máy Con — Dịch vụ & Ghép đôi",
  "child-locked": "Bảng Điều Khiển Của Trẻ",
};

const el = {
  workspace: document.getElementById("workspace"),
  topbarQuickMount: document.getElementById("topbar-quick-mount"),
  topbarChip: document.getElementById("topbar-chip"),
  topbarModePill: document.getElementById("topbar-mode-pill"),
  topbarModeText: document.getElementById("topbar-mode-text"),
  seasonSwitch: document.getElementById("season-switch"),
  musicCtrl: document.getElementById("music-ctrl"),
  musicMute: document.getElementById("music-mute"),
  musicVolume: document.getElementById("music-volume"),
  musicVolumeValue: document.getElementById("music-volume-value"),
  themeSwitch: document.getElementById("theme-switch"),
  sidebarHeading: document.getElementById("sidebar-heading"),
  sidebarEnvTag: document.getElementById("sidebar-env-tag"),
  modeAccordion: document.getElementById("mode-accordion"),
  childLockedSummary: document.getElementById("child-locked-summary"),
  btnPrimary: document.getElementById("btn-primary"),
  btnPrimaryIcon: document.getElementById("btn-primary-icon"),
  btnPrimaryLabel: document.getElementById("btn-primary-label"),
  btnStop: document.getElementById("btn-stop"),
  btnStopLabel: document.getElementById("btn-stop-label"),
  secondaryActions: document.getElementById("secondary-actions"),
  statusTitle: document.getElementById("status-title"),
  statusSubtitle: document.getElementById("status-subtitle"),
  tier1Pill: document.getElementById("tier1-pill"),
  tier1PillText: document.getElementById("tier1-pill-text"),
  statusProgressWrap: document.getElementById("status-progress-wrap"),
  progressLabel: document.getElementById("progress-label"),
  progressValue: document.getElementById("progress-value"),
  progressFill: document.getElementById("progress-fill"),
  metricOrigin: document.getElementById("metric-origin"),
  metricSecondKey: document.getElementById("metric-second-key"),
  metricSecondVal: document.getElementById("metric-second-val"),
  metricThirdKey: document.getElementById("metric-third-key"),
  metricThirdVal: document.getElementById("metric-third-val"),
  demoPwValue: document.getElementById("demo-pw-value"),
  btnPwToggle: document.getElementById("btn-pw-toggle"),
  btnPwCopy: document.getElementById("btn-pw-copy"),
  btnPwReset: document.getElementById("btn-pw-reset"),
  btnUseTailscale: document.getElementById("btn-use-tailscale"),
  btnOpenChildDemo: document.getElementById("btn-open-child-demo"),
  vmStatusReadout: document.getElementById("vm-status-readout"),
  inputVmName: document.getElementById("input-vm-name"),
  inputVmCheckpoint: document.getElementById("input-vm-checkpoint"),
  btnVmStart: document.getElementById("btn-vm-start"),
  btnVmRestore: document.getElementById("btn-vm-restore"),
  btnVmCheckpoint: document.getElementById("btn-vm-checkpoint"),
  btnVmConsole: document.getElementById("btn-vm-console"),
  btnVmStop: document.getElementById("btn-vm-stop"),
  simLockBanner: document.getElementById("sim-lock-banner"),
  simLockText: document.getElementById("sim-lock-text"),
  btnDismissSimLock: document.getElementById("btn-dismiss-sim-lock"),
  errorBanner: document.getElementById("error-banner"),
  errorBannerText: document.getElementById("error-banner-text"),
  btnCloseError: document.getElementById("btn-close-error"),
  tabsBar: document.getElementById("tabs-bar"),
  tabThumb: document.getElementById("tab-thumb"),
  tabPanelsStage: document.getElementById("tab-panels-stage"),
  inputOrigin: document.getElementById("input-origin"),
  inputPin: document.getElementById("input-pin"),
  inputCaPem: document.getElementById("input-ca-pem"),
  readyTimeoutReadout: document.getElementById("ready-timeout-readout"),
  inputChildCode: document.getElementById("input-child-code"),
  childSavedDesc: document.getElementById("child-saved-desc"),
  childTaskHint: document.getElementById("child-task-hint"),
  childHistoryList: document.getElementById("child-history-list"),
  logCard: document.getElementById("log-card"),
  logHeader: document.getElementById("log-header"),
  logCount: document.getElementById("log-count"),
  logPreview: document.getElementById("log-preview"),
  logList: document.getElementById("log-list"),
  btnCopyLog: document.getElementById("btn-copy-log"),
  btnClearLog: document.getElementById("btn-clear-log"),
  btnToggleLog: document.getElementById("btn-toggle-log"),
  modalBackdrop: document.getElementById("modal-backdrop"),
  modalTitle: document.getElementById("modal-title"),
  modalDesc: document.getElementById("modal-desc"),
  modalUnlockFields: document.getElementById("modal-unlock-fields"),
  modalDomainFields: document.getElementById("modal-domain-fields"),
  modalAccountFields: document.getElementById("modal-account-fields"),
  accountUser: document.getElementById("account-user"),
  accountPass: document.getElementById("account-pass"),
  accountPass2: document.getElementById("account-pass2"),
  accountTargetLan: document.getElementById("account-target-lan"),
  accountTargetLocal: document.getElementById("account-target-local"),
  accountHint: document.getElementById("account-hint"),
  accountList: document.getElementById("account-list"),
  accountListStatus: document.getElementById("account-list-status"),
  modalDeleteFields: document.getElementById("modal-delete-fields"),
  deleteAccountLabel: document.getElementById("delete-account-label"),
  deleteAccountConfirm: document.getElementById("delete-account-confirm"),
  unlockUser: document.getElementById("unlock-user"),
  unlockPass: document.getElementById("unlock-pass"),
  unlockOtp: document.getElementById("unlock-otp"),
  reportDomainInput: document.getElementById("report-domain-input"),
  modalError: document.getElementById("modal-error"),
  btnModalClose: document.getElementById("btn-modal-close"),
  btnModalCancel: document.getElementById("btn-modal-cancel"),
  btnModalSubmit: document.getElementById("btn-modal-submit"),
};

let appState = null;
let reqSeq = 0;
let seasonTouched = false;
let hydrated = false;
let hydrating = false;
let prevServerRunning = false;
let activeTabId = "connect";
let prevTabIndex = 0;
let settingsDebounceTimer = null;
let modalCloseTimer = null;
let modalKind = "";
let unlockIntent = "unlock";
let tabBtnMap = new Map();
let tabThumbPlaced = false;
let secondaryBtnKey = "";
const tabPanelEls = Array.from(document.querySelectorAll(".tab-panel"));
const modeCards = Array.from(document.querySelectorAll(".mode-item"));
const festiveSnow = createFestiveSnowController();
let accountsLoading = false;
let pendingAccountDelete = null;
let musicTouched = false;
let musicSaveTimer = null;
const festiveMusic = createFestiveMusicController({
  getApi,
  onExternalSeasonChange: (nextSeason) => {
    seasonTouched = true;
    if (appState) {
      appState.season = nextSeason;
      if (appState.config) appState.config.season = nextSeason;
    }
    applySeasonVisual(nextSeason, true, true);
  },
});

// Custom component instances
const topbarViewSelect = createEditorialSelect({
  ariaLabel: "Chuyển bảng nhanh",
  options: [
    { value: "connect", label: "Kết nối & Mạng" },
    { value: "pairing", label: "Tài khoản phụ huynh" },
    { value: "tools", label: "Đóng gói & Kiểm thử" },
  ],
  value: "connect",
  onChange: (val) => activateTab(val),
});
el.topbarQuickMount.appendChild(topbarViewSelect.el);

const portPresetCtrl = createSegmentedControl({
  ariaLabel: "Cấu hình cổng nhanh",
  options: [
    { value: "8443", label: "Mặc định 8443" },
    { value: "9443", label: "Cổng 9443" },
    { value: "custom", label: "Tùy chỉnh" },
  ],
  value: "8443",
  onChange: (preset) => {
    const nextPort = preset === "8443" ? 8443 : preset === "9443" ? 9443 : portStepper.getValue();
    portStepper.setValue(nextPort);
    optimisticUpdateConfig({ port_preset: preset, port: nextPort });
    commitSettings({ port_preset: preset, port: nextPort }, true);
  },
});
document.getElementById("ctrl-port-preset").appendChild(portPresetCtrl.el);

const lanHostSelect = createEditorialSelect({
  ariaLabel: "Địa chỉ IP LAN Máy Mẹ",
  placeholder: "Chọn IP LAN...",
  options: [],
  value: "",
  onChange: (val) => {
    optimisticUpdateConfig({ lan_host: val });
    commitSettings({ lan_host: val }, true);
  },
});
document.getElementById("ctrl-lan-host").appendChild(lanHostSelect.el);

const portStepper = createNumericStepper({
  ariaLabel: "Cổng HTTPS Server",
  value: 8443,
  min: 1024,
  max: 65535,
  step: 1,
  unit: "port",
  onChange: (port) => {
    const preset = port === 8443 ? "8443" : port === 9443 ? "9443" : "custom";
    portPresetCtrl.setValue(preset);
    optimisticUpdateConfig({ port, port_preset: preset });
    commitSettings({ port, port_preset: preset }, false);
  },
});
document.getElementById("ctrl-port-stepper").appendChild(portStepper.el);

const readySlider = createPrecisionSlider({
  ariaLabel: "Ngưỡng chờ Server sẵn sàng",
  value: 45,
  min: 15,
  max: 120,
  step: 5,
  unit: "s",
  ticks: ["15s", "60s", "120s"],
  onChange: (val) => {
    el.readyTimeoutReadout.textContent = `${val} giây`;
    optimisticUpdateConfig({ ready_timeout: val });
    commitSettings({ ready_timeout: val }, false);
  },
});
document.getElementById("ctrl-ready-slider").appendChild(readySlider.el);

const autoBrowserToggle = createTactileToggle({
  label: "Tự mở trình duyệt khi khởi động",
  description: "Mở bảng điều khiển Web ngay sau khi dịch vụ sẵn sàng.",
  checked: true,
  onChange: (checked) => {
    optimisticUpdateConfig({ auto_open_browser: checked });
    commitSettings({ auto_open_browser: checked }, true);
  },
});
document.getElementById("ctrl-auto-browser").appendChild(autoBrowserToggle.el);

const autoExportToggle = createTactileToggle({
  label: "Tự xuất thư mục Máy Con khi chạy LAN",
  description: "Cập nhật OpenGuardKids-ChildInstaller với chứng chỉ SAN mới nhất.",
  checked: true,
  onChange: (checked) => {
    optimisticUpdateConfig({ auto_export_lan: checked });
    commitSettings({ auto_export_lan: checked }, true);
  },
});
document.getElementById("ctrl-auto-export").appendChild(autoExportToggle.el);


const pytestScopeCtrl = createSegmentedControl({
  ariaLabel: "Phạm vi kiểm thử",
  options: [
    { value: "quick", label: "Nhanh" },
    { value: "full", label: "Đầy đủ" },
  ],
  value: "quick",
  onChange: (val) => {
    optimisticUpdateConfig({ pytest_scope: val });
    commitSettings({ pytest_scope: val }, true);
  },
});
document.getElementById("ctrl-pytest-scope").appendChild(pytestScopeCtrl.el);

const childTaskSelect = createEditorialSelect({
  ariaLabel: "Nhiệm vụ thưởng giờ",
  placeholder: "Chưa có nhiệm vụ mở",
  options: [],
  value: "",
});
document.getElementById("ctrl-child-task-select").appendChild(childTaskSelect.el);

function getApi() {
  return window.pywebview && window.pywebview.api ? window.pywebview.api : null;
}

function showError(msg) {
  if (!msg) {
    el.errorBanner.hidden = true;
    return;
  }
  el.errorBannerText.textContent = String(msg);
  el.errorBanner.hidden = false;
}

function applyThemeVisual(theme, animate = false) {
  const next = theme === "dark" ? "dark" : "light";
  try {
    localStorage.setItem("ogk-theme", next);
  } catch (_e) {
    // ignore storage quota errors
  }

  const applyDOM = () => {
    document.documentElement.dataset.theme = next;
    el.themeSwitch.setAttribute("aria-checked", next === "dark" ? "true" : "false");
    festiveSnow.refreshPalette();
  };

  if (!animate) {
    applyDOM();
    return;
  }

  if (typeof document.startViewTransition === "function") {
    const vt = document.startViewTransition(applyDOM);
    if (vt && vt.ready && vt.ready.catch) vt.ready.catch(() => {});
    if (vt && vt.finished && vt.finished.catch) vt.finished.catch(() => {});
  } else {
    document.documentElement.classList.add("is-theme-transitioning");
    applyDOM();
    setTimeout(() => {
      document.documentElement.classList.remove("is-theme-transitioning");
    }, 440);
  }
}

function applySeasonVisual(season, animate = false, fromSync = false) {
  const next = season === "christmas" ? "christmas" : "default";
  const isChristmas = next === "christmas";
  if (fromSync && document.documentElement.dataset.season === next) {
    return;
  }
  try {
    localStorage.setItem("ogk-season", next);
  } catch (_e) {
    // ignore storage quota errors
  }

  const applyDOM = () => {
    document.documentElement.dataset.season = next;
    if (el.seasonSwitch) {
      const label = isChristmas ? "Tắt chế độ Giáng sinh" : "Bật chế độ Giáng sinh";
      el.seasonSwitch.setAttribute("aria-pressed", isChristmas ? "true" : "false");
      el.seasonSwitch.setAttribute("aria-label", label);
      el.seasonSwitch.title = label;
    }
    festiveSnow.sync();
    if (!fromSync) {
      festiveMusic.sync();
    }
  };

  if (!animate) {
    applyDOM();
    return;
  }

  if (typeof document.startViewTransition === "function") {
    const vt = document.startViewTransition(applyDOM);
    if (vt && vt.ready && vt.ready.catch) vt.ready.catch(() => {});
    if (vt && vt.finished && vt.finished.catch) vt.finished.catch(() => {});
  } else {
    document.documentElement.classList.add("is-theme-transitioning");
    applyDOM();
    setTimeout(() => {
      document.documentElement.classList.remove("is-theme-transitioning");
    }, 440);
  }
}

function computeOptimisticCapabilities(mode, prevCaps) {
  const childLocked = Boolean(appState && appState.child_locked);
  const serverRunning = Boolean(appState && appState.server_running);
  const serverStarting = Boolean(appState && appState.server_starting);
  const childRunning = Boolean(appState && appState.child_running);
  const childProfileSaved = Boolean(appState && appState.child_profile_saved);
  const genre = childLocked ? "child-locked" : mode;
  const base = Object.assign({}, prevCaps || {});
  base.genre = genre;
  base.mode = mode;
  base.show_mode_sidebar = !childLocked;
  base.needs_lan_host = !childLocked && mode === "lan-parent";
  base.needs_port = !childLocked && (mode === "localhost" || mode === "lan-parent");
  base.needs_browser_toggle = !childLocked;
  base.needs_auto_export_lan = !childLocked && mode === "lan-parent";
  base.needs_ready_timeout = !childLocked && (mode === "localhost" || mode === "lan-parent");
  base.needs_origin_trust = !childLocked;
  base.needs_pairing_admin = !childLocked && (mode === "localhost" || mode === "lan-parent");
  base.needs_child_setup = !childLocked && mode === "lan-child";
  base.needs_packaging_tools = !childLocked;
  base.needs_pytest_runner = !childLocked && (mode === "localhost" || mode === "lan-parent");
  base.needs_parent_password = !childLocked && (mode === "localhost" || mode === "lan-parent");
  base.needs_hyperv_vm = !childLocked && mode === "lan-parent" && Boolean(appState && appState.hyperv && appState.hyperv.supported);
  base.needs_child_console = childLocked;

  if (childLocked) {
    base.tabs = [
      { id: "child_tasks", label: "Nhiệm vụ & Hỗ trợ" },
      { id: "child_history", label: "Lịch sử hôm nay" },
    ];
  } else if (mode === "lan-child") {
    base.tabs = [
      { id: "connect", label: "Máy Mẹ & Kết nối" },
      { id: "pairing", label: "Ghép đôi Máy Con" },
      { id: "tools", label: "Dịch vụ & Đóng gói" },
    ];
  } else {
    base.tabs = [
      { id: "connect", label: "Kết nối & Mạng" },
      { id: "pairing", label: "Tài khoản phụ huynh" },
      { id: "tools", label: "Đóng gói & Kiểm thử" },
    ];
  }

  if (!childLocked && mode === "lan-child") {
    base.primary_action = { id: "open_child_installer", label: "Cài Dịch vụ Windows", icon: "shield", disabled: false };
    base.secondary_actions = childProfileSaved
      ? [
          { id: childRunning ? "lock_child_console" : "run_saved_child", label: childRunning ? "Mở Bảng của trẻ" : "Chạy hồ sơ đã lưu", icon: "play", disabled: false },
          { id: "open_child_web", label: "Mở Web của trẻ", icon: "globe", disabled: false },
        ]
      : [{ id: "focus_pairing_tab", label: "Ghép đôi mã 8 ký tự", icon: "link", disabled: false }];
  } else if (!childLocked) {
    base.primary_action = serverRunning
      ? { id: "open_parent_web", label: "Mở bảng điều khiển web", icon: "globe", disabled: false }
      : {
          id: "start_mode",
          label: serverStarting ? "Đang khởi động Server..." : mode === "lan-parent" ? "Bật Máy Mẹ LAN" : "Khởi chạy & Mở Web",
          icon: "play",
          disabled: serverStarting,
        };
    base.secondary_actions = serverRunning
      ? [
          { id: "restart_server", label: "Khởi động lại", icon: "refresh", disabled: serverStarting },
          { id: "export_zip", label: "Xuất gói .zip", icon: "package", disabled: false },
        ]
      : [{ id: "export_zip", label: "Xuất gói Máy Con (.zip)", icon: "package", disabled: false }];
  }
  return base;
}

function optimisticUpdateConfig(patch) {
  if (!appState || !appState.config) return;
  Object.assign(appState.config, patch);
}

function commitSettings(patch, immediate = false) {
  const api = getApi();
  if (!api) return;
  if (settingsDebounceTimer) {
    clearTimeout(settingsDebounceTimer);
    settingsDebounceTimer = null;
  }
  const mySeq = ++reqSeq;
  const dispatch = async () => {
    try {
      const resp = await api.update_settings(patch, mySeq);
      if (resp && resp.seq === reqSeq) {
        applySnapshot(resp);
      }
    } catch (err) {
      showError(err && err.message ? err.message : String(err));
    }
  };
  if (immediate) {
    dispatch();
  } else {
    settingsDebounceTimer = setTimeout(dispatch, 180);
  }
}

function applyCapabilityVisibility(caps) {
  const capEls = document.querySelectorAll("[data-cap]");
  capEls.forEach((node) => {
    const key = node.dataset.cap;
    const show = Boolean(caps && caps[key]);
    const wasHidden = node.hidden;
    node.hidden = !show;
    if (hydrated && wasHidden && show && document.documentElement.classList.contains("is-hydrated")) {
      node.classList.remove("is-cap-entering");
      void node.offsetWidth;
      node.classList.add("is-cap-entering");
    }
  });
}

function renderTabs(tabs) {
  if (!Array.isArray(tabs) || tabs.length === 0) return;
  const nextKeys = tabs.map((t) => `${t.id}:${t.label}`).join("|");
  const curKeys = Array.from(tabBtnMap.entries())
    .map(([id, b]) => `${id}:${b.textContent}`)
    .join("|");

  if (nextKeys !== curKeys) {
    tabBtnMap.clear();
    tabThumbPlaced = false;
    el.tabThumb.classList.add("is-no-thumb-anim");
    const frag = document.createDocumentFragment();
    frag.appendChild(el.tabThumb);
    for (const t of tabs) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "tab-btn";
      btn.dataset.tabId = t.id;
      btn.setAttribute("role", "tab");
      btn.textContent = t.label;
      btn.addEventListener("click", () => activateTab(t.id));
      tabBtnMap.set(t.id, btn);
      frag.appendChild(btn);
    }
    el.tabsBar.replaceChildren(frag);
  }

  const validIds = tabs.map((t) => t.id);
  if (!validIds.includes(activeTabId)) {
    activeTabId = validIds[0];
  }
  topbarViewSelect.setOptions(
    tabs.map((t) => ({ value: t.id, label: t.label })),
    activeTabId
  );
  activateTab(activeTabId, false);
}

function positionTabThumb() {
  const activeBtn = tabBtnMap.get(activeTabId);
  if (!activeBtn) return;
  if (!tabThumbPlaced) {
    el.tabThumb.classList.add("is-no-thumb-anim");
  }
  el.tabThumb.style.width = `${activeBtn.offsetWidth}px`;
  el.tabThumb.style.transform = `translate3d(${activeBtn.offsetLeft}px, 0, 0)`;
  if (!tabThumbPlaced) {
    void el.tabThumb.offsetWidth;
    tabThumbPlaced = true;
    requestAnimationFrame(() => el.tabThumb.classList.remove("is-no-thumb-anim"));
  }
}

function syncTabPanelsHeight() {
  let maxH = 0;
  for (const panel of tabPanelEls) {
    const pid = panel.dataset.panelId;
    const isRelevant = tabBtnMap.has(pid);
    if (!isRelevant) continue;
    const h = panel.scrollHeight;
    if (h > maxH) maxH = h;
  }
  if (maxH > 0) {
    el.tabPanelsStage.style.height = `${maxH}px`;
  }
}

function activateTab(tabId, syncTopSelect = true) {
  if (tabId === "pairing" && activeTabId !== "pairing" && hydrated) loadParentAccounts();
  const tabs = Array.from(tabBtnMap.keys());
  const nextIdx = Math.max(0, tabs.indexOf(tabId));
  const dirLeft = nextIdx < prevTabIndex;
  prevTabIndex = nextIdx;
  activeTabId = tabId;

  tabBtnMap.forEach((btn, id) => {
    const sel = id === tabId;
    btn.classList.toggle("is-active", sel);
    btn.setAttribute("aria-selected", sel ? "true" : "false");
  });

  for (const panel of tabPanelEls) {
    const sel = panel.dataset.panelId === tabId;
    panel.classList.toggle("is-dir-left", !sel && dirLeft);
    panel.classList.toggle("is-active", sel);
    panel.setAttribute("aria-hidden", sel ? "false" : "true");
  }

  if (syncTopSelect) {
    topbarViewSelect.setValue(tabId);
  }
  requestAnimationFrame(() => {
    positionTabThumb();
    syncTabPanelsHeight();
  });
}

function renderActionDock(caps) {
  const pri = (caps && caps.primary_action) || { id: "start_mode", label: "Khởi chạy & Mở Web", icon: "play", disabled: false };
  el.btnPrimary.dataset.actionId = pri.id;
  el.btnPrimary.disabled = Boolean(pri.disabled);
  el.btnPrimaryIcon.replaceChildren(createSvgIcon(pri.icon || "play", "ui-icon"));
  el.btnPrimaryLabel.textContent = pri.label;

  const stop = (caps && caps.stop_action) || { visible: true, enabled: false, label: "Dừng Server" };
  el.btnStop.hidden = !stop.visible;
  el.btnStop.disabled = !stop.enabled;
  el.btnStopLabel.textContent = stop.label || "Dừng Server";

  const secList = Array.isArray(caps && caps.secondary_actions) ? caps.secondary_actions.slice(0, 2) : [];
  el.secondaryActions.hidden = secList.length === 0;
  el.secondaryActions.classList.toggle("is-single", secList.length === 1);

  const nextKey = secList.map((s) => `${s.id}:${s.label}:${Boolean(s.disabled)}`).join("|");
  if (nextKey !== secondaryBtnKey) {
    secondaryBtnKey = nextKey;
    const frag = document.createDocumentFragment();
    for (const item of secList) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "action-btn btn-secondary";
      btn.disabled = Boolean(item.disabled);
      btn.appendChild(createSvgIcon(item.icon || "package", "ui-icon"));
      const sp = document.createElement("span");
      sp.className = "btn-label";
      sp.textContent = item.label;
      btn.appendChild(sp);
      btn.addEventListener("click", () => handleDockAction(item.id));
      frag.appendChild(btn);
    }
    el.secondaryActions.replaceChildren(frag);
  }
}

function formatClock(sec) {
  if (sec === null || sec === undefined) return "--:--";
  const n = Math.max(0, Number(sec) || 0);
  const mins = Math.floor(n / 60);
  const s = n % 60;
  return `${String(mins).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

function setPillState(pillEl, textEl, tone, text) {
  pillEl.className = `status-pill is-${tone}`;
  textEl.textContent = text;
}

function renderStatusTier(state) {
  const caps = state.capabilities || {};
  const genre = caps.genre || state.mode || "localhost";
  const sys = state.system_status || {};
  const cs = state.child_snapshot || {};

  el.statusTitle.textContent = MODE_TITLES[genre] || "Trung tâm điều khiển";

  if (caps.needs_child_console) {
    const cname = cs.child_name || "Hồ sơ thử nghiệm";
    el.statusSubtitle.textContent = `${cname} · ${cs.online ? "Đang kết nối Máy Mẹ" : "Ngoại tuyến / Chờ đồng bộ"}`;
    const tone = cs.simulated_locked ? "danger" : cs.online ? "ok" : "warn";
    const pillTxt = cs.simulated_locked ? "Đang khóa tạm" : cs.online ? "Đang hoạt động" : "Ngoại tuyến";
    setPillState(el.topbarModePill, el.topbarModeText, tone, "Chế độ Trẻ em");
    setPillState(el.tier1Pill, el.tier1PillText, tone, pillTxt);

    el.statusProgressWrap.hidden = false;
    const rem = cs.remaining_sec;
    const used = Number(cs.used_sec || 0);
    const total = rem !== null && rem !== undefined ? Number(rem) + used : Math.max(used, 1);
    const pct = rem !== null && rem !== undefined && total > 0 ? Math.min(100, Math.round((Number(rem) / total) * 100)) : 0;
    el.progressLabel.textContent = "Thời lượng còn lại hôm nay";
    el.progressValue.textContent = formatClock(rem);
    el.progressFill.style.transform = `scaleX(${(pct / 100).toFixed(4)})`;

    el.metricOrigin.textContent = state.child_web_url || state.effective_origin || "";
    el.metricOrigin.title = el.metricOrigin.textContent;
    el.metricSecondKey.textContent = "Đã dùng hôm nay";
    el.metricSecondVal.textContent = formatClock(used);
    el.metricThirdKey.textContent = "Chính sách";
    el.metricThirdVal.textContent = `v${cs.policy_version || 0}`;

    if (cs.simulated_locked) {
      el.simLockBanner.hidden = false;
      el.simLockText.textContent = cs.lock_notice || "Hết thời gian sử dụng trong ngày.";
    } else {
      el.simLockBanner.hidden = true;
    }
  } else {
    el.statusProgressWrap.hidden = true;
    el.simLockBanner.hidden = true;
    el.statusSubtitle.textContent =
      genre === "lan-parent"
        ? "Phát chứng chỉ LAN/VM và phục vụ các Máy Con qua HTTPS."
        : genre === "lan-child"
          ? "Thiết lập Windows Service chuẩn hoặc ghép đôi mô phỏng an toàn."
          : "Máy chủ FastAPI cục bộ cùng Web Dashboard điều khiển toàn diện.";

    let tone = "idle";
    let statusText = "Sẵn sàng";
    if (state.server_starting) {
      tone = "warn";
      statusText = "Đang khởi động";
    } else if (state.server_running) {
      tone = "ok";
      statusText = "Server đang chạy";
    } else if (state.child_running) {
      tone = "ok";
      statusText = "Máy Con đang chạy";
    }

    setPillState(el.topbarModePill, el.topbarModeText, tone, MODE_TITLES[genre] || "Sẵn sàng");
    setPillState(el.tier1Pill, el.tier1PillText, tone, statusText);

    const effOrigin = state.effective_origin || "https://localhost:8443";
    const brOrigin = state.browser_origin || effOrigin;
    el.metricOrigin.textContent = brOrigin !== effOrigin ? `${brOrigin} (Agent: ${effOrigin})` : effOrigin;
    el.metricOrigin.title = el.metricOrigin.textContent;
    el.metricSecondKey.textContent = "Gói Máy Con (.zip)";
    el.metricSecondVal.textContent = sys.child_zip_ready ? "Đã đóng gói .zip" : sys.bundle_ready ? "Sẵn sàng thư mục" : "Chưa đóng gói";
    el.metricThirdKey.textContent = "Dịch vụ Windows";
    const svcState = sys.child_service_state || "Chưa cài đặt";
    el.metricThirdVal.textContent = svcState !== "Chưa cài đặt" ? svcState : sys.venv_ready ? "Chưa cài (Sẵn .venv)" : "Chưa cài đặt";

    const pw = state.demo_password || {};
    if (el.demoPwValue) {
      el.demoPwValue.textContent = pw.display || "chưa biết · bấm Đặt lại";
    }
    if (el.btnPwToggle) {
      el.btnPwToggle.textContent = pw.shown && pw.known ? "Ẩn" : "Hiện";
      el.btnPwToggle.disabled = Boolean(pw.busy) || !pw.known;
    }
    if (el.btnPwCopy) {
      el.btnPwCopy.disabled = Boolean(pw.busy) || !pw.known;
    }
    if (el.btnPwReset) {
      el.btnPwReset.disabled = Boolean(pw.busy);
      el.btnPwReset.textContent = pw.busy ? "Đang đặt lại..." : "Đặt lại";
    }
  }

  const svcChip = sys.child_service_state && sys.child_service_state !== "Chưa cài đặt" ? sys.child_service_state : "";
  el.topbarChip.hidden = !svcChip;
  if (svcChip) {
    el.topbarChip.textContent = `Service: ${svcChip}`;
  }
  el.sidebarEnvTag.textContent = state.server_running ? "Đang chạy" : "Sẵn sàng";
}

function renderListsAndControls(state) {
  const cfg = state.config || {};
  const cs = state.child_snapshot || {};
  const prof = state.child_profile || {};

  // Config controls
  portPresetCtrl.setValue(cfg.port_preset || "8443");
  portStepper.setValue(cfg.port || 8443);
  readySlider.setValue(cfg.ready_timeout || 45);
  el.readyTimeoutReadout.textContent = `${cfg.ready_timeout || 45} giây`;
  autoBrowserToggle.setChecked(cfg.auto_open_browser !== false);
  autoExportToggle.setChecked(cfg.auto_export_lan !== false);
  pytestScopeCtrl.setValue(cfg.pytest_scope || "quick");

  const lans = Array.isArray(state.lan_candidates) ? state.lan_candidates.slice() : [];
  if (cfg.lan_host && !lans.some((c) => c.ip === cfg.lan_host)) {
    lans.unshift({ ip: cfg.lan_host, adapter: "Đã chọn" });
  }
  lanHostSelect.setOptions(
    lans.map((c) => ({
      value: c.ip || "",
      label: c.ip || "",
      meta: c.adapter || c.source || "",
    })),
    cfg.lan_host || ""
  );
  lanHostSelect.setDisabled(Boolean(state.server_running || state.server_starting));
  if (el.btnUseTailscale) {
    el.btnUseTailscale.disabled = Boolean(state.server_running || state.server_starting);
  }

  const hv = state.hyperv || {};
  if (el.vmStatusReadout && hv.status) {
    el.vmStatusReadout.textContent = hv.status;
  }
  if (el.inputVmName && document.activeElement !== el.inputVmName) {
    el.inputVmName.value = cfg.vm_name || hv.vm_name || "OGK-Child-A";
  }
  if (el.inputVmCheckpoint && document.activeElement !== el.inputVmCheckpoint && !el.inputVmCheckpoint.value) {
    const cps = Array.isArray(hv.checkpoints) ? hv.checkpoints : [];
    el.inputVmCheckpoint.value = cps[0] || "clean-ready";
  }
  for (const btn of [el.btnVmStart, el.btnVmRestore, el.btnVmCheckpoint, el.btnVmConsole, el.btnVmStop]) {
    if (btn) btn.disabled = Boolean(hv.busy);
  }

  if (document.activeElement !== el.inputOrigin) el.inputOrigin.value = cfg.origin || state.effective_origin || "";
  if (document.activeElement !== el.inputPin) el.inputPin.value = cfg.pin || state.effective_pin || "";
  if (document.activeElement !== el.inputCaPem) el.inputCaPem.value = cfg.ca_pem || "";


  // Saved child summary
  el.childSavedDesc.textContent = prof.enrolled
    ? `Hồ sơ: ${prof.child_name || "Trẻ em"} · Mã máy ${(prof.device_id || "").slice(0, 8)}`
    : "Chưa có hồ sơ đã ghép đôi trên máy này.";

  // Child tasks & history
  const tasks = Array.isArray(cs.tasks) ? cs.tasks : [];
  const openTasks = tasks.filter((t) => t.status === "open" || !t.status);
  childTaskSelect.setOptions(
    openTasks.map((t) => ({
      value: t.id || "",
      label: t.title || "Nhiệm vụ",
      meta: `+${t.reward_minutes || 0}p`,
    })),
    childTaskSelect.getValue() || (openTasks[0] ? openTasks[0].id : "")
  );

  const hist = Array.isArray(cs.history) ? cs.history : [];
  const histFrag = document.createDocumentFragment();
  if (hist.length === 0) {
    const empty = document.createElement("div");
    empty.className = "compact-row";
    empty.textContent = "Chưa có yêu cầu hoặc lịch sử nào trong ngày.";
    histFrag.appendChild(empty);
  } else {
    for (const h of hist.slice(0, 8)) {
      const row = document.createElement("div");
      row.className = "compact-row";
      const left = document.createElement("span");
      left.textContent = h.summary || h.kind || "Yêu cầu";
      const right = document.createElement("span");
      right.className = "mono-num";
      right.textContent = h.status || "";
      row.append(left, right);
      histFrag.appendChild(row);
    }
  }
  el.childHistoryList.replaceChildren(histFrag);

  setLogCollapsed(Boolean(cfg.log_collapsed), false);
}

function renderMusicControls() {
  if (!el.musicCtrl) return;
  const { volume, muted } = festiveMusic.getLevels();
  const pct = Math.round(volume * 100);
  const silent = muted || pct === 0;
  el.musicCtrl.classList.toggle("is-muted", silent);
  el.musicMute.setAttribute("aria-pressed", silent ? "true" : "false");
  const label = silent ? "Bật tiếng nhạc" : "Tắt tiếng nhạc";
  el.musicMute.setAttribute("aria-label", label);
  el.musicMute.title = label;
  if (document.activeElement !== el.musicVolume) el.musicVolume.value = String(pct);
  el.musicVolume.setAttribute("aria-valuetext", silent ? `Đã tắt tiếng (${pct}%)` : `${pct}%`);
  el.musicVolumeValue.textContent = `${pct}%`;
}

function saveMusicLevels(immediate) {
  const { volume, muted } = festiveMusic.getLevels();
  if (musicSaveTimer) clearTimeout(musicSaveTimer);
  const dispatch = () => {
    musicSaveTimer = null;
    const api = getApi();
    if (!api || typeof api.update_settings !== "function") return;
    // Persist only: the reply snapshot is not applied, so a slow save never moves the slider back.
    api.update_settings({ music_volume: Math.round(volume * 100), music_muted: muted }, 0).catch(() => {});
  };
  if (immediate) dispatch();
  else musicSaveTimer = setTimeout(dispatch, 250);
}

function applySavedMusicLevels(cfg) {
  if (musicTouched || !cfg) return;
  if (cfg.music_volume !== undefined) festiveMusic.setVolume(Number(cfg.music_volume) / 100);
  if (cfg.music_muted !== undefined) festiveMusic.setMuted(Boolean(cfg.music_muted));
  renderMusicControls();
}

function applySnapshot(snapshot) {
  if (!snapshot) return;
  applySavedMusicLevels(snapshot.config);
  const wasHydrated = hydrated;
  const wasServerRunning = prevServerRunning;
  appState = snapshot;
  hydrated = true;
  prevServerRunning = Boolean(snapshot.server_running);

  if (snapshot.theme) {
    applyThemeVisual(snapshot.theme, false);
  }
  const snapSeason = snapshot.season || (snapshot.config && snapshot.config.season);
  if (snapSeason && !seasonTouched) {
    applySeasonVisual(snapSeason, false);
  } else if (!wasServerRunning && snapshot.server_running) {
    festiveMusic.sync();
  }

  const caps = snapshot.capabilities || {};
  const genre = caps.genre || snapshot.mode || "localhost";
  el.workspace.dataset.genre = genre;

  el.modeAccordion.hidden = !caps.show_mode_sidebar;
  el.childLockedSummary.hidden = Boolean(caps.show_mode_sidebar);
  el.sidebarHeading.textContent = caps.show_mode_sidebar ? "Phương thức hoạt động" : "Chế độ bảo vệ đang bật";

  const activeMode = caps.mode || snapshot.mode || "localhost";
  for (const card of modeCards) {
    const sel = card.dataset.mode === activeMode;
    card.classList.toggle("is-selected", sel);
    card.setAttribute("aria-selected", sel ? "true" : "false");
  }

  applyCapabilityVisibility(caps);
  renderTabs(caps.tabs);
  renderActionDock(caps);
  renderStatusTier(snapshot);
  renderListsAndControls(snapshot);

  if (Array.isArray(snapshot.logs) && el.logList.children.length === 0 && snapshot.logs.length > 0) {
    appendLogLines(snapshot.logs);
  }

  requestAnimationFrame(() => {
    syncTabPanelsHeight();
    positionTabThumb();
    if (!wasHydrated) {
      requestAnimationFrame(() => {
        document.documentElement.classList.add("is-hydrated");
      });
    }
  });
}

function appendLogLines(lines) {
  if (!Array.isArray(lines) || lines.length === 0) return;
  const animateBatch = lines.length < 15 && document.documentElement.classList.contains("is-hydrated");
  const frag = document.createDocumentFragment();
  let lastText = "";
  for (const raw of lines) {
    const text = String(raw || "").trimEnd();
    if (!text) continue;
    const div = document.createElement("div");
    div.className = animateBatch ? "log-line is-log-enter" : "log-line";
    div.textContent = text;
    frag.appendChild(div);
    lastText = text;
  }
  el.logList.appendChild(frag);
  while (el.logList.children.length > MAX_LOG_NODES) {
    el.logList.removeChild(el.logList.firstChild);
  }
  el.logCount.textContent = String(el.logList.children.length);
  if (lastText) el.logPreview.textContent = lastText;
  el.logList.scrollTop = el.logList.scrollHeight;
}

function setLogCollapsed(collapsed, persist = true) {
  const isCol = Boolean(collapsed);
  el.logCard.classList.toggle("is-collapsed", isCol);
  el.logHeader.setAttribute("aria-expanded", isCol ? "false" : "true");
  el.btnToggleLog.textContent = isCol ? "Mở rộng" : "Thu gọn";
  if (persist) {
    optimisticUpdateConfig({ log_collapsed: isCol });
    commitSettings({ log_collapsed: isCol }, true);
  }
}

async function handleDockAction(actionId) {
  const api = getApi();
  if (!api) return;
  showError("");
  const mySeq = ++reqSeq;
  try {
    switch (actionId) {
      case "start_mode": {
        if (appState) {
          appState.server_starting = true;
          renderActionDock(computeOptimisticCapabilities(appState.mode, appState.capabilities));
          renderStatusTier(appState);
        }
        const snap = await api.start_mode(appState ? appState.mode : "", mySeq);
        if (snap && snap.seq === reqSeq) applySnapshot(snap);
        break;
      }
      case "restart_server": {
        const snap = await api.restart_server(mySeq);
        if (snap && snap.seq === reqSeq) applySnapshot(snap);
        break;
      }
      case "open_parent_web":
        await api.open_web_url("parent");
        break;
      case "open_child_web":
        await api.open_web_url("child");
        break;
      case "open_child_installer":
        await api.open_child_installer_subprocess();
        break;
      case "export_zip":
        await api.export_child_zip();
        break;
      case "copy_fw": {
        const cmd = await api.get_firewall_command();
        await api.copy_text(cmd, "lệnh mở Firewall");
        break;
      }
      case "focus_pairing_tab":
        activateTab("pairing");
        el.inputChildCode.focus();
        break;
      case "run_saved_child": {
        const snap = await api.pair_child_demo("", true, true);
        applySnapshot(snap);
        break;
      }
      case "lock_child_console": {
        const snap = await api.child_action("lock_console", null);
        applySnapshot(snap);
        break;
      }
      case "child_more_time": {
        const snap = await api.child_action("more_time", null);
        applySnapshot(snap);
        break;
      }
      case "unlock_parent":
        openUnlockModal("unlock");
        break;
      default:
        break;
    }
  } catch (err) {
    if (appState) appState.server_starting = false;
    showError(err && err.message ? err.message : String(err));
    if (appState) applySnapshot(appState);
  }
}

function openUnlockModal(intent = "unlock") {
  if (modalCloseTimer) {
    clearTimeout(modalCloseTimer);
    modalCloseTimer = null;
  }
  modalKind = "unlock";
  unlockIntent = intent;
  showModalFields("unlock");
  el.modalError.hidden = true;
  el.unlockPass.value = "";
  el.unlockOtp.value = "";
  if (intent === "close") {
    el.modalTitle.textContent = "Xác thực phụ huynh để thoát";
    el.modalDesc.textContent = "Chế độ Máy Con đang bật. Nhập mật khẩu phụ huynh để dừng mô phỏng và đóng cửa sổ.";
  } else if (intent === "dismiss_sim_lock") {
    el.modalTitle.textContent = "Phụ huynh gỡ khóa tạm thời";
    el.modalDesc.textContent = "Nhập tài khoản phụ huynh để bỏ màn hình tạm khóa mô phỏng.";
  } else {
    el.modalTitle.textContent = "Mở khóa Trung tâm điều khiển";
    el.modalDesc.textContent = "Nhập mật khẩu phụ huynh để trở lại đầy đủ các chức năng quản trị.";
  }
  el.modalBackdrop.hidden = false;
  requestAnimationFrame(() => el.modalBackdrop.classList.add("is-open"));
  el.unlockPass.focus();
}

function openDomainModal() {
  if (modalCloseTimer) {
    clearTimeout(modalCloseTimer);
    modalCloseTimer = null;
  }
  modalKind = "domain";
  showModalFields("domain");
  el.modalError.hidden = true;
  el.reportDomainInput.value = "";
  el.modalTitle.textContent = "Báo trang bị chặn nhầm";
  el.modalDesc.textContent = "Nhập tên miền học tập bị chặn nhầm để gửi yêu cầu mở ngoại lệ tới bố mẹ.";
  el.modalBackdrop.hidden = false;
  requestAnimationFrame(() => el.modalBackdrop.classList.add("is-open"));
  el.reportDomainInput.focus();
}

function openResetPasswordModal() {
  if (modalCloseTimer) {
    clearTimeout(modalCloseTimer);
    modalCloseTimer = null;
  }
  modalKind = "reset_pw";
  showModalFields("");
  el.modalError.hidden = true;
  const isLan = appState && appState.mode === "lan-parent";
  const targetName = isLan ? "Server LAN / VM" : "Server cục bộ (localhost)";
  el.modalTitle.textContent = "Đặt lại mật khẩu demo.parent";
  el.modalDesc.textContent = `Tạo mật khẩu ngẫu nhiên mới cho demo.parent (${targetName})? Mật khẩu cũ sẽ hết hiệu lực và các phiên đăng nhập Web đang mở sẽ được đăng xuất.`;
  el.modalBackdrop.hidden = false;
  requestAnimationFrame(() => el.modalBackdrop.classList.add("is-open"));
  el.btnModalSubmit.focus();
}

function showModalFields(kind) {
  el.modalUnlockFields.hidden = kind !== "unlock";
  el.modalDomainFields.hidden = kind !== "domain";
  el.modalAccountFields.hidden = kind !== "account";
  el.modalDeleteFields.hidden = kind !== "delete_account";
  el.btnModalSubmit.textContent = kind === "delete_account" ? "Xóa tài khoản" : "Xác nhận";
}

function openModalShell(kind, title, desc, focusEl) {
  if (modalCloseTimer) {
    clearTimeout(modalCloseTimer);
    modalCloseTimer = null;
  }
  modalKind = kind;
  showModalFields(kind);
  el.modalError.hidden = true;
  el.modalTitle.textContent = title;
  el.modalDesc.textContent = desc;
  el.modalBackdrop.hidden = false;
  requestAnimationFrame(() => el.modalBackdrop.classList.add("is-open"));
  if (focusEl) focusEl.focus();
}

function openAccountModal() {
  el.accountUser.value = "";
  el.accountPass.value = "";
  el.accountPass2.value = "";
  const isLan = !appState || appState.mode !== "localhost";
  el.accountTargetLan.checked = isLan;
  el.accountTargetLocal.checked = !isLan;
  openModalShell(
    "account",
    "Tạo tài khoản phụ huynh",
    "Tài khoản dùng để đăng nhập trang web quản lý của Server đã chọn. " +
      "Server đó cần được bật ít nhất một lần. Mật khẩu không hiện khi gõ.",
    el.accountUser
  );
}

const SERVER_NAMES = { lan: "Server LAN / VM", localhost: "Server cục bộ (localhost)" };

function formatStamp(sec) {
  if (!sec) return "";
  return new Date(Number(sec) * 1000).toLocaleString("vi-VN", { dateStyle: "short", timeStyle: "short" });
}

function accountRow(target, acc) {
  const row = document.createElement("div");
  row.className = "account-row";
  const main = document.createElement("div");
  main.className = "account-main";
  const name = document.createElement("div");
  name.className = "account-name";
  name.append(document.createTextNode(acc.login));
  for (const [show, text] of [[acc.demo, "tài khoản mẫu"], [acc.two_step, "xác minh 2 bước"]]) {
    if (!show) continue;
    const tag = document.createElement("span");
    tag.className = "account-tag";
    tag.textContent = text;
    name.append(tag);
  }
  const meta = document.createElement("div");
  meta.className = "account-meta";
  meta.textContent = `${acc.children} hồ sơ trẻ · ${acc.devices} thiết bị · tạo ${formatStamp(acc.created_at)}` +
    (acc.last_login ? ` · đăng nhập gần nhất ${formatStamp(acc.last_login)}` : " · chưa đăng nhập");
  main.append(name, meta);
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "mini-btn account-delete";
  btn.textContent = "Xóa";
  if (acc.demo) {
    btn.disabled = true;
    btn.title = "Tài khoản mẫu được tạo lại mỗi lần bật Server. Dùng Đặt lại để đổi mật khẩu.";
  } else if (acc.children > 0) {
    btn.disabled = true;
    btn.title = "Còn hồ sơ trẻ: xóa hồ sơ trên trang web (Quyền riêng tư → Xóa dữ liệu hồ sơ này) trước.";
  } else {
    btn.title = `Xóa tài khoản ${acc.login} trên ${SERVER_NAMES[target]}`;
    btn.addEventListener("click", () => openDeleteAccountModal(target, acc.login));
  }
  row.append(main, btn);
  return row;
}

function renderParentAccounts(servers) {
  if (!el.accountList) return;
  const frag = document.createDocumentFragment();
  let total = 0;
  for (const target of ["lan", "localhost"]) {
    const title = document.createElement("div");
    title.className = "account-group-title";
    title.textContent = SERVER_NAMES[target];
    frag.append(title);
    const rows = servers ? servers[target] : null;
    if (rows && !Array.isArray(rows) && rows.error) {
      const err = document.createElement("div");
      err.className = "account-meta";
      err.textContent = "Không đọc được: " + rows.error;
      frag.append(err);
    } else if (!Array.isArray(rows)) {
      const none = document.createElement("div");
      none.className = "account-meta";
      none.textContent = "Chưa có cơ sở dữ liệu (Server này chưa được bật lần nào).";
      frag.append(none);
    } else {
      total += rows.length;
      for (const acc of rows) frag.append(accountRow(target, acc));
    }
  }
  el.accountList.replaceChildren(frag);
  el.accountListStatus.textContent =
    `${total} tài khoản phụ huynh · cập nhật ${new Date().toLocaleTimeString("vi-VN")}. Chỉ xóa được tài khoản không còn hồ sơ trẻ.`;
  requestAnimationFrame(syncTabPanelsHeight);
}

async function loadParentAccounts() {
  const api = getApi();
  if (!api || typeof api.list_parent_accounts !== "function" || accountsLoading) return;
  accountsLoading = true;
  el.accountListStatus.textContent = "Đang đọc danh sách tài khoản…";
  try {
    const res = await api.list_parent_accounts();
    renderParentAccounts(res && res.servers);
  } catch (err) {
    el.accountListStatus.textContent = "Chưa đọc được danh sách tài khoản: " + (err && err.message ? err.message : String(err));
  } finally {
    accountsLoading = false;
  }
}

function openDeleteAccountModal(target, login) {
  pendingAccountDelete = { target, login };
  el.deleteAccountConfirm.value = "";
  el.deleteAccountLabel.textContent = `Gõ lại "${login}" để xác nhận`;
  openModalShell(
    "delete_account",
    `Xóa tài khoản ${login}?`,
    `Tài khoản sẽ bị xóa khỏi ${SERVER_NAMES[target]}. Các trang web đang đăng nhập bằng tài khoản này sẽ bị đăng xuất. ` +
      "Không thể hoàn tác.",
    el.deleteAccountConfirm
  );
}

function closeModal() {
  modalKind = "";
  el.modalBackdrop.classList.remove("is-open");
  if (modalCloseTimer) clearTimeout(modalCloseTimer);
  modalCloseTimer = setTimeout(() => {
    if (!modalKind) el.modalBackdrop.hidden = true;
  }, 190);
}

async function submitModal() {
  const api = getApi();
  if (!api) return;
  el.modalError.hidden = true;
  try {
    if (modalKind === "unlock") {
      const res = await api.verify_unlock(
        el.unlockUser.value.trim(),
        el.unlockPass.value,
        el.unlockOtp.value.trim(),
        unlockIntent
      );
      if (res && res.ok) {
        closeModal();
        if (res.snapshot) applySnapshot(res.snapshot);
      } else {
        el.modalError.textContent = (res && res.message) || "Thông tin xác thực chưa chính xác.";
        el.modalError.hidden = false;
      }
    } else if (modalKind === "domain") {
      const dom = el.reportDomainInput.value.trim();
      if (!dom) {
        el.modalError.textContent = "Vui lòng nhập tên miền.";
        el.modalError.hidden = false;
        return;
      }
      const snap = await api.child_action("report_domain", { domain: dom });
      closeModal();
      applySnapshot(snap);
    } else if (modalKind === "reset_pw") {
      const snap = await api.reset_demo_parent_password();
      closeModal();
      applySnapshot(snap);
    } else if (modalKind === "delete_account") {
      const job = pendingAccountDelete;
      if (!job) return;
      if (el.deleteAccountConfirm.value.trim().toLowerCase() !== job.login) {
        el.modalError.textContent = `Hãy gõ đúng "${job.login}" để xác nhận.`;
        el.modalError.hidden = false;
        return;
      }
      el.btnModalSubmit.disabled = true;
      try {
        const res = await api.delete_parent_account(job.target, job.login, el.deleteAccountConfirm.value.trim());
        pendingAccountDelete = null;
        closeModal();
        renderParentAccounts(res && res.servers);
      } finally {
        el.btnModalSubmit.disabled = false;
      }
    } else if (modalKind === "account") {
      const user = el.accountUser.value.trim();
      if (!user || !el.accountPass.value) {
        el.modalError.textContent = "Hãy nhập tên đăng nhập và mật khẩu.";
        el.modalError.hidden = false;
        return;
      }
      if (el.accountPass.value !== el.accountPass2.value) {
        el.modalError.textContent = "Hai mật khẩu chưa khớp. Hãy nhập lại.";
        el.modalError.hidden = false;
        return;
      }
      el.btnModalSubmit.disabled = true;
      try {
        const target = el.accountTargetLocal.checked ? "localhost" : "lan";
        const snap = await api.create_parent_account(user, el.accountPass.value, el.accountPass2.value, target);
        closeModal();
        applySnapshot(snap);
        loadParentAccounts();
        if (el.accountHint) {
          const where = target === "lan" ? "Server LAN / VM" : "Server cục bộ (localhost)";
          el.accountHint.textContent = `✓ Đã tạo tài khoản ${user} trên ${where}. Bật Server đó, bấm Mở trang web quản lý rồi đăng nhập.`;
        }
      } finally {
        el.btnModalSubmit.disabled = false;
        el.accountPass.value = "";
        el.accountPass2.value = "";
      }
    }
  } catch (err) {
    el.modalError.textContent = err && err.message ? err.message : String(err);
    el.modalError.hidden = false;
  }
}

// Event bindings
modeCards.forEach((card) => {
  card.addEventListener("click", async () => {
    const mode = card.dataset.mode;
    if (!appState || appState.mode === mode || appState.child_locked) return;
    if (settingsDebounceTimer) {
      clearTimeout(settingsDebounceTimer);
      settingsDebounceTimer = null;
    }
    const mySeq = ++reqSeq;
    appState.mode = mode;
    appState.capabilities = computeOptimisticCapabilities(mode, appState.capabilities);
    applySnapshot(appState);

    const api = getApi();
    if (!api) return;
    try {
      const snap = await api.select_mode(mode, mySeq);
      if (snap && snap.seq === reqSeq) applySnapshot(snap);
    } catch (err) {
      showError(err && err.message ? err.message : String(err));
    }
  });
});

if (el.seasonSwitch) {
  el.seasonSwitch.addEventListener("click", async () => {
    const cur = document.documentElement.dataset.season === "christmas" ? "christmas" : "default";
    const next = cur === "christmas" ? "default" : "christmas";
    seasonTouched = true;
    applySeasonVisual(next, true, true);
    festiveMusic.notifyUserSeasonToggle(next);
    if (appState) {
      appState.season = next;
      if (appState.config) appState.config.season = next;
    }
    const api = getApi();
    if (api) {
      const mySeq = ++reqSeq;
      try {
        if (typeof api.set_season === "function") {
          await api.set_season(next, mySeq);
        } else if (typeof api.update_settings === "function") {
          await api.update_settings({ season: next }, mySeq);
        }
      } catch (_e) {
        // ignore offline season persistence error
      }
    }
  });
}

if (el.musicMute && el.musicVolume) {
  el.musicMute.addEventListener("click", () => {
    musicTouched = true;
    const { volume, muted } = festiveMusic.getLevels();
    if (muted || volume === 0) {
      festiveMusic.setMuted(false);
      if (volume === 0) festiveMusic.setVolume(0.56);
    } else {
      festiveMusic.setMuted(true);
    }
    renderMusicControls();
    saveMusicLevels(true);
  });
  el.musicVolume.addEventListener("input", () => {
    musicTouched = true;
    festiveMusic.setVolume(Number(el.musicVolume.value) / 100);
    renderMusicControls();
    saveMusicLevels(false);
  });
  el.musicVolume.addEventListener("change", () => saveMusicLevels(true));
}

el.themeSwitch.addEventListener("click", async () => {
  const cur = document.documentElement.dataset.theme === "dark" ? "dark" : "light";
  const next = cur === "dark" ? "light" : "dark";
  applyThemeVisual(next, true);
  if (appState) appState.theme = next;
  const api = getApi();
  if (api) {
    try {
      await api.set_theme(next, ++reqSeq);
    } catch (_e) {
      // ignore offline theme persistence error
    }
  }
});

el.btnPrimary.addEventListener("click", () => {
  const id = el.btnPrimary.dataset.actionId || "start_mode";
  handleDockAction(id);
});

el.btnStop.addEventListener("click", async () => {
  const api = getApi();
  if (!api || el.btnStop.disabled) return;
  const mySeq = ++reqSeq;
  try {
    const snap = await api.stop_services(mySeq);
    if (snap && snap.seq === reqSeq) applySnapshot(snap);
  } catch (err) {
    showError(err && err.message ? err.message : String(err));
  }
});

el.inputOrigin.addEventListener("blur", () => commitSettings({ origin: el.inputOrigin.value.trim() }, true));
el.inputPin.addEventListener("blur", () => commitSettings({ pin: el.inputPin.value.trim() }, true));
el.inputCaPem.addEventListener("blur", () => commitSettings({ ca_pem: el.inputCaPem.value.trim() }, true));

document.getElementById("btn-copy-origin").addEventListener("click", async () => {
  const api = getApi();
  if (api) await api.copy_text(el.inputOrigin.value.trim(), "Origin URL");
});

document.getElementById("btn-pick-ca").addEventListener("click", async () => {
  const api = getApi();
  if (!api) return;
  const res = await api.pick_ca_file();
  if (res && res.ok && res.snapshot) applySnapshot(res.snapshot);
});

document.getElementById("btn-parent-register").addEventListener("click", () => openAccountModal());
el.deleteAccountConfirm.addEventListener("keydown", (event) => {
  if (event.key === "Enter") submitModal();
});
document.getElementById("btn-refresh-accounts").addEventListener("click", () => loadParentAccounts());
document.getElementById("btn-open-parent-web").addEventListener("click", async () => {
  const api = getApi();
  if (!api) return;
  showError("");
  if (!appState || !appState.server_running) {
    showError("Server chưa chạy. Hãy bấm Khởi chạy / Bật Máy Mẹ trước khi mở trang web quản lý.");
    return;
  }
  try {
    await api.open_web_url("parent");
  } catch (err) {
    showError(err && err.message ? err.message : String(err));
  }
});

document.getElementById("btn-pair-demo").addEventListener("click", async () => {
  const api = getApi();
  if (!api) return;
  showError("");
  try {
    const snap = await api.pair_child_demo(el.inputChildCode.value.trim(), false, true);
    applySnapshot(snap);
  } catch (err) {
    showError(err && err.message ? err.message : String(err));
  }
});

document.getElementById("btn-run-saved-demo").addEventListener("click", async () => {
  const api = getApi();
  if (!api) return;
  showError("");
  try {
    const snap = await api.pair_child_demo("", true, true);
    applySnapshot(snap);
  } catch (err) {
    showError(err && err.message ? err.message : String(err));
  }
});

if (el.btnOpenChildDemo) {
  el.btnOpenChildDemo.addEventListener("click", async () => {
    const api = getApi();
    if (!api) return;
    showError("");
    try {
      await api.open_child_demo_subprocess();
    } catch (err) {
      showError(err && err.message ? err.message : String(err));
    }
  });
}

if (el.btnUseTailscale) {
  el.btnUseTailscale.addEventListener("click", async () => {
    const api = getApi();
    if (!api) return;
    showError("");
    try {
      const snap = await api.select_tailscale_ip();
      applySnapshot(snap);
    } catch (err) {
      showError(err && err.message ? err.message : String(err));
    }
  });
}

if (el.btnPwToggle) {
  el.btnPwToggle.addEventListener("click", async () => {
    const api = getApi();
    if (!api) return;
    try {
      const snap = await api.toggle_parent_password();
      applySnapshot(snap);
    } catch (err) {
      showError(err && err.message ? err.message : String(err));
    }
  });
}

if (el.btnPwCopy) {
  el.btnPwCopy.addEventListener("click", async () => {
    const api = getApi();
    if (!api) return;
    try {
      await api.copy_parent_password();
    } catch (err) {
      showError(err && err.message ? err.message : String(err));
    }
  });
}

if (el.btnPwReset) {
  el.btnPwReset.addEventListener("click", () => {
    openResetPasswordModal();
  });
}

if (el.inputVmName) {
  el.inputVmName.addEventListener("blur", () => commitSettings({ vm_name: el.inputVmName.value.trim() }, true));
}

for (const [btnEl, vmAct] of [
  [el.btnVmStart, "start"],
  [el.btnVmRestore, "restore"],
  [el.btnVmCheckpoint, "checkpoint"],
  [el.btnVmConsole, "console"],
  [el.btnVmStop, "stop"],
]) {
  if (btnEl) {
    btnEl.addEventListener("click", async () => {
      const api = getApi();
      if (!api) return;
      showError("");
      setLogCollapsed(false, true);
      try {
        const vmName = el.inputVmName ? el.inputVmName.value.trim() : "";
        const cpName = el.inputVmCheckpoint ? el.inputVmCheckpoint.value.trim() : "";
        const snap = await api.run_vm_action(vmAct, vmName, cpName);
        applySnapshot(snap);
      } catch (err) {
        showError(err && err.message ? err.message : String(err));
      }
    });
  }
}

document.getElementById("btn-export-zip").addEventListener("click", () => handleDockAction("export_zip"));
document.getElementById("btn-open-installer-tool").addEventListener("click", () => handleDockAction("open_child_installer"));
document.getElementById("btn-copy-firewall").addEventListener("click", () => handleDockAction("copy_fw"));

document.getElementById("btn-run-pytest").addEventListener("click", async () => {
  const api = getApi();
  if (!api) return;
  setLogCollapsed(false, true);
  try {
    const snap = await api.run_pytest(pytestScopeCtrl.getValue());
    applySnapshot(snap);
  } catch (err) {
    showError(err && err.message ? err.message : String(err));
  }
});

document.getElementById("btn-submit-task").addEventListener("click", async () => {
  const api = getApi();
  if (!api) return;
  try {
    const snap = await api.child_action("task_submit", { task_id: childTaskSelect.getValue() });
    applySnapshot(snap);
  } catch (err) {
    showError(err && err.message ? err.message : String(err));
  }
});

document.getElementById("btn-child-more-time").addEventListener("click", () => handleDockAction("child_more_time"));
document.getElementById("btn-child-report-domain").addEventListener("click", openDomainModal);
document.getElementById("btn-child-refresh").addEventListener("click", async () => {
  const api = getApi();
  if (api) applySnapshot(await api.child_action("refresh", null));
});

el.btnDismissSimLock.addEventListener("click", () => openUnlockModal("dismiss_sim_lock"));
el.btnCloseError.addEventListener("click", () => showError(""));

el.logHeader.addEventListener("click", () => {
  setLogCollapsed(!el.logCard.classList.contains("is-collapsed"), true);
});
el.btnToggleLog.addEventListener("click", (ev) => {
  ev.stopPropagation();
  setLogCollapsed(!el.logCard.classList.contains("is-collapsed"), true);
});
el.btnCopyLog.addEventListener("click", async (ev) => {
  ev.stopPropagation();
  const api = getApi();
  const txt = Array.from(el.logList.children).map((n) => n.textContent).join("\n");
  if (api) await api.copy_text(txt, "nhật ký hoạt động");
});
el.btnClearLog.addEventListener("click", async (ev) => {
  ev.stopPropagation();
  el.logList.replaceChildren();
  el.logCount.textContent = "0";
  el.logPreview.textContent = "Đã xóa nhật ký.";
  const api = getApi();
  if (api) await api.clear_logs();
});

el.btnModalClose.addEventListener("click", closeModal);
el.btnModalCancel.addEventListener("click", closeModal);
el.btnModalSubmit.addEventListener("click", submitModal);
document.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape" && !el.modalBackdrop.hidden) {
    closeModal();
  } else if (ev.key === "." && (ev.ctrlKey || ev.metaKey)) {
    if (!el.btnStop.disabled) el.btnStop.click();
  }
});
el.unlockPass.addEventListener("keydown", (ev) => {
  if (ev.key === "Enter") submitModal();
});
el.reportDomainInput.addEventListener("keydown", (ev) => {
  if (ev.key === "Enter") submitModal();
});

if (typeof ResizeObserver !== "undefined") {
  const ro = new ResizeObserver(() => syncTabPanelsHeight());
  for (const panel of tabPanelEls) {
    ro.observe(panel);
  }
}

window.__ogkPush = (payload) => {
  if (!payload) return;
  if (Array.isArray(payload.logs) && payload.logs.length > 0) {
    appendLogLines(payload.logs);
  }
  const patches = payload.patches || {};
  if (patches.error_banner && patches.error_banner.message) {
    showError(patches.error_banner.message);
  }
  if (patches.season === "christmas" || patches.season === "default") {
    seasonTouched = true;
    if (appState) {
      appState.season = patches.season;
      if (appState.config) appState.config.season = patches.season;
    }
    applySeasonVisual(patches.season, true, true);
  }
  if (patches.snapshot) {
    applySnapshot(patches.snapshot);
  }
};

window.__ogkOpenUnlockModal = (intent = "unlock") => {
  openUnlockModal(intent);
};

async function hydrateFromBackend() {
  if (hydrated || hydrating) return hydrated;
  const api = getApi();
  if (!api || typeof api.get_initial_state !== "function") return false;
  hydrating = true;
  try {
    const snap = await api.get_initial_state();
    if (!hydrated) {
      applySnapshot(snap);
      if (activeTabId === "pairing") loadParentAccounts();
    }
    return true;
  } catch (err) {
    showError(err && err.message ? err.message : String(err));
    return false;
  } finally {
    hydrating = false;
  }
}

window.addEventListener("pywebviewready", () => {
  hydrateFromBackend();
});

// Fallback polling: max 35 x 80ms so UI never hangs in pywebview/WebView2
let pollCount = 0;
const bootPollTimer = setInterval(async () => {
  pollCount += 1;
  if (hydrated || pollCount > 35) {
    clearInterval(bootPollTimer);
    return;
  }
  const ok = await hydrateFromBackend();
  if (ok) clearInterval(bootPollTimer);
}, 80);

window.addEventListener("pagehide", () => {
  festiveMusic.releaseNow();
});

applySeasonVisual(document.documentElement.dataset.season || "default", false);
hydrateFromBackend();
