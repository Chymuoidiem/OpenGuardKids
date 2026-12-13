'use strict';

const endpoint = 'http://127.0.0.1:47871/study';
const blockedPage = chrome.runtime.getURL('blocked.html');
let enabled = false;
let sending = false;
let pending = false;

function blockedUrl(page) {
  // Website filter blocks carry the site and the parent's reason; study blocks keep the original text.
  if (page?.kind !== 'site') return blockedPage;
  const params = new URLSearchParams({kind:'site', site:String(page.site || ''), reason:String(page.reason || '')});
  return `${blockedPage}?${params}`;
}

async function focusedTab(window) {
  if (!window.focused || window.state === 'minimized' || window.incognito) return null;
  const [tab] = await chrome.tabs.query({active:true, windowId:window.id});
  if (!tab || tab.discarded || tab.pendingUrl || tab.status === 'loading') return null;
  return tab;
}

function studyHost(tab) {
  if (!tab?.url) return null;
  const url = new URL(tab.url);
  return url.protocol === 'https:' ? url.hostname : null;
}

async function update() {
  pending = true;
  if (sending) return;
  sending = true;
  try {
    while (pending) {
      pending = false;
      const window = await chrome.windows.getLastFocused();
      if (!window.focused && !enabled) continue;
      const tab = enabled ? await focusedTab(window) : null;
      const result = await fetch(endpoint, {
        method:'POST', headers:{'Content-Type':'application/json'},
        body:JSON.stringify({host:enabled ? studyHost(tab) : null}),
        credentials:'omit', cache:'no-store', signal:AbortSignal.timeout(900),
      });
      if (!result.ok) {
        enabled = false;
        continue;
      }
      const state = await result.json();
      if (!enabled && state.enabled) pending = true;
      enabled = state.enabled;
      if (state.blocked && tab?.url && /^(https?|file|data|blob):/.test(tab.url)) {
        const current = await focusedTab(await chrome.windows.getLastFocused());
        if (current?.id === tab.id && current.url === tab.url) {
          await chrome.tabs.update(tab.id, {url:blockedUrl(state.page)});
        }
      }
    }
  } catch {
    enabled = false;
  } finally {
    sending = false;
  }
}

chrome.tabs.onActivated.addListener(update);
chrome.tabs.onRemoved.addListener(update);
chrome.tabs.onUpdated.addListener((id, change, tab) => {
  if (tab.active && (change.url || change.status)) update();
});
chrome.windows.onFocusChanged.addListener(update);
chrome.runtime.onStartup.addListener(update);
chrome.runtime.onInstalled.addListener(update);
setInterval(update, 700);
update();
