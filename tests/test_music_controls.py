"""Festive music volume and mute controls on the desktop launcher and the web dashboard."""
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from server.app.desktop_shell import load_ui_config, save_ui_config

ROOT = Path(__file__).resolve().parents[1]


def test_launcher_config_persists_and_clamps_music_levels(tmp_path):
    assert load_ui_config(tmp_path)["music_volume"] == 56
    assert load_ui_config(tmp_path)["music_muted"] is False
    cfg = save_ui_config(tmp_path, {"music_volume": 0, "music_muted": True})
    assert (cfg["music_volume"], cfg["music_muted"]) == (0, True)
    assert load_ui_config(tmp_path)["music_volume"] == 0
    assert save_ui_config(tmp_path, {"music_volume": 250})["music_volume"] == 100
    assert save_ui_config(tmp_path, {"music_volume": "abc"})["music_volume"] == 56
    assert save_ui_config(tmp_path, {"music_muted": False})["music_muted"] is False


HARNESS = r"""
const results = {};
class FakeAudio {
  constructor() { this._volume = 1; this._muted = false; this.listeners = {}; this.paused = true;
                  this.attrs = {}; this.duration = NaN; this.ended = false; }
  get volume() { return this._volume; }
  set volume(v) { this._volume = v; this.emit('volumechange'); }
  get muted() { return this._muted; }
  set muted(v) { this._muted = v; this.emit('volumechange'); }
  addEventListener(t, f) { (this.listeners[t] ||= []).push(f); }
  removeEventListener(t, f) { this.listeners[t] = (this.listeners[t] || []).filter(x => x !== f); }
  emit(t) { for (const f of this.listeners[t] || []) f(); }
  play() { this.paused = false; return Promise.resolve(); }
  pause() { this.paused = true; }
  load() {}
  set src(v) { this.attrs.src = v; }
  getAttribute(k) { return this.attrs[k] || null; }
  removeAttribute(k) { delete this.attrs[k]; }
}
let created = null;
globalThis.Audio = function () { created = new FakeAudio(); return created; };
globalThis.document = { documentElement: { dataset: { season: 'christmas' } },
                        addEventListener() {}, removeEventListener() {} };
const mod = await import(process.argv[2]);
results.clamp = [mod.clampVolume(56), mod.clampVolume(0.3), mod.clampVolume(-4), mod.clampVolume('x', 0.5)];
const api = { sync_festive_audio: async () => ({ server_online: false, tracks: ['/a.mp3', '/b.mp3'] }) };
const music = mod.createFestiveMusicController({ getApi: () => api, volume: 0.4, muted: true });
music.sync();
await new Promise(r => setTimeout(r, 30));
results.started = { volume: created.volume, muted: created.muted, playing: !created.paused };
// Windows or the WebView changing the element no longer overrides the parent's choice.
created.muted = false;
created.volume = 0.9;
results.restored = { volume: created.volume, muted: created.muted };
results.unmute = music.setMuted(false);
results.afterUnmute = { volume: created.volume, muted: created.muted };
music.setVolume(0.1);
results.low = { volume: created.volume, muted: created.muted };
music.setMuted(true);
music.setVolume(0.7);   // moving the slider up unmutes
results.slider = { levels: music.getLevels(), muted: created.muted, volume: created.volume };
music.destroy();
console.log(JSON.stringify(results));
"""


def test_launcher_music_controller_applies_and_keeps_volume_and_mute(tmp_path):
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is not installed")
    module = tmp_path / "festive.mjs"
    module.write_text((ROOT / "ui" / "festive.js").read_text(encoding="utf-8"), encoding="utf-8")
    harness = tmp_path / "harness.mjs"
    harness.write_text(HARNESS, encoding="utf-8")
    result = subprocess.run([node, str(harness), module.as_uri()], capture_output=True, text=True,
                            encoding="utf-8", timeout=30)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout.strip().splitlines()[-1])
    assert data["clamp"] == [0.56, 0.3, 0, 0.5]
    assert data["started"] == {"volume": 0.4, "muted": True, "playing": True}
    assert data["restored"] == {"volume": 0.4, "muted": True}
    assert data["afterUnmute"] == {"volume": 0.4, "muted": False}
    # A low volume is kept (it used to be forced back up to 56 % below 25 %).
    assert data["low"] == {"volume": 0.1, "muted": False}
    assert data["slider"] == {"levels": {"volume": 0.7, "muted": False}, "muted": False, "volume": 0.7}


def test_music_controls_are_wired_in_launcher_and_dashboard():
    html = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
    for marker in ('id="music-ctrl"', 'id="music-mute"', 'id="music-volume"', 'type="range"'):
        assert marker in html
    app = (ROOT / "ui" / "app.js").read_text(encoding="utf-8")
    assert "festiveMusic.setVolume(" in app and "festiveMusic.setMuted(" in app
    assert "music_volume:" in app and "music_muted:" in app
    festive = (ROOT / "ui" / "festive.js").read_text(encoding="utf-8")
    assert "if (audio.volume < 0.25) audio.volume" not in festive

    page = (ROOT / "dashboard" / "index.html").read_text(encoding="utf-8")
    for marker in ('id="musicControls"', 'id="musicMute"', 'id="musicVolume"', 'symbol id="icon-volume"',
                   'symbol id="icon-volume-x"', "[data-season=christmas] .music-controls"):
        assert marker in page
    script = (ROOT / "dashboard" / "dashboard.js").read_text(encoding="utf-8")
    assert "gainNode.gain.value = VOLUME" not in script
    assert script.count("gainNode.gain.value = playbackGain()") == 4
    assert "localStorage.setItem(LEVELS_KEY" in script
    assert "return {sync, stop: stopAudioOnly, setVolume, setMuted, getLevels}" in script
