"""Regression checks for the child UI and the standalone installer."""
import json

import pytest

import install_child_agent as installer

pytest.importorskip("tkinter")
from agent import child_board


@pytest.mark.parametrize("theme, season, background, ink", [
    ("light", "default", "#F4F3EF", "#18181B"),
    ("dark", "default", "#000000", "#FFFFFF"),
    ("light", "christmas", "#F6F4EF", "#16221C"),
    ("dark", "christmas", "#040B07", "#EEF3F0"),
])
def test_shared_appearance(tmp_path, theme, season, background, ink):
    config = tmp_path / ".ogk-launcher-config.json"
    config.write_text(json.dumps({"theme": theme, "season": season}), encoding="utf-8")
    expected = (theme == "dark", season == "christmas")
    for ui in (installer, child_board):
        assert ui._appearance(tmp_path) == expected
        palette = ui._palette(*expected)
        assert (palette[0], palette[3]) == (background, ink)
    assert installer._palette(*expected) == child_board._palette(*expected)


@pytest.mark.parametrize("bad_config", ["{", "null", "[]", '{"theme": 9, "season": "unknown"}'])
def test_invalid_appearance_keeps_light_default(tmp_path, bad_config):
    config = tmp_path / ".ogk-launcher-config.json"
    config.write_text(bad_config, encoding="utf-8")
    for ui in (installer, child_board):
        assert ui._appearance(tmp_path) == (False, False)
    assert config.read_text(encoding="utf-8") == bad_config
