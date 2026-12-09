from helm.engine.caret_dictation import (
    WindowTarget, inject_text_at_caret, set_mock_foreground_target,
)
from helm.gui.dictate import format_transcript, parse_hotkey

import pytest


def test_custom_hotkey_parsing():
    assert parse_hotkey("ctrl + SHIFT + d") == (0x11, 0x10, 0x44)
    for invalid in ("D", "Ctrl+Ctrl+D", "Ctrl+D+E", "Ctrl+F12"):
        with pytest.raises(ValueError):
            parse_hotkey(invalid)


def test_cleanup_respects_options():
    assert format_transcript("um, hello", {}) == "Hello."
    assert format_transcript("  um hello  ", {
        "fillerWordFilter": False,
        "capitalization": False,
        "autoPunctuation": False,
    }) == "um hello"
    assert format_transcript("are you ready?", {}) == "Are you ready?"
    assert format_transcript("I like it", {}) == "I like it."


def test_injection_aborts_when_native_focus_control_changes():
    original = WindowTarget(100, 101, 102, "editor.exe", focus_hwnd=103)
    changed = WindowTarget(100, 101, 102, "editor.exe", focus_hwnd=104)
    set_mock_foreground_target(changed)
    try:
        assert not inject_text_at_caret("hello", expected_target=original)
    finally:
        set_mock_foreground_target(None)
