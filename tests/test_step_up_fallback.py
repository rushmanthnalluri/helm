"""Exercise the approval decision without invoking the Windows UI."""
import sys
from types import SimpleNamespace
from unittest.mock import Mock

from helm.core.step_up_gate import WindowsHelloGate


def test_unavailable_without_fallback_denies(monkeypatch):
    hello = SimpleNamespace(is_available=lambda: False)
    monkeypatch.setitem(sys.modules, "windows_hello", SimpleNamespace(WindowsHello=hello))
    assert WindowsHelloGate().verify_sync() is False


def test_cancelled_prompt_does_not_try_fallback(monkeypatch):
    hello = SimpleNamespace(is_available=lambda: True, verify_sync=lambda reason: False)
    monkeypatch.setitem(sys.modules, "windows_hello", SimpleNamespace(WindowsHello=hello))
    fallback = Mock()
    assert WindowsHelloGate(fallback).verify_sync() is False
    fallback.verify.assert_not_called()
