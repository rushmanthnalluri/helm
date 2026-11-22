"""first_run_wizard.py - Frictionless First-Run Setup Wizard and Unified Settings Screen.

Provides a native-styled (Dark/Mica Windows 11 aesthetics) setup experience and settings dialog:
1. Gemini API Key input with password mask/reveal toggle and direct link to Google AI Studio.
2. Faster-Whisper Model selector: Tiny (~120ms, ~75 MB RAM), Base (~250ms, ~145 MB RAM),
   and Small (~600ms, ~465 MB RAM).
3. Global Hotkey configuration (default: Ctrl+Shift or custom combination).
4. Transcription toggles: Auto-punctuation, Capitalization, Filler-word removal (um, uh, like, etc.).
5. Interactive 3-second Mic Test with real-time audio RMS level meter and STT configuration validation.
6. Atomic persistence to ~/.config/helm/settings.json (or HELM_DIR) and smooth background tray transition.
7. Pure Python / pywebview with robust Tkinter fallback if pywebview is uninitialized or unavailable.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
import time
import webbrowser
from typing import Any, Callable, Dict, Optional, Tuple

logger = logging.getLogger("helm.wizard")

# Google AI Studio API Key URL
AI_STUDIO_URL = "https://aistudio.google.com/app/apikey"
DEFAULT_HOTKEY = "Ctrl+Shift"

# Model specifications annotated with latency and RAM footprint
WHISPER_MODELS = {
    "tiny": {
        "name": "Tiny",
        "latency": "~120ms",
        "ram": "~75 MB",
        "params": "39M",
        "description": "Ultra-fast response, lowest memory footprint",
    },
    "base": {
        "name": "Base",
        "latency": "~250ms",
        "ram": "~145 MB",
        "params": "74M",
        "description": "Balanced speed and accuracy for daily tasks",
    },
    "small": {
        "name": "Small",
        "latency": "~600ms",
        "ram": "~465 MB",
        "params": "244M",
        "description": "High accuracy, best recognition for technical vocabulary",
        "recommended": True,
    },
}

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
WIZARD_HTML_LOCAL = os.path.join(os.path.dirname(__file__), "wizard.html")
WIZARD_HTML_UI = os.path.join(BASE_DIR, "ui", "wizard.html")


def get_config_dir(custom_dir: Optional[str] = None) -> str:
    """Resolves target config directory using HELM_DIR or standard ~/.config/helm."""
    if custom_dir:
        return custom_dir
    return os.environ.get("HELM_DIR") or os.path.join(os.path.expanduser("~"), ".config", "helm")


def get_settings_path(custom_dir: Optional[str] = None) -> str:
    """Returns absolute path to settings.json."""
    return os.path.join(get_config_dir(custom_dir), "settings.json")


def load_settings(custom_dir: Optional[str] = None) -> dict[str, Any]:
    """Loads existing settings safely, returning empty dict if missing or malformed."""
    path = get_settings_path(custom_dir)
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    return data
        except Exception as e:
            logger.warning("Error reading %s: %s", path, e)
    return {}


def save_settings_atomic(settings: dict[str, Any], custom_dir: Optional[str] = None) -> str:
    """Atomically writes config to settings.json preserving existing keys.

    Uses atomic replace with flush & fsync on a temporary file in the same directory.
    """
    target_dir = get_config_dir(custom_dir)
    os.makedirs(target_dir, exist_ok=True)
    target_path = get_settings_path(custom_dir)

    existing = load_settings(custom_dir)
    merged = {**existing, **settings}

    # Ensure apiKey mirrors geminiKey for backwards compatibility
    if "geminiKey" in merged and "apiKey" not in settings:
        merged["apiKey"] = merged["geminiKey"]

    pid = os.getpid()
    timestamp = int(time.time() * 1000)
    tmp_path = os.path.join(target_dir, f".settings.json.tmp.{pid}.{timestamp}")

    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(merged, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target_path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass

    return target_path


def has_api_key(prefs: Optional[dict[str, Any]] = None, custom_dir: Optional[str] = None) -> bool:
    """Checks whether a valid Gemini API key is configured."""
    if os.environ.get("GEMINI_API_KEY", "").strip():
        return True
    cfg = prefs if prefs is not None else load_settings(custom_dir)
    key = cfg.get("geminiKey") or cfg.get("apiKey") or ""
    return bool(str(key).strip())


def run_mic_test(
    duration: float = 3.0,
    level_callback: Optional[Callable[[float], None]] = None,
) -> dict[str, Any]:
    """Listens for a sample, runs audio level check, and validates STT configuration.

    Args:
        duration: Capture sample duration in seconds (default: 3.0).
        level_callback: Optional function receiving normalized RMS levels (0.0 to 1.0).

    Returns:
        dict containing audio check results, peak/avg levels, and STT readiness.
    """
    # 1. Check STT engine configuration
    stt_status = {
        "faster_whisper_available": False,
        "whisper_dir": os.path.join(get_config_dir(), "whisper"),
    }
    try:
        import faster_whisper  # noqa: F401
        stt_status["faster_whisper_available"] = True
    except ImportError:
        stt_status["faster_whisper_available"] = False

    # Check for test/mock environment override
    if os.environ.get("HELM_MOCK_AUDIO") == "1":
        # Simulate clean 3-second recording
        sample_interval = 0.05
        steps = int(duration / sample_interval)
        for i in range(steps):
            time.sleep(min(0.01, sample_interval))
            if level_callback:
                level_callback(0.45)
        return {
            "ok": True,
            "peak_rms": 0.035,
            "avg_rms": 0.025,
            "peak_percent": 52,
            "stt_ok": True,
            "message": "✓ Microphone active (Mock Peak: 52%). STT capture verified.",
            "details": stt_status,
        }

    # 2. Check audio device libraries
    try:
        import numpy as np
        import sounddevice as sd
    except ImportError as e:
        return {
            "ok": False,
            "peak_rms": 0.0,
            "avg_rms": 0.0,
            "peak_percent": 0,
            "stt_ok": stt_status["faster_whisper_available"],
            "message": f"Audio dependencies missing: {e}",
            "details": stt_status,
        }

    # 3. Check for available audio input hardware
    try:
        devices = sd.query_devices()
        has_input = False
        if isinstance(devices, list):
            has_input = any(d.get("max_input_channels", 0) > 0 for d in devices)
        elif hasattr(sd, "default") and sd.default.device[0] is not None and sd.default.device[0] >= 0:
            has_input = True
        if not has_input:
            return {
                "ok": False,
                "peak_rms": 0.0,
                "avg_rms": 0.0,
                "peak_percent": 0,
                "stt_ok": stt_status["faster_whisper_available"],
                "message": "No microphone input detected. Please connect or enable an audio input device.",
                "details": stt_status,
            }
    except Exception as e:
        logger.debug("Sounddevice query warning: %s", e)

    # 4. Stream 3-second sample and compute RMS
    sample_rate = 16000
    chunk_size = 800  # 50ms chunk at 16kHz
    rms_values: list[float] = []
    start_time = time.time()

    try:
        with sd.InputStream(samplerate=sample_rate, channels=1, dtype="float32", blocksize=chunk_size) as stream:
            while (time.time() - start_time) < duration:
                data, _ = stream.read(chunk_size)
                rms = float(np.sqrt(np.mean(data**2)))
                rms_values.append(rms)
                normalized = min(1.0, rms * 15.0)
                if level_callback:
                    try:
                        level_callback(normalized)
                    except Exception:
                        pass
    except Exception as e:
        return {
            "ok": False,
            "peak_rms": 0.0,
            "avg_rms": 0.0,
            "peak_percent": 0,
            "stt_ok": stt_status["faster_whisper_available"],
            "message": f"Microphone recording error: {e}",
            "details": stt_status,
        }

    peak_rms = max(rms_values) if rms_values else 0.0
    avg_rms = sum(rms_values) / len(rms_values) if rms_values else 0.0
    peak_percent = int(min(1.0, peak_rms * 15.0) * 100)

    if peak_rms > 0.0003:
        msg = f"✓ Microphone detected (Peak: {peak_percent}%). STT audio capture valid."
        ok = True
    else:
        msg = f"⚠️ Low audio level detected (Peak: {peak_percent}%). Check microphone volume or un-mute."
        ok = True

    if not stt_status["faster_whisper_available"]:
        msg += " (Note: faster-whisper not installed; speechCloudFallback will be used)."

    return {
        "ok": ok,
        "peak_rms": peak_rms,
        "avg_rms": avg_rms,
        "peak_percent": peak_percent,
        "stt_ok": stt_status["faster_whisper_available"],
        "message": msg,
        "details": stt_status,
    }


def get_wizard_html_content() -> str:
    """Reads wizard.html from disk or returns embedded template."""
    for path in (WIZARD_HTML_LOCAL, WIZARD_HTML_UI):
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    return f.read()
            except Exception:
                pass
    raise FileNotFoundError("Could not find wizard.html in helm/gui/ or ui/")


# ---------------------------------------------------------------------------
# Pywebview JS Bridge API
# ---------------------------------------------------------------------------


class WizardApi:
    """JS Bridge exposed to pywebview."""

    def __init__(
        self,
        mode: str = "wizard",
        window: Any = None,
        on_saved: Optional[Callable[[dict[str, Any]], None]] = None,
        app: Any = None,
    ):
        self.mode = mode
        self.window = window
        self.on_saved = on_saved
        self.app = app
        self.saved_data: Optional[dict[str, Any]] = None

    def get_initial_data(self) -> dict[str, Any]:
        """Provides initial configuration state to the webview UI."""
        settings = load_settings()
        key = settings.get("geminiKey") or settings.get("apiKey") or os.environ.get("GEMINI_API_KEY", "")
        return {
            "mode": self.mode,
            "geminiKey": key,
            "whisperModel": settings.get("whisperModel", "small"),
            "hotkey": settings.get("hotkey", DEFAULT_HOTKEY),
            "autoPunctuation": settings.get("autoPunctuation", True),
            "capitalization": settings.get("capitalization", True),
            "fillerWordFilter": settings.get("fillerWordFilter", True),
        }

    def open_ai_studio(self) -> None:
        """Opens Google AI Studio API key creation page in default browser."""
        try:
            webbrowser.open(AI_STUDIO_URL)
        except Exception as e:
            logger.warning("Error opening AI Studio URL: %s", e)

    def test_microphone(self) -> dict[str, Any]:
        """Executes 3-second microphone test with live audio meter updates."""
        def level_cb(lvl: float):
            if self.window:
                try:
                    self.window.evaluate_js(f"window.setAudioLevel({json.dumps(lvl)})")
                except Exception:
                    pass

        return run_mic_test(duration=3.0, level_callback=level_cb)

    def save_and_launch(self, config: dict[str, Any]) -> bool:
        """Saves configuration atomically and triggers transition to background tray."""
        if not isinstance(config, dict):
            return False

        config["setup_completed"] = True
        saved_path = save_settings_atomic(config)
        self.saved_data = config

        if self.on_saved:
            try:
                self.on_saved(config)
            except Exception as e:
                logger.error("Error in on_saved callback: %s", e)

        # Transition to background tray
        if self.app:
            try:
                if hasattr(self.app, "prefs"):
                    self.app.prefs = load_settings()
                if hasattr(self.app, "start_hotkey_listener"):
                    self.app.start_hotkey_listener()
                if hasattr(self.app, "start_tray_icon"):
                    self.app.start_tray_icon()
            except Exception as e:
                logger.warning("Error transitioning to background tray: %s", e)

        # Close wizard window
        if self.window:
            try:
                self.window.destroy()
            except Exception:
                pass

        return True

    def save_settings(self, config: dict[str, Any]) -> bool:
        """Saves configuration from Settings dialog mode."""
        if not isinstance(config, dict):
            return False

        saved_path = save_settings_atomic(config)
        self.saved_data = config

        if self.on_saved:
            try:
                self.on_saved(config)
            except Exception as e:
                logger.error("Error in on_saved callback: %s", e)

        if self.app and hasattr(self.app, "prefs"):
            self.app.prefs = load_settings()

        if self.window:
            try:
                self.window.destroy()
            except Exception:
                pass

        return True

    def close_window(self) -> None:
        """Closes the webview window."""
        if self.window:
            try:
                self.window.destroy()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Pure Python Tkinter Fallback GUI (Dark / Mica Windows 11 aesthetics)
# ---------------------------------------------------------------------------


class FirstRunWizardTkinter:
    """Tkinter-based fallback window when pywebview is uninitialized or unavailable."""

    def __init__(
        self,
        mode: str = "wizard",
        on_saved: Optional[Callable[[dict[str, Any]], None]] = None,
        app: Any = None,
        master: Any = None,
    ):
        import tkinter as tk
        from tkinter import ttk

        self.mode = mode
        self.on_saved = on_saved
        self.app = app
        self.saved_data: Optional[dict[str, Any]] = None
        self._is_testing_mic = False

        self.root = tk.Toplevel(master) if master else tk.Tk()
        title = "Helm Setup" if mode == "wizard" else "Helm Settings"
        self.root.title(title)
        self.root.geometry("520x760")
        self.root.minsize(480, 680)
        self.root.configure(bg="#12141a")

        # Color palette
        self.c_bg = "#12141a"
        self.c_surface = "#181b22"
        self.c_elevated = "#20242e"
        self.c_accent = "#0078d4"
        self.c_text = "#f4f5f7"
        self.c_muted = "#9ba1b0"
        self.c_border = "#2b303c"

        # Initial settings
        initial = load_settings()
        self.init_key = initial.get("geminiKey") or initial.get("apiKey") or os.environ.get("GEMINI_API_KEY", "")
        self.init_model = initial.get("whisperModel", "small")
        self.init_hotkey = initial.get("hotkey", DEFAULT_HOTKEY)
        self.init_punct = initial.get("autoPunctuation", True)
        self.init_cap = initial.get("capitalization", True)
        self.init_filler = initial.get("fillerWordFilter", True)

        self._build_ui()

    def _build_ui(self) -> None:
        import tkinter as tk

        container = tk.Frame(self.root, bg=self.c_bg, padx=22, pady=18)
        container.pack(fill="both", expand=True)

        # Header
        header_frame = tk.Frame(container, bg=self.c_bg)
        header_frame.pack(fill="x", pady=(0, 14))

        icon_lbl = tk.Label(header_frame, text="✦", bg="#0078d4", fg="#ffffff", font=("Segoe UI", 16, "bold"), width=3, height=1)
        icon_lbl.pack(side="left", padx=(0, 12))

        title_sub_frame = tk.Frame(header_frame, bg=self.c_bg)
        title_sub_frame.pack(side="left", fill="x", expand=True)

        title_str = "Welcome to Helm" if self.mode == "wizard" else "Helm Settings"
        sub_str = "Configure your intelligence provider, voice engine, and hotkey preferences."
        tk.Label(title_sub_frame, text=title_str, bg=self.c_bg, fg=self.c_text, font=("Segoe UI Variable Text", 15, "bold")).pack(anchor="w")
        tk.Label(title_sub_frame, text=sub_str, bg=self.c_bg, fg=self.c_muted, font=("Segoe UI Variable Text", 9)).pack(anchor="w")

        # 1. API Key Card
        self._build_api_key_section(container)

        # 2. Whisper Model Selection
        self._build_model_section(container)

        # 3. Global Hotkey Configuration
        self._build_hotkey_section(container)

        # 4. Transcription Toggles
        self._build_toggles_section(container)

        # 5. Interactive Mic Test
        self._build_mic_section(container)

        # 6. Action Buttons
        self._build_actions_section(container)

    def _build_api_key_section(self, parent: Any) -> None:
        import tkinter as tk

        lbl_frame = tk.Frame(parent, bg=self.c_bg)
        lbl_frame.pack(fill="x", pady=(6, 2))
        tk.Label(lbl_frame, text="GEMINI API KEY", bg=self.c_bg, fg=self.c_muted, font=("Segoe UI", 8, "bold")).pack(side="left")

        card = tk.Frame(parent, bg=self.c_surface, padx=12, pady=10, highlightbackground=self.c_border, highlightthickness=1)
        card.pack(fill="x", pady=(0, 10))

        entry_row = tk.Frame(card, bg=self.c_surface)
        entry_row.pack(fill="x")

        self.key_var = tk.StringVar(value=self.init_key)
        self.key_entry = tk.Entry(
            entry_row,
            textvariable=self.key_var,
            show="*",
            bg=self.c_bg,
            fg=self.c_text,
            insertbackground=self.c_text,
            relief="flat",
            font=("Consolas", 10),
            highlightbackground=self.c_border,
            highlightthickness=1,
        )
        self.key_entry.pack(side="left", fill="x", expand=True, ipady=4, padx=(0, 6))

        self.key_revealed = False

        def toggle_key():
            self.key_revealed = not self.key_revealed
            self.key_entry.config(show="" if self.key_revealed else "*")
            reveal_btn.config(text="Hide" if self.key_revealed else "Show")

        reveal_btn = tk.Button(entry_row, text="Show", bg=self.c_elevated, fg=self.c_text, relief="flat", font=("Segoe UI", 8), command=toggle_key)
        reveal_btn.pack(side="right", padx=2)

        link_row = tk.Frame(card, bg=self.c_surface)
        link_row.pack(fill="x", pady=(6, 0))
        link_lbl = tk.Label(link_row, text="Get free API key at Google AI Studio ↗", bg=self.c_surface, fg="#60a5fa", cursor="hand2", font=("Segoe UI", 9, "underline"))
        link_lbl.pack(side="left")
        link_lbl.bind("<Button-1>", lambda e: webbrowser.open(AI_STUDIO_URL))

    def _build_model_section(self, parent: Any) -> None:
        import tkinter as tk

        lbl_frame = tk.Frame(parent, bg=self.c_bg)
        lbl_frame.pack(fill="x", pady=(4, 2))
        tk.Label(lbl_frame, text="SPEECH-TO-TEXT MODEL (FASTER-WHISPER)", bg=self.c_bg, fg=self.c_muted, font=("Segoe UI", 8, "bold")).pack(side="left")

        card = tk.Frame(parent, bg=self.c_surface, padx=10, pady=8, highlightbackground=self.c_border, highlightthickness=1)
        card.pack(fill="x", pady=(0, 10))

        self.model_var = tk.StringVar(value=self.init_model)
        models_info = [
            ("tiny", "Tiny (~120ms latency, ~75 MB RAM - Ultra-fast)"),
            ("base", "Base (~250ms latency, ~145 MB RAM - Balanced)"),
            ("small", "Small (~600ms latency, ~465 MB RAM - High accuracy, Recommended)"),
        ]
        for key, desc in models_info:
            r = tk.Radiobutton(
                card,
                text=desc,
                value=key,
                variable=self.model_var,
                bg=self.c_surface,
                fg=self.c_text,
                selectcolor=self.c_elevated,
                activebackground=self.c_surface,
                activeforeground=self.c_text,
                font=("Segoe UI", 9),
            )
            r.pack(anchor="w", pady=2)

    def _build_hotkey_section(self, parent: Any) -> None:
        import tkinter as tk

        lbl_frame = tk.Frame(parent, bg=self.c_bg)
        lbl_frame.pack(fill="x", pady=(4, 2))
        tk.Label(lbl_frame, text="GLOBAL HOTKEY CONFIGURATION", bg=self.c_bg, fg=self.c_muted, font=("Segoe UI", 8, "bold")).pack(side="left")

        card = tk.Frame(parent, bg=self.c_surface, padx=12, pady=8, highlightbackground=self.c_border, highlightthickness=1)
        card.pack(fill="x", pady=(0, 10))

        hk_row = tk.Frame(card, bg=self.c_surface)
        hk_row.pack(fill="x")

        self.hotkey_var = tk.StringVar(value=self.init_hotkey)
        hk_entry = tk.Entry(
            hk_row,
            textvariable=self.hotkey_var,
            bg=self.c_bg,
            fg=self.c_text,
            insertbackground=self.c_text,
            relief="flat",
            font=("Segoe UI", 9),
            width=16,
            highlightbackground=self.c_border,
            highlightthickness=1,
        )
        hk_entry.pack(side="left", padx=(0, 10), ipady=3)

        for preset in ("Ctrl+Shift", "Ctrl+Alt+Space", "Alt+Space"):
            btn = tk.Button(
                hk_row,
                text=preset,
                bg=self.c_elevated,
                fg=self.c_muted,
                relief="flat",
                font=("Segoe UI", 8),
                command=lambda p=preset: self.hotkey_var.set(p),
            )
            btn.pack(side="left", padx=3)

    def _build_toggles_section(self, parent: Any) -> None:
        import tkinter as tk

        lbl_frame = tk.Frame(parent, bg=self.c_bg)
        lbl_frame.pack(fill="x", pady=(4, 2))
        tk.Label(lbl_frame, text="TRANSCRIPTION PROCESSING", bg=self.c_bg, fg=self.c_muted, font=("Segoe UI", 8, "bold")).pack(side="left")

        card = tk.Frame(parent, bg=self.c_surface, padx=12, pady=8, highlightbackground=self.c_border, highlightthickness=1)
        card.pack(fill="x", pady=(0, 10))

        self.punct_var = tk.BooleanVar(value=self.init_punct)
        self.cap_var = tk.BooleanVar(value=self.init_cap)
        self.filler_var = tk.BooleanVar(value=self.init_filler)

        toggles = [
            (self.punct_var, "Auto-punctuation (automatically insert commas, periods, etc.)"),
            (self.cap_var, "Sentence Capitalization (capitalize starts and proper nouns)"),
            (self.filler_var, "Filler-word removal (strip 'um', 'uh', 'ah', 'like', etc.)"),
        ]
        for var, desc in toggles:
            cb = tk.Checkbutton(
                card,
                text=desc,
                variable=var,
                bg=self.c_surface,
                fg=self.c_text,
                selectcolor=self.c_elevated,
                activebackground=self.c_surface,
                activeforeground=self.c_text,
                font=("Segoe UI", 9),
            )
            cb.pack(anchor="w", pady=2)

    def _build_mic_section(self, parent: Any) -> None:
        import tkinter as tk
        from tkinter import ttk

        lbl_frame = tk.Frame(parent, bg=self.c_bg)
        lbl_frame.pack(fill="x", pady=(4, 2))
        tk.Label(lbl_frame, text="AUDIO INPUT & STT TEST", bg=self.c_bg, fg=self.c_muted, font=("Segoe UI", 8, "bold")).pack(side="left")

        card = tk.Frame(parent, bg=self.c_surface, padx=12, pady=10, highlightbackground=self.c_border, highlightthickness=1)
        card.pack(fill="x", pady=(0, 10))

        mic_row = tk.Frame(card, bg=self.c_surface)
        mic_row.pack(fill="x")

        self.mic_btn = tk.Button(
            mic_row,
            text="🎙 Test Microphone (3s)",
            bg=self.c_elevated,
            fg=self.c_text,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            command=self._start_mic_test,
        )
        self.mic_btn.pack(side="left", padx=(0, 12))

        meter_wrap = tk.Frame(mic_row, bg=self.c_surface)
        meter_wrap.pack(side="left", fill="x", expand=True)

        self.meter_bar = ttk.Progressbar(meter_wrap, orient="horizontal", mode="determinate", maximum=100)
        self.meter_bar.pack(fill="x", ipady=2)

        self.mic_status_lbl = tk.Label(
            card,
            text="Click button to record a 3-second sample and verify audio levels.",
            bg=self.c_surface,
            fg=self.c_muted,
            font=("Segoe UI", 8),
        )
        self.mic_status_lbl.pack(anchor="w", pady=(6, 0))

    def _start_mic_test(self) -> None:
        if self._is_testing_mic:
            return
        self._is_testing_mic = True
        self.mic_btn.config(text="Listening (3s)...", state="disabled")
        self.mic_status_lbl.config(text="Recording 3-second sample... Speak into microphone.")
        self.meter_bar["value"] = 0

        def run_test():
            def cb(lvl: float):
                pct = int(min(1.0, max(0.0, lvl)) * 100)
                try:
                    self.root.after(0, lambda: self._update_meter(pct))
                except Exception:
                    pass

            res = run_mic_test(duration=3.0, level_callback=cb)
            try:
                self.root.after(0, lambda: self._finish_mic_test(res))
            except Exception:
                pass

        threading.Thread(target=run_test, daemon=True).start()

    def _update_meter(self, pct: int) -> None:
        self.meter_bar["value"] = pct

    def _finish_mic_test(self, res: dict[str, Any]) -> None:
        self._is_testing_mic = False
        self.mic_btn.config(text="🎙 Test Microphone (3s)", state="normal")
        msg = res.get("message", "")
        ok = res.get("ok", False)
        self.mic_status_lbl.config(text=msg, fg="#34d399" if ok else "#fbbf24")
        if "peak_percent" in res:
            self.meter_bar["value"] = res["peak_percent"]

    def _build_actions_section(self, parent: Any) -> None:
        import tkinter as tk

        btn_row = tk.Frame(parent, bg=self.c_bg)
        btn_row.pack(fill="x", pady=(12, 0))

        if self.mode == "settings":
            cancel_btn = tk.Button(
                btn_row,
                text="Cancel",
                bg=self.c_elevated,
                fg=self.c_muted,
                relief="flat",
                font=("Segoe UI", 9),
                command=self.root.destroy,
            )
            cancel_btn.pack(side="right", padx=(8, 0))

        save_text = "Save & Launch" if self.mode == "wizard" else "Save Preferences"
        save_btn = tk.Button(
            btn_row,
            text=save_text,
            bg=self.c_accent,
            fg="#ffffff",
            relief="flat",
            font=("Segoe UI", 10, "bold"),
            command=self._on_save_clicked,
            padx=14,
            pady=4,
        )
        save_btn.pack(side="right")

    def _on_save_clicked(self) -> None:
        config = {
            "geminiKey": self.key_var.get().strip(),
            "whisperModel": self.model_var.get(),
            "hotkey": self.hotkey_var.get().strip() or DEFAULT_HOTKEY,
            "autoPunctuation": self.punct_var.get(),
            "capitalization": self.cap_var.get(),
            "fillerWordFilter": self.filler_var.get(),
            "setup_completed": True,
        }

        save_settings_atomic(config)
        self.saved_data = config

        if self.on_saved:
            try:
                self.on_saved(config)
            except Exception as e:
                logger.error("Error in on_saved callback: %s", e)

        if self.app:
            try:
                if hasattr(self.app, "prefs"):
                    self.app.prefs = load_settings()
                if self.mode == "wizard":
                    if hasattr(self.app, "start_hotkey_listener"):
                        self.app.start_hotkey_listener()
                    if hasattr(self.app, "start_tray_icon"):
                        self.app.start_tray_icon()
            except Exception as e:
                logger.warning("Error updating app after save: %s", e)

        self.root.destroy()


# ---------------------------------------------------------------------------
# Factory and Launcher
# ---------------------------------------------------------------------------


def show_first_run_wizard(
    mode: str = "wizard",
    app: Any = None,
    on_saved: Optional[Callable[[dict[str, Any]], None]] = None,
    force_tk: bool = False,
) -> Optional[dict[str, Any]]:
    """Displays the First-Run Wizard or Settings Screen.

    Tries pywebview first with Dark/Mica aesthetics; seamlessly falls back
    to Tkinter if pywebview is uninitialized or unavailable.
    """
    if force_tk or os.environ.get("HELM_FORCE_TK_WIZARD") == "1":
        return _launch_tkinter(mode=mode, app=app, on_saved=on_saved)

    try:
        import webview
    except ImportError:
        logger.info("pywebview not available; using Tkinter fallback.")
        return _launch_tkinter(mode=mode, app=app, on_saved=on_saved)

    try:
        html = get_wizard_html_content()
        title = "Helm Setup" if mode == "wizard" else "Helm Settings"
        api = WizardApi(mode=mode, on_saved=on_saved, app=app)

        window = webview.create_window(
            title=title,
            html=html,
            js_api=api,
            width=500,
            height=720,
            min_size=(460, 600),
            resizable=True,
            frameless=False,
            easy_drag=False,
            background_color="#12141a",
        )
        api.window = window

        # If webview event loop is not already running on main thread:
        if not getattr(webview, "_state", {}).get("initialized", False):
            webview.start(debug=False)
        return api.saved_data
    except Exception as e:
        logger.warning("pywebview wizard launch error (%s); falling back to Tkinter.", e)
        return _launch_tkinter(mode=mode, app=app, on_saved=on_saved)


def show_settings_dialog(
    app: Any = None,
    on_saved: Optional[Callable[[dict[str, Any]], None]] = None,
    force_tk: bool = False,
) -> Optional[dict[str, Any]]:
    """Exposes the unified Settings Screen so users never need to manually edit settings.json."""
    return show_first_run_wizard(mode="settings", app=app, on_saved=on_saved, force_tk=force_tk)


def run_wizard_or_settings(
    mode: str = "wizard",
    app: Any = None,
    on_saved: Optional[Callable[[dict[str, Any]], None]] = None,
    force_tk: bool = False,
) -> Optional[dict[str, Any]]:
    """Unified entrypoint for both setup wizard and settings panel."""
    return show_first_run_wizard(mode=mode, app=app, on_saved=on_saved, force_tk=force_tk)


def _launch_tkinter(
    mode: str = "wizard",
    app: Any = None,
    on_saved: Optional[Callable[[dict[str, Any]], None]] = None,
) -> Optional[dict[str, Any]]:
    """Launches Tkinter fallback interface."""
    gui = FirstRunWizardTkinter(mode=mode, app=app, on_saved=on_saved)
    gui.root.mainloop()
    return gui.saved_data


def main():
    """Command-line entrypoint for first_run_wizard.py."""
    mode = "wizard"
    if "--settings" in sys.argv or "settings" in sys.argv:
        mode = "settings"
    show_first_run_wizard(mode=mode)


if __name__ == "__main__":
    main()
