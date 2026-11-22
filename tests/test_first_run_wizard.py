"""Unit tests for helm.gui.first_run_wizard and unified Settings Screen."""

import os
import sys
import json
import tempfile
import shutil
import unittest
from unittest.mock import MagicMock, patch

import helm.gui.first_run_wizard as wizard
from helm.gui.first_run_wizard import (
    WHISPER_MODELS,
    DEFAULT_HOTKEY,
    AI_STUDIO_URL,
    get_config_dir,
    get_settings_path,
    load_settings,
    save_settings_atomic,
    has_api_key,
    run_mic_test,
    WizardApi,
    FirstRunWizardTkinter,
    show_first_run_wizard,
    show_settings_dialog,
)


class TestFirstRunWizard(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="helm_test_wizard_")
        self.orig_helm_dir = os.environ.get("HELM_DIR")
        self.orig_gemini_key = os.environ.get("GEMINI_API_KEY")
        os.environ["HELM_DIR"] = self.test_dir
        if "GEMINI_API_KEY" in os.environ:
            del os.environ["GEMINI_API_KEY"]

    def tearDown(self):
        if self.orig_helm_dir:
            os.environ["HELM_DIR"] = self.orig_helm_dir
        elif "HELM_DIR" in os.environ:
            del os.environ["HELM_DIR"]

        if self.orig_gemini_key:
            os.environ["GEMINI_API_KEY"] = self.orig_gemini_key
        elif "GEMINI_API_KEY" in os.environ:
            del os.environ["GEMINI_API_KEY"]

        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_whisper_models_specification(self):
        """Verify model latency (~120ms / ~250ms / ~600ms) and RAM annotations."""
        self.assertIn("tiny", WHISPER_MODELS)
        self.assertIn("base", WHISPER_MODELS)
        self.assertIn("small", WHISPER_MODELS)

        tiny = WHISPER_MODELS["tiny"]
        self.assertEqual(tiny["latency"], "~120ms")
        self.assertEqual(tiny["ram"], "~75 MB")

        base = WHISPER_MODELS["base"]
        self.assertEqual(base["latency"], "~250ms")
        self.assertEqual(base["ram"], "~145 MB")

        small = WHISPER_MODELS["small"]
        self.assertEqual(small["latency"], "~600ms")
        self.assertEqual(small["ram"], "~465 MB")
        self.assertTrue(small.get("recommended"))

    def test_atomic_settings_persistence(self):
        """Verify settings are written atomically and preserve existing keys."""
        initial_file = os.path.join(self.test_dir, "settings.json")
        with open(initial_file, "w", encoding="utf-8") as f:
            json.dump({"custom_unrelated_key": 42, "theme": "dark"}, f)

        new_settings = {
            "geminiKey": "AIzaSyTest12345",
            "whisperModel": "base",
            "hotkey": "Ctrl+Shift",
            "autoPunctuation": True,
            "capitalization": True,
            "fillerWordFilter": True,
        }

        saved_path = save_settings_atomic(new_settings, custom_dir=self.test_dir)
        self.assertEqual(saved_path, initial_file)

        # Verify contents
        with open(initial_file, "r", encoding="utf-8") as f:
            saved = json.load(f)

        self.assertEqual(saved["geminiKey"], "AIzaSyTest12345")
        self.assertEqual(saved["apiKey"], "AIzaSyTest12345")
        self.assertEqual(saved["whisperModel"], "base")
        self.assertEqual(saved["hotkey"], "Ctrl+Shift")
        self.assertTrue(saved["autoPunctuation"])
        self.assertTrue(saved["capitalization"])
        self.assertTrue(saved["fillerWordFilter"])
        # Verify preserved keys
        self.assertEqual(saved["custom_unrelated_key"], 42)
        self.assertEqual(saved["theme"], "dark")

        # Verify no tmp files left
        tmp_files = [f for f in os.listdir(self.test_dir) if ".tmp." in f]
        self.assertEqual(len(tmp_files), 0)

    def test_has_api_key_detection(self):
        """Verify has_api_key detects configured key in dict, file, or environment."""
        # Empty
        self.assertFalse(has_api_key({}, custom_dir=self.test_dir))

        # geminiKey
        self.assertTrue(has_api_key({"geminiKey": "AIzaSyXYZ"}, custom_dir=self.test_dir))

        # apiKey fallback
        self.assertTrue(has_api_key({"apiKey": "AIzaSyXYZ"}, custom_dir=self.test_dir))

        # Blank whitespace string
        self.assertFalse(has_api_key({"geminiKey": "   "}, custom_dir=self.test_dir))

        # Environment variable
        os.environ["GEMINI_API_KEY"] = "AIzaSyFromEnv"
        self.assertTrue(has_api_key({}, custom_dir=self.test_dir))

    def test_mic_test_mock_run(self):
        """Verify interactive mic test with mock audio backend."""
        os.environ["HELM_MOCK_AUDIO"] = "1"
        try:
            levels = []
            res = run_mic_test(duration=0.1, level_callback=lambda lvl: levels.append(lvl))
            self.assertTrue(res["ok"])
            self.assertTrue(res["stt_ok"])
            self.assertGreaterEqual(res["peak_percent"], 10)
            self.assertIn("Microphone active", res["message"])
            self.assertTrue(len(levels) > 0)
        finally:
            del os.environ["HELM_MOCK_AUDIO"]

    def test_html_assets_exist_and_contain_required_elements(self):
        """Verify wizard.html contains all required UI elements and aesthetics."""
        content = wizard.get_wizard_html_content()
        self.assertIn("Welcome to Helm", content)
        self.assertIn("Gemini API Key", content)
        self.assertIn("toggle-key-btn", content)
        self.assertIn("Google AI Studio", content)
        self.assertIn("~120ms", content)
        self.assertIn("~250ms", content)
        self.assertIn("~600ms", content)
        self.assertIn("~75 MB", content)
        self.assertIn("~145 MB", content)
        self.assertIn("~465 MB", content)
        self.assertIn("Ctrl+Shift", content)
        self.assertIn("Auto-punctuation", content)
        self.assertIn("Capitalization", content)
        self.assertIn("Filler-word Removal", content)
        self.assertIn("Test Microphone (3s)", content)
        self.assertIn("Save & Launch", content)

    def test_wizard_api_js_bridge(self):
        """Verify WizardApi JS bridge methods."""
        mock_window = MagicMock()
        mock_app = MagicMock()
        mock_app.prefs = {}
        saved_calls = []

        api = WizardApi(
            mode="wizard",
            window=mock_window,
            on_saved=lambda cfg: saved_calls.append(cfg),
            app=mock_app,
        )

        # Initial data
        data = api.get_initial_data()
        self.assertEqual(data["mode"], "wizard")
        self.assertEqual(data["hotkey"], DEFAULT_HOTKEY)
        self.assertIn(data["whisperModel"], ("tiny", "base", "small"))

        # Save and launch
        cfg = {
            "geminiKey": "AIzaSyBridgeTest",
            "whisperModel": "tiny",
            "hotkey": "Ctrl+Shift",
            "autoPunctuation": True,
            "capitalization": False,
            "fillerWordFilter": True,
        }
        ok = api.save_and_launch(cfg)
        self.assertTrue(ok)
        self.assertEqual(len(saved_calls), 1)
        self.assertEqual(saved_calls[0]["geminiKey"], "AIzaSyBridgeTest")
        mock_window.destroy.assert_called_once()
        mock_app.start_hotkey_listener.assert_called_once()
        mock_app.start_tray_icon.assert_called_once()

    @patch("webbrowser.open")
    def test_wizard_api_open_ai_studio(self, mock_browser):
        """Verify direct hyperlink handler opens Google AI Studio."""
        api = WizardApi()
        api.open_ai_studio()
        mock_browser.assert_called_once_with(AI_STUDIO_URL)

    def test_tkinter_fallback_gui(self):
        """Verify Tkinter fallback GUI initializes cleanly with all controls."""
        saved_calls = []
        mock_app = MagicMock()
        mock_app.prefs = {}

        gui = FirstRunWizardTkinter(
            mode="wizard",
            on_saved=lambda cfg: saved_calls.append(cfg),
            app=mock_app,
        )

        self.assertIsNotNone(gui.root)
        self.assertEqual(gui.root.title(), "Helm Setup")
        self.assertEqual(gui.hotkey_var.get(), DEFAULT_HOTKEY)
        self.assertEqual(gui.model_var.get(), "small")

        # Simulate user filling in API key and saving
        gui.key_var.set("AIzaSyTkinterKey")
        gui.model_var.set("base")
        gui.punct_var.set(True)
        gui.cap_var.set(True)
        gui.filler_var.set(True)

        gui._on_save_clicked()

        self.assertEqual(len(saved_calls), 1)
        self.assertEqual(saved_calls[0]["geminiKey"], "AIzaSyTkinterKey")
        self.assertEqual(saved_calls[0]["whisperModel"], "base")
        mock_app.start_hotkey_listener.assert_called_once()
        mock_app.start_tray_icon.assert_called_once()

    def test_app_and_tray_settings_wiring(self):
        """Verify HelmApp open_settings method and tray integration."""
        from helm.gui.app import HelmApp
        from helm.gui.tray_hud import build_tray_menu

        app = HelmApp()
        self.assertTrue(hasattr(app, "open_settings"))

        # Tray menu should contain ⚙ Settings
        menu = build_tray_menu(app=app)
        menu_labels = [item.text for item in menu.items]
        self.assertTrue(any("Settings" in label for label in menu_labels))


if __name__ == "__main__":
    unittest.main()
