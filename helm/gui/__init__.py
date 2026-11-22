"""helm.gui: OS-grade Windows 11 interface, Mica Alt materials, Omnibar, and HUDs."""

__all__ = [
    "app",
    "action_pill",
    "first_run_wizard",
    "helm_canvas",
    "helm_hud",
    "helm_omnibar",
    "helm_style",
    "tray_hud",
]

def __getattr__(name):
    if name == "helm_canvas":
        import importlib
        mod = importlib.import_module("helm.experimental.helm_canvas")
        globals()[name] = mod
        return mod
    raise AttributeError(f"module 'helm.gui' has no attribute '{name}'")
