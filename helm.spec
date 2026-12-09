# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path

from PyInstaller.utils.hooks import collect_all


ROOT = Path(SPECPATH).resolve()
faster_whisper_datas, faster_whisper_binaries, faster_whisper_hiddenimports = collect_all("faster_whisper")

datas = [
    (str(ROOT / "LICENSE"), "."),
    *faster_whisper_datas,
]

binaries = faster_whisper_binaries
hiddenimports = [
    *faster_whisper_hiddenimports,
    "pystray._win32",
]

a = Analysis(
    [str(ROOT / "helm" / "gui" / "dictate.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "webview",
        "torch",
        "torchaudio",
        "transformers",
        "scipy",
        "matplotlib",
        "pandas",
        "pyarrow",
        "numba",
        "IPython",
        "pytest",
        "speech_recognition",
        "boto3",
        "botocore",
        "silero_vad",
        "sentence_transformers",
        "openpyxl",
        "lxml",
        "spotipy",
        "googleapiclient",
        "google_auth_oauthlib",
        "msal",
        "kokoro",
        "piper",
        "pyttsx3",
    ],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="Helm",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ROOT / "ui" / "AppIcon.ico"),
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="Helm",
)
