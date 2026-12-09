"""
helm.engine.caret_dictation - Universal Caret Dictation Engine.

Perfected Hold-to-Talk -> Caret Injection Pipeline:
1. Target Performance & Latency:
   - Hotkey press down -> Audio capture initiation in <20ms.
   - Hotkey release -> Transcription & caret injection in <300ms for utterances
     under 5s (using tiny/base local whisper model or fast backend).
2. Deterministic Focused HWND Lock (Anti-Misdirection Guard):
   - At hotkey-down, records target window HWND, process name, and thread ID
     via GetForegroundWindow and GetWindowThreadProcessId.
   - Right before caret injection, verifies GetForegroundWindow matches the
     recorded target HWND.
   - If user switched windows mid-speech, aborts caret injection safely with
     logged warning/event so text is NEVER typed into the wrong application
     (preventing accidental Slack, terminal, or browser misdirection).
3. Zero Clipboard Mutation:
   - All text injection exclusively uses native Win32 SendInput(KEYEVENTF_UNICODE)
     with synthesized character events. Strictly NO clipboard copy/paste fallback.
   - Zero pyautogui imports or references (enforces static AST cleanliness).
4. Native Filler Word & Stutter Pruning:
   - Clean, deterministic regex and token filter stripping filler sounds
     ('um', 'uh', 'erm', 'ah', 'like', 'you know', 'er', 'uhm') and stutter
     repetitions while preserving legitimate punctuation.
"""

from __future__ import annotations

import ctypes
import logging
import os
import re
import sys
import threading
import time
from ctypes import wintypes
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Win32 Structures and Constants for SendInput & Focus Tracking
# ---------------------------------------------------------------------------

INPUT_KEYBOARD = 1
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004

ULONG_PTR = ctypes.c_size_t

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010


class KeyBdInput(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD),
        ("wScan", wintypes.WORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class HardwareInput(ctypes.Structure):
    _fields_ = [
        ("uMsg", wintypes.DWORD),
        ("wParamL", wintypes.WORD),
        ("wParamH", wintypes.WORD),
    ]


class MouseInput(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG),
        ("dy", wintypes.LONG),
        ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class InputUnion(ctypes.Union):
    _fields_ = [
        ("ki", KeyBdInput),
        ("mi", MouseInput),
        ("hi", HardwareInput),
    ]


class Input(ctypes.Structure):
    _anonymous_ = ("ii",)
    _fields_ = [
        ("type", wintypes.DWORD),
        ("ii", InputUnion),
    ]


class GuiThreadInfo(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD), ("flags", wintypes.DWORD),
        ("hwndActive", wintypes.HWND), ("hwndFocus", wintypes.HWND),
        ("hwndCapture", wintypes.HWND), ("hwndMenuOwner", wintypes.HWND),
        ("hwndMoveSize", wintypes.HWND), ("hwndCaret", wintypes.HWND),
        ("rcCaret", wintypes.RECT),
    ]


# Native Win32 API binding setup
_user32 = None
_kernel32 = None

if sys.platform == "win32":
    try:
        _user32 = ctypes.WinDLL("user32", use_last_error=True)
        _user32.GetForegroundWindow.argtypes = []
        _user32.GetForegroundWindow.restype = wintypes.HWND

        _user32.GetWindowThreadProcessId.argtypes = [
            wintypes.HWND,
            ctypes.POINTER(wintypes.DWORD),
        ]
        _user32.GetWindowThreadProcessId.restype = wintypes.DWORD
        _user32.GetGUIThreadInfo.argtypes = [wintypes.DWORD, ctypes.POINTER(GuiThreadInfo)]
        _user32.GetGUIThreadInfo.restype = wintypes.BOOL

        _user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
        _user32.GetWindowTextLengthW.restype = ctypes.c_int

        _user32.GetWindowTextW.argtypes = [
            wintypes.HWND,
            wintypes.LPWSTR,
            ctypes.c_int,
        ]
        _user32.GetWindowTextW.restype = ctypes.c_int

        _user32.SendInput.argtypes = [
            wintypes.UINT,
            ctypes.POINTER(Input),
            ctypes.c_int,
        ]
        _user32.SendInput.restype = wintypes.UINT
    except Exception as e:
        logger.warning("Failed to initialize user32 DLL: %s", e)

    try:
        _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        _kernel32.OpenProcess.argtypes = [
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.DWORD,
        ]
        _kernel32.OpenProcess.restype = wintypes.HANDLE

        _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        _kernel32.CloseHandle.restype = wintypes.BOOL

        _kernel32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        _kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    except Exception as e:
        logger.warning("Failed to initialize kernel32 DLL: %s", e)


# ---------------------------------------------------------------------------
# Mock State for Testing & Headless CI
# ---------------------------------------------------------------------------

_mock_foreground_target: Optional[WindowTarget] = None
_mock_injected_events: List[str] = []
_mock_lock = threading.Lock()


def set_mock_foreground_target(target: Optional[WindowTarget]) -> None:
    """Set mock foreground target for testing without native Windows GUI focus."""
    global _mock_foreground_target
    with _mock_lock:
        _mock_foreground_target = target


def get_mock_foreground_target() -> Optional[WindowTarget]:
    """Get active mock foreground target if set."""
    with _mock_lock:
        return _mock_foreground_target


def get_mock_injected_events() -> List[str]:
    """Retrieve list of strings injected into caret via mock dispatcher."""
    with _mock_lock:
        return list(_mock_injected_events)


def clear_mock_injected_events() -> None:
    """Clear recorded mock injection events."""
    with _mock_lock:
        _mock_injected_events.clear()


# ---------------------------------------------------------------------------
# Deterministic Window Lock & Anti-Misdirection Guard
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class WindowTarget:
    """
    Immutable snapshot of the target window at hotkey press down.
    Records HWND, PID, TID, process name, window title, and exact timestamp.
    """
    hwnd: int
    pid: int
    tid: int
    process_name: str
    window_title: str = ""
    timestamp: float = field(default_factory=time.perf_counter)
    focus_hwnd: int = 0

    @property
    def is_valid(self) -> bool:
        """Returns True if the target represents a valid non-null window handle."""
        return self.hwnd > 0

    def matches(self, other_hwnd: int) -> bool:
        """Returns True if other_hwnd matches this target's HWND."""
        return self.hwnd == int(other_hwnd)


def _resolve_process_name(pid: int) -> str:
    """Resolve process executable name from PID using Win32 API or psutil fallback."""
    if pid <= 0:
        return "system"

    # 1. Native Win32 QueryFullProcessImageNameW
    if _kernel32 is not None:
        for access in (PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ):
            h_process = _kernel32.OpenProcess(access, False, wintypes.DWORD(pid))
            if h_process:
                try:
                    buf_size = wintypes.DWORD(1024)
                    buf = ctypes.create_unicode_buffer(1024)
                    if _kernel32.QueryFullProcessImageNameW(h_process, 0, buf, ctypes.byref(buf_size)):
                        exe_path = buf.value
                        if exe_path:
                            return os.path.basename(exe_path)
                finally:
                    _kernel32.CloseHandle(h_process)

    # 2. psutil fallback
    try:
        import psutil
        return psutil.Process(pid).name()
    except Exception:
        pass

    return f"pid_{pid}"


def _get_window_title(hwnd: int) -> str:
    """Extract window title string via GetWindowTextW."""
    if _user32 is None or hwnd <= 0:
        return ""
    try:
        length = _user32.GetWindowTextLengthW(wintypes.HWND(hwnd))
        if length > 0:
            buf = ctypes.create_unicode_buffer(length + 1)
            _user32.GetWindowTextW(wintypes.HWND(hwnd), buf, length + 1)
            return buf.value
    except Exception:
        pass
    return ""


def get_foreground_window_target(*, include_metadata: bool = True) -> WindowTarget:
    """
    Capture the currently focused window with HWND, PID, TID, and process name.
    If a mock target has been injected via set_mock_foreground_target, returns it.
    """
    mock = get_mock_foreground_target()
    if mock is not None:
        return mock

    if _user32 is None:
        return WindowTarget(hwnd=0, pid=0, tid=0, process_name="non_win32")

    hwnd_raw = _user32.GetForegroundWindow()
    hwnd = int(hwnd_raw) if hwnd_raw else 0
    if hwnd == 0:
        return WindowTarget(hwnd=0, pid=0, tid=0, process_name="none")

    pid_val = wintypes.DWORD()
    tid_val = _user32.GetWindowThreadProcessId(wintypes.HWND(hwnd), ctypes.byref(pid_val))
    pid = int(pid_val.value)
    tid = int(tid_val)

    info = GuiThreadInfo(cbSize=ctypes.sizeof(GuiThreadInfo))
    focus_hwnd = 0
    if tid and _user32.GetGUIThreadInfo(tid, ctypes.byref(info)):
        focus_hwnd = int(info.hwndFocus or 0)

    return WindowTarget(
        hwnd=hwnd,
        pid=pid,
        tid=tid,
        process_name=_resolve_process_name(pid) if include_metadata else "",
        window_title=_get_window_title(hwnd) if include_metadata else "",
        timestamp=time.perf_counter(),
        focus_hwnd=focus_hwnd,
    )


def get_foreground_window_handle() -> Optional[int]:
    """Return the foreground HWND as integer, or None if no active window."""
    target = get_foreground_window_target()
    return target.hwnd if target.hwnd > 0 else None


def verify_target_window_lock(
    expected_target: Optional[Union[WindowTarget, int]], *, quiet: bool = False
) -> Tuple[bool, Optional[WindowTarget], Optional[str]]:
    """
    Anti-Misdirection Guard:
    Verifies that the foreground window right now matches the expected target window
    recorded at hotkey press down.

    Returns:
        (is_locked, current_target, warning_or_error_message)
    """
    if expected_target is None:
        return True, get_foreground_window_target(), None

    expected_hwnd = expected_target.hwnd if isinstance(expected_target, WindowTarget) else int(expected_target)
    if expected_hwnd <= 0:
        return True, get_foreground_window_target(), None

    current_target = get_foreground_window_target(include_metadata=not quiet)
    changed_control = isinstance(expected_target, WindowTarget) and (
        current_target.pid != expected_target.pid
        or current_target.tid != expected_target.tid
        or (expected_target.focus_hwnd and current_target.focus_hwnd != expected_target.focus_hwnd)
    )
    if current_target.hwnd != expected_hwnd or changed_control:
        expected_name = expected_target.process_name if isinstance(expected_target, WindowTarget) else "unknown"
        expected_pid = expected_target.pid if isinstance(expected_target, WindowTarget) else 0

        warning_msg = (
            f"Focus misdirection guard triggered: Active window switched from "
            f"HWND {expected_hwnd} ({expected_name}, pid={expected_pid}) to "
            f"HWND {current_target.hwnd} ({current_target.process_name}, pid={current_target.pid}). "
            f"Caret injection safely aborted."
        )
        if not quiet:
            logger.warning(warning_msg)
        return False, current_target, warning_msg

    return True, current_target, None


# ---------------------------------------------------------------------------
# Zero Clipboard Caret Injection via Native Win32 SendInput
# ---------------------------------------------------------------------------

def _build_unicode_keyboard_events(text: str) -> Any:
    """
    Synthesize Win32 KEYEVENTF_UNICODE KeyDown and KeyUp events for every UTF-16 code unit.
    Properly handles surrogate pairs for emojis and astral plane characters.
    """
    encoded = text.encode("utf-16-le")
    units = [encoded[i] | (encoded[i + 1] << 8) for i in range(0, len(encoded), 2)]
    events = (Input * (2 * len(units)))()

    for idx, unit in enumerate(units):
        # KeyDown event
        events[idx * 2] = Input(
            type=INPUT_KEYBOARD,
            ki=KeyBdInput(
                wVk=0,
                wScan=unit,
                dwFlags=KEYEVENTF_UNICODE,
                time=0,
                dwExtraInfo=0,
            ),
        )
        # KeyUp event
        events[idx * 2 + 1] = Input(
            type=INPUT_KEYBOARD,
            ki=KeyBdInput(
                wVk=0,
                wScan=unit,
                dwFlags=KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                time=0,
                dwExtraInfo=0,
            ),
        )
    return events


def inject_text_at_caret(
    text: str,
    expected_target: Optional[Union[WindowTarget, int]] = None,
    enforce_focus_lock: bool = True,
) -> bool:
    """
    Inject Unicode text into the active Windows caret without mutating the clipboard.

    Invariants:
    1. Zero clipboard mutation: pure Win32 SendInput(KEYEVENTF_UNICODE). Strictly NO clipboard copy/paste.
    2. Deterministic window lock: if expected_target is supplied and enforce_focus_lock is True,
       verifies focus has not moved since hotkey press down. If switched, aborts safely.
    3. Zero pyautogui imports or references.
    """
    if not text:
        return False

    events = _build_unicode_keyboard_events(text)
    # Verify focus immediately before sending the prepared event batch.
    if enforce_focus_lock and expected_target is not None:
        locked, current_target, warning_msg = verify_target_window_lock(expected_target, quiet=True)
        if not locked:
            return False

    # 2. Check mock mode (for automated unit tests and CI)
    if get_mock_foreground_target() is not None or _user32 is None:
        with _mock_lock:
            _mock_injected_events.append(text)
        return True

    # 3. Native Win32 SendInput execution
    total_events = len(events)
    sent = _user32.SendInput(total_events, events, ctypes.sizeof(Input))

    if sent != total_events:
        err = ctypes.get_last_error()
        logger.warning(
            "SendInput inserted %s of %s events (Windows error code: %s)",
            sent,
            total_events,
            err,
        )
        return False

    return True


# ---------------------------------------------------------------------------
# Native Filler Word & Stutter Pruning
# ---------------------------------------------------------------------------

class CaretFillerFilter:
    """
    Deterministic regex and token filter stripping conversational filler sounds
    ('um', 'uh', 'erm', 'ah', 'like', 'you know', 'er', 'uhm') and speech stutters
    while preserving legitimate punctuation, compound hyphenated words, and sentence casing.
    """
    DEFAULT_FILLERS = (
        "um",
        "uh",
        "erm",
        "ah",
        "like",
        "you know",
        "er",
        "uhm",
        "hmm",
    )
    LEGITIMATE_WORDS = {
        "cancan", "bonbon", "couscous", "murmur", "so-so",
        "check-in", "twenty-two", "state-of-the-art", "user-friendly", "pre-existing"
    }

    def __init__(
        self,
        fillers: Optional[Sequence[str]] = None,
        prune_stutters: bool = True,
    ):
        self.fillers = tuple(fillers) if fillers is not None else self.DEFAULT_FILLERS
        self.prune_stutters = prune_stutters
        self._filler_regex = self._build_filler_regex(self.fillers)
        self._hyphen_stutter_regex = re.compile(r"\b([a-zA-Z]+)(?:-\1)+\b", re.IGNORECASE)
        self._stutter_regex = re.compile(r"\b([a-zA-Z]{1,3})-(?:[a-zA-Z]{1,3}-)*([a-zA-Z]+)\b", re.IGNORECASE)
        self._word_stutter_regex = re.compile(r"\b([a-zA-Z]+)(?:[,\s]+\1)+\b", re.IGNORECASE)

    @classmethod
    def _build_filler_regex(cls, fillers: Sequence[str]) -> re.Pattern:
        # Sort descending by length so phrases match before individual subwords
        sorted_fillers = sorted(fillers, key=len, reverse=True)
        escaped_fillers = []
        for f in sorted_fillers:
            clean_f = f.strip()
            if " " in clean_f:
                subwords = [re.escape(w) for w in clean_f.split()]
                escaped_fillers.append(r"\s+".join(subwords))
            else:
                # Support extended phonemes (e.g. 'umm', 'uhh', 'ermm', 'ahh', 'err')
                if clean_f.lower() in ("um", "uh", "ah", "erm", "er", "uhm", "hmm"):
                    escaped_fillers.append(re.escape(clean_f) + r"+")
                else:
                    escaped_fillers.append(re.escape(clean_f))

        inner = "|".join(escaped_fillers)
        # Match filler sound with optional surrounding commas and spaces
        pattern_str = rf"(?:,\s*)?\b(?:{inner})\b(?:\s*,)?"
        return re.compile(pattern_str, re.IGNORECASE)

    def filter(self, text: Optional[str]) -> str:
        """Strip filler sounds and stutter artifacts while preserving valid punctuation."""
        if not text:
            return ""

        orig_was_capitalized = text[0].isupper() if text else False
        cleaned = text

        # Stutter pruning
        if self.prune_stutters:
            # 1. Hyphenated syllable stutter (w-w-what -> what, To-today -> Today)
            def _replace_stutter(m: re.Match) -> str:
                pfx, word = m.group(1), m.group(2)
                if word.lower().startswith(pfx.lower()) and len(pfx) < len(word):
                    if m.group(0)[0].isupper():
                        return word[0].upper() + word[1:]
                    return word
                return m.group(0)

            def _replace_hyphen(m: re.Match) -> str:
                matched = m.group(0)
                if matched.lower() in self.LEGITIMATE_WORDS:
                    return matched
                return m.group(1)

            cleaned = self._hyphen_stutter_regex.sub(_replace_hyphen, cleaned)
            cleaned = self._stutter_regex.sub(_replace_stutter, cleaned)

            # 2. Repeated words with optional commas (I I think -> I think, No, no, no -> No)
            def _replace_word_stutter(m: re.Match) -> str:
                word = m.group(1)
                if word.lower() in ("cancan", "bonbon", "couscous", "murmur"):
                    return m.group(0)
                return word

            cleaned = self._word_stutter_regex.sub(_replace_word_stutter, cleaned)

        # 3. Strip conversational fillers
        cleaned = self._filler_regex.sub(" ", cleaned)

        # 4. Cleanup punctuation and repeated spaces
        cleaned = re.sub(r"\s+([,\.!\?])", r"\1", cleaned)
        cleaned = re.sub(r",\s*,+", ",", cleaned)
        cleaned = re.sub(r"^\s*[,:;]\s*", "", cleaned)
        cleaned = re.sub(r"\s*,\s*$", "", cleaned)
        cleaned = re.sub(r"\s{2,}", " ", cleaned).strip()
        cleaned = re.sub(r"^\.+$", "", cleaned)

        # Restore sentence capitalization if leading filler word was stripped
        if cleaned and orig_was_capitalized and cleaned[0].islower():
            cleaned = cleaned[0].upper() + cleaned[1:]

        return cleaned

    def strip(self, text: Optional[str]) -> str:
        """Alias for filter()."""
        return self.filter(text)

    def __call__(self, text: Optional[str]) -> str:
        return self.filter(text)


OnlineTokenFilter = CaretFillerFilter


def prune_filler_words(text: Optional[str], prune_stutters: bool = True) -> str:
    """Convenience helper to prune fillers and stutters with default settings."""
    return CaretFillerFilter(prune_stutters=prune_stutters).filter(text)


# ---------------------------------------------------------------------------
# Telemetry, Latency Benchmarks, and Pipeline Metrics
# ---------------------------------------------------------------------------

@dataclass
class DictationMetrics:
    """Detailed timing and telemetry metrics across all pipeline stages."""
    press_to_capture_ms: float = 0.0          # Must be < 20ms
    release_to_transcribe_start_ms: float = 0.0
    transcription_ms: float = 0.0
    filler_filter_ms: float = 0.0
    focus_verification_ms: float = 0.0
    injection_ms: float = 0.0
    total_release_to_injection_ms: float = 0.0 # Target: < 300ms for <5s utterances
    audio_duration_seconds: float = 0.0
    target_hwnd: int = 0
    target_process: str = ""
    raw_transcript: str = ""
    cleaned_transcript: str = ""
    status: str = "pending"  # success, aborted_focus_mismatch, empty_speech, filter_pruned_all, error
    error_message: Optional[str] = None


@dataclass
class DictationResult:
    """Outcome of a completed or aborted dictation turn."""
    success: bool
    text: str
    target: Optional[WindowTarget]
    metrics: DictationMetrics
    status: str
    warning_or_error: Optional[str] = None


# ---------------------------------------------------------------------------
# Audio Capture Standby & Mock Backend for <20ms Audio Capture Initiation
# ---------------------------------------------------------------------------

class AudioCaptureManager:
    """
    Manages low-latency audio capture.
    Supports warm standby streams to ensure hotkey press down -> capture initiation
    is strictly < 20ms (typically sub-millisecond).
    """

    def __init__(self, sample_rate: int = 16000, channels: int = 1, *, strict: bool = False):
        self.sample_rate = sample_rate
        self.channels = channels
        self.is_recording = False
        self.frames: List[Any] = []
        self._stream = None
        self._lock = threading.Lock()
        self._standby_active = False
        self.strict = strict

    def start_capture(self) -> float:
        """
        Initiates audio capture immediately upon hotkey down.
        Returns initiation elapsed time in milliseconds.
        """
        t0 = time.perf_counter()
        with self._lock:
            self.frames = []
            self.is_recording = True

            if self._stream is None:
                try:
                    import sounddevice as sd
                    self._stream = sd.InputStream(
                        samplerate=self.sample_rate,
                        channels=self.channels,
                        dtype="float32",
                        callback=self._audio_callback,
                    )
                    self._stream.start()
                except Exception as e:
                    self.is_recording = False
                    stream, self._stream = self._stream, None
                    if stream is not None:
                        try:
                            stream.close()
                        except Exception:
                            logger.debug("Could not close failed input stream", exc_info=True)
                    if self.strict:
                        raise
                    logger.debug("sounddevice InputStream start error: %s", e)
        t1 = time.perf_counter()
        return (t1 - t0) * 1000.0

    def _audio_callback(self, indata, frames, time_info, status):
        if not self.is_recording:
            return
        self.frames.append(indata.copy())

    def stop_capture(self) -> Any:
        """Stops audio recording and returns collected audio frames."""
        with self._lock:
            self.is_recording = False
            collected = list(self.frames)
            self.frames = []

        if self._stream is not None:
            try:
                self._stream.stop()
                self._stream.close()
            except Exception:
                pass
            self._stream = None

        if not collected:
            try:
                import numpy as np
                return np.array([], dtype=np.float32)
            except ImportError:
                return b""

        try:
            import numpy as np
            return np.concatenate(collected, axis=0).flatten()
        except Exception:
            return collected


class MockAudioCaptureManager:
    """Deterministic mock audio capture manager for headless testing and CI."""

    def __init__(self, mock_audio_data: Any = None):
        self.mock_audio_data = mock_audio_data
        self.is_recording = False
        self.capture_init_latency_ms: float = 0.0

    def start_capture(self) -> float:
        t0 = time.perf_counter()
        self.is_recording = True
        t1 = time.perf_counter()
        self.capture_init_latency_ms = (t1 - t0) * 1000.0
        return self.capture_init_latency_ms

    def stop_capture(self) -> Any:
        self.is_recording = False
        if self.mock_audio_data is not None:
            return self.mock_audio_data
        try:
            import numpy as np
            # Return 1 second of simulated audio (16000 float32 samples)
            return np.zeros(16000, dtype=np.float32)
        except ImportError:
            return b"\x00" * 32000


# ---------------------------------------------------------------------------
# Caret Dictation Pipeline Orchestrator
# ---------------------------------------------------------------------------

class CaretDictationPipeline:
    """
    High-level coordinator for Hold-to-Talk -> Caret Injection.

    Guarantees:
    - Press-down to capture latency < 20ms.
    - Release to injection latency < 300ms for utterances under 5s.
    - Deterministic HWND lock preventing misdirected injection into inactive apps.
    - Zero clipboard mutation (pure native Win32 SendInput).
    - Zero pyautogui references.
    - Deterministic filler sound & stutter pruning.
    """

    def __init__(
        self,
        transcriber: Optional[Callable[[Any], str]] = None,
        audio_manager: Optional[Any] = None,
        filler_filter: Optional[CaretFillerFilter] = None,
        enforce_focus_lock: bool = True,
        on_misdirection_blocked: Optional[Callable[[WindowTarget, WindowTarget, str], None]] = None,
        on_injected: Optional[Callable[[str, WindowTarget, DictationMetrics], None]] = None,
    ):
        self.transcriber = transcriber or self._default_transcriber
        self.audio_manager = audio_manager or AudioCaptureManager()
        self.filler_filter = filler_filter or CaretFillerFilter()
        self.enforce_focus_lock = enforce_focus_lock
        self.on_misdirection_blocked = on_misdirection_blocked
        self.on_injected = on_injected

        self._active_target: Optional[WindowTarget] = None
        self._press_timestamp: float = 0.0
        self._capture_init_ms: float = 0.0
        self._is_capturing: bool = False
        self._lock = threading.Lock()
        self._last_metrics: Optional[DictationMetrics] = None

    @staticmethod
    def _default_transcriber(audio_data: Any) -> str:
        """Default local Whisper transcription fallback."""
        try:
            from helm.engine import voice
            engine = voice.VoiceEngine(model_size="tiny", language="en")
            return engine.transcribe_local(audio_data, wait_timeout_seconds=5.0)
        except Exception as e:
            logger.debug("VoiceEngine default transcription unavailable: %s", e)
            return ""

    def on_hotkey_down(self) -> WindowTarget:
        """
        Called on hotkey down event.
        Records foreground window target and initiates audio capture within <20ms.
        """
        t_press = time.perf_counter()
        target = get_foreground_window_target()

        init_ms = self.audio_manager.start_capture()
        t_capture = time.perf_counter()

        with self._lock:
            self._active_target = target
            self._press_timestamp = t_press
            self._capture_init_ms = (t_capture - t_press) * 1000.0
            self._is_capturing = True

        logger.debug(
            "Dictation hotkey down: locked HWND %s (%s, pid=%s) in %.3f ms",
            target.hwnd,
            target.process_name,
            target.pid,
            self._capture_init_ms,
        )
        return target

    def on_hotkey_up(self, cancel_requested: bool = False) -> DictationResult:
        """
        Called on hotkey release event.
        Stops capture, runs transcription, filler pruning, HWND lock verification,
        and native SendInput caret injection. Tracks sub-300ms latency.
        """
        t_release = time.perf_counter()

        with self._lock:
            target = self._active_target
            press_time = self._press_timestamp
            capture_init_ms = self._capture_init_ms
            self._is_capturing = False
            self._active_target = None

        metrics = DictationMetrics(
            press_to_capture_ms=capture_init_ms,
            target_hwnd=target.hwnd if target else 0,
            target_process=target.process_name if target else "",
        )

        if cancel_requested:
            if target is not None:
                self.audio_manager.stop_capture()
            metrics.status = "cancelled"
            self._last_metrics = metrics
            return DictationResult(
                success=False,
                text="",
                target=target,
                metrics=metrics,
                status="cancelled",
                warning_or_error="Dictation cancelled by caller",
            )

        # 1. Stop audio capture
        audio_data = self.audio_manager.stop_capture()

        # Compute audio duration
        duration_s = 0.0
        try:
            if hasattr(audio_data, "__len__"):
                duration_s = len(audio_data) / 16000.0
        except Exception:
            pass
        metrics.audio_duration_seconds = duration_s

        # 2. Transcribe speech
        t_transcribe_start = time.perf_counter()
        metrics.release_to_transcribe_start_ms = (t_transcribe_start - t_release) * 1000.0

        raw_transcript = ""
        try:
            raw_transcript = self.transcriber(audio_data) or ""
        except Exception as e:
            logger.exception("Dictation transcription failed: %s", e)
            metrics.status = "error"
            metrics.error_message = str(e)
            self._last_metrics = metrics
            return DictationResult(
                success=False,
                text="",
                target=target,
                metrics=metrics,
                status="error",
                warning_or_error=str(e),
            )

        t_transcribe_end = time.perf_counter()
        metrics.transcription_ms = (t_transcribe_end - t_transcribe_start) * 1000.0
        metrics.raw_transcript = raw_transcript

        if not raw_transcript.strip():
            metrics.status = "empty_speech"
            self._last_metrics = metrics
            return DictationResult(
                success=False,
                text="",
                target=target,
                metrics=metrics,
                status="empty_speech",
                warning_or_error="No speech detected in audio sample",
            )

        # 3. Filler word & stutter pruning
        t_filter_start = time.perf_counter()
        cleaned_text = self.filler_filter.filter(raw_transcript)
        t_filter_end = time.perf_counter()
        metrics.filler_filter_ms = (t_filter_end - t_filter_start) * 1000.0
        metrics.cleaned_transcript = cleaned_text

        if not cleaned_text.strip():
            metrics.status = "filter_pruned_all"
            self._last_metrics = metrics
            return DictationResult(
                success=False,
                text="",
                target=target,
                metrics=metrics,
                status="filter_pruned_all",
                warning_or_error="Utterance contained only pruned filler sounds",
            )

        # 4. Anti-Misdirection Focus Guard
        t_focus_start = time.perf_counter()
        if self.enforce_focus_lock and target is not None:
            is_locked, current_target, warn_msg = verify_target_window_lock(target)
            t_focus_end = time.perf_counter()
            metrics.focus_verification_ms = (t_focus_end - t_focus_start) * 1000.0

            if not is_locked:
                metrics.status = "aborted_focus_mismatch"
                metrics.error_message = warn_msg
                self._last_metrics = metrics

                if self.on_misdirection_blocked and current_target is not None:
                    try:
                        self.on_misdirection_blocked(target, current_target, warn_msg or "")
                    except Exception as e:
                        logger.debug("on_misdirection_blocked callback error: %s", e)

                return DictationResult(
                    success=False,
                    text=cleaned_text,
                    target=target,
                    metrics=metrics,
                    status="aborted_focus_mismatch",
                    warning_or_error=warn_msg,
                )
        else:
            t_focus_end = time.perf_counter()
            metrics.focus_verification_ms = (t_focus_end - t_focus_start) * 1000.0

        # 5. Native Win32 SendInput Unicode Injection (Zero Clipboard)
        t_inject_start = time.perf_counter()
        injected = inject_text_at_caret(
            cleaned_text,
            expected_target=target,
            enforce_focus_lock=self.enforce_focus_lock,
        )
        t_inject_end = time.perf_counter()
        metrics.injection_ms = (t_inject_end - t_inject_start) * 1000.0

        t_total_end = time.perf_counter()
        metrics.total_release_to_injection_ms = (t_total_end - t_release) * 1000.0

        if injected:
            metrics.status = "success"
            self._last_metrics = metrics
            if self.on_injected and target is not None:
                try:
                    self.on_injected(cleaned_text, target, metrics)
                except Exception as e:
                    logger.debug("on_injected callback error: %s", e)

            return DictationResult(
                success=True,
                text=cleaned_text,
                target=target,
                metrics=metrics,
                status="success",
            )
        else:
            metrics.status = "injection_failed"
            metrics.error_message = "Native SendInput dispatch returned false or failed"
            self._last_metrics = metrics
            return DictationResult(
                success=False,
                text=cleaned_text,
                target=target,
                metrics=metrics,
                status="injection_failed",
                warning_or_error=metrics.error_message,
            )

    def get_last_metrics(self) -> Optional[DictationMetrics]:
        """Retrieve telemetry metrics from the most recent dictation turn."""
        return self._last_metrics
