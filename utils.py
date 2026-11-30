"""Small Windows helper functions shared by the whole program.

Covers data folders, logging, administrator checks, UAC elevation,
the single instance lock and short friendly error messages.
"""

from __future__ import annotations

import collections
import ctypes
import html
import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
from datetime import datetime
from logging.handlers import RotatingFileHandler

APP_NAME = "SmartAINetworkGuard"
APP_TITLE = "Smart AI Network Guard"
APP_VERSION = "1.0"
DEFAULT_MODEL = "gemini-3.1-flash-lite"
# Model names change often. The -latest aliases keep the app working
# while the listed fixed versions stay available to new API keys.
MODEL_CHOICES = ["gemini-3.1-flash-lite", "gemini-flash-latest", "gemini-3.8-flash",
                 "gemini-3.5-flash"]
PROJECT_RULE_PREFIX = "SmartAINetworkGuard - "  # Windows Firewall rejects "|" in rule names
MUTEX_NAME = "Local\\SmartAINetworkGuard_SingleInstance"
CREATE_NO_WINDOW = 0x08000000

logger = logging.getLogger(APP_NAME)


def app_data_dir() -> str:
    """Return (and create) the folder for settings, session files and logs."""
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    path = os.path.join(base, APP_NAME)
    os.makedirs(path, exist_ok=True)
    return path


def logs_dir() -> str:
    path = os.path.join(app_data_dir(), "logs")
    os.makedirs(path, exist_ok=True)
    return path


def is_admin() -> bool:
    """True when the process can change Windows Firewall rules."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def enable_dpi_awareness() -> None:
    """Make the window sharp on high DPI screens."""
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def setup_logging() -> logging.Logger:
    """Configure the rotating diagnostic log file."""
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    logger.propagate = False
    formatter = logging.Formatter("%(asctime)s | %(levelname)-7s | %(message)s", "%Y-%m-%d %H:%M:%S")
    try:
        handler = RotatingFileHandler(
            os.path.join(logs_dir(), "app.log"), maxBytes=512_000, backupCount=2, encoding="utf-8"
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    except OSError:
        pass
    if sys.stderr is not None:
        stream = logging.StreamHandler()
        stream.setFormatter(formatter)
        logger.addHandler(stream)
    return logger


class ActivityLog:
    """Thread safe list of the latest events shown on the Activity page."""

    def __init__(self, limit: int = 300):
        self._entries = collections.deque(maxlen=limit)
        self._lock = threading.Lock()
        self.revision = 0

    def add(self, message: str, level: str = "info") -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        with self._lock:
            self._entries.append((stamp, level, str(message)))
            self.revision += 1
        getattr(logger, level, logger.info)(message)

    def entries(self) -> list[tuple[str, str, str]]:
        with self._lock:
            return list(self._entries)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self.revision += 1


def format_duration(seconds) -> str:
    """Format seconds as HH:MM:SS."""
    seconds = max(0, int(seconds))
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


def friendly_ps_error(raw_output: str) -> str:
    """Turn raw PowerShell output into a short, readable message."""
    text = (raw_output or "").strip()
    if not text:
        return "Windows Firewall operation failed."
    if "#< CLIXML" in text:
        messages = re.findall(r'<S S="Error">(.*?)</S>', text, re.S)
        if messages:
            text = " ".join(html.unescape(item) for item in messages)
            text = text.replace("_x000D__x000A_", " ").replace("_x000A_", " ")
    lowered = text.lower()
    if "access is denied" in lowered or "requires elevation" in lowered:
        return "Administrator permission is required for this Windows Firewall operation."
    if "no msft_netfirewallrule objects found" in lowered:
        return "Firewall rule was not found."
    if "group policy" in lowered or ("policy" in lowered and "prevent" in lowered):
        return "A Group Policy setting prevents changing Windows Firewall rules."
    if "not recognized" in lowered or "commandnotfoundexception" in lowered:
        return "Windows PowerShell could not run the firewall command."
    if "invalid" in lowered and ("program" in lowered or "path" in lowered):
        return "The application path was rejected by Windows Firewall."
    return "Windows Firewall error: " + " ".join(text.split())[:220]


def show_message(text: str, title: str = APP_TITLE, error: bool = False) -> None:
    """Show a native message box without starting Tkinter."""
    flags = 0x10 if error else 0x40
    try:
        ctypes.windll.user32.MessageBoxW(None, text, title, flags)
    except Exception:
        print(f"{title}: {text}")


def acquire_single_instance(timeout: float = 0.0):
    """Acquire the program mutex. Returns a handle, or None if already running."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create_mutex = kernel32.CreateMutexW
    create_mutex.restype = ctypes.c_void_p
    create_mutex.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
    deadline = time.time() + max(0.0, timeout)
    while True:
        handle = create_mutex(None, False, MUTEX_NAME)
        if handle and ctypes.get_last_error() != 183:  # ERROR_ALREADY_EXISTS
            return handle
        if handle:
            kernel32.CloseHandle(handle)
        if time.time() >= deadline:
            return None
        time.sleep(0.4)


def release_single_instance(handle) -> None:
    if not handle:
        return
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle(handle)
    except Exception:
        pass


def relaunch_as_admin(extra_args=()):
    """Start an elevated copy of the program. Returns (success, message)."""
    if getattr(sys, "frozen", False):
        executable = sys.executable
        parameters = subprocess.list2cmdline(list(extra_args))
    else:
        executable = sys.executable
        parameters = subprocess.list2cmdline([os.path.abspath(sys.argv[0]), *extra_args])
    try:
        result = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", executable, parameters, os.getcwd(), 1
        )
    except Exception:
        return False, "Administrator permission could not be requested."
    result = int(result or 0)
    if result <= 32:
        if result == 5:
            return False, "Administrator permission was cancelled."
        return False, "Administrator permission could not be obtained."
    return True, "A new administrator window was started."


def open_folder(path: str) -> None:
    try:
        os.startfile(path)  # type: ignore[attr-defined]
    except OSError:
        pass


def load_settings() -> dict:
    """Load small non-secret settings (currently the AI model)."""
    path = os.path.join(app_data_dir(), "settings.json")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    model = str(data.get("model") or DEFAULT_MODEL).strip()[:80]
    if model not in MODEL_CHOICES:
        model = DEFAULT_MODEL
    return {"model": model}


def save_settings(settings: dict) -> None:
    path = os.path.join(app_data_dir(), "settings.json")
    model = str(settings.get("model") or DEFAULT_MODEL).strip()[:80]
    data = {"model": model if model in MODEL_CHOICES else DEFAULT_MODEL}
    tmp_path = path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
    os.replace(tmp_path, path)
