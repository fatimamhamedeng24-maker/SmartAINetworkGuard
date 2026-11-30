"""Close restricted applications while a focus session is active.

This is process monitoring, not kernel level execution prevention. A
restricted application can open briefly before its process is detected
and closed. Only the exact approved executable paths are closed.
"""

from __future__ import annotations

import os
import sys
import threading
import time

import psutil

from app_discovery import CRITICAL_EXE_NAMES, normalize_path
from utils import logger


def select_violations(process_infos, targets, ignore_pids=frozenset(), own_pid: int = 0,
                      own_exe: str = ""):
    """Return (pid, exe_path, display_name) for processes that match targets."""
    violations = []
    own_exe_norm = normalize_path(own_exe)
    for info in process_infos:
        pid = info.get("pid") or 0
        exe_path = info.get("exe") or ""
        if not pid or not exe_path or pid == own_pid or pid in ignore_pids:
            continue
        normalized = normalize_path(exe_path)
        if not normalized or normalized == own_exe_norm:
            continue
        display_name = targets.get(normalized)
        if display_name is None:
            continue
        if os.path.basename(normalized).lower() in CRITICAL_EXE_NAMES:
            continue
        violations.append((pid, exe_path, display_name))
    return violations


class AppBlocker:
    """Background process monitor used by an active session."""

    def __init__(self, activity, poll_seconds: float = 0.7):
        self.activity = activity
        self.poll_seconds = poll_seconds
        self._targets: dict[str, str] = {}
        self._ignore_pids: set[int] = set()
        self._own_pid = os.getpid()
        self._own_exe = sys.executable
        self._stop_event = threading.Event()
        self._thread = None
        self._recent_attempts: dict[int, float] = {}
        self._lock = threading.Lock()

    def _target_map(self, targets: list[dict]) -> dict[str, str]:
        target_map = {}
        for target in targets:
            exe_path = target.get("exe_path", "")
            if not exe_path or not target.get("supported", True):
                continue
            normalized = normalize_path(exe_path)
            if not normalized or normalized == normalize_path(self._own_exe):
                continue
            if os.path.basename(normalized).lower() in CRITICAL_EXE_NAMES:
                continue
            target_map[normalized] = target.get("name") or os.path.basename(exe_path)
        return target_map

    def _collect_process_infos(self) -> list[dict]:
        infos = []
        try:
            processes = list(psutil.process_iter(["pid", "name", "exe"]))
        except Exception as exc:
            logger.info("Process scan failed: %s", exc)
            return infos
        for process in processes:
            try:
                info = dict(process.info)
            except (psutil.Error, OSError):
                continue
            if info.get("exe"):
                infos.append(info)
        return infos

    def find_running(self, targets: list[dict]) -> list[dict]:
        """Find approved applications that are already running."""
        target_map = self._target_map(targets)
        if not target_map:
            return []
        return [
            {"pid": pid, "name": name, "exe_path": exe_path}
            for pid, exe_path, name in select_violations(
                self._collect_process_infos(), target_map, frozenset(), self._own_pid, self._own_exe
            )
        ]

    def start(self, targets: list[dict], ignore_pids=(), close_pids=()) -> None:
        """Start monitoring the approved application paths."""
        self.stop()
        self._targets = self._target_map(targets)
        self._ignore_pids = {int(pid) for pid in ignore_pids}
        self._recent_attempts.clear()
        if not self._targets:
            logger.info("Application blocking has no supported targets")
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._watch_loop, daemon=True, name="AppBlocker")
        self._thread.start()
        self.activity.add(
            f"Application blocking started for {len(self._targets)} application(s).", "info"
        )
        for pid in close_pids:
            self._terminate_pid(int(pid))

    def stop(self) -> None:
        """Stop monitoring. Firewall rules are not touched here."""
        self._stop_event.set()
        thread = self._thread
        if thread and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=5)
        was_running = bool(self._targets)
        self._thread = None
        self._targets = {}
        if was_running:
            self.activity.add("Application blocking stopped.", "info")

    def _watch_loop(self) -> None:
        while not self._stop_event.wait(self.poll_seconds):
            if not self._targets:
                continue
            for pid, exe_path, name in select_violations(
                self._collect_process_infos(), self._targets,
                self._ignore_pids, self._own_pid, self._own_exe
            ):
                self._terminate_pid(pid, exe_path, name)

    def _terminate_pid(self, pid: int, expected_exe: str = "", display: str = "") -> None:
        """Close one process after checking its executable identity again."""
        with self._lock:
            if time.time() - self._recent_attempts.get(pid, 0) < 5:
                return
            self._recent_attempts[pid] = time.time()
        try:
            process = psutil.Process(pid)
            actual_exe = process.exe()
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            return
        normalized = normalize_path(actual_exe)
        if normalized not in self._targets:
            return
        if pid == self._own_pid or normalized == normalize_path(self._own_exe):
            return
        if expected_exe and normalize_path(expected_exe) != normalized:
            return
        name = display or self._targets[normalized]
        self.activity.add(f"Closing restricted application: {name} (PID {pid}).", "warning")
        try:
            process.terminate()
            try:
                process.wait(timeout=3)
            except psutil.TimeoutExpired:
                process.kill()
            self.activity.add(f"Restricted application closed: {name}.", "success")
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError) as exc:
            self.activity.add(f"Could not close {name}: {exc}", "error")
        finally:
            with self._lock:
                self._recent_attempts.pop(pid, None)
