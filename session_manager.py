"""Session state, countdown data and crash safe persistence.

A session can use Application Blocking, Network Blocking or both. The
controller keeps every state transition in one place so the interface
never has to guess whether a session is really active.
"""

from __future__ import annotations

import json
import os
import time
import uuid

from app_blocker import AppBlocker
from app_discovery import is_protected_application, normalize_path
from network_blocker import FirewallError, NetworkBlocker
from utils import is_admin, logger

MIN_DURATION_MINUTES = 1
MAX_DURATION_MINUTES = 1440
MAX_TARGETS = 20

PENDING_FILE = "pending_session.json"
ACTIVE_FILE = "active_session.json"


class SessionController:
    def __init__(self, data_dir: str, activity, app_blocker=None, network_blocker=None,
                 admin_check=None, clock=None):
        self.data_dir = data_dir
        os.makedirs(self.data_dir, exist_ok=True)
        self.activity = activity
        self.app_blocker = app_blocker or AppBlocker(activity)
        self.network_blocker = network_blocker or NetworkBlocker(activity)
        self._admin_check = admin_check or is_admin
        self._clock = clock or time.time
        self.session = None

    @property
    def has_active(self) -> bool:
        return self.session is not None

    def remaining_seconds(self) -> int:
        if not self.session:
            return 0
        if not self.session.get("end_time"):
            # Startup is still running: show the full duration, never zero,
            # so the timer cannot end a session that has not started yet.
            return int(self.session.get("duration_minutes") or 0) * 60
        return max(0, int(round(self.session["end_time"] - self._clock())))

    def is_expired(self) -> bool:
        return bool(self.session and self.session.get("end_time") and self.remaining_seconds() <= 0)

    def start(self, task: str, summary: str, targets: list[dict], app_blocking: bool,
              network_blocking: bool, duration_minutes, ignore_pids=(), close_pids=()):
        """Start a session. Returns (success, message)."""
        if self.session is not None:
            return False, "A session is already active."
        if not app_blocking and not network_blocking:
            return False, "Choose Application Blocking, Network Blocking, or both."
        try:
            duration_minutes = int(duration_minutes)
        except (TypeError, ValueError):
            return False, "Choose a valid session duration."
        if not MIN_DURATION_MINUTES <= duration_minutes <= MAX_DURATION_MINUTES:
            return False, f"Duration must be between {MIN_DURATION_MINUTES} and {MAX_DURATION_MINUTES} minutes."

        cleaned_targets = self._clean_targets(targets)
        if not cleaned_targets:
            return False, "Select at least one supported application to restrict."

        if network_blocking:
            if not self._admin_check():
                return False, "Administrator permission is required to change Windows Firewall rules."
            stale = self._load_active()
            if stale and stale.get("rule_names"):
                return False, "A previous session left firewall rules. Clean them up first."

        session_id = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4]
        session = {
            "session_id": session_id,
            "task": (task or "")[:300],
            "summary": (summary or "")[:400],
            "targets": cleaned_targets,
            "app_blocking": bool(app_blocking),
            "network_blocking": bool(network_blocking),
            "duration_minutes": duration_minutes,
            "started_at": None,
            "end_time": None,
            "rule_names": [],
        }
        self.session = session
        rule_names: list[str] = []
        try:
            if network_blocking:
                rule_names = self.network_blocker.create_rules(session_id, cleaned_targets)
                if self.session is not session:
                    raise RuntimeError("Session startup was cancelled.")
                session["rule_names"] = list(rule_names)
                # Save rule names immediately so a crash cannot orphan them.
                self._save_active(session)
            if app_blocking:
                self.app_blocker.start(cleaned_targets, ignore_pids=ignore_pids, close_pids=close_pids)
            session["started_at"] = self._clock()
            session["end_time"] = self._clock() + duration_minutes * 60
            self._save_active(session)
        except Exception as exc:
            rollback_message = self._rollback_start(session, rule_names)
            logger.exception("Session startup failed")
            if rollback_message:
                return False, rollback_message
            if isinstance(exc, FirewallError):
                return False, str(exc)
            return False, "Session startup failed. See the Activity page for details."

        details = []
        if network_blocking:
            details.append(f"{len(rule_names)} firewall rule(s)")
        if app_blocking:
            details.append("application monitoring")
        self.activity.add(
            f"Session started with {' and '.join(details)}. "
            f"Duration: {duration_minutes} minute(s).", "success"
        )
        return True, "Session started."

    def _rollback_start(self, session: dict, rule_names: list[str]) -> str:
        """Undo a failed startup. Returns a message about what happened."""
        try:
            self.app_blocker.stop()
        except Exception:
            logger.exception("Could not stop the application blocker during rollback")
        rules = list(rule_names or session.get("rule_names") or [])
        session_id = session.get("session_id", "failed")
        self.session = None
        failed: list[str] = []
        if rules:
            try:
                failed = self.network_blocker.remove_rules(rules)
            except Exception:
                logger.exception("Could not roll back firewall rules")
                failed = rules
        if failed:
            self._save_active({"session_id": session_id, "rule_names": failed,
                               "created_at": self._clock()})
            self.activity.add(
                "Session startup failed and some firewall rules could not be removed. "
                "Use Retry Cleanup.", "error"
            )
            return "Session startup failed. Some firewall rules remain - use Retry Cleanup."
        self._clear_active()
        self.activity.add("Session startup failed. Nothing was activated.", "error")
        return ""

    def end(self, reason: str = "ended by the user"):
        """End the active session, or finish the cleanup of a previous one."""
        session = self.session
        if session is not None:
            self.session = None
            try:
                self.app_blocker.stop()
            except Exception:
                logger.exception("Could not stop the application blocker")
            rule_names = list(session.get("rule_names") or [])
            session_id = session.get("session_id", "previous")
        else:
            data = self._load_active()
            if not data:
                return True, "No active session."
            rule_names = [name for name in data.get("rule_names") or [] if isinstance(name, str)]
            session_id = data.get("session_id", "previous")

        failed: list[str] = []
        if rule_names:
            try:
                failed = self.network_blocker.remove_rules(rule_names)
            except Exception:
                logger.exception("Could not remove firewall rules")
                failed = rule_names
        if failed:
            self._save_active({"session_id": session_id, "rule_names": failed,
                               "created_at": self._clock()})
            self.activity.add(
                f"Session ended, but {len(failed)} firewall rule(s) remain. Retry cleanup.", "error"
            )
            return False, f"{len(failed)} firewall rule(s) could not be removed. Use Retry Cleanup."
        self._clear_active()
        self.activity.add(f"Session ended ({reason}). All restrictions were removed.", "success")
        return True, "Session ended. All restrictions were removed."

    def cleanup_previous(self):
        """Remove firewall rules left behind by an earlier crash."""
        if self.session is not None:
            return False, "A session is active. End it first."
        data = self._load_active()
        rule_names = [name for name in (data or {}).get("rule_names") or [] if isinstance(name, str)]
        if not rule_names:
            self._clear_active()
            return True, "No previous firewall rules were found."
        if not self._admin_check():
            return False, "Administrator permission is required to remove firewall rules."
        try:
            failed = self.network_blocker.remove_rules(rule_names)
        except Exception:
            logger.exception("Cleanup of previous firewall rules failed")
            failed = rule_names
        if failed:
            self._save_active({"session_id": (data or {}).get("session_id", "previous"),
                               "rule_names": failed, "created_at": self._clock()})
            self.activity.add(f"Cleanup failed for {len(failed)} firewall rule(s). Try again.", "error")
            return False, "Some firewall rules could not be removed. Try again."
        self._clear_active()
        self.activity.add("Previous session firewall rules were cleaned up.", "success")
        return True, "Previous firewall rules were removed."

    def find_running_targets(self, targets: list[dict]) -> list[dict]:
        try:
            return self.app_blocker.find_running(targets)
        except Exception:
            logger.exception("Could not scan running processes")
            return []

    # ---------------------------------------------------------------- storage
    def _write_json(self, path: str, data: dict) -> None:
        tmp_path = path + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
        os.replace(tmp_path, path)

    def _read_json(self, path: str):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                return json.load(handle)
        except (OSError, ValueError):
            return None

    def _save_active(self, session: dict) -> None:
        data = {
            "session_id": session.get("session_id", ""),
            "rule_names": list(session.get("rule_names") or []),
            "saved_at": self._clock(),
        }
        try:
            self._write_json(os.path.join(self.data_dir, ACTIVE_FILE), data)
        except OSError:
            logger.exception("Could not save the active session file")

    def _load_active(self):
        data = self._read_json(os.path.join(self.data_dir, ACTIVE_FILE))
        return data if isinstance(data, dict) else None

    def _clear_active(self) -> None:
        try:
            os.remove(os.path.join(self.data_dir, ACTIVE_FILE))
        except OSError:
            pass

    def stale_rule_count(self) -> int:
        if self.session is not None:
            return 0
        data = self._load_active() or {}
        return len([name for name in data.get("rule_names") or [] if isinstance(name, str)])

    def save_pending(self, payload: dict) -> None:
        data = {
            "task": str(payload.get("task") or "")[:2000],
            "summary": str(payload.get("summary") or "")[:400],
            "duration_minutes": int(payload.get("duration_minutes") or 0),
            "app_blocking": bool(payload.get("app_blocking")),
            "network_blocking": bool(payload.get("network_blocking")),
            "targets": [
                {
                    "id": str(target.get("id", ""))[:40],
                    "name": str(target.get("name", ""))[:120],
                    "exe_path": target.get("exe_path", ""),
                    "supported": bool(target.get("supported", True)),
                }
                for target in payload.get("targets") or []
            ],
            "saved_at": self._clock(),
        }
        self._write_json(os.path.join(self.data_dir, PENDING_FILE), data)

    def load_pending(self):
        """Read and validate a session prepared before UAC elevation."""
        data = self._read_json(os.path.join(self.data_dir, PENDING_FILE))
        if not isinstance(data, dict):
            return None
        targets = self._clean_targets(data.get("targets") or [])
        if not targets:
            return None
        try:
            duration = int(data.get("duration_minutes"))
        except (TypeError, ValueError):
            return None
        if not MIN_DURATION_MINUTES <= duration <= MAX_DURATION_MINUTES:
            return None
        app_blocking = bool(data.get("app_blocking"))
        network_blocking = bool(data.get("network_blocking"))
        if not app_blocking and not network_blocking:
            return None
        return {
            "task": str(data.get("task") or "")[:2000],
            "summary": str(data.get("summary") or "")[:400],
            "duration_minutes": duration,
            "app_blocking": app_blocking,
            "network_blocking": network_blocking,
            "targets": targets,
        }

    def clear_pending(self) -> None:
        try:
            os.remove(os.path.join(self.data_dir, PENDING_FILE))
        except OSError:
            pass

    # ---------------------------------------------------------------- helpers
    def _clean_targets(self, targets: list[dict]) -> list[dict]:
        cleaned: list[dict] = []
        seen = set()
        for target in targets or []:
            if not isinstance(target, dict) or target.get("supported") is False:
                continue
            exe_path = target.get("exe_path", "")
            if not isinstance(exe_path, str) or not exe_path.lower().endswith(".exe"):
                continue
            exe_path = os.path.normpath(exe_path)
            if not os.path.isfile(exe_path):
                continue
            name = str(target.get("name") or os.path.basename(exe_path))[:120]
            if is_protected_application(name, exe_path):
                continue
            normalized = normalize_path(exe_path)
            if normalized in seen:
                continue
            seen.add(normalized)
            cleaned.append({
                "id": str(target.get("id", ""))[:40],
                "name": name,
                "exe_path": exe_path,
                "supported": True,
            })
            if len(cleaned) >= MAX_TARGETS:
                break
        return cleaned
