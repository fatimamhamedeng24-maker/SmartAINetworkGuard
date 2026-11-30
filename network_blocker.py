"""Application level network blocking with Windows Defender Firewall.

One outbound block rule is created per approved executable. Every rule
is verified after creation, and only rules carrying this project's own
name prefix can ever be removed.
"""

from __future__ import annotations

import json
import os
import subprocess
import time

from app_discovery import normalize_path
from utils import CREATE_NO_WINDOW, PROJECT_RULE_PREFIX, friendly_ps_error, is_admin, logger


class FirewallError(Exception):
    """A short, user friendly Windows Firewall error."""


def quote_ps(value: str) -> str:
    """Quote a value for a single quoted PowerShell string."""
    return "'" + str(value).replace("'", "''") + "'"


class NetworkBlocker:
    """Create, verify and remove project owned outbound firewall rules."""

    def __init__(self, activity, runner=None, admin_check=None):
        self.activity = activity
        self._run = runner or self._run_powershell
        self._admin_check = admin_check or is_admin

    def check_admin(self) -> None:
        if not self._admin_check():
            raise FirewallError("Administrator permission is required to change Windows Firewall rules.")

    @staticmethod
    def make_rule_name(session_id: str, index: int, exe_path: str) -> str:
        safe_name = os.path.basename(exe_path)[:60]
        return f"{PROJECT_RULE_PREFIX}{str(session_id)[:40]} - {index} - {safe_name}"[:200]

    @staticmethod
    def build_create_script(rule_name: str, exe_path: str) -> str:
        return (
            "New-NetFirewallRule -DisplayName {name} -Direction Outbound -Action Block "
            "-Program {program} -Profile Any -Enabled True -Description {description} "
            "-ErrorAction Stop | Out-Null"
        ).format(
            name=quote_ps(rule_name),
            program=quote_ps(exe_path),
            description=quote_ps("SmartAINetworkGuard session rule"),
        )

    @staticmethod
    def build_verify_script(rule_name: str) -> str:
        return (
            "$r = Get-NetFirewallRule -DisplayName {name} -ErrorAction Stop; "
            "$f = $r | Get-NetFirewallApplicationFilter; "
            "[pscustomobject]@{{Enabled=$r.Enabled.ToString();"
            "Direction=$r.Direction.ToString();Action=$r.Action.ToString();"
            "Program=$f.Program}} | ConvertTo-Json -Compress"
        ).format(name=quote_ps(rule_name))

    @staticmethod
    def build_remove_script(rule_name: str) -> str:
        return f"Remove-NetFirewallRule -DisplayName {quote_ps(rule_name)} -ErrorAction Stop"

    def _run_powershell(self, script: str) -> str:
        command = [
            "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-Command", "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; " + script,
        ]
        started = time.time()
        try:
            completed = subprocess.run(
                command, capture_output=True, timeout=30, creationflags=CREATE_NO_WINDOW,
                encoding="utf-8", errors="replace",
            )
        except subprocess.TimeoutExpired as exc:
            raise FirewallError("Windows PowerShell did not respond in time.") from exc
        except OSError as exc:
            raise FirewallError("Windows PowerShell could not be started.") from exc
        logger.info("PowerShell firewall command took %.1f s (rc=%s)",
                    time.time() - started, completed.returncode)
        if completed.returncode != 0:
            raw_error = (completed.stderr or completed.stdout or "").strip()
            logger.warning("PowerShell firewall error: %s", " ".join(raw_error.split())[:600])
            raise FirewallError(friendly_ps_error(raw_error))
        return completed.stdout or ""

    def verify_rule(self, rule_name: str, exe_path: str) -> bool:
        """Check that the rule exists, is enabled, outbound and points to the exe."""
        raw = self._run(self.build_verify_script(rule_name))
        try:
            data = json.loads(raw.strip() or "{}")
        except ValueError as exc:
            raise FirewallError("Windows Firewall returned an unreadable verification result.") from exc
        if isinstance(data, list):
            data = data[0] if data else {}
        if not isinstance(data, dict):
            raise FirewallError("Windows Firewall returned an unreadable verification result.")
        if str(data.get("Enabled", "")).lower() != "true":
            raise FirewallError("The firewall rule was created but is not enabled.")
        if str(data.get("Direction", "")).lower() != "outbound":
            raise FirewallError("The firewall rule has the wrong direction.")
        if str(data.get("Action", "")).lower() != "block":
            raise FirewallError("The firewall rule does not block traffic.")
        if normalize_path(str(data.get("Program") or "")) != normalize_path(exe_path):
            raise FirewallError("The firewall rule points to a different executable.")
        return True

    def rule_exists(self, rule_name: str) -> bool:
        try:
            self._run(self.build_verify_script(rule_name))
            return True
        except FirewallError as exc:
            if "not found" in str(exc).lower():
                return False
            raise

    def create_rules(self, session_id: str, targets: list[dict]) -> list[str]:
        """Create and verify one outbound block rule per approved executable."""
        self.check_admin()
        created: list[str] = []
        seen_paths = set()
        try:
            for index, target in enumerate(targets, 1):
                if target.get("supported") is False:
                    continue
                exe_path = target.get("exe_path", "")
                name = target.get("name") or os.path.basename(exe_path)
                if not exe_path or not os.path.isabs(exe_path) or not exe_path.lower().endswith(".exe"):
                    raise FirewallError(f"Invalid executable path for {name or 'an application'}.")
                if not os.path.isfile(exe_path):
                    raise FirewallError(f"The executable for {name} was not found.")
                normalized = normalize_path(exe_path)
                if normalized in seen_paths:
                    continue
                seen_paths.add(normalized)
                rule_name = self.make_rule_name(session_id, index, exe_path)
                self._run(self.build_create_script(rule_name, exe_path))
                created.append(rule_name)
                self.verify_rule(rule_name, exe_path)
                self.activity.add(f"Firewall block rule added for {name}.", "success")
            if not created:
                raise FirewallError("No supported applications were selected for network blocking.")
        except Exception as exc:
            if created:
                logger.warning("Rolling back %s partially created firewall rule(s)", len(created))
                self.remove_rules(created)
            if isinstance(exc, FirewallError):
                raise
            logger.exception("Unexpected firewall error")
            raise FirewallError("Could not apply the Windows Firewall rules.") from exc
        return created

    def remove_rules(self, rule_names: list[str]) -> list[str]:
        """Remove project owned rules. Returns the names that could not be removed."""
        failed: list[str] = []
        for rule_name in rule_names:
            if not rule_name or not rule_name.startswith(PROJECT_RULE_PREFIX):
                logger.warning("Ignored firewall rule not owned by this project: %s", rule_name)
                continue
            removed = False
            try:
                self._run(self.build_remove_script(rule_name))
                removed = True
            except FirewallError as exc:
                removed = "not found" in str(exc).lower()
            still_exists = True
            try:
                still_exists = self.rule_exists(rule_name)
            except FirewallError as exc:
                logger.error("Could not verify removal of %s: %s", rule_name, exc)
            app_name = rule_name.rsplit(" - ", 1)[-1]
            if removed and not still_exists:
                self.activity.add(f"Firewall rule removed for {app_name}.", "info")
            else:
                failed.append(rule_name)
                self.activity.add(f"Could not remove firewall rule for {app_name}.", "error")
        return failed
