"""Mocked tests for process matching and firewall command handling.

The runner fakes PowerShell, so no real firewall rule is created or
removed by these tests.
"""

import json

import pytest

from app_blocker import select_violations
from app_discovery import normalize_path
from network_blocker import FirewallError, NetworkBlocker, quote_ps
from utils import ActivityLog


def test_select_violations_matches_exact_executable_only(tmp_path):
    game = tmp_path / "Game.exe"
    game.write_bytes(b"MZ")
    other = tmp_path / "Other.exe"
    other.write_bytes(b"MZ")
    targets = {normalize_path(str(game)): "Game"}
    infos = [
        {"pid": 100, "exe": str(game)},
        {"pid": 101, "exe": str(other)},
        {"pid": 102, "exe": str(game)},
    ]
    result = select_violations(infos, targets)
    assert sorted(pid for pid, _exe, _name in result) == [100, 102]
    result = select_violations(infos, targets, ignore_pids={102}, own_pid=100)
    assert result == []


def test_select_violations_never_matches_critical_processes(tmp_path):
    csrss = tmp_path / "csrss.exe"
    csrss.write_bytes(b"MZ")
    targets = {normalize_path(str(csrss)): "csrss"}
    assert select_violations([{"pid": 4, "exe": str(csrss)}], targets) == []


def test_quote_ps_escapes_single_quotes():
    assert quote_ps("C:\\O'Brien\\app.exe") == "'C:\\O''Brien\\app.exe'"


def test_rule_name_has_project_prefix():
    name = NetworkBlocker.make_rule_name("session-1", 2, r"C:\Apps\Demo.exe")
    assert name.startswith("SmartAINetworkGuard - ")
    assert "Demo.exe" in name


def make_blocker(responses, admin=True):
    calls = []

    def runner(script):
        calls.append(script)
        value = responses.pop(0) if responses else ""
        if isinstance(value, Exception):
            raise value
        return value

    blocker = NetworkBlocker(ActivityLog(), runner=runner, admin_check=lambda: admin)
    return blocker, calls


def test_create_rules_creates_and_verifies(tmp_path):
    exe = tmp_path / "Demo.exe"
    exe.write_bytes(b"MZ")
    check = {"Enabled": "True", "Direction": "Outbound", "Action": "Block", "Program": str(exe)}
    blocker, calls = make_blocker(["", json.dumps(check)])
    rules = blocker.create_rules("session-1", [{"name": "Demo", "exe_path": str(exe)}])
    assert len(rules) == 1
    assert "New-NetFirewallRule" in calls[0]
    assert str(exe) in calls[0]
    assert "Get-NetFirewallRule" in calls[1]


def test_verify_rule_rejects_wrong_program():
    blocker, _calls = make_blocker([json.dumps({
        "Enabled": "True", "Direction": "Outbound", "Action": "Block",
        "Program": r"C:\Other\Wrong.exe",
    })])
    with pytest.raises(FirewallError) as error:
        blocker.verify_rule("SmartAINetworkGuard - s - 1 - Demo.exe", r"C:\Apps\Demo.exe")
    assert "different executable" in str(error.value)


def test_create_rules_rejects_missing_executable(tmp_path):
    blocker, calls = make_blocker([])
    with pytest.raises(FirewallError):
        blocker.create_rules("session-1", [{"name": "Ghost",
                                             "exe_path": str(tmp_path / "Ghost.exe")}])
    assert calls == []


def test_create_rules_rolls_back_on_verification_failure(tmp_path):
    exe = tmp_path / "Demo.exe"
    exe.write_bytes(b"MZ")
    blocker, calls = make_blocker([
        "",  # create rule
        json.dumps({"Enabled": "False", "Direction": "Outbound", "Action": "Block",
                    "Program": str(exe)}),  # verification fails
        "",  # rollback remove
        FirewallError("Firewall rule was not found."),  # rollback verification
    ])
    with pytest.raises(FirewallError):
        blocker.create_rules("session-1", [{"name": "Demo", "exe_path": str(exe)}])
    assert any("Remove-NetFirewallRule" in call for call in calls)


def test_remove_rules_ignores_rules_not_owned_by_project():
    blocker, calls = make_blocker([])
    assert blocker.remove_rules(["SomeOtherProduct|rule"]) == []
    assert calls == []
