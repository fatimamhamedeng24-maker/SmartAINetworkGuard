"""Mocked tests for session state, timer, persistence and rollback.

The firewall and process blocker are replaced by fakes, so these tests
do not touch the real Windows Firewall.
"""

import pytest

from network_blocker import FirewallError
from session_manager import SessionController
from utils import ActivityLog


class FakeBlocker:
    def __init__(self, fail=False):
        self.fail = fail
        self.started = False
        self.stopped = False
        self.find_calls = 0

    def start(self, targets, ignore_pids=(), close_pids=()):
        if self.fail:
            raise RuntimeError("blocker failed")
        self.started = True

    def stop(self):
        self.stopped = True

    def find_running(self, targets):
        self.find_calls += 1
        return []


class FakeNetwork:
    def __init__(self, fail=False, fail_remove=False):
        self.fail = fail
        self.fail_remove = fail_remove
        self.created = []
        self.removed = []

    def create_rules(self, session_id, targets):
        if self.fail:
            raise FirewallError("Windows Firewall rejected the rule.")
        self.created = [f"SmartAINetworkGuard - {session_id} - {index}"
                        for index in range(1, len(targets) + 1)]
        return list(self.created)

    def remove_rules(self, rule_names):
        self.removed.extend(rule_names)
        return list(rule_names) if self.fail_remove else []


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def exe_file(tmp_path):
    path = tmp_path / "Focus Demo.exe"
    path.write_bytes(b"MZ")
    return str(path)


def target(exe_path):
    return {"id": "app_demo", "name": "Focus Demo", "exe_path": exe_path, "supported": True}


def make_controller(tmp_path, network=None, blocker=None, admin=True, clock=None):
    return SessionController(
        str(tmp_path), ActivityLog(), app_blocker=blocker or FakeBlocker(),
        network_blocker=network or FakeNetwork(), admin_check=lambda: admin,
        clock=clock or Clock(),
    )


def test_app_only_session_does_not_require_admin(tmp_path, exe_file):
    blocker = FakeBlocker()
    controller = make_controller(tmp_path, blocker=blocker, admin=False)
    ok, message = controller.start("Study", "Focus", [target(exe_file)], True, False, 5)
    assert ok, message
    assert controller.has_active
    assert blocker.started
    ok, _message = controller.end("test finished")
    assert ok
    assert not controller.has_active
    assert blocker.stopped


def test_network_session_requires_admin(tmp_path, exe_file):
    controller = make_controller(tmp_path, admin=False)
    ok, message = controller.start("Study", "", [target(exe_file)], False, True, 5)
    assert not ok
    assert "Administrator permission" in message


def test_timer_and_expiry_use_the_clock(tmp_path, exe_file):
    clock = Clock()
    controller = make_controller(tmp_path, clock=clock)
    assert controller.start("Study", "", [target(exe_file)], True, False, 5)[0]
    assert controller.remaining_seconds() == 300
    clock.now += 120
    assert controller.remaining_seconds() == 180
    assert not controller.is_expired()
    clock.now += 200
    assert controller.is_expired()


def test_startup_session_is_not_expired_before_timer_starts(tmp_path):
    controller = make_controller(tmp_path)
    controller.session = {"session_id": "starting", "duration_minutes": 5, "end_time": None}
    assert controller.remaining_seconds() == 300
    assert not controller.is_expired()


def test_invalid_duration_and_duplicate_session_are_rejected(tmp_path, exe_file):
    controller = make_controller(tmp_path)
    assert not controller.start("Study", "", [target(exe_file)], True, False, 0)[0]
    assert not controller.start("Study", "", [target(exe_file)], True, False, "abc")[0]
    assert controller.start("Study", "", [target(exe_file)], True, False, 1)[0]
    ok, message = controller.start("Study", "", [target(exe_file)], True, False, 1)
    assert not ok and "already active" in message


def test_no_targets_is_rejected(tmp_path):
    controller = make_controller(tmp_path)
    ok, message = controller.start("Study", "", [], True, False, 5)
    assert not ok and "at least one" in message


def test_protected_targets_are_removed(tmp_path):
    protected = tmp_path / "csrss.exe"
    protected.write_bytes(b"MZ")
    controller = make_controller(tmp_path)
    ok, message = controller.start("Study", "", [target(str(protected))], True, False, 5)
    assert not ok and "at least one" in message


def test_firewall_error_fails_startup_cleanly(tmp_path, exe_file):
    network = FakeNetwork(fail=True)
    controller = make_controller(tmp_path, network=network)
    ok, message = controller.start("Study", "", [target(exe_file)], False, True, 5)
    assert not ok and "rejected" in message
    assert controller.session is None
    assert controller.stale_rule_count() == 0


def test_app_blocker_failure_rolls_back_firewall_rules(tmp_path, exe_file):
    network = FakeNetwork()
    controller = make_controller(tmp_path, network=network, blocker=FakeBlocker(fail=True))
    ok, _message = controller.start("Study", "", [target(exe_file)], True, True, 5)
    assert not ok
    assert network.removed == network.created
    assert controller.session is None
    assert controller.stale_rule_count() == 0


def test_failed_removal_keeps_rules_for_retry(tmp_path, exe_file):
    network = FakeNetwork(fail_remove=True)
    controller = make_controller(tmp_path, network=network)
    assert controller.start("Study", "", [target(exe_file)], False, True, 5)[0]
    ok, message = controller.end("test")
    assert not ok and "Retry Cleanup" in message
    assert controller.stale_rule_count() == len(network.created)

    network.fail_remove = False
    ok, message = controller.cleanup_previous()
    assert ok, message
    assert controller.stale_rule_count() == 0


def test_pending_session_round_trip(tmp_path, exe_file):
    controller = make_controller(tmp_path)
    controller.save_pending({
        "task": "Study", "summary": "Focus", "duration_minutes": 25,
        "app_blocking": True, "network_blocking": False,
        "targets": [target(exe_file)],
    })
    pending = controller.load_pending()
    assert pending is not None
    assert pending["duration_minutes"] == 25
    assert pending["targets"][0]["name"] == "Focus Demo"
    controller.clear_pending()
    assert controller.load_pending() is None


def test_cleanup_without_previous_rules_is_safe(tmp_path):
    controller = make_controller(tmp_path)
    ok, message = controller.cleanup_previous()
    assert ok
    assert "No previous" in message
