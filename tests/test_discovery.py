"""Tests for application discovery filtering and duplicate handling."""

from app_discovery import (
    build_app_list, is_irrelevant_application, is_protected_application,
    make_app_id,
)


def test_make_app_id_is_stable_and_path_sensitive():
    first = make_app_id(r"C:\Apps\Demo.exe")
    assert first.startswith("app_")
    assert first == make_app_id(r"C:\Apps\Demo.exe")
    assert first != make_app_id(r"C:\Other\Demo.exe")


def test_irrelevant_applications_are_detected():
    assert is_irrelevant_application("Setup", r"C:\Apps\setup.exe")
    assert is_irrelevant_application("Update Helper", r"C:\Apps\helper.exe")
    assert is_irrelevant_application("Python 3.13 (64-bit)", r"C:\Apps\python-3.13.5-amd64.exe")
    assert is_irrelevant_application("Uninstall Demo", r"C:\Apps\unins000.exe")
    assert not is_irrelevant_application(
        "Google Chrome", r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    )


def test_protected_components_are_detected():
    assert is_protected_application("csrss", r"C:\Windows\System32\csrss.exe")
    assert is_protected_application(
        "Windows Defender", r"C:\Program Files\Windows Defender\MsMpEng.exe"
    )
    assert is_protected_application(
        "FlexNet Licensing Service", r"C:\Program Files\Licensing\flexnet.exe"
    )
    assert not is_protected_application(
        "Google Chrome", r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    )


def test_build_app_list_ignores_installers_and_merges_duplicates(tmp_path):
    exe_a = tmp_path / "DemoOne.exe"
    exe_a.write_bytes(b"MZ")
    exe_b = tmp_path / "DemoTwo.exe"
    exe_b.write_bytes(b"MZ")
    setup = tmp_path / "setup.exe"
    setup.write_bytes(b"MZ")

    candidates = [
        {"name": "Demo", "exe_path": str(exe_a), "publisher": "", "source": "Registry"},
        {"name": "Demo", "exe_path": str(exe_b), "publisher": "", "source": "Start Menu"},
        {"name": "Setup", "exe_path": str(setup), "publisher": "", "source": "Registry"},
    ]
    user_apps, protected_apps, ignored = build_app_list(candidates)
    assert [app["name"] for app in user_apps] == ["Demo"]
    assert user_apps[0]["supported"] is True
    assert protected_apps == []
    assert ignored == 1


def test_build_app_list_marks_protected_components(tmp_path):
    csrss = tmp_path / "csrss.exe"
    csrss.write_bytes(b"MZ")
    candidates = [{"name": "csrss", "exe_path": str(csrss), "publisher": "", "source": "Running"}]
    user_apps, protected_apps, _ignored = build_app_list(candidates)
    assert user_apps == []
    assert protected_apps[0]["protected"] is True
    assert protected_apps[0]["supported"] is False
