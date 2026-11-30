"""Discover installed Windows applications.

Sources: uninstall registry keys, App Paths, Start Menu shortcuts and
running desktop processes. Installers, updaters and drivers are ignored.
Protected system, security and licensing components are kept separate.
"""

from __future__ import annotations

import ctypes
import functools
import hashlib
import os
import re
import subprocess
import sys

import psutil

from utils import CREATE_NO_WINDOW, logger

try:
    import winreg
except ImportError:  # only on non Windows systems
    winreg = None

SOURCE_PRIORITY = {"Registry": 4, "App Paths": 3, "Start Menu": 2, "Running": 1}

IRRELEVANT_WORDS = (
    "uninstall", "installer", "setup", "updater", "update", "repair",
    "crash", "report", "redistributable", "vcredist", "runtime", "driver",
    "firmware", "servicing", "maintenance", "telemetry", "language pack",
    "gethelp", "python launcher", "diagnostic", "diagnostics",
)

# Processes Windows needs. They are never closed by this project.
CRITICAL_EXE_NAMES = {
    "system", "system idle process", "registry", "smss.exe", "csrss.exe",
    "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe",
    "explorer.exe", "dwm.exe", "spoolsv.exe", "taskhostw.exe", "sihost.exe",
    "ctfmon.exe", "fontdrvhost.exe", "audiodg.exe",
    "securityhealthservice.exe", "securityhealthsystray.exe",
    "msmpeng.exe", "nissrv.exe",
}

SECURITY_WORDS = (
    "windows defender", "microsoft defender", "antivirus", "mcafee", "norton",
    "kaspersky", "avast", "avg ", "bitdefender", "eset", "malwarebytes",
    "endpoint protection", "security center", "trend micro", "sophos",
    "comodo", "zonealarm",
)

LICENSING_WORDS = (
    "licensing", "license manager", "license transfer", "flexnet", "sentinel",
    "software protection", "activate", "activation", "deactivation",
)

if winreg:
    UNINSTALL_LOCATIONS = (
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_WOW64_64KEY),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_WOW64_32KEY),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", 0),
    )
    APP_PATH_LOCATIONS = (
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths", winreg.KEY_WOW64_64KEY),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths", winreg.KEY_WOW64_32KEY),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths", 0),
    )
else:  # pragma: no cover
    UNINSTALL_LOCATIONS = ()
    APP_PATH_LOCATIONS = ()


def normalize_path(path: str) -> str:
    """Normalize a Windows path so two copies compare reliably."""
    if not path:
        return ""
    cleaned = str(path).strip().strip('"')
    if not cleaned:
        return ""
    try:
        cleaned = os.path.expandvars(cleaned)
        cleaned = os.path.normpath(cleaned)
    except (OSError, ValueError):
        return cleaned.lower()
    return os.path.normcase(cleaned)


def make_app_id(exe_path: str) -> str:
    """Stable id derived from the executable path."""
    normalized = normalize_path(exe_path).encode("utf-8", "replace")
    return "app_" + hashlib.sha1(normalized).hexdigest()[:10]


def _is_own_program(exe_path: str) -> bool:
    normalized = normalize_path(exe_path)
    if not normalized:
        return False
    if normalized == normalize_path(sys.executable):
        return True
    return os.path.basename(normalized).lower() == "smartainetworkguard.exe"


def _is_store_path(exe_path: str) -> bool:
    return "\\windowsapps\\" in normalize_path(exe_path)


def _is_system_path(exe_path: str) -> bool:
    windows_dir = normalize_path(os.environ.get("SystemRoot", r"C:\Windows"))
    normalized = normalize_path(exe_path)
    return bool(normalized) and normalized.startswith(windows_dir + os.sep)


def _is_temporary_path(exe_path: str) -> bool:
    normalized = normalize_path(exe_path)
    for key in ("TEMP", "TMP"):
        folder = os.environ.get(key)
        if folder and normalized.startswith(normalize_path(folder) + os.sep):
            return True
    return False


def is_irrelevant_application(name: str, exe_path: str = "") -> bool:
    """Installers, updaters, drivers and similar helpers are not blocked."""
    exe_name = os.path.basename(exe_path or "").lower()
    if exe_name.startswith("unins"):
        return True
    if re.search(r"(?:^|[-_.])(amd64|x86|x64|win32|win64|install)(?:[-_.]|$)", exe_name):
        return True
    text = f"{name} {exe_name}".lower()
    return any(word in text for word in IRRELEVANT_WORDS)


@functools.lru_cache(maxsize=512)
def read_exe_details(exe_path: str) -> tuple[str, str]:
    """Read the friendly description and company name from an executable."""
    try:
        version = ctypes.windll.version
        size = version.GetFileVersionInfoSizeW(exe_path, None)
        if not size:
            return "", ""
        buffer = ctypes.create_string_buffer(size)
        if not version.GetFileVersionInfoW(exe_path, 0, size, buffer):
            return "", ""
        pointer = ctypes.c_void_p()
        length = ctypes.c_uint()
        if not version.VerQueryValueW(
            buffer, "\\VarFileInfo\\Translation", ctypes.byref(pointer), ctypes.byref(length)
        ) or length.value < 4:
            return "", ""
        languages = ctypes.cast(pointer, ctypes.POINTER(ctypes.c_ushort))
        language_id, code_page = languages[0], languages[1]

        def query(field: str) -> str:
            item = ctypes.c_void_p()
            item_length = ctypes.c_uint()
            key = f"\\StringFileInfo\\{language_id:04x}{code_page:04x}\\{field}"
            if version.VerQueryValueW(buffer, key, ctypes.byref(item), ctypes.byref(item_length)):
                if item.value:
                    return ctypes.wstring_at(item.value).strip("\x00").strip()
            return ""

        return query("FileDescription")[:120], query("CompanyName")[:120]
    except Exception:
        return "", ""


def is_protected_application(name: str, exe_path: str, publisher: str = "") -> bool:
    """System, security and licensing components are never blocked."""
    exe_name = os.path.basename(exe_path or "").lower()
    text = f"{name} {exe_name} {publisher}".lower()
    if _is_own_program(exe_path):
        return True
    if exe_name in CRITICAL_EXE_NAMES:
        return True
    if any(word in text for word in SECURITY_WORDS):
        return True
    if any(word in text for word in LICENSING_WORDS):
        return True
    return "\\windows defender\\" in normalize_path(exe_path)


def _reg_value(key, name: str, default: str = "") -> str:
    try:
        value, _kind = winreg.QueryValueEx(key, name)
    except OSError:
        return default
    if value is None:
        return default
    return str(value).strip()


def _icon_exe(icon: str) -> str:
    candidate = (icon or "").strip().strip('"')
    if "," in candidate:
        candidate = re.sub(r",\s*-?\d+\s*$", "", candidate).strip().strip('"')
    if candidate.lower().endswith(".exe") and os.path.isfile(candidate):
        return os.path.normpath(candidate)
    return ""


def _install_exe(display_name: str, folder: str) -> str:
    """Find the most likely main executable inside an install folder."""
    if not folder or not os.path.isdir(folder):
        return ""
    wanted = re.sub(r"[^a-z0-9]", "", display_name.lower())
    best_path, best_score = "", -1
    try:
        entries = sorted(os.listdir(folder))[:300]
    except OSError:
        return ""
    for entry in entries:
        if not entry.lower().endswith(".exe") or is_irrelevant_application(entry, entry):
            continue
        full_path = os.path.join(folder, entry)
        if not os.path.isfile(full_path):
            continue
        stem = re.sub(r"[^a-z0-9]", "", os.path.splitext(entry)[0].lower())
        score = 3 if stem and stem in wanted else (1 if stem[:5] and stem[:5] in wanted else 0)
        if score > best_score:
            best_path, best_score = full_path, score
    return os.path.normpath(best_path) if best_path else ""


def collect_registry_apps() -> list[dict]:
    """Read installed programs from the Windows uninstall registry keys."""
    candidates: list[dict] = []
    if winreg is None:
        return candidates
    for root, location, flags in UNINSTALL_LOCATIONS:
        try:
            parent = winreg.OpenKey(root, location, 0, winreg.KEY_READ | flags)
        except OSError:
            continue
        with parent:
            try:
                count = winreg.QueryInfoKey(parent)[0]
            except OSError:
                continue
            for index in range(count):
                try:
                    child = winreg.OpenKey(parent, winreg.EnumKey(parent, index))
                except OSError:
                    continue
                with child:
                    display_name = _reg_value(child, "DisplayName")
                    if not display_name or _reg_value(child, "SystemComponent") == "1":
                        continue
                    if _reg_value(child, "ParentKeyName"):
                        continue
                    release_type = _reg_value(child, "ReleaseType").lower()
                    if release_type in ("update", "security update", "hotfix", "update rollup"):
                        continue
                    exe_path = _icon_exe(_reg_value(child, "DisplayIcon"))
                    if not exe_path:
                        exe_path = _install_exe(display_name, _reg_value(child, "InstallLocation"))
                    if not exe_path:
                        continue
                    candidates.append({
                        "name": display_name[:120],
                        "exe_path": exe_path,
                        "publisher": _reg_value(child, "Publisher")[:120],
                        "source": "Registry",
                    })
    return candidates


def collect_app_path_apps() -> list[dict]:
    """Read direct executable paths from the App Paths registry keys."""
    candidates: list[dict] = []
    if winreg is None:
        return candidates
    for root, location, flags in APP_PATH_LOCATIONS:
        try:
            parent = winreg.OpenKey(root, location, 0, winreg.KEY_READ | flags)
        except OSError:
            continue
        with parent:
            try:
                count = winreg.QueryInfoKey(parent)[0]
            except OSError:
                continue
            for index in range(count):
                try:
                    exe_path = winreg.EnumKey(parent, index)
                    with winreg.OpenKey(parent, exe_path) as child:
                        exe_path = _reg_value(child, None)
                except OSError:
                    continue
                if not exe_path.lower().endswith(".exe"):
                    continue
                exe_path = exe_path.strip().strip('"')
                if not os.path.isfile(exe_path):
                    continue
                name = os.path.splitext(os.path.basename(exe_path))[0]
                candidates.append({
                    "name": name[:120],
                    "exe_path": os.path.normpath(exe_path),
                    "publisher": "",
                    "source": "App Paths",
                })
    return candidates


def collect_start_menu_apps() -> list[dict]:
    """Resolve Start Menu shortcuts to executable paths with PowerShell."""
    folders = [
        os.path.join(os.environ.get("ProgramData", ""), r"Microsoft\Windows\Start Menu\Programs"),
        os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs"),
    ]
    folders = [folder for folder in folders if folder and os.path.isdir(folder)]
    if not folders:
        return []
    quoted = ", ".join("'" + folder.replace("'", "''") + "'" for folder in folders)
    script = (
        "$ErrorActionPreference = 'SilentlyContinue'; "
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$shell = New-Object -ComObject WScript.Shell; "
        f"foreach ($folder in @({quoted})) {{ "
        "Get-ChildItem -LiteralPath $folder -Filter '*.lnk' -Recurse | ForEach-Object { "
        "$target = $shell.CreateShortcut($_.FullName).TargetPath; "
        "if ($target) { Write-Output ($_.BaseName + '|' + $target) } } }"
    )
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, timeout=25, creationflags=CREATE_NO_WINDOW,
            encoding="utf-8", errors="replace",
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.info("Start Menu discovery skipped: %s", exc)
        return []
    candidates: list[dict] = []
    for line in (completed.stdout or "").splitlines():
        if "|" not in line:
            continue
        name, target = line.split("|", 1)
        target = target.strip().strip('"')
        if not target.lower().endswith(".exe") or not os.path.isfile(target):
            continue
        candidates.append({
            "name": name.strip()[:120],
            "exe_path": os.path.normpath(target),
            "publisher": "",
            "source": "Start Menu",
        })
    return candidates


def _visible_window_pids() -> set[int]:
    """Process ids that own a visible top level window."""
    pids: set[int] = set()
    try:
        user32 = ctypes.windll.user32
        callback_type = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

        def visit(hwnd, _lparam):
            if user32.IsWindowVisible(hwnd):
                pid = ctypes.c_ulong()
                user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                if pid.value:
                    pids.add(int(pid.value))
            return True

        user32.EnumWindows(callback_type(visit), 0)
    except Exception as exc:
        logger.info("Window scan failed: %s", exc)
    return pids


def collect_running_apps() -> list[dict]:
    """Add running desktop programs and critical system processes."""
    candidates: list[dict] = []
    try:
        processes = list(psutil.process_iter(["pid", "name", "exe"]))
    except Exception as exc:
        logger.info("Running process discovery skipped: %s", exc)
        return []
    visible_pids = _visible_window_pids()
    for process in processes:
        try:
            exe_path = process.info.get("exe") or ""
            pid = int(process.info.get("pid") or 0)
        except (psutil.Error, OSError, TypeError, ValueError):
            continue
        if not exe_path.lower().endswith(".exe") or not os.path.isfile(exe_path):
            continue
        if _is_system_path(exe_path):
            if os.path.basename(exe_path).lower() in CRITICAL_EXE_NAMES:
                candidates.append({
                    "name": os.path.splitext(os.path.basename(exe_path))[0],
                    "exe_path": exe_path,
                    "publisher": "Microsoft Windows",
                    "source": "Running",
                })
            continue
        if _is_temporary_path(exe_path) or _is_own_program(exe_path):
            continue
        # Background helpers do not own a visible window, so skip them.
        if pid not in visible_pids:
            continue
        candidates.append({
            "name": os.path.splitext(os.path.basename(exe_path))[0],
            "exe_path": exe_path,
            "publisher": "",
            "source": "Running",
        })
    return candidates


def merge_candidates(candidates: list[dict]) -> dict[str, dict]:
    """Merge entries that point to the same executable."""
    merged: dict[str, dict] = {}
    for candidate in candidates:
        exe_path = candidate.get("exe_path") or ""
        if not exe_path or not os.path.isfile(exe_path):
            continue
        key = normalize_path(exe_path)
        name = (candidate.get("name") or "").strip() or os.path.splitext(os.path.basename(exe_path))[0]
        publisher = (candidate.get("publisher") or "").strip()[:120]
        source = candidate.get("source") or "Unknown"
        priority = SOURCE_PRIORITY.get(source, 0)
        existing = merged.get(key)
        if existing is None:
            merged[key] = {
                "name": name, "exe_path": os.path.normpath(exe_path), "publisher": publisher,
                "source": source, "priority": priority,
            }
        elif priority > existing["priority"]:
            existing.update({
                "name": name, "publisher": publisher or existing["publisher"],
                "source": source, "priority": priority,
            })
        elif not existing["publisher"] and publisher:
            existing["publisher"] = publisher
    return merged


def build_app_list(candidates: list[dict]) -> tuple[list[dict], list[dict], int]:
    """Return (user applications, protected components, ignored count)."""
    user_apps: list[dict] = []
    protected_apps: list[dict] = []
    ignored = 0
    for item in merge_candidates(candidates).values():
        exe_path = item["exe_path"]
        name = item["name"]
        if _is_system_path(exe_path) and item["source"] != "Running":
            ignored += 1
            continue
        if is_irrelevant_application(name, exe_path):
            ignored += 1
            continue
        exe_stem = os.path.splitext(os.path.basename(exe_path))[0]
        technical_name = name.lower() == exe_stem.lower() or item["source"] in ("App Paths", "Running")
        if technical_name or not item["publisher"]:
            description, company = read_exe_details(exe_path)
            if description and technical_name and len(description) >= 2:
                name = description
            if not item["publisher"] and company:
                item["publisher"] = company[:120]
        if is_irrelevant_application(name, exe_path):
            ignored += 1
            continue
        store_app = _is_store_path(exe_path)
        record = {
            "id": make_app_id(exe_path),
            "name": name,
            "exe_path": exe_path,
            "exe_name": os.path.basename(exe_path),
            "publisher": item["publisher"],
            "source": item["source"],
            "supported": not store_app,
            "protected": False,
        }
        if is_protected_application(name, exe_path, item["publisher"]):
            record.update({"supported": False, "protected": True})
            protected_apps.append(record)
        else:
            user_apps.append(record)
    user_apps = _dedupe_apps(user_apps)
    protected_apps = _dedupe_apps(protected_apps)
    return user_apps[:150], protected_apps, ignored


def _dedupe_apps(apps: list[dict]) -> list[dict]:
    """Merge entries with the same display name from different folders."""
    best: dict[str, dict] = {}
    for app in apps:
        key = app["name"].lower()
        existing = best.get(key)
        if existing is None:
            best[key] = app
            continue
        new_score = (1 if app.get("supported") else 0,
                     SOURCE_PRIORITY.get(app["source"], 0), -len(app["exe_path"]))
        old_score = (1 if existing.get("supported") else 0,
                     SOURCE_PRIORITY.get(existing["source"], 0), -len(existing["exe_path"]))
        if new_score > old_score:
            best[key] = app
    return sorted(best.values(), key=lambda app: app["name"].lower())


def discover_applications() -> dict:
    """Run the full discovery and return the application lists."""
    candidates: list[dict] = []
    candidates.extend(collect_registry_apps())
    candidates.extend(collect_app_path_apps())
    candidates.extend(collect_start_menu_apps())
    candidates.extend(collect_running_apps())
    user_apps, protected_apps, ignored = build_app_list(candidates)
    logger.info("Discovery finished: %s user, %s protected, %s ignored",
                len(user_apps), len(protected_apps), ignored)
    return {
        "user": user_apps,
        "protected": protected_apps,
        "ignored": ignored,
        "total": len(candidates),
    }
