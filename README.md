# Smart AI Network Guard

A small Windows focus app for students. You describe what you want to work on,
the app asks Google Gemini (a cloud AI service) which installed programs are
required, helpful, distracting or unrelated, and then you decide which programs
to restrict for a fixed amount of time.

The project was written for a third-year Network & Security course. It is plain
Python with a few files, simple comments and no enterprise architecture.

---

## 1. What problem does it solve?

Common study apps only block a fixed list of websites. They do not know what
"the task" is. Smart AI Network Guard does:

* The same chat app can be **Required** for a team project but **Distracting**
  for exam revision.
* The AI reads the task and the installed programs, so the plan depends on the
  task, not on a fixed list.
* Restriction is enforced locally: unwanted programs are closed when they
  appear, and the Windows Defender Firewall can block their network access.

---

## 2. Features

* Task analysis with the real Gemini API (structured JSON, validated answers).
* Application discovery from the Windows registry, App Paths, the Start Menu
  and running processes. Duplicates are merged, installers and helpers are
  skipped, and critical / security / licensing programs are protected.
* **Application Blocking** – a background watcher closes selected programs when
  they start during a session (works without administrator rights).
* **Network Blocking** – Windows Defender Firewall rules for the selected
  programs (requires administrator rights). Rules are created, verified, and
  rolled back if something fails.
* Sessions with a countdown timer (preset durations or a custom value).
* Prepared sessions survive the Windows UAC (administrator) prompt.
* Crash recovery: firewall rules left behind after a crash can be removed with
  one button ("Clean Up Rules").
* Dark CustomTkinter interface with four pages: Dashboard, Applications,
  Settings, Activity.

---

## 3. File structure

| File | Purpose |
|------|---------|
| `main.py` | Entry point, command-line flags, single-instance check, UAC relaunch |
| `ui.py` | All windows and pages (CustomTkinter) |
| `ai_engine.py` | Gemini client, JSON validation, error handling |
| `app_discovery.py` | Finds installed programs and marks protected ones |
| `app_blocker.py` | psutil process watcher that closes selected programs |
| `network_blocker.py` | PowerShell / Windows Firewall rule management |
| `session_manager.py` | Session state, timer data, crash-safe files |
| `utils.py` | Shared helpers (logging, settings, admin check, activity log) |
| `tests/` | Automated tests with mocked system calls |
| `build.ps1` | Reproducible PyInstaller build |

---

## 4. How it works

### 4.1 Application discovery

1. Reads uninstall entries from the registry (current user and local machine,
   64-bit and 32-bit).
2. Reads the `App Paths` registry keys and Start Menu shortcuts.
3. Adds visible running programs.
4. Keeps only existing `.exe` files, merges duplicates by name and path.
5. Skips installers, uninstallers, updates, crash reporters, drivers and other
   helper programs, and marks protected programs (Windows components, security
   software, licensing tools and this project itself).

Store (UWP) apps do not expose normal executable paths, so they are shown but
marked as not supported.

### 4.2 AI workflow (Gemini)

1. The app assigns every discovered program a stable id (for example
   `app_3fa9c1d2e4`).
2. The task text (max. 2000 characters) and a short list of program names,
   executable names and publishers are sent to Gemini.
3. Gemini must answer JSON that matches the response schema: a task summary,
   one category per program (`Required`, `Helpful`, `Distracting`, `Unrelated`,
   `Uncertain`) with a short reason, and optional website tips.
4. Every answer is validated: unknown ids are ignored, categories are checked,
   websites are reduced to safe domains. A malformed answer is retried up to
   3 times; rate limits and server errors get one retry, then a short readable
   message. Programs that were not classified stay unchanged.
5. Settings offers a short list of Gemini models. The default
   (`gemini-3.1-flash-lite`) was the model that answered reliably when this
   project was tested on 2026-12-01. Google retires models often: if the chosen
   model is not available for your key, the app says so and asks you to pick
   another model instead of failing silently. A saved model that is no longer
   in the list automatically falls back to the default.

Only Distracting programs are pre-selected for blocking; you always confirm the
final selection yourself.

### 4.3 Application Blocking

A background thread asks psutil for all running processes every 0.7 seconds.
A process is closed only when its executable path exactly matches a selected
target, it is not one of the protected system processes and it is not this app.
Before closing, the app warns you if the target is already running so you can
save your work or skip it.

This is user-mode monitoring, not kernel-level protection. A user with full
administrator tools can always find a way around it.

### 4.4 Network Blocking

For each selected program the app creates one outbound block rule in Windows
Defender Firewall with a name starting with `SmartAINetworkGuard - `. After
creation, every rule is read back with
`Get-NetFirewallRule` and its program path is verified. When a session ends,
only rules with that prefix are removed, and the removal is verified. If
startup fails halfway, the rules that were already created are removed again
(rollback).

Administrator rights are required. If the app is not elevated, the session is
saved to `pending_session.json` first, the app relaunches itself with UAC and
continues automatically.

### 4.5 Sessions and timer

1. Describe the task.
2. Click **Analyze Task**.
3. Check the AI plan and untick anything it got wrong.
4. Choose the blocking mode(s) and a duration (1–1440 minutes).
5. Click **Start Session** (UAC prompt if network blocking is on).
6. The timer starts only after all restrictions were applied successfully.
7. Distracting programs that start are closed and reported on the Activity page.
8. Click **End Session** to remove all restrictions.
9. If cleanup fails (for example the firewall service is busy), the app says so
   and offers **Retry Cleanup**; it never pretends the machine is clean.
10. After a crash, leftover rules can be removed on the next start with
    **Clean Up Rules**.

---

## 5. Security and privacy rules used in this project

* The AI never executes anything. Its answer is data that is validated; no
  command from the AI is ever run.
* Only the task text and small program details (name, exe name, publisher) are
  sent to Gemini. No personal files, no credentials, no messages, no local
  paths or user names.
* The Gemini API key is stored only in Windows Credential Manager (via
  `keyring`). It is never written to source code, logs, the README, the
  repository or the portable ZIP.
* Windows Defender Firewall is never disabled. Unrelated firewall rules are
  never changed; only rules with the `SmartAINetworkGuard - ` prefix that this
  app created are removed.
* Protected programs (Windows processes, security software, licensing tools,
  this app) can never be selected as targets.
* The app never claims absolute or tamper-proof blocking, and website
  suggestions are advisory only.

---

## 6. Requirements

* Windows 10 or 11 (64-bit).
* Internet access for the AI (Gemini).
* Python 3.10 or newer when running from source.
* Administrator rights only for Network Blocking.

---

## 7. Run from source

```bat
cd SmartAINetworkGuard
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

Create a free Gemini API key in Google AI Studio, open **Settings**, paste the
key and press **Save Key**, then **Test Connection**.

---

## 8. Build the EXE

```powershell
cd SmartAINetworkGuard
powershell -ExecutionPolicy Bypass -File build.ps1
```

The script creates the virtual environment if needed, installs the
dependencies and runs PyInstaller. The result is
`dist\SmartAINetworkGuard.exe` (single file, no console window).

---

## 9. Automated tests

```bat
.venv\Scripts\python.exe -m pytest -q
```

The 41 unit tests use mocked system calls (no real firewall changes, no real
process termination). They cover AI answer validation and retries, discovery
filtering, the session state machine, and firewall rule creation / cleanup
logic. Mocked tests do **not** prove real Windows Firewall enforcement.

Real integration tests were also run on 2026-12-01 on Windows 10:

* Network rule creation, real OS-level blocking of a dedicated harmless test
  executable, and connectivity restoration after removal.
* Application blocking and process termination, alone and together with
  network blocking, including crash recovery (`--cleanup`) and retry.
* UAC relaunch with a pending session, timer expiry, manual end, restarting a
  session afterwards, and the packaged EXE with a pre-arranged session.
* Real Gemini calls (key stored in Windows Credential Manager): three
  different tasks produced different classifications, and an invalid key
  produced a clear error.

No personal applications were targeted and no unrelated firewall rules were
touched. The dedicated test executable only opened a TLS connection to a
test domain and slept.

---

## 10. Moving to another computer

1. Copy the source folder (or the source ZIP) and follow section 7, **or** copy
   `SmartAINetworkGuard.exe` and run it directly. No Python installation is
   needed for the EXE.
2. The program list is rebuilt automatically for the new computer; nothing is
   carried over from the old one.
3. Enter your Gemini API key again in Settings. Credential Manager entries
   belong to a Windows user profile and are not copied with the files.
4. Network Blocking will ask for administrator rights when you start a session
   that uses it.

Runtime data (settings, logs, pending/active session files) is stored in
`%LOCALAPPDATA%\SmartAINetworkGuard`, never next to the program files.

---

## 11. Known limitations

* Application Blocking is user-mode polling, not kernel-level enforcement. A
  program may run for a moment before it is closed.
* Only one session can run at a time, and durations are limited to
  1–1440 minutes.
* Network Blocking blocks the selected executable file. It cannot stop the
  same website from being opened in another program that is not selected.
* Microsoft Store apps are listed but cannot be restricted because they have
  no normal executable path.
* Firewall work depends on the Windows PowerShell NetSecurity module. If it is
  missing or blocked by policy, Network Blocking fails with a readable error
  and nothing stays half-applied.
* The AI can be wrong. The user always approves the final plan.
* Website suggestions are tips only; the app does not filter websites.
* Real testing was done on one Windows 10 machine with one Windows user
  account. Other Windows versions, domain policies and unusual antivirus
  setups may behave differently.
* Gemini availability depends on your API key and Google's current model
  offering. During testing `gemini-flash-latest` and `gemini-3.8-flash`
  returned temporary HTTP 503 errors while `gemini-3.1-flash-lite` worked, so
  the default model can be changed in Settings.
* Application blocking may briefly show a restricted program before it is
  closed, and an administrator can always bypass a user-mode tool.

---

## 12. Troubleshooting

* **"Gemini rejected the API key"** – check the key in Settings, then run
  **Test Connection**.
* **"This model is not available for your API key"** – Google retired the
  selected model. Pick another model in Settings and run **Test Connection**.
* **"Administrator permission is required"** – start the app again and accept
  the UAC prompt, or let the app relaunch itself when starting a session.
* **Rules remain after a crash** – open the Dashboard and click
  **Clean Up Rules**.
* **Wrong programs are listed** – click **Refresh** on the Applications page.
  Use the search box and the filter list to find items quickly.
* **Details for a failure** – open the Activity page or the log file in
  `%LOCALAPPDATA%\SmartAINetworkGuard\logs\app.log`.
