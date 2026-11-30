"""CustomTkinter interface for Smart AI Network Guard.

Four pages: Dashboard, Applications, Settings, Activity. Long running
work (AI analysis, discovery, firewall rules) runs in background threads
and updates the window with app.after(...).
"""

from __future__ import annotations

import threading
import tkinter as tk
from tkinter import messagebox

import customtkinter as ctk

from ai_engine import AIError, GeminiClient, MODEL_CHOICES, load_api_key, save_api_key
from app_discovery import discover_applications
from session_manager import SessionController
from utils import (
    APP_TITLE, APP_VERSION, ActivityLog, app_data_dir, format_duration, is_admin,
    load_settings, logger, logs_dir, open_folder, relaunch_as_admin, save_settings,
)

COLORS = {
    "bg": "#0B1220", "sidebar": "#0E1626", "card": "#111C31", "card2": "#16233B",
    "border": "#26344D", "accent": "#2563EB", "accent_dark": "#1D4ED8",
    "text": "#E8EEF9", "muted": "#93A3BC", "green": "#22C55E", "green_dark": "#16A34A",
    "red": "#EF4444", "red_dark": "#DC2626", "orange": "#F59E0B", "gray": "#64748B",
}

CATEGORY_COLORS = {
    "Required": "#22C55E", "Helpful": "#3B82F6", "Distracting": "#EF4444",
    "Unrelated": "#64748B", "Uncertain": "#F59E0B", "Unclassified": "#64748B",
    "Protected": "#F59E0B",
}
CATEGORY_ORDER = {"Required": 0, "Helpful": 1, "Distracting": 2, "Unrelated": 3, "Uncertain": 4}
DURATION_OPTIONS = [
    ("1 minute", 1), ("5 minutes", 5), ("15 minutes", 15), ("25 minutes", 25),
    ("30 minutes", 30), ("45 minutes", 45), ("60 minutes", 60), ("90 minutes", 90),
    ("120 minutes", 120), ("Custom", 0),
]


def font(size: int, weight: str = "normal") -> ctk.CTkFont:
    return ctk.CTkFont(family="Segoe UI", size=size, weight=weight)


def card(parent, **kwargs) -> ctk.CTkFrame:
    return ctk.CTkFrame(parent, fg_color=COLORS["card"], corner_radius=12,
                        border_width=1, border_color=COLORS["border"], **kwargs)


def shorten_path(path: str, limit: int = 72) -> str:
    if len(path) <= limit:
        return path
    return path[:30] + "..." + path[-(limit - 33):]


class GuardApp(ctk.CTk):
    def __init__(self, smoke: bool = False):
        ctk.set_appearance_mode("dark")
        super().__init__(fg_color=COLORS["bg"])
        self.smoke = smoke
        self.activity = ActivityLog()
        self.controller = SessionController(app_data_dir(), self.activity)
        self.analysis = None
        self.user_apps: list[dict] = []
        self.protected_apps: list[dict] = []
        self.ignored = 0
        self.current_page = "Dashboard"
        self._ending = False
        self._discovering = False

        self.title(APP_TITLE)
        self._set_geometry()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._build_layout()
        self.dashboard.refresh_session_state()
        self._tick_job = self.after(500, self._tick)
        self.after(200, self._startup)
        if smoke:
            self.after(6000, self.destroy)

    # ------------------------------------------------------------- window
    def _set_geometry(self) -> None:
        try:
            scaling = ctk.ScalingTracker.get_window_scaling(self) or 1.0
        except Exception:
            scaling = 1.0
        screen_width = self.winfo_screenwidth() / scaling
        screen_height = self.winfo_screenheight() / scaling
        width = int(min(1180, max(980, screen_width - 80)))
        height = int(min(740, max(540, screen_height - 130)))
        x = int(max(0, (screen_width - width) / 2))
        y = int(max(0, (screen_height - height) / 2))
        self.geometry(f"{width}x{height}+{x}+{y}")
        self.minsize(min(960, width), min(520, height))

    def _build_layout(self) -> None:
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=1)

        sidebar = ctk.CTkFrame(self, width=200, corner_radius=0, fg_color=COLORS["sidebar"])
        sidebar.grid(row=0, column=0, sticky="nsw")
        sidebar.grid_propagate(False)
        ctk.CTkLabel(sidebar, text="SMART AI", font=font(20, "bold"),
                     text_color=COLORS["text"]).pack(anchor="w", padx=20, pady=(22, 0))
        ctk.CTkLabel(sidebar, text="NETWORK GUARD", font=font(11, "bold"),
                     text_color=COLORS["accent"]).pack(anchor="w", padx=20)
        ctk.CTkLabel(sidebar, text=f"Version {APP_VERSION}", font=font(10),
                     text_color=COLORS["muted"]).pack(anchor="w", padx=20, pady=(0, 18))
        self.nav_buttons = {}
        for name in ("Dashboard", "Applications", "Settings", "Activity"):
            button = ctk.CTkButton(
                sidebar, text=name, anchor="w", width=165, height=36, corner_radius=8,
                fg_color="transparent", hover_color=COLORS["card"], text_color=COLORS["muted"],
                font=font(13, "bold"), command=lambda page=name: self.show_page(page),
            )
            button.pack(padx=16, pady=3)
            self.nav_buttons[name] = button
        admin = is_admin()
        ctk.CTkLabel(
            sidebar, text="Administrator" if admin else "Standard user",
            font=font(10, "bold"), fg_color="#14351F" if admin else "#3A2A12",
            text_color=COLORS["green"] if admin else COLORS["orange"],
            corner_radius=6, width=150, height=24,
        ).pack(side="bottom", pady=16)

        content = ctk.CTkFrame(self, fg_color="transparent")
        content.grid(row=0, column=1, sticky="nsew", padx=18, pady=16)
        content.grid_rowconfigure(0, weight=1)
        content.grid_columnconfigure(0, weight=1)

        self.dashboard = DashboardPage(content, self)
        self.applications = ApplicationsPage(content, self)
        self.settings_page = SettingsPage(content, self)
        self.activity_page = ActivityPage(content, self)
        self.pages = {
            "Dashboard": self.dashboard, "Applications": self.applications,
            "Settings": self.settings_page, "Activity": self.activity_page,
        }
        for page in self.pages.values():
            page.grid(row=0, column=0, sticky="nsew")
        self.show_page("Dashboard")

    def show_page(self, name: str) -> None:
        self.current_page = name
        self.pages[name].tkraise()
        page = self.pages[name]
        if hasattr(page, "on_show"):
            page.on_show()
        for page_name, button in self.nav_buttons.items():
            active = page_name == name
            button.configure(
                fg_color=COLORS["accent"] if active else "transparent",
                text_color=COLORS["text"] if active else COLORS["muted"],
            )

    # -------------------------------------------------------------- startup
    def _startup(self) -> None:
        pending = None if self.smoke else self.controller.load_pending()
        if pending:
            self.controller.clear_pending()
            if pending["network_blocking"] and not is_admin():
                messagebox.showerror(
                    APP_TITLE, "Administrator permission is required to start the prepared session.",
                    parent=self,
                )
                return
            self.dashboard.restore_pending(pending)
            self.dashboard.set_status("Starting prepared session...", "orange")
            self._run_start(pending, [], [])
            return
        self.discover_apps()

    def discover_apps(self) -> None:
        if self._discovering:
            return
        self._discovering = True
        self.dashboard.set_note("Discovering installed applications...", "muted")
        self.applications.set_loading()

        def work():
            try:
                data = discover_applications()
            except Exception as exc:
                logger.exception("Application discovery failed")
                self.after(0, lambda: self._discovery_done(None, str(exc)))
                return
            self.after(0, lambda: self._discovery_done(data, ""))

        threading.Thread(target=work, daemon=True).start()

    def _discovery_done(self, data, error: str) -> None:
        self._discovering = False
        if not data:
            self.dashboard.set_note("Application discovery failed. Try Refresh on the Applications page.", "red")
            self.applications.set_error(error)
            return
        self.user_apps = data["user"]
        self.protected_apps = data["protected"]
        self.ignored = data["ignored"]
        self.applications.set_data(self.user_apps, self.protected_apps, self.ignored)
        self.dashboard.set_note(
            f"{len(self.user_apps)} applications found. Describe your task and click Analyze Task.", "muted"
        )

    # ------------------------------------------------------------- analysis
    def analyze_task(self) -> None:
        task = self.dashboard.get_task()
        if not task:
            messagebox.showinfo(APP_TITLE, "Please describe what you want to work on.", parent=self)
            return
        if not self.user_apps:
            messagebox.showinfo(APP_TITLE, "Applications are not ready yet. Wait a moment and try again.", parent=self)
            return
        if not load_api_key():
            messagebox.showinfo(
                APP_TITLE, "No Gemini API key is saved. Open Settings and add your key.", parent=self
            )
            self.show_page("Settings")
            return
        self.dashboard.set_analyzing(True)
        model = load_settings()["model"]
        self.activity.add(f"AI analysis started for task: {task[:80]}", "info")

        def work():
            try:
                result = GeminiClient(model=model).analyze_task(task, self.user_apps)
            except AIError as exc:
                self.after(0, lambda exc=exc: self._analysis_done(None, str(exc)))
                return
            except Exception:
                logger.exception("AI analysis failed")
                self.after(0, lambda: self._analysis_done(None, "AI analysis failed. See the Activity page."))
                return
            self.after(0, lambda: self._analysis_done(result, ""))

        threading.Thread(target=work, daemon=True).start()

    def _analysis_done(self, result, error: str) -> None:
        self.dashboard.set_analyzing(False)
        if result is None:
            self.dashboard.set_note(error, "red")
            self.activity.add(f"AI analysis failed: {error}", "error")
            if not self.smoke:
                messagebox.showerror(APP_TITLE, error, parent=self)
            return
        self.analysis = result
        self.activity.add("AI analysis finished. Review the recommendations.", "success")
        self.dashboard.show_analysis(result, self.user_apps)
        self.applications.refresh_categories(result)

    # -------------------------------------------------------------- session
    def _run_start(self, payload: dict, ignore_pids, close_pids) -> None:
        if self._ending:
            return
        self.dashboard.set_busy(True)

        def work():
            try:
                ok, message = self.controller.start(
                    task=payload["task"], summary=payload.get("summary", ""),
                    targets=payload["targets"], app_blocking=payload["app_blocking"],
                    network_blocking=payload["network_blocking"],
                    duration_minutes=payload["duration_minutes"],
                    ignore_pids=ignore_pids, close_pids=close_pids,
                )
            except Exception:
                logger.exception("Session start failed")
                ok, message = False, "Session startup failed. See the Activity page."
            self.after(0, lambda: self._start_done(ok, message))

        threading.Thread(target=work, daemon=True).start()

    def _start_done(self, ok: bool, message: str) -> None:
        self.dashboard.set_busy(False)
        self.dashboard.refresh_session_state()
        if ok:
            self.dashboard.set_status("Session active. Restrictions are applied.", "green")
        else:
            self.dashboard.set_status(message, "red")
            if not self.smoke:
                messagebox.showerror(APP_TITLE, message, parent=self)

    def end_session(self, reason: str = "ended by the user") -> None:
        if self._ending:
            return
        if not self.controller.has_active and self.controller.stale_rule_count() == 0:
            self.dashboard.refresh_session_state()
            return
        self._ending = True
        self.dashboard.set_busy(True)
        self.dashboard.set_status("Removing restrictions...", "orange")

        def work():
            try:
                ok, message = self.controller.end(reason)
            except Exception:
                logger.exception("Session end failed")
                ok, message = False, "Could not end the session. See the Activity page."
            self.after(0, lambda: self._end_done(ok, message))

        threading.Thread(target=work, daemon=True).start()

    def _end_done(self, ok: bool, message: str) -> None:
        self._ending = False
        self.dashboard.set_busy(False)
        self.dashboard.refresh_session_state()
        self.dashboard.set_status(message, "green" if ok else "red")
        if not ok and not self.smoke:
            messagebox.showerror(APP_TITLE, message, parent=self)

    def cleanup_previous_rules(self) -> None:
        if not is_admin():
            ok, message = relaunch_as_admin(["--cleanup"])
            if ok:
                messagebox.showinfo(
                    APP_TITLE, "A new administrator window will remove the old firewall rules.", parent=self
                )
                self.destroy()
            else:
                messagebox.showerror(APP_TITLE, message, parent=self)
            return
        self.dashboard.set_busy(True)

        def work():
            try:
                ok, message = self.controller.cleanup_previous()
            except Exception:
                logger.exception("Firewall cleanup failed")
                ok, message = False, "Cleanup failed. See the Activity page."
            self.after(0, lambda: self._cleanup_done(ok, message))

        threading.Thread(target=work, daemon=True).start()

    def _cleanup_done(self, ok: bool, message: str) -> None:
        self.dashboard.set_busy(False)
        self.dashboard.refresh_session_state()
        self.dashboard.set_status(message, "green" if ok else "red")
        if not self.smoke:
            (messagebox.showinfo if ok else messagebox.showerror)(APP_TITLE, message, parent=self)

    # ---------------------------------------------------------------- timer
    def _tick(self) -> None:
        try:
            if self.controller.has_active:
                remaining = self.controller.remaining_seconds()
                self.dashboard.update_timer(remaining)
                if remaining <= 0 and not self._ending:
                    self.dashboard.set_status("Time is up. Removing restrictions...", "orange")
                    self.end_session("timer finished")
            if self.current_page == "Activity":
                self.activity_page.auto_refresh()
        except Exception:
            logger.exception("Timer update failed")
        self.after(500, self._tick)

    def destroy(self) -> None:
        try:
            self.after_cancel(self._tick_job)
        except Exception:
            pass
        super().destroy()

    def _on_close(self) -> None:
        if self.controller.has_active or self.controller.stale_rule_count():
            if not messagebox.askyesno(
                APP_TITLE,
                "A session is active or old firewall rules remain.\n"
                "End the session and remove all restrictions before closing?",
                parent=self,
            ):
                return
            ok, message = self.controller.end("window closed")
            if not ok:
                messagebox.showerror(APP_TITLE, message, parent=self)
                return
        self.destroy()


class DashboardPage(ctk.CTkFrame):
    def __init__(self, parent, app: GuardApp):
        super().__init__(parent, fg_color=COLORS["bg"])
        self.app = app
        self.analysis = None
        self.selected: dict[str, tuple[tk.BooleanVar, dict]] = {}
        self._build()

    def _build(self) -> None:
        self.grid_columnconfigure(0, weight=2)
        self.grid_columnconfigure(1, weight=3)
        self.grid_rowconfigure(2, weight=1)

        task_card = card(self)
        task_card.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 8))
        ctk.CTkLabel(task_card, text="What do you want to focus on?", font=font(15, "bold"),
                     text_color=COLORS["text"]).pack(anchor="w", padx=16, pady=(12, 4))
        self.task_box = ctk.CTkTextbox(task_card, height=62, font=font(12), wrap="word",
                                       fg_color=COLORS["card2"], border_width=0, corner_radius=8)
        self.task_box.pack(fill="x", padx=16)
        controls = ctk.CTkFrame(task_card, fg_color="transparent")
        controls.pack(fill="x", padx=16, pady=(8, 8))
        self.duration_combo = ctk.CTkComboBox(
            controls, values=[label for label, _minutes in DURATION_OPTIONS], width=126,
            state="readonly", font=font(12), command=self._duration_changed,
            fg_color=COLORS["card2"], border_width=0, button_color=COLORS["border"],
            button_hover_color=COLORS["accent_dark"], text_color=COLORS["text"],
            dropdown_fg_color=COLORS["card"], dropdown_hover_color=COLORS["card2"],
            dropdown_text_color=COLORS["text"],
        )
        self.duration_combo.set("25 minutes")
        self.duration_combo.pack(side="left")
        self.custom_entry = ctk.CTkEntry(controls, width=74, placeholder_text="minutes",
                                         font=font(12), fg_color=COLORS["card2"], border_width=0)
        self.analyze_button = ctk.CTkButton(
            controls, text="Analyze Task", width=126, height=30, font=font(12, "bold"),
            fg_color=COLORS["accent"], hover_color=COLORS["accent_dark"], command=self.app.analyze_task,
        )
        self.analyze_button.pack(side="right")
        self.note_label = ctk.CTkLabel(task_card, text="", font=font(11), text_color=COLORS["muted"],
                                       anchor="w", justify="left", wraplength=820)
        self.note_label.pack(fill="x", padx=16, pady=(0, 10))
        self.set_note("Discovering installed applications...", "muted")

        session_card = card(self)
        session_card.grid(row=1, column=0, columnspan=2, sticky="ew", pady=8)
        session_card.grid_columnconfigure(1, weight=1)
        self.timer_label = ctk.CTkLabel(
            session_card, text="00:00:00", font=ctk.CTkFont(family="Consolas", size=34, weight="bold"),
            text_color=COLORS["text"],
        )
        self.timer_label.grid(row=0, column=0, padx=(16, 10), pady=10)
        status_frame = ctk.CTkFrame(session_card, fg_color="transparent")
        status_frame.grid(row=0, column=1, sticky="w", padx=4)
        self.status_label = ctk.CTkLabel(status_frame, text="No active session", font=font(12, "bold"),
                                         text_color=COLORS["muted"], anchor="w")
        self.status_label.pack(anchor="w")
        self.targets_label = ctk.CTkLabel(status_frame, text="0 restriction targets", font=font(11),
                                          text_color=COLORS["muted"], anchor="w")
        self.targets_label.pack(anchor="w")

        options = ctk.CTkFrame(session_card, fg_color="transparent")
        options.grid(row=0, column=2, padx=8)
        self.app_var = tk.BooleanVar(value=True)
        self.net_var = tk.BooleanVar(value=False)
        for text, variable in (("Application Blocking", self.app_var), ("Network Blocking", self.net_var)):
            ctk.CTkCheckBox(
                options, text=text, variable=variable, font=font(11), checkbox_width=17,
                checkbox_height=17, fg_color=COLORS["accent"], hover_color=COLORS["accent_dark"],
                border_color=COLORS["border"],
            ).pack(anchor="w", pady=2)

        buttons = ctk.CTkFrame(session_card, fg_color="transparent")
        buttons.grid(row=0, column=3, padx=(8, 16), pady=10)
        self.start_button = ctk.CTkButton(
            buttons, text="Start Session", width=118, height=28, font=font(12, "bold"),
            fg_color=COLORS["green"], hover_color=COLORS["green_dark"], text_color="#07130A",
            command=self.on_start,
        )
        self.start_button.pack(fill="x")
        self.end_button = ctk.CTkButton(
            buttons, text="End Session", width=118, height=28, font=font(12, "bold"),
            fg_color=COLORS["red"], hover_color=COLORS["red_dark"], state="disabled",
            command=lambda: self.app.end_session("ended by the user"),
        )
        self.end_button.pack(fill="x", pady=(6, 0))

        self.recovery_frame = ctk.CTkFrame(session_card, fg_color="#3A2A12", corner_radius=8)
        self.recovery_frame.grid(row=1, column=0, columnspan=4, sticky="ew", padx=16, pady=(0, 10))
        self.recovery_frame.grid_remove()
        self.recovery_label = ctk.CTkLabel(
            self.recovery_frame, text="", font=font(11), text_color=COLORS["orange"], anchor="w"
        )
        self.recovery_label.pack(side="left", padx=10, pady=6)
        ctk.CTkButton(
            self.recovery_frame, text="Clean Up Rules", width=110, height=26, font=font(11, "bold"),
            fg_color=COLORS["orange"], hover_color="#D97706", text_color="#1A1206",
            command=self.app.cleanup_previous_rules,
        ).pack(side="right", padx=10, pady=6)

        plan_card = card(self)
        plan_card.grid(row=2, column=0, sticky="nsew", padx=(0, 8), pady=(8, 0))
        ctk.CTkLabel(plan_card, text="AI plan", font=font(13, "bold"),
                     text_color=COLORS["text"]).pack(anchor="w", padx=14, pady=(10, 4))
        self.plan_box = ctk.CTkTextbox(plan_card, fg_color="transparent", border_width=0,
                                       font=font(11), wrap="word", text_color=COLORS["muted"])
        self.plan_box.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.set_plan("The task summary and advisory website tips will appear here.")
        self.plan_box.configure(state="disabled")

        rec_card = card(self)
        rec_card.grid(row=2, column=1, sticky="nsew", padx=(8, 0), pady=(8, 0))
        head = ctk.CTkFrame(rec_card, fg_color="transparent")
        head.pack(fill="x", padx=14, pady=(10, 4))
        ctk.CTkLabel(head, text="Recommendations", font=font(13, "bold"),
                     text_color=COLORS["text"]).pack(side="left")
        self.count_label = ctk.CTkLabel(head, text="0 selected", font=font(11),
                                        text_color=COLORS["muted"])
        self.count_label.pack(side="right")
        self.rec_scroll = ctk.CTkScrollableFrame(rec_card, fg_color="transparent")
        self.rec_scroll.pack(fill="both", expand=True, padx=6, pady=(0, 8))
        self._empty_label = ctk.CTkLabel(
            self.rec_scroll, text="Analyze a task to see application recommendations.\n"
                                  "Only distracting applications are pre-selected.",
            font=font(11), text_color=COLORS["muted"], justify="left",
        )
        self._empty_label.pack(anchor="w", padx=6, pady=8)

    # ------------------------------------------------------------- task/plan
    def get_task(self) -> str:
        return self.task_box.get("1.0", "end").strip()

    def _duration_changed(self, _value=None) -> None:
        if self.duration_combo.get() == "Custom":
            self.custom_entry.pack(side="left", padx=(8, 0))
            self.custom_entry.focus_set()
        else:
            self.custom_entry.pack_forget()

    def get_duration(self) -> int:
        label = self.duration_combo.get()
        for text, minutes in DURATION_OPTIONS:
            if text != label:
                continue
            if minutes:
                return minutes
            try:
                value = int(self.custom_entry.get().strip())
            except ValueError:
                return 0
            return value if 1 <= value <= 1440 else 0
        return 0

    def set_note(self, text: str, color_key: str = "muted") -> None:
        self.note_label.configure(text=text, text_color=COLORS[color_key])

    def set_status(self, text: str, color_key: str = "muted") -> None:
        self.status_label.configure(text=text, text_color=COLORS[color_key])

    def set_plan(self, text: str) -> None:
        self.plan_box.configure(state="normal")
        self.plan_box.delete("1.0", "end")
        self.plan_box.insert("1.0", text)
        self.plan_box.configure(state="disabled")

    def set_analyzing(self, analyzing: bool) -> None:
        self.analyze_button.configure(
            state="disabled" if analyzing else "normal",
            text="Analyzing..." if analyzing else "Analyze Task",
        )

    def set_busy(self, busy: bool) -> None:
        self.start_button.configure(
            state="disabled" if busy or self.app.controller.has_active else "normal"
        )
        self.analyze_button.configure(state="disabled" if busy else "normal")

    def update_timer(self, remaining: int) -> None:
        self.timer_label.configure(text=format_duration(remaining))

    # --------------------------------------------------------- recommendations
    def show_analysis(self, result: dict, apps: list[dict]) -> None:
        self.analysis = result
        app_map = {app["id"]: app for app in apps}
        items = [item for item in result.get("applications", []) if item["id"] in app_map]
        items.sort(key=lambda item: (CATEGORY_ORDER.get(item["category"], 9),
                                     app_map[item["id"]]["name"].lower()))

        lines = [result.get("task_summary", "")]
        websites = result.get("websites") or []
        if websites:
            lines += ["", "Websites (advisory only - not blocked):"]
            for site in websites:
                tag = "useful" if site.get("useful", True) else "distracting"
                reason = f" - {site['reason']}" if site.get("reason") else ""
                lines.append(f"- {site['domain']} ({tag}){reason}")
        self.set_plan("\n".join(lines).strip() or "No analysis text.")

        for child in self.rec_scroll.winfo_children():
            child.destroy()
        self.selected = {}
        if not items:
            ctk.CTkLabel(self.rec_scroll, text="The AI did not classify any installed application.",
                         font=font(11), text_color=COLORS["muted"]).pack(anchor="w", padx=6, pady=8)
            self._update_count()
            return
        for item in items:
            self._add_recommendation(app_map[item["id"]], item)
        self._update_count()

    def _add_recommendation(self, app: dict, item: dict) -> None:
        supported = bool(app.get("supported"))
        category = item["category"] if supported else "Not supported"
        color = CATEGORY_COLORS.get(category, COLORS["gray"])
        row = ctk.CTkFrame(self.rec_scroll, fg_color=COLORS["card2"], corner_radius=8)
        row.pack(fill="x", padx=2, pady=3)
        variable = tk.BooleanVar(value=supported and category == "Distracting")
        if supported:
            self.selected[app["id"]] = (variable, app)
        checkbox = ctk.CTkCheckBox(
            row, text="", width=20, variable=variable, command=self._update_count,
            state="normal" if supported else "disabled", fg_color=COLORS["accent"],
            hover_color=COLORS["accent_dark"], border_color=COLORS["border"],
        )
        checkbox.pack(side="left", padx=(10, 6), pady=7)
        info = ctk.CTkFrame(row, fg_color="transparent")
        info.pack(side="left", fill="x", expand=True)
        ctk.CTkLabel(info, text=app["name"], font=font(11, "bold"), text_color=COLORS["text"],
                     anchor="w").pack(fill="x")
        reason = item.get("reason") or app.get("exe_name", "")
        ctk.CTkLabel(info, text=reason, font=font(10), text_color=COLORS["muted"], anchor="w",
                     wraplength=300, justify="left").pack(fill="x")
        ctk.CTkLabel(row, text=f" {category} ", font=font(9, "bold"), text_color="#06121F",
                     fg_color=color, corner_radius=5, width=84, height=20).pack(side="right", padx=8)

    def _update_count(self) -> None:
        count = sum(1 for variable, _app in self.selected.values() if variable.get())
        self.count_label.configure(text=f"{count} selected")
        self.targets_label.configure(text=f"{count} restriction target(s)")

    # -------------------------------------------------------------- session UI
    def refresh_session_state(self) -> None:
        controller = self.app.controller
        active = controller.has_active
        stale = 0 if active else controller.stale_rule_count()
        self.start_button.configure(state="disabled" if active else "normal")
        can_end = active or stale
        self.end_button.configure(
            state="normal" if can_end else "disabled",
            fg_color=COLORS["red"] if can_end else COLORS["card2"],
            hover_color=COLORS["red_dark"] if can_end else COLORS["card2"],
            text_color_disabled=COLORS["muted"],
        )
        self.update_timer(controller.remaining_seconds() if active else 0)
        if not active:
            self.set_status("No active session", "muted")
        if stale:
            self.recovery_label.configure(
                text=f"{stale} firewall rule(s) left from an earlier session."
            )
            self.recovery_frame.grid()
        else:
            self.recovery_frame.grid_remove()

    def restore_pending(self, pending: dict) -> None:
        self.task_box.delete("1.0", "end")
        self.task_box.insert("1.0", pending["task"])
        minutes = pending["duration_minutes"]
        labels = {value: label for label, value in DURATION_OPTIONS}
        self.custom_entry.pack_forget()
        if minutes in labels:
            self.duration_combo.set(labels[minutes])
        else:
            self.duration_combo.set("Custom")
            self.custom_entry.pack(side="left", padx=(8, 0))
            self.custom_entry.delete(0, "end")
            self.custom_entry.insert(0, str(minutes))
        self.app_var.set(pending["app_blocking"])
        self.net_var.set(pending["network_blocking"])
        self.set_note("Prepared session restored after administrator elevation.", "muted")

    def on_start(self) -> None:
        app = self.app
        if app.controller.has_active:
            messagebox.showinfo(APP_TITLE, "A session is already active.", parent=self)
            return
        task = self.get_task()
        if not task:
            messagebox.showinfo(APP_TITLE, "Please describe the task first.", parent=self)
            return
        if not self.analysis:
            messagebox.showinfo(APP_TITLE, "Analyze the task before starting a session.", parent=self)
            return
        targets = [app_info for variable, app_info in self.selected.values() if variable.get()]
        if not targets:
            messagebox.showinfo(APP_TITLE, "Select at least one application to restrict.", parent=self)
            return
        duration = self.get_duration()
        if not duration:
            messagebox.showerror(APP_TITLE, "Enter a custom duration between 1 and 1440 minutes.", parent=self)
            return
        if not self.app_var.get() and not self.net_var.get():
            messagebox.showinfo(APP_TITLE, "Choose Application Blocking, Network Blocking, or both.", parent=self)
            return

        ignore_pids, close_pids = [], []
        if self.app_var.get():
            running = app.controller.find_running_targets(targets)
            if running:
                names = ", ".join(sorted({item["name"] for item in running})[:5])
                close_now = messagebox.askyesno(
                    APP_TITLE,
                    f"These applications are already running:\n{names}\n\n"
                    "Close them now?\nYes = close them. No = keep them open and ignore these processes.",
                    parent=self,
                )
                pids = [item["pid"] for item in running]
                if close_now:
                    close_pids = pids
                else:
                    ignore_pids = pids
        payload = {
            "task": task,
            "summary": self.analysis.get("task_summary", ""),
            "targets": targets,
            "app_blocking": bool(self.app_var.get()),
            "network_blocking": bool(self.net_var.get()),
            "duration_minutes": duration,
        }
        if payload["network_blocking"] and not is_admin():
            app.controller.save_pending(payload)
            ok, message = relaunch_as_admin(["--elevated"])
            if ok:
                messagebox.showinfo(
                    APP_TITLE,
                    "A new administrator window will apply the firewall rules and start the session.",
                    parent=self,
                )
                app.destroy()
            else:
                app.controller.clear_pending()
                messagebox.showerror(APP_TITLE, message, parent=self)
            return
        app._run_start(payload, ignore_pids, close_pids)


class ApplicationsPage(ctk.CTkFrame):
    FILTERS = ["All", "Required", "Helpful", "Distracting", "Unrelated", "Uncertain",
               "Unclassified", "Protected", "Unsupported"]

    def __init__(self, parent, app: GuardApp):
        super().__init__(parent, fg_color=COLORS["bg"])
        self.app = app
        self.user_apps: list[dict] = []
        self.protected_apps: list[dict] = []
        self.ignored = 0
        self.categories: dict[str, str] = {}
        self._render_job = None
        self._pending_rows: list[tuple[dict, str]] = []
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        header = card(self)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        top = ctk.CTkFrame(header, fg_color="transparent")
        top.pack(fill="x", padx=16, pady=(12, 4))
        ctk.CTkLabel(top, text="Installed applications", font=font(15, "bold"),
                     text_color=COLORS["text"]).pack(side="left")
        self.refresh_button = ctk.CTkButton(
            top, text="Refresh", width=88, height=28, font=font(11, "bold"),
            fg_color=COLORS["accent"], hover_color=COLORS["accent_dark"],
            command=self.app.discover_apps,
        )
        self.refresh_button.pack(side="right")
        row = ctk.CTkFrame(header, fg_color="transparent")
        row.pack(fill="x", padx=16, pady=(0, 4))
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self._render())
        ctk.CTkEntry(row, textvariable=self.search_var, placeholder_text="Search name or path",
                     width=230, font=font(11), fg_color=COLORS["card2"], border_width=0).pack(side="left")
        self.filter_combo = ctk.CTkComboBox(
            row, values=self.FILTERS, width=132, state="readonly", font=font(11),
            command=lambda _value=None: self._render(), fg_color=COLORS["card2"],
            border_width=0, button_color=COLORS["border"], button_hover_color=COLORS["accent_dark"],
            text_color=COLORS["text"], dropdown_fg_color=COLORS["card"],
            dropdown_hover_color=COLORS["card2"], dropdown_text_color=COLORS["text"],
        )
        self.filter_combo.set("All")
        self.filter_combo.pack(side="left", padx=8)
        self.info_label = ctk.CTkLabel(header, text="Discovering applications...", font=font(10),
                                       text_color=COLORS["muted"], anchor="w")
        self.info_label.pack(fill="x", padx=16, pady=(0, 10))

        self.list_frame = ctk.CTkScrollableFrame(
            self, fg_color=COLORS["card"], corner_radius=12,
            border_width=1, border_color=COLORS["border"],
        )
        self.list_frame.grid(row=1, column=0, sticky="nsew")

    def set_loading(self) -> None:
        self.refresh_button.configure(state="disabled")
        self.info_label.configure(text="Discovering installed applications...", text_color=COLORS["muted"])

    def set_error(self, error: str) -> None:
        self.refresh_button.configure(state="normal")
        self.info_label.configure(text=f"Discovery failed: {error}", text_color=COLORS["red"])

    def set_data(self, user_apps, protected_apps, ignored: int) -> None:
        self.user_apps, self.protected_apps, self.ignored = user_apps, protected_apps, ignored
        self.refresh_button.configure(state="normal")
        self.info_label.configure(
            text=f"{len(user_apps)} user applications  |  {len(protected_apps)} protected components  |  "
                 f"{ignored} installers and helpers ignored",
            text_color=COLORS["muted"],
        )
        self._render()

    def refresh_categories(self, analysis: dict) -> None:
        self.categories = {item["id"]: item["category"] for item in analysis.get("applications", [])}
        if self.user_apps:
            self._render()

    def on_show(self) -> None:
        if self.user_apps:
            self._render()

    def _render(self) -> None:
        if self._render_job:
            try:
                self.after_cancel(self._render_job)
            except Exception:
                pass
            self._render_job = None
        for child in self.list_frame.winfo_children():
            child.destroy()
        search = self.search_var.get().strip().lower()
        selected_filter = self.filter_combo.get()
        rows = [(app, self.categories.get(app["id"], "Unclassified")) for app in self.user_apps]
        rows += [(app, "Protected") for app in self.protected_apps]
        self._pending_rows = []
        for app, category in rows:
            if search and search not in app["name"].lower() and search not in app["exe_path"].lower():
                continue
            if selected_filter == "Protected" and not app.get("protected"):
                continue
            if selected_filter == "Unsupported" and (app.get("supported") or app.get("protected")):
                continue
            if selected_filter not in ("All", "Protected", "Unsupported") and category != selected_filter:
                continue
            self._pending_rows.append((app, category))
            if len(self._pending_rows) >= 250:
                break
        if not self._pending_rows:
            ctk.CTkLabel(self.list_frame, text="No applications match the current search or filter.",
                         font=font(11), text_color=COLORS["muted"]).pack(pady=20)
            return
        # Build the rows in small batches so the window stays responsive.
        self._render_job = self.after(1, self._render_chunk)

    def _render_chunk(self) -> None:
        for app, category in self._pending_rows[:15]:
            self._make_row(app, category)
        self._pending_rows = self._pending_rows[15:]
        if self._pending_rows:
            self._render_job = self.after(1, self._render_chunk)
        else:
            self._render_job = None

    def _make_row(self, app: dict, category: str) -> None:
        badge_text, color = category, CATEGORY_COLORS.get(category, COLORS["gray"])
        if app.get("protected"):
            badge_text, color = "Protected", COLORS["orange"]
        elif not app.get("supported"):
            badge_text, color = "Not supported", COLORS["gray"]
        row = ctk.CTkFrame(self.list_frame, fg_color=COLORS["card2"], corner_radius=8)
        row.pack(fill="x", padx=6, pady=3)
        ctk.CTkLabel(row, text=app["name"], font=font(11, "bold"), text_color=COLORS["text"],
                     anchor="w", wraplength=260).pack(side="left", padx=(10, 6), pady=7)
        ctk.CTkLabel(row, text=shorten_path(app["exe_path"]), font=font(9),
                     text_color=COLORS["muted"], anchor="w").pack(side="left", fill="x", expand=True)
        ctk.CTkLabel(row, text=f" {badge_text} ", font=font(9, "bold"), text_color="#06121F",
                     fg_color=color, corner_radius=5, width=96, height=20).pack(side="right", padx=8)


class SettingsPage(ctk.CTkFrame):
    def __init__(self, parent, app: GuardApp):
        super().__init__(parent, fg_color=COLORS["bg"])
        self.app = app
        panel = card(self)
        panel.pack(fill="x")
        body = ctk.CTkFrame(panel, fg_color="transparent")
        body.pack(fill="x", padx=20, pady=16)
        body.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(body, text="AI settings", font=font(15, "bold"), text_color=COLORS["text"],
                     anchor="w").grid(row=0, column=0, columnspan=2, sticky="w")
        ctk.CTkLabel(
            body, text="Provider: Gemini (cloud AI service, internet required). "
                       "The API key is stored in Windows Credential Manager, never in files.",
            font=font(11), text_color=COLORS["muted"], anchor="w", justify="left",
            wraplength=720,
        ).grid(row=1, column=0, columnspan=2, sticky="w", pady=(2, 14))

        ctk.CTkLabel(body, text="Model", font=font(12), text_color=COLORS["text"]).grid(
            row=2, column=0, sticky="w", pady=4)
        self.model_combo = ctk.CTkComboBox(
            body, values=MODEL_CHOICES, width=260, state="readonly", font=font(12),
            fg_color=COLORS["card2"], border_width=0, button_color=COLORS["border"],
            button_hover_color=COLORS["accent_dark"], text_color=COLORS["text"],
            dropdown_fg_color=COLORS["card"], dropdown_hover_color=COLORS["card2"],
            dropdown_text_color=COLORS["text"],
        )
        self.model_combo.grid(row=2, column=1, sticky="w", padx=(10, 0), pady=4)

        ctk.CTkLabel(body, text="API key", font=font(12), text_color=COLORS["text"]).grid(
            row=3, column=0, sticky="w", pady=4)
        self.key_entry = ctk.CTkEntry(body, show="*", placeholder_text="Paste your Gemini API key",
                                      font=font(12), fg_color=COLORS["card2"], border_width=0)
        self.key_entry.grid(row=3, column=1, sticky="ew", padx=(10, 0), pady=4)

        buttons = ctk.CTkFrame(body, fg_color="transparent")
        buttons.grid(row=4, column=0, columnspan=2, sticky="w", pady=(12, 4))
        ctk.CTkButton(buttons, text="Save Key", width=110, height=30, font=font(12, "bold"),
                      fg_color=COLORS["accent"], hover_color=COLORS["accent_dark"],
                      command=self._save).pack(side="left")
        ctk.CTkButton(buttons, text="Clear Key", width=100, height=30, font=font(12),
                      fg_color=COLORS["card2"], hover_color=COLORS["border"],
                      command=self._clear).pack(side="left", padx=8)
        self.test_button = ctk.CTkButton(buttons, text="Test Connection", width=130, height=30,
                                         font=font(12), fg_color=COLORS["green"],
                                         hover_color=COLORS["green_dark"], text_color="#07130A",
                                         command=self._test)
        self.test_button.pack(side="left")

        self.status_label = ctk.CTkLabel(body, text="", font=font(11), text_color=COLORS["muted"],
                                         anchor="w", justify="left", wraplength=720)
        self.status_label.grid(row=5, column=0, columnspan=2, sticky="w", pady=(8, 0))

    def on_show(self) -> None:
        model = load_settings()["model"]
        self.model_combo.set(model if model in MODEL_CHOICES else MODEL_CHOICES[0])
        self.key_entry.delete(0, "end")
        if load_api_key():
            self._status("A key is saved in Windows Credential Manager.", "green")
        else:
            self._status("No key saved yet. Create one in Google AI Studio, then paste it here.", "muted")

    def _status(self, text: str, color_key: str) -> None:
        self.status_label.configure(text=text, text_color=COLORS[color_key])

    def _save(self) -> None:
        try:
            save_settings({"model": self.model_combo.get()})
        except OSError:
            self._status("Could not save the model setting.", "red")
            return
        key = self.key_entry.get().strip()
        if not key:
            self._status("Model saved. Enter an API key to save it.", "muted")
            return
        try:
            save_api_key(key)
        except AIError as exc:
            self._status(str(exc), "red")
            return
        self.key_entry.delete(0, "end")
        self._status("Model and API key saved. The key is protected by Windows.", "green")

    def _clear(self) -> None:
        try:
            save_api_key("")
        except AIError as exc:
            self._status(str(exc), "red")
            return
        self.key_entry.delete(0, "end")
        self._status("Saved API key removed.", "muted")

    def _test(self) -> None:
        key = self.key_entry.get().strip()
        model = self.model_combo.get()
        self.test_button.configure(state="disabled", text="Testing...")
        self._status("Contacting Gemini...", "muted")

        def work():
            try:
                message = GeminiClient(api_key=key, model=model).test_connection()
            except AIError as exc:
                self.after(0, lambda exc=exc: self._test_done(False, str(exc)))
                return
            except Exception:
                logger.exception("Gemini connection test failed")
                self.after(0, lambda: self._test_done(False, "Connection test failed. See the Activity page."))
                return
            self.after(0, lambda: self._test_done(True, message))

        threading.Thread(target=work, daemon=True).start()

    def _test_done(self, ok: bool, message: str) -> None:
        self.test_button.configure(state="normal", text="Test Connection")
        self._status(message, "green" if ok else "red")
        if ok:
            self.app.activity.add(message, "success")


class ActivityPage(ctk.CTkFrame):
    def __init__(self, parent, app: GuardApp):
        super().__init__(parent, fg_color=COLORS["bg"])
        self.app = app
        self._revision = -1
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        header = card(self)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        top = ctk.CTkFrame(header, fg_color="transparent")
        top.pack(fill="x", padx=16, pady=12)
        ctk.CTkLabel(top, text="Activity", font=font(15, "bold"),
                     text_color=COLORS["text"]).pack(side="left")
        ctk.CTkButton(top, text="Clear View", width=94, height=28, font=font(11),
                      fg_color=COLORS["card2"], hover_color=COLORS["border"],
                      command=self._clear).pack(side="right")
        ctk.CTkButton(top, text="Open Log Folder", width=120, height=28, font=font(11),
                      fg_color=COLORS["card2"], hover_color=COLORS["border"],
                      command=lambda: open_folder(logs_dir())).pack(side="right", padx=8)
        ctk.CTkButton(top, text="Refresh", width=80, height=28, font=font(11),
                      fg_color=COLORS["accent"], hover_color=COLORS["accent_dark"],
                      command=self.refresh).pack(side="right")

        self.list_frame = ctk.CTkScrollableFrame(
            self, fg_color=COLORS["card"], corner_radius=12,
            border_width=1, border_color=COLORS["border"],
        )
        self.list_frame.grid(row=1, column=0, sticky="nsew")

    def on_show(self) -> None:
        self.refresh()

    def auto_refresh(self) -> None:
        if self.app.activity.revision != self._revision:
            self.refresh()

    def _clear(self) -> None:
        self.app.activity.clear()
        self.refresh()

    def refresh(self) -> None:
        self._revision = self.app.activity.revision
        for child in self.list_frame.winfo_children():
            child.destroy()
        entries = self.app.activity.entries()
        if not entries:
            ctk.CTkLabel(self.list_frame, text="No activity yet.", font=font(11),
                         text_color=COLORS["muted"]).pack(anchor="w", padx=12, pady=12)
            return
        colors = {"success": COLORS["green"], "warning": COLORS["orange"], "error": COLORS["red"]}
        for stamp, level, message in reversed(entries):
            ctk.CTkLabel(
                self.list_frame, text=f"{stamp}   {message}", font=font(10),
                text_color=colors.get(level, COLORS["muted"]), anchor="w",
                justify="left", wraplength=760,
            ).pack(fill="x", anchor="w", padx=10, pady=2)
