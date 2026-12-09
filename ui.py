"""User-friendly dark-mode desktop dashboard UI for SystemFreezeMonitor."""

from collections import deque
import ctypes
from datetime import datetime
import os
from pathlib import Path
import queue
import re
import tkinter as tk
from tkinter import scrolledtext, ttk
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

import matplotlib
matplotlib.use("TkAgg")
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

from analyzer import analyze_incident, find_latest_incident
from config import (
    APP_NAME,
    APP_VERSION,
    COLORS,
    DISK_LATENCY_MS_THRESHOLD,
    DISK_QUEUE_THRESHOLD,
    DPC_SPIKE_PCT,
    INCIDENTS_DIR,
    LOGS_DIR,
    RAM_STARVATION_MB,
    is_admin,
)
from telemetry import TelemetryEngine
from watchers import EventBus, USBDeviceWatcher, WindowsEventLogWatcher

# Extended palette built on config.COLORS for cohesive dark UI
THEME = {
    "bg": COLORS["bg"],
    "panel": COLORS["panel"],
    "card": COLORS["card"],
    "card_hover": "#232a3b",
    "border": COLORS["card_border"],
    "input_bg": "#0b0d12",
    "text": COLORS["text"],
    "muted": COLORS["text_muted"],
    "accent": COLORS["accent"],
    "accent_hover": "#2563eb",
    "ok": COLORS["ok"],
    "ok_bg": "#112a1d",
    "warn": COLORS["warn"],
    "warn_bg": "#2e210b",
    "danger": COLORS["danger"],
    "danger_bg": "#2e1215",
    "purple": COLORS["purple"],
    "purple_bg": "#251436",
    "cyan": COLORS["cyan"],
    "bar_track": "#111622",
}

INCIDENT_LABELS: Dict[str, Tuple[str, str]] = {
    "USER_FREEZE_MARKER": ("Manual Freeze Mark", THEME["purple"]),
    "RAM_STARVATION": ("Low Memory (RAM)", THEME["danger"]),
    "DISK_CHOKE": ("Disk Slowdown", THEME["warn"]),
    "USB_DROP": ("USB Disconnect", THEME["cyan"]),
    "LOOP_STALL": ("System Stall / Freeze", THEME["danger"]),
    "DPC_SPIKE": ("Driver / DPC Lag", THEME["warn"]),
    "THERMAL_THROTTLE": ("Overheating / Throttle", THEME["danger"]),
}


def _enable_dpi_awareness() -> None:
    """Enable crisp text rendering on Windows HiDPI displays."""
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def _find_drive_keys(disk_instances: List[Tuple[str, str]]) -> Tuple[Optional[str], str, Optional[str], str]:
    """Identify primary (C:) and secondary (D: or 2nd physical disk) keys and labels."""
    c_key, c_lbl = None, "C:"
    d_key, d_lbl = None, "D:"
    for key, inst in disk_instances:
        u = inst.upper()
        if "C:" in u and c_key is None:
            c_key, c_lbl = key, inst
        elif "D:" in u and d_key is None:
            d_key, d_lbl = key, inst

    if c_key is None and len(disk_instances) >= 1:
        c_key, c_lbl = disk_instances[0]
    if d_key is None:
        for key, inst in disk_instances:
            if key != c_key:
                d_key, d_lbl = key, inst
                break
    return c_key, c_lbl, d_key, d_lbl


def _friendly_drive_label(raw: str, fallback: str) -> str:
    """Turn PDH instance names like '0 C:' into cleaner 'C: Drive' labels."""
    m = re.search(r"([A-Z]:)", raw.upper())
    if m:
        return f"{m.group(1)} Drive"
    return raw.strip() or fallback


def _parse_incident_filename(path: Path) -> Tuple[str, str, str]:
    """Parse incident_YYYYMMDD_HHMMSS_REASON.json into (friendly_title, time_str, color)."""
    stem = path.stem
    m = re.match(r"incident_(\d{8})_(\d{6})_(.+)", stem)
    if m:
        d_str, t_str, reason = m.groups()
        try:
            dt = datetime.strptime(f"{d_str}_{t_str}", "%Y%m%d_%H%M%S")
            when = dt.strftime("%b %d, %H:%M:%S")
        except Exception:
            when = f"{d_str} {t_str}"
        for key, (label, col) in INCIDENT_LABELS.items():
            if key in reason:
                return label, when, col
        return reason.replace("_", " ").title(), when, THEME["warn"]
    return path.name, "", THEME["muted"]


class Tooltip:
    """Lightweight dark-mode hover tooltip for explaining metrics in plain English."""

    def __init__(self, widget: tk.Widget, text: str, delay_ms: int = 450):
        self.widget = widget
        self.text = text
        self.delay_ms = delay_ms
        self._after_id: Optional[str] = None
        self._tip_win: Optional[tk.Toplevel] = None

        widget.bind("<Enter>", self._schedule, add="+")
        widget.bind("<Leave>", self._hide, add="+")
        widget.bind("<ButtonPress>", self._hide, add="+")

    def _schedule(self, _event=None) -> None:
        self._cancel()
        self._after_id = self.widget.after(self.delay_ms, self._show)

    def _cancel(self) -> None:
        if self._after_id is not None:
            try:
                self.widget.after_cancel(self._after_id)
            except Exception:
                pass
            self._after_id = None

    def _show(self) -> None:
        if self._tip_win or not self.text:
            return
        try:
            x = self.widget.winfo_rootx() + 14
            y = self.widget.winfo_rooty() + self.widget.winfo_height() + 6
        except Exception:
            return
        win = tk.Toplevel(self.widget)
        win.wm_overrideredirect(True)
        win.wm_geometry(f"+{x}+{y}")
        win.configure(bg=THEME["border"])
        lbl = tk.Label(
            win,
            text=self.text,
            bg="#111520",
            fg=THEME["text"],
            font=("Segoe UI", 9),
            justify="left",
            wraplength=280,
            padx=10,
            pady=7,
        )
        lbl.pack(padx=1, pady=1)
        self._tip_win = win

    def _hide(self, _event=None) -> None:
        self._cancel()
        if self._tip_win is not None:
            try:
                self._tip_win.destroy()
            except Exception:
                pass
            self._tip_win = None


class FlatButton(tk.Button):
    """Modern flat button with smooth hover highlight and optional temporary feedback."""

    def __init__(
        self,
        parent: tk.Widget,
        text: str,
        command: Callable[[], None],
        bg: str = THEME["accent"],
        hover: str = THEME["accent_hover"],
        fg: str = "#ffffff",
        font: Tuple = ("Segoe UI", 9, "bold"),
        padx: int = 14,
        pady: int = 6,
    ):
        super().__init__(
            parent,
            text=text,
            command=command,
            bg=bg,
            activebackground=hover,
            fg=fg,
            activeforeground=fg,
            font=font,
            relief="flat",
            bd=0,
            padx=padx,
            pady=pady,
            cursor="hand2",
        )
        self._default_bg = bg
        self._hover_bg = hover
        self._default_text = text
        self.bind("<Enter>", lambda _e: self.configure(bg=self._hover_bg))
        self.bind("<Leave>", lambda _e: self.configure(bg=self._default_bg))

    def set_colors(self, bg: str, hover: str, fg: Optional[str] = None) -> None:
        self._default_bg = bg
        self._hover_bg = hover
        cfg: Dict[str, Any] = {"bg": bg, "activebackground": hover}
        if fg is not None:
            cfg["fg"] = fg
            cfg["activeforeground"] = fg
        self.configure(**cfg)

    def flash_text(self, temp_text: str, duration_ms: int = 1600) -> None:
        orig = self._default_text
        self.configure(text=temp_text)
        self.after(duration_ms, lambda: self.configure(text=orig))


class MetricCard(tk.Frame):
    """Spacious, user-friendly KPI card with status badge, mini progress bar, and tooltip."""

    def __init__(
        self,
        parent: tk.Widget,
        title: str,
        tooltip: str = "",
        show_bar: bool = True,
    ):
        super().__init__(
            parent,
            bg=THEME["card"],
            highlightbackground=THEME["border"],
            highlightthickness=1,
            padx=12,
            pady=10,
        )
        self._show_bar = show_bar

        # Top status accent bar
        self._stripe = tk.Frame(self, bg=THEME["accent"], height=3)
        self._stripe.pack(fill="x", side="top", pady=(0, 8))

        # Title row + status pill
        top_row = tk.Frame(self, bg=THEME["card"])
        top_row.pack(fill="x")

        self.title_lbl = tk.Label(
            top_row,
            text=title,
            bg=THEME["card"],
            fg=THEME["muted"],
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        )
        self.title_lbl.pack(side="left", fill="x", expand=True)

        self.badge_lbl = tk.Label(
            top_row,
            text="WAITING",
            bg="#1f2937",
            fg=THEME["muted"],
            font=("Segoe UI", 7, "bold"),
            padx=6,
            pady=1,
        )
        self.badge_lbl.pack(side="right")

        # Main value
        self.value_lbl = tk.Label(
            self,
            text="--",
            bg=THEME["card"],
            fg=THEME["text"],
            font=("Segoe UI", 16, "bold"),
            anchor="w",
        )
        self.value_lbl.pack(fill="x", pady=(4, 2))

        # Optional visual progress bar
        self._bar_canvas: Optional[tk.Canvas] = None
        self._bar_fill: Optional[int] = None
        if show_bar:
            self._bar_canvas = tk.Canvas(
                self,
                height=5,
                bg=THEME["bar_track"],
                highlightthickness=0,
                bd=0,
            )
            self._bar_canvas.pack(fill="x", pady=(2, 5))
            self._bar_fill = self._bar_canvas.create_rectangle(0, 0, 0, 5, fill=THEME["ok"], width=0)

        # Secondary description
        self.sub_lbl = tk.Label(
            self,
            text="Waiting for telemetry...",
            bg=THEME["card"],
            fg=THEME["muted"],
            font=("Segoe UI", 8),
            anchor="w",
        )
        self.sub_lbl.pack(fill="x")

        if tooltip:
            for w in (self, top_row, self.title_lbl, self.value_lbl, self.sub_lbl, self.badge_lbl):
                Tooltip(w, tooltip)

    def set_data(
        self,
        value: str,
        subtext: str,
        status: str = "ok",  # "ok", "warn", "danger", "muted"
        badge_text: Optional[str] = None,
        bar_ratio: Optional[float] = None,
    ) -> None:
        color_map = {
            "ok": (THEME["ok"], THEME["ok_bg"], "HEALTHY"),
            "warn": (THEME["warn"], THEME["warn_bg"], "ELEVATED"),
            "danger": (THEME["danger"], THEME["danger_bg"], "CRITICAL"),
            "muted": (THEME["muted"], "#1f2937", "N/A"),
        }
        fg, bg, default_badge = color_map.get(status, color_map["ok"])
        self.value_lbl.config(text=value, fg=THEME["text"] if status == "ok" else fg)
        self.sub_lbl.config(text=subtext)
        self._stripe.config(bg=fg)
        self.badge_lbl.config(text=badge_text or default_badge, fg=fg, bg=bg)

        if self._bar_canvas is not None and self._bar_fill is not None:
            ratio = 0.0 if bar_ratio is None else max(0.0, min(1.0, bar_ratio))
            w = max(self._bar_canvas.winfo_width(), 120)
            self._bar_canvas.coords(self._bar_fill, 0, 0, int(w * ratio), 5)
            self._bar_canvas.itemconfig(self._bar_fill, fill=fg)


class ProcessBarRow(tk.Frame):
    """Single visual row showing a process name, value, and horizontal usage meter."""

    def __init__(self, parent: tk.Widget, bar_color: str):
        super().__init__(parent, bg=THEME["panel"])
        self._bar_color = bar_color

        top = tk.Frame(self, bg=THEME["panel"])
        top.pack(fill="x")

        self.name_lbl = tk.Label(
            top,
            text="Idle",
            bg=THEME["panel"],
            fg=THEME["muted"],
            font=("Segoe UI", 9),
            anchor="w",
        )
        self.name_lbl.pack(side="left", fill="x", expand=True)

        self.val_lbl = tk.Label(
            top,
            text="",
            bg=THEME["panel"],
            fg=THEME["text"],
            font=("Segoe UI", 9, "bold"),
            anchor="e",
        )
        self.val_lbl.pack(side="right")

        self.canvas = tk.Canvas(
            self,
            height=5,
            bg=THEME["bar_track"],
            highlightthickness=0,
            bd=0,
        )
        self.canvas.pack(fill="x", pady=(2, 5))
        self._rect = self.canvas.create_rectangle(0, 0, 0, 5, fill=bar_color, width=0)

    def update_row(self, name: str, value_str: str, ratio: float, active: bool = True) -> None:
        short_name = name if len(name) <= 26 else name[:24] + "…"
        self.name_lbl.config(text=short_name, fg=THEME["text"] if active else THEME["muted"])
        self.val_lbl.config(text=value_str)
        r = max(0.0, min(1.0, ratio))
        w = max(self.canvas.winfo_width(), 140)
        self.canvas.coords(self._rect, 0, 0, int(w * r) if active else 0, 5)


class DashboardApp:
    """Main SystemFreezeMonitor desktop dashboard."""

    def __init__(
        self,
        engine: TelemetryEngine,
        event_bus: EventBus,
        usb_watcher: USBDeviceWatcher,
        evt_watcher: WindowsEventLogWatcher,
        hotkey: Any,
    ):
        _enable_dpi_awareness()

        self.engine = engine
        self.event_bus = event_bus
        self.usb_watcher = usb_watcher
        self.evt_watcher = evt_watcher
        self.hotkey = hotkey

        self._sample_queue: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=32)
        self._event_queue: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=256)

        self._c_key, self._c_lbl, self._d_key, self._d_lbl = _find_drive_keys(
            self.engine.pdh.disk_instances
        )
        self._c_friendly = _friendly_drive_label(self._c_lbl, "Primary Disk")
        self._d_friendly = _friendly_drive_label(self._d_lbl, "Secondary Disk")

        # Rolling 60-second chart history
        self._hist_len = 60
        self._hist_x = list(range(-self._hist_len + 1, 1))
        self._hist_c_lat: Deque[float] = deque([0.0] * self._hist_len, maxlen=self._hist_len)
        self._hist_d_lat: Deque[float] = deque([0.0] * self._hist_len, maxlen=self._hist_len)
        self._hist_cpu: Deque[float] = deque([0.0] * self._hist_len, maxlen=self._hist_len)
        self._hist_dpc: Deque[float] = deque([0.0] * self._hist_len, maxlen=self._hist_len)
        self._hist_ram_gb: Deque[float] = deque([0.0] * self._hist_len, maxlen=self._hist_len)
        self._hist_gpu_temp: Deque[float] = deque([0.0] * self._hist_len, maxlen=self._hist_len)

        # Event feed state
        self._all_events: Deque[Dict[str, Any]] = deque(maxlen=800)
        self._event_filter: str = "ALL"
        self._event_search_var: Optional[tk.StringVar] = None
        self._feed_paused: bool = False
        self._alert_count: int = 0

        # Incident browser state
        self._incident_files: List[Path] = []
        self._selected_incident_path: Optional[Path] = None
        self._current_report_text: str = ""
        self._last_known_incident_count: int = -1

        # Toast state
        self._toast_after_id: Optional[str] = None

        # Active tab tracking
        self._active_tab: str = "monitor"
        self._tab_frames: Dict[str, tk.Frame] = {}
        self._tab_buttons: Dict[str, FlatButton] = {}

        # Create root window (clean pure Tk with HiDPI awareness)
        self.root = tk.Tk()
        self.root.configure(bg=THEME["bg"])
        self.root.title(f"{APP_NAME} v{APP_VERSION}")
        self.root.geometry("1340x840")
        self.root.minsize(1080, 700)

        self._configure_ttk_styles()
        self._build_ui()

        # Subscribe to engine & event bus (thread-safe via queues)
        self.engine.subscribe(self._on_sample_thread)
        self.event_bus.subscribe(self._on_event_thread)

        # Load any startup events already emitted
        for e in self.event_bus.get_recent(80):
            self._record_event(e)

        # Load existing incidents list
        self._refresh_incidents_list(select_latest=True)

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._poll_queues()

    def _configure_ttk_styles(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure(
            "Dark.Vertical.TScrollbar",
            background=THEME["card"],
            troughcolor=THEME["input_bg"],
            bordercolor=THEME["input_bg"],
            arrowcolor=THEME["muted"],
        )

    # --- Thread-safe callbacks ---
    def _on_sample_thread(self, sample: Dict[str, Any]) -> None:
        try:
            self._sample_queue.put_nowait(sample)
        except queue.Full:
            try:
                self._sample_queue.get_nowait()
                self._sample_queue.put_nowait(sample)
            except Exception:
                pass

    def _on_event_thread(self, entry: Dict[str, Any]) -> None:
        try:
            self._event_queue.put_nowait(entry)
        except queue.Full:
            pass

    # --- UI Construction ---
    def _build_ui(self) -> None:
        self._build_header()
        self._build_nav_bar()

        # Toast notification strip (hidden by default)
        self.toast_frame = tk.Frame(self.root, bg=THEME["purple_bg"], padx=14, pady=6)
        self.toast_lbl = tk.Label(
            self.toast_frame,
            text="",
            bg=THEME["purple_bg"],
            fg="#e9d5ff",
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        )
        self.toast_lbl.pack(fill="x")

        # Main tab container
        self.content_area = tk.Frame(self.root, bg=THEME["bg"])
        self.content_area.pack(fill="both", expand=True)

        self._build_monitor_tab()
        self._build_events_tab()
        self._build_incidents_tab()
        self._build_footer()

        self._switch_tab("monitor")

    def _build_header(self) -> None:
        header = tk.Frame(self.root, bg=THEME["panel"], padx=16, pady=12)
        header.pack(fill="x", side="top")

        left = tk.Frame(header, bg=THEME["panel"])
        left.pack(side="left", fill="x", expand=True)

        title_row = tk.Frame(left, bg=THEME["panel"])
        title_row.pack(fill="x")

        self._pulse_lbl = tk.Label(
            title_row,
            text="●",
            bg=THEME["panel"],
            fg=THEME["ok"],
            font=("Segoe UI", 12),
        )
        self._pulse_lbl.pack(side="left", padx=(0, 8))
        Tooltip(self._pulse_lbl, "Live telemetry monitor is running and sampling every 2 seconds.")

        tk.Label(
            title_row,
            text="System Freeze Monitor",
            bg=THEME["panel"],
            fg=THEME["text"],
            font=("Segoe UI", 14, "bold"),
        ).pack(side="left")

        admin_ok = is_admin()
        badge_bg = THEME["ok_bg"] if admin_ok else THEME["warn_bg"]
        badge_fg = "#86efac" if admin_ok else "#fde68a"
        badge_txt = "ADMIN MODE" if admin_ok else "STANDARD MODE"
        admin_badge = tk.Label(
            title_row,
            text=badge_txt,
            bg=badge_bg,
            fg=badge_fg,
            font=("Segoe UI", 8, "bold"),
            padx=8,
            pady=2,
        )
        admin_badge.pack(side="left", padx=(10, 0))
        Tooltip(
            admin_badge,
            "Running with Administrator privileges — full hardware & Windows Event Log access enabled."
            if admin_ok
            else "Running without Administrator privileges. Some hardware sensors or System Event Logs may be limited. Use run_as_admin.bat for full diagnostics.",
        )

        tk.Label(
            left,
            text="Real-time hardware health, freeze capture & automated root-cause diagnostics",
            bg=THEME["panel"],
            fg=THEME["muted"],
            font=("Segoe UI", 9),
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        # Right-side primary actions
        actions = tk.Frame(header, bg=THEME["panel"])
        actions.pack(side="right")

        self.btn_mark = FlatButton(
            actions,
            text="●  Mark Freeze Now  (Ctrl+Shift+F12)",
            command=self._on_mark_freeze,
            bg="#dc2626",
            hover="#b91c1c",
            padx=14,
            pady=7,
        )
        self.btn_mark.pack(side="left", padx=(0, 8))
        Tooltip(
            self.btn_mark,
            "Press this (or Ctrl+Shift+F12 anytime) when your PC stutters or freezes.\nIt saves a 40-second diagnostic snapshot (30s before + 10s after) so you can find the exact cause.",
        )

        self.btn_reset = FlatButton(
            actions,
            text="↻  Reset Monitor",
            command=self._on_reset_monitor,
            bg="#0f766e",
            hover="#0d9488",
            padx=12,
            pady=7,
        )
        self.btn_reset.pack(side="left", padx=(0, 8))
        Tooltip(
            self.btn_reset,
            "Clear all live charts, counters, and event logs in the app and start monitoring fresh.\nSaved incident .json files are NOT deleted.",
        )

        btn_logs = FlatButton(
            actions,
            text="Open Logs Folder",
            command=self._on_open_logs,
            bg="#263042",
            hover="#334155",
            padx=12,
            pady=7,
        )
        btn_logs.pack(side="left")

    def _build_nav_bar(self) -> None:
        nav_wrap = tk.Frame(self.root, bg=THEME["panel"])
        nav_wrap.pack(fill="x")

        # Subtle top divider
        tk.Frame(nav_wrap, bg=THEME["border"], height=1).pack(fill="x")

        nav = tk.Frame(nav_wrap, bg=THEME["panel"], padx=16, pady=6)
        nav.pack(fill="x")

        tabs = [
            ("monitor", "Live Monitor"),
            ("events", "Events & Alerts"),
            ("incidents", "Incident Diagnosis"),
        ]
        for key, label in tabs:
            btn = FlatButton(
                nav,
                text=label,
                command=lambda k=key: self._switch_tab(k),
                bg=THEME["panel"],
                hover=THEME["card"],
                fg=THEME["muted"],
                font=("Segoe UI", 9, "bold"),
                padx=14,
                pady=5,
            )
            btn.pack(side="left", padx=(0, 6))
            self._tab_buttons[key] = btn

        # Bottom divider
        tk.Frame(nav_wrap, bg=THEME["border"], height=1).pack(fill="x")

    def _switch_tab(self, tab_key: str) -> None:
        self._active_tab = tab_key
        for k, frame in self._tab_frames.items():
            if k == tab_key:
                frame.pack(fill="both", expand=True)
            else:
                frame.pack_forget()

        for k, btn in self._tab_buttons.items():
            if k == tab_key:
                btn.set_colors(THEME["accent"], THEME["accent_hover"], "#ffffff")
            else:
                btn.set_colors(THEME["panel"], THEME["card"], THEME["muted"])

        if tab_key == "incidents":
            self._refresh_incidents_list(select_latest=(self._selected_incident_path is None))

    # --- Tab 1: Live Monitor ---
    def _build_monitor_tab(self) -> None:
        tab = tk.Frame(self.content_area, bg=THEME["bg"], padx=14, pady=12)
        self._tab_frames["monitor"] = tab

        # 1. Plain-English System Health Banner
        self.health_banner = tk.Frame(
            tab,
            bg=THEME["ok_bg"],
            highlightbackground=THEME["ok"],
            highlightthickness=1,
            padx=14,
            pady=10,
        )
        self.health_banner.pack(fill="x", pady=(0, 10))

        hb_left = tk.Frame(self.health_banner, bg=THEME["ok_bg"])
        hb_left.pack(side="left", fill="x", expand=True)
        self._hb_left = hb_left

        self.health_title_lbl = tk.Label(
            hb_left,
            text="System Running Smoothly",
            bg=THEME["ok_bg"],
            fg=THEME["ok"],
            font=("Segoe UI", 11, "bold"),
            anchor="w",
        )
        self.health_title_lbl.pack(fill="x")

        self.health_desc_lbl = tk.Label(
            hb_left,
            text="All monitored hardware metrics are within healthy ranges. Press Ctrl+Shift+F12 if you notice a freeze.",
            bg=THEME["ok_bg"],
            fg=THEME["text"],
            font=("Segoe UI", 9),
            anchor="w",
        )
        self.health_desc_lbl.pack(fill="x", pady=(1, 0))

        self.btn_quick_diagnose = FlatButton(
            self.health_banner,
            text="View Latest Diagnosis →",
            command=self._open_latest_diagnosis_tab,
            bg="#1d4ed8",
            hover="#2563eb",
            padx=12,
            pady=5,
        )
        self.btn_quick_diagnose.pack(side="right", padx=(10, 0))

        # 2. Spacious 2-Row Metric Cards Grid (4 columns x 2 rows)
        cards_grid = tk.Frame(tab, bg=THEME["bg"])
        cards_grid.pack(fill="x", pady=(0, 10))
        for col in range(4):
            cards_grid.columnconfigure(col, weight=1, uniform="metric_cols")

        self.card_c = MetricCard(
            cards_grid,
            f"PRIMARY DISK ({self._c_friendly})",
            tooltip="Response time (latency) and activity of your main drive. Sustained latency over 500 ms or high queue causes Windows to freeze.",
        )
        self.card_c.grid(row=0, column=0, sticky="nsew", padx=(0, 8), pady=(0, 8))

        self.card_d = MetricCard(
            cards_grid,
            f"SECONDARY DISK ({self._d_friendly})",
            tooltip="Response time and activity of your second drive. Even a failing secondary drive can stall Windows Explorer.",
        )
        self.card_d.grid(row=0, column=1, sticky="nsew", padx=4, pady=(0, 8))

        self.card_ram = MetricCard(
            cards_grid,
            "AVAILABLE MEMORY (RAM)",
            tooltip="Free RAM immediately available to apps. Falling below 400 MB forces heavy disk paging and causes severe stuttering.",
        )
        self.card_ram.grid(row=0, column=2, sticky="nsew", padx=4, pady=(0, 8))

        self.card_temp = MetricCard(
            cards_grid,
            "CPU & GPU TEMPERATURE",
            tooltip="Processor and graphics card temperatures. Temperatures above 85–90°C can trigger thermal throttling and sudden slowdowns.",
        )
        self.card_temp.grid(row=0, column=3, sticky="nsew", padx=(8, 0), pady=(0, 8))

        self.card_pool = MetricCard(
            cards_grid,
            "KERNEL MEMORY (NON-PAGED)",
            tooltip="Memory locked by Windows drivers that cannot be paged out. A steady climb above 1,500 MB indicates a driver memory leak.",
        )
        self.card_pool.grid(row=1, column=0, sticky="nsew", padx=(0, 8))

        self.card_dpc = MetricCard(
            cards_grid,
            "DRIVER LAG (DPC / INTR)",
            tooltip="Time the CPU spends handling low-level hardware driver interrupts. Spikes above 15% cause audio crackles, mouse lag, and micro-freezes.",
        )
        self.card_dpc.grid(row=1, column=1, sticky="nsew", padx=4)

        self.card_usb = MetricCard(
            cards_grid,
            "USB DISCONNECTS",
            tooltip="Unexpected USB device drops recorded during this session. Frequent drops can indicate a faulty cable, hub, or motherboard USB power issue.",
            show_bar=False,
        )
        self.card_usb.grid(row=1, column=2, sticky="nsew", padx=4)

        self.card_sys = MetricCard(
            cards_grid,
            "CPU & GPU STATUS",
            tooltip="Current processor clock speed, overall CPU usage, and GPU throttling state.",
        )
        self.card_sys.grid(row=1, column=3, sticky="nsew", padx=(8, 0))

        # 3. Bottom Split: Live 60s Charts (left 65%) + Visual Top Resource Consumers (right 35%)
        bottom = tk.Frame(tab, bg=THEME["bg"])
        bottom.pack(fill="both", expand=True)
        bottom.columnconfigure(0, weight=66)
        bottom.columnconfigure(1, weight=34)
        bottom.rowconfigure(0, weight=1)

        # Left: Live Charts Panel
        charts_panel = tk.Frame(
            bottom,
            bg=THEME["panel"],
            highlightbackground=THEME["border"],
            highlightthickness=1,
            padx=10,
            pady=8,
        )
        charts_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 10))

        tk.Label(
            charts_panel,
            text="LIVE PERFORMANCE HISTORY (LAST 60 SAMPLES)",
            bg=THEME["panel"],
            fg=THEME["muted"],
            font=("Segoe UI", 8, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(0, 4))

        self.fig = Figure(figsize=(8.5, 3.2), dpi=100, facecolor=THEME["panel"])
        self.fig.subplots_adjust(left=0.07, right=0.93, top=0.88, bottom=0.14, wspace=0.30)

        self.ax_disk = self.fig.add_subplot(131)
        self.ax_cpu = self.fig.add_subplot(132)
        self.ax_mem = self.fig.add_subplot(133)
        self.ax_gpu = self.ax_mem.twinx()

        self._style_axis(self.ax_disk, "Disk Latency", "ms")
        self._style_axis(self.ax_cpu, "CPU & Driver Lag", "%")
        self._style_axis(self.ax_mem, "Free RAM & GPU °C", "GB")
        self.ax_gpu.tick_params(colors=THEME["warn"], labelsize=7)
        self.ax_gpu.set_ylabel("°C", color=THEME["warn"], fontsize=8)
        for spine in self.ax_gpu.spines.values():
            spine.set_color(THEME["border"])

        (self.line_c_lat,) = self.ax_disk.plot(
            self._hist_x, list(self._hist_c_lat), color=THEME["cyan"], lw=1.6, label=self._c_friendly
        )
        (self.line_d_lat,) = self.ax_disk.plot(
            self._hist_x, list(self._hist_d_lat), color=THEME["purple"], lw=1.6, label=self._d_friendly
        )
        self.ax_disk.legend(
            loc="upper left",
            fontsize=7,
            facecolor=THEME["card"],
            edgecolor=THEME["border"],
            labelcolor=THEME["text"],
        )

        (self.line_cpu,) = self.ax_cpu.plot(
            self._hist_x, list(self._hist_cpu), color=THEME["accent"], lw=1.6, label="CPU %"
        )
        (self.line_dpc,) = self.ax_cpu.plot(
            self._hist_x, list(self._hist_dpc), color=THEME["danger"], lw=1.6, label="DPC %"
        )
        self.ax_cpu.set_ylim(0, 105)
        self.ax_cpu.legend(
            loc="upper left",
            fontsize=7,
            facecolor=THEME["card"],
            edgecolor=THEME["border"],
            labelcolor=THEME["text"],
        )

        (self.line_ram,) = self.ax_mem.plot(
            self._hist_x, list(self._hist_ram_gb), color=THEME["ok"], lw=1.6, label="Free RAM (GB)"
        )
        (self.line_gpu_t,) = self.ax_gpu.plot(
            self._hist_x, list(self._hist_gpu_temp), color=THEME["warn"], lw=1.5, linestyle="--", label="GPU °C"
        )
        self.ax_gpu.set_ylim(20, 105)
        self.ax_mem.legend(
            loc="upper left",
            fontsize=7,
            facecolor=THEME["card"],
            edgecolor=THEME["border"],
            labelcolor=THEME["text"],
        )

        self.canvas = FigureCanvasTkAgg(self.fig, master=charts_panel)
        self.canvas.get_tk_widget().pack(fill="both", expand=True)

        # Right: Visual Top Resource Consumers Panel
        procs_panel = tk.Frame(
            bottom,
            bg=THEME["panel"],
            highlightbackground=THEME["border"],
            highlightthickness=1,
            padx=12,
            pady=10,
        )
        procs_panel.grid(row=0, column=1, sticky="nsew")

        tk.Label(
            procs_panel,
            text="TOP RESOURCE CONSUMERS (LIVE)",
            bg=THEME["panel"],
            fg=THEME["muted"],
            font=("Segoe UI", 8, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(0, 8))

        self._disk_rows: List[ProcessBarRow] = []
        self._cpu_rows: List[ProcessBarRow] = []
        self._ram_rows: List[ProcessBarRow] = []

        self._add_proc_section(procs_panel, "Disk Activity (Read + Write)", THEME["cyan"], self._disk_rows)
        self._add_proc_section(procs_panel, "CPU Usage", THEME["accent"], self._cpu_rows)
        self._add_proc_section(procs_panel, "Memory (RAM) Usage", THEME["ok"], self._ram_rows)

    def _add_proc_section(
        self,
        parent: tk.Widget,
        title: str,
        color: str,
        target_list: List[ProcessBarRow],
    ) -> None:
        tk.Label(
            parent,
            text=title,
            bg=THEME["panel"],
            fg=color,
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(4, 3))
        for _ in range(3):
            row = ProcessBarRow(parent, color)
            row.pack(fill="x")
            target_list.append(row)

    def _style_axis(self, ax, title: str, ylabel: str) -> None:
        ax.set_facecolor(THEME["input_bg"])
        ax.set_title(title, color=THEME["text"], fontsize=9, fontweight="bold", pad=6)
        ax.set_ylabel(ylabel, color=THEME["muted"], fontsize=8)
        ax.tick_params(colors=THEME["muted"], labelsize=7)
        ax.grid(True, color="#1f2533", linestyle="-", linewidth=0.6)
        for spine in ax.spines.values():
            spine.set_color(THEME["border"])

    # --- Tab 2: Events & Alerts ---
    def _build_events_tab(self) -> None:
        tab = tk.Frame(self.content_area, bg=THEME["bg"], padx=14, pady=12)
        self._tab_frames["events"] = tab

        toolbar = tk.Frame(tab, bg=THEME["panel"], padx=12, pady=8, highlightbackground=THEME["border"], highlightthickness=1)
        toolbar.pack(fill="x", pady=(0, 10))

        tk.Label(
            toolbar,
            text="Filter:",
            bg=THEME["panel"],
            fg=THEME["muted"],
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left", padx=(0, 8))

        self._filter_buttons: Dict[str, FlatButton] = {}
        filters = [
            ("ALL", "All Events"),
            ("ALERTS", "Warnings & Errors"),
            ("USB", "USB Devices"),
            ("USER_MARKER", "Freeze Marks"),
        ]
        for fkey, flabel in filters:
            btn = FlatButton(
                toolbar,
                text=flabel,
                command=lambda fk=fkey: self._set_event_filter(fk),
                bg=THEME["accent"] if fkey == "ALL" else THEME["card"],
                hover=THEME["accent_hover"] if fkey == "ALL" else THEME["card_hover"],
                fg="#ffffff" if fkey == "ALL" else THEME["muted"],
                font=("Segoe UI", 8, "bold"),
                padx=10,
                pady=4,
            )
            btn.pack(side="left", padx=(0, 6))
            self._filter_buttons[fkey] = btn

        # Search box
        tk.Label(
            toolbar,
            text="Search:",
            bg=THEME["panel"],
            fg=THEME["muted"],
            font=("Segoe UI", 9),
        ).pack(side="left", padx=(14, 6))

        self._event_search_var = tk.StringVar()
        self._event_search_var.trace_add("write", lambda *_args: self._render_filtered_events())
        search_entry = tk.Entry(
            toolbar,
            textvariable=self._event_search_var,
            bg=THEME["input_bg"],
            fg=THEME["text"],
            insertbackground=THEME["text"],
            relief="flat",
            font=("Segoe UI", 9),
            width=24,
        )
        search_entry.pack(side="left", ipady=4)

        # Right toolbar controls
        FlatButton(
            toolbar,
            text="Clear View",
            command=self._clear_event_feed,
            bg="#263042",
            hover="#334155",
            font=("Segoe UI", 8, "bold"),
            padx=10,
            pady=4,
        ).pack(side="right")

        self.btn_pause_feed = FlatButton(
            toolbar,
            text="Pause Scroll",
            command=self._toggle_pause_feed,
            bg="#263042",
            hover="#334155",
            font=("Segoe UI", 8, "bold"),
            padx=10,
            pady=4,
        )
        self.btn_pause_feed.pack(side="right", padx=(0, 6))

        # Feed box
        feed_wrap = tk.Frame(
            tab,
            bg=THEME["panel"],
            highlightbackground=THEME["border"],
            highlightthickness=1,
            padx=10,
            pady=10,
        )
        feed_wrap.pack(fill="both", expand=True)

        self.feed_text = scrolledtext.ScrolledText(
            feed_wrap,
            bg=THEME["input_bg"],
            fg=THEME["text"],
            insertbackground=THEME["text"],
            font=("Consolas", 9),
            relief="flat",
            wrap="word",
            state="disabled",
            padx=8,
            pady=6,
        )
        self.feed_text.pack(fill="both", expand=True)
        self.feed_text.tag_config("CRITICAL", foreground="#f87171")
        self.feed_text.tag_config("ERROR", foreground="#fb923c")
        self.feed_text.tag_config("WARNING", foreground="#fbbf24")
        self.feed_text.tag_config("USER_MARKER", foreground="#c084fc")
        self.feed_text.tag_config("INFO", foreground="#94a3b8")

    # --- Tab 3: Incident Diagnosis ---
    def _build_incidents_tab(self) -> None:
        tab = tk.Frame(self.content_area, bg=THEME["bg"], padx=14, pady=12)
        self._tab_frames["incidents"] = tab
        tab.columnconfigure(0, weight=32)
        tab.columnconfigure(1, weight=68)
        tab.rowconfigure(0, weight=1)

        # Left sidebar: Recorded incidents list
        left = tk.Frame(
            tab,
            bg=THEME["panel"],
            highlightbackground=THEME["border"],
            highlightthickness=1,
            padx=10,
            pady=10,
        )
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))

        left_hdr = tk.Frame(left, bg=THEME["panel"])
        left_hdr.pack(fill="x", pady=(0, 8))

        tk.Label(
            left_hdr,
            text="RECORDED INCIDENTS",
            bg=THEME["panel"],
            fg=THEME["text"],
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left")

        FlatButton(
            left_hdr,
            text="Refresh",
            command=lambda: self._refresh_incidents_list(select_latest=False),
            bg="#263042",
            hover="#334155",
            font=("Segoe UI", 8, "bold"),
            padx=9,
            pady=3,
        ).pack(side="right")

        list_wrap = tk.Frame(left, bg=THEME["input_bg"])
        list_wrap.pack(fill="both", expand=True)

        self.incident_listbox = tk.Listbox(
            list_wrap,
            bg=THEME["input_bg"],
            fg=THEME["text"],
            selectbackground=THEME["accent"],
            selectforeground="#ffffff",
            font=("Segoe UI", 9),
            relief="flat",
            bd=0,
            activestyle="none",
            highlightthickness=0,
        )
        sb = ttk.Scrollbar(
            list_wrap,
            orient="vertical",
            command=self.incident_listbox.yview,
            style="Dark.Vertical.TScrollbar",
        )
        self.incident_listbox.configure(yscrollcommand=sb.set)
        self.incident_listbox.pack(side="left", fill="both", expand=True, padx=4, pady=4)
        sb.pack(side="right", fill="y")
        self.incident_listbox.bind("<<ListboxSelect>>", self._on_incident_selected)

        # Right pane: Diagnostic report viewer
        right = tk.Frame(
            tab,
            bg=THEME["panel"],
            highlightbackground=THEME["border"],
            highlightthickness=1,
            padx=12,
            pady=10,
        )
        right.grid(row=0, column=1, sticky="nsew")

        rhdr = tk.Frame(right, bg=THEME["panel"])
        rhdr.pack(fill="x", pady=(0, 8))

        self.report_title_lbl = tk.Label(
            rhdr,
            text="ROOT-CAUSE DIAGNOSTIC REPORT",
            bg=THEME["panel"],
            fg=THEME["text"],
            font=("Segoe UI", 10, "bold"),
            anchor="w",
        )
        self.report_title_lbl.pack(side="left", fill="x", expand=True)

        self.btn_copy_report = FlatButton(
            rhdr,
            text="Copy Report",
            command=self._copy_current_report,
            bg=THEME["accent"],
            hover=THEME["accent_hover"],
            font=("Segoe UI", 8, "bold"),
            padx=12,
            pady=4,
        )
        self.btn_copy_report.pack(side="right")

        FlatButton(
            rhdr,
            text="Open Folder",
            command=self._on_open_incidents_folder,
            bg="#263042",
            hover="#334155",
            font=("Segoe UI", 8, "bold"),
            padx=10,
            pady=4,
        ).pack(side="right", padx=(0, 6))

        self.report_text = scrolledtext.ScrolledText(
            right,
            bg=THEME["input_bg"],
            fg=THEME["text"],
            font=("Consolas", 10),
            relief="flat",
            wrap="word",
            padx=12,
            pady=10,
            state="disabled",
        )
        self.report_text.pack(fill="both", expand=True)
        self.report_text.tag_config("heading", foreground=THEME["cyan"], font=("Consolas", 10, "bold"))
        self.report_text.tag_config("verdict", foreground=THEME["warn"], font=("Consolas", 10, "bold"))
        self.report_text.tag_config("divider", foreground=THEME["border"])

    def _build_footer(self) -> None:
        footer_wrap = tk.Frame(self.root, bg=THEME["panel"])
        footer_wrap.pack(fill="x", side="bottom")
        tk.Frame(footer_wrap, bg=THEME["border"], height=1).pack(fill="x")

        footer = tk.Frame(footer_wrap, bg=THEME["panel"], padx=16, pady=6)
        footer.pack(fill="x")

        self.status_bar_lbl = tk.Label(
            footer,
            text="Initializing telemetry engine...",
            bg=THEME["panel"],
            fg=THEME["muted"],
            font=("Segoe UI", 8),
            anchor="w",
        )
        self.status_bar_lbl.pack(side="left", fill="x", expand=True)

        tk.Label(
            footer,
            text="Shortcut: Ctrl+Shift+F12 to mark a freeze anytime",
            bg=THEME["panel"],
            fg=THEME["muted"],
            font=("Segoe UI", 8),
        ).pack(side="right")

    # --- Toast feedback ---
    def _show_toast(self, message: str, bg: str = THEME["purple_bg"], fg: str = "#e9d5ff", ms: int = 3500) -> None:
        if self._toast_after_id is not None:
            try:
                self.root.after_cancel(self._toast_after_id)
            except Exception:
                pass
        self.toast_frame.configure(bg=bg)
        self.toast_lbl.configure(text=message, bg=bg, fg=fg)
        self.toast_frame.pack(fill="x", before=self.content_area)
        self._toast_after_id = self.root.after(ms, self._hide_toast)

    def _hide_toast(self) -> None:
        self._toast_after_id = None
        self.toast_frame.pack_forget()

    # --- UI Update Loop ---
    def _poll_queues(self) -> None:
        # Drain events
        for _ in range(30):
            try:
                entry = self._event_queue.get_nowait()
                self._record_event(entry)
            except queue.Empty:
                break

        # Drain latest sample
        latest = None
        while True:
            try:
                latest = self._sample_queue.get_nowait()
            except queue.Empty:
                break

        if latest is not None:
            self._update_dashboard(latest)

        self.root.after(250, self._poll_queues)

    # --- Event Feed Handling ---
    def _record_event(self, entry: Dict[str, Any]) -> None:
        self._all_events.append(entry)
        lvl = entry.get("level", "INFO")
        if lvl in ("WARNING", "ERROR", "CRITICAL"):
            self._alert_count += 1
            self._tab_buttons["events"].configure(text=f"Events & Alerts ({self._alert_count})")

        if self._event_matches_filter(entry):
            self._append_event_line(entry)

    def _event_matches_filter(self, entry: Dict[str, Any]) -> bool:
        cat = entry.get("category", "")
        lvl = entry.get("level", "INFO")
        if self._event_filter == "ALERTS" and lvl not in ("WARNING", "ERROR", "CRITICAL"):
            return False
        if self._event_filter == "USB" and "USB" not in cat.upper():
            return False
        if self._event_filter == "USER_MARKER" and cat != "USER_MARKER":
            return False

        query = self._event_search_var.get().strip().lower() if self._event_search_var else ""
        if query:
            blob = f"{cat} {lvl} {entry.get('source', '')} {entry.get('message', '')}".lower()
            if query not in blob:
                return False
        return True

    def _append_event_line(self, entry: Dict[str, Any]) -> None:
        ts = str(entry.get("timestamp", ""))[11:19]
        cat = entry.get("category", "SYS")
        lvl = entry.get("level", "INFO")
        src = entry.get("source", "")
        eid = f" ID:{entry['event_id']}" if entry.get("event_id") is not None else ""
        msg = entry.get("message", "")
        line = f"[{ts}] [{lvl:<8}] [{cat}] {src}{eid}: {msg}\n"

        tag = "USER_MARKER" if cat == "USER_MARKER" else lvl
        if tag not in ("CRITICAL", "ERROR", "WARNING", "USER_MARKER", "INFO"):
            tag = "INFO"

        self.feed_text.config(state="normal")
        self.feed_text.insert("end", line, tag)
        line_count = int(self.feed_text.index("end-1c").split(".")[0])
        if line_count > 600:
            self.feed_text.delete("1.0", f"{line_count - 600}.0")
        if not self._feed_paused:
            self.feed_text.see("end")
        self.feed_text.config(state="disabled")

    def _set_event_filter(self, fkey: str) -> None:
        self._event_filter = fkey
        for k, btn in self._filter_buttons.items():
            if k == fkey:
                btn.set_colors(THEME["accent"], THEME["accent_hover"], "#ffffff")
            else:
                btn.set_colors(THEME["card"], THEME["card_hover"], THEME["muted"])
        self._render_filtered_events()

    def _render_filtered_events(self) -> None:
        self.feed_text.config(state="normal")
        self.feed_text.delete("1.0", "end")
        self.feed_text.config(state="disabled")
        for entry in list(self._all_events):
            if self._event_matches_filter(entry):
                self._append_event_line(entry)

    def _toggle_pause_feed(self) -> None:
        self._feed_paused = not self._feed_paused
        if self._feed_paused:
            self.btn_pause_feed.configure(text="Resume Scroll")
            self.btn_pause_feed.set_colors(THEME["warn_bg"], "#45300d", THEME["warn"])
        else:
            self.btn_pause_feed.configure(text="Pause Scroll")
            self.btn_pause_feed.set_colors("#263042", "#334155", "#ffffff")
            self.feed_text.see("end")

    def _clear_event_feed(self) -> None:
        self._all_events.clear()
        self._alert_count = 0
        self._tab_buttons["events"].configure(text="Events & Alerts")
        self.feed_text.config(state="normal")
        self.feed_text.delete("1.0", "end")
        self.feed_text.config(state="disabled")

    # --- Dashboard Metric Updates ---
    def _update_disk_card(self, card: MetricCard, dkey: Optional[str], disks: Dict[str, Any]) -> Tuple[float, str]:
        if not dkey or dkey not in disks:
            card.set_data("Not Detected", "No drive telemetry available", "muted", "N/A", 0.0)
            return 0.0, "muted"
        d = disks[dkey]
        rms = d.get("read_ms") or 0.0
        wms = d.get("write_ms") or 0.0
        lat = max(rms, wms)
        act = d.get("active_pct")
        q = d.get("queue")
        rw = (d.get("read_mbs") or 0.0) + (d.get("write_mbs") or 0.0)

        act_s = f"{act:.0f}% busy" if act is not None else "Activity N/A"
        q_s = f"Queue {q:.1f}" if q is not None else "Queue N/A"

        status = "ok"
        badge = "HEALTHY"
        if lat >= DISK_LATENCY_MS_THRESHOLD or (q is not None and q > DISK_QUEUE_THRESHOLD):
            status = "danger"
            badge = "SLOWDOWN"
        elif lat >= 80 or (q is not None and q >= 2) or (act is not None and act >= 90):
            status = "warn"
            badge = "BUSY"

        bar_ratio = (act / 100.0) if act is not None else min(lat / max(DISK_LATENCY_MS_THRESHOLD, 1.0), 1.0)
        card.set_data(f"{lat:.1f} ms", f"{act_s}  •  {q_s}  •  {rw:.1f} MB/s", status, badge, bar_ratio)
        return lat, status

    def _update_health_banner(self, issues: List[Tuple[str, str]]) -> None:
        """Update the plain-English top banner based on current anomalies."""
        has_danger = any(sev == "danger" for sev, _ in issues)
        has_warn = any(sev == "warn" for sev, _ in issues)

        if has_danger:
            bg, border, fg = THEME["danger_bg"], THEME["danger"], THEME["danger"]
            title = "Performance Bottleneck Detected"
            desc = " • ".join(msg for sev, msg in issues if sev == "danger")
        elif has_warn:
            bg, border, fg = THEME["warn_bg"], THEME["warn"], THEME["warn"]
            title = "Moderate System Load"
            desc = " • ".join(msg for _, msg in issues[:2])
        else:
            bg, border, fg = THEME["ok_bg"], THEME["ok"], THEME["ok"]
            title = "System Running Smoothly"
            desc = "All disks, memory, temperatures, and drivers are operating normally."

        self.health_banner.configure(bg=bg, highlightbackground=border)
        self._hb_left.configure(bg=bg)
        self.health_title_lbl.configure(text=title, bg=bg, fg=fg)
        self.health_desc_lbl.configure(text=desc, bg=bg)

    def _update_dashboard(self, s: Dict[str, Any]) -> None:
        # Pulse indicator toggle
        cur_fg = self._pulse_lbl.cget("fg")
        self._pulse_lbl.config(fg=THEME["ok"] if cur_fg != THEME["ok"] else "#15803d")

        # Update incident count badge on tab if changed
        inc_count = self.engine.incident_count
        if inc_count != self._last_known_incident_count:
            self._last_known_incident_count = inc_count
            total_files = len(list(INCIDENTS_DIR.glob("incident_*.json"))) if INCIDENTS_DIR.exists() else 0
            self._tab_buttons["incidents"].configure(
                text=f"Incident Diagnosis ({total_files})" if total_files else "Incident Diagnosis"
            )
            if self._active_tab == "incidents":
                self._refresh_incidents_list(select_latest=False)

        # Compact footer status
        hk = "Hotkey Ready" if getattr(self.hotkey, "registered", False) else "Hotkey Unavailable"
        self.status_bar_lbl.config(
            text=(
                f"Sensors: {self.engine.pdh.status}   •   USB: {self.usb_watcher.status_message}   •   "
                f"WinLog: {self.evt_watcher.status_message}   •   {hk}   •   "
                f"Samples: {self.engine.csv_row_count:,}   •   Session Incidents: {inc_count}"
            )
        )

        issues: List[Tuple[str, str]] = []

        # Disk cards
        disks = s.get("disks") or {}
        c_lat, c_st = self._update_disk_card(self.card_c, self._c_key, disks)
        d_lat, d_st = self._update_disk_card(self.card_d, self._d_key, disks)
        if c_st == "danger":
            issues.append(("danger", f"{self._c_friendly} is stalling ({c_lat:.0f} ms latency)"))
        elif c_st == "warn":
            issues.append(("warn", f"{self._c_friendly} is under heavy load"))
        if d_st == "danger":
            issues.append(("danger", f"{self._d_friendly} is stalling ({d_lat:.0f} ms latency)"))

        # RAM card
        ram_av = s.get("ram_avail_mb") or 0.0
        ram_tot = s.get("ram_total_mb") or 0.0
        ram_used_ratio = (1.0 - (ram_av / ram_tot)) if ram_tot > 0 else 0.0
        pf = s.get("pagefile_pct")
        pf_s = f"{pf:.0f}%" if pf is not None else "N/A"
        if ram_av < RAM_STARVATION_MB:
            ram_st, ram_badge = "danger", "LOW RAM"
            issues.append(("danger", f"Very low free RAM ({ram_av:,.0f} MB) — close unused apps/tabs"))
        elif ram_av < 1500:
            ram_st, ram_badge = "warn", "TIGHT"
            issues.append(("warn", f"Memory getting low ({ram_av / 1024:.1f} GB free)"))
        else:
            ram_st, ram_badge = "ok", "HEALTHY"
        self.card_ram.set_data(
            f"{ram_av / 1024:.1f} GB" if ram_av >= 1024 else f"{ram_av:,.0f} MB",
            f"of {ram_tot / 1024:.1f} GB total  •  Pagefile {pf_s}",
            ram_st,
            ram_badge,
            ram_used_ratio,
        )

        # CPU / GPU Temp card
        ct = s.get("cpu_temp_c")
        gt = s.get("gpu_temp_c")
        gu = s.get("gpu_util_pct")
        vu = s.get("vram_used_mb")
        vt = s.get("vram_total_mb")
        ct_s = f"{ct:.0f}°C" if ct is not None else "--"
        gt_s = f"{gt:.0f}°C" if gt is not None else "--"
        max_t = max([v for v in (ct, gt) if v is not None], default=0.0)
        if (ct is not None and ct >= 90) or (gt is not None and gt >= 85) or (s.get("gpu_throttle") not in (None, "None")):
            t_st, t_badge = "danger", "HOT"
            issues.append(("danger", f"High temperature ({ct_s} CPU / {gt_s} GPU)"))
        elif (ct is not None and ct >= 80) or (gt is not None and gt >= 78):
            t_st, t_badge = "warn", "WARM"
            issues.append(("warn", f"Warm temperatures ({ct_s} CPU / {gt_s} GPU)"))
        else:
            t_st, t_badge = ("ok", "COOL") if (ct is not None or gt is not None) else ("muted", "N/A")
        vram_s = f"VRAM {vu / 1024:.1f}/{vt / 1024:.1f} GB" if (vu is not None and vt is not None) else "GPU Sensor N/A"
        gu_s = f"GPU {gu:.0f}%  •  " if gu is not None else ""
        self.card_temp.set_data(f"{ct_s} / {gt_s}", f"{gu_s}{vram_s}", t_st, t_badge, max_t / 100.0)

        # Non-Paged Pool card
        pnp = s.get("pool_nonpaged_mb")
        cm = s.get("commit_mb")
        cl = s.get("commit_limit_mb")
        cm_pct = f"{(cm / cl * 100):.0f}%" if (cm is not None and cl and cl > 0) else "N/A"
        if pnp is None:
            pnp_st, pnp_badge, pnp_ratio = "muted", "N/A", 0.0
        elif pnp >= 1500:
            pnp_st, pnp_badge, pnp_ratio = "danger", "LEAK RISK", min(pnp / 2000.0, 1.0)
            issues.append(("danger", f"High Kernel Non-Paged Pool ({pnp:,.0f} MB)"))
        elif pnp >= 900:
            pnp_st, pnp_badge, pnp_ratio = "warn", "ELEVATED", min(pnp / 2000.0, 1.0)
        else:
            pnp_st, pnp_badge, pnp_ratio = "ok", "NORMAL", min(pnp / 2000.0, 1.0)
        self.card_pool.set_data(
            f"{pnp:,.0f} MB" if pnp is not None else "N/A",
            f"Paged: {s.get('pool_paged_mb') or 'N/A'} MB  •  Commit: {cm_pct}",
            pnp_st,
            pnp_badge,
            pnp_ratio,
        )

        # DPC / Interrupt card
        dpc = s.get("dpc_pct")
        intr = s.get("interrupt_pct")
        loop_d = s.get("loop_delta_sec", 1.0)
        peak_lag = max(dpc or 0.0, intr or 0.0)
        if (dpc is not None and dpc >= DPC_SPIKE_PCT) or (intr is not None and intr >= DPC_SPIKE_PCT):
            dpc_st, dpc_badge = "danger", "LAG SPIKE"
            issues.append(("danger", f"High driver DPC/Interrupt lag ({peak_lag:.1f}%)"))
        elif (dpc is not None and dpc >= 6.0) or (intr is not None and intr >= 6.0):
            dpc_st, dpc_badge = "warn", "ELEVATED"
        else:
            dpc_st, dpc_badge = ("ok", "SMOOTH") if dpc is not None else ("muted", "N/A")
        self.card_dpc.set_data(
            f"{dpc:.1f}%" if dpc is not None else "N/A",
            f"Interrupts: {f'{intr:.1f}%' if intr is not None else 'N/A'}  •  Tick: {loop_d:.2f}s",
            dpc_st,
            dpc_badge,
            min(peak_lag / 25.0, 1.0),
        )

        # USB Drops card
        drops = s.get("usb_drop_count", 0)
        if drops > 0:
            self.card_usb.set_data(str(drops), f"{drops} disconnect(s) logged this session", "danger", "DROPS")
            issues.append(("warn", f"{drops} USB disconnect(s) detected"))
        else:
            self.card_usb.set_data("0", "All USB devices stable", "ok", "STABLE")

        # CPU & GPU Status card
        cpu_pct = s.get("cpu_pct") or 0.0
        freq = s.get("cpu_freq_mhz")
        throt = s.get("gpu_throttle") or "None"
        cpu_st = "danger" if cpu_pct >= 95 else ("warn" if cpu_pct >= 80 else "ok")
        cpu_badge = "MAXED" if cpu_pct >= 95 else ("BUSY" if cpu_pct >= 80 else "NORMAL")
        freq_s = f"{freq / 1000:.2f} GHz" if freq else "Clock N/A"
        throt_s = "No throttle" if throt == "None" else f"Throttle: {throt}"
        self.card_sys.set_data(f"{cpu_pct:.0f}% CPU", f"{freq_s}  •  {throt_s}", cpu_st, cpu_badge, cpu_pct / 100.0)

        # Update top plain-English health banner
        self._update_health_banner(issues)

        # Update visual Top Resource Consumers
        tp = s.get("top_procs") or {}
        disk_procs = tp.get("disk", [])
        max_d = max((p["mbs"] for p in disk_procs), default=1.0) or 1.0
        for i, row in enumerate(self._disk_rows):
            if i < len(disk_procs):
                p = disk_procs[i]
                row.update_row(p["name"], f"{p['mbs']:.1f} MB/s", p["mbs"] / max(max_d, 10.0), True)
            else:
                row.update_row("Idle" if i == 0 else "—", "", 0.0, False)

        cpu_procs = tp.get("cpu", [])
        for i, row in enumerate(self._cpu_rows):
            if i < len(cpu_procs):
                p = cpu_procs[i]
                row.update_row(p["name"], f"{p['pct']:.1f}%", p["pct"] / 100.0, True)
            else:
                row.update_row("Idle" if i == 0 else "—", "", 0.0, False)

        ram_procs = tp.get("ram", [])
        ram_scale = max(ram_tot, 4096.0)
        for i, row in enumerate(self._ram_rows):
            if i < len(ram_procs):
                p = ram_procs[i]
                val_s = f"{p['mb'] / 1024:.2f} GB" if p["mb"] >= 1024 else f"{p['mb']:.0f} MB"
                row.update_row(p["name"], val_s, p["mb"] / (ram_scale * 0.5), True)
            else:
                row.update_row("—", "", 0.0, False)

        # Update rolling charts
        self._hist_c_lat.append(c_lat)
        self._hist_d_lat.append(d_lat)
        self._hist_cpu.append(cpu_pct)
        self._hist_dpc.append(dpc or 0.0)
        self._hist_ram_gb.append(ram_av / 1024.0)
        self._hist_gpu_temp.append(gt or 0.0)

        self.line_c_lat.set_ydata(list(self._hist_c_lat))
        self.line_d_lat.set_ydata(list(self._hist_d_lat))
        max_lat = max(max(self._hist_c_lat), max(self._hist_d_lat), 20.0)
        self.ax_disk.set_ylim(0, max_lat * 1.2)

        self.line_cpu.set_ydata(list(self._hist_cpu))
        self.line_dpc.set_ydata(list(self._hist_dpc))

        self.line_ram.set_ydata(list(self._hist_ram_gb))
        self.line_gpu_t.set_ydata(list(self._hist_gpu_temp))
        ram_max_gb = max((ram_tot / 1024.0), 4.0)
        self.ax_mem.set_ylim(0, ram_max_gb)

        if self._active_tab == "monitor":
            self.canvas.draw_idle()

    # --- Incident Browser & Diagnosis ---
    def _refresh_incidents_list(self, select_latest: bool = False) -> None:
        self.incident_listbox.delete(0, "end")
        if INCIDENTS_DIR.exists():
            self._incident_files = sorted(
                INCIDENTS_DIR.glob("incident_*.json"),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
        else:
            self._incident_files = []

        self._tab_buttons["incidents"].configure(
            text=f"Incident Diagnosis ({len(self._incident_files)})" if self._incident_files else "Incident Diagnosis"
        )

        if not self._incident_files:
            self.incident_listbox.insert("end", "  No incidents recorded yet")
            self._display_report(
                "No incident snapshots have been recorded yet.\n\n"
                "An incident snapshot is automatically saved whenever a slowdown, low-RAM event, "
                "disk stall, or USB disconnect occurs — or whenever you click 'Mark Freeze Now' (Ctrl+Shift+F12).",
                "NO INCIDENTS YET",
            )
            return

        for idx, p in enumerate(self._incident_files):
            title, when, _col = _parse_incident_filename(p)
            self.incident_listbox.insert("end", f"  {title}   ({when})")
            if p == self._selected_incident_path:
                self.incident_listbox.selection_set(idx)

        if select_latest or self._selected_incident_path not in self._incident_files:
            self.incident_listbox.selection_clear(0, "end")
            self.incident_listbox.selection_set(0)
            self._load_incident_report(self._incident_files[0])

    def _on_incident_selected(self, _event=None) -> None:
        sel = self.incident_listbox.curselection()
        if not sel or not self._incident_files:
            return
        idx = sel[0]
        if 0 <= idx < len(self._incident_files):
            self._load_incident_report(self._incident_files[idx])

    def _load_incident_report(self, path: Path) -> None:
        self._selected_incident_path = path
        title, when, _col = _parse_incident_filename(path)
        report = analyze_incident(path)
        self._display_report(report, f"{title.upper()}  •  {when}")

    def _display_report(self, report: str, header_title: str) -> None:
        self._current_report_text = report
        self.report_title_lbl.config(text=header_title)
        self.report_text.config(state="normal")
        self.report_text.delete("1.0", "end")

        for line in report.splitlines(keepends=True):
            stripped = line.strip()
            if stripped.startswith("===") or stripped.startswith("---"):
                self.report_text.insert("end", line, "divider")
            elif stripped.startswith("LIKELY ROOT CAUSE") or stripped.startswith("PRIMARY VERDICT") or stripped.startswith("1."):
                self.report_text.insert("end", line, "verdict")
            elif stripped.isupper() and len(stripped) > 4 and not stripped.startswith("["):
                self.report_text.insert("end", line, "heading")
            else:
                self.report_text.insert("end", line)

        self.report_text.config(state="disabled")

    def _open_latest_diagnosis_tab(self) -> None:
        self._switch_tab("incidents")
        self._refresh_incidents_list(select_latest=True)

    def _copy_current_report(self) -> None:
        if not self._current_report_text:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(self._current_report_text)
        self.btn_copy_report.flash_text("Copied ✓", 1500)

    # --- Button Actions ---
    def _on_mark_freeze(self) -> None:
        self.engine.mark_user_freeze(source="UI_BUTTON")
        self.btn_mark.flash_text("✓  Freeze Marked!", 1800)
        self._show_toast(
            "Freeze marker recorded! Capturing 30s before + 10s after telemetry — check 'Incident Diagnosis' in ~10 seconds.",
            bg=THEME["purple_bg"],
            fg="#e9d5ff",
            ms=4500,
        )

    def _on_reset_monitor(self) -> None:
        """Clear all live app state (charts, cards, counters, event feed) without touching saved .json files."""
        # Drain queued samples/events from the previous session
        while True:
            try:
                self._sample_queue.get_nowait()
            except queue.Empty:
                break
        while True:
            try:
                self._event_queue.get_nowait()
            except queue.Empty:
                break

        # Clear live event feed UI
        self._clear_event_feed()
        if self._event_search_var is not None:
            self._event_search_var.set("")
        self._set_event_filter("ALL")

        # Reset engine in-memory session (saved .json files untouched)
        if hasattr(self.engine, "reset_session"):
            self.engine.reset_session()
        self._last_known_incident_count = -1

        # Reset rolling chart histories
        for hist in (
            self._hist_c_lat,
            self._hist_d_lat,
            self._hist_cpu,
            self._hist_dpc,
            self._hist_ram_gb,
            self._hist_gpu_temp,
        ):
            hist.clear()
            hist.extend([0.0] * self._hist_len)

        self.line_c_lat.set_ydata(list(self._hist_c_lat))
        self.line_d_lat.set_ydata(list(self._hist_d_lat))
        self.ax_disk.set_ylim(0, 24.0)
        self.line_cpu.set_ydata(list(self._hist_cpu))
        self.line_dpc.set_ydata(list(self._hist_dpc))
        self.line_ram.set_ydata(list(self._hist_ram_gb))
        self.line_gpu_t.set_ydata(list(self._hist_gpu_temp))
        self.canvas.draw_idle()

        # Reset KPI cards & process bars
        for card in (
            self.card_c,
            self.card_d,
            self.card_ram,
            self.card_temp,
            self.card_pool,
            self.card_dpc,
            self.card_usb,
            self.card_sys,
        ):
            card.set_data("--", "Waiting for fresh telemetry...", "muted", "RESET", 0.0)

        for group in (self._disk_rows, self._cpu_rows, self._ram_rows):
            for i, row in enumerate(group):
                row.update_row("Idle" if i == 0 else "—", "", 0.0, False)

        # Reset health banner
        self.health_banner.configure(bg=THEME["ok_bg"], highlightbackground=THEME["ok"])
        self._hb_left.configure(bg=THEME["ok_bg"])
        self.health_title_lbl.configure(
            text="Monitoring Restarted",
            bg=THEME["ok_bg"],
            fg=THEME["ok"],
        )
        self.health_desc_lbl.configure(
            text="Live charts, counters, and event feed cleared. Collecting fresh telemetry now...",
            bg=THEME["ok_bg"],
        )

        self._switch_tab("monitor")
        self.btn_reset.flash_text("✓  Reset Done!", 1600)
        self._show_toast(
            "Session cleared! Fresh monitoring started (saved incident .json files are preserved).",
            bg=THEME["ok_bg"],
            fg="#86efac",
            ms=4000,
        )

    def _on_open_logs(self) -> None:
        try:
            os.startfile(str(LOGS_DIR))
        except Exception:
            pass

    def _on_open_incidents_folder(self) -> None:
        try:
            os.startfile(str(INCIDENTS_DIR))
        except Exception:
            pass

    def _on_close(self) -> None:
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()
