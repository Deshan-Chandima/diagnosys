"""Configuration, paths, thresholds, and shared helpers for SystemFreezeMonitor."""

import ctypes
import os
from pathlib import Path

APP_NAME = "System Freeze & Hardware Diagnostic Monitor"
APP_VERSION = "1.0.0"

# Base directories
BASE_DIR = Path(r"C:\SystemFreezeMonitor")
LOGS_DIR = BASE_DIR / "logs"
INCIDENTS_DIR = LOGS_DIR / "incidents"
TELEMETRY_CSV = LOGS_DIR / "telemetry.csv"
EVENTS_LOG = LOGS_DIR / "events.log"

# Sampling & retention
SAMPLE_INTERVAL_SEC = 2.0
PROC_SCAN_INTERVAL_SEC = 3.0   # Minimum seconds between psutil.process_iter scans
CSV_FLUSH_INTERVAL_SEC = 5.0   # Batch-flush CSV rows to reduce disk writes
SENSOR_POLL_INTERVAL_SEC = 3.0 # Poll nvidia-smi / WMI thermal sensors every 3s
MAX_CSV_ROWS = 20000
CSV_ROTATE_CHECK_EVERY = 300  # Check row count every 300 ticks to minimize disk I/O

# Incident snapshot window (seconds before and after trigger)
INCIDENT_PRE_SEC = 30
INCIDENT_POST_SEC = 10
INCIDENT_COOLDOWN_SEC = 60.0  # Cooldown between automatic incident dumps (manual marks bypass)
RING_BUFFER_SEC = 60  # Keep 60 samples in memory

# Auto-freeze / anomaly detection thresholds
LOOP_STALL_SEC = 4.0          # Telemetry loop delayed > 4.0s (2x sample interval)
DISK_QUEUE_THRESHOLD = 5.0    # Current Disk Queue Length > 5
DISK_LATENCY_MS_THRESHOLD = 500.0  # Avg. Disk sec/Read or Write > 500 ms
RAM_STARVATION_MB = 400.0     # Available RAM < 400 MB
DPC_SPIKE_PCT = 15.0          # % DPC Time or % Interrupt Time > 15%

# Priority Windows Event Log sources to watch closely
PRIORITY_EVENT_SOURCES = {
    "stornvme",
    "iastorvd",
    "iastorac",
    "iastora",
    "disk",
    "nvlddmkm",
    "amdkmdag",
    "display",
    "dxgkrnl",
    "whea-logger",
    "kernel-power",
    "usbxhci",
    "usbhub3",
    "usbaudio",
    "volmgr",
    "ntfs",
    "bugcheck",
    "kernel-pnp",
    "pci",
    "acpi",
}

# Windows Event Log channels to tail
EVENT_LOG_CHANNELS = ("System", "Application")

# UI Theme Palette (Dark Mode)
COLORS = {
    "bg": "#0f1117",
    "panel": "#171b24",
    "card": "#1d2230",
    "card_border": "#2a3142",
    "text": "#e6edf3",
    "text_muted": "#8b949e",
    "accent": "#3b82f6",
    "ok": "#22c55e",
    "warn": "#f59e0b",
    "danger": "#ef4444",
    "purple": "#a855f7",
    "cyan": "#06b6d4",
}


def ensure_directories() -> None:
    """Create logs and incidents directories if they do not exist."""
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    INCIDENTS_DIR.mkdir(parents=True, exist_ok=True)


def is_admin() -> bool:
    """Return True if the current process is running with Administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False
