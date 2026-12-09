"""Low-overhead 1-second background telemetry engine, PDH/GPU/Thermal collectors,
rolling CSV logger (20,000-row cap), anomaly detector, and -30s/+10s incident snapshots.
"""

from collections import deque
import csv
import ctypes
from datetime import datetime
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import threading
import time
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

import psutil

from config import (
    CSV_FLUSH_INTERVAL_SEC,
    CSV_ROTATE_CHECK_EVERY,
    DISK_LATENCY_MS_THRESHOLD,
    DISK_QUEUE_THRESHOLD,
    DPC_SPIKE_PCT,
    INCIDENT_COOLDOWN_SEC,
    INCIDENT_POST_SEC,
    INCIDENT_PRE_SEC,
    INCIDENTS_DIR,
    LOOP_STALL_SEC,
    MAX_CSV_ROWS,
    PROC_SCAN_INTERVAL_SEC,
    RAM_STARVATION_MB,
    RING_BUFFER_SEC,
    SAMPLE_INTERVAL_SEC,
    SENSOR_POLL_INTERVAL_SEC,
    TELEMETRY_CSV,
    ensure_directories,
)
from watchers import EventBus


# ---------------------------------------------------------------------------
# Win32 GetPerformanceInfo fallback (works even if pywin32 is not installed)
# ---------------------------------------------------------------------------
class _PERFORMANCE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_ulong),
        ("CommitTotal", ctypes.c_size_t),
        ("CommitLimit", ctypes.c_size_t),
        ("CommitPeak", ctypes.c_size_t),
        ("PhysicalTotal", ctypes.c_size_t),
        ("PhysicalAvailable", ctypes.c_size_t),
        ("SystemCache", ctypes.c_size_t),
        ("KernelTotal", ctypes.c_size_t),
        ("KernelPaged", ctypes.c_size_t),
        ("KernelNonpaged", ctypes.c_size_t),
        ("PageSize", ctypes.c_size_t),
        ("HandleCount", ctypes.c_ulong),
        ("ProcessCount", ctypes.c_ulong),
        ("ThreadCount", ctypes.c_ulong),
    ]


def _get_win32_perf_info_mb() -> Dict[str, Optional[float]]:
    """Fallback kernel memory/pool reader using Win32 psapi.GetPerformanceInfo."""
    try:
        pi = _PERFORMANCE_INFORMATION()
        pi.cb = ctypes.sizeof(pi)
        if ctypes.windll.psapi.GetPerformanceInfo(ctypes.byref(pi), pi.cb):
            ps = pi.PageSize
            mb = 1024.0 * 1024.0
            return {
                "commit_mb": round((pi.CommitTotal * ps) / mb, 1),
                "commit_limit_mb": round((pi.CommitLimit * ps) / mb, 1),
                "pool_nonpaged_mb": round((pi.KernelNonpaged * ps) / mb, 1),
                "pool_paged_mb": round((pi.KernelPaged * ps) / mb, 1),
            }
    except Exception:
        pass
    return {
        "commit_mb": None,
        "commit_limit_mb": None,
        "pool_nonpaged_mb": None,
        "pool_paged_mb": None,
    }


def _sanitize_disk_key(instance_name: str) -> str:
    """Turn PDH PhysicalDisk instance like '0 C:' or '1 D:' into a clean key like 'disk0_C'."""
    m = re.match(r"^\s*(\d+)\s+([A-Za-z]):", instance_name)
    if m:
        return f"disk{m.group(1)}_{m.group(2).upper()}"
    cleaned = re.sub(r"[^A-Za-z0-9]+", "_", instance_name.strip()).strip("_")
    return f"disk_{cleaned}" if cleaned else "disk_unknown"


# ---------------------------------------------------------------------------
# Windows PDH Collector (Storage, Pagefile, Kernel Pools, DPC/Interrupt)
# ---------------------------------------------------------------------------
class PDHCollector:
    """Collects Windows Performance Data Helper counters with minimal overhead."""

    def __init__(self) -> None:
        self.available = False
        self.status = "Fallback (psutil/Win32)"
        self._pdh = None
        self._query = None
        self._counters: Dict[str, Any] = {}
        self.disk_instances: List[Tuple[str, str]] = []  # (key, pdh_instance)
        self._prev_disk_io: Dict[str, Any] = {}
        self._prev_disk_ts: float = time.perf_counter()
        self._init_pdh()

    def _add_counter(self, key: str, path: str) -> bool:
        if not self._pdh or not self._query:
            return False
        try:
            try:
                handle = self._pdh.AddEnglishCounter(self._query, path)
            except Exception:
                handle = self._pdh.AddCounter(self._query, path)
            self._counters[key] = handle
            return True
        except Exception:
            return False

    def _init_pdh(self) -> None:
        try:
            import win32pdh

            self._pdh = win32pdh
            self._query = win32pdh.OpenQuery()

            # Enumerate physical disks (e.g., '0 C:', '1 D:')
            try:
                _, instances = win32pdh.EnumObjectItems(
                    None, None, "PhysicalDisk", win32pdh.PERF_DETAIL_WIZARD
                )
            except Exception:
                instances = []

            seen = set()
            for inst in sorted(instances):
                if inst == "_Total" or inst in seen:
                    continue
                seen.add(inst)
                dkey = _sanitize_disk_key(inst)
                self.disk_instances.append((dkey, inst))
                self._add_counter(f"{dkey}_active_pct", f"\\PhysicalDisk({inst})\\% Disk Time")
                self._add_counter(f"{dkey}_queue", f"\\PhysicalDisk({inst})\\Current Disk Queue Length")
                self._add_counter(f"{dkey}_read_sec", f"\\PhysicalDisk({inst})\\Avg. Disk sec/Read")
                self._add_counter(f"{dkey}_write_sec", f"\\PhysicalDisk({inst})\\Avg. Disk sec/Write")
                self._add_counter(f"{dkey}_read_bps", f"\\PhysicalDisk({inst})\\Disk Read Bytes/sec")
                self._add_counter(f"{dkey}_write_bps", f"\\PhysicalDisk({inst})\\Disk Write Bytes/sec")

            # Pagefile
            self._add_counter("pagefile_pct", r"\Paging File(_Total)\% Usage")

            # Memory & Kernel Pools
            self._add_counter("commit_bytes", r"\Memory\Committed Bytes")
            self._add_counter("commit_limit_bytes", r"\Memory\Commit Limit")
            self._add_counter("pool_nonpaged_bytes", r"\Memory\Pool Nonpaged Bytes")
            self._add_counter("pool_paged_bytes", r"\Memory\Pool Paged Bytes")

            # CPU DPC & Interrupt Time
            self._add_counter("dpc_pct", r"\Processor(_Total)\% DPC Time")
            self._add_counter("interrupt_pct", r"\Processor(_Total)\% Interrupt Time")

            # Prime rate counters
            win32pdh.CollectQueryData(self._query)
            self.available = True
            self.status = f"Active (PDH, {len(self.disk_instances)} disks)"
        except Exception as exc:
            self.available = False
            self.status = f"Fallback (no win32pdh: {exc.__class__.__name__})"
            self._init_fallback_disks()

    def _init_fallback_disks(self) -> None:
        """If PDH is unavailable, enumerate disks via psutil."""
        try:
            io = psutil.disk_io_counters(perdisk=True) or {}
            self._prev_disk_io = io
            self._prev_disk_ts = time.perf_counter()
            for name in sorted(io.keys()):
                dkey = _sanitize_disk_key(name)
                self.disk_instances.append((dkey, name))
        except Exception:
            pass

    def _read_val(self, key: str) -> Optional[float]:
        handle = self._counters.get(key)
        if handle is None or not self._pdh:
            return None
        try:
            _, val = self._pdh.GetFormattedCounterValue(handle, self._pdh.PDH_FMT_DOUBLE)
            return float(val)
        except Exception:
            return None

    def collect(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "disks": {},
            "pagefile_pct": None,
            "commit_mb": None,
            "commit_limit_mb": None,
            "pool_nonpaged_mb": None,
            "pool_paged_mb": None,
            "dpc_pct": None,
            "interrupt_pct": None,
        }

        if self.available and self._pdh and self._query:
            try:
                self._pdh.CollectQueryData(self._query)
            except Exception:
                pass

            mb = 1024.0 * 1024.0
            for dkey, inst in self.disk_instances:
                active = self._read_val(f"{dkey}_active_pct")
                queue = self._read_val(f"{dkey}_queue")
                r_sec = self._read_val(f"{dkey}_read_sec")
                w_sec = self._read_val(f"{dkey}_write_sec")
                r_bps = self._read_val(f"{dkey}_read_bps")
                w_bps = self._read_val(f"{dkey}_write_bps")

                out["disks"][dkey] = {
                    "label": inst,
                    "active_pct": round(min(max(active, 0.0), 100.0), 1) if active is not None else None,
                    "queue": round(max(queue, 0.0), 2) if queue is not None else None,
                    "read_ms": round(max(r_sec, 0.0) * 1000.0, 2) if r_sec is not None else None,
                    "write_ms": round(max(w_sec, 0.0) * 1000.0, 2) if w_sec is not None else None,
                    "read_mbs": round(max(r_bps, 0.0) / mb, 2) if r_bps is not None else None,
                    "write_mbs": round(max(w_bps, 0.0) / mb, 2) if w_bps is not None else None,
                }

            pf = self._read_val("pagefile_pct")
            out["pagefile_pct"] = round(pf, 1) if pf is not None else None

            cb = self._read_val("commit_bytes")
            cl = self._read_val("commit_limit_bytes")
            pnp = self._read_val("pool_nonpaged_bytes")
            pp = self._read_val("pool_paged_bytes")
            out["commit_mb"] = round(cb / mb, 1) if cb is not None else None
            out["commit_limit_mb"] = round(cl / mb, 1) if cl is not None else None
            out["pool_nonpaged_mb"] = round(pnp / mb, 1) if pnp is not None else None
            out["pool_paged_mb"] = round(pp / mb, 1) if pp is not None else None

            dpc = self._read_val("dpc_pct")
            intr = self._read_val("interrupt_pct")
            out["dpc_pct"] = round(max(dpc, 0.0), 2) if dpc is not None else None
            out["interrupt_pct"] = round(max(intr, 0.0), 2) if intr is not None else None
        else:
            # Fallback using psutil + Win32 GetPerformanceInfo
            now = time.perf_counter()
            dt = max(now - self._prev_disk_ts, 0.1)
            cur_io = psutil.disk_io_counters(perdisk=True) or {}
            mb = 1024.0 * 1024.0
            for dkey, inst in self.disk_instances:
                c = cur_io.get(inst)
                p = self._prev_disk_io.get(inst)
                if c and p:
                    dr_b = max(c.read_bytes - p.read_bytes, 0)
                    dw_b = max(c.write_bytes - p.write_bytes, 0)
                    dr_cnt = max(c.read_count - p.read_count, 0)
                    dw_cnt = max(c.write_count - p.write_count, 0)
                    dr_t = max(c.read_time - p.read_time, 0)
                    dw_t = max(c.write_time - p.write_time, 0)
                    out["disks"][dkey] = {
                        "label": inst,
                        "active_pct": None,
                        "queue": None,
                        "read_ms": round(dr_t / dr_cnt, 2) if dr_cnt > 0 else 0.0,
                        "write_ms": round(dw_t / dw_cnt, 2) if dw_cnt > 0 else 0.0,
                        "read_mbs": round((dr_b / dt) / mb, 2),
                        "write_mbs": round((dw_b / dt) / mb, 2),
                    }
            self._prev_disk_io = cur_io
            self._prev_disk_ts = now

            try:
                out["pagefile_pct"] = round(psutil.swap_memory().percent, 1)
            except Exception:
                pass

            perf = _get_win32_perf_info_mb()
            out.update(perf)

        # Ensure kernel pools / commit are filled via Win32 fallback if PDH missed them
        if out["pool_nonpaged_mb"] is None or out["commit_mb"] is None:
            perf = _get_win32_perf_info_mb()
            for k, v in perf.items():
                if out.get(k) is None and v is not None:
                    out[k] = v

        return out

    def close(self) -> None:
        if self._pdh and self._query:
            try:
                self._pdh.CloseQuery(self._query)
            except Exception:
                pass
            self._query = None


# ---------------------------------------------------------------------------
# Async GPU & Thermal Sensor Poller (never blocks the 1-second telemetry loop)
# ---------------------------------------------------------------------------
_NVIDIA_THROTTLE_BITS = {
    0x0000000000000004: "SW_Power_Cap",
    0x0000000000000008: "HW_Slowdown",
    0x0000000000000010: "Sync_Boost",
    0x0000000000000020: "SW_Thermal_Slowdown",
    0x0000000000000040: "HW_Thermal_Slowdown",
    0x0000000000000080: "HW_Power_Brake",
}


def _decode_nvidia_throttle(hex_str: str) -> str:
    s = hex_str.strip()
    if not s or s.lower() in ("n/a", "[not supported]", "0x0000000000000000", "0x0"):
        return "None"
    try:
        mask = int(s, 16)
    except ValueError:
        return s
    flags = [name for bit, name in _NVIDIA_THROTTLE_BITS.items() if mask & bit]
    return ",".join(flags) if flags else "None"


class HardwareSensorPoller:
    """Background poller for NVIDIA GPU (nvidia-smi) and CPU temp (WMI / LibreHardwareMonitor)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._nvidia_available: Optional[bool] = None
        self._nvidia_query_field = "clocks_throttle_reasons.active"
        self._data: Dict[str, Any] = {
            "cpu_temp_c": None,
            "gpu_temp_c": None,
            "gpu_util_pct": None,
            "vram_used_mb": None,
            "vram_total_mb": None,
            "gpu_throttle": "None",
            "gpu_smi_timeout": False,
        }

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run, name="HardwareSensorPoller", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()

    def get_snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._data)

    def _poll_nvidia(self) -> Dict[str, Any]:
        if self._nvidia_available is False:
            return {}

        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        cmd = [
            "nvidia-smi",
            f"--query-gpu=temperature.gpu,utilization.gpu,memory.used,memory.total,{self._nvidia_query_field}",
            "--format=csv,noheader,nounits",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=2.0,
                creationflags=creation_flags,
            )
            if proc.returncode != 0:
                # Newer NVIDIA drivers renamed clocks_throttle_reasons -> clocks_event_reasons
                if (
                    self._nvidia_query_field == "clocks_throttle_reasons.active"
                    and "not a valid field" in (proc.stderr + proc.stdout).lower()
                ):
                    self._nvidia_query_field = "clocks_event_reasons.active"
                    return self._poll_nvidia()
                return {"gpu_smi_timeout": False}

            line = proc.stdout.strip().splitlines()[0]
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 4:
                self._nvidia_available = True
                def _flt(val: str) -> Optional[float]:
                    try:
                        return round(float(val), 1)
                    except Exception:
                        return None
                throttle = _decode_nvidia_throttle(parts[4]) if len(parts) >= 5 else "None"
                return {
                    "gpu_temp_c": _flt(parts[0]),
                    "gpu_util_pct": _flt(parts[1]),
                    "vram_used_mb": _flt(parts[2]),
                    "vram_total_mb": _flt(parts[3]),
                    "gpu_throttle": throttle,
                    "gpu_smi_timeout": False,
                }
        except FileNotFoundError:
            self._nvidia_available = False
        except subprocess.TimeoutExpired:
            return {"gpu_smi_timeout": True, "gpu_throttle": "SMI_TIMEOUT"}
        except Exception:
            pass
        return {}

    def _init_wmi_temp_source(self):
        """Try LibreHardwareMonitor -> OpenHardwareMonitor -> ACPI ThermalZone via WMI."""
        try:
            import win32com.client
        except ImportError:
            return None, None

        for ns in (r"winmgmts:\\.\root\LibreHardwareMonitor", r"winmgmts:\\.\root\OpenHardwareMonitor"):
            try:
                svc = win32com.client.GetObject(ns)
                sensors = svc.ExecQuery("SELECT Name, Value, SensorType FROM Sensor WHERE SensorType='Temperature'")
                for _ in sensors:
                    return ("lhm", svc)
            except Exception:
                continue

        try:
            svc = win32com.client.GetObject(r"winmgmts:\\.\root\WMI")
            zones = svc.ExecQuery("SELECT CurrentTemperature FROM MSAcpi_ThermalZoneTemperature")
            for _ in zones:
                return ("acpi", svc)
        except Exception:
            pass

        return None, None

    def _read_cpu_temp(self, mode: Optional[str], svc: Any) -> Optional[float]:
        if not mode or svc is None:
            return None
        try:
            if mode == "lhm":
                sensors = svc.ExecQuery(
                    "SELECT Name, Value FROM Sensor WHERE SensorType='Temperature'"
                )
                fallback_val = None
                for s in sensors:
                    name = str(getattr(s, "Name", "") or "").lower()
                    val = getattr(s, "Value", None)
                    if val is None:
                        continue
                    fval = float(val)
                    if any(k in name for k in ("cpu package", "tctl", "tdie", "package")):
                        return round(fval, 1)
                    if "cpu" in name or "core" in name:
                        fallback_val = round(fval, 1)
                return fallback_val
            elif mode == "acpi":
                zones = svc.ExecQuery(
                    "SELECT CurrentTemperature FROM MSAcpi_ThermalZoneTemperature"
                )
                temps = []
                for z in zones:
                    raw = getattr(z, "CurrentTemperature", None)
                    if raw is not None:
                        c = (float(raw) / 10.0) - 273.15
                        if 5.0 < c < 125.0:
                            temps.append(c)
                if temps:
                    return round(max(temps), 1)
        except Exception:
            pass
        return None

    def _run(self) -> None:
        com_init = False
        try:
            import pythoncom
            pythoncom.CoInitialize()
            com_init = True
        except Exception:
            pass

        temp_mode, temp_svc = self._init_wmi_temp_source()

        try:
            while not self._stop_event.is_set():
                t0 = time.perf_counter()
                updates: Dict[str, Any] = {}
                gpu_res = self._poll_nvidia()
                if gpu_res:
                    updates.update(gpu_res)

                cpu_t = self._read_cpu_temp(temp_mode, temp_svc)
                if cpu_t is not None:
                    updates["cpu_temp_c"] = cpu_t

                if updates:
                    with self._lock:
                        self._data.update(updates)

                elapsed = time.perf_counter() - t0
                wait_s = max(0.5, SENSOR_POLL_INTERVAL_SEC - elapsed)
                self._stop_event.wait(wait_s)
        finally:
            if com_init:
                try:
                    import pythoncom
                    pythoncom.CoUninitialize()
                except Exception:
                    pass


# ---------------------------------------------------------------------------
# Main 1-Second Telemetry Engine & Incident Snapshot Recorder
# ---------------------------------------------------------------------------
class TelemetryEngine:
    """1.0s background telemetry loop, rolling CSV writer, and -30s/+10s incident recorder."""

    def __init__(self, event_bus: EventBus):
        ensure_directories()
        self.event_bus = event_bus
        self.pdh = PDHCollector()
        self.sensors = HardwareSensorPoller()

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

        self.ring_buffer: Deque[Dict[str, Any]] = deque(maxlen=RING_BUFFER_SEC)
        self.latest_sample: Optional[Dict[str, Any]] = None
        self.sample_count = 0
        self.csv_row_count = self._count_existing_csv_rows()
        self.usb_drop_count = 0
        self.incident_count = 0
        self.last_incident_path: Optional[Path] = self._find_latest_incident()

        # Pending flags set asynchronously by USB watcher or Hotkey/UI button
        self._pending_usb_drop = False
        self._pending_usb_details: List[str] = []
        self._pending_user_marker = False

        # Active post-incident capture window (to collect +10s after trigger)
        self._active_capture: Optional[Dict[str, Any]] = None
        self._last_auto_incident_epoch: float = 0.0

        # Per-process previous disk I/O counters for delta MB/s calculation (throttled to PROC_SCAN_INTERVAL_SEC)
        self._prev_proc_io: Dict[int, Tuple[int, int]] = {}
        self._prev_proc_ts: float = time.perf_counter()
        self._last_proc_scan_ts: float = 0.0
        self._cached_top_procs: Tuple[str, str, str, Dict[str, List[Dict[str, Any]]]] = (
            "Idle",
            "Idle",
            "N/A",
            {"disk": [], "cpu": [], "ram": []},
        )
        self._cpu_count = psutil.cpu_count(logical=True) or 1

        # Buffered CSV rows flushed periodically to reduce disk I/O
        self._csv_buffer: List[List[Any]] = []
        self._last_csv_flush_ts: float = time.perf_counter()

        self._callbacks: List[Callable[[Dict[str, Any]], None]] = []
        self._csv_columns = self._build_csv_columns()
        self._prepare_csv()

    def subscribe(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        with self._lock:
            self._callbacks.append(callback)

    def _build_csv_columns(self) -> List[str]:
        cols = [
            "timestamp",
            "epoch",
            "loop_delta_sec",
            "anomaly_flags",
            "cpu_pct",
            "cpu_freq_mhz",
            "dpc_pct",
            "interrupt_pct",
            "cpu_temp_c",
            "gpu_temp_c",
            "gpu_util_pct",
            "vram_used_mb",
            "vram_total_mb",
            "gpu_throttle",
            "ram_total_mb",
            "ram_avail_mb",
            "commit_mb",
            "commit_limit_mb",
            "pool_nonpaged_mb",
            "pool_paged_mb",
            "pagefile_pct",
            "usb_drop_count",
        ]
        for dkey, _ in self.pdh.disk_instances:
            cols.extend([
                f"{dkey}_active_pct",
                f"{dkey}_queue",
                f"{dkey}_read_ms",
                f"{dkey}_write_ms",
                f"{dkey}_read_mbs",
                f"{dkey}_write_mbs",
            ])
        cols.extend(["top3_disk_procs", "top3_cpu_procs", "top3_ram_procs"])
        return cols

    def _count_existing_csv_rows(self) -> int:
        if not TELEMETRY_CSV.exists():
            return 0
        try:
            with open(TELEMETRY_CSV, "r", encoding="utf-8", errors="replace") as f:
                return max(sum(1 for _ in f) - 1, 0)
        except Exception:
            return 0

    def _find_latest_incident(self) -> Optional[Path]:
        if not INCIDENTS_DIR.exists():
            return None
        files = sorted(INCIDENTS_DIR.glob("incident_*.json"), key=lambda p: p.stat().st_mtime)
        return files[-1] if files else None

    def _prepare_csv(self) -> None:
        if TELEMETRY_CSV.exists() and TELEMETRY_CSV.stat().st_size > 0:
            try:
                with open(TELEMETRY_CSV, "r", encoding="utf-8", errors="replace") as f:
                    header_line = f.readline().strip()
                existing_cols = [c.strip() for c in header_line.split(",")]
                if existing_cols == self._csv_columns:
                    self._rotate_csv_if_needed(force=True)
                    return
                # Schema changed (e.g., disk added/removed) -> archive old CSV
                ts = datetime.now().strftime("%Y%m%d_%H%M%S")
                backup = TELEMETRY_CSV.with_name(f"telemetry_archive_{ts}.csv")
                TELEMETRY_CSV.rename(backup)
            except Exception:
                pass

        with open(TELEMETRY_CSV, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(self._csv_columns)
        self.csv_row_count = 0

    def _rotate_csv_if_needed(self, force: bool = False) -> None:
        if not force and self.csv_row_count <= MAX_CSV_ROWS:
            return
        if not TELEMETRY_CSV.exists():
            return
        try:
            with open(TELEMETRY_CSV, "r", encoding="utf-8", errors="replace") as f:
                header = f.readline()
                tail_lines = deque(f, maxlen=MAX_CSV_ROWS)
            if len(tail_lines) >= MAX_CSV_ROWS or force:
                tmp_path = TELEMETRY_CSV.with_suffix(".csv.tmp")
                with open(tmp_path, "w", encoding="utf-8", newline="") as f:
                    f.write(header)
                    f.writelines(tail_lines)
                os.replace(tmp_path, TELEMETRY_CSV)
                self.csv_row_count = len(tail_lines)
        except Exception:
            pass

    # --- External triggers ---
    def notify_usb_disconnect(self, event_entry: Dict[str, Any]) -> None:
        with self._lock:
            self.usb_drop_count += 1
            self._pending_usb_drop = True
            self._pending_usb_details.append(event_entry.get("message", "USB disconnect"))

    def mark_user_freeze(self, source: str = "UI_BUTTON") -> None:
        with self._lock:
            self._pending_user_marker = True
        self.event_bus.emit(
            "USER_MARKER",
            "CRITICAL",
            source,
            "User marked a system freeze (capturing -30s / +10s incident window).",
        )

    def reset_session(self) -> None:
        """Clear in-memory monitoring buffers/counters and start fresh without deleting saved files."""
        self._flush_csv()
        with self._lock:
            self.ring_buffer.clear()
            self.latest_sample = None
            self.sample_count = 0
            self.usb_drop_count = 0
            self.incident_count = 0
            self._pending_usb_drop = False
            self._pending_usb_details.clear()
            self._pending_user_marker = False
            self._active_capture = None
            self._last_auto_incident_epoch = 0.0
            self._prev_proc_io.clear()
            self._prev_proc_ts = time.perf_counter()
            self._last_proc_scan_ts = 0.0
            self._cached_top_procs = (
                "Idle",
                "Idle",
                "N/A",
                {"disk": [], "cpu": [], "ram": []},
            )
        # Re-prime CPU percent so next sample starts cleanly
        try:
            psutil.cpu_percent(interval=None)
        except Exception:
            pass
        self.event_bus.emit(
            "SYSTEM",
            "INFO",
            "SessionReset",
            "Monitoring session cleared & restarted (saved incident .json files preserved).",
        )

    # --- Lifecycle ---
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self.sensors.start()
        # Prime psutil cpu_percent
        psutil.cpu_percent(interval=None)
        self._thread = threading.Thread(
            target=self._run, name="TelemetryEngineThread", daemon=True
        )
        self._thread.start()

    def _flush_csv(self) -> None:
        if not self._csv_buffer:
            return
        rows_to_write = self._csv_buffer
        self._csv_buffer = []
        try:
            with open(TELEMETRY_CSV, "a", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerows(rows_to_write)
            self.csv_row_count += len(rows_to_write)
            self._last_csv_flush_ts = time.perf_counter()
            if self.sample_count % CSV_ROTATE_CHECK_EVERY < len(rows_to_write):
                self._rotate_csv_if_needed()
        except Exception:
            pass

    def stop(self) -> None:
        self._stop_event.set()
        self.sensors.stop()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.5)
        self._flush_csv()
        self.pdh.close()

    # --- Top 3 Resource Consumers ---
    def _collect_top_processes(self) -> Tuple[str, str, str, Dict[str, List[Dict[str, Any]]]]:
        now = time.perf_counter()
        if self._last_proc_scan_ts > 0.0 and (now - self._last_proc_scan_ts) < PROC_SCAN_INTERVAL_SEC:
            return self._cached_top_procs
        self._last_proc_scan_ts = now
        dt = max(now - self._prev_proc_ts, 0.2)
        new_io: Dict[int, Tuple[int, int]] = {}

        disk_list: List[Tuple[float, str, int]] = []
        cpu_list: List[Tuple[float, str, int]] = []
        ram_list: List[Tuple[float, str, int]] = []

        for proc in psutil.process_iter(["pid", "name", "memory_info", "cpu_percent", "io_counters"]):
            try:
                info = proc.info
                pid = info["pid"]
                if pid == 0:
                    continue
                name = info["name"] or f"PID:{pid}"

                # CPU % (normalized across logical cores)
                cpu_val = (info["cpu_percent"] or 0.0) / self._cpu_count
                if cpu_val > 0.05:
                    cpu_list.append((cpu_val, name, pid))

                # RAM (MB)
                mem = info["memory_info"]
                if mem:
                    ram_mb = mem.rss / (1024.0 * 1024.0)
                    ram_list.append((ram_mb, name, pid))

                # Disk Read + Write bytes/sec delta
                io = info["io_counters"]
                if io:
                    r_b, w_b = io.read_bytes, io.write_bytes
                    new_io[pid] = (r_b, w_b)
                    prev = self._prev_proc_io.get(pid)
                    if prev:
                        delta_b = max(r_b - prev[0], 0) + max(w_b - prev[1], 0)
                        bps = delta_b / dt
                        if bps > 1024:  # > 1 KB/s
                            disk_list.append((bps / (1024.0 * 1024.0), name, pid))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
            except Exception:
                continue

        self._prev_proc_io = new_io
        self._prev_proc_ts = now

        disk_top = sorted(disk_list, key=lambda x: x[0], reverse=True)[:3]
        cpu_top = sorted(cpu_list, key=lambda x: x[0], reverse=True)[:3]
        ram_top = sorted(ram_list, key=lambda x: x[0], reverse=True)[:3]

        disk_str = "; ".join(f"{n} ({v:.2f} MB/s)" for v, n, _ in disk_top) or "Idle"
        cpu_str = "; ".join(f"{n} ({v:.1f}%)" for v, n, _ in cpu_top) or "Idle"
        ram_str = "; ".join(f"{n} ({v:.0f} MB)" for v, n, _ in ram_top) or "N/A"

        structured = {
            "disk": [{"name": n, "pid": p, "mbs": round(v, 2)} for v, n, p in disk_top],
            "cpu": [{"name": n, "pid": p, "pct": round(v, 1)} for v, n, p in cpu_top],
            "ram": [{"name": n, "pid": p, "mb": round(v, 1)} for v, n, p in ram_top],
        }
        self._cached_top_procs = (disk_str, cpu_str, ram_str, structured)
        return self._cached_top_procs

    # --- Anomaly Detection & Snapshot Management ---
    def _detect_anomalies(
        self,
        loop_delta: float,
        ram_avail_mb: float,
        pdh_data: Dict[str, Any],
        usb_drop: bool,
        user_marker: bool,
    ) -> Tuple[List[str], List[str]]:
        flags: List[str] = []
        reasons: List[str] = []

        if user_marker:
            flags.append("USER_FREEZE_MARKER")
            reasons.append("Manual freeze marker triggered by user")

        if loop_delta > LOOP_STALL_SEC:
            flags.append("LOOP_STALL")
            reasons.append(
                f"Telemetry {SAMPLE_INTERVAL_SEC:.0f}s loop delayed by {loop_delta:.2f}s (> {LOOP_STALL_SEC}s)"
            )

        for dkey, d in pdh_data.get("disks", {}).items():
            q = d.get("queue")
            rms = d.get("read_ms")
            wms = d.get("write_ms")
            lbl = d.get("label", dkey)
            if (q is not None and q > DISK_QUEUE_THRESHOLD) or (
                rms is not None and rms > DISK_LATENCY_MS_THRESHOLD
            ) or (wms is not None and wms > DISK_LATENCY_MS_THRESHOLD):
                if "DISK_CHOKE" not in flags:
                    flags.append("DISK_CHOKE")
                reasons.append(
                    f"Disk {lbl} choke (Queue:{q}, Read:{rms}ms, Write:{wms}ms)"
                )

        if ram_avail_mb < RAM_STARVATION_MB:
            flags.append("RAM_STARVATION")
            reasons.append(f"Available RAM dropped to {ram_avail_mb:.0f} MB (< {RAM_STARVATION_MB:.0f} MB)")

        if usb_drop:
            flags.append("USB_DROP")
            reasons.append("USB/PnP device disconnect detected")

        dpc = pdh_data.get("dpc_pct")
        intr = pdh_data.get("interrupt_pct")
        if (dpc is not None and dpc > DPC_SPIKE_PCT) or (intr is not None and intr > DPC_SPIKE_PCT):
            flags.append("DPC_SPIKE")
            reasons.append(f"High kernel latency (DPC:{dpc}%, Interrupt:{intr}%)")

        return flags, reasons

    def _schedule_or_merge_incident(
        self, epoch: float, flags: List[str], reasons: List[str]
    ) -> None:
        is_manual = "USER_FREEZE_MARKER" in flags
        if self._active_capture is None:
            if not is_manual and (epoch - self._last_auto_incident_epoch) < INCIDENT_COOLDOWN_SEC:
                return
            self._active_capture = {
                "trigger_epoch": epoch,
                "trigger_time": datetime.fromtimestamp(epoch).isoformat(timespec="milliseconds"),
                "end_epoch": epoch + INCIDENT_POST_SEC,
                "flags": list(flags),
                "reasons": list(reasons),
            }
            if not is_manual:
                self._last_auto_incident_epoch = epoch
        else:
            for f in flags:
                if f not in self._active_capture["flags"]:
                    self._active_capture["flags"].append(f)
            for r in reasons:
                if r not in self._active_capture["reasons"]:
                    self._active_capture["reasons"].append(r)

    def _finalize_incident_if_ready(self, now_epoch: float) -> None:
        cap = self._active_capture
        if not cap or now_epoch < cap["end_epoch"]:
            return

        start_ep = cap["trigger_epoch"] - INCIDENT_PRE_SEC
        end_ep = cap["end_epoch"]

        with self._lock:
            telemetry_window = [
                row for row in self.ring_buffer if start_ep <= row["epoch"] <= end_ep
            ]

        events_window = self.event_bus.get_events_in_window(start_ep, end_ep)

        ts_str = datetime.fromtimestamp(cap["trigger_epoch"]).strftime("%Y%m%d_%H%M%S")
        primary_flag = cap["flags"][0] if cap["flags"] else "ANOMALY"
        filename = f"incident_{ts_str}_{primary_flag}.json"
        out_path = INCIDENTS_DIR / filename

        payload = {
            "schema_version": "1.0",
            "incident_id": filename,
            "trigger_time": cap["trigger_time"],
            "trigger_epoch": cap["trigger_epoch"],
            "window_pre_sec": INCIDENT_PRE_SEC,
            "window_post_sec": INCIDENT_POST_SEC,
            "flags": cap["flags"],
            "reasons": cap["reasons"],
            "system_info": {
                "os": platform.platform(),
                "cpu_count_logical": self._cpu_count,
                "ram_total_mb": round(psutil.virtual_memory().total / (1024 * 1024), 1),
                "disks_monitored": [lbl for _, lbl in self.pdh.disk_instances],
            },
            "telemetry_window": telemetry_window,
            "events_window": events_window,
        }

        try:
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
            self.last_incident_path = out_path
            self.incident_count += 1
            self.event_bus.emit(
                "INCIDENT",
                "CRITICAL" if "USER_FREEZE_MARKER" in cap["flags"] or "LOOP_STALL" in cap["flags"] else "WARNING",
                "SnapshotEngine",
                f"Saved incident snapshot: {filename} | Flags: {', '.join(cap['flags'])}",
                extra={"path": str(out_path), "flags": cap["flags"]},
            )
        except Exception as exc:
            self.event_bus.emit(
                "SYSTEM",
                "ERROR",
                "SnapshotEngine",
                f"Failed to save incident snapshot: {exc}",
            )
        finally:
            self._active_capture = None

    # --- Main Loop ---
    def _run(self) -> None:
        last_tick_perf = time.perf_counter()

        while not self._stop_event.is_set():
            tick_start = time.perf_counter()
            loop_delta = tick_start - last_tick_perf if self.sample_count > 0 else SAMPLE_INTERVAL_SEC
            last_tick_perf = tick_start

            now_dt = datetime.now()
            now_epoch = now_dt.timestamp()

            # Collect core metrics
            vm = psutil.virtual_memory()
            ram_total_mb = round(vm.total / (1024.0 * 1024.0), 1)
            ram_avail_mb = round(vm.available / (1024.0 * 1024.0), 1)

            cpu_pct = round(psutil.cpu_percent(interval=None), 1)
            try:
                freq = psutil.cpu_freq()
                cpu_freq_mhz = round(freq.current, 0) if freq else None
            except Exception:
                cpu_freq_mhz = None

            pdh_data = self.pdh.collect()
            sensor_data = self.sensors.get_snapshot()
            top_disk_s, top_cpu_s, top_ram_s, top_struct = self._collect_top_processes()

            with self._lock:
                usb_drop = self._pending_usb_drop
                self._pending_usb_drop = False
                self._pending_usb_details.clear()
                user_marker = self._pending_user_marker
                self._pending_user_marker = False
                usb_drops_total = self.usb_drop_count

            flags, reasons = self._detect_anomalies(
                loop_delta=loop_delta,
                ram_avail_mb=ram_avail_mb,
                pdh_data=pdh_data,
                usb_drop=usb_drop,
                user_marker=user_marker,
            )

            flag_str = "|".join(flags) if flags else ""

            row: Dict[str, Any] = {
                "timestamp": now_dt.isoformat(timespec="milliseconds"),
                "epoch": round(now_epoch, 3),
                "loop_delta_sec": round(loop_delta, 3),
                "anomaly_flags": flag_str,
                "cpu_pct": cpu_pct,
                "cpu_freq_mhz": cpu_freq_mhz,
                "dpc_pct": pdh_data.get("dpc_pct"),
                "interrupt_pct": pdh_data.get("interrupt_pct"),
                "cpu_temp_c": sensor_data.get("cpu_temp_c"),
                "gpu_temp_c": sensor_data.get("gpu_temp_c"),
                "gpu_util_pct": sensor_data.get("gpu_util_pct"),
                "vram_used_mb": sensor_data.get("vram_used_mb"),
                "vram_total_mb": sensor_data.get("vram_total_mb"),
                "gpu_throttle": sensor_data.get("gpu_throttle", "None"),
                "gpu_smi_timeout": sensor_data.get("gpu_smi_timeout", False),
                "ram_total_mb": ram_total_mb,
                "ram_avail_mb": ram_avail_mb,
                "commit_mb": pdh_data.get("commit_mb"),
                "commit_limit_mb": pdh_data.get("commit_limit_mb"),
                "pool_nonpaged_mb": pdh_data.get("pool_nonpaged_mb"),
                "pool_paged_mb": pdh_data.get("pool_paged_mb"),
                "pagefile_pct": pdh_data.get("pagefile_pct"),
                "usb_drop_count": usb_drops_total,
                "disks": pdh_data.get("disks", {}),
                "top3_disk_procs": top_disk_s,
                "top3_cpu_procs": top_cpu_s,
                "top3_ram_procs": top_ram_s,
                "top_procs": top_struct,
            }

            # Flatten disk fields for CSV
            for dkey, _ in self.pdh.disk_instances:
                d = row["disks"].get(dkey, {})
                row[f"{dkey}_active_pct"] = d.get("active_pct")
                row[f"{dkey}_queue"] = d.get("queue")
                row[f"{dkey}_read_ms"] = d.get("read_ms")
                row[f"{dkey}_write_ms"] = d.get("write_ms")
                row[f"{dkey}_read_mbs"] = d.get("read_mbs")
                row[f"{dkey}_write_mbs"] = d.get("write_mbs")

            with self._lock:
                self.ring_buffer.append(row)
                self.latest_sample = row
                self.sample_count += 1
                callbacks = list(self._callbacks)

            # Buffer CSV row and flush periodically to minimize disk writes
            self._csv_buffer.append([
                "" if row.get(col) is None else row.get(col)
                for col in self._csv_columns
            ])
            if (time.perf_counter() - self._last_csv_flush_ts) >= CSV_FLUSH_INTERVAL_SEC:
                self._flush_csv()

            # Log anomaly & manage -30s / +10s incident capture
            if flags:
                # Emit to event bus (avoid duplicating USER_FREEZE_MARKER which already emitted)
                non_user_reasons = [r for r in reasons if not r.startswith("Manual freeze")]
                if non_user_reasons:
                    self.event_bus.emit(
                        "ANOMALY",
                        "CRITICAL" if "LOOP_STALL" in flags or "DISK_CHOKE" in flags else "WARNING",
                        "AutoDetector",
                        f"[{flag_str}] " + "; ".join(non_user_reasons),
                    )
                self._schedule_or_merge_incident(now_epoch, flags, reasons)

            self._finalize_incident_if_ready(now_epoch)

            for cb in callbacks:
                try:
                    cb(row)
                except Exception:
                    pass

            # Sleep remainder of 1.0s interval
            elapsed = time.perf_counter() - tick_start
            sleep_for = max(0.05, SAMPLE_INTERVAL_SEC - elapsed)
            self._stop_event.wait(sleep_for)
