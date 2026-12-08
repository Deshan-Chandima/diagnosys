"""Real-time USB/PnP WMI Watcher and Windows Event Log Watcher."""

from collections import deque
from datetime import datetime
import re
import threading
import time
from typing import Any, Callable, Deque, Dict, List, Optional

from config import (
    EVENT_LOG_CHANNELS,
    EVENTS_LOG,
    PRIORITY_EVENT_SOURCES,
    ensure_directories,
)

VID_PID_RE = re.compile(r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", re.IGNORECASE)
USB_CLASSES = {
    "usb",
    "hidclass",
    "mouse",
    "keyboard",
    "media",
    "audioendpoint",
    "bluetooth",
    "ports",
    "diskdrive",
    "wpd",
}


class EventBus:
    """Thread-safe event logger and rolling in-memory buffer for incidents and UI feed."""

    def __init__(self, max_memory_events: int = 2000):
        ensure_directories()
        self._lock = threading.Lock()
        self._events: Deque[Dict[str, Any]] = deque(maxlen=max_memory_events)
        self._listeners: List[Callable[[Dict[str, Any]], None]] = []

    def subscribe(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        with self._lock:
            self._listeners.append(callback)

    def emit(
        self,
        category: str,
        level: str,
        source: str,
        message: str,
        event_id: Optional[int] = None,
        extra: Optional[Dict[str, Any]] = None,
        timestamp: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        ts = timestamp or datetime.now()
        entry: Dict[str, Any] = {
            "timestamp": ts.isoformat(timespec="milliseconds"),
            "epoch": ts.timestamp(),
            "category": category,
            "level": level,
            "source": source,
            "event_id": event_id,
            "message": message.strip(),
            "extra": extra or {},
        }

        line = (
            f"[{entry['timestamp']}] [{category}] [{level}] [{source}]"
            f"{f' [ID:{event_id}]' if event_id is not None else ''} {entry['message']}\n"
        )

        with self._lock:
            self._events.append(entry)
            try:
                with open(EVENTS_LOG, "a", encoding="utf-8", errors="replace") as f:
                    f.write(line)
            except Exception:
                pass
            listeners = list(self._listeners)

        for cb in listeners:
            try:
                cb(entry)
            except Exception:
                pass
        return entry

    def get_events_in_window(self, start_epoch: float, end_epoch: float) -> List[Dict[str, Any]]:
        with self._lock:
            return [
                e for e in self._events if start_epoch <= e["epoch"] <= end_epoch
            ]

    def get_recent(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._events)[-limit:]


class USBDeviceWatcher:
    """Watches Windows PnP / USB device arrival & removal in real time via WMI."""

    def __init__(
        self,
        event_bus: EventBus,
        on_usb_disconnect: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        self._bus = event_bus
        self._on_usb_disconnect = on_usb_disconnect
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.active = False
        self.status_message = "Initializing..."

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run, name="USBDeviceWatcherThread", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()

    def _run(self) -> None:
        try:
            import pythoncom
            import win32com.client
        except ImportError:
            self.status_message = "pywin32 unavailable (USB WMI disabled)"
            self._bus.emit(
                "SYSTEM",
                "WARNING",
                "USBWatcher",
                "pywin32 not installed; real-time USB/PnP WMI watcher disabled.",
            )
            return

        pythoncom.CoInitialize()
        try:
            wmi_svc = win32com.client.GetObject(r"winmgmts:\\.\root\cimv2")
            query = (
                "SELECT * FROM __InstanceOperationEvent WITHIN 1 "
                "WHERE TargetInstance ISA 'Win32_PnPEntity'"
            )
            watcher = wmi_svc.ExecNotificationQuery(query)
            self.active = True
            self.status_message = "Active (WMI PnP)"

            while not self._stop_event.is_set():
                try:
                    evt = watcher.NextEvent(1000)
                except Exception as exc:
                    # WBEM_S_TIMEDOUT (-2147209215 / 0x80043001) is normal on 1s poll timeout
                    if "timed out" in str(exc).lower() or "-2147209215" in str(exc):
                        continue
                    time.sleep(0.5)
                    continue

                if evt is None:
                    continue

                try:
                    evt_class = str(evt.Path_.Class)
                except Exception:
                    evt_class = ""

                if evt_class not in (
                    "__InstanceCreationEvent",
                    "__InstanceDeletionEvent",
                ):
                    continue

                target = evt.TargetInstance
                dev_id = str(getattr(target, "DeviceID", "") or "")
                name = str(getattr(target, "Name", "") or "Unknown Device")
                pnp_class = str(getattr(target, "PNPClass", "") or "")
                service = str(getattr(target, "Service", "") or "")

                # Filter for USB / HID / Mouse / Keyboard / Hub / Audio devices
                is_usb_related = (
                    "USB" in dev_id.upper()
                    or "HID" in dev_id.upper()
                    or pnp_class.lower() in USB_CLASSES
                    or "usb" in service.lower()
                    or "hid" in service.lower()
                )
                if not is_usb_related:
                    continue

                vid, pid = "N/A", "N/A"
                match = VID_PID_RE.search(dev_id)
                if match:
                    vid, pid = match.group(1).upper(), match.group(2).upper()

                is_removal = evt_class == "__InstanceDeletionEvent"
                action = "DISCONNECTED" if is_removal else "CONNECTED"
                level = "WARNING" if is_removal else "INFO"

                msg = (
                    f"USB/PnP {action}: {name} "
                    f"(VID:{vid} PID:{pid}, Class:{pnp_class or 'N/A'}) [{dev_id}]"
                )
                extra = {
                    "action": action,
                    "device_name": name,
                    "device_id": dev_id,
                    "vid": vid,
                    "pid": pid,
                    "pnp_class": pnp_class,
                }
                entry = self._bus.emit("USB_PNP", level, "Win32_PnPEntity", msg, extra=extra)

                if is_removal and self._on_usb_disconnect:
                    try:
                        self._on_usb_disconnect(entry)
                    except Exception:
                        pass

        except Exception as exc:
            self.active = False
            self.status_message = f"WMI Error: {exc}"
            self._bus.emit(
                "SYSTEM",
                "WARNING",
                "USBWatcher",
                f"USB/PnP WMI watcher stopped: {exc}",
            )
        finally:
            try:
                pythoncom.CoUninitialize()
            except Exception:
                pass


class WindowsEventLogWatcher:
    """Continuously tails System and Application Windows Event Logs for Critical/Error/Warning."""

    def __init__(self, event_bus: EventBus, poll_interval: float = 1.5):
        self._bus = event_bus
        self._poll_interval = poll_interval
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.active = False
        self.status_message = "Initializing..."

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run, name="WindowsEventLogThread", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()

    def _run(self) -> None:
        try:
            import win32evtlog
            import win32evtlogutil
        except ImportError:
            self.status_message = "pywin32 unavailable (Event Log disabled)"
            self._bus.emit(
                "SYSTEM",
                "WARNING",
                "EventLogWatcher",
                "pywin32 not installed; Windows Event Log watcher disabled.",
            )
            return

        # Record the latest record number per channel so we only tail NEW events
        last_record: Dict[str, int] = {}
        open_channels: List[str] = []

        for channel in EVENT_LOG_CHANNELS:
            try:
                hand = win32evtlog.OpenEventLog(None, channel)
                try:
                    oldest = win32evtlog.GetOldestEventLogRecord(hand)
                    total = win32evtlog.GetNumberOfEventLogRecords(hand)
                    last_record[channel] = oldest + total - 1 if total > 0 else 0
                    open_channels.append(channel)
                finally:
                    win32evtlog.CloseEventLog(hand)
            except Exception as exc:
                self._bus.emit(
                    "SYSTEM",
                    "WARNING",
                    "EventLogWatcher",
                    f"Unable to open {channel} Event Log (Admin required?): {exc}",
                )

        if not open_channels:
            self.active = False
            self.status_message = "No channels accessible"
            return

        self.active = True
        self.status_message = f"Active ({', '.join(open_channels)})"

        flags_back = (
            win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        )
        type_map = {
            win32evtlog.EVENTLOG_ERROR_TYPE: "ERROR",
            win32evtlog.EVENTLOG_WARNING_TYPE: "WARNING",
            win32evtlog.EVENTLOG_AUDIT_FAILURE: "CRITICAL",
        }

        while not self._stop_event.is_set():
            for channel in open_channels:
                try:
                    hand = win32evtlog.OpenEventLog(None, channel)
                    new_events = []
                    try:
                        prev_max = last_record[channel]
                        newest_seen = prev_max
                        done = False
                        while not done:
                            records = win32evtlog.ReadEventLog(hand, flags_back, 0)
                            if not records:
                                break
                            for rec in records:
                                rec_num = rec.RecordNumber
                                if rec_num <= prev_max:
                                    done = True
                                    break
                                if rec_num > newest_seen:
                                    newest_seen = rec_num
                                if rec.EventType in type_map:
                                    new_events.append(rec)
                        last_record[channel] = newest_seen
                    finally:
                        win32evtlog.CloseEventLog(hand)

                    # Emit in chronological order
                    for rec in reversed(new_events):
                        source = str(rec.SourceName or "Unknown")
                        event_id = int(rec.EventID & 0xFFFF)
                        level = type_map.get(rec.EventType, "WARNING")
                        is_priority = source.lower() in PRIORITY_EVENT_SOURCES

                        try:
                            raw_msg = win32evtlogutil.SafeFormatMessage(rec, channel)
                        except Exception:
                            raw_msg = ""

                        if not raw_msg and rec.StringInserts:
                            raw_msg = " | ".join(str(s) for s in rec.StringInserts if s)
                        if not raw_msg:
                            raw_msg = "(No formatted message available)"

                        # Collapse excessive whitespace for clean single-line log
                        clean_msg = " ".join(raw_msg.split())[:600]
                        if is_priority and level == "ERROR":
                            level = "CRITICAL"

                        self._bus.emit(
                            category=f"WINLOG_{channel.upper()}",
                            level=level,
                            source=source,
                            event_id=event_id,
                            message=clean_msg,
                            extra={
                                "channel": channel,
                                "priority_source": is_priority,
                                "record_number": rec.RecordNumber,
                            },
                        )
                except Exception:
                    pass

            self._stop_event.wait(self._poll_interval)
