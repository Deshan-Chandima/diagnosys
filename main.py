"""Entry point for System Freeze & Hardware Diagnostic Monitor."""

import sys

from config import APP_NAME, ensure_directories, is_admin
from hotkey import GlobalHotkeyListener
from telemetry import TelemetryEngine
from ui import DashboardApp
from watchers import EventBus, USBDeviceWatcher, WindowsEventLogWatcher


def main() -> int:
    ensure_directories()

    event_bus = EventBus()
    event_bus.emit(
        "SYSTEM",
        "INFO",
        "Startup",
        f"Starting {APP_NAME} (Admin: {is_admin()}).",
    )

    engine = TelemetryEngine(event_bus)

    usb_watcher = USBDeviceWatcher(
        event_bus=event_bus,
        on_usb_disconnect=engine.notify_usb_disconnect,
    )
    evt_watcher = WindowsEventLogWatcher(event_bus=event_bus)

    hotkey = GlobalHotkeyListener(
        callback=lambda: engine.mark_user_freeze(source="HOTKEY_CTRL_SHIFT_F12")
    )

    # Start background services
    usb_watcher.start()
    evt_watcher.start()
    hotkey.start()
    engine.start()

    try:
        app = DashboardApp(
            engine=engine,
            event_bus=event_bus,
            usb_watcher=usb_watcher,
            evt_watcher=evt_watcher,
            hotkey=hotkey,
        )
        app.run()
    finally:
        hotkey.stop()
        usb_watcher.stop()
        evt_watcher.stop()
        engine.stop()

    return 0


if __name__ == "__main__":
    sys.exit(main())
