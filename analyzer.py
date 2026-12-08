"""Plain-English root-cause diagnostic analyzer for incident_<timestamp>.json snapshots."""

from collections import Counter
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from config import INCIDENTS_DIR


def find_latest_incident() -> Optional[Path]:
    if not INCIDENTS_DIR.exists():
        return None
    files = sorted(INCIDENTS_DIR.glob("incident_*.json"), key=lambda p: p.stat().st_mtime)
    return files[-1] if files else None


def _max_num(rows: List[Dict[str, Any]], key: str) -> Optional[float]:
    vals = [r.get(key) for r in rows if isinstance(r.get(key), (int, float))]
    return max(vals) if vals else None


def _min_num(rows: List[Dict[str, Any]], key: str) -> Optional[float]:
    vals = [r.get(key) for r in rows if isinstance(r.get(key), (int, float))]
    return min(vals) if vals else None


def _avg_num(rows: List[Dict[str, Any]], key: str) -> Optional[float]:
    vals = [r.get(key) for r in rows if isinstance(r.get(key), (int, float))]
    return (sum(vals) / len(vals)) if vals else None


def analyze_incident(incident_path: Path) -> str:
    """Parse an incident JSON snapshot and return a plain-English root-cause diagnosis."""
    if not incident_path or not incident_path.exists():
        return "No incident snapshot found to analyze yet.\n\nWait for an automatic anomaly or press Ctrl+Shift+F12 / 'Mark Freeze Now' to capture one."

    try:
        with open(incident_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as exc:
        return f"Failed to read incident file {incident_path.name}: {exc}"

    rows: List[Dict[str, Any]] = data.get("telemetry_window", [])
    events: List[Dict[str, Any]] = data.get("events_window", [])
    flags: List[str] = data.get("flags", [])
    reasons: List[str] = data.get("reasons", [])

    if not rows:
        return f"Incident {incident_path.name} contains no telemetry samples."

    # --- Aggregate key telemetry metrics across the -30s / +10s window ---
    max_loop_delta = _max_num(rows, "loop_delta_sec") or 1.0
    min_ram_avail = _min_num(rows, "ram_avail_mb")
    ram_total = _max_num(rows, "ram_total_mb")
    max_pagefile = _max_num(rows, "pagefile_pct")
    max_nonpaged = _max_num(rows, "pool_nonpaged_mb")
    max_commit = _max_num(rows, "commit_mb")
    commit_limit = _max_num(rows, "commit_limit_mb")
    commit_ratio = (
        (max_commit / commit_limit * 100.0)
        if (max_commit is not None and commit_limit and commit_limit > 0)
        else None
    )

    max_cpu = _max_num(rows, "cpu_pct")
    max_dpc = _max_num(rows, "dpc_pct")
    max_intr = _max_num(rows, "interrupt_pct")
    max_cpu_temp = _max_num(rows, "cpu_temp_c")
    max_gpu_temp = _max_num(rows, "gpu_temp_c")
    max_gpu_util = _max_num(rows, "gpu_util_pct")
    max_vram_used = _max_num(rows, "vram_used_mb")
    vram_total = _max_num(rows, "vram_total_mb")
    vram_ratio = (
        (max_vram_used / vram_total * 100.0)
        if (max_vram_used is not None and vram_total and vram_total > 0)
        else None
    )

    gpu_throttles = {
        r.get("gpu_throttle")
        for r in rows
        if r.get("gpu_throttle") and r.get("gpu_throttle") != "None"
    }
    gpu_smi_timeout = any(bool(r.get("gpu_smi_timeout")) for r in rows)

    # Per-disk peak metrics
    disk_peaks: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        for dkey, d in (r.get("disks") or {}).items():
            entry = disk_peaks.setdefault(
                dkey,
                {
                    "label": d.get("label", dkey),
                    "max_active": 0.0,
                    "max_queue": 0.0,
                    "max_read_ms": 0.0,
                    "max_write_ms": 0.0,
                    "max_mbs": 0.0,
                },
            )
            if isinstance(d.get("active_pct"), (int, float)):
                entry["max_active"] = max(entry["max_active"], d["active_pct"])
            if isinstance(d.get("queue"), (int, float)):
                entry["max_queue"] = max(entry["max_queue"], d["queue"])
            if isinstance(d.get("read_ms"), (int, float)):
                entry["max_read_ms"] = max(entry["max_read_ms"], d["read_ms"])
            if isinstance(d.get("write_ms"), (int, float)):
                entry["max_write_ms"] = max(entry["max_write_ms"], d["write_ms"])
            rmbs = d.get("read_mbs") or 0.0
            wmbs = d.get("write_mbs") or 0.0
            entry["max_mbs"] = max(entry["max_mbs"], rmbs + wmbs)

    # Classify Windows Event Log & USB events in the window
    disk_events = []
    gpu_events = []
    usb_events = []
    power_whea_events = []
    for e in events:
        src = str(e.get("source", "")).lower()
        cat = str(e.get("category", "")).upper()
        if cat == "USB_PNP" or src in ("usbxhci", "usbhub3", "usbaudio"):
            usb_events.append(e)
        if src in ("stornvme", "iastorvd", "iastorac", "iastora", "disk", "volmgr", "ntfs"):
            disk_events.append(e)
        if src in ("nvlddmkm", "amdkmdag", "display", "dxgkrnl"):
            gpu_events.append(e)
        if src in ("whea-logger", "kernel-power", "bugcheck"):
            power_whea_events.append(e)

    # --- Score the 6 diagnostic categories ---
    # Each entry: (score, title, evidence_list, recommendations)
    diagnoses: List[Tuple[int, str, List[str], List[str]]] = []

    # 1. C: or D: SSD / Storage Controller Stall
    stalled_drives = []
    disk_score = 0
    disk_evidence: List[str] = []
    for dkey, dp in disk_peaks.items():
        lat = max(dp["max_read_ms"], dp["max_write_ms"])
        if lat >= 500 or dp["max_queue"] >= 5:
            stalled_drives.append(dp["label"])
            disk_score += 55 if lat >= 1000 or dp["max_queue"] >= 10 else 40
            disk_evidence.append(
                f"Drive {dp['label']} peaked at {lat:.0f} ms latency, Queue {dp['max_queue']:.1f}, Active {dp['max_active']:.0f}%."
            )
        elif lat >= 150 or (dp["max_active"] >= 95 and dp["max_queue"] >= 3):
            stalled_drives.append(dp["label"])
            disk_score += 20
            disk_evidence.append(
                f"Drive {dp['label']} showed elevated I/O stress ({lat:.0f} ms, Queue {dp['max_queue']:.1f}, Active {dp['max_active']:.0f}%)."
            )
    if disk_events:
        disk_score += 45
        disk_evidence.append(
            f"{len(disk_events)} storage driver Event Log warning/error(s) ({', '.join(sorted({e['source'] for e in disk_events}))})."
        )
    if disk_score > 0:
        drive_desc = ", ".join(stalled_drives) if stalled_drives else "Storage"
        diagnoses.append((
            disk_score,
            f"SSD / Storage Controller Stall ({drive_desc})",
            disk_evidence,
            [
                "Check SSD SMART health & firmware (CrystalDiskInfo / manufacturer tool).",
                "Inspect NVMe/SATA controller driver (stornvme/iaStorVD) and disable PCIe Link State Power Management if stalls persist.",
                "Verify the top Disk I/O processes below aren't saturating a DRAM-less or nearly-full SSD.",
            ],
        ))

    # 2. RAM / Pagefile Saturation or Kernel Pool Leak
    ram_score = 0
    ram_evidence: List[str] = []
    if min_ram_avail is not None and min_ram_avail < 400:
        ram_score += 55
        ram_evidence.append(f"Available RAM dropped to {min_ram_avail:.0f} MB (critical starvation < 400 MB).")
    elif min_ram_avail is not None and min_ram_avail < 1024:
        ram_score += 20
        ram_evidence.append(f"Available RAM was low ({min_ram_avail:.0f} MB).")
    if commit_ratio is not None and commit_ratio >= 92:
        ram_score += 35
        ram_evidence.append(f"System Commit Charge reached {commit_ratio:.1f}% ({max_commit:.0f}/{commit_limit:.0f} MB).")
    if max_pagefile is not None and max_pagefile >= 75:
        ram_score += 25
        ram_evidence.append(f"Pagefile usage peaked at {max_pagefile:.1f}%.")
    if max_nonpaged is not None and max_nonpaged >= 1500:
        ram_score += 35
        ram_evidence.append(f"Kernel Non-Paged Pool is abnormally high ({max_nonpaged:.0f} MB) — possible driver memory leak.")
    if ram_score > 0:
        diagnoses.append((
            ram_score,
            "RAM / Pagefile Saturation or Kernel Pool Leak",
            ram_evidence,
            [
                "Close or investigate the top RAM-consuming processes listed below.",
                "If Non-Paged Pool exceeds 1.5 GB, use PoolMon (WDK) to identify the leaking kernel driver (often network/RGB/antivirus drivers).",
                "Ensure Windows Pagefile is system-managed on a fast SSD with adequate free space.",
            ],
        ))

    # 3. NVIDIA GPU / Display Hang
    gpu_score = 0
    gpu_evidence: List[str] = []
    if gpu_events:
        gpu_score += 65
        gpu_evidence.append(
            f"{len(gpu_events)} GPU/Display driver event(s) ({', '.join(sorted({e['source'] for e in gpu_events}))}) — classic TDR/driver reset."
        )
    if gpu_smi_timeout:
        gpu_score += 45
        gpu_evidence.append("nvidia-smi timed out (>2s), indicating the GPU driver or PCIe bus stopped responding.")
    if vram_ratio is not None and vram_ratio >= 95:
        gpu_score += 25
        gpu_evidence.append(f"GPU VRAM was saturated at {vram_ratio:.1f}% ({max_vram_used:.0f}/{vram_total:.0f} MB).")
    if max_gpu_util is not None and max_gpu_util >= 99 and max_loop_delta > 2.5:
        gpu_score += 15
        gpu_evidence.append(f"GPU utilization hit {max_gpu_util:.0f}% during an OS loop stall.")
    if gpu_score > 0:
        diagnoses.append((
            gpu_score,
            "NVIDIA GPU / Display Driver Hang (TDR)",
            gpu_evidence,
            [
                "Perform a clean GPU driver reinstall using DDU (Display Driver Uninstaller) in Safe Mode.",
                "Disable Hardware-Accelerated GPU Scheduling (HAGS) or MPO temporarily to test stability.",
                "Check GPU power cables, PCIe seating, and remove any GPU overclock/undervolt.",
            ],
        ))

    # 4. High DPC / Audio / Driver Latency
    dpc_score = 0
    dpc_evidence: List[str] = []
    if max_dpc is not None and max_dpc >= 15.0:
        dpc_score += 55
        dpc_evidence.append(f"Kernel % DPC Time spiked to {max_dpc:.1f}% (threshold > 15%).")
    elif max_dpc is not None and max_dpc >= 8.0:
        dpc_score += 20
        dpc_evidence.append(f"Elevated % DPC Time ({max_dpc:.1f}%).")
    if max_intr is not None and max_intr >= 15.0:
        dpc_score += 40
        dpc_evidence.append(f"Kernel % Interrupt Time spiked to {max_intr:.1f}%.")
    if max_loop_delta > 2.5 and disk_score < 30 and ram_score < 30:
        dpc_score += 35
        dpc_evidence.append(
            f"1-second telemetry loop stalled for {max_loop_delta:.2f}s without disk or RAM saturation — typical of a blocking kernel DPC/ISR."
        )
    if dpc_score > 0:
        diagnoses.append((
            dpc_score,
            "High DPC / Audio / Kernel Driver Latency",
            dpc_evidence,
            [
                "Run LatencyMon during a freeze to pinpoint the exact .sys driver (often nvlddmkm.sys, ndis.sys, storport.sys, or audio/Wi-Fi drivers).",
                "Update motherboard chipset, audio, and network (Ethernet/Wi-Fi) drivers.",
                "Test disabling USB selective suspend and C-states/power-saving modes on network/audio adapters.",
            ],
        ))

    # 5. USB Power / Bus Reset
    usb_score = 0
    usb_evidence: List[str] = []
    usb_disconnects = [
        e for e in usb_events
        if (e.get("extra", {}).get("action") == "DISCONNECTED") or (str(e.get("source", "")).lower() == "usbxhci")
    ]
    if "USB_DROP" in flags or usb_disconnects:
        usb_score += 55
        usb_evidence.append(f"{len(usb_disconnects) or 1} USB/HID disconnect or xHCI bus event(s) captured in the incident window.")
        for ue in usb_disconnects[:3]:
            usb_evidence.append(f"  - {ue.get('message', '')[:140]}")
    if usb_score > 0:
        diagnoses.append((
            usb_score,
            "USB Power / Bus Reset (xHCI / HID Drop)",
            usb_evidence,
            [
                "Move mouse/keyboard/receiver to a different USB controller (e.g. rear motherboard USB 2.0 port instead of front panel or hub).",
                "Disable 'USB Selective Suspend' in Power Options and uncheck 'Allow the computer to turn off this device to save power' on USB Root Hubs in Device Manager.",
                "Update motherboard BIOS/UEFI (fixes common AMD/Intel xHCI USB drop bugs).",
            ],
        ))

    # 6. Thermal Throttling
    therm_score = 0
    therm_evidence: List[str] = []
    if max_cpu_temp is not None and max_cpu_temp >= 92.0:
        therm_score += 55
        therm_evidence.append(f"CPU package temperature reached {max_cpu_temp:.1f}°C (>= 92°C thermal throttle zone).")
    elif max_cpu_temp is not None and max_cpu_temp >= 85.0:
        therm_score += 20
        therm_evidence.append(f"CPU package temperature was elevated at {max_cpu_temp:.1f}°C.")
    if max_gpu_temp is not None and max_gpu_temp >= 85.0:
        therm_score += 45
        therm_evidence.append(f"NVIDIA GPU temperature reached {max_gpu_temp:.1f}°C (>= 85°C).")
    thermal_flags = [t for t in gpu_throttles if "Thermal" in t or "Power" in t or "HW_Slowdown" in t]
    if thermal_flags:
        therm_score += 40
        therm_evidence.append(f"NVIDIA throttling flags active: {', '.join(thermal_flags)}.")
    if therm_score > 0:
        diagnoses.append((
            therm_score,
            "Thermal or Power Throttling",
            therm_evidence,
            [
                "Clean dust from CPU/GPU heatsinks and fans; verify pump/fan curves are ramping properly.",
                "Check CPU cooler mounting and thermal paste if CPU exceeds 90°C under moderate load.",
                "Verify PSU headroom and GPU power connectors if HW_Power_Brake / HW_Slowdown flags appeared.",
            ],
        ))

    if power_whea_events:
        diagnoses.append((
            60,
            "Hardware / WHEA / Kernel-Power Fault",
            [f"{len(power_whea_events)} WHEA-Logger / Kernel-Power event(s) logged during incident."],
            [
                "Inspect WHEA-Logger event details (CPU cache/interconnect, RAM XMP/EXPO instability, or PCIe bus error).",
                "Test with XMP/EXPO and CPU undervolt/PBO disabled to rule out instability.",
            ],
        ))

    diagnoses.sort(key=lambda x: x[0], reverse=True)

    # --- Top recurring culprit processes during the window ---
    disk_proc_counter: Counter = Counter()
    cpu_proc_counter: Counter = Counter()
    ram_proc_peak: Dict[str, float] = {}
    for r in rows:
        tp = r.get("top_procs") or {}
        for item in tp.get("disk", []):
            disk_proc_counter[item["name"]] += float(item.get("mbs", 0.0))
        for item in tp.get("cpu", []):
            cpu_proc_counter[item["name"]] += float(item.get("pct", 0.0))
        for item in tp.get("ram", []):
            n = item["name"]
            ram_proc_peak[n] = max(ram_proc_peak.get(n, 0.0), float(item.get("mb", 0.0)))

    # --- Format Plain-English Report ---
    lines: List[str] = []
    lines.append("=" * 68)
    lines.append(f"INCIDENT ROOT-CAUSE DIAGNOSIS: {incident_path.name}")
    lines.append("=" * 68)
    lines.append(f"Triggered At : {data.get('trigger_time', 'Unknown')}")
    lines.append(f"Trigger Flags: {', '.join(flags) if flags else 'None'}")
    lines.append(f"Window Size  : {len(rows)} telemetry samples, {len(events)} system/USB events")
    if reasons:
        lines.append("Trigger Notes:")
        for r in reasons[:5]:
            lines.append(f"  * {r}")
    lines.append("")

    if diagnoses:
        top_score, top_title, top_ev, top_rec = diagnoses[0]
        confidence = "HIGH" if top_score >= 55 else ("MODERATE" if top_score >= 30 else "LOW")
        lines.append(f"PRIMARY DIAGNOSIS ({confidence} CONFIDENCE): {top_title}")
        lines.append("-" * 68)
        for ev in top_ev:
            lines.append(f"  - {ev}")
        lines.append("")
        lines.append("RECOMMENDED NEXT STEPS:")
        for rec in top_rec:
            lines.append(f"  -> {rec}")

        if len(diagnoses) > 1:
            lines.append("")
            lines.append("SECONDARY / CONTRIBUTING FACTORS:")
            for sc, title, evs, _ in diagnoses[1:4]:
                lines.append(f"  * {title} (score {sc}): {evs[0]}")
    else:
        lines.append("PRIMARY DIAGNOSIS: NO CLEAR HARDWARE BOTTLENECK DETECTED")
        lines.append("-" * 68)
        lines.append("  - CPU, Disk latency/queues, RAM/Pagefile, DPC %, GPU, and USB metrics")
        lines.append("    remained within normal ranges during this -30s/+10s window.")
        lines.append("  - This often points to a single application UI hang, brief wireless")
        lines.append("    mouse interference, or a sub-second micro-stutter below 1s resolution.")

    lines.append("")
    lines.append("KEY PEAK METRICS IN WINDOW (-30s to +10s):")
    lines.append(
        f"  Loop Max Delay : {max_loop_delta:.2f}s | CPU Peak: {max_cpu if max_cpu is not None else 'N/A'}% | "
        f"DPC Peak: {max_dpc if max_dpc is not None else 'N/A'}% | Intr Peak: {max_intr if max_intr is not None else 'N/A'}%"
    )
    lines.append(
        f"  RAM Min Avail  : {f'{min_ram_avail:.0f} MB' if min_ram_avail is not None else 'N/A'} / "
        f"{f'{ram_total:.0f} MB' if ram_total is not None else 'N/A'} | "
        f"Pagefile Peak: {f'{max_pagefile:.1f}%' if max_pagefile is not None else 'N/A'} | "
        f"Non-Paged Pool Peak: {f'{max_nonpaged:.0f} MB' if max_nonpaged is not None else 'N/A'}"
    )
    lines.append(
        f"  Thermals / GPU : CPU {f'{max_cpu_temp:.1f}°C' if max_cpu_temp is not None else 'N/A'} | "
        f"GPU {f'{max_gpu_temp:.1f}°C' if max_gpu_temp is not None else 'N/A'} | "
        f"GPU Util {f'{max_gpu_util:.0f}%' if max_gpu_util is not None else 'N/A'} | "
        f"Throttle: {', '.join(gpu_throttles) if gpu_throttles else 'None'}"
    )
    for dp in disk_peaks.values():
        lat = max(dp["max_read_ms"], dp["max_write_ms"])
        lines.append(
            f"  Disk {dp['label']:<10}: Peak Latency {lat:.1f} ms | Peak Queue {dp['max_queue']:.1f} | "
            f"Peak Active {dp['max_active']:.0f}% | Peak R+W {dp['max_mbs']:.1f} MB/s"
        )

    lines.append("")
    lines.append("TOP CULPRIT PROCESSES DURING WINDOW:")
    top_d = disk_proc_counter.most_common(3)
    top_c = cpu_proc_counter.most_common(3)
    top_r = sorted(ram_proc_peak.items(), key=lambda kv: kv[1], reverse=True)[:3]
    lines.append("  Disk I/O : " + (", ".join(f"{n} ({v:.1f} MB total)" for n, v in top_d) or "Idle"))
    lines.append("  CPU      : " + (", ".join(f"{n} (avg {v/max(len(rows),1):.1f}%)" for n, v in top_c) or "Idle"))
    lines.append("  RAM Peak : " + (", ".join(f"{n} ({v:.0f} MB)" for n, v in top_r) or "N/A"))

    if events:
        lines.append("")
        lines.append(f"RELEVANT EVENTS IN WINDOW (showing up to 8 of {len(events)}):")
        for e in events[-8:]:
            ts_short = str(e.get("timestamp", ""))[11:19]
            eid = f" ID:{e['event_id']}" if e.get("event_id") is not None else ""
            lines.append(
                f"  [{ts_short}] [{e.get('level')}] {e.get('source')}{eid}: {str(e.get('message',''))[:120]}"
            )

    return "\n".join(lines)


def analyze_latest_incident() -> str:
    return analyze_incident(find_latest_incident())
