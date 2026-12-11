"""
Windows Forensics Toolkit - Event Log Auditor
Audits Windows security and system events (online or exported JSON/JSONL/text logs)
for failed logons, anti-forensics log clearing, persistence, and privilege escalation.
"""

import json
import math
from pathlib import Path
import re
import subprocess
from typing import Any, Dict, Iterable, List, Optional

from file_defanger import read_safe_text_file, sanitize_forensic_text
from process_sentinel import analyze_command_line, decode_encoded_powershell

DEFAULT_IR_EVENT_IDS = (1102, 104, 4625, 4698, 4720, 4732, 7045, 4104)

CRITICAL_EVENT_CATALOG: Dict[int, Dict[str, str]] = {
    1102: {
        "category": "Anti-Forensics",
        "severity": "CRITICAL",
        "title": "Security Audit Log Cleared",
    },
    1100: {
        "category": "Anti-Forensics",
        "severity": "CRITICAL",
        "title": "Windows Event Logging Service Shut Down",
    },
    104: {
        "category": "Anti-Forensics",
        "severity": "CRITICAL",
        "title": "Windows Event Log Cleared",
    },
    4732: {
        "category": "Privilege Escalation",
        "severity": "HIGH",
        "title": "Member Added to Security-Enabled Local Group",
    },
    4728: {
        "category": "Privilege Escalation",
        "severity": "HIGH",
        "title": "Member Added to Security-Enabled Global Group",
    },
    5001: {
        "category": "Defense Tampering",
        "severity": "CRITICAL",
        "title": "Microsoft Defender Real-Time Protection Disabled",
    },
    5004: {
        "category": "Defense Tampering",
        "severity": "HIGH",
        "title": "Microsoft Defender Real-Time Protection Configuration Changed",
    },
    5007: {
        "category": "Defense Tampering",
        "severity": "HIGH",
        "title": "Microsoft Defender Configuration Changed",
    },
    5010: {
        "category": "Defense Tampering",
        "severity": "CRITICAL",
        "title": "Scanning for Malware and Unwanted Software Disabled",
    },
    5012: {
        "category": "Defense Tampering",
        "severity": "CRITICAL",
        "title": "Scanning for Viruses Disabled",
    },
    1116: {
        "category": "Malware Detection",
        "severity": "HIGH",
        "title": "Microsoft Defender Detected Malware or Threat",
    },
    1117: {
        "category": "Malware Detection",
        "severity": "HIGH",
        "title": "Microsoft Defender Took Action Against Threat",
    },
    1118: {
        "category": "Malware Detection",
        "severity": "HIGH",
        "title": "Microsoft Defender Remediation Failed",
    },
    1119: {
        "category": "Malware Detection",
        "severity": "CRITICAL",
        "title": "Microsoft Defender Critical Remediation Error",
    },
    4657: {
        "category": "Persistence",
        "severity": "MEDIUM",
        "title": "Registry Value Was Modified",
    },
    4698: {
        "category": "Persistence",
        "severity": "MEDIUM",
        "title": "Scheduled Task Created",
    },
    4699: {
        "category": "Anti-Forensics",
        "severity": "HIGH",
        "title": "Scheduled Task Deleted",
    },
    4702: {
        "category": "Persistence",
        "severity": "MEDIUM",
        "title": "Scheduled Task Updated",
    },
    4697: {
        "category": "Persistence",
        "severity": "MEDIUM",
        "title": "Service Installed (Security Log)",
    },
    7045: {
        "category": "Persistence",
        "severity": "MEDIUM",
        "title": "New Windows Service Installed",
    },
    7034: {
        "category": "Service Integrity",
        "severity": "MEDIUM",
        "title": "Windows Service Terminated Unexpectedly",
    },
    7040: {
        "category": "Defense Tampering",
        "severity": "MEDIUM",
        "title": "Windows Service Start Type Changed",
    },
    4648: {
        "category": "Lateral Movement",
        "severity": "MEDIUM",
        "title": "Logon Attempted Using Explicit Credentials",
    },
    4720: {
        "category": "Account Manipulation",
        "severity": "MEDIUM",
        "title": "Local User Account Created",
    },
    4726: {
        "category": "Account Manipulation",
        "severity": "MEDIUM",
        "title": "User Account Was Deleted",
    },
    4740: {
        "category": "Credential Access",
        "severity": "MEDIUM",
        "title": "User Account Was Locked Out",
    },
    4724: {
        "category": "Account Manipulation",
        "severity": "MEDIUM",
        "title": "Password Reset Attempted on Account",
    },
    4719: {
        "category": "Defense Tampering",
        "severity": "CRITICAL",
        "title": "System Audit Policy Was Changed",
    },
    4722: {
        "category": "Account Manipulation",
        "severity": "MEDIUM",
        "title": "User Account Was Enabled",
    },
    4756: {
        "category": "Privilege Escalation",
        "severity": "HIGH",
        "title": "Member Added to Security-Enabled Universal Group",
    },
    4625: {
        "category": "Credential Access",
        "severity": "MEDIUM",
        "title": "Failed Account Logon",
    },
    4104: {
        "category": "Execution",
        "severity": "MEDIUM",
        "title": "PowerShell Script Block Execution",
    },
    4688: {
        "category": "Execution",
        "severity": "INFO",
        "title": "New Process Created",
    },
    4672: {
        "category": "Privilege Access",
        "severity": "INFO",
        "title": "Special Privileges Assigned to New Logon",
    },
    4624: {
        "category": "Authentication",
        "severity": "INFO",
        "title": "Successful Account Logon",
    },
}

_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_TEXT_EVENT_ID_RE = re.compile(r"(?i)(?:event[_\s-]?id|id)\s*[:=]\s*(\d{2,5})\b")


def clamp_event_limit(max_events: int) -> int:
    """Clamps requested event count to a safe positive integer range [1, 200]."""
    if isinstance(max_events, bool):
        return 10
    try:
        val = float(max_events)
    except (TypeError, ValueError, OverflowError):
        return 10
    if not math.isfinite(val):
        return 10
    return max(1, min(int(val), 200))


def _clamp_event_timeout(timeout: int, default: int = 15) -> int:
    if isinstance(timeout, bool):
        return default
    try:
        val = float(timeout)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(val):
        return default
    return max(1, min(int(val), 120))


def _coerce_event_id(record: Dict[str, Any]) -> int:
    for key in ("Id", "EventID", "event_id", "id"):
        val = record.get(key)
        if val is not None and not isinstance(val, bool):
            try:
                return int(val)
            except (TypeError, ValueError):
                continue
    sys_block = record.get("System")
    if isinstance(sys_block, dict):
        val = sys_block.get("EventID")
        if isinstance(val, dict):
            val = val.get("#text") or val.get("Value")
        if val is not None and not isinstance(val, bool):
            try:
                return int(val)
            except (TypeError, ValueError):
                pass
    return 0


def _collect_event_text(record: Dict[str, Any]) -> str:
    parts: List[str] = []
    for key in (
        "Message",
        "message",
        "CommandLine",
        "command_line",
        "ScriptBlockText",
        "ServiceFileName",
        "ImagePath",
        "TaskContent",
        "Details",
    ):
        val = record.get(key)
        if isinstance(val, str) and val.strip():
            parts.append(val.strip())
    return " | ".join(parts)


def analyze_security_events(
    records: Iterable[Dict[str, Any]],
    brute_force_threshold: int = 5,
) -> Dict[str, Any]:
    """Classify Windows event records into prioritized IR alerts with secret/IP redaction."""
    try:
        raw_thresh = 5 if isinstance(brute_force_threshold, bool) else int(brute_force_threshold)
    except (TypeError, ValueError):
        raw_thresh = 5
    threshold = max(2, raw_thresh)
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    categories: Dict[str, int] = {}
    alerts: List[Dict[str, Any]] = []
    failed_logons = 0

    for raw in records:
        if not isinstance(raw, dict):
            continue
        event_id = _coerce_event_id(raw)
        timestamp = sanitize_forensic_text(str(raw.get("TimeCreated") or raw.get("timestamp") or ""), redact_public_ips=True)
        raw_text = _collect_event_text(raw)
        safe_message = sanitize_forensic_text(raw_text, redact_public_ips=True)

        meta = CRITICAL_EVENT_CATALOG.get(
            event_id,
            {"category": "Telemetry", "severity": "INFO", "title": f"Windows Event ID {event_id or 'Unknown'}"},
        )
        severity = meta["severity"]
        category = meta["category"]
        title = meta["title"]

        if event_id == 4625:
            failed_logons += 1

        flagged_cmd, reasons = analyze_command_line(raw_text)
        decoded_payload = decode_encoded_powershell(raw_text)
        if flagged_cmd or decoded_payload:
            severity = "HIGH" if severity != "CRITICAL" else "CRITICAL"

        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        categories[category] = categories.get(category, 0) + 1

        if severity in ("CRITICAL", "HIGH") or event_id in (7045, 7040, 7034, 4698, 4699, 4702, 4697, 4657, 4648, 4720, 4722, 4724, 4726, 4740, 4756, 4719, 4625, 4104, 5004, 1118, 1119):
            alert: Dict[str, Any] = {
                "event_id": event_id,
                "timestamp": timestamp,
                "severity": severity,
                "category": category,
                "title": title,
                "message": safe_message,
            }
            if reasons:
                alert["cmd_indicators"] = reasons
            if decoded_payload:
                alert["decoded_payload"] = decoded_payload
            alerts.append(alert)

    if failed_logons >= threshold:
        severity_counts["HIGH"] += 1
        categories["Credential Access"] = categories.get("Credential Access", 0) + 1
        alerts.append(
            {
                "event_id": 4625,
                "timestamp": "",
                "severity": "HIGH",
                "category": "Credential Access",
                "title": f"Brute-Force Logon Spike Detected ({failed_logons} failed attempts)",
                "message": f"Observed {failed_logons} Event ID 4625 failed logon records (threshold={threshold}).",
            }
        )

    alerts.sort(key=lambda item: (_SEVERITY_RANK.get(item.get("severity", "INFO"), 9), item.get("event_id", 0)))

    return {
        "total_events": sum(severity_counts.values()) - (1 if failed_logons >= threshold else 0),
        "failed_logon_count": failed_logons,
        "severity_counts": severity_counts,
        "categories": categories,
        "alerts": alerts,
    }


def _parse_event_file_text(content: str) -> List[Dict[str, Any]]:
    stripped = (content or "").lstrip("\ufeff").strip()
    if not stripped:
        return []

    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            for key in ("events", "records", "Events", "Records"):
                if isinstance(parsed.get(key), list):
                    return [item for item in parsed[key] if isinstance(item, dict)]
            return [parsed]
        if isinstance(parsed, list):
            return [item for item in parsed if isinstance(item, dict)]
    except json.JSONDecodeError:
        pass

    records: List[Dict[str, Any]] = []
    for line in stripped.splitlines():
        item = line.strip()
        if not item:
            continue
        try:
            obj = json.loads(item)
            if isinstance(obj, dict):
                records.append(obj)
                continue
        except json.JSONDecodeError:
            pass
        m = _TEXT_EVENT_ID_RE.search(item)
        ev_id = int(m.group(1)) if m else 0
        records.append({"Id": ev_id, "Message": item})
    return records


def audit_event_file(file_path: str, brute_force_threshold: int = 5) -> Dict[str, Any]:
    """Load an exported JSON, JSONL, or plain-text Windows event log file and triage alerts."""
    content = read_safe_text_file(file_path, encoding="utf-8-sig", errors="replace")
    records = _parse_event_file_text(content)
    report = analyze_security_events(records, brute_force_threshold=brute_force_threshold)
    report["source_file"] = sanitize_forensic_text(str(file_path), redact_public_ips=True)
    return report


def get_recent_failed_logons(max_events: int = 10, timeout: int = 15) -> List[Dict[str, Any]]:
    """Queries Windows Event Log for failed logon attempts (Event ID 4625)."""
    safe_max = clamp_event_limit(max_events)
    safe_timeout = _clamp_event_timeout(timeout, 15)
    events: List[Dict[str, Any]] = []
    ps_cmd = (
        f"Get-WinEvent -FilterHashtable @{{LogName='Security'; Id=4625}} -MaxEvents {safe_max} "
        "-ErrorAction SilentlyContinue | ForEach-Object { "
        "$msg = if ($_.Message) { ($_.Message -split \"`r?`n\")[0] } else { '' }; "
        "[PSCustomObject]@{ TimeCreated = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'); "
        "Id = $_.Id; Message = $msg } } | ConvertTo-Json -Compress"
    )
    try:
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            text=True,
            encoding="utf-8",
            errors="replace",
            stderr=subprocess.DEVNULL,
            timeout=safe_timeout,
        )
        cleaned_out = (out or "").lstrip("\ufeff").strip()
        if cleaned_out:
            data = json.loads(cleaned_out)
            raw_list = data if isinstance(data, list) else [data]
            for ev in raw_list:
                if isinstance(ev, dict):
                    events.append(
                        {
                            "TimeCreated": sanitize_forensic_text(str(ev.get("TimeCreated") or "")),
                            "Id": _coerce_event_id(ev) or 4625,
                            "Message": sanitize_forensic_text(str(ev.get("Message") or "")),
                        }
                    )
    except Exception:
        pass
    return events


def get_critical_ir_events(
    event_ids: Optional[Iterable[int]] = None,
    max_events: int = 20,
    timeout: int = 15,
) -> List[Dict[str, Any]]:
    """Queries Windows Security/System logs for high-signal IR Event IDs (read-only)."""
    safe_max = clamp_event_limit(max_events)
    safe_timeout = _clamp_event_timeout(timeout, 15)
    safe_ids: List[int] = []
    for eid in (event_ids or DEFAULT_IR_EVENT_IDS):
        if isinstance(eid, bool):
            continue
        try:
            num = int(eid)
        except (TypeError, ValueError):
            continue
        if 1 <= num <= 65535:
            safe_ids.append(num)
    if not safe_ids:
        safe_ids = list(DEFAULT_IR_EVENT_IDS)
    id_expr = ",".join(str(eid) for eid in safe_ids)
    ps_cmd = (
        f"Get-WinEvent -FilterHashtable @{{LogName='Security','System'; Id={id_expr}}} -MaxEvents {safe_max} "
        "-ErrorAction SilentlyContinue | ForEach-Object { "
        "$msg = if ($_.Message) { ($_.Message -split \"`r?`n\")[0] } else { '' }; "
        "[PSCustomObject]@{ TimeCreated = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'); "
        "Id = $_.Id; LogName = $_.LogName; Message = $msg } } | ConvertTo-Json -Compress"
    )
    events: List[Dict[str, Any]] = []
    try:
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            text=True,
            encoding="utf-8",
            errors="replace",
            stderr=subprocess.DEVNULL,
            timeout=safe_timeout,
        )
        cleaned_out = (out or "").lstrip("\ufeff").strip()
        if cleaned_out:
            data = json.loads(cleaned_out)
            raw_list = data if isinstance(data, list) else [data]
            for ev in raw_list:
                if isinstance(ev, dict):
                    events.append(
                        {
                            "TimeCreated": sanitize_forensic_text(str(ev.get("TimeCreated") or ""), redact_public_ips=True),
                            "Id": _coerce_event_id(ev),
                            "LogName": sanitize_forensic_text(str(ev.get("LogName") or ""), redact_public_ips=True),
                            "Message": sanitize_forensic_text(str(ev.get("Message") or "")),
                        }
                    )
    except Exception:
        pass
    return events


def audit_system_events(max_events: int = 5) -> Dict[str, Any]:
    """Runs high-level event log telemetry checks and IR triage."""
    failed_logons = get_recent_failed_logons(max_events)
    ir_events = get_critical_ir_events(max_events=max(clamp_event_limit(max_events), 15))
    merged_events: List[Dict[str, Any]] = list(ir_events)
    seen_keys = {
        (_coerce_event_id(ev), str(ev.get("TimeCreated") or ev.get("timestamp") or ""), str(ev.get("Message") or ""))
        for ev in merged_events
        if isinstance(ev, dict)
    }
    for ev in failed_logons:
        if isinstance(ev, dict):
            key = (_coerce_event_id(ev), str(ev.get("TimeCreated") or ev.get("timestamp") or ""), str(ev.get("Message") or ""))
            if key not in seen_keys:
                merged_events.append(ev)
                seen_keys.add(key)
    triage = analyze_security_events(merged_events)
    return {
        "status": "COMPLETED",
        "recent_failed_logons_count": len(failed_logons),
        "recent_failed_logons": failed_logons,
        "ir_triage": triage,
    }


if __name__ == "__main__":
    print("Auditing Windows Events...")
    res = audit_system_events()
    print(res)
