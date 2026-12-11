"""
Windows Forensics Toolkit - Unified CLI Entrypoint
"""

import argparse
from datetime import datetime
import json
from pathlib import Path
import sys
from typing import Any, Dict, Optional

from event_auditor import audit_event_file, audit_system_events
from file_defanger import (
    atomic_write_text,
    defang_indicator,
    extract_iocs,
    read_safe_text_file,
    refang_indicator,
    sanitize_forensic_text,
)
from process_sentinel import (
    analyze_command_line,
    audit_persistence_file,
    decode_encoded_powershell,
    scan_active_processes,
    scan_startup_persistence,
)
from system_hardening import audit_host_defense


def _md_safe(value: Any, redact_ips: bool = True) -> str:
    """Sanitize and redact text for safe inline Markdown output (blocks CRLF/heading/backtick injection)."""
    cleaned = sanitize_forensic_text(str(value if value is not None else ""), redact_public_ips=redact_ips)
    return cleaned.replace("\r", " ").replace("\n", " ").replace("`", "'").strip()


def format_forensic_markdown(title: str, payload: Dict[str, Any]) -> str:
    """Render structured IR triage, command, IOC, or host defense payloads as injection-safe Markdown."""
    lines = [
        f"# {_md_safe(title)}",
        f"- Generated: `{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}`",
        "",
    ]

    if "urls" in payload or "ipv4" in payload or "sha256" in payload:
        lines.append("## Extracted IOCs (Defanged)")
        for key in ("urls", "ipv4", "emails", "sha256"):
            items = payload.get(key) or []
            lines.append(f"- **{_md_safe(key, redact_ips=False)}**: {len(items)}")
            for item in items[:50]:
                lines.append(f"  - `{_md_safe(item, redact_ips=False)}`")
        lines.append("")

    if "flagged" in payload and "command_line" in payload:
        lines.append("## Command Line Analysis")
        lines.append(f"- **Flagged**: `{_md_safe(payload.get('flagged'))}`")
        lines.append(f"- **Reasons**: `{', '.join(_md_safe(r) for r in (payload.get('reasons') or ['None']))}`")
        lines.append(f"- **Command Line**: `{_md_safe(payload.get('command_line') or '')}`")
        if payload.get("decoded_payload"):
            safe_block = sanitize_forensic_text(str(payload["decoded_payload"]), redact_public_ips=True).replace("```", "'''")
            lines.append("- **Decoded Payload**:")
            lines.append("```text")
            lines.append(safe_block)
            lines.append("```")
        nested_iocs = payload.get("iocs") or {}
        if any(nested_iocs.values()):
            lines.append("- **Nested IOCs**:")
            for k, vals in nested_iocs.items():
                if vals:
                    lines.append(f"  - **{_md_safe(k, redact_ips=False)}**: {', '.join(f'`{_md_safe(v, redact_ips=False)}`' for v in vals[:20])}")
        lines.append("")

    triage_data: Optional[Dict[str, Any]] = None
    if "severity_counts" in payload and "alerts" in payload:
        triage_data = payload
    elif isinstance(payload.get("security_events"), dict) and isinstance(payload["security_events"].get("ir_triage"), dict):
        triage_data = payload["security_events"]["ir_triage"]

    if triage_data is not None:
        lines.append("## Event Triage Summary")
        lines.append(
            f"- **Total Events**: `{_md_safe(triage_data.get('total_events', 0))}` | "
            f"**Failed Logons**: `{_md_safe(triage_data.get('failed_logon_count', 0))}`"
        )
        counts = triage_data.get("severity_counts") or {}
        lines.append("- **Severities**: " + ", ".join(f"{_md_safe(k)}={_md_safe(v)}" for k, v in counts.items()))
        alerts = triage_data.get("alerts") or []
        if alerts:
            lines.append("")
            lines.append("### Prioritized Alerts")
            for alert in alerts[:30]:
                lines.append(
                    f"- **[{_md_safe(alert.get('severity'))}] Event {_md_safe(alert.get('event_id'))} — {_md_safe(alert.get('title'))}**: "
                    f"{_md_safe(alert.get('message') or '')}"
                )
        lines.append("")

    if "host_defense" in payload:
        defense = payload["host_defense"]
        lines.append("## Host Defense Posture")
        score_val = defense.get("hardening_score")
        grade_val = defense.get("hardening_grade", "UNKNOWN")
        if score_val is None or defense.get("audit_status") == "unavailable":
            lines.append(f"- **Status**: `unavailable` (Grade `{_md_safe(grade_val)}`)")
            if defense.get("error"):
                lines.append(f"- **Detail**: {_md_safe(defense.get('error'))}")
        else:
            lines.append(
                f"- **Score**: `{_md_safe(score_val)}/100` "
                f"(Grade `{_md_safe(grade_val)}`)"
            )
        for rec in defense.get("recommendations") or []:
            lines.append(f"- Recommendation: {_md_safe(rec)}")
        lines.append("")

    if "processes" in payload:
        lines.append("## Process Sentinel")
        flagged_procs = [p for p in payload["processes"] if p.get("Flagged")]
        lines.append(f"- **Scanned**: `{len(payload['processes'])}` | **Flagged**: `{len(flagged_procs)}`")
        for proc in flagged_procs[:20]:
            lines.append(
                f"  - PID `{_md_safe(proc.get('PID'))}` `{_md_safe(proc.get('Name'))}`: `{', '.join(_md_safe(r) for r in (proc.get('Reasons') or []))}`"
            )
        lines.append("")

    if "persistence" in payload or ("entries" in payload and "flagged_count" in payload):
        pers = payload.get("persistence") if "persistence" in payload else payload
        entries = pers.get("entries") or []
        flagged_pers = [e for e in entries if e.get("Flagged")]
        lines.append("## Startup & Scheduled Task Persistence")
        lines.append(
            f"- **Total Entries**: `{_md_safe(pers.get('total_entries', len(entries)))}` | "
            f"**Flagged**: `{_md_safe(pers.get('flagged_count', len(flagged_pers)))}`"
        )
        for item in flagged_pers[:25]:
            lines.append(
                f"  - **[{_md_safe(item.get('Severity'))}] {_md_safe(item.get('Name'))}** (`{_md_safe(item.get('Location'))}`): "
                f"`{', '.join(_md_safe(r) for r in (item.get('Reasons') or []))}` — `{_md_safe(item.get('Command'))}`"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _write_output_file(out_path: Optional[str], content: str) -> bool:
    """Atomically write text output, refusing symlink/NTFS reparse targets and control-char paths."""
    if not out_path:
        return True
    try:
        atomic_write_text(out_path, content)
        return True
    except (OSError, ValueError) as exc:
        print(
            sanitize_forensic_text(f"Error writing output '{out_path}': {exc}", redact_public_ips=True),
            file=sys.stderr,
        )
        return False


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def main() -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(
        description="Windows Forensics & Incident Response Toolkit by Abdelrahman Abouzed"
    )
    parser.add_argument("--audit-all", action="store_true", help="Run comprehensive read-only security audit")
    parser.add_argument("--defang", type=str, help="Defang a malicious URL/IP/email for safe reporting")
    parser.add_argument("--refang", type=str, help="Restore a defanged indicator to original form")
    parser.add_argument("--extract-iocs", type=str, help="Extract and defang URLs, IPv4s, emails, and SHA-256 hashes from text")
    parser.add_argument("--extract-file", type=str, help="Extract and defang IOCs from a log or incident file")
    parser.add_argument("--analyze-cmd", type=str, help="Inspect a command line offline for LOLBins, decoded -EncodedCommand, and IOCs")
    parser.add_argument("--analyze-events", type=str, help="Triage exported JSON/JSONL/text Windows event logs offline")
    parser.add_argument("--persistence", action="store_true", help="Inspect read-only Windows startup Run keys & custom Scheduled Tasks")
    parser.add_argument("--analyze-persistence", type=str, help="Triage exported JSON startup/Scheduled Task entries offline")
    parser.add_argument("--out", type=str, help="Write JSON (or Markdown with --markdown/.md) output to a file path")
    parser.add_argument("--markdown", action="store_true", help="Format structured output as a sanitized Markdown report")
    parser.add_argument("--processes", action="store_true", help="Inspect running processes for suspicious arguments")
    parser.add_argument("--limit", type=int, default=15, help="Max processes to inspect (default: 15)")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Output structured JSON")

    args = parser.parse_args()

    if args.defang is not None:
        safe_input = sanitize_forensic_text(args.defang, redact_public_ips=False)
        result = {
            "original": sanitize_forensic_text(args.defang, redact_public_ips=True),
            "defanged": defang_indicator(safe_input),
        }
        if args.out and not _write_output_file(
            args.out,
            json.dumps(result, indent=2, ensure_ascii=False),
        ):
            return 1
        if args.as_json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            print(f"Original: {result['original']}")
            print(f"Defanged: {result['defanged']}")
        return 0

    if args.refang is not None:
        safe_refang_in = sanitize_forensic_text(args.refang, redact_public_ips=True)
        result = {
            "defanged": safe_refang_in,
            "refanged": refang_indicator(sanitize_forensic_text(args.refang, redact_public_ips=False)),
        }
        if args.out and not _write_output_file(
            args.out,
            json.dumps(result, indent=2, ensure_ascii=False),
        ):
            return 1
        if args.as_json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            print(f"Defanged: {result['defanged']}")
            print(f"Refanged: {result['refanged']}")
        return 0

    def _emit_structured(report_title: str, data: Dict[str, Any]) -> int:
        want_md = bool(args.markdown or (args.out and args.out.lower().endswith(".md")))
        rendered = format_forensic_markdown(report_title, data) if want_md else json.dumps(data, indent=2, ensure_ascii=False)
        if not _write_output_file(args.out, rendered):
            return 1
        print(rendered)
        return 0

    if args.extract_iocs is not None:
        iocs = extract_iocs(args.extract_iocs, defang=True)
        return _emit_structured("IOC Extraction Report", iocs)

    if args.extract_file is not None:
        try:
            content = read_safe_text_file(args.extract_file, encoding="utf-8-sig", errors="replace")
        except (OSError, ValueError) as exc:
            print(sanitize_forensic_text(f"Error reading file '{args.extract_file}': {exc}", redact_public_ips=True), file=sys.stderr)
            return 1
        iocs = extract_iocs(content, defang=True)
        return _emit_structured("File IOC Extraction Report", iocs)

    if args.analyze_events is not None:
        try:
            event_report = audit_event_file(args.analyze_events)
        except (OSError, ValueError) as exc:
            print(sanitize_forensic_text(f"Error reading event file '{args.analyze_events}': {exc}", redact_public_ips=True), file=sys.stderr)
            return 1
        return _emit_structured("Windows Event Log Triage Report", event_report)

    if args.analyze_persistence is not None:
        try:
            pers_report = audit_persistence_file(args.analyze_persistence)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(sanitize_forensic_text(f"Error reading persistence file '{args.analyze_persistence}': {exc}", redact_public_ips=True), file=sys.stderr)
            return 1
        return _emit_structured("Startup Persistence Triage Report", pers_report)

    if args.analyze_cmd is not None:
        flagged, reasons = analyze_command_line(args.analyze_cmd)
        decoded_payload = decode_encoded_powershell(args.analyze_cmd)
        ioc_source = decoded_payload or args.analyze_cmd
        cmd_report = {
            "flagged": flagged,
            "reasons": reasons,
            "command_line": sanitize_forensic_text(args.analyze_cmd, redact_public_ips=True),
            "decoded_payload": decoded_payload,
            "iocs": extract_iocs(ioc_source, defang=True),
        }
        return _emit_structured("Command Line Forensic Analysis", cmd_report)

    payload: Dict[str, Any] = {}
    if args.processes or args.audit_all:
        payload["processes"] = scan_active_processes(args.limit)

    if args.persistence or args.audit_all:
        payload["persistence"] = scan_startup_persistence()

    if args.audit_all or not sys.argv[1:]:
        payload["host_defense"] = audit_host_defense()
        payload["security_events"] = audit_system_events()

    want_md_out = bool(args.markdown or (args.out and args.out.lower().endswith(".md")))
    if args.out:
        out_body = (
            format_forensic_markdown("Windows Forensics Audit Report", payload)
            if want_md_out
            else json.dumps(payload, indent=2, ensure_ascii=False)
        )
        if not _write_output_file(args.out, out_body):
            return 1

    if args.markdown:
        print(format_forensic_markdown("Windows Forensics Audit Report", payload))
        return 0

    if args.as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    print("\n" + "=" * 60)
    print("      WINDOWS FORENSICS & INCIDENT RESPONSE TOOLKIT")
    print("=" * 60)

    if "processes" in payload:
        print("\n[+] Scanning Running Processes for Suspicious Flags:")
        for p in payload["processes"]:
            flag_str = "[FLAGGED]" if p.get("Flagged") else "[OK]"
            pid_str = str(p.get("PID") if p.get("PID") is not None else "-")
            name_str = sanitize_forensic_text(str(p.get("Name") or "Unknown"), redact_public_ips=True)
            print(f"  {flag_str:<9} PID: {pid_str:<6} Name: {name_str:<20} Mem: {p.get('MemoryMB', 0.0)} MB")

    if "persistence" in payload:
        pers = payload["persistence"]
        print("\n[+] Startup & Scheduled Task Persistence Triage:")
        print(f"  Entries Inspected:     {pers.get('total_entries', 0)} | Flagged: {pers.get('flagged_count', 0)}")
        for item in (pers.get("entries") or [])[:15]:
            if item.get("Flagged"):
                safe_name = sanitize_forensic_text(str(item.get("Name") or ""), redact_public_ips=True)
                safe_loc = sanitize_forensic_text(str(item.get("Location") or ""), redact_public_ips=True)
                safe_reasons = ", ".join(sanitize_forensic_text(str(r), redact_public_ips=True) for r in (item.get("Reasons") or []))
                print(f"  [{item.get('Severity')}] {safe_name} ({safe_loc}): {safe_reasons}")

    if "host_defense" in payload:
        defense = payload["host_defense"]
        det = defense.get("details", {})
        print("\n[+] Host Defense Status:")
        score_val = defense.get("hardening_score")
        if score_val is None:
            print(f"  Hardening Score:       Unavailable ({defense.get('hardening_grade', 'UNKNOWN')})")
        else:
            print(f"  Hardening Score:       {score_val}/100")
        print(f"  Antivirus Enabled:     {det.get('AntivirusEnabled')}")
        print(f"  Real-time Protection:  {det.get('RealTimeProtection')}")
        print(f"  Firewall Status:       Domain: {det.get('FirewallDomain')}, Private: {det.get('FirewallPrivate')}, Public: {det.get('FirewallPublic')}")

    if "security_events" in payload:
        events = payload["security_events"]
        triage = events.get("ir_triage", {})
        print("\n[+] Security Event Telemetry:")
        print(f"  Recent Failed Logons:  {events.get('recent_failed_logons_count')}")
        print(f"  IR Triage Alerts:      {len(triage.get('alerts', []))}")

    print("=" * 60 + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
