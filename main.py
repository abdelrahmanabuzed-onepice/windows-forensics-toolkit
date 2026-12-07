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
from file_defanger import defang_indicator, extract_iocs, refang_indicator, sanitize_forensic_text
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

    if "severity_counts" in payload and "alerts" in payload:
        lines.append("## Event Triage Summary")
        lines.append(
            f"- **Total Events**: `{_md_safe(payload.get('total_events', 0))}` | "
            f"**Failed Logons**: `{_md_safe(payload.get('failed_logon_count', 0))}`"
        )
        counts = payload.get("severity_counts") or {}
        lines.append("- **Severities**: " + ", ".join(f"{_md_safe(k)}={_md_safe(v)}" for k, v in counts.items()))
        alerts = payload.get("alerts") or []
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
        lines.append(
            f"- **Score**: `{_md_safe(defense.get('hardening_score', 0))}/100` "
            f"(Grade `{_md_safe(defense.get('hardening_grade', 'F'))}`)"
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
    """Safely write text output, creating missing parent directories."""
    if not out_path:
        return True
    if "\x00" in out_path:
        print(sanitize_forensic_text(f"Invalid output path: '{out_path}'", redact_public_ips=True), file=sys.stderr)
        return False
    try:
        dest = Path(out_path)
        if dest.parent and str(dest.parent) not in ("", "."):
            dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        return True
    except OSError as exc:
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

    if args.defang:
        result = {"original": args.defang, "defanged": defang_indicator(args.defang)}
        if args.as_json:
            print(json.dumps(result, indent=2))
        else:
            print(f"Original: {result['original']}")
            print(f"Defanged: {result['defanged']}")
        return 0

    if args.refang:
        result = {"defanged": args.refang, "refanged": refang_indicator(args.refang)}
        if args.as_json:
            print(json.dumps(result, indent=2))
        else:
            print(f"Defanged: {result['defanged']}")
            print(f"Refanged: {result['refanged']}")
        return 0

    def _emit_structured(report_title: str, data: Dict[str, Any]) -> int:
        want_md = bool(args.markdown or (args.out and args.out.lower().endswith(".md")))
        rendered = format_forensic_markdown(report_title, data) if want_md else json.dumps(data, indent=2)
        if not _write_output_file(args.out, rendered):
            return 1
        print(rendered)
        return 0

    if args.extract_iocs:
        iocs = extract_iocs(args.extract_iocs, defang=True)
        return _emit_structured("IOC Extraction Report", iocs)

    if args.extract_file:
        try:
            with open(args.extract_file, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except OSError as exc:
            print(sanitize_forensic_text(f"Error reading file '{args.file if hasattr(args, 'file') else args.extract_file}': {exc}", redact_public_ips=True), file=sys.stderr)
            return 1
        iocs = extract_iocs(content, defang=True)
        return _emit_structured("File IOC Extraction Report", iocs)

    if args.analyze_events:
        try:
            event_report = audit_event_file(args.analyze_events)
        except OSError as exc:
            print(sanitize_forensic_text(f"Error reading event file '{args.analyze_events}': {exc}", redact_public_ips=True), file=sys.stderr)
            return 1
        return _emit_structured("Windows Event Log Triage Report", event_report)

    if args.analyze_persistence:
        try:
            pers_report = audit_persistence_file(args.analyze_persistence)
        except (OSError, json.JSONDecodeError) as exc:
            print(sanitize_forensic_text(f"Error reading persistence file '{args.analyze_persistence}': {exc}", redact_public_ips=True), file=sys.stderr)
            return 1
        return _emit_structured("Startup Persistence Triage Report", pers_report)

    if args.analyze_cmd:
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
            else json.dumps(payload, indent=2)
        )
        if not _write_output_file(args.out, out_body):
            return 1

    if args.markdown:
        print(format_forensic_markdown("Windows Forensics Audit Report", payload))
        return 0

    if args.as_json:
        print(json.dumps(payload, indent=2))
        return 0

    print("\n" + "=" * 60)
    print("      WINDOWS FORENSICS & INCIDENT RESPONSE TOOLKIT")
    print("=" * 60)

    if "processes" in payload:
        print("\n[+] Scanning Running Processes for Suspicious Flags:")
        for p in payload["processes"]:
            flag_str = "[FLAGGED]" if p.get("Flagged") else "[OK]"
            print(f"  {flag_str:<9} PID: {p.get('PID'):<6} Name: {p.get('Name'):<20} Mem: {p.get('MemoryMB')} MB")

    if "persistence" in payload:
        pers = payload["persistence"]
        print("\n[+] Startup & Scheduled Task Persistence Triage:")
        print(f"  Entries Inspected:     {pers.get('total_entries', 0)} | Flagged: {pers.get('flagged_count', 0)}")
        for item in (pers.get("entries") or [])[:15]:
            if item.get("Flagged"):
                print(f"  [{item.get('Severity')}] {item.get('Name')} ({item.get('Location')}): {', '.join(item.get('Reasons') or [])}")

    if "host_defense" in payload:
        defense = payload["host_defense"]
        det = defense.get("details", {})
        print("\n[+] Host Defense Status:")
        print(f"  Hardening Score:       {defense.get('hardening_score', 0)}/100")
        print(f"  Antivirus Enabled:     {det.get('AntivirusEnabled')}")
        print(f"  Real-time Protection:  {det.get('RealTimeProtection')}")
        print(f"  Firewall Status:       Public: {det.get('FirewallPublic')}, Private: {det.get('FirewallPrivate')}")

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
