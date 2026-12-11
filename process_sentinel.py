"""
Windows Forensics Toolkit - Process Sentinel
Scans active processes for suspicious command-line flags, memory usage, and LOLBin execution patterns.
"""

import base64
import binascii
import json
import logging
import math
from pathlib import Path
import re
import subprocess
from typing import Any, Dict, Iterable, List, Optional, Tuple

from file_defanger import read_safe_text_file, sanitize_forensic_text

logger = logging.getLogger("windows_forensics.process_sentinel")

SUSPICIOUS_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("encoded_powershell", re.compile(r"(?i)(?:^|\s)[-/](?:ec|en|enc|enco|encod|encode|encoded|encodedcommand)\b")),
    ("download_cradle", re.compile(r"(?i)\b(?:downloadstring|downloadfile|invoke-webrequest|invoke-restmethod|iwr|irm|curl|wget)\b")),
    ("execution_policy_bypass", re.compile(r"(?i)(?:executionpolicy|-ep)\s+bypass\b")),
    ("dynamic_eval", re.compile(r"(?i)\b(?:iex|invoke-expression|frombase64string)\b")),
    ("lolbin_abuse", re.compile(r"(?i)\b(?:certutil(?:\.exe)?\s+[^\r\n]*-(?:urlcache|decode|decodehex)\b|mshta(?:\.exe)?\s+[^\r\n]*(?:https?:|javascript:|vbscript:|about:)|bitsadmin(?:\.exe)?\s+.*\/transfer|rundll32(?:\.exe)?\s+.*javascript:|esentutl(?:\.exe)?\s+[^\r\n]*\/y\b[^\r\n]*(?:ntds\.dit|sam|system))")),
    ("hidden_window", re.compile(r"(?i)(?:^|\s)-(?:w|windowstyle)\s+hidden\b")),
    ("script_proxy_lolbin", re.compile(r"(?i)\b(?:regsvr32(?:\.exe)?\s+.*(?:/i:|-i:)|(?:wscript|cscript)(?:\.exe)?\s+|msbuild(?:\.exe)?\s+|msiexec(?:\.exe)?\s+.*https?:)")),
    ("execution_lolbin_wrapper", re.compile(r"(?i)\b(?:forfiles(?:\.exe)?\s+.*\/c\s+|pcalua(?:\.exe)?\s+-a\b|installutil(?:\.exe)?\s+.*\/logfile|odbcconf(?:\.exe)?\s+.*regsvr|cmstp(?:\.exe)?\s+/s\b|wmic(?:\.exe)?\s+process\s+call\s+create)")),
    ("persistence_command", re.compile(r"(?i)\b(?:schtasks(?:\.exe)?\s+.*\/create|reg(?:\.exe)?\s+add\s+[^\r\n]*\\(?:Run|RunOnce)\b|sc(?:\.exe)?\s+(?:create|config)\s+[^\r\n]*binpath=|net(?:\.exe)?\s+(?:user\b[^\r\n]*\/add|localgroup\s+administrators\b[^\r\n]*\/add))")),
    ("defender_tamper", re.compile(r"(?i)(?:\b(?:Set-MpPreference\s+.*-(?:DisableRealtimeMonitoring|DisableScriptScanning|DisableBehaviorMonitoring|DisableIOAVProtection|DisableArchiveScanning|PUAProtection\s+(?:0|Disabled)\b|EnableControlledFolderAccess\s+(?:0|Disabled)\b)|Add-MpPreference\s+.*-Exclusion(?:Path|Process|Extension|IpAddress)|Stop-Service\s+(?:WinDefend|Sense|WdNisSvc|MpsSvc)\b|sc(?:\.exe)?\s+(?:stop|config|delete)\s+(?:WinDefend|Sense|WdNisSvc|SecurityHealthService)\b|taskkill(?:\.exe)?\s+[^\r\n]*\/im\s+MsMpEng\.exe\b|auditpol(?:\.exe)?\s+/clear\b|vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin(?:\.exe)?\s+delete\s+catalog|bcdedit(?:\.exe)?\s+.*recoveryenabled\s+no|wevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|Clear-EventLog\b|netsh(?:\.exe)?\s+advfirewall\s+set\s+.*state\s+off)|reg(?:\.exe)?\s+add\s+[^\r\n]*Windows\s+Defender[^\r\n]*\b(?:Disable(?:RealtimeMonitoring|AntiSpyware|BehaviorMonitoring|IOAVProtection|ScriptScanning|ArchiveScanning)|TamperProtection|(?:PUAProtection|EnableControlledFolderAccess)\b[^\r\n]*\/d\s+0)\b)")),
    ("wmi_persistence", re.compile(r"(?i)\b(?:__EventFilter|CommandLineEventConsumer|ActiveScriptEventConsumer|__FilterToConsumerBinding)\b")),
    ("lolbin_script_loader", re.compile(r"(?i)(?:ms-appinstaller:|ms-msdt:|ms-cxh:|ms-cxh-full:|ms-officecmd:|search-ms:|mhtml:|powershell:|jscript:|\b(?:hh(?:\.exe)?\s+https?:|certreq(?:\.exe)?\s+.*-post|finger(?:\.exe)?\s+|conhost(?:\.exe)?\s+--headless))")),
    ("suspicious_staging_path", re.compile(r"(?i)(?:[\\/]+Users[\\/]+Public[\\/]+|[\\/]+AppData[\\/]+Local[\\/]+Temp[\\/]+|[\\/]+ProgramData[\\/]+|[\\/]+Windows[\\/]+Temp[\\/]+|%TEMP%[\\/]+|%LOCALAPPDATA%[\\/]+)")),
    ("lsass_credential_dump", re.compile(r"(?i)(?:procdump(?:64)?(?:\.exe)?\b.*\blsass|rundll32(?:\.exe)?\b.*comsvcs\.dll.*(?:#24|minidump)|sekurlsa::|\bmimikatz\b|\bpypykatz\b|\bnanodump\b|reg(?:\.exe)?\s+save\s+hklm\\(?:sam|system|security)\b|reg(?:\.exe)?\s+add\s+[^\r\n]*Control\\Lsa[^\r\n]*\bRunAsPPL\b[^\r\n]*\/d\s+0\b|reg(?:\.exe)?\s+add\s+[^\r\n]*SecurityProviders\\WDigest[^\r\n]*\bUseLogonCredential\b[^\r\n]*\/d\s+1\b|ntdsutil(?:\.exe)?\b.*\bifm\b|vssadmin(?:\.exe)?\s+create\s+shadow\b)")),
    ("amsi_bypass", re.compile(r"(?i)\b(?:amsiInitFailed|AmsiUtils|Set-ExecutionPolicy\s+Unrestricted)\b")),
    ("network_tunneling", re.compile(r"(?i)\b(?:netsh(?:\.exe)?\s+interface\s+portproxy\s+add\b|(?:chisel|plink)(?:\.exe)?\b[^\r\n]*\s-[RL]\s|ssh(?:\.exe)?\b[^\r\n]*\s-[RLD]\s|(?:ncat|nc64|nc)(?:\.exe)?\b[^\r\n]*\s(?:-e|-c)\s|\bsocat(?:\.exe)?\b[^\r\n]*EXEC:|Net\.Sockets\.TCPClient\b)")),
    ("cloud_metadata_probe", re.compile(r"(?i)(?:169\.254\.169\.254|168\.63\.129\.16|192\.0\.0\.192|100\.100\.100\.200|fd00:ec2::254|metadata\.google\.internal|metadata\.azure\.internal|metadata\.tencentyun\.com)")),
]

_PS_ENC_RE = re.compile(
    r"(?i)(?:^|\s)[-/](?:ec|e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?)(?:\s+|=|:)[\"']?([A-Za-z0-9+/]{8,}={0,2})[\"']?"
)
_CARET_ESCAPE_RE = re.compile(r"\^([A-Za-z0-9_.:/\\=-])")
_PS_BACKTICK_RE = re.compile(r"`([A-Za-z_])")
_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def normalize_obfuscated_command(command_line: Optional[str]) -> str:
    """Strip common CMD caret (^), empty intra-token quote, and PowerShell backtick (`) obfuscation."""
    if not isinstance(command_line, str) or not command_line:
        return ""
    deobf = re.sub(r"(?<=[A-Za-z0-9-])(?:''|\"\")(?=[A-Za-z0-9-])", "", command_line)
    deobf = _CARET_ESCAPE_RE.sub(r"\1", deobf)
    # Strip decoy backticks outside real PowerShell escapes AND inside contiguous flag/identifier tokens (e.g. -e`n`c, c`e`r`t`u`t`i`l).
    deobf = re.sub(r"(?<=[A-Za-z0-9-/])`([A-Za-z0-9_=-])", r"\1", deobf)
    deobf = re.sub(r"`(?![nrt0`\"'abfv])([A-Za-z_])", r"\1", deobf)
    return deobf


def decode_encoded_powershell(command_line: Optional[str], _depth: int = 0) -> Optional[str]:
    """Safely decode PowerShell -EncodedCommand (even if caret/backtick obfuscated) offline with secret/IP scrubbing."""
    if not isinstance(command_line, str) or not command_line or _depth > 2:
        return None
    m = _PS_ENC_RE.search(command_line)
    if not m:
        deobf = normalize_obfuscated_command(command_line)
        if deobf and deobf != command_line:
            m = _PS_ENC_RE.search(deobf)
    if not m:
        return None
    b64 = m.group(1)
    padded = b64 + ("=" * ((4 - len(b64) % 4) % 4))
    try:
        raw_bytes = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None

    decoded = ""
    # PowerShell -EncodedCommand uses UTF-16LE (often containing NUL odd bytes in ASCII range)
    if len(raw_bytes) >= 2 and len(raw_bytes) % 2 == 0 and raw_bytes[1::2].count(0) >= max(1, len(raw_bytes) // 8):
        try:
            decoded = raw_bytes.decode("utf-16-le")
        except UnicodeDecodeError:
            decoded = ""
    if not decoded:
        try:
            decoded = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            decoded = raw_bytes.decode("utf-16-le", errors="replace")

    cleaned = "".join(ch for ch in decoded if ch.isprintable() or ch in "\r\n\t").strip()
    if not cleaned:
        return None
    sanitized = sanitize_forensic_text(cleaned, redact_public_ips=True)
    nested = decode_encoded_powershell(sanitized, _depth=_depth + 1)
    if nested and nested not in sanitized:
        return f"{sanitized}\n[nested-decoded] {nested}"
    return sanitized


def clamp_process_limit(limit: int) -> int:
    """Validates and clamps process query limit to prevent malformed/injected PowerShell arguments."""
    if isinstance(limit, bool):
        return 15
    try:
        val = float(limit)
    except (TypeError, ValueError, OverflowError):
        return 15
    if not math.isfinite(val):
        return 15
    return max(1, min(int(val), 500))


def analyze_command_line(command_line: Optional[str]) -> Tuple[bool, List[str]]:
    """Classifies a command line, de-obfuscated variants, and decoded -EncodedCommand payloads."""
    if not isinstance(command_line, str) or not command_line:
        return False, []
    matched = [label for label, pattern in SUSPICIOUS_PATTERNS if pattern.search(command_line)]
    deobf = normalize_obfuscated_command(command_line)
    if deobf and deobf != command_line:
        for label, pattern in SUSPICIOUS_PATTERNS:
            if label not in matched and pattern.search(deobf):
                matched.append(f"obfuscated:{label}")
    decoded = decode_encoded_powershell(deobf or command_line)
    if decoded:
        for label, pattern in SUSPICIOUS_PATTERNS:
            if label not in matched and pattern.search(decoded):
                matched.append(f"decoded:{label}")
    return bool(matched), matched


def audit_persistence_records(entries: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Triage startup Run keys, Startup items, and Scheduled Task records offline."""
    analyzed: List[Dict[str, Any]] = []
    flagged_count = 0

    for entry in (entries or ()):
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("Name") or entry.get("name") or "Unnamed")
        location = str(entry.get("Location") or entry.get("location") or "Unknown")
        raw_cmd = str(entry.get("Command") or entry.get("command") or entry.get("Action") or "")
        sig_status = str(entry.get("SignatureStatus") or entry.get("signature_status") or "").strip()

        flagged, reasons = analyze_command_line(raw_cmd)
        decoded_payload = decode_encoded_powershell(normalize_obfuscated_command(raw_cmd) or raw_cmd)

        sig_low = sig_status.lower()
        if sig_low and (
            sig_low in ("invalid", "hashmismatch", "revoked", "tampered")
            or (sig_low not in ("valid", "signed", "microsoft") and "suspicious_staging_path" in reasons)
        ):
            reasons.append(f"untrusted_signature:{sig_low}")
            flagged = True

        severity = (
            "HIGH"
            if (
                sig_low in ("hashmismatch", "revoked", "tampered")
                or any(k in "|".join(reasons) for k in ("encoded_powershell", "defender_tamper", "wmi_persistence", "lolbin", "dynamic_eval", "lsass_credential_dump", "amsi_bypass", "network_tunneling", "cloud_metadata_probe"))
            )
            else ("MEDIUM" if flagged else "INFO")
        )
        if flagged:
            flagged_count += 1

        record: Dict[str, Any] = {
            "Name": sanitize_forensic_text(name, redact_public_ips=True),
            "Location": sanitize_forensic_text(location, redact_public_ips=True),
            "Command": sanitize_forensic_text(raw_cmd, redact_public_ips=True),
            "Severity": severity,
            "Flagged": flagged,
            "Reasons": reasons,
        }
        if sig_status:
            record["SignatureStatus"] = sig_status
        if decoded_payload:
            record["DecodedPayload"] = decoded_payload
        analyzed.append(record)

    analyzed.sort(key=lambda r: (_SEVERITY_RANK.get(r["Severity"], 9), r["Name"]))
    return {
        "total_entries": len(analyzed),
        "flagged_count": flagged_count,
        "entries": analyzed,
    }


def _clamp_ps_timeout(timeout: int, default: int = 15) -> int:
    if isinstance(timeout, bool):
        return default
    try:
        val = float(timeout)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(val):
        return default
    return max(1, min(int(val), 120))


def scan_startup_persistence(timeout: int = 15, runner=None) -> Dict[str, Any]:
    """Read-only Windows startup persistence & custom Scheduled Task triage."""
    safe_timeout = _clamp_ps_timeout(timeout, 15)
    ps_cmd = """
    $items = @()
    $regPaths = @(
        'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
        'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce',
        'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
        'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce'
    )
    foreach ($rp in $regPaths) {
        if (Test-Path $rp) {
            $props = Get-ItemProperty -Path $rp -ErrorAction SilentlyContinue
            if ($props) {
                $props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
                    $items += [PSCustomObject]@{ Name = $_.Name; Location = $rp; Command = [string]$_.Value }
                }
            }
        }
    }
    Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' } | Select-Object -First 40 | ForEach-Object {
        $act = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' ; '
        if ($act) {
            $items += [PSCustomObject]@{ Name = $_.TaskName; Location = "Task:$($_.TaskPath)"; Command = $act }
        }
    }
    $items | ConvertTo-Json -Compress
    """
    exec_fn = runner or subprocess.check_output
    try:
        out = exec_fn(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            text=True,
            encoding="utf-8",
            errors="replace",
            stderr=subprocess.DEVNULL,
            timeout=safe_timeout,
        )
        cleaned_out = (out or "").lstrip("\ufeff").strip()
        if not cleaned_out:
            return {"audit_status": "ok", **audit_persistence_records([])}
        raw = json.loads(cleaned_out)
        raw_items = raw if isinstance(raw, list) else [raw]
        items = [item for item in raw_items if isinstance(item, dict)]
        return {"audit_status": "ok", **audit_persistence_records(items)}
    except Exception as exc:
        logger.warning("scan_startup_persistence failed: %s", sanitize_forensic_text(str(exc), redact_public_ips=True))
        return {
            "audit_status": "unavailable",
            "total_entries": 0,
            "flagged_count": 0,
            "entries": [],
            "error": sanitize_forensic_text(str(exc), redact_public_ips=True),
        }


def audit_persistence_file(file_path: str) -> Dict[str, Any]:
    """Load an exported JSON persistence artifact file offline and triage entries."""
    raw_text = read_safe_text_file(file_path, encoding="utf-8-sig", errors="replace").strip()
    if not raw_text:
        report = audit_persistence_records([])
        report["source_file"] = sanitize_forensic_text(str(file_path), redact_public_ips=True)
        return report
    parsed = json.loads(raw_text)
    if isinstance(parsed, dict) and isinstance(parsed.get("entries"), list):
        items = parsed["entries"]
    elif isinstance(parsed, list):
        items = parsed
    elif isinstance(parsed, dict):
        items = [parsed]
    else:
        items = []
    report = audit_persistence_records(items)
    report["source_file"] = sanitize_forensic_text(str(file_path), redact_public_ips=True)
    return report


def _safe_mem_mb(value: Any) -> float:
    if isinstance(value, bool):
        return 0.0
    try:
        val = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    return round(val, 2) if math.isfinite(val) and val >= 0 else 0.0


def scan_active_processes(limit: int = 15, timeout: int = 15) -> List[Dict[str, Any]]:
    """Gathers running processes, scrubs secrets/public IPs, and flags suspicious process arguments."""
    safe_limit = clamp_process_limit(limit)
    safe_timeout = _clamp_ps_timeout(timeout, 15)
    ps_cmd = (
        f"Get-CimInstance Win32_Process | Select-Object -First {safe_limit} "
        "ProcessId, Name, CommandLine, WorkingSetSize | "
        "ForEach-Object { [PSCustomObject]@{ "
        "PID = $_.ProcessId; Name = $_.Name; CommandLine = $_.CommandLine; "
        "MemoryMB = [math]::Round($_.WorkingSetSize / 1MB, 2) "
        "} } | ConvertTo-Json -Compress"
    )
    processes: List[Dict[str, Any]] = []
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
            raw = json.loads(cleaned_out)
            items = raw if isinstance(raw, list) else [raw]
            for item in items:
                if not isinstance(item, dict):
                    continue
                raw_cmd = item.get("CommandLine") or ""
                flagged, reasons = analyze_command_line(raw_cmd)
                decoded_payload = decode_encoded_powershell(raw_cmd)
                entry: Dict[str, Any] = {
                    "PID": item.get("PID"),
                    "Name": sanitize_forensic_text(str(item.get("Name") or "Unknown"), redact_public_ips=True),
                    "CommandLine": sanitize_forensic_text(raw_cmd),
                    "MemoryMB": _safe_mem_mb(item.get("MemoryMB", 0.0)),
                    "Flagged": flagged,
                    "Reasons": reasons,
                }
                if decoded_payload:
                    entry["DecodedPayload"] = decoded_payload
                processes.append(entry)
    except Exception as exc:
        logger.warning("scan_active_processes failed: %s", sanitize_forensic_text(str(exc), redact_public_ips=True))
    return processes


if __name__ == "__main__":
    procs = scan_active_processes(10)
    print(f"Scanned {len(procs)} processes.")
