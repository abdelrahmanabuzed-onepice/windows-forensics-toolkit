"""
Windows Forensics Toolkit - System Hardening Auditor
Checks host defense posture: Defender real-time protection, Firewall status, and signature freshness.
Read-only audit — never modifies firewall, Defender, or registry state.
"""

import json
import math
import subprocess
from typing import Any, Dict, List

from file_defanger import sanitize_forensic_text


def evaluate_defense_posture(details: Dict[str, Any]) -> Dict[str, Any]:
    """Strictly evaluates boolean defense states and computes a 0-100 posture score.

    Avoids the Python truthiness pitfall where strings like 'Unknown' evaluate to True.
    """
    if not isinstance(details, dict):
        return _unavailable_defense_report("Defense telemetry details must be a dict mapping.")
    av_enabled = details.get("AntivirusEnabled") is True
    rtp_enabled = details.get("RealTimeProtection") is True
    fw_domain = details.get("FirewallDomain") is True
    fw_private = details.get("FirewallPrivate") is True
    fw_public = details.get("FirewallPublic") is True

    sig_age = details.get("SignatureAgeDays")
    sig_fresh = (
        isinstance(sig_age, (int, float))
        and not isinstance(sig_age, bool)
        and math.isfinite(sig_age)
        and 0 <= sig_age <= 7
    )

    score = 0
    if av_enabled:
        score += 20
    if rtp_enabled:
        score += 30
    if sig_fresh:
        score += 10
    if fw_domain:
        score += 10
    if fw_private:
        score += 15
    if fw_public:
        score += 15

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 30:
        grade = "D"
    else:
        grade = "F"

    recommendations: List[str] = []
    if not av_enabled or not rtp_enabled:
        recommendations.append("Enable Microsoft Defender Antivirus and Real-Time Protection.")
    if not sig_fresh:
        recommendations.append("Update antivirus threat intelligence signatures (Update-MpSignature).")
    if not (fw_domain and fw_private and fw_public):
        recommendations.append("Enable Windows Defender Firewall across Domain, Private, and Public profiles.")
    if details.get("UacEnabled") is False:
        recommendations.append("Enable Windows User Account Control (UAC) prompt enforcement (EnableLUA=1).")
    if details.get("ControlledFolderAccess") is False:
        recommendations.append("Enable Microsoft Defender Controlled Folder Access to guard sensitive directories.")
    if details.get("LsaRunAsPPL") in (False, 0):
        recommendations.append("Enable LSASS Protected Process Light (RunAsPPL=1) to mitigate credential dumping.")
    if details.get("WDigestUseLogonCredential") in (1, True):
        recommendations.append("Disable WDigest cleartext logon credential caching (UseLogonCredential=0).")
    if details.get("TamperProtection") is False:
        recommendations.append("Enable Microsoft Defender Tamper Protection (IsTamperProtected) against security tampering.")
    if details.get("PowerShellScriptBlockLogging") is False:
        recommendations.append("Enable PowerShell Script Block Logging (Event ID 4104) for command forensics visibility.")
    if details.get("Smb1Enabled") is True:
        recommendations.append("Disable legacy SMBv1 protocol (Set-SmbServerConfiguration -EnableSMB1Protocol $false) to mitigate EternalBlue-class lateral movement.")
    if details.get("NetworkProtectionEnabled") is False:
        recommendations.append("Enable Microsoft Defender Network Protection (Set-MpPreference -EnableNetworkProtection Enabled) to block outbound malicious C2/phishing connections.")
    if details.get("PuaProtection") is False:
        recommendations.append("Enable Microsoft Defender Potentially Unwanted Application blocking (Set-MpPreference -PUAProtection Enabled).")
    if details.get("CredentialGuard") is False:
        recommendations.append("Enable Windows Defender Credential Guard (LsaCfgFlags=1) to isolate NTLM and Kerberos credentials in VBS.")

    return {
        "audit_status": "ok",
        "defender_active": rtp_enabled,
        "firewall_all_active": fw_domain and fw_private and fw_public,
        "signature_fresh": sig_fresh,
        "hardening_score": score,
        "hardening_grade": grade,
        "recommendations": recommendations,
        "details": details,
    }


def _unavailable_defense_report(reason: str) -> Dict[str, Any]:
    """Return an honest unavailable defense state rather than fabricating score 0 / F."""
    return {
        "audit_status": "unavailable",
        "defender_active": None,
        "firewall_all_active": None,
        "signature_fresh": None,
        "hardening_score": None,
        "hardening_grade": "UNKNOWN",
        "recommendations": [
            "Defense telemetry could not be retrieved; inspect Windows Security Center manually or retry with local permissions."
        ],
        "details": {},
        "error": sanitize_forensic_text(reason, redact_public_ips=True),
    }


def audit_host_defense(timeout: int = 15, runner=None) -> Dict[str, Any]:
    """Audits Windows Defender and Firewall defense states (read-only)."""
    if isinstance(timeout, bool):
        safe_timeout = 15
    else:
        try:
            raw_t = float(timeout)
            safe_timeout = max(1, min(int(raw_t), 120)) if math.isfinite(raw_t) else 15
        except (TypeError, ValueError, OverflowError):
            safe_timeout = 15
    ps_cmd = """
    $defender = Get-MpComputerStatus -ErrorAction SilentlyContinue
    $mpPref = Get-MpPreference -ErrorAction SilentlyContinue
    $firewall = Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled
    $uacKey = Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -ErrorAction SilentlyContinue
    $lsaKey = Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name RunAsPPL -ErrorAction SilentlyContinue
    $wdigestKey = Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\SecurityProviders\\WDigest' -Name UseLogonCredential -ErrorAction SilentlyContinue
    $lsaCfgKey = Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name LsaCfgFlags -ErrorAction SilentlyContinue
    $psLogKey = Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue
    $smbCfg = Get-SmbServerConfiguration -ErrorAction SilentlyContinue

    [PSCustomObject]@{
        AntivirusEnabled = if ($defender) { [bool]$defender.AntivirusEnabled } else { $null }
        RealTimeProtection = if ($defender) { [bool]$defender.RealTimeProtectionEnabled } else { $null }
        TamperProtection = if ($defender -and $null -ne $defender.IsTamperProtected) { [bool]$defender.IsTamperProtected } else { $null }
        SignatureAgeDays = if ($defender) { $defender.AntivirusSignatureAge } else { $null }
        FirewallDomain = if ($firewall) { [bool](($firewall | Where-Object { $_.Name -eq 'Domain' }).Enabled) } else { $null }
        FirewallPrivate = if ($firewall) { [bool](($firewall | Where-Object { $_.Name -eq 'Private' }).Enabled) } else { $null }
        FirewallPublic = if ($firewall) { [bool](($firewall | Where-Object { $_.Name -eq 'Public' }).Enabled) } else { $null }
        UacEnabled = if ($null -ne $uacKey.EnableLUA) { [bool]($uacKey.EnableLUA -eq 1) } else { $null }
        ControlledFolderAccess = if ($mpPref -and $null -ne $mpPref.EnableControlledFolderAccess) { [bool]($mpPref.EnableControlledFolderAccess -eq 1) } else { $null }
        LsaRunAsPPL = if ($null -ne $lsaKey -and $null -ne $lsaKey.RunAsPPL) { [bool]($lsaKey.RunAsPPL -ge 1) } else { $null }
        WDigestUseLogonCredential = if ($null -ne $wdigestKey -and $null -ne $wdigestKey.UseLogonCredential) { [int]$wdigestKey.UseLogonCredential } else { $null }
        PowerShellScriptBlockLogging = if ($null -ne $psLogKey -and $null -ne $psLogKey.EnableScriptBlockLogging) { [bool]($psLogKey.EnableScriptBlockLogging -eq 1) } else { $null }
        Smb1Enabled = if ($smbCfg -and $null -ne $smbCfg.EnableSMB1Protocol) { [bool]$smbCfg.EnableSMB1Protocol } else { $null }
        NetworkProtectionEnabled = if ($mpPref -and $null -ne $mpPref.EnableNetworkProtection) { [bool]($mpPref.EnableNetworkProtection -eq 1) } else { $null }
        PuaProtection = if ($mpPref -and $null -ne $mpPref.PUAProtection) { [bool]($mpPref.PUAProtection -eq 1) } else { $null }
        CredentialGuard = if ($null -ne $lsaCfgKey -and $null -ne $lsaCfgKey.LsaCfgFlags) { [bool]($lsaCfgKey.LsaCfgFlags -ge 1) } else { $null }
    } | ConvertTo-Json -Compress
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
            return _unavailable_defense_report("Empty defense telemetry response from PowerShell.")
        data = json.loads(cleaned_out)
        if not isinstance(data, dict):
            return _unavailable_defense_report("Unexpected non-object telemetry payload.")
        core_keys = ("AntivirusEnabled", "RealTimeProtection", "FirewallDomain", "FirewallPrivate", "FirewallPublic")
        if all(data.get(k) is None for k in core_keys):
            return _unavailable_defense_report("Defender and Firewall telemetry both returned null.")
        report = evaluate_defense_posture(data)
        if any(data.get(k) is None for k in core_keys):
            report["audit_status"] = "partial"
        return report
    except Exception as exc:
        return _unavailable_defense_report(str(exc))


if __name__ == "__main__":
    print(json.dumps(audit_host_defense(), indent=2))
