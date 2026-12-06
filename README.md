# Windows Forensics & Incident Response Toolkit 🔍🛡️
## Lightweight System Auditing, Event Telemetry & Indicator Defanging for Windows

[![Platform: Windows](https://img.shields.io/badge/Platform-Windows_10%2F11%2FServer-blue.svg)](https://microsoft.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A clean, standalone incident response and forensics toolkit engineered in Python and PowerShell. It assists system administrators and security analysts in triaging host defenses, inspecting running processes for anomalous execution, parsing failed logon events, and defanging threat indicators for reporting.

---

## ⚡ Features

- **🛡️ Defense Posture Audit:** Verifies Windows Defender real-time protection, UAC, Controlled Folder Access, and firewall profile status—returning explicit `unavailable` (`UNKNOWN`) instead of false zero scores when telemetry cannot be queried.
- **⚡ Process Telemetry:** Scans active processes, recursively decodes PowerShell `-EncodedCommand` Base64 stages, and flags LOLBins, `defender_tamper` (`vssadmin delete shadows`, `Set-MpPreference`), and URI script loaders.
- **📋 Event Log Auditing:** Parses Windows Security/System events offline or live (`1102`, `4732`, `7045`, `4625` brute-force spikes) with sanitized Markdown/JSON export.
- **🔒 Indicator Defanging:** Safely neutralizes URLs, emails, `ms-appinstaller:`/`ms-msdt:`/`vbscript:` schemes, credentials, Windows user profiles, and public IPv4/IPv6 addresses.

---

## 📦 Project Structure

```
windows-forensics-toolkit/
├── event_auditor.py       # Windows Event Log analysis
├── process_sentinel.py    # Active process inspection and flag detection
├── system_hardening.py    # Defender and Firewall posture check
├── file_defanger.py       # Indicator sanitization (URL/IP defanger)
├── main.py                # Unified CLI runner
└── requirements.txt       # Dependencies (uses Python stdlib)
```

---

## 🛠️ Usage

```bash
# Run complete system audit (or JSON output)
python main.py --audit-all
python main.py --audit-all --json
python main.py --audit-all --markdown --out report.md

# Check running processes
python main.py --processes --limit 20

# Defang, refang, or extract IOCs from raw text
python main.py --defang "http://malicious-domain.com/payload.exe"
python main.py --extract-iocs "C2 http://evil.example/a.exe from 198.51.100.2"
```

### Run Tests
```bash
python -m pytest -W error -q
```

---

## 👤 Author & Bilingual Summary (نبذة عربية)
**Abdelrahman Abouzed**  
- GitHub: [@abdelrahmanabuzed-onepice](https://github.com/abdelrahmanabuzed-onepice)  
- Portfolio Hub: [Windows Forensics Toolkit Overview](https://abdelrahmanabuzed-onepice.github.io/#windows-forensics-toolkit)  
- Related Tools: [BugHunter AI](https://github.com/abdelrahmanabuzed-onepice/bughunter-ai) • [LogPulse Forensics](https://github.com/abdelrahmanabuzed-onepice/logpulse-forensics)  
- Email: [abdelrahman.abuzed@gmail.com](mailto:abdelrahman.abuzed@gmail.com)

**بالعربية:** أداة التحليل الجنائي الرقمي والاستجابة للحوادث على نظام ويندوز لفحص العمليات المشبوهة، فك تشفير أوامر PowerShell، تحليل سجلات الأحداث الأمنية، وتطهير الروابط الضارة.
