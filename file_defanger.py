"""
Windows Forensics Toolkit - Artifact & URL Defanger + IOC Extractor + Privacy Sanitizer
Sanitizes malicious URLs, IPs, and email indicators so they can be safely documented in audit reports.
"""

import ipaddress
import re
from typing import Dict, List

_SCHEME_RE = re.compile(r"\b(https?)(://)", re.IGNORECASE)
_FTP_RE = re.compile(r"\b(ftp)(://)", re.IGNORECASE)
_WIN_URI_SCHEME_RE = re.compile(r"\b(ms-appinstaller|ms-msdt|search-ms|smb|javascript|vbscript|data)(:(?://)?)", re.IGNORECASE)
_URL_RE = re.compile(r"\b(?:https?|ftp|smb|ms-appinstaller)://[^\s'\"<>]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9:.])"
    r"(?:(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|"
    r"::(?:ffff:(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)|"
    r"(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4}|1))"
    r"(?![A-Za-z0-9:.])"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_USERINFO_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@]+)@")
_BEARER_RE = re.compile(
    r"(?i)"
    r"("
    r"(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?(?:(?:Bearer|Basic|Token)\s+)?"
    r"|"
    r"\bBearer\s+"
    r"|"
    r"\b(?:Basic|Token)\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_\-~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!(?:Bearer|Basic|Token)\s+\[REDACTED\b|\[REDACTED\b)"
    r"[A-Za-z0-9._\-~+/=]+"
)
_SECRET_KV_RE = re.compile(
    r"(?i)((?:--|\b)(?:password|passwd|pwd|client_secret|secret_key|access_token|refresh_token|auth_token|token|secret|x-goog-api-key|x-api-key|api[_-]?key|apikey|auth)[\"']?\s*[:=]\s*[\"']?)"
    r"(?!\[REDACTED\b)([^\s,;'\"]+)"
)
_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}|gsk_[A-Za-z0-9_-]{12,}|"
    r"pplx-[A-Za-z0-9_-]{12,}|nvapi-[A-Za-z0-9_-]{12,}|csk-[A-Za-z0-9_-]{12,}|"
    r"AQ\.[A-Za-z0-9_-]{12,}|SG\.[A-Za-z0-9._-]{12,}|hf_[A-Za-z0-9]{12,}|"
    r"gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16})\b"
)
_WIN_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:[\\/]+Users[\\/]+)(?!(?:Public|All\s+Users|Default(?:\s+User)?|\[REDACTED-USER\])(?:[\\/]|$))([^\\/:*?\"<>|\r\n;']+)"
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!\[REDACTED-USER\])([^/\s\\:*?\"<>|\r\n]+)"
)


def defang_indicator(text: str) -> str:
    """Defangs URLs (any case), dangerous Windows URIs, domains, emails, and IPs."""
    text = _SCHEME_RE.sub(lambda m: ("hxxps" if m.group(1).lower() == "https" else "hxxp") + m.group(2), text)
    text = _FTP_RE.sub(r"fxp\2", text)
    text = _WIN_URI_SCHEME_RE.sub(lambda m: f"{m.group(1)}[{m.group(2)}]", text)
    text = re.sub(r"(?<=[A-Za-z0-9-])\.(?=[A-Za-z0-9-])", "[.]", text)
    text = text.replace("@", "[at]")
    return text


def refang_indicator(text: str) -> str:
    """Restores defanged indicators back to original state."""
    text = re.sub(r"\bhxxps?://", lambda m: m.group(0).lower().replace("hxxp", "http"), text, flags=re.IGNORECASE)
    text = re.sub(r"\bfxp://", "ftp://", text, flags=re.IGNORECASE)
    text = re.sub(r"\b(ms-appinstaller|ms-msdt|search-ms|smb|javascript|vbscript|data)\[(://|:)\]", r"\1\2", text, flags=re.IGNORECASE)
    text = text.replace("[.]", ".")
    text = text.replace("[at]", "@")
    return text


def extract_iocs(text: str, defang: bool = True) -> Dict[str, List[str]]:
    """Extracts unique URLs, IPv4 addresses, emails, and SHA-256 hashes from raw forensic text."""
    # Scrub embedded credentials inside extracted URLs before saving or defanging.
    urls = sorted(set(_USERINFO_RE.sub(r"\1[REDACTED]@", u) for u in _URL_RE.findall(text)))
    ipv4s = sorted(set(_IPV4_RE.findall(text)))
    emails = sorted(set(_EMAIL_RE.findall(text)))
    sha256s = sorted(set(h.lower() for h in _SHA256_RE.findall(text)))

    if defang:
        urls = [defang_indicator(u) for u in urls]
        ipv4s = [defang_indicator(ip) for ip in ipv4s]
        emails = [defang_indicator(e) for e in emails]

    return {
        "urls": urls,
        "ipv4": ipv4s,
        "emails": emails,
        "sha256": sha256s,
    }


_LOCAL_IPV4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
)

_LOCAL_IPV6_NETS = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
)


def is_local_ip(ip_str: str) -> bool:
    """Return True if *ip_str* is an explicit RFC1918/loopback/link-local/ULA address."""
    candidate = ip_str.strip("[]").split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address):
        mapped = addr.ipv4_mapped
        if mapped is not None:
            addr = mapped
    if addr.is_unspecified:
        return True
    if isinstance(addr, ipaddress.IPv6Address):
        return any(addr in net for net in _LOCAL_IPV6_NETS)
    return any(addr in net for net in _LOCAL_IPV4_NETS)


def _redact_public_ip(match: re.Match) -> str:
    ip_str = match.group(0)
    return ip_str if is_local_ip(ip_str) else "[REDACTED-IP]"


def _redact_public_ipv6(match: re.Match) -> str:
    ip_str = match.group(0)
    try:
        ipaddress.IPv6Address(ip_str.strip("[]").split("%", 1)[0])
    except ValueError:
        return ip_str
    return ip_str if is_local_ip(ip_str) else "[REDACTED-IP]"


def sanitize_forensic_text(text: str, redact_public_ips: bool = True) -> str:
    """Scrubs URL creds, bearer/provider API tokens, Windows user profiles, and public IPv4/IPv6."""
    if not text:
        return ""
    cleaned = _USERINFO_RE.sub(r"\1[REDACTED]@", text)
    cleaned = _BEARER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _SECRET_KV_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _TOKEN_PREFIX_RE.sub("[REDACTED]", cleaned)
    cleaned = _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)
    cleaned = _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)
    if redact_public_ips:
        cleaned = _IPV6_CANDIDATE_RE.sub(_redact_public_ipv6, cleaned)
        cleaned = _IPV4_RE.sub(_redact_public_ip, cleaned)
    return cleaned


if __name__ == "__main__":
    sample = "Download payload from Https://malicious-site.example.com/bad.exe or 192.168.1.1 or evil@phish.com"
    defanged = defang_indicator(sample)
    print("Original: ", sample)
    print("Defanged: ", defanged)
