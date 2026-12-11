"""
Windows Forensics Toolkit - Artifact & URL Defanger + IOC Extractor + Privacy Sanitizer
Sanitizes malicious URLs, IPs, and email indicators so they can be safely documented in audit reports.
"""

import ipaddress
import os
from pathlib import Path
import re
import stat
import tempfile
from typing import Dict, List, Optional, Union

_UNSET = object()
_MAX_FORENSIC_FILE_BYTES = 64 * 1024 * 1024  # 64 MiB

_SCHEME_RE = re.compile(r"\b(https?)(://)", re.IGNORECASE)
_FTP_RE = re.compile(r"\b(ftp)(://)", re.IGNORECASE)
_WIN_URI_SCHEME_RE = re.compile(
    r"\b(ms-appinstaller|ms-msdt|ms-cxh|ms-cxh-full|ms-officecmd|ms-word|ms-excel|ms-powerpoint|ms-visio|ms-project|ms-access|search-ms|mhtml|search|smb|powershell|jscript|cmd|javascript|vbscript|data)(:(?://)?)",
    re.IGNORECASE,
)
_URL_RE = re.compile(
    r"\b(?:https?|ftp|smb|ms-appinstaller|ms-msdt|ms-cxh|ms-cxh-full|ms-officecmd|ms-word|ms-excel|ms-powerpoint|ms-visio|ms-project|ms-access|search-ms|mhtml)://[^\s'\"<>]+",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")
_BRACKETED_IPV6_RE = re.compile(r"\[([0-9A-Fa-f:.]{2,45})(?:%[A-Za-z0-9_.-]+)?\]")
_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9:.])"
    r"(?:(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|"
    r"::(?:ffff:(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)|"
    r"(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4}|1))"
    r"(?:%[A-Za-z0-9_.-]+)?"
    r"(?![A-Za-z0-9:.])"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_USERINFO_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@?#]+)@")
_NONNUMERIC_PORT_USERINFO_RE = re.compile(
    r"(nonnumeric port:\s*'?)((?!\[REDACTED\b)[^/'\"@\s]+@)",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(
    r"(?i)"
    r"("
    r"(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?(?:(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+)?"
    r"|(?<!-)\b(?:x-auth-token|x-csrf-token|x-xsrf-token|x-goog-api-key|x-api-key|api-key)[\"']?\s*:\s*[\"']?"
    r"|"
    r"(?<!-)\bBearer\s+"
    r"|"
    r"(?<=-)\bBearer\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r"|"
    r"(?<!-)\b(?:Basic|Token|ApiKey|Api-Key)\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED\b|\[REDACTED\b)"
    r"[A-Za-z0-9._\-~+/=]+"
)
_KV_SECRET_KEYS = (
    r"password|passwd|pwd|client[_-]?secret|secret[_-]?key|private[_-]?key|"
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|session[_-]?token|"
    r"id[_-]?token|csrf[_-]?token|x[-_]csrf[-_]token|x?[_-]?csrftoken|"
    r"x?[_-]?xsrf[_-]?token|x-auth-token|x-goog-api-key|x-api-key|"
    r"api[_-]?key|apikey|proxy[_-]?pass(?:word)?|smtp[_-]?pass(?:word)?|"
    r"db[_-]?password|token|secret|auth"
)
_SECRET_KV_RE = re.compile(
    r"(?i)("
    r"(?:^|(?<=[\s(\[{,;\"'=]))--?(?:" + _KV_SECRET_KEYS + r")\s*(?:=|\s+)\s*[\"']?"
    r"|(?<![A-Za-z0-9_-])(?:" + _KV_SECRET_KEYS + r")[\"']?\s*[:=]\s*[\"']?"
    r"|(?<=-)(?<!\bnon-)\b(?:" + _KV_SECRET_KEYS + r")[\"']?\s*[:=]\s*[\"']?(?=(?-i:[^\s&,;'\"\]\)}]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!\[REDACTED\b|(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED\b)([^\s&,;'\"\]\)}]+)"
)
_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}|gsk_[A-Za-z0-9_-]{12,}|"
    r"pplx-[A-Za-z0-9_-]{12,}|nvapi-[A-Za-z0-9_-]{12,}|csk-[A-Za-z0-9_-]{12,}|"
    r"AQ\.[A-Za-z0-9_-]{12,}|SG\.(?:[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]+)?|[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,})|hf_[A-Za-z0-9_-]{12,}|"
    r"gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16})\b"
)
_WIN_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:[\\/]+Users[\\/]+)(?!(?:Public|All\s+Users|Default(?:\s+User)?|<USER>|\[REDACTED-USER\])(?:[\\/\]}\"',;)\s]|$))([^\\/:*?\"<>|\r\n;'\}\]),]+)"
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$|[\]}\",;')\s]))([^/\s\\:*?\"<>|\r\n;\}\]),]+)"
)


def defang_indicator(text: str) -> str:
    """Defangs URLs (any case), dangerous Windows URIs, domains, emails, and IPs."""
    if text is None:
        return ""
    if not isinstance(text, str):
        text = str(text)
    text = _SCHEME_RE.sub(lambda m: ("hxxps" if m.group(1).lower() == "https" else "hxxp") + m.group(2), text)
    text = _FTP_RE.sub(r"fxp\2", text)
    text = _WIN_URI_SCHEME_RE.sub(lambda m: f"{m.group(1)}[{m.group(2)}]", text)
    text = re.sub(r"(?<=[A-Za-z0-9-])\.(?=[A-Za-z0-9-])", "[.]", text)
    text = text.replace("@", "[at]")
    return text


def refang_indicator(text: str) -> str:
    """Restores defanged indicators back to original state."""
    if text is None:
        return ""
    if not isinstance(text, str):
        text = str(text)
    text = re.sub(r"\bhxxps?://", lambda m: m.group(0).lower().replace("hxxp", "http"), text, flags=re.IGNORECASE)
    text = re.sub(r"\bfxp://", "ftp://", text, flags=re.IGNORECASE)
    text = re.sub(
        r"\b(ms-appinstaller|ms-msdt|ms-cxh|ms-cxh-full|ms-officecmd|ms-word|ms-excel|ms-powerpoint|ms-visio|ms-project|ms-access|search-ms|mhtml|search|smb|powershell|jscript|cmd|javascript|vbscript|data)\[(://|:)\]",
        r"\1\2",
        text,
        flags=re.IGNORECASE,
    )
    text = text.replace("[.]", ".")
    text = text.replace("[at]", "@")
    return text


def _clean_extracted_url(url: str) -> str:
    trimmed = url.rstrip(".,;:]}")
    while trimmed.endswith(")") and trimmed.count(")") > trimmed.count("("):
        trimmed = trimmed[:-1].rstrip(".,;:]}")
    return trimmed


def extract_iocs(text: str, defang: bool = True) -> Dict[str, List[str]]:
    """Extracts unique URLs, IPv4 addresses, emails, and SHA-256 hashes from raw forensic text."""
    if text is None:
        text = ""
    elif not isinstance(text, str):
        text = str(text)
    # Scrub embedded URL userinfo and query/token credentials before saving or defanging.
    urls = sorted(set(_scrub_credentials(_clean_extracted_url(u)) for u in _URL_RE.findall(text) if _clean_extracted_url(u)))
    valid_ipv4s: List[str] = []
    for tok in set(_IPV4_RE.findall(text)):
        try:
            ipaddress.IPv4Address(tok)
            valid_ipv4s.append(tok)
        except ValueError:
            continue
    ipv4s = sorted(valid_ipv4s)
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
    ipaddress.ip_network("0.0.0.0/8"),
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
    if not isinstance(ip_str, str) or not ip_str.strip():
        return False
    candidate = ip_str.strip().strip("[]").split("%", 1)[0]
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
    ip_str = match.group(1)
    return ip_str if is_local_ip(ip_str) else "[REDACTED-IP]"


def _redact_public_ipv6(match: re.Match) -> str:
    raw_full = match.group(0)
    tok = (match.group(1) if match.lastindex else raw_full).strip("[]").split("%", 1)[0]
    try:
        ipaddress.IPv6Address(tok)
    except ValueError:
        return raw_full
    return raw_full if is_local_ip(tok) else "[REDACTED-IP]"


def _scrub_credentials(text: str) -> str:
    """Scrub URL/http.client userinfo, bearer/KV secrets, and provider token prefixes without mutating IPs."""
    cleaned = _NONNUMERIC_PORT_USERINFO_RE.sub(r"\1[REDACTED]@", text)
    cleaned = _USERINFO_RE.sub(r"\1[REDACTED]@", cleaned)
    cleaned = _BEARER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _SECRET_KV_RE.sub(r"\1[REDACTED]", cleaned)
    return _TOKEN_PREFIX_RE.sub("[REDACTED]", cleaned)


def sanitize_forensic_text(text: object, redact_public_ips: bool = True) -> str:
    """Scrubs URL/http.client creds, bearer/provider API tokens, user profiles, and public IPv4/IPv6."""
    if text is None:
        return ""
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return ""
    cleaned = _scrub_credentials(text)
    cleaned = _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)
    cleaned = _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)
    if redact_public_ips:
        cleaned = _BRACKETED_IPV6_RE.sub(_redact_public_ipv6, cleaned)
        cleaned = _IPV6_CANDIDATE_RE.sub(_redact_public_ipv6, cleaned)
        cleaned = _IPV4_RE.sub(_redact_public_ip, cleaned)
    return cleaned


def _coerce_safe_path_str(path: object) -> Optional[str]:
    """Coerce str/PathLike via os.fspath; return None on non-PathLike, empty, or control-char inputs."""
    if path is None:
        return None
    try:
        raw = os.fspath(path)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if not isinstance(raw, str):
        return None
    if not raw.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return None
    return raw


def is_symlink_or_reparse(path: Union[str, Path, None]) -> bool:
    """Return True (fail-closed on blank/invalid/control/OSError paths) if *path* is a symlink or NTFS junction."""
    s = _coerce_safe_path_str(path)
    if s is None:
        return True
    try:
        if os.path.islink(s):
            return True
    except OSError:
        return True
    try:
        st = os.lstat(s)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(getattr(st, "st_mode", 0)):
        return True
    if not (getattr(st, "st_file_attributes", 0) & 0x400):
        return False
    tag = getattr(st, "st_reparse_tag", 0)
    return tag in (0, 0xA0000003, 0xA000000C)


def has_symlink_or_reparse_ancestor(path: Union[str, Path, None]) -> bool:
    """Return True (fail-closed on blank/control/invalid paths) if any ancestor directory is a symlink or NTFS junction."""
    raw = _coerce_safe_path_str(path)
    if raw is None:
        return True
    try:
        parents = Path(os.path.abspath(raw)).parents
    except (OSError, ValueError):
        return True
    for anc in parents:
        if anc != anc.parent and is_symlink_or_reparse(str(anc)):
            return True
    return False


def validate_safe_input_path(path: Union[str, Path], max_bytes: Optional[int] = _UNSET) -> Path:  # type: ignore[assignment]
    """Validate a local forensic artifact path (reject control chars, symlinks/junctions, non-regular files, and oversized files)."""
    raw = _coerce_safe_path_str(path)
    if raw is None:
        raise ValueError("Invalid file path: empty, non-path, or contains control characters.")
    if is_symlink_or_reparse(raw):
        raise ValueError(f"Refusing symlink or reparse file path: {sanitize_forensic_text(raw, redact_public_ips=True)}")
    if has_symlink_or_reparse_ancestor(raw):
        raise ValueError(
            f"Refusing symlink or reparse ancestor directory: {sanitize_forensic_text(str(Path(raw).parent), redact_public_ips=True)}"
        )
    target = Path(raw)
    if isinstance(max_bytes, bool):
        raise ValueError("max_bytes must be a positive integer.")
    cap: Optional[int] = _MAX_FORENSIC_FILE_BYTES if max_bytes is _UNSET else max_bytes
    if cap is not None and (not isinstance(cap, int) or cap <= 0):
        raise ValueError("max_bytes must be a positive integer.")
    if os.path.lexists(raw):
        try:
            st = os.lstat(raw)
        except OSError as exc:
            raise ValueError(
                f"Unable to inspect path {sanitize_forensic_text(raw, redact_public_ips=True)}: "
                f"{sanitize_forensic_text(str(exc), redact_public_ips=True)}"
            ) from exc
        st_mode = getattr(st, "st_mode", None)
        if isinstance(st_mode, int) and not (stat.S_ISREG(st_mode) or stat.S_ISDIR(st_mode)):
            raise ValueError(f"Refusing non-regular file path: {sanitize_forensic_text(raw, redact_public_ips=True)}")
        if cap is not None and isinstance(st_mode, int) and stat.S_ISREG(st_mode) and getattr(st, "st_size", 0) > cap:
            raise ValueError(f"Input file exceeds size cap ({cap} bytes): {sanitize_forensic_text(raw, redact_public_ips=True)}")
    return target


def read_safe_text_file(
    path: Union[str, Path],
    *,
    max_bytes: int = _MAX_FORENSIC_FILE_BYTES,
    encoding: str = "utf-8-sig",
    errors: str = "replace",
) -> str:
    """Safely read a regular text file after symlink/ancestor guards, lstat/fstat S_ISREG, TOCTOU parity, and size caps."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer.")
    limit = int(max_bytes)
    target = validate_safe_input_path(path, max_bytes=limit)
    raw = str(target)
    try:
        st = os.lstat(raw)
    except FileNotFoundError:
        raise FileNotFoundError(f"File not found: {sanitize_forensic_text(raw, redact_public_ips=True)}")
    except OSError as exc:
        raise ValueError(
            f"Unable to inspect file {sanitize_forensic_text(raw, redact_public_ips=True)}: "
            f"{sanitize_forensic_text(str(exc), redact_public_ips=True)}"
        ) from exc
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing non-regular file path: {sanitize_forensic_text(raw, redact_public_ips=True)}")
    if getattr(st, "st_size", 0) > limit:
        raise ValueError(f"Input file exceeds size cap ({limit} bytes): {sanitize_forensic_text(raw, redact_public_ips=True)}")
    try:
        with open(raw, "rb") as handle:
            fst = os.fstat(handle.fileno())
            if not stat.S_ISREG(fst.st_mode):
                raise ValueError(f"Refusing non-regular file descriptor: {sanitize_forensic_text(raw, redact_public_ips=True)}")
            if hasattr(st, "st_dev") and hasattr(st, "st_ino") and (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                raise ValueError(f"File changed between validation and open (TOCTOU): {sanitize_forensic_text(raw, redact_public_ips=True)}")
            if getattr(fst, "st_size", 0) > limit:
                raise ValueError(f"Input file exceeds size cap ({limit} bytes): {sanitize_forensic_text(raw, redact_public_ips=True)}")
            data = handle.read(limit + 1)
    except OSError as exc:
        raise OSError(
            f"Unable to read file {sanitize_forensic_text(raw, redact_public_ips=True)}: "
            f"{sanitize_forensic_text(str(exc), redact_public_ips=True)}"
        ) from exc
    if len(data) > limit:
        raise ValueError(f"Input file exceeds size cap ({limit} bytes): {sanitize_forensic_text(raw, redact_public_ips=True)}")
    return data.decode(encoding, errors=errors)


def atomic_write_text(path: Union[str, Path], content: str) -> Path:
    """Atomically write UTF-8 text (fsynced) after rejecting symlink/reparse files or ancestor directories."""
    raw = _coerce_safe_path_str(path)
    if raw is None:
        raise ValueError("Invalid output path: empty, non-path, or contains control characters.")
    if is_symlink_or_reparse(raw):
        raise ValueError(f"Refusing to overwrite symlink or reparse file: {sanitize_forensic_text(raw, redact_public_ips=True)}")
    if has_symlink_or_reparse_ancestor(raw):
        raise ValueError(
            f"Refusing to write inside symlink or reparse directory: {sanitize_forensic_text(str(Path(raw).parent), redact_public_ips=True)}"
        )
    dest = Path(raw)
    parent = dest.parent if (dest.parent and str(dest.parent) not in ("", ".")) else Path(".")
    parent.mkdir(parents=True, exist_ok=True)
    if is_symlink_or_reparse(parent) or has_symlink_or_reparse_ancestor(raw):
        raise ValueError(f"Refusing to write inside symlink or reparse directory: {sanitize_forensic_text(str(parent), redact_public_ips=True)}")
    fd, tmp_path = tempfile.mkstemp(dir=str(parent), prefix=".wft_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        if is_symlink_or_reparse(raw) or is_symlink_or_reparse(parent) or has_symlink_or_reparse_ancestor(raw):
            raise ValueError(f"Refusing to overwrite symlink or reparse file/directory: {sanitize_forensic_text(raw, redact_public_ips=True)}")
        os.replace(tmp_path, str(dest))
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return dest


if __name__ == "__main__":
    sample = "Download payload from Https://malicious-site.example.com/bad.exe or 192.168.1.1 or evil@phish.com"
    defanged = defang_indicator(sample)
    print("Original: ", sample)
    print("Defanged: ", defanged)
