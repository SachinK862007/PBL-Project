"""URL validation for SecureBrowse.

Deliberately strict and deterministic: every rejection carries a stable reason
code so the extension can show a real explanation instead of a generic error.
No network access happens here, and nothing in this module resolves DNS.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_INPUT_LENGTH = 2048
ALLOWED_SCHEMES = {"http", "https"}
BLOCKED_SCHEMES = {"javascript", "data", "file", "blob", "about", "chrome", "view-source", "vbscript"}

# A hostname label: alphanumeric, may contain hyphens but must not start/end with one.
_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.\-_]*[a-z0-9])?$")
_PORT_RE = re.compile(r"^\d{1,5}$")

REASON_CODES = {
    "empty": "No URL was supplied.",
    "not_string": "The URL must be text.",
    "too_long": "The URL is too long to be evaluated safely.",
    "whitespace": "URLs cannot contain spaces or line breaks.",
    "control_chars": "The URL contains control characters.",
    "bad_scheme": "Only http and https links can be analysed.",
    "blocked_scheme": "That link type is not a website address.",
    "no_host": "The URL has no domain or IP address.",
    "bad_host": "The domain contains characters that are not allowed.",
    "bad_port": "The port number is not valid.",
    "bad_brackets": "The URL has unbalanced brackets.",
    "single_label": "The URL has no top-level domain (for example .com).",
    "bad_ip": "The address looks like an IP address but is not valid.",
}


@dataclass(frozen=True)
class ParsedURL:
    """A validated, minimally normalised view of a URL."""

    original: str
    scheme: str
    host: str
    port: int | None
    path: str
    query: str
    fragment: str
    is_ip: bool
    ip_version: int | None
    has_explicit_port: bool
    is_punycode: bool

    @property
    def registrable_domain(self) -> str:
        from .url_normalizer import registrable_domain

        return registrable_domain(self.host)

    @property
    def host_without_port(self) -> str:
        return self.host


@dataclass(frozen=True)
class ValidationResult:
    ok: bool
    parsed: ParsedURL | None = None
    reason_code: str | None = None
    message: str | None = None

    def as_dict(self) -> dict:
        if not self.ok:
            return {
                "ok": False,
                "reason_code": self.reason_code,
                "message": self.message,
            }
        assert self.parsed is not None
        p = self.parsed
        return {
            "ok": True,
            "scheme": p.scheme,
            "host": p.host,
            "port": p.port,
            "is_ip": p.is_ip,
            "is_punycode": p.is_punycode,
            "has_explicit_port": p.has_explicit_port,
        }


def _fail(code: str) -> ValidationResult:
    return ValidationResult(ok=False, reason_code=code, message=REASON_CODES.get(code, code))


def _is_valid_ip(host: str) -> tuple[bool, int | None]:
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError:
        return False, None
    return True, parsed.version


def validate_url(raw: object) -> ValidationResult:
    """Validate a candidate URL string.

    Accepts bare domains (``example.com``) by assuming ``https``. Rejects
    non-http(s) schemes, malformed hosts, lookalike-but-invalid IPs and input
    that is too long or contains control characters.
    """
    if raw is None:
        return _fail("empty")
    if not isinstance(raw, str):
        return _fail("not_string")

    candidate = raw.strip()
    if not candidate:
        return _fail("empty")
    if len(candidate) > MAX_INPUT_LENGTH:
        return _fail("too_long")
    if any(ch in candidate for ch in "\r\n\t"):
        return _fail("whitespace")
    if " " in candidate:
        return _fail("whitespace")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        return _fail("control_chars")

    # Scheme detection: only treat text before "://" as a scheme when present.
    if "://" in candidate:
        scheme_guess = candidate.split("://", 1)[0].lower()
        if scheme_guess in BLOCKED_SCHEMES:
            return _fail("blocked_scheme")
        if scheme_guess not in ALLOWED_SCHEMES:
            return _fail("bad_scheme")
        normalised = candidate
    else:
        lowered = candidate.lower()
        if ":" in candidate.split("/", 1)[0] and candidate.split("/", 1)[0].count(":") != 1:
            return _fail("bad_scheme")
        if "@" not in candidate and ":" in candidate and lowered.split(":", 1)[0] in BLOCKED_SCHEMES:
            return _fail("blocked_scheme")
        normalised = "https://" + candidate

    if normalised.count("[") != normalised.count("]"):
        return _fail("bad_brackets")

    try:
        split = urlsplit(normalised)
    except ValueError:
        return _fail("bad_host")

    scheme = split.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        return _fail("bad_scheme")

    try:
        port = split.port
    except ValueError:
        return _fail("bad_port")

    host = (split.hostname or "").strip().rstrip(".").lower()
    if not host:
        return _fail("no_host")

    is_ip, ip_version = _is_valid_ip(host)
    if not is_ip:
        # Looks numeric but is not a valid IP (e.g. 999.1.1.1) -> reject.
        if re.fullmatch(r"[0-9.]+", host):
            return _fail("bad_ip")
        if not _HOST_RE.match(host):
            return _fail("bad_host")
        if "_" in host and not host.startswith("_"):
            # Underscores are legal in some DNS names but not in hostnames we
            # are willing to assess; reject rather than guess.
            return _fail("bad_host")
        labels = [label for label in host.split(".") if label]
        if len(labels) < 2:
            return _fail("single_label")
        for label in labels:
            if label.startswith("xn--"):
                continue
            if not _LABEL_RE.match(label):
                return _fail("bad_host")

    if port is not None and not _PORT_RE.match(str(port)):
        return _fail("bad_port")

    parsed = ParsedURL(
        original=raw,
        scheme=scheme,
        host=host,
        port=port,
        path=split.path or "",
        query=split.query or "",
        fragment=split.fragment or "",
        is_ip=is_ip,
        ip_version=ip_version,
        has_explicit_port=port is not None,
        is_punycode="xn--" in host,
    )
    return ValidationResult(ok=True, parsed=parsed)


def is_analysable_url(url: object) -> bool:
    """Convenience predicate used by the batch analyser."""
    return validate_url(url).ok
