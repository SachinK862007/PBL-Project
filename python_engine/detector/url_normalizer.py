"""URL normalisation and privacy-preserving redaction helpers."""

from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

# Multi-label public suffixes that are common enough to matter for phishing
# analysis. Not an exhaustive Public Suffix List — deliberately small, bundled
# and license-free. Anything not listed falls back to the final two labels.
_MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au",
    "co.nz", "net.nz", "org.nz",
    "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in", "ac.in", "gov.in",
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp",
    "com.br", "net.br", "org.br", "gov.br",
    "co.za", "org.za", "web.za",
    "com.sg", "com.my", "com.ph", "com.pk", "com.bd", "com.np", "com.lk",
    "co.kr", "or.kr", "co.id", "co.th", "com.tr", "com.cn", "com.hk", "com.tw",
    "com.mx", "com.ar", "com.co", "com.pe", "com.ve", "com.uy",
    "co.il", "org.il", "ac.il", "gov.il",
    "com.sa", "com.ae", "com.eg", "com.ng", "com.gh", "com.ke",
    "co.at", "or.at", "gv.at",
}

_DEFAULT_PORTS = {"http": 80, "https": 443}
_HEX_RE = re.compile(r"%[0-9a-fA-F]{2}")


def registrable_domain(host: str) -> str:
    """Return the eTLD+1 for a host (best effort, offline)."""
    host = (host or "").strip().rstrip(".").lower()
    if not host:
        return ""
    if re.fullmatch(r"[0-9.]+", host) or ":" in host:
        return host
    labels = [label for label in host.split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in _MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def subdomain_part(host: str) -> str:
    """Everything left of the registrable domain."""
    host = (host or "").strip().rstrip(".").lower()
    registrable = registrable_domain(host)
    if not registrable or host == registrable:
        return ""
    if host.endswith("." + registrable):
        return host[: -(len(registrable) + 1)]
    return ""


def normalize_url(raw: str) -> str:
    """Produce a canonical, comparable form of a URL.

    Lower-cases the scheme and host, drops default ports and empty fragments,
    and preserves the path/query exactly as supplied so analysis stays faithful
    to what the user actually pasted.
    """
    candidate = (raw or "").strip()
    if not candidate:
        return ""
    if "://" not in candidate:
        candidate = "https://" + candidate
    try:
        split = urlsplit(candidate)
    except ValueError:
        return candidate
    scheme = (split.scheme or "https").lower()
    host = (split.hostname or "").lower().rstrip(".")
    port = split.port
    if port is not None and _DEFAULT_PORTS.get(scheme) == port:
        port = None
    netloc = host
    if port is not None:
        netloc = f"{host}:{port}"
    if split.username or split.password:
        # Never echo credentials embedded in a URL back to the user or logs.
        netloc = host if port is None else f"{host}:{port}"
    path = split.path or "/"
    return urlunsplit((scheme, netloc, path, split.query, ""))


def redact_for_storage(url: str) -> str:
    """Strip query string, fragment and any embedded credentials.

    Logs must never keep query parameters or fragments because they frequently
    contain session ids, tokens or personal data.
    """
    candidate = (url or "").strip()
    if not candidate:
        return ""
    if "://" not in candidate:
        candidate = "https://" + candidate
    try:
        split = urlsplit(candidate)
    except ValueError:
        return ""
    host = (split.hostname or "").lower()
    if not host:
        return ""
    scheme = (split.scheme or "https").lower()
    path = split.path or "/"
    if len(path) > 120:
        path = path[:120] + "…"
    return f"{scheme}://{host}{path}"


def display_host(url: str) -> str:
    """Host only, safe for UI display; falls back to the raw host guess."""
    try:
        split = urlsplit(url if "://" in url else "https://" + url)
        return (split.hostname or "").lower()
    except ValueError:
        return ""


def punycode_to_unicode(host: str) -> str:
    """Decode an ``xn--`` host into its Unicode form for display only."""
    if not host:
        return ""
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, UnicodeDecodeError):
        return host


def unicode_to_punycode(host: str) -> str:
    """Encode a Unicode host into ASCII/punycode form."""
    if not host:
        return ""
    try:
        return host.encode("idna").decode("ascii")
    except (UnicodeError, UnicodeEncodeError):
        return host


def count_encoded_chars(url: str) -> int:
    return len(_HEX_RE.findall(url or ""))


def is_shortener(host: str) -> bool:
    shorteners = {
        "bit.ly", "goo.gl", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly",
        "adf.ly", "bit.do", "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly",
        "tiny.cc", "lnkd.in", "s.id", "x.gd", "shorte.st",
    }
    return registrable_domain(host) in shorteners
