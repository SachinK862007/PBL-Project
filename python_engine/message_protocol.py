"""Chrome native-messaging framing and message validation.

Protocol
--------
Chrome writes each message to the host's stdin as a 4-byte little-endian
unsigned length followed by that many bytes of UTF-8 JSON. The host replies on
stdout using exactly the same framing. Nothing but protocol frames may ever be
written to stdout — a stray ``print`` corrupts the channel permanently.

Every inbound message is validated here before it reaches the detector:
known type, allow-listed fields only, bounded sizes, no nested payloads.
"""

from __future__ import annotations

import json
import struct
import sys
from dataclasses import dataclass
from typing import Any, BinaryIO

MAX_MESSAGE_BYTES = 1_000_000  # Chrome's own practical ceiling is 1 MB outbound
MAX_URL_LENGTH = 2048
MAX_BATCH_URLS = 50
MAX_ID_LENGTH = 64
MAX_THREAT_HOSTS = 500
MAX_HOST_LENGTH = 253

HEADER = struct.Struct("<I")

MESSAGE_TYPES = {
    "ping",
    "status",
    "analyze_url",
    "analyze_batch",
    "engine_info",
    "reload",
    "threat_status",
    "threat_update",
    "threat_refresh",
    "threat_check",
    "test_mode_status",
    "test_mode_enable",
    "test_mode_disable",
}

_ALLOWED_FIELDS: dict[str, set[str]] = {
    "ping": {"type", "id"},
    "status": {"type", "id"},
    "engine_info": {"type", "id"},
    "reload": {"type", "id"},
    "analyze_url": {"type", "id", "url", "page_signals"},
    "analyze_batch": {"type", "id", "urls", "page_signals"},
    "threat_status": {"type", "id"},
    "threat_update": {"type", "id"},
    "threat_refresh": {"type", "id"},
    "threat_check": {"type", "id", "hosts"},
    "test_mode_status": {"type", "id"},
    "test_mode_enable": {"type", "id", "host"},
    "test_mode_disable": {"type", "id", "remove"},
}


class ProtocolError(Exception):
    """Raised for malformed frames or rejected messages."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class InboundMessage:
    type: str
    id: str | None
    url: str | None = None
    urls: list | None = None
    hosts: list | None = None
    page_signals: dict | None = None
    host: str | None = None
    remove: bool | None = None


# ---------------------------------------------------------------------------
# Framing
# ---------------------------------------------------------------------------


def encode_message(payload: dict) -> bytes:
    """Serialise a dict into a length-prefixed UTF-8 frame."""
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_MESSAGE_BYTES:
        raise ProtocolError("response_too_large", "Response exceeds the message size limit.")
    return HEADER.pack(len(body)) + body


def write_message(stream: BinaryIO, payload: dict) -> None:
    """Write one framed message and flush immediately (no buffering delay)."""
    stream.write(encode_message(payload))
    stream.flush()


def read_exact(stream: BinaryIO, count: int) -> bytes:
    """Read exactly ``count`` bytes or raise :class:`ProtocolError` on EOF."""
    chunks = bytearray()
    remaining = count
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            raise ProtocolError("truncated", "Unexpected end of input while reading a message.")
        chunks.extend(chunk)
        remaining -= len(chunk)
    return bytes(chunks)


def read_message(stream: BinaryIO) -> dict:
    """Read and parse one framed message."""
    header = read_exact(stream, HEADER.size)
    (length,) = HEADER.unpack(header)
    if length == 0:
        raise ProtocolError("empty", "Received an empty message frame.")
    if length > MAX_MESSAGE_BYTES:
        raise ProtocolError("too_large", "Incoming message exceeds the size limit.")
    raw = read_exact(stream, length)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtocolError("bad_encoding", "Message was not valid UTF-8.") from exc
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ProtocolError("bad_json", "Message was not valid JSON.") from exc
    if not isinstance(parsed, dict):
        raise ProtocolError("bad_shape", "Message must be a JSON object.")
    return parsed


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def _validate_id(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ProtocolError("bad_id", "Message id must be a string.")
    if len(value) > MAX_ID_LENGTH:
        raise ProtocolError("bad_id", "Message id is too long.")
    if not value.isprintable():
        raise ProtocolError("bad_id", "Message id contains control characters.")
    return value


def parse_message(raw: dict) -> InboundMessage:
    """Validate an inbound dict and return a typed message."""
    if not isinstance(raw, dict):
        raise ProtocolError("bad_shape", "Message must be a JSON object.")

    message_type = raw.get("type")
    if not isinstance(message_type, str) or message_type not in MESSAGE_TYPES:
        raise ProtocolError("unknown_type", "Unsupported message type.")

    allowed = _ALLOWED_FIELDS[message_type]
    unexpected = set(raw.keys()) - allowed
    if unexpected:
        # Unknown fields are rejected rather than ignored: the extension never
        # sends them, so their presence means something is wrong.
        raise ProtocolError(
            "unexpected_field",
            "Message contains unsupported field(s): " + ", ".join(sorted(unexpected)[:5]),
        )

    message_id = _validate_id(raw.get("id"))

    if message_type == "analyze_url":
        url = raw.get("url")
        if not isinstance(url, str) or not url.strip():
            raise ProtocolError("bad_url", "A non-empty URL string is required.")
        if len(url) > MAX_URL_LENGTH:
            raise ProtocolError("bad_url", "URL exceeds the supported length.")
        page_signals = raw.get("page_signals")
        if page_signals is not None and not isinstance(page_signals, dict):
            raise ProtocolError("bad_page_signals", "page_signals must be an object.")
        return InboundMessage(
            type=message_type, id=message_id, url=url, page_signals=page_signals
        )

    if message_type == "analyze_batch":
        urls = raw.get("urls")
        if not isinstance(urls, list):
            raise ProtocolError("bad_urls", "urls must be a list of URL strings.")
        if len(urls) > MAX_BATCH_URLS:
            raise ProtocolError("bad_urls", f"At most {MAX_BATCH_URLS} URLs per batch.")
        for entry in urls:
            if not isinstance(entry, str):
                raise ProtocolError("bad_urls", "Every URL in a batch must be a string.")
            if len(entry) > MAX_URL_LENGTH:
                raise ProtocolError("bad_url", "A URL in the batch exceeds the supported length.")
        page_signals = raw.get("page_signals")
        if page_signals is not None and not isinstance(page_signals, dict):
            raise ProtocolError("bad_page_signals", "page_signals must be an object.")
        return InboundMessage(
            type=message_type, id=message_id, urls=urls, page_signals=page_signals
        )

    if message_type == "test_mode_enable":
        host = raw.get("host")
        if host is not None and not isinstance(host, str):
            raise ProtocolError("bad_host", "host must be a string.")
        if isinstance(host, str) and (not host.strip() or len(host) > MAX_HOST_LENGTH):
            raise ProtocolError("bad_host", "host is empty or too long.")
        if isinstance(host, str) and any(ch in host for ch in "\r\n\t "):
            raise ProtocolError("bad_host", "host contains whitespace.")
        return InboundMessage(type=message_type, id=message_id, host=host)

    if message_type == "test_mode_disable":
        remove = raw.get("remove")
        if remove is not None and not isinstance(remove, bool):
            raise ProtocolError("bad_remove", "remove must be a boolean.")
        return InboundMessage(type=message_type, id=message_id, remove=remove)

    if message_type == "threat_check":
        hosts = raw.get("hosts")
        if not isinstance(hosts, list):
            raise ProtocolError("bad_hosts", "hosts must be a list of host strings.")
        if len(hosts) > MAX_THREAT_HOSTS:
            raise ProtocolError("bad_hosts", f"At most {MAX_THREAT_HOSTS} hosts per check.")
        for entry in hosts:
            if not isinstance(entry, str):
                raise ProtocolError("bad_hosts", "Every host must be a string.")
            if len(entry) > MAX_HOST_LENGTH:
                raise ProtocolError("bad_host", "A host exceeds the supported length.")
        return InboundMessage(type=message_type, id=message_id, hosts=hosts)

    return InboundMessage(type=message_type, id=message_id)


# ---------------------------------------------------------------------------
# Response helpers
# ---------------------------------------------------------------------------


def ok_response(message_id: str | None, message_type: str, payload: dict) -> dict:
    return {"id": message_id, "ok": True, "type": message_type, "payload": payload}


def error_response(message_id: str | None, code: str, message: str) -> dict:
    return {"id": message_id, "ok": False, "error": {"code": code, "message": message}}


def log(message: str) -> None:
    """Diagnostics go to stderr only — never stdout."""
    print(f"[securebrowse] {message}", file=sys.stderr, flush=True)
