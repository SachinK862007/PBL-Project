"""Native-messaging framing and strict message validation."""

from __future__ import annotations

import io
import json
import struct

import pytest

from python_engine import native_host
from python_engine.message_protocol import (
    MAX_BATCH_URLS,
    MAX_MESSAGE_BYTES,
    ProtocolError,
    encode_message,
    parse_message,
    read_message,
)


def framed(payload: dict) -> bytes:
    body = json.dumps(payload).encode("utf-8")
    return struct.pack("<I", len(body)) + body


def test_encode_declares_exact_length():
    frame = encode_message({"type": "ping", "id": "a"})
    (length,) = struct.unpack("<I", frame[:4])
    assert length == len(frame) - 4
    assert json.loads(frame[4:].decode("utf-8"))["type"] == "ping"


def test_roundtrip_read_write():
    stream = io.BytesIO(framed({"type": "status", "id": "42"}))
    message = read_message(stream)
    assert message == {"type": "status", "id": "42"}


def test_rejects_malformed_json():
    body = b"{not json"
    stream = io.BytesIO(struct.pack("<I", len(body)) + body)
    with pytest.raises(ProtocolError) as excinfo:
        read_message(stream)
    assert excinfo.value.code == "bad_json"


def test_rejects_invalid_utf8():
    body = b"\xff\xfe\x00"
    stream = io.BytesIO(struct.pack("<I", len(body)) + body)
    with pytest.raises(ProtocolError) as excinfo:
        read_message(stream)
    assert excinfo.value.code == "bad_encoding"


def test_rejects_oversized_frame():
    stream = io.BytesIO(struct.pack("<I", MAX_MESSAGE_BYTES + 1))
    with pytest.raises(ProtocolError) as excinfo:
        read_message(stream)
    assert excinfo.value.code == "too_large"


def test_rejects_truncated_frame():
    stream = io.BytesIO(struct.pack("<I", 100) + b"{}")
    with pytest.raises(ProtocolError) as excinfo:
        read_message(stream)
    assert excinfo.value.code == "truncated"


def test_rejects_empty_frame():
    stream = io.BytesIO(struct.pack("<I", 0))
    with pytest.raises(ProtocolError) as excinfo:
        read_message(stream)
    assert excinfo.value.code == "empty"


def test_rejects_non_object_json():
    body = b"[1,2,3]"
    stream = io.BytesIO(struct.pack("<I", len(body)) + body)
    with pytest.raises(ProtocolError) as excinfo:
        read_message(stream)
    assert excinfo.value.code == "bad_shape"


@pytest.mark.parametrize(
    "payload,code",
    [
        ({"type": "drop_table"}, "unknown_type"),
        ({"id": "1"}, "unknown_type"),
        ({"type": 5}, "unknown_type"),
        ({"type": "ping", "command": "rm -rf /"}, "unexpected_field"),
        ({"type": "analyze_url"}, "bad_url"),
        ({"type": "analyze_url", "url": ""}, "bad_url"),
        ({"type": "analyze_url", "url": 123}, "bad_url"),
        ({"type": "analyze_url", "url": "https://a.test/" + "x" * 2100}, "bad_url"),
        ({"type": "analyze_url", "url": "https://a.test/", "page_signals": "no"}, "bad_page_signals"),
        ({"type": "analyze_batch"}, "bad_urls"),
        ({"type": "analyze_batch", "urls": "https://a.test/"}, "bad_urls"),
        ({"type": "analyze_batch", "urls": [1, 2]}, "bad_urls"),
        ({"type": "analyze_batch", "urls": ["https://a.test/"] * (MAX_BATCH_URLS + 1)}, "bad_urls"),
        ({"type": "ping", "id": "x" * 100}, "bad_id"),
        ({"type": "ping", "id": "\n"}, "bad_id"),
    ],
)
def test_strict_validation(payload, code):
    with pytest.raises(ProtocolError) as excinfo:
        parse_message(payload)
    assert excinfo.value.code == code


def test_valid_messages_parse():
    parsed = parse_message({"type": "analyze_url", "id": "abc", "url": "https://example.com/"})
    assert parsed.type == "analyze_url"
    assert parsed.url == "https://example.com/"

    batch = parse_message({"type": "analyze_batch", "urls": ["https://a.test/", "https://b.test/"]})
    assert len(batch.urls) == 2


def test_handle_ping_reports_health():
    response = native_host.handle({"type": "ping", "id": "p1"})
    assert response["ok"] is True
    assert response["type"] == "pong"
    assert response["payload"]["ready"] is True
    assert "model_available" in response["payload"]


def test_handle_analyze_url_returns_complete_result():
    response = native_host.handle(
        {"type": "analyze_url", "id": "s1", "url": "https://wikipedia.org/"}
    )
    assert response["ok"] is True
    payload = response["payload"]
    assert payload["analysis_complete"] is True
    assert payload["level"] in {"low", "caution", "high", "unavailable"}
    assert payload["explanation"]["reasons"] is not None
    assert payload["engine"]["version"]


def test_handle_analyze_batch_sorts_by_risk():
    response = native_host.handle(
        {
            "type": "analyze_batch",
            "id": "b1",
            "urls": ["https://paypa1-verify.test/login", "https://wikipedia.org/"],
        }
    )
    assert response["ok"] is True
    levels = [item["level"] for item in response["payload"]["results"]]
    assert levels[0] == "low"
    assert "high" in levels


def test_handle_rejects_bad_url_without_raising():
    response = native_host.handle({"type": "analyze_url", "url": "javascript:alert(1)"})
    assert response["ok"] is True
    assert response["payload"]["analysis_complete"] is False
    assert response["payload"]["level"] == "unavailable"
