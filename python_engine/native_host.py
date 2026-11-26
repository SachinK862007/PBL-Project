"""Chrome native-messaging host entry point.

Runs as a subprocess of the SecureBrowse service worker, speaking the
length-prefixed JSON protocol on stdin/stdout.

Rules enforced here:
* stdout carries protocol frames only — all diagnostics go to stderr.
* the process exits when stdin closes (Chrome closed the port).
* a malformed frame ends the session cleanly instead of looping.
* no command execution, no HTTP server, no localhost sockets, no file reads
  driven by extension-provided paths.
"""

from __future__ import annotations

import io
import sys
from pathlib import Path

if __package__ in (None, ""):  # PyInstaller / direct execution
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from python_engine.detector import engine, ml_detector, threat_intel
from python_engine.detector.risk_scorer import ENGINE_VERSION
from python_engine.message_protocol import (
    ProtocolError,
    error_response,
    log,
    ok_response,
    parse_message,
    read_message,
    write_message,
)

HOST_VERSION = "1.0.0"
_PROTOCOL_STDIN = sys.stdin.buffer
_PROTOCOL_STDOUT = sys.stdout.buffer


def _open_binary_streams() -> None:
    """Ensure stdin/stdout are binary and line-buffered correctly on Windows."""
    global _PROTOCOL_STDIN, _PROTOCOL_STDOUT
    if sys.stdin is not None and hasattr(sys.stdin, "buffer"):
        _PROTOCOL_STDIN = sys.stdin.buffer
    else:  # pragma: no cover - unusual embedding
        _PROTOCOL_STDIN = io.BytesIO()
    if sys.stdout is not None and hasattr(sys.stdout, "buffer"):
        _PROTOCOL_STDOUT = sys.stdout.buffer
    else:  # pragma: no cover
        _PROTOCOL_STDOUT = io.BytesIO()


def handle(raw: dict) -> dict:
    """Dispatch one validated message and build its response."""
    message = parse_message(raw)

    if message.type == "ping":
        intel = threat_intel.summary()
        return ok_response(
            message.id,
            "pong",
            {
                "host_version": HOST_VERSION,
                "engine_version": ENGINE_VERSION,
                "model_available": ml_detector.status()["available"],
                "threat_indicators": intel["indicators"],
                "threat_stale": intel["stale"],
                "ready": True,
            },
        )

    if message.type == "status":
        info = engine.engine_info()
        return ok_response(
            message.id,
            "status",
            {
                "host_version": HOST_VERSION,
                "online": True,
                "engine_version": info["engine_version"],
                "model": info["model"],
                "heuristics": info["heuristics"],
                "lists": info["lists"],
                "threat_intel": info["threat_intel"],
                "network_access": False,
            },
        )

    if message.type == "threat_status":
        return ok_response(message.id, "threat_status", threat_intel.summary())

    if message.type == "threat_update":
        # The only network operation in the host, and it only downloads feed
        # files. The result is the real outcome: a preserved dataset on failure.
        if threat_intel.is_updating():
            return error_response(
                message.id,
                "update_in_progress",
                "A threat-intelligence update is already running.",
            )
        result = threat_intel.update()
        return ok_response(message.id, "threat_updated", result)

    if message.type == "threat_refresh":
        # Automatic refresh: runs off the message thread so page analysis is
        # not blocked behind a feed download.
        return ok_response(
            message.id, "threat_refreshed", threat_intel.refresh_in_background()
        )

    if message.type == "threat_check":
        matches = threat_intel.check_many(message.hosts or [])
        return ok_response(message.id, "threat_matches", {"hosts": matches})

    if message.type == "test_mode_status":
        return ok_response(message.id, "test_mode_status", threat_intel.test_mode_state())

    if message.type == "test_mode_enable":
        # Writes only the temporary test store. The production dataset is not
        # touched, and the host argument is restricted to the reserved
        # ``securebrowse-test.invalid`` namespace.
        result = threat_intel.enable_test_mode(message.host or threat_intel.TEST_HOST)
        if not result.get("ok"):
            return error_response(
                message.id,
                result.get("error") or "test_mode_failed",
                result.get("message") or "Test mode could not be enabled.",
            )
        return ok_response(message.id, "test_mode_enabled", result)

    if message.type == "test_mode_disable":
        result = threat_intel.disable_test_mode(remove=bool(message.remove))
        if not result.get("ok"):
            return error_response(
                message.id,
                result.get("error") or "test_mode_failed",
                result.get("message") or "Test mode could not be disabled.",
            )
        return ok_response(message.id, "test_mode_disabled", result)

    if message.type == "engine_info":
        return ok_response(message.id, "engine_info", engine.engine_info())

    if message.type == "reload":
        ml_detector.load_predictor(force_reload=True)
        return ok_response(
            message.id,
            "reloaded",
            {"model": ml_detector.status(), "online": True},
        )

    if message.type == "analyze_url":
        result = engine.analyze_url(message.url, message.page_signals)
        return ok_response(message.id, "result", result)

    if message.type == "analyze_batch":
        results = engine.analyze_batch(message.urls or [], message.page_signals)
        # Results are sorted by risk before leaving the host, so each one keeps
        # the input position that produced it. The extension needs that to pair
        # a verdict with the search result it came from without echoing the
        # requested URL (query strings are deliberately stripped from results).
        for index, result in enumerate(results):
            result["request_index"] = index
        return ok_response(
            message.id,
            "batch_result",
            {"results": engine.sort_results(results), "count": len(results)},
        )

    raise ProtocolError("unknown_type", "Unsupported message type.")


def main() -> int:
    _open_binary_streams()
    log(f"native host {HOST_VERSION} started (engine {ENGINE_VERSION})")
    model = ml_detector.status()
    log("model loaded" if model["available"] else "model unavailable — heuristic mode")

    while True:
        try:
            raw = read_message(_PROTOCOL_STDIN)
        except ProtocolError as exc:
            if exc.code in ("truncated", "empty"):
                log("input stream closed; exiting")
                return 0
            log(f"protocol error: {exc.code}")
            try:
                write_message(
                    _PROTOCOL_STDOUT,
                    error_response(None, exc.code, exc.message),
                )
            except (BrokenPipeError, OSError):
                return 0
            continue
        except (BrokenPipeError, KeyboardInterrupt):
            return 0
        except Exception as exc:  # pragma: no cover - defensive
            log(f"unexpected read error: {type(exc).__name__}")
            return 1

        message_id = raw.get("id") if isinstance(raw, dict) else None
        try:
            response = handle(raw)
        except ProtocolError as exc:
            response = error_response(
                message_id if isinstance(message_id, str) else None, exc.code, exc.message
            )
        except Exception as exc:  # never leak a traceback into the channel
            log(f"handler error: {type(exc).__name__}")
            response = error_response(
                message_id if isinstance(message_id, str) else None,
                "internal_error",
                "The analysis engine hit an internal error.",
            )

        try:
            write_message(_PROTOCOL_STDOUT, response)
        except (BrokenPipeError, OSError):
            log("stdout closed; exiting")
            return 0


if __name__ == "__main__":
    raise SystemExit(main())
