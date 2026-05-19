"""Regression tests for the streamable-HTTP body-size middleware.

These tests pin down the disconnect-safety contract of
``_buffer_body_within_cap`` and ``_BodySizeLimitMiddleware`` so the
middleware can't accidentally replay a partial body to the downstream
MCP app after the client has gone away.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from eip_mcp.server import (
    _BodySizeLimitMiddleware,
    _buffer_body_within_cap,
)


def _run(coro: Any) -> Any:
    return asyncio.run(coro)


def _make_receive(messages: list[dict[str, Any]]):
    queue = list(messages)

    async def receive() -> dict[str, Any]:
        if not queue:
            return {"type": "http.disconnect"}
        return queue.pop(0)

    return receive


async def _too_large(scope: Any, receive: Any, send: Any) -> None:
    await send({"type": "http.response.start", "status": 413, "headers": []})
    await send({"type": "http.response.body", "body": b"too large"})


class _RecordingApp:
    """Downstream app stub that records whether it was ever invoked."""

    def __init__(self) -> None:
        self.calls: list[tuple[Any, Any, Any]] = []

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        self.calls.append((scope, receive, send))
        # Drain the replayed body so the contract matches a real ASGI app.
        while True:
            msg = await receive()
            if not msg.get("more_body", False):
                break


def test_buffer_returns_disconnected_when_first_message_is_http_disconnect() -> None:
    receive = _make_receive([{"type": "http.disconnect"}])
    disconnected, oversize, parts, tail = _run(_buffer_body_within_cap(receive, cap=1024))
    assert disconnected is True
    assert oversize is False
    assert parts == []
    assert tail is None


def test_buffer_returns_disconnected_when_disconnect_arrives_mid_stream() -> None:
    receive = _make_receive(
        [
            {"type": "http.request", "body": b"first-chunk", "more_body": True},
            {"type": "http.disconnect"},
        ]
    )
    disconnected, oversize, parts, tail = _run(_buffer_body_within_cap(receive, cap=1024))
    assert disconnected is True, "partial body before disconnect must NOT be returned for replay"
    assert oversize is False
    assert parts == []
    assert tail is None


def test_buffer_returns_oversize_when_first_chunk_exceeds_cap() -> None:
    big_chunk = b"x" * 200
    receive = _make_receive(
        [
            {"type": "http.request", "body": big_chunk, "more_body": False},
        ]
    )
    disconnected, oversize, parts, tail = _run(_buffer_body_within_cap(receive, cap=100))
    assert disconnected is False
    assert oversize is True
    assert parts == []
    assert tail is None


def test_buffer_returns_clean_body_when_within_cap() -> None:
    receive = _make_receive(
        [
            {"type": "http.request", "body": b"hello", "more_body": True},
            {"type": "http.request", "body": b"-world", "more_body": False},
        ]
    )
    disconnected, oversize, parts, tail = _run(_buffer_body_within_cap(receive, cap=100))
    assert disconnected is False
    assert oversize is False
    assert parts == [b"hello", b"-world"]
    assert tail is None


def test_middleware_does_not_call_downstream_after_disconnect() -> None:
    """The key regression: if the client disconnects mid-body, the
    downstream MCP app must NOT be invoked, even if a partial chunk had
    already been buffered.
    """
    app = _RecordingApp()
    middleware = _BodySizeLimitMiddleware(
        app,
        max_body_bytes=1024,
        too_large_response=_too_large,
    )

    scope = {
        "type": "http",
        "method": "POST",
        "headers": [],  # no Content-Length → falls through to chunked buffering
    }
    receive = _make_receive(
        [
            {"type": "http.request", "body": b"partial-rpc-call", "more_body": True},
            {"type": "http.disconnect"},
        ]
    )

    sent: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    _run(middleware(scope, receive, send))

    assert app.calls == [], "downstream app must not see requests aborted by http.disconnect"
    assert sent == [], "no response should be sent after the client disconnected"


def test_middleware_sends_413_when_chunked_body_exceeds_cap() -> None:
    app = _RecordingApp()
    middleware = _BodySizeLimitMiddleware(
        app,
        max_body_bytes=10,
        too_large_response=_too_large,
    )

    scope = {"type": "http", "method": "POST", "headers": []}
    receive = _make_receive(
        [
            {"type": "http.request", "body": b"x" * 20, "more_body": False},
        ]
    )

    sent: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    _run(middleware(scope, receive, send))

    assert app.calls == []
    assert sent and sent[0]["type"] == "http.response.start"
    assert sent[0]["status"] == 413


def test_middleware_replays_buffered_body_to_downstream_on_clean_request() -> None:
    app = _RecordingApp()
    middleware = _BodySizeLimitMiddleware(
        app,
        max_body_bytes=1024,
        too_large_response=_too_large,
    )

    scope = {"type": "http", "method": "POST", "headers": []}
    receive = _make_receive(
        [
            {"type": "http.request", "body": b'{"jsonrpc":', "more_body": True},
            {"type": "http.request", "body": b'"2.0"}', "more_body": False},
        ]
    )

    sent: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    _run(middleware(scope, receive, send))

    assert len(app.calls) == 1, "downstream must be called exactly once for a clean request"


def test_middleware_short_circuits_oversize_content_length() -> None:
    app = _RecordingApp()
    middleware = _BodySizeLimitMiddleware(
        app,
        max_body_bytes=10,
        too_large_response=_too_large,
    )

    scope = {
        "type": "http",
        "method": "POST",
        "headers": [(b"content-length", b"99999")],
    }
    receive = _make_receive([])  # never reached
    sent: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    _run(middleware(scope, receive, send))

    assert app.calls == []
    assert sent and sent[0]["status"] == 413


def test_middleware_passes_non_http_scope_through_unchanged() -> None:
    app = _RecordingApp()
    middleware = _BodySizeLimitMiddleware(
        app,
        max_body_bytes=10,
        too_large_response=_too_large,
    )

    scope = {"type": "lifespan"}
    receive = _make_receive([{"type": "lifespan.startup"}])

    async def send(_message: dict[str, Any]) -> None:  # pragma: no cover - unused
        pass

    _run(middleware(scope, receive, send))

    assert len(app.calls) == 1, "non-HTTP scopes must be forwarded unchanged"


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
def test_middleware_skips_buffering_for_methods_without_bodies(method: str) -> None:
    app = _RecordingApp()
    middleware = _BodySizeLimitMiddleware(
        app,
        max_body_bytes=10,
        too_large_response=_too_large,
    )

    scope = {"type": "http", "method": method, "headers": []}
    receive = _make_receive([])

    async def send(_message: dict[str, Any]) -> None:  # pragma: no cover - unused
        pass

    _run(middleware(scope, receive, send))

    assert len(app.calls) == 1, f"{method} requests must be forwarded without pre-reading the body"
