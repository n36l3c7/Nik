"""What every request under ``/api/`` goes through, whatever route answers it.

One middleware, outside the routes, for three things a route should not have to remember:

- an answer that is not a 2xx leaves with ``code``, ``message`` and ``details`` (``errors.py``);
- a POST with an ``Idempotency-Key`` is done once (``idempotency.py``);
- a call made with an API key that carries the ``X-MAGI-*`` headers is marked in the audit
  entries of what it changes (``origin.py``).
"""

from __future__ import annotations

import json

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from . import errors, idempotency, origin
from .config import settings

API = "/api/"
# Addresses called with a secret of their own, by senders that choose their headers.
_NOT_IDEMPOTENT = ("/api/automation/hooks/", "/api/auth/")


def _refusal(status: int, code: str, message: str, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(
        status_code=status, content=errors.body(status, {"detail": message, "code": code}), headers=headers
    )


async def _body_of(response: Response) -> bytes:
    chunks = [chunk async for chunk in response.body_iterator]
    return b"".join(c if isinstance(c, bytes) else c.encode() for c in chunks)


def _rebuilt(response: Response, body: bytes, media_type: str | None = None) -> Response:
    headers = {k: v for k, v in response.headers.items() if k.lower() not in ("content-length", "content-type")}
    return Response(
        content=body,
        status_code=response.status_code,
        headers=headers,
        media_type=media_type or response.headers.get("content-type"),
    )


async def _with_errors(response: Response) -> Response:
    """An error answer with its three keys; any other answer as it is."""
    if response.status_code < 400 or response.status_code == 304:
        return response
    length = response.headers.get("content-length")
    if length is not None and length.isdigit() and int(length) > errors.MAX_BYTES:
        return response
    raw = await _body_of(response)
    done = errors.completed(response.status_code, raw, response.headers.get("content-type", ""))
    if done is None:
        return _rebuilt(response, raw)
    return _rebuilt(response, done, "application/json")


async def api_layer(request: Request, call_next):
    path = request.url.path
    if not path.startswith(API):
        return await call_next(request)
    api_key = request.headers.get("x-api-key")
    said = origin.magi_of(request.headers) if api_key else None
    token = origin.magi.set(said)
    try:
        key = request.headers.get(idempotency.HEADER)
        if request.method != "POST" or not key or path.startswith(_NOT_IDEMPOTENT):
            return await _with_errors(await call_next(request))
        return await _once(request, call_next, key.strip(), api_key)
    finally:
        origin.magi.reset(token)


async def _once(request: Request, call_next, key: str, api_key: str | None) -> Response:
    from .db import SessionLocal

    if not key or len(key) > idempotency.MAX_KEY or not key.isprintable():
        return _refusal(422, "idempotency_key_invalid", "Idempotency-Key is 1 to 200 printable characters")
    caller = idempotency.caller_of(api_key, request.cookies.get(settings.SESSION_COOKIE_NAME))
    if caller is None:  # nobody: the route refuses it
        return await _with_errors(await call_next(request))
    length = request.headers.get("content-length", "")
    multipart = "multipart/" in request.headers.get("content-type", "").lower()
    small = length.isdigit() and int(length) <= idempotency.MAX_HASHED
    request_hash = idempotency.body_hash(await request.body() if small and not multipart else None)
    stored_as = idempotency.record_key(caller, request.method, request.url.path, key)
    state, kept = await run_in_threadpool(idempotency.begin, SessionLocal, stored_as, request_hash)
    if state == "reused":
        return _refusal(422, "idempotency_key_reused", "This Idempotency-Key was used for another request")
    if state == "busy":
        return _refusal(
            409,
            "idempotency_in_progress",
            "The first request with this Idempotency-Key is still being worked on",
            {"Retry-After": "2"},
        )
    if state == "replay":
        again = {"Idempotency-Replayed": "true"}
        if kept.get("etag"):
            again["ETag"] = kept["etag"]
        return Response(
            content=json.dumps(kept["body"], separators=(",", ":")),
            status_code=kept["status"],
            media_type="application/json",
            headers=again,
        )
    status, body, etag = 500, None, None
    try:
        response = await call_next(request)
        status = response.status_code
        if status >= 400:
            return await _with_errors(response)
        kind = response.headers.get("content-type", "").lower()
        length = response.headers.get("content-length", "")
        if "json" not in kind or not length.isdigit() or int(length) > idempotency.MAX_KEPT:
            return response
        body, etag = await _body_of(response), response.headers.get("etag")
        return _rebuilt(response, body)
    finally:
        await run_in_threadpool(idempotency.finish, SessionLocal, stored_as, request_hash, status, body, etag)
