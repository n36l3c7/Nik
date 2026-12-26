"""``Idempotency-Key`` on every POST: a request sent twice is done once.

A caller that cannot tell whether its request arrived (a timeout, a connection that broke) sends
it again with the same key. The first 2xx answer is kept for a day and given back, with the header
``Idempotency-Replayed: true``, to a request that has the same key, comes from the same caller
(the same API key or the same session), goes to the same address and carries the same body.

- The same key with another body is refused: 422 ``idempotency_key_reused``.
- While the first request is still being worked on, the second is answered 409
  ``idempotency_in_progress`` with ``Retry-After``: it never runs beside the first.
- An answer that is not a 2xx is not kept: the request can be sent again and is tried again.
- Only JSON answers up to 256 kB are kept. An answer that is a file, or larger, is not, and the
  request is then done again when it is sent again. The body of a multipart request (an upload)
  is not compared: the key alone tells it.

The notes and the uploads of an incident also keep their answer themselves, as they did before
7.4 (``routers/incidents.py``): a retry meets this first.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import timedelta
from typing import Any

from sqlalchemy import delete
from sqlalchemy.exc import IntegrityError

from .config import settings
from .models import IdempotencyRecord
from .security import now_iso, utcnow

HEADER = "idempotency-key"
MAX_KEY = 200
MAX_KEPT = 256 * 1024
# A body larger than this is not hashed (nor read here): the key alone tells the request.
MAX_HASHED = 1024 * 1024
KEPT_HOURS = 24
# A request that never ended (the process stopped) frees its key after this.
IN_PROGRESS_SECONDS = 300
_RUNNING = 0  # ``status_code`` of a request still being worked on


def _digest(data: bytes) -> str:
    """A fingerprint only this server can compute.

    What is kept in the database is made from keys, sessions and bodies, and a body may hold a
    password: a plain hash of it could be guessed at by whoever reads the table. Keyed with the
    server's secret it cannot. A changed secret only makes the kept records unknown.
    """
    return hmac.new(_secret(), data, hashlib.sha256).hexdigest()


def _secret() -> bytes:
    return hashlib.sha256(b"nik idempotency\n" + settings.SECRET_KEY.encode()).digest()


def record_key(caller: str, method: str, path: str, key: str) -> str:
    """What a key is stored under: never the key itself, and never the same for two callers."""
    return "v2:" + _digest("\n".join((caller, method, path, key)).encode())


def caller_of(api_key: str | None, session: str | None) -> str | None:
    """Who sends the request, as far as telling two callers apart needs; None for nobody."""
    if api_key:
        return "key:" + _digest(api_key.encode())
    if session:
        return "session:" + _digest(session.encode())
    return None


def body_hash(body: bytes | None) -> str:
    return "" if body is None else _digest(body)


def begin(session_factory: Any, stored_as: str, request_hash: str) -> tuple[str, Any]:
    """``("run", None)`` when the request is to be done now; ``("replay", {status, body})`` when
    it was done; ``("busy", None)`` while it is being done; ``("reused", None)`` for another body."""
    with session_factory() as db:
        for _ in range(2):
            found = db.get(IdempotencyRecord, stored_as)
            if found is None:
                db.add(
                    IdempotencyRecord(
                        key=stored_as,
                        created_at=now_iso(),
                        status_code=_RUNNING,
                        response_json=json.dumps({"hash": request_hash}),
                    )
                )
                try:
                    db.commit()
                except IntegrityError:  # another process was first
                    db.rollback()
                    continue
                _forget_old(db)
                return "run", None
            kept = _loads(found.response_json)
            if kept.get("hash", "") != request_hash:
                return "reused", None
            if found.status_code != _RUNNING:
                return "replay", {"status": found.status_code, "body": kept.get("body"), "etag": kept.get("etag")}
            started = _age_seconds(found.created_at)
            if started is not None and started < IN_PROGRESS_SECONDS:
                return "busy", None
            # Left there by a process that stopped: the request is done again.
            db.delete(found)
            db.commit()
        return "busy", None


def finish(
    session_factory: Any, stored_as: str, request_hash: str, status: int, body: bytes | None, etag: str | None = None
) -> None:
    """Keep the answer of a request that was done, or free its key when there is none to keep."""
    with session_factory() as db:
        found = db.get(IdempotencyRecord, stored_as)
        if found is None:
            return
        keep = body is not None and 200 <= status < 300 and len(body) <= MAX_KEPT
        value: Any = None
        if keep:
            try:
                value = json.loads(body or b"null")
            except ValueError:
                keep = False
        if keep:
            found.status_code = status
            found.response_json = json.dumps({"hash": request_hash, "body": value, "etag": etag})
        else:
            db.delete(found)
        db.commit()


def _loads(text: str) -> dict[str, Any]:
    try:
        value = json.loads(text)
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _age_seconds(stamp: str) -> float | None:
    from datetime import datetime

    try:
        return (utcnow() - datetime.fromisoformat(stamp)).total_seconds()
    except ValueError:
        return None


_cleaned = [0.0]


def _forget_old(db: Any) -> None:
    """Once an hour at most, by the process that happens to be here: the answers kept by this
    module that are older than a day."""
    import time

    now = time.monotonic()
    if now - _cleaned[0] < 3600 and _cleaned[0]:
        return
    _cleaned[0] = now
    before = (utcnow() - timedelta(hours=KEPT_HOURS)).isoformat()
    db.execute(
        delete(IdempotencyRecord).where(IdempotencyRecord.key.like("v2:%"), IdempotencyRecord.created_at < before)
    )
    db.commit()
