"""The body of an answer that is not a 2xx: the same three keys whatever refused the request.

    {"code": "not_found", "message": "Incident not found", "details": null, "detail": "Incident not found"}

``code`` is a word a program compares, ``message`` a sentence for a person, ``details`` what a
program may need beside (the values a validation refused, the lines of a rule that are wrong).
``detail`` is what Nik answered before 7.4 and still does: the web app and the clients written
then read it.

The routes go on raising what they raised: the body is completed here, in one place, on its way
out (``complete_errors`` in ``main.py``), so no handler can forget a key.
"""

from __future__ import annotations

import json
from typing import Any

CODES = {
    400: "bad_request",
    401: "not_authenticated",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    408: "timeout",
    409: "conflict",
    410: "gone",
    412: "precondition_failed",
    413: "too_large",
    415: "unsupported_media_type",
    422: "unprocessable",
    423: "locked",
    428: "precondition_required",
    429: "too_many_requests",
    500: "server_error",
    501: "not_implemented",
    502: "bad_gateway",
    503: "unavailable",
    504: "gateway_timeout",
}
MESSAGES = {
    401: "Not authenticated",
    403: "You do not have the permission this needs",
    404: "Not found",
    422: "The request cannot be taken as it is",
    429: "Too many requests: try again later",
    500: "The server could not answer",
}
# A body larger than this is not an error Nik wrote: it is left as it is.
MAX_BYTES = 256 * 1024


def code_of(status: int) -> str:
    return CODES.get(status) or ("server_error" if status >= 500 else "refused")


def body(status: int, given: Any) -> dict[str, Any]:
    """``given`` (what a handler answered, parsed) with ``code``, ``message`` and ``details``."""
    out: dict[str, Any] = dict(given) if isinstance(given, dict) else {"detail": given}
    detail = out.get("detail", out.get("error"))
    # FastAPI's list of the values it refused.
    validation = status == 422 and isinstance(detail, list)
    code = out.get("code")
    if not isinstance(code, str) or not code:
        code = "validation_error" if validation else code_of(status)
    message = out.get("message")
    if not isinstance(message, str) or not message:
        if isinstance(detail, str) and detail:
            message = detail
        elif isinstance(detail, dict) and isinstance(detail.get("message"), str):
            message = detail["message"]
        else:
            message = MESSAGES.get(status) or ("The server could not answer" if status >= 500 else "Refused")
    if "details" not in out:
        extra = {k: v for k, v in out.items() if k not in ("detail", "error", "code", "message")}
        if detail is not None and not isinstance(detail, str):
            out["details"] = detail
        else:
            out["details"] = extra or None
    out["code"], out["message"] = code, message
    out.setdefault("detail", message)
    return out


def completed(status: int, raw: bytes, content_type: str) -> bytes | None:
    """The bytes of an error answer with its three keys; None when there is nothing to change."""
    if len(raw) > MAX_BYTES:
        return None
    given: Any
    if "json" in content_type.lower():
        try:
            given = json.loads(raw or b"null")
        except ValueError:
            return None
        if isinstance(given, dict) and all(k in given for k in ("code", "message", "details")):
            return None
    else:
        # A sentence a server wrote in plain text ("Internal Server Error").
        text = raw.decode("utf-8", "replace").strip()
        given = {"detail": text[:500]} if text and "<" not in text else {}
        if not given:
            given = {"detail": MESSAGES.get(status) or code_of(status).replace("_", " ").capitalize()}
    return json.dumps(body(status, given), separators=(",", ":")).encode()
