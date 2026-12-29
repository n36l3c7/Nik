"""The routes of the views for a language model (``app/modelview``).

A view asks the API of Nik as the caller does: ``_Asker`` sends a request to this same
application, with the caller's own key or session and nothing else, and reads the JSON. So a
view shows what the routes it asks would show this caller, and is refused where they refuse.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote, urlencode

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response

from .. import modelview
from ..core.security import Principal, principal
from ..modelview import views  # noqa: F401  (registers every view)

router = APIRouter(prefix="/model-view", tags=["model-view"])

# What of the caller's request goes with what a view asks: who it is, and on whose behalf.
_PASSED = ("cookie", "x-api-key", "x-magi-session", "x-magi-run", "x-magi-on-behalf-of", "x-forwarded-for", "x-real-ip")
# A view reads: besides GET, only these POST routes, which compute and change nothing.
_READ_POSTS = ("/api/query", "/api/query/aggregate")
# One answer of the API a view may read, at most.
_MAX_ANSWER = 32 * 1024 * 1024


class _Asker:
    """``ask(path, **query)``: a GET route of the API, as the caller. Keeps what was stated of TLP."""

    def __init__(self, request: Request):
        self._request = request
        self.tlps: list[Any] = []
        self._budget = [200_000]
        self.asked = 0

    async def __call__(self, path: str, **query: Any) -> Any:
        return await self._send("GET", path, query, None)

    async def post(self, path: str, body: Any, **query: Any) -> Any:
        if path not in _READ_POSTS:
            raise RuntimeError(f"a view only reads: {path} is not a route it may POST to")
        return await self._send("POST", path, query, body)

    async def maybe(self, path: str, **query: Any) -> Any:
        """As ``ask``, but None where the route says there is nothing (404) or the caller may not (403)."""
        try:
            return await self._send("GET", path, query, None)
        except modelview.ViewError as error:
            if error.status in (403, 404):
                return None
            raise

    @staticmethod
    def seg(value: Any) -> str:
        """A value as one segment of a path."""
        return quote(str(value), safe="")

    async def _send(self, method: str, path: str, query: dict[str, Any], body: Any) -> Any:
        if not path.startswith("/api/") or path.startswith("/api/model-view") or "?" in path or "#" in path:
            raise RuntimeError(f"not a route a view may ask: {path}")
        self.asked += 1
        if self.asked > 40:
            raise modelview.ViewError(500, "The view asked for too much", "view_too_large")
        given = [(k, v) for k, v in query.items() if v is not None]
        text = urlencode([(k, str(v).lower() if isinstance(v, bool) else v) for k, v in given], doseq=True)
        payload = b"" if body is None else json.dumps(body).encode()
        own = self._request.scope
        headers = [(k, v) for k, v in own["headers"] if k.decode("latin-1").lower() in _PASSED]
        if body is not None:
            headers += [(b"content-type", b"application/json"), (b"content-length", str(len(payload)).encode())]
        scope = {
            "type": "http",
            "asgi": own.get("asgi", {"version": "3.0"}),
            "http_version": own.get("http_version", "1.1"),
            "method": method,
            "scheme": own.get("scheme", "http"),
            "path": path,
            "raw_path": path.encode(),
            "root_path": own.get("root_path", ""),
            "query_string": text.encode(),
            "headers": headers,
            "client": own.get("client"),
            "server": own.get("server"),
            "app": own.get("app"),
            "state": {},
        }
        sent = False

        async def receive() -> dict[str, Any]:
            nonlocal sent
            if sent:
                return {"type": "http.disconnect"}
            sent = True
            return {"type": "http.request", "body": payload, "more_body": False}

        status = 500
        chunks: list[bytes] = []
        size = 0

        async def send(message: dict[str, Any]) -> None:
            nonlocal status, size
            if message["type"] == "http.response.start":
                status = message["status"]
            elif message["type"] == "http.response.body":
                piece = message.get("body", b"")
                size += len(piece)
                if size <= _MAX_ANSWER:
                    chunks.append(piece)

        await self._request.app(scope, receive, send)
        if size > _MAX_ANSWER:
            raise modelview.ViewError(
                500, "What the view reads is too large to be written as one view", "view_too_large"
            )
        raw = b"".join(chunks)
        try:
            value = json.loads(raw) if raw else None
        except ValueError:
            value = None
        if status >= 400:
            said = value if isinstance(value, dict) else {}
            raise modelview.ViewError(
                status, str(said.get("message") or "The view could not be read"), said.get("code")
            )
        modelview.stated_tlps(value, self.tlps, self._budget)
        return value


def _refuse(error: modelview.ViewError) -> HTTPException:
    # What the caller may not see, or is not there, is answered as the route answered it; anything
    # else that went wrong inside is the view's own failure.
    status = error.status if error.status in (400, 401, 403, 404, 409, 422, 429) else 502
    return HTTPException(status_code=status, detail=error.message)


def _page(max_chars: int, cursor: str | None) -> tuple[int, int]:
    if cursor in (None, ""):
        return max_chars, 0
    if not str(cursor).isdigit() or len(str(cursor)) > 9:
        raise HTTPException(status_code=422, detail="cursor is the `next` of the answer before")
    return max_chars, int(cursor)


async def _give(
    request: Request, response: Response, kind: str, item: str | None, max_chars: int, cursor: str | None
) -> dict:
    found = modelview.VIEWS.get(kind)
    if found is None or (found.of is None) != (item is None):
        raise HTTPException(status_code=404, detail="There is no such view: GET /api/model-view lists them")
    limit, at = _page(max_chars, cursor)
    params: dict[str, Any] = {"defang": False}
    for param in (*found.params, *modelview.COMMON):
        raw = request.query_params.get(param.name)
        if raw is None or raw == "":
            if param.required:
                raise HTTPException(status_code=422, detail=f"{param.name} is needed")
            params[param.name] = param.default
        elif param.type == "integer":
            if not raw.lstrip("-").isdigit() or len(raw) > 12:
                raise HTTPException(status_code=422, detail=f"{param.name} is a whole number")
            params[param.name] = int(raw)
        elif param.type == "boolean":
            params[param.name] = raw.lower() in ("1", "true", "yes", "on")
        else:
            params[param.name] = raw[:2000]
    ask = _Asker(request)
    try:
        doc = await (found.build(ask, item, params) if found.of else found.build(ask, params))
    except modelview.ViewError as error:
        raise _refuse(error) from None
    out = modelview.envelope(found, doc, item, ask.tlps, limit, at)
    response.headers["ETag"] = out["etag"]
    return out


_MAX = Query(
    modelview.DEFAULT_CHARS,
    ge=modelview.MIN_CHARS,
    le=modelview.MAX_CHARS,
    description="The most characters of Markdown in one answer.",
)
_CURSOR = Query(None, max_length=9, description="The `next` of the answer before, for the page after it.")
_DEFANG = Query(False, description="Write addresses and domains so that nothing opens them.")


@router.get("", summary="List the views for a language model")
def list_model_views(caller: Principal = Depends(principal)) -> dict:
    """Every screen of Nik that can be read as one document: its ``kind``, what it shows, what its
    ``id`` names (``of``; null for a screen that is a collection), its parameters, the permission
    it needs and whether it can be long. ``allowed`` says whether this caller holds the permission.
    A screen that is not listed here cannot be read this way."""
    views_ = modelview.listing()
    for one in views_:
        one["allowed"] = caller.has(*one["permission"])
    return {"views": views_, "tlp": "clear", "fence": modelview.envelope_fence()}


@router.get("/search", summary="Search incidents, indicators, artifacts and evidence, for a language model")
async def search_model_views(
    request: Request,
    response: Response,
    q: str = Query(..., min_length=1, max_length=200, description="The words to look for."),
    max_chars: int = _MAX,
    cursor: str | None = _CURSOR,
    defang: bool = _DEFANG,
    _caller: Principal = Depends(principal),
) -> dict:
    """What the global search finds for ``q``, as short entries with ``links`` to the views of each."""
    return await _give(request, response, "search", None, max_chars, cursor)


@router.get("/{kind}", summary="Read a screen that is a collection, for a language model")
async def get_model_view(
    kind: str,
    request: Request,
    response: Response,
    max_chars: int = _MAX,
    cursor: str | None = _CURSOR,
    defang: bool = _DEFANG,
    _caller: Principal = Depends(principal),
) -> dict:
    """A screen that lists things (the incidents, the indicators, the runs), as one document:
    ``markdown`` to read, ``data`` for the exact values, ``links`` to go on from, the ``tlp`` of
    what it holds. The view's own parameters (``GET /api/model-view``) are given in the query."""
    return await _give(request, response, kind, None, max_chars, cursor)


@router.get("/{kind}/{item_id}", summary="Read a screen of one object, for a language model")
async def get_model_view_of(
    kind: str,
    item_id: str,
    request: Request,
    response: Response,
    max_chars: int = _MAX,
    cursor: str | None = _CURSOR,
    defang: bool = _DEFANG,
    _caller: Principal = Depends(principal),
) -> dict:
    """A screen of one object (a tab of an incident, an analysis, a playbook, a run), as one
    document. ``id`` is what the view says it is ``of``: for an incident its uuid."""
    return await _give(request, response, kind, item_id, max_chars, cursor)
