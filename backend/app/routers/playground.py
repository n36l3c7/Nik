"""The Playground: commands outside any incident, for who may run automations (5.3)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session as OrmSession

from .. import commands, playground
from ..automation import state as automation_state
from ..core import audit
from ..core.db import get_db
from ..core.models import PlaygroundEntry
from ..core.security import Principal, runner_principal

router = APIRouter(prefix="/playground", tags=["playground"])


class LineIn(BaseModel):
    line: str = Field(min_length=1, max_length=commands.LINE_MAX)
    # A command that changes something outside runs only once this is sent.
    confirm: bool = False


class QueryIn(BaseModel):
    line: str = Field(min_length=2, max_length=commands.LINE_MAX, description="!name argument=value")
    # How long the answer waits for the result, in seconds.
    wait: int = Field(default=60, ge=0, le=110)


@router.get("")
def list_entries(
    limit: int = Query(200, ge=1, le=playground.MAX_SHOWN),
    show: str = Query("all"),
    caller: Principal = Depends(runner_principal),
    db: OrmSession = Depends(get_db),
) -> dict:
    """What the caller typed in the Playground and what it gave, oldest first. Nobody else's.
    ``show`` keeps the ``notes`` or the ``commands``."""
    if show not in playground.SHOWS:
        raise HTTPException(status_code=400, detail="show is one of: " + ", ".join(playground.SHOWS))
    return {"entries": playground.entries(db, caller.actor, limit, show)}


@router.post("/command", status_code=status.HTTP_201_CREATED, response_model=None)
def run_line(body: LineIn, caller: Principal = Depends(runner_principal), db: OrmSession = Depends(get_db)):
    """Run ``!name arg=value`` with no incident, as a run of one node; plain text, or
    ``/note``, is a note to oneself. ``409`` with ``needsConfirm`` for a command that changes
    something outside until ``confirm`` is sent; ``400`` with what is wrong in the line, and for
    ``/assign`` and ``/close``, which are about an incident."""
    try:
        parsed = commands.parse(body.line)
    except commands.CommandError as error:
        raise HTTPException(status_code=400, detail=error.message) from None
    if parsed.kind == "note" or (parsed.kind == "slash" and parsed.name == "note"):
        if not parsed.text:
            raise HTTPException(status_code=400, detail="A note needs its text")
        entry = playground.add(db, caller.actor, "note", {"text": parsed.text})
        db.commit()
        return JSONResponse(status_code=201, content=playground.out(entry))
    if parsed.kind != "command":
        raise HTTPException(
            status_code=400,
            detail=f"/{parsed.name} is about an incident: the Playground has none. Use it in a War Room",
        )
    if not automation_state.enabled(db):
        raise HTTPException(status_code=409, detail="Automation is stopped: an admin can start it again in Settings")
    try:
        target = commands.resolve(db, parsed)
    except commands.CommandError as error:
        raise HTTPException(status_code=400, detail=error.message) from None
    if target.changes and not body.confirm:
        return JSONResponse(status_code=409, content=commands.confirm_answer(target))
    entry, run = commands.start(db, None, body.line.strip(), target, parsed, caller.actor)
    audit.record(db, caller.actor, "playground.command", f"Ran {target.title} in the Playground", target=target.title)
    db.commit()
    return JSONResponse(status_code=201, content={**playground.out(entry), "runId": run.id})


@router.get("/queries")
def list_queries(
    about: str = Query("", max_length=200, description="Words looked for in the name, the description and the system."),
    _caller: Principal = Depends(runner_principal),
    db: OrmSession = Depends(get_db),
) -> dict:
    """The read commands of the systems Nik is connected to (an EDR, a SIEM, a ticketing system,
    threat intelligence): what ``POST /api/playground/query`` runs. Look here when something is
    not in Nik itself: an alert, a detection, an event, an endpoint, a user, a log. With nothing
    asked it gives the systems and the names of their commands; with ``about`` (``alert``,
    ``sentinelone query``) the commands that match, with their arguments and the line to send."""
    return commands.read_commands(db, about)


@router.post("/query", response_model=None)
def run_query(body: QueryIn, caller: Principal = Depends(runner_principal), db: OrmSession = Depends(get_db)):
    """Read from a system Nik is connected to, with one read command of a connector, and wait
    for what it gives: ``!sentinelone-sdl-get-alert id=…``. The commands and their arguments are
    listed by ``GET /api/playground/queries``. It changes nothing, in Nik or outside: a command
    that changes something outside, and a script, is refused (``403``) and belongs to
    ``POST /api/playground/command``. The answer holds ``status`` (``done``, ``failed``, or
    ``running`` when it took longer than ``wait``: ``GET /api/automation/runs/{runId}`` follows
    it), ``output`` and ``error``."""
    try:
        parsed = commands.parse(body.line)
    except commands.CommandError as error:
        raise HTTPException(status_code=400, detail=error.message) from None
    if parsed.kind != "command":
        raise HTTPException(status_code=400, detail="A query is one command: !name argument=value")
    if not automation_state.enabled(db):
        raise HTTPException(status_code=409, detail="Automation is stopped: an admin can start it again in Settings")
    try:
        target = commands.resolve(db, parsed)
    except commands.CommandError as error:
        raise HTTPException(status_code=400, detail=error.message) from None
    if target.node.get("kind") != "action" or not (target.connector or target.lookup):
        raise HTTPException(
            status_code=403,
            detail=f"{target.title} is not a read command of a connector: a query runs nothing else",
        )
    if target.changes:
        raise HTTPException(
            status_code=403,
            detail=f"{target.title} changes something outside Nik: a query only reads",
        )
    entry, run = commands.start(db, None, body.line.strip(), target, parsed, caller.actor)
    audit.record(db, caller.actor, "playground.query", f"Queried with {target.title}", target=target.title)
    db.commit()
    run_id, entry_id = run.id, entry.id
    step = playground.wait_for_step(db, run_id, body.wait)
    done = step is not None and step.status in ("done", "failed", "skipped", "interrupted")
    return {
        "runId": run_id,
        "entryId": entry_id,
        "command": target.title,
        "status": step.status if done and step is not None else "running",
        "output": step.output if done and step is not None else None,
        "error": step.error if done and step is not None else None,
    }


@router.get("/{entry_id}")
def get_entry(entry_id: str, caller: Principal = Depends(runner_principal), db: OrmSession = Depends(get_db)) -> dict:
    """One entry of the caller's Playground, with what its step got, gave and sent."""
    row = db.get(PlaygroundEntry, entry_id)
    if row is None or row.owner != caller.actor:
        raise HTTPException(status_code=404, detail="Entry not found")
    return {**playground.out(row), "step": playground.step_detail(db, row)}


@router.delete("", status_code=status.HTTP_204_NO_CONTENT)
def clear(caller: Principal = Depends(runner_principal), db: OrmSession = Depends(get_db)) -> Response:
    """Forget the caller's history. The runs behind it stay in the list of runs."""
    playground.clear(db, caller.actor)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
