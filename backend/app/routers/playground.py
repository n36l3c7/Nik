"""The Playground: commands outside any incident, for who may run automations (5.3)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session as OrmSession

from .. import commands, playground
from ..automation import guard
from ..automation import state as automation_state
from ..core import audit
from ..core.db import get_db
from ..core.models import Connection, PlaygroundEntry
from ..core.security import Principal, admin_principal, runner_principal

router = APIRouter(prefix="/playground", tags=["playground"])


class LineIn(BaseModel):
    line: str = Field(min_length=1, max_length=commands.LINE_MAX)
    # A command that changes something outside runs only once this is sent.
    confirm: bool = False


class QueryIn(BaseModel):
    line: str = Field(min_length=2, max_length=commands.LINE_MAX, description="!name argument=value")
    # How long the answer waits for the result, in seconds.
    wait: int = Field(default=60, ge=0, le=110)


class GuardIn(BaseModel):
    """Open (``allow: true``) or close a class of data for the commands. Opening needs the double
    check: ``acknowledged``, and the name of the class typed as it is written."""

    dataClass: str = Field(alias="class", max_length=40)
    allow: bool = True
    acknowledged: bool = False
    confirmName: str = Field(default="", max_length=120)
    model_config = ConfigDict(populate_by_name=True)


def _some(names: list[str]) -> str:
    """The first names of a list, for a line of the audit log that must stay whole."""
    return ", ".join(names[:8]) + (", …" if len(names) > 8 else "") if names else "none"


@router.get("/guard")
def read_command_guard(_caller: Principal = Depends(runner_principal), db: OrmSession = Depends(get_db)) -> dict:
    """The classes of data the data guard can let a command send to a connected system, each
    ``open`` or not: the commands typed in the War Room and the Playground, and the queries.
    Nothing is open until an admin opens it (``PUT /api/playground/guard``)."""
    return {"guard": commands.guard_classes(db)}


@router.put("/guard")
def set_command_guard(
    body: GuardIn, caller: Principal = Depends(admin_principal), db: OrmSession = Depends(get_db)
) -> dict:
    """Open or close a class of data for the commands typed in the War Room and the Playground,
    and for the queries (**admin**). A playbook keeps to what was opened for it, not to this.
    Whole messages, files, samples and TLP:RED data cannot be opened for a command. Opening needs
    the double check; both are in the audit log, and opening names the systems that will be able
    to receive the class."""
    if body.dataClass not in commands.GUARD_CLASSES:
        raise HTTPException(status_code=400, detail="This class of data cannot be opened for the commands")
    label = guard.CLASSES[body.dataClass]["label"]
    # Whether it is open is read under the lock: closed by another admin a moment ago, it is opened
    # again only with the double check.
    commands.lock_guard(db)
    is_open = any(item["open"] for item in commands.guard_classes(db) if item["id"] == body.dataClass)
    if body.allow and not is_open and (not body.acknowledged or body.confirmName != label):
        raise HTTPException(
            status_code=400,
            detail="Confirm by ticking the box and typing the name of the class exactly as it is written",
        )
    if commands.set_guard(db, body.dataClass, body.allow, caller.actor):
        if body.allow:
            names = list(
                db.scalars(select(Connection.name).where(Connection.enabled.is_(True)).order_by(Connection.name))
            )
            shared = sorted(automation_state.read(db).get("hosts") or [])
            audit.record(
                db,
                caller.actor,
                "commands.guard.open",
                f"Commands may send {label.lower()} wherever a command reaches: {len(names)} instances that are on"
                f" ({_some(names)}), {len(shared)} hosts every playbook may reach ({_some(shared)}),"
                " and what is turned on or listed later",
                target=label,
            )
        else:
            audit.record(
                db, caller.actor, "commands.guard.close", f"Commands may no longer send {label.lower()}", target=label
            )
    db.commit()
    return {"guard": commands.guard_classes(db)}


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
