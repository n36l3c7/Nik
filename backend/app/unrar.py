"""Taking the files out of a RAR archive: asked of the forensics worker.

A zip is opened here, in Python (``unpack.py``). A RAR is not: reading one takes a library written in C, and an
archive a person sends is hostile input, so it is opened by the worker that reads hostile files, in a process of
its own (``workers/forensics/extract_job.py``, libarchive), and nowhere else. This module sends the archive, reads
what the worker found and fetches each file it took out:

    PUT  <worker>/files/<sha256>.bin      the archive (it is not in the store yet: it is sent from memory)
    POST <worker>/extract                 one line per file inside, then an end line
    POST <worker>/member                  the bytes of one file, by its SHA-256

``members`` answers like ``unpack.members``: the files as bytes, with the ones left out and why. The same bounds
hold (so many files, none larger than an upload, all together no larger than one), and what the worker gives is
checked again here: a file whose bytes are not the ones its hash names is left out.

A RAR protected by a password is not opened: the library does not decrypt RAR. It is said, and nothing is kept.
"""

from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.request
from typing import Any

from . import unpack
from .core.config import settings
from .workers import handover, watching

MAGIC = b"Rar!\x1a\x07"
HEADER = "X-Forensics-Token"
GIVE_TIMEOUT = 300
EXTRACT_TIMEOUT = 900
MEMBER_TIMEOUT = 120
NOT_CONFIGURED = "The forensics worker is not configured (FORENSICS_URL): a RAR archive cannot be opened"
PROTECTED = "The RAR archive is protected by a password, and Nik does not open a protected RAR: nothing was unpacked"  # noqa: S105


def is_rar(data: bytes) -> bool:
    return data[:6] == MAGIC


def _refusal(error: urllib.error.HTTPError) -> dict[str, Any]:
    try:
        said = json.loads(error.read() or b"{}")
    except ValueError:
        return {}
    return said if isinstance(said, dict) else {}


def _open(route: str, body: dict[str, Any], timeout: float):
    request = urllib.request.Request(  # noqa: S310 - operator-configured URL
        f"{settings.FORENSICS_URL}{route}",
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={HEADER: settings.FORENSICS_TOKEN, "Content-Type": "application/json", **watching.headers()},
    )
    return urllib.request.urlopen(request, timeout=timeout)  # noqa: S310


def _give(name: str, data: bytes) -> None:
    request = urllib.request.Request(  # noqa: S310 - operator-configured URL
        f"{settings.FORENSICS_URL}/files/{name}",
        data=data,
        method="PUT",
        headers={
            HEADER: settings.FORENSICS_TOKEN,
            "Content-Type": "application/octet-stream",
            "Content-Length": str(len(data)),
        },
    )
    with urllib.request.urlopen(request, timeout=GIVE_TIMEOUT) as response:  # noqa: S310
        response.read()


def _lines(name: str, data: bytes, limit: int) -> list[dict[str, Any]]:
    """What the worker says of the archive, a line each. The archive is given when the worker does not hold it."""
    body = {"name": name, "total": limit, "member": limit, "maxMembers": unpack.MEMBERS_MAX}
    gave = False
    while True:
        try:
            with _open("/extract", body, EXTRACT_TIMEOUT) as response:
                found = []
                for line in response:
                    if not line.strip():
                        continue
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(event, dict):
                        found.append(event)
                return found
        except urllib.error.HTTPError as error:
            said = _refusal(error)
            if not gave and handover.missing_of(error, said):
                gave = True
                _give(name, data)
                continue
            detail = str(said.get("detail") or f"The forensics worker answered {error.code}")
            raise unpack.UnpackError(f"{detail}: nothing was unpacked") from None


def _fetch(sha256: str, path: str, limit: int) -> bytes | None:
    """One file the worker took out, or None when it no longer holds it or gives something else."""
    try:
        with _open("/member", {"sha256": sha256, "path": path}, MEMBER_TIMEOUT) as response:
            data = response.read(limit + 1)
    except urllib.error.HTTPError:
        return None
    if len(data) > limit or hashlib.sha256(data).hexdigest() != sha256:
        return None
    return data


def members(data: bytes, *, limit: int) -> unpack.Unpacked:
    """The files of a RAR archive, as bytes. ``limit`` is the size of an upload: no file is larger, and all of them
    together are not. Raises ``UnpackError`` when the worker is not there, the archive is not one, or it is
    protected by a password."""
    if not settings.FORENSICS_URL:
        raise unpack.UnpackError(NOT_CONFIGURED)
    name = hashlib.sha256(data).hexdigest() + ".bin"
    try:
        lines = _lines(name, data, limit)
        end = next((line for line in reversed(lines) if line.get("t") == "end"), None)
        if end is None:
            raise unpack.UnpackError(
                "The forensics worker stopped before it had read the archive: nothing was unpacked"
            )
        if end.get("error"):
            if end.get("locked"):
                raise unpack.UnpackError(PROTECTED)
            raise unpack.UnpackError(f"{str(end['error'])[:300]}: nothing was unpacked")
        found = unpack.Unpacked()
        total = 0
        listed = [line for line in lines if line.get("t") == "member"][: unpack.MEMBERS_MAX]
        for line in listed:
            shown = unpack.clean_name(line.get("path")) or "(no name)"
            sha256 = line.get("sha256")
            if line.get("skip") or not line.get("kept") or not isinstance(sha256, str):
                reason = str(line.get("skip") or "it was not taken out")[:300]
                found.skip(shown, reason[:1].upper() + reason[1:])
                continue
            content = _fetch(sha256, str(line.get("path") or ""), limit)
            if content is None:
                found.skip(shown, "The worker did not give the file it took out")
                continue
            total += len(content)
            if total > limit:
                raise unpack.UnpackError(
                    f"The archive holds more than the {max(1, limit // (1024 * 1024))} MB limit of an upload once "
                    "unpacked: nothing was unpacked"
                )
            found.members.append(unpack.Member(name=shown, data=content))
        if not found.members and end.get("locked"):
            raise unpack.UnpackError(PROTECTED)
        unlisted = end.get("unlisted")
        if isinstance(unlisted, int) and unlisted > 0:
            found.skip(
                f"{unlisted} more file(s)", f"Only the first {unpack.MEMBERS_MAX} files of an archive are taken out"
            )
        return found
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        reason = getattr(error, "reason", error)
        raise unpack.UnpackError(f"The forensics worker cannot be reached ({reason}): nothing was unpacked") from None
