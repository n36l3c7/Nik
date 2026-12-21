"""A RAR archive taken apart, in a process of its own: ``python -I extract_job.py <archive> <request as JSON>``.

``server.py`` starts this for ``POST /extract``. It is for an archive a person sends to have what is inside analysed
(a zip is opened by the backend itself, in Python; a RAR needs a library written in C, which is why it is opened
here, in the worker that reads hostile files, and nowhere else). It is unpacking and nothing else:

* the archive is read by **libarchive** (BSD-2-Clause), with the RAR and RAR5 readers only and no filter: a file
  that says it is a RAR and is something else is not handed to another reader;
* no name is ever used as a path: a member is written under a name of this job and kept as ``<files>/<sha256>.bin``,
  where the worker holds what it was given, so that the backend takes it with ``POST /member``. A name is a text;
* a folder is passed over; a link, a device or a pipe is skipped and said so, and never made;
* it is bounded: so many members at most (``maxMembers``), each no larger than ``member`` bytes and all together no
  larger than ``total``, whatever the archive says of its sizes; memory and CPU time by the limits of the process;
* a member protected by a password is not opened (the library does not decrypt RAR): it is skipped with the reason
  and the end line says the archive is ``locked``;
* an archive inside the archive is a file like the others: it is not opened.

The answer is one JSON object per line:

    {"t": "member", "n", "path", "size", "sha256", "kept"}        ``skip``: the reason it was not taken, when not
    {"t": "end", "members", "bytes", "kept", "skipped", "unlisted", "locked", "format", "stopped", "error"}
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

MARGIN = 256 * 1024 * 1024  # what is left free on the disk of the worker whatever it unpacks
PIECE = 1024 * 1024
MAGIC = b"Rar!\x1a\x07"
MEMBERS_MAX = 200
MEMBER_MAX = 1024**3
HEADERS_MAX = 4096  # blocks of a RAR5 read to learn whether it is protected
NAME_MAX = 1000
PROTECTED = "it is protected by a password, and Nik does not open a protected RAR"  # noqa: S105 - a sentence


def limits(member_max: int) -> None:
    try:
        import resource
    except ImportError:  # a development machine: nothing to bound with
        return
    memory = int(os.environ.get("FORENSICS_JOB_MEMORY_MB", "1536")) * 1024 * 1024
    seconds = int(os.environ.get("FORENSICS_JOB_SECONDS", "21600"))
    for what, soft in (
        (resource.RLIMIT_DATA, memory),
        (resource.RLIMIT_CPU, seconds),
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_FSIZE, member_max + PIECE),
    ):
        try:
            _soft, hard = resource.getrlimit(what)
            wanted = soft if hard == resource.RLIM_INFINITY else min(soft, hard)
            resource.setrlimit(what, (wanted, hard if hard != resource.RLIM_INFINITY else wanted))
        except (ValueError, OSError):
            continue


def say(event: dict) -> None:
    out = sys.stdout.buffer
    out.write(json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode("utf-8", "replace") + b"\n")
    out.flush()


def version_of(path: str) -> str | None:
    """``rar`` (up to 4.x) or ``rar5``, by the first bytes; None for what is not a RAR."""
    with open(path, "rb") as handle:
        head = handle.read(8)
    if not head.startswith(MAGIC):
        return None
    if head[6:7] == b"\x00":
        return "rar"
    if head[6:8] == b"\x01\x00":
        return "rar5"
    return None


def _vint(handle) -> int | None:
    """A variable-length integer of RAR5: seven bits a byte, the lowest first."""
    value = shift = 0
    for _ in range(10):
        byte = handle.read(1)
        if not byte:
            return None
        value |= (byte[0] & 0x7F) << shift
        if not byte[0] & 0x80:
            return value
        shift += 7
    return None


def rar5_protected(path: str) -> bool:
    """Whether a RAR5 says it is encrypted: an encryption header (the names are protected too), or a file with an
    encryption record. The library reads past both without a word, so this walks the headers itself, and nothing
    else: no data is read."""
    try:
        with open(path, "rb") as handle:
            handle.seek(8)
            for _ in range(HEADERS_MAX):
                if len(handle.read(4)) < 4:  # the checksum of the header
                    return False
                size = _vint(handle)
                if size is None or size > 2 * 1024 * 1024:
                    return False
                start = handle.tell()
                kind, flags = _vint(handle), _vint(handle)
                if kind is None or flags is None:
                    return False
                if kind == 4:
                    return True
                extra = _vint(handle) if flags & 0x1 else 0
                data = _vint(handle) if flags & 0x2 else 0
                if extra is None or data is None:
                    return False
                if kind in (2, 3) and extra:
                    handle.seek(start + size - extra)
                    end = start + size
                    while handle.tell() < end:
                        length = _vint(handle)
                        at = handle.tell()
                        record = _vint(handle)
                        if length is None or record is None:
                            return False
                        if record == 1:
                            return True
                        handle.seek(at + length)
                if kind == 5:
                    return False
                handle.seek(start + size + data)
    except OSError:
        return False
    return False


def rar4_protected(path: str) -> bool:
    """Whether the headers of a RAR up to 4.x are encrypted (the flag of the main header): the names cannot be read."""
    try:
        with open(path, "rb") as handle:
            handle.seek(7)
            main = handle.read(7)
    except OSError:
        return False
    return len(main) == 7 and main[2] == 0x73 and bool(int.from_bytes(main[3:5], "little") & 0x0080)


def clean(name: object) -> str:
    text = name if isinstance(name, str) else ""
    return "".join(" " if ord(char) < 32 or ord(char) == 127 else char for char in text)[:NAME_MAX] or "(no name)"


def extract(path: str, request: dict) -> int:
    total_cap = int(request["total"])
    member_max = min(int(request.get("member") or total_cap), total_cap, MEMBER_MAX)
    max_members = min(int(request.get("maxMembers") or MEMBERS_MAX), MEMBERS_MAX)
    files, scratch = str(request["files"]), str(request["scratch"])
    os.makedirs(files, exist_ok=True)
    os.makedirs(scratch, exist_ok=True)
    ending = {
        "t": "end",
        "members": 0,
        "bytes": 0,
        "kept": 0,
        "skipped": 0,
        "unlisted": 0,
        "locked": False,
        "format": None,
        "stopped": None,
        "error": None,
    }
    version = version_of(path)
    if version is None:
        ending["error"] = "This is not a RAR archive"
        say(ending)
        return 3
    ending["format"] = version
    protected = rar5_protected(path) if version == "rar5" else rar4_protected(path)
    try:
        import libarchive
        from libarchive import ffi
    except (ImportError, OSError, AttributeError) as error:  # the library is not in this image
        ending["error"] = f"This worker cannot open a RAR archive ({type(error).__name__})"
        say(ending)
        return 3
    try:
        data_encrypted = ffi.ffi("entry_is_data_encrypted", [ffi.c_archive_entry_p], ffi.c_int)
    except (AttributeError, OSError):
        data_encrypted = None
    held = os.path.join(scratch, "member")
    listed = total = 0
    stopped = False
    try:
        with libarchive.file_reader(path, format_name=version, filter_name="none") as archive:
            for entry in archive:
                if entry.isdir:
                    continue
                if listed >= max_members:
                    ending["unlisted"] += 1
                    ending["stopped"] = f"only the first {max_members} files are taken out"
                    continue
                line = {"t": "member", "n": listed, "path": clean(entry.pathname), "size": 0, "sha256": None}
                line["kept"] = False
                listed += 1
                size = entry.size if isinstance(entry.size, int) and entry.size >= 0 else 0
                line["size"] = size
                reason = None
                locked = protected or bool(data_encrypted and data_encrypted(entry._entry_p) == 1)  # noqa: SLF001
                if not entry.isreg:
                    reason = "it is a link or a special file: it is never followed or made"
                elif locked:
                    reason = PROTECTED
                    ending["locked"] = True
                elif size == 0:
                    reason = "it is empty"
                elif size > member_max:
                    reason = f"it is larger than the {max(1, member_max >> 20)} MB a file may be"
                elif stopped or total + size > total_cap:
                    if not stopped:
                        ending["stopped"] = f"the archive expands to more than the {total_cap >> 20} MB allowed"
                    stopped = True
                    reason = "the archive is larger than the unpacked size allowed: this file was not taken out"
                elif shutil.disk_usage(scratch).free < size + MARGIN:
                    reason = "the worker has no room on its disk for it"
                    ending["stopped"] = ending["stopped"] or "the worker ran out of room on its disk"
                if reason is None:
                    digest = hashlib.sha256()
                    written = 0
                    try:
                        with open(held, "wb") as out:
                            for piece in entry.get_blocks(PIECE):
                                written += len(piece)
                                # What the archive says of a size is not believed: writing stops at the limit.
                                if written > member_max or total + written > total_cap:
                                    raise OverflowError
                                digest.update(piece)
                                out.write(piece)
                    except OverflowError:
                        reason = "it holds more than the archive says, or than a file may: it is not taken out"
                    except Exception as error:  # noqa: BLE001 - the library raises its own for a damaged member
                        said = str(error).split(" (errno=")[0][:100]
                        reason = f"it cannot be read out of the archive ({said})"
                    else:
                        if written == 0:
                            reason = "it is empty"
                if reason is not None:
                    line["skip"] = reason
                    ending["skipped"] += 1
                    say(line)
                    continue
                total += written
                sha256 = digest.hexdigest()
                target = os.path.join(files, f"{sha256}.bin")
                if os.path.exists(target):
                    os.unlink(held)
                else:
                    os.replace(held, target)
                line.update(size=written, sha256=sha256, kept=True)
                ending["kept"] += 1
                say(line)
    except Exception as error:  # noqa: BLE001 - an archive that is not one, damaged, or with protected names
        if protected:
            ending["locked"] = True
            ending["error"] = "The archive is protected by a password, and Nik does not open a protected RAR"
        elif listed == 0:
            said = str(error).split(" (errno=")[0][:150]
            ending["error"] = f"This is not a RAR archive Nik can open ({said})"
        else:
            ending["stopped"] = ending["stopped"] or "the archive is damaged after the files that were taken out"
    finally:
        if os.path.exists(held):
            os.unlink(held)
    ending["members"], ending["bytes"] = listed, total
    if protected and listed == 0 and not ending["error"]:
        ending["locked"] = True
        ending["error"] = "The archive is protected by a password, and Nik does not open a protected RAR"
    say(ending)
    return 3 if ending["error"] else 0


def main(argv: list[str]) -> int:
    path, request = argv[1], json.loads(argv[2])
    total = int(request["total"])
    limits(min(int(request.get("member") or total), total, MEMBER_MAX))
    return extract(path, request)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
