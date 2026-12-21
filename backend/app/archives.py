"""An archive opened down to its last file: a zip with a RAR inside, a RAR with a zip inside.

What a product hands over is often an archive in an archive: an EDR gives the files it fetched in a zip protected by
a password, and the file it fetched was itself a ``.rar`` somebody had sent. ``open_chain`` opens the archive it is
given (``unpack`` for a zip, ``unrar`` for a RAR) and then every archive it finds inside, and inside those, so that
what comes out is the files themselves:

- **Bounded together.** However deep it goes, the chain gives no more files than one archive may (``MEMBERS_MAX``)
  and no more bytes than one upload (``limit``), all levels counted together, and it goes no deeper than
  ``DEPTH_MAX`` archives. An archive that would take it over a bound is not opened: it stays a file.
- **An archive inside is evidence too.** It is an entry like the others (``opened`` says it was opened), so that
  whoever keeps the files keeps it and relates what it held to it, not to the archive that held it.
- **A document is not an archive.** An Office document, a Java or Android package and an e-book are zips inside;
  they are files to analyse, and are never opened here (``is_archive``).
- **A password is tried, never guessed.** An archive inside is tried with the password that was given for the first,
  then with ``infected``. One that neither opens, a protected RAR, or one that is damaged stays a file, with the
  reason among what was left out.
"""

from __future__ import annotations

import io
import re
import zipfile
from dataclasses import dataclass, field

import pyzipper

from . import unpack, unrar

DEPTH_MAX = 4  # archives one inside the other, the first included
ZIP_MAGIC = b"PK\x03\x04"
# Formats that are a zip inside and are a file to analyse, never an archive to open.
_ZIP_INSIDE = re.compile(
    r"\.(docx|docm|dotx|dotm|xlsx|xlsm|xlsb|xltx|xltm|pptx|pptm|potx|potm|ppsx|ppsm|vsdx|odt|ods|odp|odg|epub|jar|war"
    r"|ear|apk|aab|aar|ipa|xpi|crx|vsix|nupkg|whl|egg|appx|msix|appxbundle|msixbundle|kmz|one)$",
    re.IGNORECASE,
)
# A member with one of these names says the same of a zip that has lost its extension.
_ZIP_INSIDE_NAMES = frozenset(
    {"[Content_Types].xml", "META-INF/MANIFEST.MF", "AndroidManifest.xml", "mimetype", "META-INF/container.xml"}
)


@dataclass
class Entry:
    name: str  # as its archive says it, cleaned: a text, never a path
    data: bytes
    parent: int | None  # the entry (an archive that was opened) it was taken out of; None: the archive given
    depth: int  # 1 for what the archive given holds
    opened: bool = False  # it is an archive and was opened: the entries that name it are what it held


@dataclass
class Chain:
    entries: list[Entry] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)  # {name, reason}
    opened: str = "none"  # how the archive given was opened: "none", "given" or "usual"

    @property
    def files(self) -> list[Entry]:
        """The last files of the chain: every entry that is not an archive that was opened."""
        return [entry for entry in self.entries if not entry.opened]

    @property
    def archives(self) -> int:
        """How many archives inside the first were opened."""
        return sum(1 for entry in self.entries if entry.opened)

    def skip(self, name: str, reason: str) -> None:
        if len(self.skipped) < unpack.SKIPPED_MAX:
            self.skipped.append({"name": name, "reason": reason})


def is_archive(data: bytes, name: str = "") -> bool:
    """Whether a file is an archive this module opens: a RAR, or a zip that is not a document or a package."""
    if unrar.is_rar(data):
        return True
    if data[:4] != ZIP_MAGIC or _ZIP_INSIDE.search(name or ""):
        return False
    try:
        with pyzipper.AESZipFile(io.BytesIO(data)) as archive:
            names = {info.filename for info in archive.infolist()[:2000]}
    except (zipfile.BadZipFile, pyzipper.BadZipFile, ValueError, OSError, NotImplementedError):
        return False
    return not names & _ZIP_INSIDE_NAMES


def _open(data: bytes, password: str, limit: int, usual: bool) -> tuple[unpack.Unpacked, str]:
    if unrar.is_rar(data):
        return unrar.members(data, limit=limit), "none"
    if usual:
        return unpack.open_with(data, password, limit=limit)
    return unpack.members(data, password, limit=limit), "given" if password else "none"


def open_chain(data: bytes, password: str = "", *, limit: int, usual: bool = True, fmt: str = "") -> Chain:
    """The files of an archive and of every archive inside it. ``limit`` is the size of an upload: no file is larger,
    and all of them together are not, whatever the depth. ``usual`` tries ``infected`` on the archive given when the
    password does not open it (an archive inside is always tried with both). ``fmt`` says what the archive given
    must be (``zip``): anything else is refused. Raises ``UnpackError`` when the archive given cannot be opened;
    one inside that cannot stays a file."""
    if fmt and fmt not in unpack.FORMATS:
        raise unpack.UnpackError("Only a zip archive is unpacked")
    if fmt == "zip" and unrar.is_rar(data):
        raise unpack.UnpackError("The file is not a zip archive Nik can read: nothing was unpacked")
    first, opened = _open(data, password, limit, usual)
    chain = Chain(opened=opened, skipped=list(first.skipped)[: unpack.SKIPPED_MAX])
    used = 0

    def take(found: unpack.Unpacked, parent: int | None, depth: int, path: str) -> None:
        nonlocal used
        for member in found.members:
            shown = f"{path}{member.name}"
            if len(chain.entries) >= unpack.MEMBERS_MAX:
                chain.skip(
                    shown, f"Only the first {unpack.MEMBERS_MAX} files of an archive and of those inside it are kept"
                )
                continue
            if used + len(member.data) > limit:
                chain.skip(shown, "The archives hold more than the limit of an upload together: it was not kept")
                continue
            used += len(member.data)
            entry = Entry(name=member.name, data=member.data, parent=parent, depth=depth)
            chain.entries.append(entry)
            index = len(chain.entries) - 1
            if not is_archive(member.data, member.name):
                continue
            if depth >= DEPTH_MAX:
                chain.skip(shown, f"An archive {DEPTH_MAX} archives deep: it is kept as a file and not opened")
                continue
            room = limit - used
            if room <= 0 or len(chain.entries) >= unpack.MEMBERS_MAX:
                chain.skip(
                    shown, "An archive inside the archive: there is no room left to open it, it is kept as a file"
                )
                continue
            try:
                inside, _how = _open(member.data, password, room, True)
            except unpack.UnpackError as error:
                why = error.message.replace(": nothing was unpacked", "").rstrip(".")
                chain.skip(shown, f"An archive inside the archive, kept as a file and not opened. {why}")
                continue
            entry.opened = True
            for left in inside.skipped:
                chain.skip(f"{shown} → {left['name']}", left["reason"])
            take(inside, index, depth + 1, f"{shown} → ")

    take(first, None, 1, "")
    return chain
