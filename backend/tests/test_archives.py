"""An archive opened down to its last file (``app/archives.py``): the chain, its bounds, what is not an archive."""

from __future__ import annotations

import io
import zipfile

import pytest
import pyzipper

from app import archives, unpack, unrar

LIMIT = 1 << 20


def zip_of(members: dict[str, bytes], password: str = "") -> bytes:
    held = io.BytesIO()
    if password:
        with pyzipper.AESZipFile(held, "w", compression=zipfile.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as archive:
            archive.setpassword(password.encode())
            for name, data in members.items():
                archive.writestr(name, data)
    else:
        with zipfile.ZipFile(held, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data in members.items():
                archive.writestr(name, data)
    return held.getvalue()


@pytest.fixture()
def rars(monkeypatch):
    """RAR archives of the test: bytes that begin as one does, and what the worker would say they hold."""
    held: dict[bytes, dict[str, bytes] | str] = {}

    def members(data: bytes, *, limit: int) -> unpack.Unpacked:
        inside = held[data]
        if isinstance(inside, str):
            raise unpack.UnpackError(inside)
        return unpack.Unpacked(members=[unpack.Member(name=name, data=body) for name, body in inside.items()])

    monkeypatch.setattr(unrar, "members", members)

    def make(inside: dict[str, bytes] | str, salt: bytes = b"") -> bytes:
        data = b"Rar!\x1a\x07\x01\x00 a rar of the test " + salt
        held[data] = inside
        return data

    return make


def names(chain: archives.Chain) -> list[tuple[str, int | None, bool]]:
    return [(entry.name, entry.parent, entry.opened) for entry in chain.entries]


def test_a_protected_zip_with_a_rar_inside_is_opened_down_to_the_last_file(rars):
    rar = rars({"invoice.exe": b"MZ the file somebody received", "readme.txt": b"read me"})
    outer = zip_of({"C/Users/bob/Downloads/invoice.rar": rar, "notes.txt": b"beside it"}, "S3cret")
    chain = archives.open_chain(outer, "S3cret", limit=LIMIT)
    assert chain.opened == "given" and chain.archives == 1 and chain.skipped == []
    assert names(chain) == [
        ("C/Users/bob/Downloads/invoice.rar", None, True),
        ("invoice.exe", 0, False),
        ("readme.txt", 0, False),
        ("notes.txt", None, False),
    ]
    assert [entry.name for entry in chain.files] == ["invoice.exe", "readme.txt", "notes.txt"]
    assert chain.entries[1].data == b"MZ the file somebody received" and chain.entries[1].depth == 2


def test_a_rar_with_a_zip_inside_and_a_zip_in_a_zip_are_opened_too(rars):
    inner = zip_of({"deep.txt": b"the last file"})
    middle = zip_of({"inner.zip": inner, "beside.txt": b"x"})
    chain = archives.open_chain(rars({"middle.zip": middle}), limit=LIMIT)
    assert names(chain) == [
        ("middle.zip", None, True),
        ("inner.zip", 0, True),
        ("deep.txt", 1, False),
        ("beside.txt", 0, False),
    ]
    assert chain.archives == 2 and [entry.depth for entry in chain.entries] == [1, 2, 3, 2]


def test_an_archive_inside_is_tried_with_the_password_given_then_with_infected_and_else_stays_a_file():
    same = zip_of({"a.txt": b"same password"}, "S3cret")
    usual = zip_of({"b.txt": b"the usual one"}, "infected")
    other = zip_of({"c.txt": b"another password"}, "something else")
    outer = zip_of({"same.zip": same, "usual.zip": usual, "other.zip": other}, "S3cret")
    chain = archives.open_chain(outer, "S3cret", limit=LIMIT)
    assert names(chain) == [
        ("same.zip", None, True),
        ("a.txt", 0, False),
        ("usual.zip", None, True),
        ("b.txt", 2, False),
        ("other.zip", None, False),
    ]
    assert chain.skipped == [
        {
            "name": "other.zip",
            "reason": "An archive inside the archive, kept as a file and not opened. "
            "The password does not open the archive",
        }
    ]
    assert "S3cret" not in str(chain.skipped)


def test_a_document_or_a_package_that_is_a_zip_inside_is_a_file_not_an_archive(rars):
    document = zip_of({"[Content_Types].xml": b"<Types/>", "word/document.xml": b"<w/>"})
    package = zip_of({"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n", "A.class": b"\xca\xfe\xba\xbe"})
    plain = zip_of({"a.txt": b"x"})
    assert not archives.is_archive(document, "report.docx") and not archives.is_archive(document, "no-extension")
    assert not archives.is_archive(package, "tool.jar") and not archives.is_archive(package, "renamed.zip")
    assert not archives.is_archive(plain, "named.xlsx") and archives.is_archive(plain, "plain.zip")
    assert archives.is_archive(rars({}), "x.bin") and not archives.is_archive(b"MZ a program", "a.zip")
    assert not archives.is_archive(b"PK\x03\x04 and nothing more", "broken.zip")
    chain = archives.open_chain(zip_of({"report.docx": document, "tool.jar": package}), limit=LIMIT)
    assert names(chain) == [("report.docx", None, False), ("tool.jar", None, False)] and chain.archives == 0


def test_the_chain_is_bounded_in_depth_in_files_and_in_bytes(monkeypatch):
    data = zip_of({"last.txt": b"the last file"})
    for level in range(archives.DEPTH_MAX + 1):
        data = zip_of({f"level{level}.zip": data})
    chain = archives.open_chain(data, limit=LIMIT)
    assert [entry.depth for entry in chain.entries] == list(range(1, archives.DEPTH_MAX + 1))
    assert [entry.opened for entry in chain.entries] == [True] * (archives.DEPTH_MAX - 1) + [False]
    assert "archives deep" in chain.skipped[0]["reason"] and "last.txt" not in str(names(chain))

    # No more files than one archive may hold, all levels together.
    monkeypatch.setattr(unpack, "MEMBERS_MAX", 5)
    inner = zip_of({f"in{number}.txt": b"x" for number in range(4)})
    chain = archives.open_chain(zip_of({"a.txt": b"a", "inner.zip": inner, "z.txt": b"z"}), limit=LIMIT)
    assert len(chain.entries) == 5 and [entry.name for entry in chain.entries][-1] == "in2.txt"
    assert {left["name"] for left in chain.skipped} == {"inner.zip → in3.txt", "z.txt"}

    # Nor more bytes than one upload, all levels together: what would go over is left out, with its reason.
    monkeypatch.setattr(unpack, "MEMBERS_MAX", 200)
    big = zip_of({"big.bin": bytes(6000), "little.txt": b"fits"})
    chain = archives.open_chain(zip_of({"big.zip": big, "small.txt": b"s"}), limit=5000)
    assert names(chain) == [("big.zip", None, True), ("little.txt", 0, False), ("small.txt", None, False)]
    assert [left["name"] for left in chain.skipped] == ["big.zip → big.bin"]
    assert sum(len(entry.data) for entry in chain.entries) <= 5000
    full = zip_of({"a.bin": bytes(range(256)) * 10, "b.bin": bytes(range(255, -1, -1)) * 10})
    chain = archives.open_chain(zip_of({"one.zip": full, "two.zip": full + b" "}), limit=len(full) * 2 + 3000)
    assert sum(len(entry.data) for entry in chain.entries) <= len(full) * 2 + 3000 and chain.skipped


def test_the_archive_given_must_open_and_a_format_can_be_asked_for(rars):
    with pytest.raises(unpack.UnpackError) as refused:
        archives.open_chain(zip_of({"a.txt": b"x"}, "mine"), limit=LIMIT)
    assert refused.value.reason == "password_required"
    # ``usual`` off: only the password given is tried on the archive given (a connector knows its password).
    with pytest.raises(unpack.UnpackError):
        archives.open_chain(zip_of({"a.txt": b"x"}, "infected"), "other", limit=LIMIT, usual=False)
    assert archives.open_chain(zip_of({"a.txt": b"x"}, "infected"), "other", limit=LIMIT).opened == "usual"
    with pytest.raises(unpack.UnpackError):
        archives.open_chain(rars({"a.txt": b"x"}), limit=LIMIT, fmt="zip")
    with pytest.raises(unpack.UnpackError):
        archives.open_chain(zip_of({"a.txt": b"x"}), limit=LIMIT, fmt="tar")
    with pytest.raises(unpack.UnpackError) as locked:
        archives.open_chain(rars(unrar.PROTECTED), limit=LIMIT)
    assert "protected by a password" in locked.value.message
    # A protected RAR inside stays a file, with the reason.
    chain = archives.open_chain(zip_of({"locked.rar": rars(unrar.PROTECTED, b"2")}), limit=LIMIT)
    assert names(chain) == [("locked.rar", None, False)] and "protected by a password" in chain.skipped[0]["reason"]
