"""A zip unzipped on request: each file inside analysed as what it is, the zip kept, the password asked only when
``infected`` does not open it."""

from __future__ import annotations

import hashlib
import io
import struct
import zipfile
import zlib

import pyzipper
from fastapi.testclient import TestClient

from app import unpack
from app.core.config import settings
from tests.conftest import make_key
from tests.test_mail import no_dns, phishing_message  # noqa: F401 - no_dns is a fixture
from tests.test_malware import STRINGS_PAYLOAD, fake_pe
from tests.test_network import _pcap, workers  # noqa: F401 - workers is a fixture

URL = "/api/artifacts/archives"


def plain(members: dict[str, bytes]) -> bytes:
    held = io.BytesIO()
    with zipfile.ZipFile(held, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return held.getvalue()


def zipcrypto(name: str, data: bytes, password: bytes) -> bytes:
    """A zip of one member stored with the traditional PKWARE encryption (what an archive of malware is sealed
    with, the password ``infected``): the standard library reads it and does not write it."""
    keys = [0x12345678, 0x23456789, 0x34567890]

    def crc(byte: int, state: int) -> int:
        return zlib.crc32(bytes([byte]), state ^ 0xFFFFFFFF) ^ 0xFFFFFFFF

    def update(byte: int) -> None:
        keys[0] = crc(byte, keys[0])
        keys[1] = ((keys[1] + (keys[0] & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        keys[2] = crc(keys[1] >> 24, keys[2])

    def stream() -> int:
        temp = (keys[2] | 2) & 0xFFFF
        return ((temp * (temp ^ 1)) >> 8) & 0xFF

    def encrypt(byte: int) -> int:
        out = byte ^ stream()
        update(byte)
        return out

    for byte in password:
        update(byte)
    checksum = zlib.crc32(data) & 0xFFFFFFFF
    header = bytes([0x11] * 11) + bytes([checksum >> 24])
    body = bytes(encrypt(byte) for byte in header + data)
    raw = name.encode()
    local = struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 20, 1, 0, 0, 0x21, checksum, len(body), len(data), len(raw), 0)
    central = struct.pack(
        "<4sHHHHHHIIIHHHHHII",
        b"PK\x01\x02",
        20,
        20,
        1,
        0,
        0,
        0x21,
        checksum,
        len(body),
        len(data),
        len(raw),
        0,
        0,
        0,
        0,
        0,
        0,
    )
    entry = local + raw + body
    directory = central + raw
    end = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, 1, 1, len(directory), len(entry), 0)
    return entry + directory + end


def protected(members: dict[str, bytes], password: str, *, aes: bool = True) -> bytes:
    if not aes:  # the old zip encryption, which no library here writes: one member, made by hand
        ((name, data),) = members.items()
        return zipcrypto(name, data, password.encode())
    held = io.BytesIO()
    with pyzipper.AESZipFile(held, "w", compression=zipfile.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as archive:
        archive.setpassword(password.encode())
        for name, data in members.items():
            archive.writestr(name, data)
    return held.getvalue()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_a_zip_is_unzipped_and_each_file_is_analysed_as_what_it_is(admin: TestClient, no_dns, workers):  # noqa: F811
    key = make_key(admin, roles=["analyst"])
    assert admin.post("/api/incidents", headers=key, json={"id": "z1", "name": "z1", "data": {}}).status_code == 201
    program, message, capture = fake_pe(payload=STRINGS_PAYLOAD), phishing_message(), _pcap()
    data = plain(
        {
            "samples/invoice.exe": program,
            "mail/phish.eml": message,
            "net/trace.pcapng": capture,
            "../../etc/passwd": b"a name is data, never a path",
            "notes/not-a-mail.eml": b"\\x00\\x01 this is no message",
            "empty.txt": b"",
        }
    )
    answer = admin.post(URL, headers=key, files={"file": ("bundle.zip", data)}, data={"incident": "z1"})
    assert answer.status_code == 201, answer.text
    said = answer.json()
    assert said["opened"] == "none" and said["archive"]["id"] == f"file-{sha(data)}"
    kinds = {item["name"]: item["kind"] for item in said["files"]}
    assert kinds["samples/invoice.exe"] == "file" and kinds["mail/phish.eml"] == "mail"
    assert kinds["net/trace.pcapng"] == "capture" and kinds["../../etc/passwd"] == "file"
    # Named like a message and not one: a file like the others. An empty member is left, with its reason.
    assert kinds["notes/not-a-mail.eml"] == "file"
    assert [item["name"] for item in said["skipped"]] == ["empty.txt"]
    by_name = {item["name"]: item["artifact"] for item in said["files"]}
    assert (
        by_name["samples/invoice.exe"] == f"file-{sha(program)}" and by_name["mail/phish.eml"] == f"mail-{sha(message)}"
    )
    # The zip is the parent of everything taken out of it, and all of it is in the incident.
    detail = admin.get(f"/api/artifacts/{said['archive']['id']}", headers=key).json()
    children = {(child["relation"], child["id"]) for child in detail["children"]}
    assert children == {("unpacked", item["artifact"]) for item in said["files"]}
    for item in said["files"]:
        linked = admin.get(f"/api/artifacts/{item['artifact']}", headers=key).json()["incidents"]
        assert [row["id"] for row in linked] == ["z1"], item
    doc = admin.get("/api/incidents/z1", headers=key).json()["data"]
    assert sha(program) in [ref["sha256"] for ref in doc["malware"]["samples"]]
    audit = admin.get("/api/audit", params={"limit": 50}).text
    assert "Unzipped bundle.zip" in audit


def test_a_protected_zip_is_tried_with_infected_and_then_asks_for_its_password(admin: TestClient):
    key = make_key(admin, roles=["analyst"])
    inside = {"sample.bin": b"a harmless file of the test"}
    for aes in (True, False):
        usual = protected(inside, "infected", aes=aes)
        answer = admin.post(URL, headers=key, files={"file": ("usual.zip", usual)})
        assert answer.status_code == 201 and answer.json()["opened"] == "usual", answer.text
        assert [item["artifact"] for item in answer.json()["files"]] == [f"file-{sha(inside['sample.bin'])}"]

        own = protected({"other.bin": b"another harmless file " + bytes([aes])}, "S3cret pass", aes=aes)
        asked = admin.post(URL, headers=key, files={"file": ("own.zip", own)})
        assert asked.status_code == 422 and asked.json()["code"] == "zip_password_required"
        # Nothing was kept: not the zip, not what is inside.
        assert admin.get(f"/api/artifacts/file-{sha(own)}", headers=key).status_code == 404
        wrong = admin.post(URL, headers=key, files={"file": ("own.zip", own)}, data={"password": "not this"})
        assert wrong.status_code == 422 and wrong.json()["code"] == "zip_password_wrong"
        assert "not this" not in wrong.text
        given = admin.post(URL, headers=key, files={"file": ("own.zip", own)}, data={"password": "S3cret pass"})
        assert given.status_code == 201 and given.json()["opened"] == "given" and len(given.json()["files"]) == 1
        assert "S3cret pass" not in given.text
    assert "S3cret pass" not in admin.get("/api/audit", params={"limit": 100}).text


def test_what_is_not_a_zip_or_is_too_much_is_refused_without_asking_for_a_password(admin: TestClient, monkeypatch):
    key = make_key(admin, roles=["analyst"])
    refused = admin.post(URL, headers=key, files={"file": ("x.zip", b"PK\\x03\\x04 and nothing more")})
    assert refused.status_code == 422 and "code" not in refused.json()
    assert admin.post(URL, headers=key, files={"file": ("x.zip", b"")}).status_code == 400
    many = plain({f"{number}.txt": b"x" for number in range(unpack.MEMBERS_MAX + 1)})
    assert admin.post(URL, headers=key, files={"file": ("many.zip", many)}).status_code == 422
    assert (
        admin.post(URL, headers=key, files={"file": ("a.zip", many)}, data={"incident": "nowhere"}).status_code == 404
    )
    monkeypatch.setattr(settings, "SAMPLE_MAX_MB", 0)
    assert admin.post(URL, headers=key, files={"file": ("a.zip", many)}).status_code == 413
    assert (
        admin.post(URL, files={"file": ("a.zip", many)}, headers=make_key(admin, roles=["viewer"])).status_code == 403
    )


def test_open_with_says_how_an_archive_was_opened():
    limit = 1 << 20
    assert unpack.open_with(plain({"a": b"x"}), "ignored", limit=limit)[1] == "none"
    assert unpack.open_with(protected({"a": b"x"}, "infected"), limit=limit)[1] == "usual"
    assert unpack.open_with(protected({"a": b"x"}, "infected"), "infected", limit=limit)[1] == "given"
    assert unpack.open_with(protected({"a": b"x"}, "infected"), "other", limit=limit)[1] == "usual"
    found, how = unpack.open_with(protected({"a": b"x"}, "mine"), "mine", limit=limit)
    assert how == "given" and found.members[0].data == b"x"
