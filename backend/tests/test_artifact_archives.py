"""A zip unzipped on request: each file inside analysed as what it is, the zip kept, the password asked only when
``infected`` does not open it."""

from __future__ import annotations

import hashlib
import io
import json
import struct
import threading
import zipfile
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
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
    assert refused.status_code == 422 and refused.json()["code"] == "unprocessable"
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


# --------------------------------------------------------------------------- #
# A RAR archive: taken apart by the forensics worker                          #
# --------------------------------------------------------------------------- #
class _Worker(BaseHTTPRequestHandler):
    """What the forensics worker answers for a RAR: it is given the archive, says what it holds, serves each file."""

    archives: dict[str, dict] = {}  # the SHA-256 of an archive -> {"members": {name: bytes}, "end": {...}}
    held: set[str] = set()
    asked: list[tuple[str, dict]] = []
    lie: bytes | None = None  # what /member answers in place of the file, when the worker is not to be believed

    def log_message(self, *_args) -> None:
        return

    def _send(self, status: int, body: bytes, kind: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self) -> None:  # noqa: N802
        assert self.headers["X-Forensics-Token"] == "worker-token"
        data = self.rfile.read(int(self.headers["Content-Length"]))
        name = self.path.rsplit("/", 1)[-1]
        assert name == sha(data) + ".bin"
        type(self).held.add(name)
        self._send(200, b"{}")

    def do_POST(self) -> None:  # noqa: N802
        assert self.headers["X-Forensics-Token"] == "worker-token"
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).asked.append((self.path, body))
        if self.path == "/extract":
            if body["name"] not in self.held:
                return self._send(409, json.dumps({"detail": "missing", "missing": [body["name"]]}).encode())
            archive = self.archives[body["name"][:64]]
            lines = []
            for number, (name, data) in enumerate(archive["members"].items()):
                line = {"t": "member", "n": number, "path": name, "size": len(data), "sha256": None, "kept": False}
                if isinstance(data, str):
                    line.update(size=0, skip=data)
                else:
                    line.update(sha256=sha(data), kept=True)
                lines.append(line)
            end = {"t": "end", "members": len(lines), "locked": False, "unlisted": 0, "error": None, "stopped": None}
            lines.append({**end, **archive.get("end", {})})
            return self._send(
                200, b"".join(json.dumps(line).encode() + b"\n" for line in lines), "application/x-ndjson"
            )
        if self.path == "/member":
            for archive in self.archives.values():
                for data in archive["members"].values():
                    if isinstance(data, bytes) and sha(data) == body["sha256"]:
                        return self._send(200, self.lie or data, "application/octet-stream")
            return self._send(404, b'{"detail": "no such member"}')
        return self._send(404, b"{}")


@pytest.fixture()
def rar_worker(monkeypatch):
    _Worker.archives, _Worker.held, _Worker.asked, _Worker.lie = {}, set(), [], None
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Worker)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    monkeypatch.setattr(settings, "FORENSICS_URL", f"http://127.0.0.1:{httpd.server_address[1]}")
    monkeypatch.setattr(settings, "FORENSICS_TOKEN", "worker-token")
    yield _Worker
    httpd.shutdown()
    httpd.server_close()


def a_rar(worker, members: dict, salt: bytes = b"", **end) -> bytes:
    """Bytes that begin as a RAR does (the worker of the test answers for them), and what they hold."""
    data = b"Rar!\x1a\x07\x01\x00 an archive of the test " + salt
    worker.archives[sha(data)] = {"members": members, "end": end}
    return data


def test_a_rar_is_taken_apart_by_the_worker_and_each_file_is_analysed(admin: TestClient, rar_worker, no_dns):  # noqa: F811
    key = make_key(admin, roles=["analyst"])
    assert admin.post("/api/incidents", headers=key, json={"id": "r1", "name": "r1", "data": {}}).status_code == 201
    program, message = fake_pe(payload=STRINGS_PAYLOAD + b" in a rar"), phishing_message()
    data = a_rar(
        rar_worker,
        {
            "samples/invoice.exe": program,
            "mail/phish.eml": message,
            "..\\..\\windows\\notes.txt": b"a name is data, never a path",
            "a link": "it is a link or a special file: it is never followed or made",
        },
    )
    answer = admin.post(URL, headers=key, files={"file": ("bundle.rar", data)}, data={"incident": "r1"})
    assert answer.status_code == 201, answer.text
    said = answer.json()
    assert said["opened"] == "none" and said["archive"]["id"] == f"file-{sha(data)}"
    kinds = {item["name"]: (item["kind"], item["artifact"]) for item in said["files"]}
    assert kinds["samples/invoice.exe"] == ("file", f"file-{sha(program)}")
    assert kinds["mail/phish.eml"] == ("mail", f"mail-{sha(message)}")
    assert kinds["..\\..\\windows\\notes.txt"][0] == "file"
    assert said["skipped"] == [
        {"name": "a link", "reason": "It is a link or a special file: it is never followed or made"}
    ]
    # The archive was given once, asked about with the bounds of an upload, and each file fetched by its hash.
    routes = [route for route, _body in rar_worker.asked]
    assert routes == ["/extract", "/extract", "/member", "/member", "/member"]
    asked = rar_worker.asked[1][1]
    assert asked["total"] == asked["member"] == settings.SAMPLE_MAX_MB * 1024 * 1024 and asked["maxMembers"] == 200
    detail = admin.get(f"/api/artifacts/{said['archive']['id']}", headers=key).json()
    assert {(c["relation"], c["id"]) for c in detail["children"]} == {
        ("unpacked", i["artifact"]) for i in said["files"]
    }
    assert detail["name"] == "bundle.rar"
    assert "Extracted bundle.rar" in admin.get("/api/audit", params={"limit": 50}).text


def test_a_protected_or_broken_rar_keeps_nothing_and_says_why(admin: TestClient, rar_worker, monkeypatch):
    key = make_key(admin, roles=["analyst"])
    locked = a_rar(rar_worker, {"a.txt": "it is protected by a password"}, salt=b"locked", locked=True)
    answer = admin.post(URL, headers=key, files={"file": ("locked.rar", locked)})
    assert answer.status_code == 422 and "protected by a password" in answer.json()["detail"]
    # No password is asked for: Nik has none it could use on a RAR.
    assert answer.json()["code"] == "unprocessable"
    assert admin.get(f"/api/artifacts/file-{sha(locked)}", headers=key).status_code == 404

    broken = a_rar(rar_worker, {}, salt=b"broken", error="This is not a RAR archive Nik can open (truncated)")
    answer = admin.post(URL, headers=key, files={"file": ("broken.rar", broken)})
    assert answer.status_code == 422 and "not a RAR archive Nik can open" in answer.json()["detail"]
    assert admin.get(f"/api/artifacts/file-{sha(broken)}", headers=key).status_code == 404

    # A worker that gives other bytes than the ones it named is not believed: the file is left out.
    lied = a_rar(rar_worker, {"real.bin": b"what the archive holds"}, salt=b"lied")
    rar_worker.lie = b"something else"
    answer = admin.post(URL, headers=key, files={"file": ("lied.rar", lied)})
    assert answer.status_code == 201 and answer.json()["files"] == []
    assert answer.json()["skipped"][0]["reason"] == "The worker did not give the file it took out"
    rar_worker.lie = None

    monkeypatch.setattr(settings, "FORENSICS_URL", "http://127.0.0.1:9")
    answer = admin.post(URL, headers=key, files={"file": ("down.rar", a_rar(rar_worker, {}, salt=b"down"))})
    assert answer.status_code == 422 and "cannot be reached" in answer.json()["detail"]
    monkeypatch.setattr(settings, "FORENSICS_URL", "")
    answer = admin.post(URL, headers=key, files={"file": ("none.rar", a_rar(rar_worker, {}, salt=b"none"))})
    assert answer.status_code == 422 and "not configured" in answer.json()["detail"]


def test_a_protected_zip_with_a_rar_inside_gives_the_last_files_each_related_to_its_archive(
    admin: TestClient, rar_worker
):
    key = make_key(admin, roles=["analyst"])
    assert admin.post("/api/incidents", headers=key, json={"id": "c1", "name": "c1", "data": {}}).status_code == 201
    program = fake_pe(payload=STRINGS_PAYLOAD + b" at the end of a chain")
    rar = a_rar(rar_worker, {"invoice.exe": program, "readme.txt": b"read me, in the rar"}, salt=b"chain")
    outer = protected({"C/Users/bob/Downloads/invoice.rar": rar, "beside.txt": b"beside the rar"}, "S3cret pass")
    asked = admin.post(URL, headers=key, files={"file": ("fetched.zip", outer)}, data={"incident": "c1"})
    assert asked.status_code == 422 and asked.json()["code"] == "zip_password_required"
    answer = admin.post(
        URL, headers=key, files={"file": ("fetched.zip", outer)}, data={"incident": "c1", "password": "S3cret pass"}
    )
    assert answer.status_code == 201, answer.text
    said = answer.json()
    top, inner = f"file-{sha(outer)}", f"file-{sha(rar)}"
    assert said["archive"]["id"] == top and said["archives"] == 1 and said["skipped"] == []
    # The files listed are the last ones: the RAR is kept, and is the archive two of them were in.
    assert [(item["name"], item["kind"], item["inside"]) for item in said["files"]] == [
        ("invoice.exe", "file", inner),
        ("readme.txt", "file", inner),
        ("beside.txt", "file", top),
    ]
    children = admin.get(f"/api/artifacts/{top}", headers=key).json()["children"]
    assert {child["id"] for child in children} == {inner, f"file-{sha(b'beside the rar')}"}
    rar_shown = admin.get(f"/api/artifacts/{inner}", headers=key).json()
    assert rar_shown["name"] == "invoice.rar" and rar_shown["parents"][0]["id"] == top
    assert {(c["relation"], c["id"]) for c in rar_shown["children"]} == {
        ("unpacked", f"file-{sha(program)}"),
        ("unpacked", f"file-{sha(b'read me, in the rar')}"),
    }
    # All of it is in the incident, the archives included.
    samples = admin.get("/api/incidents/c1", headers=key).json()["data"]["malware"]["samples"]
    assert {ref["sha256"] for ref in samples} >= {sha(outer), sha(rar), sha(program)}
    assert "S3cret pass" not in answer.text
