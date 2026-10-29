"""havora-antivirus: Signaturalter, Status, fangfrisch-Lauf, Scan über das clamd-Protokoll."""
import importlib.machinery
import importlib.util
import io
import json
import os
import socket
import struct
import threading
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parent.parent / "sbin" / "havora-antivirus"
NOW = 1793300000                    # 2026-10-29 21:33 UTC
EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def load(monkeypatch, root, clamd="127.0.0.1:1", fangfrisch="fangfrisch"):
    monkeypatch.setenv("HAVORA_ANTIVIRUS_ROOT", str(root))
    monkeypatch.setenv("HAVORA_ANTIVIRUS_CLAMD", clamd)
    monkeypatch.setenv("HAVORA_ANTIVIRUS_FANGFRISCH", fangfrisch)
    loader = importlib.machinery.SourceFileLoader("havora_antivirus", str(TOOL))
    spec = importlib.util.spec_from_loader("havora_antivirus", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def cvd(path, version, sigs, built):
    head = f"ClamAV-VDB:29 Oct 2026 06-24 +0000:{version}:{sigs}:90:md5:dsig:svc.clamav-publisher:{built}"
    path.write_bytes(head.encode().ljust(512, b" ") + b"\x1f\x8b rest")


def setup(root, enabled=1, answered=1, extra=True, age_hours=3):
    home = root / "srv/hv/antivirus"
    (home / "db").mkdir(parents=True)
    (home / "etc").mkdir()
    (root / "etc/havora").mkdir(parents=True)
    (root / "etc/havora/antivirus.env").write_text(
        f"# Kommentar\nHAVORA_ANTIVIRUS_ENABLED={enabled}\nHAVORA_ANTIVIRUS_ANSWERED={answered}\n"
        "HAVORA_ANTIVIRUS_HOME=/srv/hv/antivirus\n")
    cvd(home / "db/main.cvd", 63, 3287027, NOW - 300 * 86400)
    cvd(home / "db/daily.cld", 28168, 355838, NOW - age_hours * 3600)
    cvd(home / "db/bytecode.cvd", 339, 80, NOW - 30 * 86400)
    (home / "db/freshclam.dat").write_bytes(b"x")
    (home / "db/daily-28168.cvd.sign").write_text("x")
    (home / "etc/fangfrisch.conf").write_text(
        "[DEFAULT]\nlog_level = WARNING\n[sanesecurity]\nenabled = %s\n[urlhaus]\nenabled = no\n"
        % ("yes" if extra else "no"))
    return home


class FakeClamd:
    """Antwortet wie clamd auf zPING, zVERSION und zINSTREAM (Fund bei EICAR)."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen()
        self.address = "127.0.0.1:%d" % self.sock.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                data = b""
                while b"\0" not in data:
                    data += conn.recv(1)
                cmd = data[:-1].decode()
                if cmd == "zPING":
                    conn.sendall(b"PONG\0")
                elif cmd == "zRELOAD":
                    conn.sendall(b"RELOADING\0")
                elif cmd == "zVERSION":
                    conn.sendall(b"ClamAV 1.5.4/28168/Thu Oct 29 06:24:16 2026\0")
                elif cmd == "zINSTREAM":
                    body = b""
                    while True:
                        size = struct.unpack("!L", self.recv(conn, 4))[0]
                        if size == 0:
                            break
                        body += self.recv(conn, size)
                    reply = b"stream: Win.Test.EICAR_HDB-1 FOUND\0" if EICAR in body else b"stream: OK\0"
                    conn.sendall(reply)

    @staticmethod
    def recv(conn, n):
        data = b""
        while len(data) < n:
            data += conn.recv(n - len(data))
        return data

    def close(self):
        self.sock.close()


@pytest.fixture
def clamd():
    server = FakeClamd()
    yield server
    server.close()


def test_cvd_header(tmp_path, monkeypatch):
    tool = load(monkeypatch, tmp_path)
    cvd(tmp_path / "daily.cvd", 28168, 355838, 1793255056)
    assert tool.cvd_header(tmp_path / "daily.cvd") == {
        "version": 28168, "signatures": 355838, "built": 1793255056, "file": "daily.cvd"}
    # Ohne stime: Datum aus dem Kopf
    (tmp_path / "old.cvd").write_bytes(b"ClamAV-VDB:29 Oct 2026 06-24 +0000:1:2:90:md5:dsig:builder:".ljust(512))
    assert tool.cvd_header(tmp_path / "old.cvd")["built"] == 1793255040
    (tmp_path / "kaputt.cvd").write_bytes(b"\x1f\x8bkein Kopf")
    assert tool.cvd_header(tmp_path / "kaputt.cvd") is None
    assert tool.cvd_header(tmp_path / "fehlt.cvd") is None


def test_databases_prefers_newer(tmp_path, monkeypatch):
    tool = load(monkeypatch, tmp_path)
    cvd(tmp_path / "daily.cvd", 100, 1, NOW)
    cvd(tmp_path / "daily.cld", 105, 2, NOW)
    dbs = tool.databases(tmp_path)
    assert dbs["daily"]["version"] == 105 and dbs["main"] is None


def test_status_ok(tmp_path, monkeypatch, clamd):
    home = setup(tmp_path)
    tool = load(monkeypatch, tmp_path, clamd.address)
    (home / "db/junk.ndb").write_text("x")
    (home / "db/phish.ndb").write_text("x")
    tool.write_state("/srv/hv/antivirus", {"last_ok": NOW - 1800, "last_run": NOW - 1800, "ok": True})
    lines = tool.checkmk_lines(tool.checks(now=NOW))
    assert lines[0] == '0 "Havora Virenscanner" - clamd: ClamAV 1.5.4/28168/Thu Oct 29 06:24:16 2026'
    assert lines[1].startswith('P "Havora Virenscanner Signaturen" age_hours=3.0;48;96 daily 28168 vom ')
    assert "main 63" in lines[1] and "3642945 Signaturen" in lines[1]
    assert lines[2] == ('P "Havora Virenscanner Zusatzsignaturen" age_hours=0.5;12;48|files=2 '
                        'sanesecurity: 2 Datei(en), letzter fehlerfreier Lauf vor 0.5 h')
    doc = tool.document(tool.checks(now=NOW), now=NOW)
    assert doc["state_text"] == "OK" and doc["enabled"] is True and doc["answered"] is True
    assert doc["databases"]["daily"]["version"] == 28168


def test_status_old_signatures_and_clamd_down(tmp_path, monkeypatch):
    setup(tmp_path, age_hours=100, answered=0)
    tool = load(monkeypatch, tmp_path)
    entries = tool.checks(now=NOW)
    clamd, sigs, extra = entries
    assert clamd[1] == tool.CRIT and "nicht erreichbar" in clamd[3] and "Entscheidung fehlt" in clamd[3]
    assert tool._state(sigs[1], sigs[4]) == tool.CRIT
    assert extra[1] == tool.WARN and "noch kein fehlerfreier Lauf" in extra[3]
    assert tool.document(entries, now=NOW)["state_text"] == "CRIT"


def test_status_warn_threshold(tmp_path, monkeypatch, clamd):
    setup(tmp_path, age_hours=50, extra=False)
    tool = load(monkeypatch, tmp_path, clamd.address)
    entries = tool.checks(now=NOW)
    assert tool._state(entries[1][1], entries[1][4]) == tool.WARN
    assert entries[2][1] == tool.OK and entries[2][3] == "keine Quellen aktiviert"


def test_status_missing_database(tmp_path, monkeypatch, clamd):
    home = setup(tmp_path)
    (home / "db/daily.cld").unlink()
    tool = load(monkeypatch, tmp_path, clamd.address)
    sigs = tool.checks(now=NOW)[1]
    assert sigs[1] == tool.CRIT and "daily" in sigs[3]


def test_status_disabled_and_unconfigured(tmp_path, monkeypatch):
    tool = load(monkeypatch, tmp_path)
    assert tool.checkmk_lines(tool.checks(now=NOW)) == [
        '3 "Havora Virenscanner" - noch nicht eingerichtet (havora apply)']
    setup(tmp_path, enabled=0)
    assert tool.checkmk_lines(tool.checks(now=NOW)) == [
        '0 "Havora Virenscanner" - abgeschaltet (antivirus.enabled: false)']


def fake_fangfrisch(tmp_path, output="", code=0):
    script = tmp_path / "fangfrisch-fake"
    log = tmp_path / "calls.txt"
    script.write_text(f"#!/bin/sh\necho \"$@\" >> {log}\nprintf '%s' '{output}' >&2\nexit {code}\n")
    script.chmod(0o755)
    return str(script), log


def test_fangfrisch_run(tmp_path, monkeypatch, capsys):
    setup(tmp_path)
    script, log = fake_fangfrisch(tmp_path)
    tool = load(monkeypatch, tmp_path, fangfrisch=script)
    assert tool.run_fangfrisch(now=NOW) == 0
    calls = log.read_text().splitlines()
    conf = f"{tmp_path}/srv/hv/antivirus/etc/fangfrisch.conf"
    assert calls == [f"--conf {conf} initdb", f"--conf {conf} refresh"]
    state = tool.read_state("/srv/hv/antivirus")
    assert state["ok"] is True and state["last_ok"] == NOW and state["sources"] == ["sanesecurity"]
    # initdb nur einmal
    (tmp_path / "srv/hv/antivirus/fangfrisch/db.sqlite").write_text("")
    assert tool.run_fangfrisch(now=NOW + 60) == 0
    assert log.read_text().splitlines()[-1] == f"--conf {conf} refresh" and len(log.read_text().splitlines()) == 3


def test_fangfrisch_errors_are_recorded(tmp_path, monkeypatch):
    setup(tmp_path)
    (tmp_path / "srv/hv/antivirus/fangfrisch").mkdir()
    (tmp_path / "srv/hv/antivirus/fangfrisch/db.sqlite").write_text("")
    script, _ = fake_fangfrisch(tmp_path, "WARNING:fangfrisch:https://x/junk.ndb 404")
    tool = load(monkeypatch, tmp_path, fangfrisch=script)
    tool.write_state("/srv/hv/antivirus", {"last_ok": NOW - 3600, "ok": True})
    assert tool.run_fangfrisch(now=NOW) == 1
    state = tool.read_state("/srv/hv/antivirus")
    assert state["ok"] is False and state["last_ok"] == NOW - 3600 and "404" in state["text"]
    extra = tool.checks(now=NOW)[2]
    assert "letzter Lauf mit Fehler" in extra[3] and tool._state(extra[1], extra[4]) == tool.OK


def test_fangfrisch_disabled_or_no_sources(tmp_path, monkeypatch):
    setup(tmp_path, enabled=0)
    script, log = fake_fangfrisch(tmp_path)
    tool = load(monkeypatch, tmp_path, fangfrisch=script)
    assert tool.run_fangfrisch(now=NOW) == 0 and not log.exists()
    (tmp_path / "etc/havora/antivirus.env").write_text("HAVORA_ANTIVIRUS_ENABLED=1\n")
    (tmp_path / "srv/hv/antivirus/etc/fangfrisch.conf").write_text("[sanesecurity]\nenabled = no\n")
    assert tool.run_fangfrisch(now=NOW) == 0 and not log.exists()
    assert tool.read_state("/srv/hv/antivirus")["text"] == "keine Quellen aktiviert"


def test_scan_and_ping(tmp_path, monkeypatch, clamd, capsys):
    tool = load(monkeypatch, tmp_path, clamd.address)
    eicar, clean = tmp_path / "eicar.com", tmp_path / "sauber.txt"
    eicar.write_bytes(EICAR)
    clean.write_bytes(os.urandom(200000))
    assert tool.main(["ping"]) == 0
    assert tool.main(["reload"]) == 0
    assert tool.main(["scan", str(clean)]) == 0
    assert tool.main(["scan", str(clean), str(eicar)]) == 1
    out = capsys.readouterr().out
    assert f"{eicar}: Win.Test.EICAR_HDB-1 GEFUNDEN" in out and f"{clean}: OK" in out
    assert tool.main(["scan", str(tmp_path / "fehlt")]) == 2
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(EICAR)))
    assert tool.main(["scan", "-"]) == 1


def test_parse_reply(tmp_path, monkeypatch):
    tool = load(monkeypatch, tmp_path)
    assert tool.parse_reply("stream: OK") == ("clean", "")
    assert tool.parse_reply("stream: Eicar FOUND") == ("found", "Eicar")
    assert tool.parse_reply("INSTREAM size limit exceeded. ERROR") == ("error", "INSTREAM size limit exceeded.")


def test_status_json_cli(tmp_path, monkeypatch, capsys):
    setup(tmp_path, enabled=0)
    tool = load(monkeypatch, tmp_path)
    assert tool.main(["status", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["enabled"] is False and doc["checks"][0]["state_text"] == "OK"
