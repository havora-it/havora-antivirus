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


def load(monkeypatch, root, clamd="/nonexistent/clamd.sock", fangfrisch="fangfrisch"):
    monkeypatch.setenv("HAVORA_ANTIVIRUS_ROOT", str(root))
    monkeypatch.setenv("HAVORA_ANTIVIRUS_CLAMD", clamd)
    monkeypatch.setenv("HAVORA_ANTIVIRUS_FANGFRISCH", fangfrisch)
    loader = importlib.machinery.SourceFileLoader("havora_antivirus", str(TOOL))
    spec = importlib.util.spec_from_loader("havora_antivirus", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)

    def offline():
        raise module.Error("im Test kein DNS")
    # Standard im Test: veröffentlichte Version unbekannt (nur das Alter zählt)
    module.published_versions = offline
    return module


def cvd(path, version, sigs, built):
    head = f"ClamAV-VDB:29 Oct 2026 06-24 +0000:{version}:{sigs}:90:md5:dsig:svc.clamav-publisher:{built}"
    path.write_bytes(head.encode().ljust(512, b" ") + b"\x1f\x8b rest")


def setup(root, enabled=1, answered=1, extra=True, age_hours=3):
    home = root / "srv/hv/antivirus"
    (home / "db").mkdir(parents=True)
    (home / "etc").mkdir()
    (home / "etc/antivirus.env").write_text(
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

    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(str(path))
        self.sock.listen()
        self.address = str(path)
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
def clamd(tmp_path):
    server = FakeClamd(tmp_path / "clamd.sock")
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


def units(freshclam="active", fangfrisch="success"):
    """Antworten wie unit_state: freshclam (User-Dienst) und fangfrisch (System)."""
    def answer(unit, user=None):
        if unit.endswith("freshclam.service"):
            return {"ActiveState": freshclam, "Result": "success" if freshclam != "failed" else "exit-code"}
        return {"ActiveState": "inactive", "Result": fangfrisch}
    return answer


def test_status_ok(tmp_path, monkeypatch, clamd):
    home = setup(tmp_path)
    tool = load(monkeypatch, tmp_path, clamd.address)
    (home / "db/junk.ndb").write_text("x")
    (home / "db/phish.ndb").write_text("x")
    tool.write_state("/srv/hv/antivirus", {"last_ok": NOW - 1800, "last_run": NOW - 1800, "ok": True})
    lines = tool.status_lines(tool.checks(now=NOW, units=units()))
    assert lines[0] == '0 "Virenscanner" - clamd: ClamAV 1.5.4/28168/Thu Oct 29 06:24:16 2026'
    assert lines[1].startswith('0 "Virensignaturen" age_hours=3.0;48;96|extra_files=2|extra_age_hours=0.5;48;96 '
                               'daily 28168 vom ')
    assert "(3 h alt), main 63" in lines[1] and "(WARN ab 48 h, CRIT ab 96 h); veröffentlichte Version unbekannt" in lines[1]
    assert "main 63" in lines[1] and "3642945 Signaturen" in lines[1]
    assert lines[1].endswith("fangfrisch (sanesecurity): 2 Datei(en), fehlerfrei vor 0.5 h")
    doc = tool.document(tool.checks(now=NOW, units=units()), now=NOW)
    assert doc["state_text"] == "OK" and doc["enabled"] is True and doc["answered"] is True
    assert doc["databases"]["daily"]["version"] == 28168 and doc["socket"] == clamd.address


@pytest.mark.parametrize("hours, expected", [(47, 0), (48, 1), (95, 1), (96, 2)])
def test_signature_thresholds(tmp_path, monkeypatch, clamd, hours, expected):
    setup(tmp_path, age_hours=hours, extra=False)
    tool = load(monkeypatch, tmp_path, clamd.address)
    scanner, sigs = tool.checks(now=NOW, units=units())
    assert scanner[1] == tool.OK and sigs[1] == expected
    assert sigs[3].endswith("keine Zusatzsignaturen aktiviert")


def test_clock_override(tmp_path, monkeypatch, clamd):
    # HAVORA_ANTIVIRUS_NOW: künstlich gealterte Signaturen im E2E
    setup(tmp_path, extra=False)
    monkeypatch.setenv("HAVORA_ANTIVIRUS_NOW", str(NOW + 3 * 86400))
    tool = load(monkeypatch, tmp_path, clamd.address)
    assert tool.checks(units=units())[1][1] == tool.WARN


def test_status_old_signatures_clamd_down_undecided(tmp_path, monkeypatch):
    setup(tmp_path, age_hours=100, answered=0)
    tool = load(monkeypatch, tmp_path)
    scanner, sigs = tool.checks(now=NOW, units=units())
    assert scanner[1] == tool.CRIT and "nicht erreichbar" in scanner[3]
    assert scanner[3].startswith("Kunde hat nicht entschieden (antivirus.enabled setzen)")
    assert sigs[1] == tool.CRIT
    # Probleme zuerst: alte Signaturen (CRIT) vor fangfrisch ohne Lauf (WARN)
    assert sigs[3].startswith("daily 28168") and "fangfrisch: noch kein fehlerfreier Lauf" in sigs[3]
    assert tool.document(tool.checks(now=NOW, units=units()), now=NOW)["state_text"] == "CRIT"


def test_status_undecided_warn(tmp_path, monkeypatch, clamd):
    setup(tmp_path, answered=0, extra=False)
    tool = load(monkeypatch, tmp_path, clamd.address)
    line = tool.status_lines(tool.checks(now=NOW, units=units()))[0]
    assert line.startswith('1 "Virenscanner" - Kunde hat nicht entschieden (antivirus.enabled setzen); clamd: ClamAV')


def test_status_update_failures(tmp_path, monkeypatch, clamd):
    setup(tmp_path)
    tool = load(monkeypatch, tmp_path, clamd.address)
    tool.write_state("/srv/hv/antivirus", {"last_ok": NOW - 1800, "last_run": NOW - 1800, "ok": True})
    # freshclam gescheitert: CRIT
    sigs = tool.checks(now=NOW, units=units(freshclam="failed"))[1]
    assert sigs[1] == tool.CRIT and sigs[3].startswith("freshclam gescheitert (exit-code")
    # fangfrisch-Timer gescheitert, Zustand noch ok (Absturz vor dem Schreiben): WARN
    sigs = tool.checks(now=NOW, units=units(fangfrisch="exit-code"))[1]
    assert sigs[1] == tool.WARN and "fangfrisch-Timer: letzter Lauf exit-code" in sigs[3]
    # Letzter Lauf mit Fehler: WARN; lange kein fehlerfreier Lauf: CRIT
    tool.write_state("/srv/hv/antivirus", {"last_ok": NOW - 3600, "last_run": NOW, "ok": False, "text": "404"})
    sigs = tool.checks(now=NOW, units=units(fangfrisch="exit-code"))[1]
    assert sigs[1] == tool.WARN and "letzter Lauf mit Fehler: 404" in sigs[3]
    assert "fangfrisch-Timer" not in sigs[3]
    tool.write_state("/srv/hv/antivirus", {"last_ok": NOW - 100 * 3600, "last_run": NOW, "ok": False})
    assert tool.checks(now=NOW, units=units())[1][1] == tool.CRIT
    # Systemd nicht fragbar: nur die Dateien zählen
    tool.write_state("/srv/hv/antivirus", {"last_ok": NOW - 1800, "last_run": NOW - 1800, "ok": True})
    assert tool.checks(now=NOW, units=lambda unit, user=None: None)[1][1] == tool.OK


def test_status_missing_database(tmp_path, monkeypatch, clamd):
    home = setup(tmp_path, extra=False)
    (home / "db/daily.cld").unlink()
    tool = load(monkeypatch, tmp_path, clamd.address)
    sigs = tool.checks(now=NOW, units=units())[1]
    assert sigs[1] == tool.CRIT and "daily" in sigs[3]


def test_status_disabled_and_unconfigured(tmp_path, monkeypatch):
    tool = load(monkeypatch, tmp_path)
    assert tool.status_lines(tool.checks(now=NOW, units=units())) == [
        '3 "Virenscanner" - noch nicht eingerichtet (havora apply)',
        '3 "Virensignaturen" - noch nicht eingerichtet (havora apply)']
    setup(tmp_path, enabled=0)
    assert tool.status_lines(tool.checks(now=NOW, units=units())) == [
        '0 "Virenscanner" - abgeschaltet (antivirus.enabled: false)',
        '0 "Virensignaturen" - ClamAV abgeschaltet (antivirus.enabled: false)']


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
    sigs = tool.checks(now=NOW, units=units())[1]
    assert "letzter Lauf mit Fehler" in sigs[3] and sigs[1] == tool.WARN


def test_fangfrisch_disabled_or_no_sources(tmp_path, monkeypatch):
    setup(tmp_path, enabled=0)
    script, log = fake_fangfrisch(tmp_path)
    tool = load(monkeypatch, tmp_path, fangfrisch=script)
    assert tool.run_fangfrisch(now=NOW) == 0 and not log.exists()
    (tmp_path / "srv/hv/antivirus/etc/antivirus.env").write_text("HAVORA_ANTIVIRUS_ENABLED=1\n")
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


# --- Vergleich mit der veröffentlichten Version (TXT current.cvd.clamav.net) ---

def txt_answer(qid, texts, rcode=0, tc=False):
    """DNS-Antwort mit TXT-Records (Name per Kompressionszeiger auf die Frage)."""
    flags = 0x8180 | rcode | (0x0200 if tc else 0)
    question = b"".join(bytes([len(p)]) + p.encode() for p in "current.cvd.clamav.net".split(".")) + b"\0"
    data = struct.pack(">HHHHHH", qid, flags, 1, len(texts), 0, 0) + question + struct.pack(">HH", 16, 1)
    for text in texts:
        raw = text.encode()
        chunks = b"".join(bytes([len(raw[i:i + 255])]) + raw[i:i + 255] for i in range(0, len(raw), 255))
        data += b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 300, len(chunks)) + chunks
    return data


def published(daily, main=63):
    return lambda: {"main": main, "daily": daily, "bytecode": 339}


def official(tmp_path, monkeypatch, hours, upstream, env=""):
    home = setup(tmp_path, age_hours=hours, extra=False)
    if env:
        with open(home / "etc/antivirus.env", "a") as f:
            f.write(env)
    tool = load(monkeypatch, tmp_path)
    if upstream is not None:
        tool.published_versions = upstream
    return tool, tool.checks(now=NOW, units=units())[1]


@pytest.mark.parametrize("hours, expected", [(3, 0), (80, 0), (100, 0), (167, 0), (168, 1), (400, 1)])
def test_current_but_quiet_upstream(tmp_path, monkeypatch, hours, expected):
    # Lokal == veröffentlicht: Alter zählt nicht, erst 7 Tage Stille warnt
    tool, sigs = official(tmp_path, monkeypatch, hours, published(28168))
    assert sigs[1] == expected
    assert "aktuell (veröffentlicht daily 28168)" in sigs[3]
    assert f"upstream_quiet_hours={hours:.1f};168" in sigs[4] and "daily_behind=0" in sigs[4]
    if hours >= 48 and expected == 0:
        assert f"ClamAV seit {hours} h ohne neue Signaturen" in sigs[3]
    if expected:
        assert "Quelle gestört?" in sigs[3]


def test_local_newer_than_dns(tmp_path, monkeypatch):
    # DNS-Cache noch auf dem Vorgänger: gilt als aktuell
    tool, sigs = official(tmp_path, monkeypatch, 100, published(28167))
    assert sigs[1] == tool.OK and "aktuell" in sigs[3]


@pytest.mark.parametrize("hours, expected", [(3, 0), (47, 0), (48, 1), (95, 1), (96, 2)])
def test_behind_upstream_uses_age(tmp_path, monkeypatch, hours, expected):
    tool, sigs = official(tmp_path, monkeypatch, hours, published(28194))
    assert sigs[1] == expected
    assert "veraltet (daily 28168 < 28194 veröffentlicht" in sigs[3]
    assert "daily_behind=26" in sigs[4] and f"age_hours={hours:.1f};48;96" in sigs[4]


def test_main_behind(tmp_path, monkeypatch):
    tool, sigs = official(tmp_path, monkeypatch, 100, published(28168, main=64))
    assert sigs[1] == tool.CRIT and "main 63 < 64" in sigs[3]


def test_dns_failure_falls_back_to_age(tmp_path, monkeypatch):
    tool, sigs = official(tmp_path, monkeypatch, 80, None)
    assert sigs[1] == tool.WARN
    assert "veröffentlichte Version unbekannt (current.cvd.clamav.net: im Test kein DNS)" in sigs[3]


def test_thresholds_from_env(tmp_path, monkeypatch):
    env = ("HAVORA_ANTIVIRUS_AGE_WARN=24\nHAVORA_ANTIVIRUS_AGE_CRIT=30\n"
           "HAVORA_ANTIVIRUS_UPSTREAM_QUIET=72\n")
    tool, sigs = official(tmp_path, monkeypatch, 31, published(28194), env)
    assert sigs[1] == tool.CRIT and "WARN ab 24 h, CRIT ab 30 h" in sigs[3]
    tool, sigs = official(tmp_path / "b", monkeypatch, 80, published(28168), env)
    assert sigs[1] == tool.WARN and "WARN ab 72 h" in sigs[3]


def test_upstream_check_off(tmp_path, monkeypatch):
    def boom():
        raise AssertionError("darf nicht fragen")
    tool, sigs = official(tmp_path, monkeypatch, 80, boom, "HAVORA_ANTIVIRUS_UPSTREAM_CHECK=0\n")
    assert sigs[1] == tool.WARN and "Vergleich mit veröffentlichter Version abgeschaltet" in sigs[3]


def test_upstream_check_off_by_environment(tmp_path, monkeypatch):
    # E2E: künstlich gealterte Signaturen ohne Vergleich (HAVORA_ANTIVIRUS_UPSTREAM_CHECK=0)
    monkeypatch.setenv("HAVORA_ANTIVIRUS_UPSTREAM_CHECK", "0")
    tool, sigs = official(tmp_path, monkeypatch, 80, published(28168))
    assert sigs[1] == tool.WARN and "abgeschaltet" in sigs[3]


def test_extra_thresholds_from_env(tmp_path, monkeypatch):
    home = setup(tmp_path)
    with open(home / "etc/antivirus.env", "a") as f:
        f.write("HAVORA_ANTIVIRUS_EXTRA_AGE_WARN=2\nHAVORA_ANTIVIRUS_EXTRA_AGE_CRIT=5\n")
    tool = load(monkeypatch, tmp_path)
    tool.write_state("/srv/hv/antivirus", {"last_ok": NOW - 3 * 3600, "last_run": NOW - 1800, "ok": True})
    sigs = tool.checks(now=NOW, units=units())[1]
    assert sigs[1] == tool.WARN and "extra_age_hours=3.0;2;5" in sigs[4]


def test_parse_txt_response(tmp_path, monkeypatch):
    tool = load(monkeypatch, tmp_path)
    long = "1.4.7:63:28194:1764000000:1:90:49191:339" + "x" * 300
    assert tool.parse_txt_response(txt_answer(7, ["v=spf1", long]), 7) == ["v=spf1", long]
    for data, text in ((txt_answer(8, []), "falscher ID"), (txt_answer(7, [], rcode=2), "SERVFAIL"),
                       (txt_answer(7, [], rcode=3), "NXDOMAIN"), (txt_answer(7, [], tc=True), "gekürzt"),
                       (b"\0\x07", "zu kurz"), (txt_answer(7, ["abc"])[:-2], "unlesbar")):
        with pytest.raises(tool.Error, match=text):
            tool.parse_txt_response(data, 7)


class FakeResolver:
    """UDP-Resolver auf 127.0.0.1, antwortet einmal mit den gegebenen TXT-Records."""

    def __init__(self, texts=None, rcode=0):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.texts, self.rcode = texts or [], rcode
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        data, peer = self.sock.recvfrom(512)
        assert b"\x07current\x03cvd\x06clamav\x03net\x00\x00\x10\x00\x01" in data
        qid = struct.unpack(">H", data[:2])[0]
        self.sock.sendto(txt_answer(qid, self.texts, self.rcode), peer)

    @property
    def address(self):
        return "127.0.0.1:%d" % self.sock.getsockname()[1]


def real(monkeypatch, root):
    tool = load(monkeypatch, root)
    loader = importlib.machinery.SourceFileLoader("havora_antivirus_echt", str(TOOL))
    spec = importlib.util.spec_from_loader("havora_antivirus_echt", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    assert tool is not module
    return module


def test_published_versions_real(tmp_path, monkeypatch):
    server = FakeResolver(["kaputt", "1.4.7:63:28194:1764000000:1:90:49191:339"])
    monkeypatch.setenv("HAVORA_ANTIVIRUS_RESOLVER", server.address)
    tool = real(monkeypatch, tmp_path)
    assert tool.published_versions() == {"main": 63, "daily": 28194, "bytecode": 339}


def test_published_versions_errors(tmp_path, monkeypatch):
    server = FakeResolver(rcode=2)
    monkeypatch.setenv("HAVORA_ANTIVIRUS_RESOLVER", server.address)
    tool = real(monkeypatch, tmp_path)
    with pytest.raises(tool.Error, match="SERVFAIL"):
        tool.published_versions()
    server = FakeResolver(["nur text"])
    monkeypatch.setenv("HAVORA_ANTIVIRUS_RESOLVER", server.address)
    tool = real(monkeypatch, tmp_path)
    with pytest.raises(tool.Error, match="kein lesbarer TXT-Record"):
        tool.published_versions()
    # Kein Resolver erreichbar: Zeitüberschreitung als Error
    silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    silent.bind(("127.0.0.1", 0))
    monkeypatch.setenv("HAVORA_ANTIVIRUS_RESOLVER", "127.0.0.1:%d" % silent.getsockname()[1])
    tool = real(monkeypatch, tmp_path)
    with pytest.raises(tool.Error, match="antwortet nicht"):
        tool.published_versions(timeout=0.2)
    silent.close()


def test_resolver_from_resolv_conf(tmp_path, monkeypatch):
    monkeypatch.delenv("HAVORA_ANTIVIRUS_RESOLVER", raising=False)
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/resolv.conf").write_text("# unbound\nsearch example.org\nnameserver 127.0.0.1\n")
    tool = real(monkeypatch, tmp_path)
    assert tool._resolver() == ("127.0.0.1", 53)
    (tmp_path / "etc/resolv.conf").write_text("nameserver ::1\n")
    assert tool._resolver() == ("::1", 53)
