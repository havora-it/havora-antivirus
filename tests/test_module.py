"""Modul antivirus: Templates und Quadlets rendern und prüfen.

Rendert wie havora-core (Jinja2, StrictUndefined, gleiche Globals, Standardwerte
aus dem Schema), aber ohne dessen Paket: Die CI darf das private freehold-core
nicht lesen. Gegen das echte havora-core rendert tests/render.py.
"""
import configparser
import copy
import json
import re
import shutil
import subprocess
from pathlib import Path

import jinja2
import jsonschema
import pytest
import yaml

MODULE = Path(__file__).resolve().parent.parent / "module"
META = yaml.safe_load((MODULE / "module.yaml").read_text())
SCHEMA = json.loads((MODULE / "schema.json").read_text())
SECTION = SCHEMA["properties"]["antivirus"]
HOME = "/srv/hv/antivirus"
RULES = ("Notify=healthy", "HealthOnFailure=kill", "Restart=on-failure", "RestartSec=10s", "MemoryHigh=",
         "MemoryMax=", "HealthCmd=", "AutoUpdate=registry")


def defaults(schema, instance):
    """Standardwerte wie havora.schema.apply_defaults (ohne $ref)."""
    for key, sub in schema.get("properties", {}).items():
        if key not in instance:
            if "default" in sub:
                instance[key] = copy.deepcopy(sub["default"])
            elif "properties" in sub and not sub.get("required"):
                filled = defaults(sub, {})
                if filled:
                    instance[key] = filled
                continue
            else:
                continue
        if isinstance(instance[key], dict):
            defaults(sub, instance[key])
    return instance


def config(antivirus=None):
    antivirus = {"enabled": True} if antivirus is None else antivirus
    jsonschema.Draft202012Validator(SECTION).validate(antivirus)
    return {"customer": {"id": "muster", "name": "Muster", "timezone": "Europe/Berlin"},
            "domain": {"primary": "muster.de", "hostnames": {}},
            "antivirus": defaults(SECTION, copy.deepcopy(antivirus))}


def env(directory, conf, active=("antivirus", "mail")):
    e = jinja2.Environment(loader=jinja2.FileSystemLoader(str(directory)), undefined=jinja2.StrictUndefined,
                           keep_trailing_newline=True, autoescape=False)
    e.globals.update(config=conf, facts={}, module=META, home=HOME, secret=lambda name: f"geheim-{name}",
                     module_active=lambda name: name in active,
                     hostname=lambda name: f"{conf['domain']['hostnames'].get(name, name)}.{conf['domain']['primary']}")
    return e


def render(name, conf=None, quadlet=False):
    conf = conf or config()
    return env(MODULE / ("quadlet" if quadlet else "templates"), conf).get_template(name).render()


def condition(text, conf, active=("antivirus", "mail")):
    return bool(env(MODULE, conf, active).compile_expression(text)())


def setting(content, key):
    values = re.findall(rf"^{key}=(.*)$", content, re.MULTILINE)
    return values[-1] if values else None


def conf_values(text):
    """clamd.conf/freshclam.conf: Schlüssel → Wert (ohne Kommentare)."""
    result = {}
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            key, _, value = line.partition(" ")
            result[key] = value
    return result


def fangfrisch(conf=None):
    parser = configparser.ConfigParser(interpolation=None)
    parser.read_string(render("fangfrisch.conf.j2", conf))
    return parser


def test_files_exist():
    for entry in META["files"]:
        assert (MODULE / "templates" / entry["template"]).is_file()
    for entry in META["quadlets"]:
        assert (MODULE / "quadlet" / entry["file"]).is_file()
    assert {p.name for p in (MODULE / "quadlet").iterdir()} == {e["file"] for e in META["quadlets"]}
    assert {p.name for p in (MODULE / "templates").iterdir()} == {e["template"] for e in META["files"]}


@pytest.mark.parametrize("entry", META["quadlets"], ids=lambda e: e["file"])
def test_quadlet_rules_and_names(entry):
    name = entry["file"]
    content = render(name, quadlet=True)
    stem = name.rsplit(".", 1)[0]
    assert stem.startswith("havora-antivirus-")
    assert setting(content, "ContainerName") == stem
    for rule in RULES:
        assert rule in content, f"{name}: {rule} fehlt"
    assert setting(content, "Image") == "registry.havora-it.de/havora-antivirus/clamav:1.5"
    assert setting(content, "UserNS") == "keep-id"
    assert setting(content, "DropCapability") == "all"
    if stem != "havora-antivirus-milter":
        # Der Milter liest keine Signaturen (fragt clamd)
        assert setting(content, "ConditionPathIsMountPoint") == "%h/db"
    for value in re.findall(r"^PublishPort=(.*)$", content, re.MULTILINE):
        assert value.startswith("127.0.0.1:"), value


def test_clamd_quadlet():
    content = render("havora-antivirus-clamd.container", quadlet=True)
    # Nur Unix-Socket: kein Port, kein Netz, Verzeichnis des Hosts eingebunden
    assert "PublishPort" not in content and setting(content, "Network") == "none"
    assert "Volume=/run/havora-antivirus:/run/clamav\n" in content
    assert "--ping" in setting(content, "HealthCmd") and "3310" not in setting(content, "HealthCmd")
    assert "Volume=%h/db:/var/lib/clamav:ro" in content
    assert setting(content, "After") == "havora-antivirus-freshclam.service"
    assert setting(content, "Entrypoint") == "clamd"
    # Speicher: Datenbank etwa 1 GB, Grenze darüber
    assert setting(content, "MemoryHigh") == "1536M" and setting(content, "MemoryMax") == "2G"


def test_milter_quadlet():
    """clamav-milter für Stalwart (ADR 0055): selbes Image wie clamd, ohne Netz, nur Unix-Socket."""
    content = render("havora-antivirus-milter.container", quadlet=True)
    clamd = render("havora-antivirus-clamd.container", quadlet=True)
    assert setting(content, "Image") == setting(clamd, "Image")
    assert setting(content, "Entrypoint") == "clamav-milter"
    assert setting(content, "Network") == "none" and "PublishPort" not in content
    assert setting(content, "Volume") == "/run/havora-antivirus:/run/clamav"
    assert "%h/etc/clamav-milter.conf:/etc/havora/clamav-milter.conf:ro" in content
    assert setting(content, "After") == "havora-antivirus-clamd.service"
    assert setting(content, "ReadOnly") == "true" and setting(content, "DropCapability") == "all"
    assert "test -S /run/clamav/milter.sock" in setting(content, "HealthCmd")
    assert "havora-antivirus-milter" in META["healthchecks"]


def test_milter_conf():
    c = conf_values(render("clamav-milter.conf.j2"))
    assert c["MilterSocket"] == "unix:/run/clamav/milter.sock" and c["MilterSocketMode"] == "666"
    assert c["ClamdSocket"] == "unix:/run/clamav/clamd.sock"
    assert c["OnInfected"] == "Reject" and c["OnFail"] == "Defer" and c["OnClean"] == "Accept"
    assert c["ReportHostname"] == "mail.muster.de" and c["MaxFileSize"] == "100M"
    conf = config({"enabled": True, "limits": {"max_file_size_mb": 50}})
    conf["domain"]["hostnames"] = {"mail": "post"}
    c = conf_values(render("clamav-milter.conf.j2", conf))
    assert c["ReportHostname"] == "post.muster.de" and c["MaxFileSize"] == "50M"


def test_milter_only_with_mail():
    """Ohne havora-mail kein Milter (Datei und Quadlet), clamd und freshclam bleiben."""
    on = config({"enabled": True})
    entries = [e for e in META["quadlets"] + META["files"] if "milter" in (e.get("file") or e.get("template"))]
    assert len(entries) == 2
    for entry in entries:
        assert condition(entry["when"], on)
        assert not condition(entry["when"], on, active=("antivirus",))
        assert not condition(entry["when"], config({"enabled": False}))
    for entry in META["quadlets"]:
        if "milter" not in entry["file"]:
            assert condition(entry["when"], on, active=("antivirus",))


def test_freshclam_quadlet():
    content = render("havora-antivirus-freshclam.container", quadlet=True)
    assert "PublishPort" not in content
    assert "Volume=%h/db:/var/lib/clamav\n" in content
    assert setting(content, "Entrypoint") == "freshclam"
    assert "--daemon" in setting(content, "Exec")
    # Spitze im E2E 540 MB
    assert setting(content, "MemoryHigh") == "640M" and setting(content, "MemoryMax") == "768M"


def test_clamd_conf():
    c = conf_values(render("clamd.conf.j2"))
    assert "TCPSocket" not in c and "TCPAddr" not in c and c["Foreground"] == "yes"
    assert c["LocalSocket"] == "/run/clamav/clamd.sock" and c["LocalSocketMode"] == "666"
    assert c["DatabaseDirectory"] == "/var/lib/clamav"
    assert c["ConcurrentDatabaseReload"] == "no" and c["SelfCheck"] == "600"
    assert c["StreamMaxLength"] == "100M" and c["MaxScanSize"] == "400M"
    assert c["AlertEncrypted"] == "no"
    # Kein Nutzerwechsel und keine Logdatei (Container läuft als hv-antivirus)
    assert "User" not in c and "LogFile" not in c
    big = conf_values(render("clamd.conf.j2", config({"enabled": True, "limits": {
        "max_file_size_mb": 500, "max_scan_size_mb": 1000, "alert_encrypted": True}})))
    assert big["StreamMaxLength"] == "500M" and big["MaxScanSize"] == "1000M" and big["AlertEncrypted"] == "yes"


def test_freshclam_conf():
    c = conf_values(render("freshclam.conf.j2"))
    assert c["DatabaseMirror"] == "database.clamav.net" and "PrivateMirror" not in c
    assert c["Checks"] == "12"
    assert "DatabaseOwner" not in c and "UpdateLogFile" not in c
    mirror = conf_values(render("freshclam.conf.j2", config({"enabled": True, "freshclam": {
        "checks": 4, "private_mirror": "http://10.0.0.5:8000"}})))
    assert mirror["PrivateMirror"] == "http://10.0.0.5:8000" and "DatabaseMirror" not in mirror
    assert mirror["Checks"] == "4"


def test_fangfrisch_defaults():
    f = fangfrisch()
    assert f.get("DEFAULT", "local_directory") == f"{HOME}/db"
    assert f.get("DEFAULT", "db_url") == f"sqlite:///{HOME}/fangfrisch/db.sqlite"
    assert f.get("sanesecurity", "enabled") == "yes"
    assert f.get("sanesecurity", "prefix") == "https://mirror.seichter.de/sanesecurity/"
    # Tote Dateien und Bezahlprodukte aus
    for key in ("url_phishtank", "url_malwareexpert_hdb", "url_winnow_malware", "url_bofhland_malware_url"):
        assert f.get("sanesecurity", key) == "disabled"
    # Hohes Fehlalarmrisiko aus; Foxhole generic, filename, js bleiben (Vorgabe von fangfrisch)
    for key in ("url_foxhole_all_cdb", "url_foxhole_all_ndb", "url_foxhole_links", "url_foxhole_mail",
                "url_winnow_phish_complete"):
        assert f.get("sanesecurity", key) == "disabled"
    for key in ("url_foxhole_generic", "url_foxhole_filename", "url_foxhole_js_cdb", "url_foxhole_js_ndb"):
        assert not f.has_option("sanesecurity", key)
    for section in ("urlhaus", "securiteinfo", "interserver", "malwarepatrol"):
        assert f.get(section, "enabled") == "no", section


def test_fangfrisch_optional_sources():
    f = fangfrisch(config({"enabled": True, "extra_signatures": {
        "sanesecurity": False, "urlhaus": {"auth_key": "secret:urlhaus_key"},
        "securiteinfo": {"enabled": True, "customer_id": "secret:si_id"}, "interserver": True,
        "malwarepatrol": {"receipt": "secret:mp_receipt"}}}))
    assert f.get("sanesecurity", "enabled") == "no"
    assert f.get("urlhaus", "enabled") == "yes" and f.get("urlhaus", "auth_key") == "geheim-urlhaus_key"
    assert "${auth_key}" in f.get("urlhaus", "url_urlhaus")
    assert f.get("securiteinfo", "enabled") == "yes" and f.get("securiteinfo", "customer_id") == "geheim-si_id"
    assert f.get("interserver", "enabled") == "yes"
    assert f.get("malwarepatrol", "enabled") == "yes" and f.get("malwarepatrol", "receipt") == "geheim-mp_receipt"
    assert f.get("malwarepatrol", "product") == "8"


def test_fangfrisch_securiteinfo_switch_off():
    # Token eingetragen, Schalter aus (Standard): Quelle bleibt aus
    f = fangfrisch(config({"enabled": True, "extra_signatures": {"securiteinfo": {"customer_id": "secret:si_id"}}}))
    assert f.get("securiteinfo", "enabled") == "no" and not f.has_option("securiteinfo", "customer_id")
    assert not list(jsonschema.Draft202012Validator(SECTION).iter_errors(
        {"extra_signatures": {"securiteinfo": {"enabled": False}}}))


@pytest.mark.skipif(shutil.which("fangfrisch") is None, reason="fangfrisch nicht installiert")
def test_fangfrisch_accepts_config(tmp_path):
    conf = tmp_path / "fangfrisch.conf"
    text = render("fangfrisch.conf.j2", config({"enabled": True, "extra_signatures": {
        "urlhaus": {"auth_key": "secret:k"}}}))
    conf.write_text(text.replace(HOME, str(tmp_path)))
    # Die Liste, die fangfrisch refresh abarbeitet (URL → Zieldatei)
    code = ("import sys; from fangfrisch.config.config import config; config.init(sys.argv[1]); "
            "from fangfrisch.refresh import _clamav_items; "
            "[print(i.url, i.path) for i in _clamav_items()]")
    out = subprocess.run(["python3", "-c", code, str(conf)], capture_output=True, text=True, check=True).stdout
    assert "https://urlhaus-api.abuse.ch/v2/files/exports/geheim-k/urlhaus_clamav.ndb" in out
    assert f"{tmp_path}/db/urlhaus.ndb" in out
    assert "https://mirror.seichter.de/sanesecurity/phish.ndb" in out
    assert "phishtank" not in out and "winnow" not in out and "malware.expert" not in out
    assert "foxhole_generic.cdb" in out and "foxhole_filename.cdb" in out and "foxhole_js.ndb" in out
    assert "foxhole_all" not in out and "foxhole_mail" not in out and "foxhole_links" not in out


def test_secret_files_private():
    entry = next(e for e in META["files"] if e["template"] == "fangfrisch.conf.j2")
    assert entry["mode"] == "0600" and entry["owner"] == "hv-antivirus"
    for e in META["quadlets"]:
        assert "geheim-" not in render(e["file"], config({"enabled": True, "extra_signatures": {
            "urlhaus": {"auth_key": "secret:k"}}}), quadlet=True)


def test_switch():
    on, off = config({"enabled": True}), config({"enabled": False})
    unanswered = config({})
    for entry in META["quadlets"] + [e for e in META["files"] if "when" in e]:
        assert condition(entry["when"], on) and condition(entry["when"], unanswered)
        assert not condition(entry["when"], off)
    # env-Datei immer, Timer immer (prüft selbst)
    assert "when" not in next(e for e in META["files"] if e["template"] == "antivirus.env.j2")
    assert META["enable"] == ["havora-antivirus-rundir.service", "havora-antivirus-fangfrisch.timer"]
    assert "HAVORA_ANTIVIRUS_ENABLED=0" in render("antivirus.env.j2", off)
    assert "HAVORA_ANTIVIRUS_ENABLED=1\nHAVORA_ANTIVIRUS_ANSWERED=1" in render("antivirus.env.j2", on)
    assert "HAVORA_ANTIVIRUS_ENABLED=1\nHAVORA_ANTIVIRUS_ANSWERED=0" in render("antivirus.env.j2", unanswered)


def test_notice_without_answer():
    (notice,) = META["notices"]
    assert notice["path"] == "antivirus/enabled"
    # Nur eine WARN (Havora Virenscanner), die Konfiguration warnt nicht doppelt
    assert notice["level"] == "info"
    assert "1–1,5 GB RAM" in notice["message"]
    assert condition(notice["when"], config({}))
    assert not condition(notice["when"], config({"enabled": True}))
    assert not condition(notice["when"], config({"enabled": False}))


def test_schema():
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    validator = jsonschema.Draft202012Validator(SECTION)
    # enabled ohne Standardwert: der Kunde entscheidet
    assert "default" not in SECTION["properties"]["enabled"]
    assert "enabled" not in defaults(SECTION, {})
    good = {"enabled": False, "freshclam": {"checks": 24, "private_mirror": "https://mirror.example.org/clamav"},
            "limits": {"max_file_size_mb": 50}, "extra_signatures": {
                "sanesecurity_mirror": "https://ss.example.org/private/abc/", "urlhaus": {"auth_key": "secret:u"}}}
    assert not list(validator.iter_errors(good))
    for bad in ({"enabled": "ja"}, {"freshclam": {"checks": 48}}, {"freshclam": {"private_mirror": "ftp://x"}},
                {"extra_signatures": {"urlhaus": {"auth_key": "klartext"}}},
                {"extra_signatures": {"urlhaus": {}}},
                {"extra_signatures": {"malwarepatrol": True}},
                {"extra_signatures": {"securiteinfo": {"enabled": True}}},
                {"extra_signatures": {"securiteinfo": {"enabled": True, "customer_id": "klartext"}}},
                {"extra_signatures": {"sanesecurity_mirror": "http://unsicher.example.org/"}},
                {"unbekannt": 1}):
        assert list(validator.iter_errors(bad)), bad


def test_signature_dataset_no_snapshot_no_replication():
    db = next(d for d in META["datasets"] if d["name"] == "antivirus/db")
    assert db["properties"] == {"com.sun:auto-snapshot": "false", "bashclub:zsync": "false"}
    home = next(d for d in META["datasets"] if d["name"] == "antivirus")
    assert "properties" not in home


def test_status_checks():
    assert META["status_checks"] == [{"run": "bin/status"}]
    program = MODULE / "bin" / "status"
    assert program.stat().st_mode & 0o111
    assert "havora-antivirus status" in program.read_text()


def test_signature_age_env():
    default = render("antivirus.env.j2", config({"enabled": True}))
    for key, value in (("AGE_WARN", "48"), ("AGE_CRIT", "96"), ("UPSTREAM_QUIET", "168"),
                       ("UPSTREAM_CHECK", "1"), ("EXTRA_AGE_WARN", "48"), ("EXTRA_AGE_CRIT", "96")):
        assert setting(default, f"HAVORA_ANTIVIRUS_{key}") == value
    custom = render("antivirus.env.j2", config({"enabled": True, "signature_age": {
        "warn_hours": 24, "crit_hours": 30, "upstream_quiet_hours": 72, "upstream_check": False,
        "extra_warn_hours": 6, "extra_crit_hours": 12}}))
    for key, value in (("AGE_WARN", "24"), ("AGE_CRIT", "30"), ("UPSTREAM_QUIET", "72"),
                       ("UPSTREAM_CHECK", "0"), ("EXTRA_AGE_WARN", "6"), ("EXTRA_AGE_CRIT", "12")):
        assert setting(custom, f"HAVORA_ANTIVIRUS_{key}") == value
