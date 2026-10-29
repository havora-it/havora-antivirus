#!/usr/bin/python3
"""Rendert Dateien und Quadlets des Moduls antivirus mit dem echten havora-core.

Für Prüfungen außerhalb der CI (die das private freehold-core nicht lesen
darf): Schema, Hinweise, quadlet -dryrun. Fakten fest vorgegeben.

Aufruf: render.py <freehold-core> <ausgabe> [antwortdatei]
"""
import shutil
import sys
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent
core = Path(sys.argv[1]).resolve()
out = Path(sys.argv[2])
answers_file = Path(sys.argv[3]) if len(sys.argv) > 3 else here / "vm" / "havora.yaml"
sys.path.insert(0, str(core))

import yaml  # noqa: E402

from havora.check import check  # noqa: E402
from havora.modules import load_modules  # noqa: E402
from havora.render import Renderer  # noqa: E402
from havora.schema import compose  # noqa: E402
from havora.secretstore import SecretStore  # noqa: E402

FACTS = {"service_ip": "10.91.0.175", "wireguard_ip": "10.77.0.1", "internal_addresses": ["10.91.0.175"],
         "resolved": False, "networkmanager": True}

work = Path(tempfile.mkdtemp())
modules_dir = work / "modules"
shutil.copytree(core / "modules" / "host", modules_dir / "host")
shutil.copytree(here.parent / "module", modules_dir / "antivirus")
modules = load_modules(modules_dir)
schema, owners = compose(modules)
answers = yaml.safe_load(answers_file.read_text())
secrets = {"desec_token": "x", "urlhaus_auth_key": "test"}
result = check(answers, secrets, schema, owners, modules)
for finding in result.findings:
    print(finding, file=sys.stderr)
if not result.ok:
    sys.exit(1)
store = SecretStore(work / "state", secrets)
module = modules["antivirus"]
renderer = Renderer(module, result.config, FACTS, store)
out.mkdir(parents=True, exist_ok=True)
for entry in module.meta["files"]:
    if "when" in entry and not renderer.condition(entry["when"]):
        continue
    target = out / "files" / renderer.expression(entry["dest"]).lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(renderer.template(entry["template"]))
for entry in module.meta["quadlets"]:
    if "when" in entry and not renderer.condition(entry["when"]):
        continue
    target = out / "quadlet" / entry["file"]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(renderer.quadlet(entry["file"]))
print(f"gerendert nach {out}")
