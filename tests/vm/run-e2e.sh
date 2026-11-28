#!/bin/sh
# Befehle für die Gegenseite werden bewusst lokal zusammengesetzt
# shellcheck disable=SC2029,SC2086
# E2E havora-antivirus auf dem Proxmox der Sandbox (als root dort): frische
# VM mit bashclub OS aus der ISO, Pakete und Antwortdatei aus <eingabe>,
# havora apply, freshclam und clamd healthy, EICAR über den Unix-Socket
# (havora-antivirus scan, clamdscan als Nutzer in hv-av-scan, abgewiesen
# außerhalb der Gruppe), Dataset der Signaturen ohne Snapshot und ohne
# Replikation, fangfrisch-Lauf (Sanesecurity), Status mit künstlich
# gealterten Signaturen, Hinweis ohne Antwort, Schalter aus (kein Container)
# und wieder an, Neustart. Danach VM löschen (--keep: behalten).
#
# Aufruf: run-e2e.sh <eingabe> [--keep]
# <eingabe>: *.deb (havora-core, havora-host, havora-firewall,
#   havora-antivirus), havora.yaml und secrets.yaml (aus tests/vm),
#   sut-prepare.sh und bashclub-os-sut.sh (aus freehold-vm/proxmox)
# VMID, IP, MAC, PORT: Test-VM und Port des Antwortdatei-Servers
set -u
input=$1
keep=${2:-}
vmid=${VMID:-9282}
ip=${IP:-10.91.0.182}
mac=${MAC:-52:54:00:91:01:82}
infra=10.91.0.20
failed=0
out=/tmp/e2e-antivirus-$vmid
ssh_opts="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"
# shellcheck disable=SC2016 # Testdatei, $ gehört zum Inhalt
eicar='X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
sut() { timeout 1200 ssh $ssh_opts "root@$ip" "cd /; $*"; }
infra() { timeout 300 ssh $ssh_opts "debian@$infra" "$@"; }
check() {
	name=$1
	shift
	if "$@" >"$out-check.txt" 2>&1; then
		echo "OK     $name"
		grep '^OK ' "$out-check.txt" | sed 's/^OK /       /'
	else
		echo "FEHLER $name"
		sed 's/^/       /' "$out-check.txt" | tail -12
		failed=$((failed + 1))
	fi
}
wait_sut() {
	sleep 15
	for _ in $(seq 60); do sut true 2>/dev/null && return 0; sleep 5; done
	return 1
}
# User-Dienst von hv-antivirus aktiv (Notify=healthy: erst gesund)
wait_unit() { sut "timeout ${2:-600} sh -c 'until systemctl --user -M hv-antivirus@ is-active -q $1; do sleep 5; done'"; }
as_av() { sut "runuser -u hv-antivirus -- env XDG_RUNTIME_DIR=/run/user/\$(id -u hv-antivirus) $*"; }
# Container von antivirus aus havora status --json
containers() { sut "havora status --json" | python3 -c '
import json, sys
for c in json.load(sys.stdin)["containers"]:
    if c["service"] == "antivirus":
        print(c["component"], c["active_state"], c["health"], c["image"])'; }
healthy() {
	containers >"$out-containers.txt" || return 1
	cat "$out-containers.txt"
	for c in freshclam clamd; do
		grep -q "^$c active healthy registry.havora-it.de/havora-antivirus/clamav" "$out-containers.txt" || return 1
	done
	[ "$(wc -l <"$out-containers.txt")" -eq 2 ]
}
answers() { sut "python3 -c 'import sys, yaml; p=\"/var/lib/havora/havora.yaml\"; d=yaml.safe_load(open(p)); $1; open(p, \"w\").write(yaml.safe_dump(d, allow_unicode=True, sort_keys=False))'"; }
no_warn() { sut "/usr/lib/check_mk_agent/local/havora | tee /dev/stderr | grep -q '^0 \"Havora Virensignaturen\"' && ! /usr/lib/check_mk_agent/local/havora | grep -v 'Havora Backup' | grep -E '^[123] '"; }
# Zeile eines Dienstes aus havora status --checkmk (optional mit Uhr in Tagen
# voraus; $3 Wert für HAVORA_ANTIVIRUS_UPSTREAM_CHECK, Standard 0: nur das Alter zählt)
cmk() { sut "HAVORA_ANTIVIRUS_UPSTREAM_CHECK=${3:-0} HAVORA_ANTIVIRUS_NOW=\$((\$(date +%s) + ${2:-0} * 86400)) /usr/lib/check_mk_agent/local/havora | grep '\"Havora $1\"'"; }
# clamdscan über den Socket als Nutzer $1; Exit-Code 1 = Fund
clamdscan_as() { sut "printf '%s' '$eicar' >/tmp/eicar.com && chmod 644 /tmp/eicar.com && runuser -u $1 -- clamdscan --config-file=/usr/share/havora-antivirus/clamdscan.conf --stream --no-summary /tmp/eicar.com"; }
found_as() { clamdscan_as "$1" | tee /dev/stderr | grep -q FOUND; }
# außerhalb der Gruppe: clamdscan scheitert (Exit-Code 2), direkter connect() verweigert
refused_as() { ! clamdscan_as "$1" && sut "runuser -u $1 -- python3 -c 'import socket; socket.socket(socket.AF_UNIX).connect(\"/run/havora-antivirus/clamd.sock\")'" 2>&1 | tee /dev/stderr | grep -q PermissionError; }
# rootless Container des Nutzers $1 bindet den Socket ein und scannt EICAR
# (wie ein Modul mit Volume=/run/havora-antivirus/clamd.sock:…); Podman
# löst den Pfad mit den Gruppen des Nutzers auf, im Container gelten sie nicht
ct_scan() { sut "loginctl enable-linger $1; sleep 2; runuser -u $1 -- env XDG_RUNTIME_DIR=/run/user/\$(id -u $1) sh -c 'cd; podman run --rm -v /run/havora-antivirus/clamd.sock:/run/clamav/clamd.sock -v /tmp/eicar.com:/tmp/eicar.com:ro --entrypoint sh registry.havora-it.de/havora-antivirus/clamav:1.5 -c \"printf \\\"LocalSocket /run/clamav/clamd.sock\\n\\\" >/tmp/c.conf; clamdscan --config-file=/tmp/c.conf --stream --no-summary /tmp/eicar.com\"'; r=\$?; loginctl disable-linger $1; exit \$r" | tee /dev/stderr | grep -q FOUND; }
ct_refused() { ! ct_scan "$1"; }
# Zustand ($3) eines Dienstes in havora status --checkmk, Uhr $2 Tage voraus
cmk_state() { cmk "$1" "$2" "${4:-0}" | tee /dev/stderr | grep -q "^$3 "; }
eicar_found() { sut "printf '%s' '$eicar' >/root/eicar.com && havora-antivirus scan /root/eicar.com; test \$? -eq 1" | tee /dev/stderr | grep -qi 'eicar.* GEFUNDEN'; }

echo "== VM $vmid ($ip) mit bashclub OS aus der ISO"
PORT=${PORT:-8282} sh "$input/bashclub-os-sut.sh" "$vmid" "$ip" "$mac" || { echo "Installation gescheitert"; exit 1; }
wait_sut || { echo "Testserver nicht erreichbar"; exit 1; }

thp=$(infra "sudo tang-show-keys" | head -1)
disk=$(sut "ls /dev/disk/by-id/ | grep -m1 'drive-scsi1$'")
scp $ssh_opts -q "$input"/*.deb "$input/havora.yaml" "$input/secrets.yaml" "$input/sut-prepare.sh" "root@$ip:/root/"
check "Installer-Ersatz (rpool/hv, Tang, Test-Registry)" sut "sh /root/sut-prepare.sh /dev/disk/by-id/$disk http://$infra $thp $infra"
sut "sed -i 's/__TANG_THP__/$thp/' /root/havora.yaml && install -m 0600 /root/havora.yaml /root/secrets.yaml /var/lib/havora/"
check "Pakete installieren (fangfrisch aus Debian)" sut "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -qq -y /root/*.deb && dpkg -s fangfrisch >/dev/null"
[ "$failed" -eq 0 ] || { echo "== Abbruch: Aufbau gescheitert ($failed Fehler)"; exit 1; }

echo "== Einrichtung"
check "havora validate ohne Hinweis zu antivirus" sh -c "ssh $ssh_opts root@$ip 'havora validate' 2>&1 | tee /dev/stderr | grep -q '^OK' && ! ssh $ssh_opts root@$ip 'havora validate' 2>&1 | grep -q 'antivirus/enabled'"
check "havora apply (erster Download der Signaturen)" sut "havora apply"
check "freshclam und clamd healthy (havora status --json)" healthy
check "Idempotenz: apply -n leer" sut "havora apply -n | grep -qx 'Keine Änderungen.'"
check "Signaturen gehören hv-antivirus, Dataset antivirus/db" sut "zfs list -H -o name rpool/hv/antivirus/db && test \$(stat -c %U /srv/hv/antivirus/db/daily.cvd 2>/dev/null || stat -c %U /srv/hv/antivirus/db/daily.cld) = hv-antivirus"

echo "== Dataset der Signaturen: keine Snapshots, keine Replikation"
check "Eigenschaften (lokal gesetzt)" sut "zfs get -H -o property,value,source com.sun:auto-snapshot,bashclub:zsync rpool/hv/antivirus/db | tee /dev/stderr | tr '\\t' ' ' | sort | tr '\\n' ';' | grep -qx 'bashclub:zsync false local;com.sun:auto-snapshot false local;'"
check "havora snapshot lässt antivirus/db aus" sut "havora snapshot manuell | tee /dev/stderr; s=\$(zfs list -H -t snapshot -o name -r rpool/hv | grep update-manuell); echo \"\$s\"; echo \"\$s\" | grep -q '^rpool/hv/antivirus@' && echo \"\$s\" | grep -q '^rpool/hv@' && ! echo \"\$s\" | grep -q 'antivirus/db@'"
# Auswahl wie bashclub-zsync (usr/bin/bashclub-zsync: zfs get name,value,source des Tags; all/subvols
# = repliziert, sonst ausgenommen): <pool>/hv mit all ausgewählt, antivirus/db bleibt draußen
check "zsync-Auswahl: hv mit all, antivirus/db ausgenommen" sut "zfs set bashclub:zsync=all rpool/hv && zfs get -H -o name,value,source -t filesystem,volume bashclub:zsync -r rpool/hv | awk -F'\\t' '\$2 == \"all\" || \$2 == \"subvols\" { print \"repliziert \" \$1; next } { print \"ausgenommen \" \$1 }' | tee /dev/stderr | grep -qx 'ausgenommen rpool/hv/antivirus/db' && ! zfs get -H -o value bashclub:zsync rpool/hv/antivirus | grep -vqx all; r=\$?; zfs inherit bashclub:zsync rpool/hv; exit \$r"

echo "== Unix-Socket, Gruppe hv-av-scan"
check "kein TCP-Port 3310, Container ohne Netz" sut "! ss -Htln | grep -q ':3310 ' && test \"\$(runuser -u hv-antivirus -- env XDG_RUNTIME_DIR=/run/user/\$(id -u hv-antivirus) podman inspect havora-antivirus-clamd --format '{{.HostConfig.NetworkMode}}')\" = none"
check "Socket-Verzeichnis 0750 hv-antivirus:hv-av-scan, Socket" sut "stat -c '%a %U %G' /run/havora-antivirus | tee /dev/stderr | grep -qx '750 hv-antivirus hv-av-scan' && test -S /run/havora-antivirus/clamd.sock && stat -c '%a %U' /run/havora-antivirus/clamd.sock"
check "Testnutzer: av-ja in hv-av-scan, av-nein nicht; clamdscan installiert" sut "id av-ja >/dev/null 2>&1 || useradd -m -G hv-av-scan av-ja; id av-nein >/dev/null 2>&1 || useradd -m av-nein; DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -qq -y --no-install-recommends clamdscan >/dev/null && id av-ja && id av-nein"
check "EICAR per clamdscan --stream als Nutzer in der Gruppe" found_as av-ja
check "EICAR per clamdscan --fdpass als Nutzer in der Gruppe" sut "runuser -u av-ja -- clamdscan --config-file=/usr/share/havora-antivirus/clamdscan.conf --fdpass --no-summary /tmp/eicar.com | tee /dev/stderr | grep -q FOUND"
check "Nutzer außerhalb der Gruppe abgewiesen" refused_as av-nein
check "Container eines Nutzers in der Gruppe (Bind-Mount des Sockets)" ct_scan av-ja
check "Container eines Nutzers außerhalb der Gruppe abgewiesen" ct_refused av-nein
check "ping" sut "havora-antivirus ping | grep -qx PONG"
check "EICAR erkannt (havora-antivirus scan)" eicar_found
check "Saubere Datei OK" sut "head -c 1000000 /dev/urandom >/root/sauber.bin && havora-antivirus scan /root/sauber.bin | grep -q ': OK\$'"
check "Datei über dem Limit (100 MB) abgewiesen" sut "head -c 110000000 /dev/zero >/root/gross.bin; havora-antivirus scan /root/gross.bin; test \$? -eq 2"
sut "rm -f /root/gross.bin"

echo "== fangfrisch"
check "Timer aktiv" sut "systemctl is-enabled -q havora-antivirus-fangfrisch.timer && systemctl is-active -q havora-antivirus-fangfrisch.timer"
check "fangfrisch-Lauf (Sanesecurity) ohne Fehler" sut "systemctl start havora-antivirus-fangfrisch.service && python3 -c 'import json; d=json.load(open(\"/srv/hv/antivirus/fangfrisch/state.json\")); print(d); assert d[\"ok\"] and d[\"sources\"] == [\"sanesecurity\"]'"
check "Sanesecurity-Dateien da, tote Dateien nicht" sut "cd /srv/hv/antivirus/db && ls -l phish.ndb junk.ndb scam.ndb sigwhitelist.ign2 && ! ls | grep -E 'phishtank|winnow|malware.expert|bofhland'"
check "clamd neu laden (havora-antivirus reload)" sut "havora-antivirus reload | grep -qx RELOADING"
check "clamd nach dem Neuladen erreichbar" sut "sleep 45; havora-antivirus ping | grep -qx PONG"
check "Neuladen ohne Fehler (Journal)" sut "journalctl --no-pager --since -3min SYSLOG_IDENTIFIER=havora-antivirus-clamd | tee /dev/stderr | grep -qi 'reload' && ! journalctl --no-pager --since -3min SYSLOG_IDENTIFIER=havora-antivirus-clamd | grep -iE 'error|malformed'"
check "EICAR nach dem Neuladen" eicar_found
check "Zweiter Lauf ohne Fehler" sut "systemctl start havora-antivirus-fangfrisch.service && python3 -c 'import json; assert json.load(open(\"/srv/hv/antivirus/fangfrisch/state.json\"))[\"ok\"]'"

echo "== Status"
sut "havora status; havora status --checkmk" >"$out-status.txt" 2>&1
sed 's/^/       /' "$out-status.txt"
check "Checkmk (havora status): ohne WARN/CRIT, Virensignaturen OK" no_warn
check "Virensignaturen OK mit Alter" cmk_state Virensignaturen 0 0
check "Virensignaturen nach 3 Tagen: WARN" cmk_state Virensignaturen 3 1
check "Virensignaturen nach 5 Tagen: CRIT" cmk_state Virensignaturen 5 2
# Mit Vergleich gegen current.cvd.clamav.net: frisch geladen = aktuell, also
# auch nach 5 Tagen OK (ClamAV hat nichts Neueres), nach 8 Tagen Stille WARN
check "Virensignaturen aktuell nach 5 Tagen: OK" cmk_state Virensignaturen 5 0 1
check "Virensignaturen aktuell nach 8 Tagen Stille: WARN" cmk_state Virensignaturen 8 1 1
check "--json: module:antivirus/Virensignaturen" sut "havora status --json | python3 -c 'import json,sys; d=json.load(sys.stdin); c=[x for x in d[\"checks\"] if x[\"id\"].startswith(\"module:antivirus/\")]; print(c); assert [x[\"name\"] for x in c] == [\"Virenscanner\", \"Virensignaturen\"] and all(x[\"state\"] == 0 for x in c)'"
check "fangfrisch-Fehler: WARN" sut "cp /srv/hv/antivirus/fangfrisch/state.json /root/state.json && python3 -c 'import json; p=\"/srv/hv/antivirus/fangfrisch/state.json\"; d=json.load(open(p)); d.update(ok=False, text=\"Test: 404\"); json.dump(d, open(p, \"w\"))' && havora status --checkmk | grep '\"Havora Virensignaturen\"' | tee /dev/stderr | grep -q '^1 .*letzter Lauf mit Fehler: Test: 404'; r=\$?; cp /root/state.json /srv/hv/antivirus/fangfrisch/state.json; exit \$r"
check "havora-antivirus status --json" sut "havora-antivirus status --json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d[\"state_text\"], d[\"databases\"][\"daily\"]); assert d[\"state\"] == 0 and d[\"enabled\"] and d[\"databases\"][\"daily\"][\"version\"] > 28000'"
sut "for u in havora-antivirus-clamd havora-antivirus-freshclam; do echo \$u \$(systemctl --user -M hv-antivirus@ show \$u -p MemoryCurrent -p MemoryPeak); done" | sed 's/^/       Speicher: /'

echo "== Ohne Antwort (antivirus.enabled fehlt)"
answers 'del d["antivirus"]'
check "validate gibt Hinweis (antivirus/enabled, RAM-Hinweis)" sh -c "ssh $ssh_opts root@$ip 'havora validate' 2>&1 | grep -q '^HINWEIS antivirus/enabled: keine Entscheidung.*1–1,5 GB RAM'"
check "apply ohne Antwort: nichts abgeschaltet" sut "havora apply"
check "freshclam und clamd weiter healthy" healthy
check "status: Konfiguration OK, Hinweis nur im Text" sut "/usr/lib/check_mk_agent/local/havora | grep -q '^0 \"Havora Konfiguration\".*Hinweis: antivirus/enabled'"
check "status: Virenscanner WARN (Kunde hat nicht entschieden)" sut "/usr/lib/check_mk_agent/local/havora | grep '\"Havora Virenscanner\"' | tee /dev/stderr | grep -q '^1 \"Havora Virenscanner\" - Kunde hat nicht entschieden (antivirus.enabled setzen)'"
check "Tabelle: WARN Virenscanner" sut "havora status | grep -q '^WARN Virenscanner: Kunde hat nicht entschieden'"

echo "== Schalter aus"
answers 'd["antivirus"] = {"enabled": False}'
check "validate ohne Hinweis" sh -c "! ssh $ssh_opts root@$ip 'havora validate' 2>&1 | grep -q 'antivirus/enabled'"
check "apply: Quadlets entfernt" sut "havora apply && ! ls /etc/containers/systemd/users/\$(id -u hv-antivirus)/ 2>/dev/null | grep -q antivirus"
check "kein laufender Container bei hv-antivirus" as_av "test -z \"\$(podman ps -a -q)\""
check "Socket weg" sut "! test -S /run/havora-antivirus/clamd.sock"
check "fangfrisch-Timer tut nichts" sut "systemctl start havora-antivirus-fangfrisch.service && journalctl -u havora-antivirus-fangfrisch --since -1min --no-pager | grep -q 'abgeschaltet'"
check "Checkmk: abgeschaltet, keine Warnung" sut "/usr/lib/check_mk_agent/local/havora | grep -qx '0 \"Havora Virenscanner\" - abgeschaltet (antivirus.enabled: false)' && ! /usr/lib/check_mk_agent/local/havora | grep -v 'Havora Backup' | grep -E '^[123] '"
check "Idempotenz (aus): apply -n leer" sut "havora apply -n | grep -qx 'Keine Änderungen.'"

echo "== Schalter wieder an"
answers 'd["antivirus"] = {"enabled": True}'
check "apply" sut "havora apply"
check "freshclam und clamd healthy" healthy
check "EICAR erkannt" eicar_found

echo "== Neustart"
sut "systemctl reboot" 2>/dev/null
check "Testserver wieder erreichbar" wait_sut
check "rpool/hv entsperrt" sut "timeout 120 sh -c 'until test \$(zfs get -H -o value keystatus rpool/hv) = available; do sleep 3; done'"
check "clamd nach Neustart aktiv (healthy)" wait_unit havora-antivirus-clamd.service 600
check "freshclam und clamd healthy" healthy
check "EICAR nach Neustart" eicar_found
check "Socket-Verzeichnis nach Neustart (tmpfiles)" sut "stat -c '%a %U %G' /run/havora-antivirus | grep -qx '750 hv-antivirus hv-av-scan'"
check "clamdscan als Nutzer in der Gruppe nach Neustart" found_as av-ja
check "Nutzer außerhalb der Gruppe nach Neustart abgewiesen" refused_as av-nein
check "Status nach Neustart ohne WARN/CRIT" no_warn
check "apply -n nach Neustart leer" sut "havora apply -n | grep -qx 'Keine Änderungen.'"

if [ "$keep" != --keep ]; then
	qm stop "$vmid" >/dev/null 2>&1; qm destroy "$vmid" --purge >/dev/null
	echo "== VM $vmid gelöscht"
fi
echo "== Ergebnis: $failed Fehler"
[ "$failed" -eq 0 ]
