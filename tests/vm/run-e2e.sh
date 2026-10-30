#!/bin/sh
# Befehle für die Gegenseite werden bewusst lokal zusammengesetzt
# shellcheck disable=SC2029,SC2086
# E2E havora-antivirus auf dem Proxmox der Sandbox (als root dort): frische
# VM mit bashclub OS aus der ISO, Pakete und Antwortdatei aus <eingabe>,
# havora apply, freshclam und clamd healthy, EICAR erkannt, fangfrisch-Lauf
# (Sanesecurity), Status und Signaturalter, Hinweis ohne Antwort, Schalter
# aus (kein Container) und wieder an, Neustart. Danach VM löschen (--keep:
# behalten).
#
# Aufruf: run-e2e.sh <eingabe> [--keep]
# <eingabe>: *.deb (havora-core, havora-host, havora-firewall,
#   havora-antivirus), havora.yaml und secrets.yaml (aus tests/vm),
#   sut-prepare.sh und bashclub-os-sut.sh (aus freehold-vm/proxmox)
# VMID, IP, MAC, PORT: Test-VM und Port des Antwortdatei-Servers
set -u
input=$1
keep=${2:-}
vmid=${VMID:-9275}
ip=${IP:-10.91.0.175}
mac=${MAC:-52:54:00:91:01:75}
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
no_warn() { sut "! /usr/lib/check_mk_agent/local/havora | grep -E '^[123] ' && /usr/lib/check_mk_agent/local/havora-antivirus | tee /dev/stderr | grep -q . && ! /usr/lib/check_mk_agent/local/havora-antivirus | grep -E '^[123] '"; }
eicar_found() { sut "printf '%s' '$eicar' >/root/eicar.com && havora-antivirus scan /root/eicar.com; test \$? -eq 1" | tee /dev/stderr | grep -qi 'eicar.* GEFUNDEN'; }

echo "== VM $vmid ($ip) mit bashclub OS aus der ISO"
PORT=${PORT:-8275} sh "$input/bashclub-os-sut.sh" "$vmid" "$ip" "$mac" || { echo "Installation gescheitert"; exit 1; }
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
check "clamd nur auf 127.0.0.1:3310" sut "ss -Htln | awk '{print \$4}' | grep ':3310\$' | sort | tr '\\n' ' ' | grep -qx '127.0.0.1:3310 '"
check "clamd von außen nicht erreichbar" infra "! timeout 5 bash -c '</dev/tcp/$ip/3310'"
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
sut "havora status; /usr/lib/check_mk_agent/local/havora-antivirus" >"$out-status.txt" 2>&1
sed 's/^/       /' "$out-status.txt"
check "Checkmk: havora und havora-antivirus ohne WARN/CRIT" no_warn
check "Signaturalter im Local-Check" sut "/usr/lib/check_mk_agent/local/havora-antivirus | grep -q '^P \"Havora Virenscanner Signaturen\" age_hours='"
check "havora-antivirus status --json" sut "havora-antivirus status --json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d[\"state_text\"], d[\"databases\"][\"daily\"]); assert d[\"state\"] == 0 and d[\"enabled\"] and d[\"databases\"][\"daily\"][\"version\"] > 28000'"
sut "for u in havora-antivirus-clamd havora-antivirus-freshclam; do echo \$u \$(systemctl --user -M hv-antivirus@ show \$u -p MemoryCurrent -p MemoryPeak); done" | sed 's/^/       Speicher: /'

echo "== Ohne Antwort (antivirus.enabled fehlt)"
answers 'del d["antivirus"]'
check "validate warnt (antivirus/enabled, RAM-Hinweis)" sh -c "ssh $ssh_opts root@$ip 'havora validate' 2>&1 | grep -q '^WARNUNG antivirus/enabled: keine Entscheidung.*1–1,5 GB RAM'"
check "apply ohne Antwort: nichts abgeschaltet" sut "havora apply"
check "freshclam und clamd weiter healthy" healthy
check "status: Konfiguration WARN mit Hinweis" sut "/usr/lib/check_mk_agent/local/havora | grep -q '^1 \"Havora Konfiguration\".*Hinweis: antivirus/enabled'"

echo "== Schalter aus"
answers 'd["antivirus"] = {"enabled": False}'
check "validate ohne Hinweis" sh -c "! ssh $ssh_opts root@$ip 'havora validate' 2>&1 | grep -q 'antivirus/enabled'"
check "apply: Quadlets entfernt" sut "havora apply && ! ls /etc/containers/systemd/users/\$(id -u hv-antivirus)/ 2>/dev/null | grep -q antivirus"
check "kein laufender Container bei hv-antivirus" as_av "test -z \"\$(podman ps -a -q)\""
check "Port 3310 frei" sut "! ss -Htln | grep -q ':3310 '"
check "fangfrisch-Timer tut nichts" sut "systemctl start havora-antivirus-fangfrisch.service && journalctl -u havora-antivirus-fangfrisch --since -1min --no-pager | grep -q 'abgeschaltet'"
check "Checkmk: abgeschaltet, keine Warnung" sut "/usr/lib/check_mk_agent/local/havora-antivirus | grep -qx '0 \"Havora Virenscanner\" - abgeschaltet (antivirus.enabled: false)' && ! /usr/lib/check_mk_agent/local/havora | grep -E '^[123] '"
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
check "Status nach Neustart ohne WARN/CRIT" no_warn
check "apply -n nach Neustart leer" sut "havora apply -n | grep -qx 'Keine Änderungen.'"

if [ "$keep" != --keep ]; then
	qm stop "$vmid" >/dev/null 2>&1; qm destroy "$vmid" --purge >/dev/null
	echo "== VM $vmid gelöscht"
fi
echo "== Ergebnis: $failed Fehler"
[ "$failed" -eq 0 ]
