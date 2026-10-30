#!/bin/sh
# Lint, Tests, Paketbau und Installationstest in Debian (als root, verändert
# das System: nur in einem Wegwerf-Container). Aufruf aus
# tests/run-in-container.sh (podman) oder direkt im CI-Container.
# $1: Quellverzeichnis (Standard: dieses Repo)
set -eu
src=$(cd "${1:-$(dirname "$0")/..}" && pwd)
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends \
	build-essential shellcheck pyflakes3 gitleaks python3-pytest python3-jinja2 python3-jsonschema \
	python3-yaml debhelper devscripts lintian fakeroot systemd fangfrisch >/dev/null
cp -a "$src" /build && cd /build
sh tests/lint.sh
dpkg-buildpackage -us -uc -b >/dev/null
lintian --fail-on error,warning ../havora-antivirus_*.deb
# Platzhalter für havora-core und havora-host (eigene Repos). Version ist
# die Mindestversion aus debian/control
for p in havora-core havora-host; do
	v=$(sed -n "s/.*$p (>= \([^)]*\)).*/\1/p" debian/control | head -n1)
	mkdir -p /tmp/$p/DEBIAN
	printf "Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: Test <test@example.org>\nDescription: Platzhalter\n" $p "${v:-0.0.0}" > /tmp/$p/DEBIAN/control
	dpkg-deb -b /tmp/$p /tmp/$p.deb >/dev/null
done
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y /tmp/havora-core.deb /tmp/havora-host.deb >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y ../havora-antivirus_*.deb >/dev/null
test -x /usr/sbin/havora-antivirus
test ! -e /usr/lib/check_mk_agent/local/havora-antivirus
test -x /usr/share/havora/modules/antivirus/bin/status
test -f /usr/share/havora-antivirus/clamdscan.conf
test -f /usr/lib/tmpfiles.d/havora-antivirus.conf
getent group hv-av-scan >/dev/null
test -f /usr/share/havora/modules/antivirus/module.yaml
test -f /usr/share/havora/modules/antivirus/schema.json
test -f /usr/share/havora/modules/antivirus/quadlet/havora-antivirus-clamd.container
test -f /usr/share/havora/modules/antivirus/templates/fangfrisch.conf.j2
havora-antivirus --version
# Vor havora apply: Status meldet „nicht eingerichtet“, Units nicht aktiviert
/usr/share/havora/modules/antivirus/bin/status | grep -q '^3 "Virenscanner" - noch nicht eingerichtet'
test "$(systemctl is-enabled havora-antivirus-fangfrisch.timer 2>/dev/null || true)" = disabled
test "$(systemctl is-enabled havora-antivirus-rundir.service 2>/dev/null || true)" = disabled
systemd-analyze verify /usr/lib/systemd/system/havora-antivirus-fangfrisch.service \
	/usr/lib/systemd/system/havora-antivirus-fangfrisch.timer \
	/usr/lib/systemd/system/havora-antivirus-rundir.service
# Neuinstallation behält die Gruppe
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --reinstall ../havora-antivirus_*.deb >/dev/null
echo "Installationstest OK"
python3 -m pytest -q -p no:cacheprovider tests
