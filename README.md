# freehold-antivirus

Virenscanner für Havora Workspace: Paket `havora-antivirus` (Modul `antivirus`, Basisumfang `havora-minimal`, ADR 0024). ClamAV läuft rootless beim Dienstnutzer `hv-antivirus`, Zusatzsignaturen kommen per fangfrisch.

| Teil | Wie | Wo |
|---|---|---|
| `havora-antivirus-clamd` | Quadlet, Image `havora-antivirus/clamav:1.5` | Scan-Dienst auf `127.0.0.1:3310` für andere Module (Mail, Dateiablage) |
| `havora-antivirus-freshclam` | Quadlet, dasselbe Image | offizielle Signaturen von `database.clamav.net`, `antivirus.freshclam.checks` Abrufe am Tag |
| `havora-antivirus-fangfrisch.timer` | systemd auf dem Host, Debian-Paket `fangfrisch`, als `hv-antivirus` | Zusatzsignaturen alle 15 Minuten prüfen (Abstand je Quelle: `interval`) |
| `havora-antivirus status` | Checkmk-Local-Check `/usr/lib/check_mk_agent/local/havora-antivirus` | clamd, Signaturalter, Zusatzsignaturen |

Daten: `/srv/hv/antivirus` (Dataset `<pool>/hv/antivirus`, Konfiguration unter `etc/`, Zustand von fangfrisch unter `fangfrisch/`), Signaturen in `/srv/hv/antivirus/db` (eigenes Dataset `antivirus/db`, wird ständig neu geschrieben und braucht keine Sicherung).

## Schalter: Der Kunde entscheidet

```yaml
antivirus:
  enabled: true        # oder false; bewusst ohne Standardwert
```

- **Fehlt `enabled`**, läuft ClamAV trotzdem (nie stillschweigend aus). `havora validate` und `apply` melden `WARNUNG antivirus/enabled: …` mit dem RAM-Bedarf, `havora status` und Checkmk zeigen die Konfiguration als WARN, bis die Antwort eingetragen ist.
- **`false`**: `havora apply` stoppt und entfernt beide Container, Port 3310 ist frei, der fangfrisch-Timer tut nichts. Signaturen und Konfiguration bleiben. Checkmk meldet `0 "Havora Virenscanner" - abgeschaltet (antivirus.enabled: false)`.
- **Speicher:** clamd belegt mit den offiziellen Signaturen etwa 1 GB (gemessen), mit Zusatzsignaturen etwas mehr; `MemoryHigh=1536M`, `MemoryMax=2G`. Neu geladen wird ohne zweite Kopie im Speicher (`ConcurrentDatabaseReload no`); Scans warten dabei einige Sekunden.

Weitere Einstellungen (alle mit Standardwert): `freshclam.checks` (12), `freshclam.private_mirror`, `limits.max_file_size_mb` (100), `limits.max_scan_size_mb` (400), `limits.alert_encrypted` (false), `extra_signatures` (siehe unten). Schema: `module/schema.json`.

## Signaturen und Lizenzen

Jeder Server lädt direkt von der Quelle; Spille IT spiegelt nichts. Einzelheiten und Zitate: `freehold-docs`, `architektur/lizenzen.md`.

| Quelle | Standard | Grund |
|---|---|---|
| ClamAV/Cisco Talos (freshclam) | an | vorgesehener Weg; höchstens stündlich, Begrenzung je IP |
| Sanesecurity (`extra_signatures.sanesecurity`) | an | gewerbliche Nutzung ausdrücklich frei (Spende und Mitteilung erbeten), Spiegeln verboten. Nur gepflegte Dateien; tote bzw. leere (bofhland, winnow, phishtank, malware.expert, hackingteam …) sind abgeschaltet. Bezug über `https://mirror.seichter.de/sanesecurity/`, für Spender die private Adresse in `sanesecurity_mirror` |
| URLhaus (`extra_signatures.urlhaus.auth_key`) | aus | Auth-Key Pflicht, kostenlos nur nicht gewerblich; gewerblich ggf. Abo bei Spamhaus. Nur mit Key des Kunden |
| SecuriteInfo (`extra_signatures.securiteinfo.customer_id`) | aus | gewerbliche Nutzung nur mit bezahltem Vertrag des Kunden |
| InterServer (`extra_signatures.interserver`) | aus | keine Nutzungsbedingungen veröffentlicht |
| MalwarePatrol | nicht angeboten | kostenloser Plan eingestellt |

**Privater Mirror:** Cisco empfiehlt ab mehr als 10 Servern **in einem Netz** einen eigenen Mirror (cvdupdate) und begrenzt Downloads je IP. Kundenserver haben je eine eigene IP; ein zentraler Mirror bei Spille IT ist nicht gebaut. Ob er Signaturen an Kundenserver weitergeben dürfte, ist bei Cisco nicht geregelt (offen). Beim Selfhosting mit mehreren Servern hinter einer IP: `antivirus.freshclam.private_mirror` auf den eigenen Mirror setzen.

## Schnittstelle für andere Module

clamd auf `127.0.0.1:3310` (clamd-Protokoll, z. B. `zINSTREAM`, Antwort `stream: OK` bzw. `stream: <Name> FOUND`). Größte Datei: `limits.max_file_size_mb`. Ohne Authentifizierung: Jeder Prozess auf dem Host kann scannen. Ein Modul, das clamd nutzt, sollte `antivirus.enabled: false` berücksichtigen (dann ist der Port zu).

Von Hand:

```sh
havora-antivirus scan datei.pdf     # 0 sauber, 1 Fund, 2 Fehler
havora-antivirus ping | reload
havora-antivirus status [--json]
```

## Monitoring

`havora-antivirus status` (Checkmk-Local-Check, `--json`):

- `Havora Virenscanner`: clamd antwortet (geladene Version), CRIT sonst
- `Havora Virenscanner Signaturen`: Alter der täglichen Datenbank aus dem Kopf von `daily.cvd`/`.cld`, WARN ab 48 h, CRIT ab 96 h
- `Havora Virenscanner Zusatzsignaturen`: letzter fehlerfreier fangfrisch-Lauf, WARN ab 12 h, CRIT ab 48 h

`havora status` (havora-core 0.8.0) zeigt die beiden Container mit Health, aber nicht das Signaturalter: Das Modul-Interface kennt keine eigenen Prüfungen der Module. Deshalb der eigene Local-Check wie bei havora-crowdsec.

## Tests

- `tests/run-in-container.sh`: Lint, Paketbau, lintian, Installationstest, pytest (Templates gegen das Schema, CLI mit nachgebautem clamd, fangfrisch-Konfiguration mit dem echten fangfrisch). Läuft so auch in der CI.
- `tests/render.py <freehold-core> <ausgabe> [antwortdatei]`: rendert mit dem echten havora-core (Schema, Hinweise).
- `tests/vm/run-e2e.sh`: E2E auf dem Proxmox der Sandbox (bashclub OS aus der ISO): apply, freshclam und clamd healthy, EICAR erkannt, fangfrisch-Lauf, Status, Hinweis ohne Antwort, Schalter aus (kein Container) und an, Neustart.

## Lizenz

AGPL-3.0-or-later. ClamAV ist eine eingetragene Marke von Cisco Systems und wird hier nur beschreibend genannt.
