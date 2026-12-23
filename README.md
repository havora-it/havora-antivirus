# freehold-antivirus

Virenscanner für Havora Workspace: Paket `havora-antivirus` (Modul `antivirus`, Basisumfang `havora-minimal`, ADR 0024). ClamAV läuft rootless beim Dienstnutzer `hv-antivirus`, Zusatzsignaturen kommen per fangfrisch.

| Teil | Wie | Wo |
|---|---|---|
| `havora-antivirus-clamd` | Quadlet, Image `havora-antivirus/clamav:1.5`, ohne Netz | Scan-Dienst für andere Module (Mail, Dateiablage) nur über den Unix-Socket `/run/havora-antivirus/clamd.sock` |
| `havora-antivirus-freshclam` | Quadlet, dasselbe Image | offizielle Signaturen von `database.clamav.net`, `antivirus.freshclam.checks` Abrufe am Tag |
| `havora-antivirus-milter` | Quadlet, dasselbe Image, ohne Netz, nur wenn havora-mail aktiv ist | clamav-milter für Stalwart (ADR 0055): Unix-Socket `/run/havora-antivirus/milter.sock`, fragt clamd über dessen Socket; infizierte Mail 550, clamd weg 451. havora-mail reicht `127.0.0.1:7359` (Stalwart kann Milter nur per TCP) an den Socket weiter. Bis havora-antivirus 0.5 lief der Milter bei `hv-mail` mit eigener Kopie des Images |
| `havora-antivirus-fangfrisch.timer` | systemd auf dem Host, Debian-Paket `fangfrisch`, als `hv-antivirus` | Zusatzsignaturen alle 15 Minuten prüfen (Abstand je Quelle: `interval`) |
| `havora-antivirus-rundir.service` | systemd auf dem Host (`systemd-tmpfiles`) | legt `/run/havora-antivirus` (0750 `hv-antivirus:hv-av-scan`) beim ersten `apply` an; beim Booten `systemd-tmpfiles-setup` |
| `havora-antivirus status` | `status_checks` von havora-core (ab 0.10.0) | Dienste „Havora Virenscanner“ und „Havora Virensignaturen“ in `havora status` (`--checkmk`, `--json`, Tabelle) |

Daten: `/srv/hv/antivirus` (Dataset `<pool>/hv/antivirus`, Konfiguration unter `etc/`, Zustand von fangfrisch unter `fangfrisch/`), Signaturen in `/srv/hv/antivirus/db`.

**Signaturen sind Wegwerfware:** eigenes Dataset `<pool>/hv/antivirus/db` mit

- `com.sun:auto-snapshot=false`: keine Snapshots durch zfs-auto-snapshot, und `havora snapshot` (vor apt und Container-Updates) lässt Datasets mit dieser Eigenschaft aus (havora-core 0.10.0). bashclub OS selbst sichert nur das Boot Environment (`bashclub-be`), nicht `<pool>/hv`.
- `bashclub:zsync=false`: bashclub-zsync repliziert Datasets, deren Tag-Eigenschaft (Standard `bashclub:zsync`) `all` oder `subvols` ist, auch geerbt. Ein lokal gesetzter anderer Wert am Kind (`false`) nimmt es samt Kindern aus, auch wenn `<pool>/hv` mit `all` ausgewählt ist; zsync führt es dann als bewusst ausgenommen („excluded“). Wer in `zsync.conf` einen anderen `tag` nutzt, setzt diesen am Dataset auf `false`.

Fehlen sie, lädt freshclam alles neu (etwa 120 MB) und fangfrisch die Zusatzsignaturen; havora apply legt das Dataset wieder an und setzt die Eigenschaften auch bei bestehenden Datasets.

## Schalter: Der Kunde entscheidet

```yaml
antivirus:
  enabled: true        # oder false; bewusst ohne Standardwert
```

- **Fehlt `enabled`**, läuft ClamAV trotzdem (nie stillschweigend aus). `havora validate` und `apply` melden `HINWEIS antivirus/enabled: …` mit dem RAM-Bedarf. `havora status` warnt genau einmal: `WARN Virenscanner: Kunde hat nicht entschieden (antivirus.enabled setzen)` (Checkmk: `1 "Havora Virenscanner" - Kunde hat nicht entschieden …`); „Konfiguration“ bleibt OK und nennt den Hinweis nur im Text.
- **`false`**: `havora apply` stoppt und entfernt beide Container, der Socket verschwindet, der fangfrisch-Timer tut nichts. Signaturen und Konfiguration bleiben. Checkmk meldet `0 "Havora Virenscanner" - abgeschaltet (antivirus.enabled: false)`.

**Frage im Installer (immer stellen):** Den Installer gibt es noch nicht; die Frage steht in der Liste der Installer-Fragen in freehold-docs (`installer/fragen.md`). Er muss sie immer stellen, auch bei einer Antwortdatei ohne `antivirus.enabled`, und die Antwort eintragen:

> Virenscanner ClamAV einschalten? Er prüft Mail-Anhänge und hochgeladene Dateien auf Schadsoftware und braucht etwa 1–1,5 GB Arbeitsspeicher. [J/n]

Vorgabe ist „ja“ (Entscheidung Thorsten 2026-10-30: wichtig, Standard an).
- **Speicher:** freshclam erreicht beim Prüfen neuer Datenbanken bis 540 MB (gemessen); `MemoryHigh=640M`, `MemoryMax=768M`. clamd belegt mit den offiziellen Signaturen etwa 1 GB (gemessen), mit Zusatzsignaturen etwas mehr; `MemoryHigh=1536M`, `MemoryMax=2G`. Neu geladen wird ohne zweite Kopie im Speicher (`ConcurrentDatabaseReload no`); Scans warten dabei einige Sekunden.

Weitere Einstellungen (alle mit Standardwert): `freshclam.checks` (12), `freshclam.private_mirror`, `limits.max_file_size_mb` (100), `limits.max_scan_size_mb` (400), `limits.alert_encrypted` (false), `extra_signatures` (siehe unten). Schema: `module/schema.json`.

## Signaturen und Lizenzen

Jeder Server lädt direkt von der Quelle; Spille IT spiegelt nichts. Einzelheiten und Zitate: `freehold-docs`, `architektur/lizenzen.md`.

| Quelle | Standard | Grund |
|---|---|---|
| ClamAV/Cisco Talos (freshclam) | an | vorgesehener Weg; höchstens stündlich, Begrenzung je IP |
| Sanesecurity (`extra_signatures.sanesecurity`) | an | gewerbliche Nutzung ausdrücklich frei (Spende und Mitteilung erbeten), Weiterverbreitung bzw. Spiegeln ohne Erlaubnis verboten. Nur gepflegte Dateien mit niedrigem bzw. mittlerem Fehlalarmrisiko, dazu Foxhole `generic`, `filename` und `js`; Foxhole `all`, `mail` und `links` (hohes Risiko) sowie tote bzw. leere Dateien (bofhland, winnow, phishtank, hackingteam …) und das Bezahlprodukt `malware.expert.*` sind aus. Bezug über `https://mirror.seichter.de/sanesecurity/`, für Spender die private Adresse in `sanesecurity_mirror` |
| URLhaus (`extra_signatures.urlhaus.auth_key`) | aus | Auth-Key Pflicht, kostenlos über ein abuse.ch-Konto zu bekommen. Laut Terms of Use §4.1 kann die gewinnorientierte Nutzung aber ein Spamhaus-Abo erfordern; das klärt der Kunde. Nur mit Key des Kunden |
| SecuriteInfo (`extra_signatures.securiteinfo.enabled` und `.customer_id`) | aus | nur mit eigenem Abo des Kunden (siehe unten) |
| MalwarePatrol (`extra_signatures.malwarepatrol.receipt`) | aus | für kleine Firmen derzeit nicht buchbar (siehe unten); technisch weiter möglich mit Receipt des Kunden |
| InterServer (`extra_signatures.interserver`) | aus | keine Nutzungsbedingungen veröffentlicht |
| LMD (Linux Malware Detect) | nicht angeboten | – |

**Der Kunde ist Lizenznehmer** (ADR 0024): Abos und Keys für URLhaus, SecuriteInfo und MalwarePatrol schließt er selbst ab; sie stehen in seiner `secrets.yaml` (`secret:<name>`). Spille IT stellt nie einen gemeinsamen Key.

**SecuriteInfo (optional, Abo des Kunden):**
- Der Kunde schließt selbst ein Abo auf seine Firma ab. Empfohlen ist der Plan „Or“ (99 € HT/Jahr), weil nur dessen Planbeschreibung ausdrücklich „Usage commercial des signatures“ nennt. „Professionnel“ nur nach schriftlicher Bestätigung durch SecuriteInfo.
- Die Pläne zählen die IP-Adressen, von denen die Signaturen geladen werden. Ein Havora-Server zählt als 1 IP: Nur fangfrisch lädt, die Dienste greifen per Socket auf clamd zu. „Professionnel“ (10 IPs) reicht technisch; offen ist nur die Lizenzfrage (beim Hersteller angefragt).
- Dualstack: Lädt der Server mal per IPv4, mal per IPv6, können es 2 IPs sein. fangfrisch lässt sich nicht einfach auf eine Adressfamilie festlegen; beide Adressen im Kundenkonto eintragen bzw. im Plan einrechnen.
- Der Gratis-Plan „Basic“ ist für Firmen nicht erlaubt.
- Ein gemeinsamer Token mehrerer Kunden ist unzulässig; das Abo ist an die IPs des Servers gebunden.
- Einschalten in der Antwortdatei, Token in `secrets.yaml`:

  ```yaml
  # havora.yaml
  antivirus:
    extra_signatures:
      securiteinfo:
        enabled: true
        customer_id: secret:securiteinfo_id
  # secrets.yaml
  securiteinfo_id: "<Customer-ID/Token aus dem Kundenkonto>"
  ```

  `havora validate` meldet einen Fehler, wenn `enabled: true` ohne `customer_id` steht.

**MalwarePatrol:** Für kleine Firmen gibt es kein buchbares Angebot mehr: Das Endkundenangebot wurde am 30.10.2024 eingestellt, Firmen-Feeds gibt es nur über den Vertrieb. Die Option `extra_signatures.malwarepatrol` bleibt technisch bestehen.

**Spende an Sanesecurity (freiwillig):** Sanesecurity wird in der Freizeit gepflegt und ist für Firmen kostenlos nutzbar. Als angemessene freiwillige Spende empfehlen wir etwa 100 € pro Jahr (Sanesecurity nennt für Firmen mindestens 100 USD): <https://sanesecurity.com/donate/>. Spender bekommen eine nicht öffentliche, schnellere Download-Adresse; sie gehört in `antivirus.extra_signatures.sanesecurity_mirror`.

**Privater Mirror:** Cisco empfiehlt ab mehr als 10 Servern **in einem Netz** einen eigenen Mirror (cvdupdate) und begrenzt Downloads je IP. Kundenserver haben je eine eigene IP; ein zentraler Mirror bei Spille IT ist nicht gebaut. Ob er Signaturen an Kundenserver weitergeben dürfte, ist bei Cisco nicht geregelt (offen). Beim Selfhosting mit mehreren Servern hinter einer IP: `antivirus.freshclam.private_mirror` auf den eigenen Mirror setzen.

## Schnittstelle für andere Module

clamd nur über den Unix-Socket **`/run/havora-antivirus/clamd.sock`** (clamd-Protokoll, z. B. `zINSTREAM`, Antwort `stream: OK` bzw. `stream: <Name> FOUND`), kein TCP. Größte Datei: `limits.max_file_size_mb`.

**Zugriff über Dateirechte, ohne eigene Authentifizierung:** Das Verzeichnis `/run/havora-antivirus` gehört `hv-antivirus:hv-av-scan` mit `0750`; den Socket legt clamd im rootless Container (`UserNS=keep-id`, also als `hv-antivirus`) mit `0666` an. Durch das Verzeichnis kommen nur root, `hv-antivirus` und die Gruppe `hv-av-scan` (legt das Paket an). Ein Modul, das scannen will, nimmt seinen Dienstnutzer in die Gruppe auf (`usermod -aG hv-av-scan hv-mail`; havora-core hat dafür noch keinen Eintrag in `module.yaml`).

- **Auf dem Host:** `clamdscan --config-file=/usr/share/havora-antivirus/clamdscan.conf --stream DATEI` (Paket `clamdscan`); `--stream` bzw. `--fdpass` ist nötig, weil clamd die Dateien des Hosts nicht sieht.
- **Aus einem Container des Moduls:** Socket per Bind-Mount einbinden, z. B. `Volume=/run/havora-antivirus/clamd.sock:/run/clamav/clamd.sock`. Den Pfad löst Podman als Dienstnutzer (mit der Gruppe) auf; im Container gelten die Zusatzgruppen nicht mehr, deshalb ist der Socket selbst `0666`. Der Schutz ist das Verzeichnis.
- Ist `antivirus.enabled: false`, gibt es keinen Socket; das Modul sollte das berücksichtigen.

Von Hand:

```sh
havora-antivirus scan datei.pdf     # 0 sauber, 1 Fund, 2 Fehler
havora-antivirus ping | reload
havora-antivirus status [--json]
```

## Monitoring

`havora status` (`--checkmk`, `--json`, Tabelle) zeigt über `status_checks` (havora-core 0.10.0) zwei Dienste; `havora-antivirus status` gibt dieselben Zeilen aus, `--json` mit Einzelheiten.

- **Havora Virenscanner:** clamd antwortet über den Socket (geladene Version), sonst CRIT. WARN „Kunde hat nicht entschieden (antivirus.enabled setzen)“, solange die Antwort fehlt. OK „abgeschaltet“ bei `enabled: false`.
- **Havora Virensignaturen:** schlechtester Zustand aus
  - Stand der offiziellen Signaturen: Versionen aus den Köpfen von `main`/`daily` (`.cvd`/`.cld`) gegen die von ClamAV veröffentlichte Version (TXT `current.cvd.clamav.net`, Format `ClamAV:main:daily:…:bytecode:…`, abgefragt beim lokalen Resolver unbound, 3 s Zeitlimit):
    - **aktuell** (lokal ≥ veröffentlicht): OK, auch wenn `daily` alt ist (Cisco hat nichts Neueres; ab 48 h mit Hinweis „ClamAV seit X h ohne neue Signaturen“). Erst nach **168 h** Stille WARN, weil dann die Quelle gestört sein kann (Metriken `daily_behind`, `upstream_quiet_hours`).
    - **veraltet** (lokal < veröffentlicht): nach Alter von `daily` **WARN ab 48 h, CRIT ab 96 h** (Metrik `age_hours`). Das deckt einen freshclam ab, der läuft, aber nichts bekommt (Sperre bei Cisco, kein Netz).
    - **unbekannt** (DNS-Abfrage gescheitert oder `upstream_check: false`): wie veraltet, nur das Alter zählt; der Grund steht im Text.
  - Schwellen in `antivirus.signature_age` (`warn_hours`, `crit_hours`, `upstream_quiet_hours`, `upstream_check`, `extra_warn_hours`, `extra_crit_hours`).
  - freshclam-Container gescheitert (`failed`): CRIT.
  - fangfrisch: letzter Lauf mit Fehler oder Timer-Lauf gescheitert: WARN; letzter fehlerfreier Lauf älter als 48 h WARN, 96 h CRIT (Metrik `extra_age_hours`, eigenständig: bewertet den Abruf, nicht das Alter der Dateien); noch nie fehlerfrei und seit 96 h Fehler: CRIT.

Probleme stehen im Text vorne. Zum Prüfen der Schwellen verschiebt `HAVORA_ANTIVIRUS_NOW=<Unix-Zeit>` die Uhr (auch durch `havora status` hindurch). Ein eigener Checkmk-Local-Check entfällt.

## Tests

- `tests/run-in-container.sh`: Lint, Paketbau, lintian, Installationstest, pytest (Templates gegen das Schema, CLI mit nachgebautem clamd, fangfrisch-Konfiguration mit dem echten fangfrisch). Läuft so auch in der CI.
- `tests/render.py <freehold-core> <ausgabe> [antwortdatei]`: rendert mit dem echten havora-core (Schema, Hinweise).
- `tests/vm/run-e2e.sh`: E2E auf dem Proxmox der Sandbox (bashclub OS aus der ISO): apply, freshclam und clamd healthy, EICAR über den Socket (auch per clamdscan als Nutzer in `hv-av-scan`, abgewiesen außerhalb der Gruppe), Dataset ohne Snapshot, zsync-Ausschluss, fangfrisch-Lauf, Status mit künstlich gealterten Signaturen, Hinweis ohne Antwort, Schalter aus (kein Container) und an, Neustart.

## Zielgruppe und bestimmungsgemäße Verwendung

Havora Workspace ist eine Software für Unternehmen, Selbstständige und Organisationen (Unternehmer im Sinne von § 14 BGB). Sie ist dafür bestimmt, von fachkundigem Personal oder einem IT-Dienstleister auf einem eigenen Server installiert und betrieben zu werden, und ausschließlich für berufliche Zwecke gedacht. Ein Angebot an Verbraucher besteht nicht.

Der Quellcode in diesem Repository wird unentgeltlich unter der AGPL-3.0-or-later veröffentlicht, ohne Gewährleistung im Rahmen dieser Lizenz. Wer die Software aus diesem Repository selbst installiert und betreibt, tut das in eigener Verantwortung; Support, Updates und Betrieb sind nur Gegenstand eines gesonderten Vertrags mit Spille IT Solutions oder einem anderen Dienstleister.

Eine Haftung ist ausgeschlossen, soweit dies gesetzlich zulässig ist; die zwingende gesetzliche Haftung, insbesondere nach dem Produkthaftungsgesetz, bleibt unberührt.

### Sicherheitsregeln

Der Betrieb setzt voraus, dass der Betreiber diese Regeln einhält:

- Betrieb nur mit eingerichteter und regelmäßig geprüfter Datensicherung.
- Automatische Updates und Snapshots nicht abschalten.
- Dienste nur bewusst nach außen freigeben.

Einzelheiten stehen im Handbuch für Administratoren unter „Sicherheitskonzept“ (freehold-docs: `handbuch/admin/sicherheitskonzept.md`).

### Sicherheitslücken melden

Vermutete Sicherheitslücken bitte vertraulich an security@havora-it.de melden, nicht als öffentliches Ticket. Ablauf und unterstützte Versionen stehen in [SECURITY.md](SECURITY.md).

### Intended use

Havora Workspace is intended for businesses, self-employed professionals and organisations, for professional use only, installed and operated by qualified staff or an IT service provider. It is not offered to consumers. The source code is published free of charge under AGPL-3.0-or-later without warranty as set out in that licence; self-installation from this repository is at your own responsibility. Liability is excluded to the extent permitted by law; mandatory statutory liability, in particular under product liability law, remains unaffected.

Security rules for operators: run the server only with a configured and regularly tested backup; do not disable automatic updates and snapshots; expose services to the internet only deliberately. Details: administrator handbook, “Security concept” (freehold-docs: `handbuch/admin/sicherheitskonzept.md`).

Please report suspected vulnerabilities privately to security@havora-it.de, not as a public issue; see [SECURITY.md](SECURITY.md).

## Lizenz

AGPL-3.0-or-later. ClamAV ist eine eingetragene Marke von Cisco Systems und wird hier nur beschreibend genannt.
