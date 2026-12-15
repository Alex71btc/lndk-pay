# BOLT12 Pay v0.4.5 – Release-Audit

## WP5b.1 · Abhängigkeiten und BOLT11-Kompatibilität

### Befund und Korrektur

Eine synthetische High-S-Rechnung ohne explizites `n`-Tag ließ sich mit `bolt11` 2.2.0 erfolgreich dekodieren und ihr Empfängerschlüssel rekonstruieren. Der anschließende Aufruf von `Signature.verify` scheiterte mit `ValueError: Invalid signature`. Die neue Implementierung nutzt die ECDSA-Verifikation von `coincurve` und `libsecp256k1`, die für diesen Prüfschritt Low-S erwartet. BOLT11 verlangt Low-S bei explizitem `n`-Tag und erlaubt beide Formen bei erfolgreicher Public-Key-Recovery. [BOLT11-Spezifikation](https://github.com/lightning/bolts/blob/master/11-payment-encoding.md)

Der Zusatzcheck in LNURL-Pay und die beiden Zusatzchecks für integrierte Zap-Belege und Zap-Benachrichtigungen verwenden jetzt dieselbe Funktion. Die Signaturkopie für die ECDSA-Verifikation erhält bei High-S einen normalisierten S-Wert und die entsprechend angepasste Recovery-Parität. Der Decoder prüft ein explizites `n`-Tag direkt und verwirft dessen High-S-Signatur. LNURL prüft diese Regel anhand des ursprünglichen Tags zusätzlich. Für die Recovery, die Zahlungsübergabe und den originalen `bolt11`-Tag im Zap-Beleg wird die empfangene Rechnung verwendet.

Die übrigen produktiven Dekodierpfade wurden für LND- und Phoenixd-Zahlungen, Zahlungsvorschau, Wallet-/BIP21-Vorschau, lokale Rechnungszuordnung, Phoenixd-LNURL-Withdraw sowie NWC-Zahlung, Rechnungserstellung, Lookup und History überprüft. Diese Pfade verwenden die Verifikation beziehungsweise Recovery des Decoders. Die zusätzliche Standard-ECDSA-Prüfung betraf ausschließlich die drei genannten Stellen.

### Abhängigkeiten und Verifikation

| Paket | Geprüfte Version |
| --- | --- |
| `bolt11` | 2.2.0 |
| `coincurve` | 21.0.0 |
| `pip` | 26.3.1 |
| `bitstring` | 4.4.0 |

Ein frischer Resolver installierte `bitstring` 5.0.0 und `bolt11` scheiterte beim Import von `ConstBitStream`. Der zusätzliche Pin auf 4.4.0 hält die erforderliche API verfügbar. Die neue Paketauflösung enthält weder `ecdsa` noch das Python-Paket `secp256k1`. Das App-Dockerfile aktualisiert `pip` vor der Installation der App-Abhängigkeiten. [bitstring-Migrationsleitfaden](https://bitstring.readthedocs.io/en/stable/upgrading_to_version_5.html)

- 298 gezielte Python-Tests unter Python 3.12 auf x86-64 bestanden. Abgedeckt sind LNURL, BOLT11-Verifikation, NWC, Zap-Belege und -Benachrichtigungen, Wallet-Anbindung und Signaturtests. Die High-S-Gegenproben prüfen erfolgreichen Recovery-Payee, Ablehnung bei explizitem Payee und die unveränderte Rechnung bei der Übergabe an LND und Phoenixd. Der NWC-Walletbindungstest deklariert in seiner Fixture ein positives Tagesbudget, damit er die vorgesehene Zahlungsroute erreicht.
- `pip check` meldete keine Abhängigkeitskonflikte. `pip-audit` 2.10.1 meldete am 15. Dezember 2026 für alle 54 installierten Distributionen der isolierten Testumgebung einschließlich transitiver Abhängigkeiten und `pip` keine bekannten Schwachstellen. Die Liste wurde mit `pip freeze --all` erfasst. Der Scanner lief in einer eigenen Umgebung.
- WP5a bleibt der Nachweis für Go. Der Binärscan mit Go 1.26.12 meldete keine Schwachstellen. Für den Go-Quellscan bleibt das dokumentierte Werkzeugkompatibilitätsproblem offen.

### Übergabe an WP5c

Die Python-Kombination ist funktional abgenommen. WP5c übernimmt die Builds und Paketprüfung auf den Zielarchitekturen. Für WP5b.1 liegen die Python-Ergebnisse aus einer isolierten x86-64-Umgebung vor. AMP und externe Nostr-Signer sind für v0.4.6 vorgesehen.

## WP5c · Multiarch-Packaging

Stand vom 15. Dezember 2026. Der App-Worktree basiert auf `15bd72078addb370eea17975ba3f6b2e708bb959` und enthält die lokalen v0.4.5-Änderungen. `app/VERSION` steht auf `0.4.5`. Build und Paketprüfung sind bis zum Host-Lauf vorbereitet. Die Binär- und Laufzeitprüfungen außerhalb von Docker sind unten erfasst.

Der reguläre App-Build kompiliert Khatru mit Go 1.26.12 auf `BUILDPLATFORM` für das jeweilige `TARGETOS` und `TARGETARCH`. Er verwendet `GOTOOLCHAIN=local`, `-mod=readonly`, `-trimpath`, `-buildvcs=false` und `CGO_ENABLED=0`. `go.mod` und `go.sum` bleiben unverändert. Die Laufzeitstufe installiert `/usr/local/bin/bolt12-pay-nwc-relay` und übernimmt LNDK und LNDK-CLI weiterhin aus dem bestehenden Image. Die WP5b.1-Pins bleiben wirksam.

### Build-Eingaben und Nachweise

Die folgenden Registry-Digests wurden vor dem Build geprüft. Python behält den bisherigen beweglichen Basis-Tag. Der Host-Lauf erfasst die tatsächlich aufgelösten Build-Eingaben und lokalen Image-IDs.

| Eingabe | Index-Digest | AMD64-Manifest | ARM64-Manifest |
| --- | --- | --- | --- |
| `golang:1.26.12-bookworm`, im Build gepinnt | `sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff` | `sha256:e3f6547f673c938b5f12db74f18a76c619f4c424cdd2939a56fd8b49d18e169c` | `sha256:5387a3bc5630d4bfa468eb4e2015f731f1926bf64f6031a65283e4ca82551d84` |
| `python:3.12-slim`, beobachtet | `sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` | `sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217` | `sha256:d85015f061f0c189e6cc615135bf107d344b9eedcfaaf9d13c45aca0377c6a35` |
| `alex71btc/lndk:bolt12-pay-0.4.3-multiarch`, unveränderter Pin | `sha256:d6d032f646ed3296017b1456dba121017fbff61168c64e4ced2d894c1ed463aa` | `sha256:79e30a9a1d75f888541c0e0d74a7e230a1a710f39bd7f931e627a618a5369ce4` | `sha256:f88fa414de3a79077939958861aeae17c3af62efa485e48fe3f190c925248edf` |

| Prüfung | AMD64 | ARM64 |
| --- | --- | --- |
| Relay aus lokalen Quellen mit den Dockerfile-Buildflags kompiliert, Build-Informationen und statisches ELF geprüft | Bestanden | Bestanden |
| `govulncheck` 1.11.0 im Binärmodus gegen den lokalen Relay-Build | Keine bekannten Schwachstellen | Keine bekannten Schwachstellen |
| Go-Relay-Modultests und 33 gezielte Python-Tests für Relay-Lifecycle und Relay Manager | Bestanden | Lauf auf Zielarchitektur offen |
| Ersteinrichtung, Admin-Login, Relay aus → an → Neustart und Abgrenzung beider Listener | Native App im isolierten temporären Verzeichnis bestanden | Offen |
| App-Image-ID, Build-Metadaten, Python-Imports, LNDK/LNDK-CLI, Containerstart und eingebauter Relay | Docker-Zugriff blockiert | Docker-Zugriff blockiert |

SHA-256 der lokalen Relay-Dateien (keine Image-Digests): AMD64 `383f455abae1c7d7f7226e094522aab576235331849ef4cf998c7340a50bc006` und ARM64 `d123b417f1edd435762db81cd6a6ea0cdea293cfaf4d4a6213c8de580e4392b3`. Beide Docker-Sockets verweigerten den Zugriff. Ein eigener temporärer Rootless-Daemon scheiterte beim UID/GID-Mapping. Die laufenden Instanzen und ihre Datenvolumes wurden nicht verwendet.

### Host-Lauf für beide App-Images

Auf dem Host mit einem Docker-Kontext mit Zugriff auf BuildKit und Unterstützung beider Zielarchitekturen ausführen. Docker Desktop bietet in der üblichen Konfiguration ARM64-Emulation auf AMD64. Das Skript importiert beide Images separat in den lokalen Image-Store und verwendet je Architektur einen kurzlebigen Container mit `--network none`, temporärem `/data` und ohne Host-Freigaben. Es kopiert den Relay aus genau diesem Container für Build-Info und `govulncheck`. Build-Metadaten, Image-IDs, Hashes und Prüfausgaben landen in einem neuen Verzeichnis unter `~/Downloads/`.

```bash
cd ~/lndk-pay/.worktrees/wp2b-khatru
bash scripts/wp5c-local-candidates.sh
```

### Docker, Umbrel und StartOS

- **Docker:** Das App-Image enthält den Relay bei beiden Architekturen. Standardmäßig ist er deaktiviert. Aktivierung verwendet den internen Listener auf `127.0.0.1:18475` und einen getrennten Client-Listener, standardmäßig `127.0.0.1:18476`. Für externe Clients ausschließlich den Client-Listener über eine explizit konfigurierte private Bind-Adresse und einen separaten TLS-Proxy anbinden. WebSocket-Upgrades und Relay-Pfade müssen erhalten bleiben. Das lokale WP4.2c-Beispiel zeigt die getrennten Origins für Web und Relay. [Cloudflared-Beispiel](../deploy/wp42c-cloudflared.yml.example)
- **Umbrel:** Die beiden geprüften v0.4.4-Paketstände referenzieren dasselbe App-Image (`sha256:d656b9eebda62d032a74f115181ea8d45cab8ae786010e9468c87fe53e8067f5`) und leiten ihren App-Proxy ausschließlich auf Web-Port `8081`. Für 0.4.5 dieselbe getestete App-Manifestliste in beiden Store-Varianten verwenden. Die jeweiligen Proxy-Allowlisten und LND-Umgebungsvariablen beibehalten. Für öffentliches Relay-WSS bei Bedarf eine separate Proxy-Anbindung des Client-Ports erproben, ohne Relay-Pfade in die HTTP-Admin-Allowlist zu übernehmen.
- **StartOS:** Der geprüfte v0.4.4:0-Paketstand `4ccf239` und der lokale SDK-5-Kandidat `0b18767` mit Version `0.4.4:1` referenzieren dieselbe v0.4.4-App per `upstream/`-Gitlink. Beide verwenden eine eigene Paket-Dockerfile mit `COPY upstream/app/...`; ein neuer Gitlink allein übernimmt daher den Relay-Build nicht. Beim Paketwechsel die `relay-build`-Stufe aus `app/Dockerfile` übernehmen, beide Quell-`COPY`-Pfade auf `upstream/app/relay/` richten und im finalen Image dieselbe `COPY --from=relay-build`-Zeile verwenden. `requirements.txt` kommt bereits aus dem Gitlink. Die Paket-Dockerfile muss zusätzlich `pip==26.3.1` vor der Installation übernehmen. Den vorhandenen StartOS-Startpfad, Zugriff auf das LND-Zertifikat sowie Daten- und Berechtigungsgrenzen beibehalten. Das bestehende SDK-Webinterface in `startos/interfaces.ts` bleibt auf `8081`. Eine öffentliche Relay-Anbindung benötigt einen separaten, optionalen WebSocket-fähigen Service oder TLS-Proxy zum gesicherten Client-Listener. Vor einer Freigabe müssen Bind-Adresse, Interface-Export und Upgrade-Pfade auf StartOS geprüft werden. Der interne Relay-Port bleibt ausschließlich im App-Namespace.

### Übergabe an WP5d

1. Host-Skript für beide Architekturen abschließen. Image-IDs, aufgelöste Basismanifeste sowie die Build-Informationen und Scans der aus den Images extrahierten Relays festhalten.
2. Beide finalen App-Images auf OS- und Paket-Schwachstellen scannen, inklusive transitiver Python-Abhängigkeiten, nativer Bibliotheken, LNDK und LNDK-CLI. Ergebnisse an die exakten Image-IDs binden. Den Befund zum inkompatiblen Go-Quellscanner getrennt dokumentieren.
3. Beide StartOS-Zielpakete aus dem vorgesehenen Gitlink bauen und den Relay in den erzeugten Images prüfen. Auf Docker, Umbrel und StartOS lokale Relay-Aktivierung und isolierten Neustart bestätigen. Für aktiviertes WSS WebSocket-Upgrades, NIP-42 und Zugriffstrennung für NWC, Zap-Belege und verschlüsselte Benachrichtigungen prüfen. Den internen Port und Admin-API von externen Clients aus auf Unerreichbarkeit prüfen. Upgrade und Persistenz aus v0.4.4 sowie LND-Transportpfade auf den unterstützten Plattformen prüfen.

## WP5d · Finale Sicherheits- und Release-Abnahme

### Kandidaten und Quellstand

Die abgeschlossene WP5c-Host-Abnahme liegt unter `~/Downloads/bolt12-pay-wp5c.o4gSDq/`. `checks.log`, `build-*.json`, `source-status.txt` und die extrahierten Relays stimmen in Version, Architektur und Build-Eingaben überein. Das protokollierte Basis-HEAD ist `15bd72078addb370eea17975ba3f6b2e708bb959`, und der beim Start von WP5d erfasste Dirty-Status stimmt byteweise mit `source-status.txt` überein. Der Hash der Statusliste lautet `f247063a371e73a04dcc4453553e3bed8b531c5c724137eb8b23943344e8612c`. Die Statusliste dokumentiert Dateinamen und Änderungszustände. Eine vollständige Inhaltsattestierung aller uncommitteten Dateien liefert sie nicht.

| Lokaler Kandidat | Image-ID laut Build und Docker-Host |
| --- | --- |
| `bolt12-pay:0.4.5-wp5c-amd64-o4gsdq` | `sha256:3b761e09679b5eae3f1b225cf8eb8fe8c0ef8cab47cec6a28ca80f790a6105b0` |
| `bolt12-pay:0.4.5-wp5c-arm64-o4gsdq` | `sha256:e05c2137a03445e7082e220a25ef6869d557fe0b7efb822ed39f733bea71f567` |

Beide Host-Images bestanden den Offline-Start mit frischem `/data`, Passwortsetzung und Anmeldung, Auth- und Listener-Abgrenzung, Relay-Aktivierung und Neustart, Python-Imports, `pip check` und die Hilfsaufrufe der beiden LNDK-Binaries. Beide aus den Images extrahierten Relays entsprechen den oben erfassten SHA-256-Werten und meldeten im binären `govulncheck` keine bekannten Schwachstellen. Der Go-Quellscan bleibt wegen des dokumentierten Werkzeugproblems offen.

Die WP5d-Regression hat statische JavaScript-URLs mit dem Versionsparameter `0.4.3` gefunden. Die vier HTML-Dateien verwenden jetzt `0.4.5`, damit Browser beim Upgrade die passenden PWA-, Übersetzungs- und CSRF-Skripte anfordern. Die bestehenden Images können für die technische Abnahme und den ursprünglichen Scan wiederverwendet werden. Für die spätere Veröffentlichung muss diese Änderung in beiden Architekturen enthalten sein. Die aktualisierten Artefakte brauchen eigene Image-IDs und erneute Prüfnachweise.

### Sicherheit und Abhängigkeiten

| Bereich | Geprüfte Sicherheitsgrenze |
| --- | --- |
| Setup, Cloudflare und Identity | Authentifizierung und CSRF für Verwaltungsaktionen, explizite Passwort-Ersteinrichtung, Optimistic Locking bei Setup-Änderungen und keine Rückgabe gespeicherter Geheimnisse. Die Tests prüfen auch die frühere Token-Antwortform gegen die aktuelle UI. |
| NWC und Budgets | Kopplungsidentität, Wallet-Bindung und Berechtigungen bei Zahlungen und History. Atomare Reservierungen zählen offene Ausgaben mit. Periodische Nullbudgets sperren neue Ausgaben. Verschlüsselte Kopplungsschlüssel bleiben lesbar, solange der zugehörige lokale Master-Key vorhanden ist. |
| Relay, Zap-Belege und Mitteilungen | Paarbezogene NWC-Freigaben und Widerruf, interner Listener getrennt vom Client-Listener, lesender Receipt-Pfad, NIP-42 und Empfängertrennung für verschlüsselte Benachrichtigungen sowie Verbindungs- und Speichergrenzen. Die externe Zustellung bleibt einer getrennten Integration vorbehalten. |
| Zahlungsintegrität | LNURL-Prüfung von Signatur, Netzwerk, Betrag und Metadatenbindung sowie DNSSEC-Prüfung für BIP353. Die WP5b.1-Korrektur normalisiert nur die interne Signaturkopie. |

Die Host-Prüfung erfasste in beiden Images `libc6` `2.41-12+deb13u6`, `libunbound8` `1.26.2-0+deb13u1`, `dns-root-data` `2025080400~deb13u1` und die WP5b.1-Pins. Aus den erfolgreichen `pip install`-Ausgaben beider Builds ließen sich dieselben 54 tatsächlich installierten Python-Distributionen mit Versionen einschließlich `pip` ableiten. `pip-audit` 2.10.1 meldete für diese 54 Distributionen am 15. Dezember 2026 keine bekannten Schwachstellen und keine übersprungenen Pakete. Die Prüfung deckt die im Build-Log erfasste Installation ab. In dieser Sitzung verweigert Docker Desktop den Zugriff auf den Socket und Docker Scout fordert eine Anmeldung. Deshalb bleiben der direkte Vergleich mit `pip freeze --all` aus beiden Images und der vollständige Docker-Scout-Scan einschließlich der Betriebssystem- und nativen Pakete offen.

```bash
cd ~/lndk-pay/.worktrees/wp2b-khatru
bash scripts/wp5d-scan-candidates.sh
```

Der Host-Lauf verifiziert beide Image-IDs und scannt lokal mit Docker Scout. Für `pip-audit` erfasst er die tatsächliche, vollständige Paketliste aus jedem unveränderten Image in einem netzlosen Container. Ergebnisse und Exit-Codes landen unter `~/Downloads/bolt12-pay-wp5d.*`. Vor Freigabe OS-, native und transitive Befunde einzeln abgleichen. Für jedes relevante Advisory Paket, betroffene Architektur und Version, Debian-Backport oder Herstellerstatus, Erreichbarkeit im App-Pfad sowie Fix oder begründete Ausnahme festhalten. Eine Scanner-Anmeldung oder ein Scannerfehler ist kein CVE-Befund.

### Regression und Rückfall

- Die vollständige Python-Suite bestand mit 1.366/1.366 Tests. Dazu gehören die vier nativen DNSSEC-Tests mit `libunbound` aus einem temporär entpackten Ubuntu-Paket. Die Root-/PWA-Suite bestand nach der Korrektur der Versionsparameter mit 11/11 Tests. Der UI-Text- und Katalogcheck berücksichtigt Deutsch, Englisch, Spanisch, Französisch und Polnisch. Die Erkennung verschachtelter Übersetzungsbereiche im statischen Prüfer folgt jetzt `data-i18n-scope` wie die UI.
- Go-Modultests, Race Detector und `go vet` mit Go 1.26.12 bestanden. Die fälschlichen Auth-Fehler der ersten Python-Vollregression kamen aus einem Test, dessen überlappende parallele Mock-Kontexte die Auth-Funktion nach Testende ersetzt ließen. Der Test setzt seine Mocks jetzt einmal um beide Tasks. Die Authentifizierungslogik der App wurde dabei nicht geändert. Weitere ältere UI-Assertions wurden auf die heutigen Selektoren und den tatsächlichen Cloudflare-Hydratisierungspfad ausgerichtet.
- Synthetischer Upgrade-Lauf mit dem v0.4.4-Quellstand als Datenwriter und dem v0.4.5-Quellstand in einer isolierten Python-Umgebung. Erhalten blieben Argon2-Passwort, Lightning-Adresse, NIP-05/Zap-Identität, beide NWC-Kopplungen samt URI und Rechten, die offene Budgetreservierung und ein SQLite-Historieneintrag samt Wallet-Bindung. Periodisches Nullbudget und Überschreitung des Restbudgets blockierten im Upgrade. Die Verschlüsselung der Kopplungsschlüssel behielt die URIs beim zweiten Start bei. `PRAGMA integrity_check` war erfolgreich.
- Der Rückfall auf v0.4.4 mit einer Kopie des vollständigen Vorab-Snapshots bestand. Diese Prüfung verspricht kein In-place-Downgrade. Ein v0.4.4-Start gegen von v0.4.5 veränderte Daten ist kein Rückfallverfahren. In der Praxis konsistent `config.json`, den gesamten Konfigurationsordner einschließlich Schlüsseln und SQLite zusammen sichern und zusammen wiederherstellen. Vor Rückfall auf eine Version ohne WP4b.1-Korrektur die betroffenen NWC-Zahlrechte deaktivieren oder eine geprüfte korrigierte Version verwenden. Nach einem Test auf einer Kopie kann die Kopie verworfen werden.

### Reversible Browserabnahme

Für die erste Abnahme den vorhandenen AMD64-Kandidaten per Image-ID starten. Der Befehl erzeugt einen separaten Container mit flüchtigem `/data`, einer zufälligen Loopback-Portfreigabe und ohne Live-Mounts oder Wallet-Zugangsdaten. Für ARM64 dieselbe Prüfung mit der zweiten Image-ID und `--platform linux/arm64` wiederholen. Die Prüfung kontrolliert den WP5c-Kandidaten. Die PWA-Versionsparameter müssen anschließend am korrigierten Artefakt erneut geprüft werden.

```bash
candidate=$(docker run --detach --rm --pull never --platform linux/amd64 \
  --publish 127.0.0.1::8081 --tmpfs /data \
  sha256:3b761e09679b5eae3f1b225cf8eb8fe8c0ef8cab47cec6a28ca80f790a6105b0)
docker port "$candidate" 8081/tcp
```

1. Über den angezeigten Loopback-Port Passwort einrichten, anmelden, abmelden und erneut anmelden. Die private Verwaltungsoberfläche muss im abgemeldeten Browser gesperrt bleiben.
2. Setup speichern und erneut öffnen. Die fünf Sprachfassungen stichprobenartig auf Navigation, Setup, Relay-Status und PWA-Installation prüfen. Relay aktivieren und neu starten. Für den frischen Browserlauf keine produktiven DNS-Einträge oder Wallet-Zugangsdaten eintragen.
3. Für Zahlungen und externes WSS eine eigene isolierte Testwallet und einen Test-Relay-Origin verwenden. Mit einem vorhandenen externen NWC-Client eine erlaubte Zahlung und einen durch das Budget blockierten Versuch prüfen. Nach Widerruf muss die Kopplung gesperrt sein. NIP-05, Zap-Receipt und verschlüsselte Benachrichtigungen anhand einer Testidentität prüfen. Den internen Relay-Port nicht freigeben. Die LND-Transportprüfungen für v0.20.x und v0.21.x und die Plattformabnahmen auf Umbrel und StartOS bleiben separat offen.
4. Den flüchtigen Testcontainer mit `docker stop "$candidate"` entfernen. Bei einem separaten Upgrade-Test mit persistenten synthetischen Daten den Vorab-Snapshot für den Rückfall verwenden.

### StartOS und Freigabe

Für das StartOS-Paket den `upstream/`-Gitlink an den tatsächlich abgenommenen App-Commit binden. Die eigene Paket-Dockerfile muss die oben dokumentierte gepinnte Go-Buildstufe mit `upstream/app/relay/` als Quelle, `pip==26.3.1` und die Installation nach `/usr/local/bin/bolt12-pay-nwc-relay` übernehmen. Für `0.4.5:0` sind beide `.s9pk`-Architekturen und ein Upgrade-Test mit separater Relay-Schnittstelle erforderlich. Die bestehende Web-Schnittstelle und die Betriebssystem-Zugriffsgrenzen bleiben erhalten. Umbrel Community und offizieller Store verwenden später dieselbe abgenommene v0.4.5-Manifestliste mit ihren jeweiligen Proxy-Regeln. AMP und externe Nostr-Signer bleiben für v0.4.6 vorgesehen.

**Freigabeempfehlung: Veröffentlichung zurückstellen.** Beide endgültigen App-Artefakte müssen die korrigierten Frontend-Versionen enthalten. Ausstehend sind der vollständige Image-Scan beider Architekturen, die Befundbewertung, die praktische Abnahme sowie die Plattformprüfungen. Kein Commit, Push, Tag oder Release wurde ausgeführt.

## WP5d.1 · Container-Härtung

Der nachfolgende WP5d-Host-Lauf mit korrigiertem Frontend ist unter `~/Downloads/bolt12-pay-wp5c.VhrbiY/` und `~/Downloads/bolt12-pay-wp5d.aBxL4s/` dokumentiert. AMD64 `sha256:3826ad4f31eb00202896aa9ffb2c45964c586df3a5e5a8635c8296054541a1ee` und ARM64 `sha256:69ed4006bd5eb3d8390db0eb5d47d6faf6828668465e8d882c2fea7e6bd7ac18` bestanden Start und Relay-Smoke. `pip-audit` erfasste je 54 Distributionen ohne Befund. Docker Scout meldete je 132 Befunde, darunter drei High und keine Critical. Die vollständige Ausgabe liegt in `~/Downloads/bolt12-pay-scout-details.txt`. Diese IDs bezeichnen den Stand vor der Container-Härtung.

| Befund | Bewertung und Korrektur |
| --- | --- |
| `libunbound8` `1.26.2-0+deb13u1` | Prioritär, weil die App Unbound zur BIP353-DNSSEC-Validierung verwendet. Die Laufzeitbasis ist jetzt explizit Debian 13 (`python:3.12-slim-trixie`). APT lädt die Sicherheitsupdates. `dpkg --compare-versions` verlangt `1.26.3-0+deb13u1` oder neuer und bricht den Build bei einer älteren Version ab. Das bestehende glibc-Minimum bleibt wirksam. [Debian DSA-6707-1](https://security-tracker.debian.org/tracker/DSA-6707-1) |
| `setuptools` `70.3.0` | Die 54 mit `pip freeze` erfassten Distributionen enthielten kein installiertes Setuptools. Die untersuchte `pip==26.3.1`-Distribution enthält jedoch tatsächlichen Code unter `pip/_vendor/pkg_resources/` und listet ihn als Setuptools 70.3.0 in `vendor.txt` und im CycloneDX-BOM. Ein separates Setuptools-Upgrade würde diese Kopie nicht ersetzen. Der Build behält pip 26.3.1 für Installation und `pip check`, entfernt danach pip einschließlich des vendorten Codes, gegebenenfalls eigenständiges Setuptools/Wheel und die `ensurepip`-Bootstrap-Wheels. Die Anwendung benötigt diese Installer zur Laufzeit nicht. |
| Perl und reine Build-Werkzeuge | Die geprüften Python-Versionen sind für beide Architekturen als Wheels verfügbar. Der Build installiert nur Wheels und benötigt weder Compiler, Binutils, Make, Autotools, `pkg-config` noch `libsecp256k1-dev`. Das vollständige Debian-Paket `perl` und sein Modulbundle entfallen mit diesen Abhängigkeiten. Das essentielle `perl-base` bleibt erhalten. Der Smoke-Test prüft die Abwesenheit des von CVE-2026-148636 betroffenen `CPAN::Meta::YAML`-Moduls, da Scout Debian-Befunde auch auf Ebene des gemeinsamen Quellpakets `perl` melden kann. [Debian-Tracker](https://security-tracker.debian.org/tracker/CVE-2026-148636) · [Perl-Basispaket](https://packages.debian.org/trixie/perl-base) |
| CVE-2026-97050 | Für das Relay nicht zutreffend. GO-2026-7038 nennt für `encoding/json` und `encoding/json/v2` ausschließlich Go-Versionen ab `1.27.0-0` und vor `1.27.5`. Die Build-Information weist Go `1.26.12` aus. Die weitere Scout-Versionsspanne aus dem Host-Bericht ist für diesen Befund nicht maßgeblich. Go-Image, Khatru-Quellen, Go-Module und der modifizierte LNDK-Digest bleiben unverändert. Der offene Go-Quellscan bleibt ein separater Werkzeugpunkt. [Offizielles Go-Advisory](https://pkg.go.dev/vuln/GO-2026-7038) |
| Andere Debian-Befunde | Für `tar` CVE-2025-45582 wurde im App-Backend und Entrypoint kein Upload- oder Entpackpfad für fremde TAR-Archive gefunden. `tar` als Debian-Basiswerkzeug bleibt erhalten. Die übrigen Befunde des alten Scans, darunter glibc, SQLite und OpenSSL, müssen nach dem Rebuild gegen die tatsächlich verbleibenden Debian-Binärpakete und die betroffenen Laufzeitpfade abgeglichen werden. Ein Scout-Exitcode `2` bedeutet gemeldete Befunde und dokumentiert für sich keine Ausnutzbarkeit. [Debian-Tracker zu GNU tar](https://security-tracker.debian.org/tracker/CVE-2025-45582) |

### Gezielte Abnahme und Host-Lauf

- 54 Wheels je Architektur für die zuvor gescannten Versionen einschließlich Build-pip verfügbar. Die isolierte AMD64-Installation mit anschließender Entfernung von pip enthält dieselben 53 Anwendungsdistributionen. `pip check` vor der Entfernung und die Imports danach waren erfolgreich. Der isolierte App-Start einschließlich Passwortsetzung, Anmeldung, Relay-Aktivierung und -Neustart bestand ohne pip im Python-Environment.
- Die Debian-Security-Pakete `libunbound8` `1.26.3-0+deb13u1` wurden für AMD64 und ARM64 geladen und die Paketmetadaten geprüft. 22 DNSSEC-Tests bestanden lokal mit dem AMD64-Paket und dem ebenfalls temporär entpackten Debian-OpenSSL. ARM64-Runtime und endgültige Image-Scans stehen aus. Der Docker-Desktop-Socket verweigert dieser Sitzung weiterhin den Zugriff. Die vollständige Anwendungsregression aus WP5d wurde für diese Packaging-Änderung nicht wiederholt.

```bash
cd ~/lndk-pay/.worktrees/wp2b-khatru
bash scripts/wp5d1-hardened-images.sh
```

Der Host-Lauf aktualisiert die Runtime-Stufe ohne ihren Build-Cache, nutzt den Cache der unveränderten Relay-Buildstufe weiter und erstellt beide Images nur lokal. Er prüft die Paket-Untergrenze, fehlende Build-Werkzeuge, native Importe und Resolver-Initialisierung, die LNDK-Hilfsaufrufe und den isolierten App-/Relay-Start. Danach scannt er beide gespeicherten Image-IDs mit Docker Scout und inventarisiert die Runtime-Python-Pakete per `importlib.metadata` für `pip-audit`. `govulncheck` prüft die aus den Images extrahierten Relays. Nachweise liegen unter `~/Downloads/bolt12-pay-wp5d1.*`. Freigabe erst nach Sichtung der neuen, vollständigen Ergebnisse für beide IDs.

### Übernahme in StartOS

Im Paket-Dockerfile die Debian-13-Basis explizit wählen und die Untergrenzen für `libunbound8` und glibc übernehmen. Die App aus `upstream/app/` mit Wheels installieren. `pip==26.3.1` dient dem Build und wird samt Bootstrap-Wheels nach `pip check` entfernt. Eine vorhandene separate `pip uninstall setuptools wheel`-Stufe mit dieser Bereinigung zusammenführen. `build-essential`, `automake`, `pkg-config`, `libtool`, `libffi-dev` und `libgmp-dev` aus der finalen Stufe weglassen, sobald der Wheel-Build für beide `.s9pk`-Architekturen bestätigt ist. Das essentielle `perl-base` und die StartOS-spezifischen Skripte und Laufzeitwerkzeuge beibehalten. Die gepinnte Relay-Buildstufe, den LNDK-Pin und den StartOS-DNS-over-TLS-Resolver-Smoke gemäß WP5c/WP5d übernehmen. Die Paket-Dockerfile wurde hier nur dokumentiert.

## WP5d.1 final residual-risk disposition

- Final local AMD64 and ARM64 images were built and subjected to targeted
  packaging, DNSSEC, Python import and container startup checks.
- Debian libunbound8 minimum version 1.26.3-0+deb13u1 is enforced at build time.
- Runtime pip, setuptools and wheel were removed. Both Python audits reported
  no known vulnerabilities across 53 distributions.
- Unnecessary build dependencies were removed from the runtime Dockerfile.
- Docker Scout 1.28.0 reported the same 37 findings on each architecture:
  0 critical, 1 high, 1 medium, 27 low and 8 unspecified.
- The high-severity Perl finding CVE-2026-148636 remains open. The installed
  package is perl-base 5.40.1-6+deb13u1, marked Essential: yes by Debian.
  Forced removal was rejected to preserve base-image integrity.
- The medium-severity tar finding CVE-2025-45582 has no fixed Debian
  version reported by Docker Scout. It remains a documented finding.
- Remaining low and unspecified Debian findings are retained as known
  scanner findings; their presence does not imply confirmed exploitability.
- CVE-2026-97050 is reported by Scout for Go stdlib 1.26.12.
  WP5d.1 records it as not applicable according to GO-2026-7038;
  the official advisory assessment remains the authoritative basis.
- Go 1.26.12, Khatru source and the modified LNDK image remain unchanged.
- No further packaging changes or full application regression are planned
  without a concrete new reason.
- Maintainer approved completion of WP5d.1 and progression to release
  preparation. Public release actions remain subject to release checkpoints.
