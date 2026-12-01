# Phoenixd: verbleibende Praxistests

Historischer Entwicklungs- und Prüfbericht. Den aktuellen Stand seit v0.3.32,
die bestätigte manuelle Abnahme und offene Release-Punkte enthält der
[abschließende Audit](release-audit-v0.4.0.md). Frühere offene Prüfpunkte unten
beziehen sich auf ihren jeweils angegebenen Entwicklungsstand.

Ursprünglicher Teststand: 18.11.2026 · Zwischen-Commit `0aa88cc` · damalige
Zielversion 0.3.26. Zusätzliche Nutzerabnahme für Release 0.3.30 am 23.11.2026
ist unten separat dokumentiert.

Erledigte Punkte abhaken. Bei Fehlern Testnummer, gewähltes Backend, Uhrzeit,
Betrag und sichtbare Fehlermeldung festhalten. NWC-Verbindungsstrings und
private Schlüssel nicht in das Testprotokoll kopieren.

## Nachprüfung des veröffentlichten Release 0.3.30 am 23.11.2026

- [x] Umbrel: Nutzer meldet den Merge des offiziellen Store-PRs; Screenshot
  zeigt Version 0.3.30. Das Standardpasswort ist in den App-Einstellungen
  sichtbar; bei der bestehenden Installation funktioniert das bisher gespeicherte
  App-Passwort weiterhin.
- [x] Umbrel: Phoenixd-Zahlungsweg laut Nutzer erfolgreich. Der Screenshot
  zeigt einen Empfang von **21 Sats** mit Kennzeichnung **BOLT12 Offer · Phoenixd**
  und Empfangstoast.
- [x] StartOS: Screenshot zeigt **0.3.30:0** in der **Community Beta Registry**.
  Die Veröffentlichung im regulären Community Marketplace ist damit noch
  nicht bestätigt.

Diese Release-Nachprüfung belegt keine On-Chain-Abwicklung über Phoenixd.
Sie betrifft ausschließlich den veröffentlichten Stand **0.3.30** auf Umbrel;
die neue Wallet-/On-Chain-Entwicklung wird separat in der Entwicklungsinstanz
getestet und wurde damit nicht auf Umbrel abgenommen.
Der direkte API-Abgleich, die inzwischen live geprüften Swap-in-Einzahlungen
einschließlich Splice-Abschlussanzeige und Browsermeldung sowie die noch offenen
Splice-out-Tests sind in [wallet-onchain.md](wallet-onchain.md) dokumentiert.

## Explorer-Einstellung vor dem nächsten On-Chain-Test (24.11.2026)

- [ ] Entwicklungsinstanz neu bauen; unter Wallet → Details sollte der bisherige
  private Explorer erhalten sein. Die beiden Aktivierungsschaltflächen unter
  Phoenixd-Einzahlungen sind entfernt.
- [ ] Explorer speichern: Quelle unter Phoenixd-Einzahlungen passt automatisch;
  kein zusätzlicher Übernahmeklick. Ein leer gespeichertes URL-Feld wählt den
  Netzwerkstandard.
- [ ] „Explorer automatisch abfragen“ ausschalten: Einzahlungsüberwachung und
  automatische Gebührenvorschläge bleiben auch nach Backendwechsel oder Öffnen
  in einem anderen Browser aus. Manuelle Gebührenraten bleiben möglich.
- [ ] Schalter wieder einschalten, eigenen Explorer prüfen und gegebenenfalls
  den Mempool-Live-Verbindungshinweis abwarten. Diese Einstellungsprüfung
  erfordert keine neue Überweisung.

### Null-Bestätigungs-Anzeige: Vergleich vom 24.11.2026

- [x] Nutzer: 4.877 Sats mit TXID und 0 Bestätigungen über `mempool.space`
  in der App sichtbar; Sendergebühr 123 Sats.
- [x] Private Instanz: Frontend kennt dieselbe Transaktion, die
  HTTP-Adresshistorie liefert vor der Bestätigung aber `[]`.
- [x] Nach Neubau zum privaten Explorer zurückgewechselt: Nutzer bestätigt am
  24.11.2026 um 08:57–08:58 Uhr den Eingang von 4.877 Sats mit TXID als
  unbestätigt. Private Quelle und passender Transaktionslink sind in Screenshots
  belegt; dieselbe Einzahlung wurde weiterverwendet, ohne neue Überweisung.
- [ ] Unter Phoenixd-Einzahlungen den Live-Status prüfen. Die aktuelle
  Empfangsadresse verwendet jetzt ein Einzelabonnement mit einer Verbindung.
- [ ] StartOS-HTTPS separat prüfen: ein wirklicher Zertifikatsfehler wird
  ausdrücklich benannt; der bisherige generische Abruffehler belegt seine
  Ursache noch nicht.

### StartOS-Explorer über lokales HTTPS und Root-CA

Der Nutzer meldet nach Mempool-Neustart aktuellen Blockstand. Der Screenshot
zeigt die Explorer-Interface-URL als **HTTPS** mit eigener Root-CA; die alte
HTTP-Empfehlung auf diesem Port war falsch. Der erfolgreiche Historienabruf nach
CA-Import wurde anschließend vom Nutzer bestätigt.

- [x] Öffentliche StartOS-Root-CA heruntergeladen und erfolgreich importiert
  (Nutzerabnahme am 24.11.2026, etwa 09:24 Uhr).
- [x] Entwicklungsinstanz neu gebaut; Quelle
  `https://192.0.2.10:63832/` gespeichert (Screenshot).
- [x] Zertifikat vertrauen erfolgreich; SHA-256-Fingerabdruck ist sichtbar.
- [x] Nutzer bestätigt erfolgreichen HTTPS-Historienabruf; dieselbe Einzahlung
  von 4.877 Sats samt zugeordnetem, noch unbestätigtem Splice ist sichtbar.
- [ ] Live-Verbindung und Gebührenabruf über diese HTTPS-Quelle gesondert prüfen.
- [ ] Optional CA entfernen: zusätzliche Vertrauenseinstellung verschwindet,
  Quelle und Ein-/Aus-Schalter bleiben erhalten.

### UI-Schliff nach der Abnahme

- [ ] Nach Neubau: hervorgehobenen StartOS-Zertifikatshinweis direkt unter der
  lokalen HTTPS-Adresse prüfen; bei gespeicherter CA erscheint stattdessen
  eine knappe Bestätigung mit Verwaltungsschaltfläche.
- [ ] Bei tatsächlichem Zertifikatsfehler: direkter Weg aus der
  On-Chain-Aktivität zum Dateiimport, ohne in Untermenüs suchen zu müssen.
- [ ] Ältester nachträglich importierter Testeingang: verständliche Kennzeichnung
  „Splice-Zuordnung nicht verfügbar“, ohne behaupteten automatischen Abschluss.

## Bereits bestätigt

- [x] Phoenixd-only: BOLT11/LNURL-Zahlungen sowie BOLT12/BIP353-Zahlungen.
- [x] Öffentliche Alias-Seiten, Alias-Erstellung und BIP353-DNS-Reparatur.
- [x] Gleiche Domain für BIP353 und LNURL; BIP353 funktioniert mit Subdomains.
- [x] LNURL-Festbetrag erklärt: Beim 21-sat-Alias sind Minimum und Maximum 21.
- [x] Browser-Toasts auf Pay, Konsole und Einrichtung; keine Wiederholung beim
  Seitenwechsel; nur eine sichtbare Ansicht zeigt dieselbe Zahlung an.
- [x] NWC-Erstellung nach Bootstrap-Fix; Test 1 und 2 laut Nutzerrückmeldung
  vollständig bestanden (NWC und Phoenixd-only-Neustart gemäß Checkliste).
- [x] LNURL-withdraw von LNbits auf StartOS zu Phoenixd; nach Einrichtung eines
  gültigen Let’s-Encrypt-Zertifikats erfolgreich, 100 sats als Eingang sichtbar.
- [x] 305 App-Tests und 11 Root/PWA-Tests sowie Übersetzungs- und UI-Textprüfung.

Automatische Tests ersetzen die folgenden Tests gegen echte Backends und Clients
nicht. Die letzte Vereinfachung des DNS-Dialogs ohne Checkbox ist im genannten
Zwischen-Commit enthalten.

## 1. NWC mit Phoenixd-only — zuerst

Die aktuelle Phoenixd-Testinstanz weiterverwenden. Ein verbundenes LND ist dafür
nicht nötig. Zahlungen an eine andere Wallet richten, nicht an dieselbe Phoenixd-
Wallet zurück. Genügend Guthaben und eine funktionierende Route voraussetzen.

### N1 — Verbindung und Budgetanzeige

Der erste Live-Versuch meldete einen fehlenden Nostr-Serverschlüssel. Dieser
Einstieg ist im Quellcode korrigiert: Die erste NWC-Verbindung erzeugt ihren
internen Schlüssel selbst. Vor der Wiederholung die Test-App neu bauen.
Für diesen Test keinen Notification-nsec eingeben und keine bestehenden
Schlüssel zurücksetzen. Echte alte LND-verschlüsselte Schlüssel benötigen
weiterhin den ursprünglichen LND; ein alter leerer Speicher blockiert nicht mehr.

- [x] Auf `/pay` prüfen, dass **Phoenixd** ausgewählt ist.
- [x] **NWC / Zap Wallet** öffnen und entsperren.
- [x] Neue Verbindung `Phoenixd-Praxistest` anlegen: Einzelzahlung maximal
  **100 sats**, Tagesbudget **50 sats**. `get_info`, `get_balance` und
  `pay_invoice` erlauben.
- [x] Mit deinem bisherigen NWC-Client verbinden. Falls dort noch eine alte
  Verbindung hinterlegt ist, einen getrennten Testeintrag verwenden.
- [x] Verbindung und Guthabenanzeige prüfen.

**Erwartet:** Der Client erreicht BOLT12 Pay über den Relay. Die Guthabenanzeige
zeigt hier das verbleibende **NWC-Budget**, anfangs 50 sats, nicht das gesamte
Phoenixd-Guthaben. Das ist das aktuelle Verhalten von `get_balance`.

### N2 — Einzelzahlungslimit, Bezahlen und Tagesbudget

- [x] In einer anderen Wallet eine Rechnung über **101 sats** erstellen und
  über diese NWC-Verbindung zu bezahlen versuchen.
- [x] Danach zwei unterschiedliche externe Rechnungen über jeweils **21 sats**
  über NWC bezahlen.
- [x] Nach jeder erfolgreichen Zahlung Guthabenanzeige und Lightning-Aktivität
  prüfen. Im Empfänger nachsehen, ob das Geld tatsächlich angekommen ist.
- [x] Eine dritte externe Rechnung über **21 sats** über NWC zu bezahlen versuchen.

**Erwartet:** 101 sats werden wegen des Einzelzahlungslimits abgelehnt.
Die ersten beiden 21-sat-Zahlungen gelingen bei verfügbarer Liquidität und
erscheinen jeweils einmal als **Phoenixd / NWC**. Das Restbudget sinkt auf
29 und danach 8 sats. Die dritte 21-sat-Zahlung wird wegen des Budgets abgelehnt;
beim Empfänger kommt dafür nichts an. Das Budgetlimit ist vom tatsächlichen
Wallet-Guthaben getrennt.

### N3 — Empfang und NWC-Historie

- [x] Falls dein NWC-Client Rechnungen erstellen kann: eine Empfangsrechnung
  anfordern und aus einer anderen Wallet bezahlen.
- [x] Im Client die Zahlung und ihren Status nachladen; dessen Transaktionsliste
  prüfen, falls vorhanden.
- [x] In BOLT12 Pay denselben Eingang mit Backend **Phoenixd** prüfen.

**Erwartet:** Rechnung und Zahlung gehören zu Phoenixd. Der Client erkennt die
bezahlte Rechnung; in der App entstehen keine doppelten Einträge.
Kann der Client Empfang/Transaktionslisten nicht bedienen, diesen Teil als
**mit diesem Client nicht geprüft** notieren, nicht als bestanden.

### N4 — Berechtigungen und Deaktivierung

- [x] Eine zweite NWC-Verbindung mit `get_info`/`get_balance`, aber ohne
  `pay_invoice`, anlegen. Eine Zahlung darüber versuchen.
- [x] Die erste Verbindung in BOLT12 Pay deaktivieren. Erneut eine Anfrage oder
  Zahlung aus dem Client versuchen.
- [x] Wieder aktivieren und die Verbindung erneut prüfen.

**Erwartet:** Die Verbindung ohne Zahlungsrecht zahlt nicht. Die deaktivierte
Verbindung wird nicht mehr bedient; der Client darf dabei auch einen Timeout
anzeigen. Nach Aktivierung funktioniert sie wieder. Zum erneuten Zahlungstest
eine Verbindung mit ausreichendem Restbudget verwenden.

## 2. Neustart mit Phoenixd-only

- [x] Aktive NWC-Verbindung, ausgewählte Wallet, Aliase und vorhandene Historie
  merken; die Test-App normal neu starten, ohne Datenvolume zu löschen.
- [x] Erneut anmelden und dieselben Einträge prüfen.
- [x] Über die bereits gespeicherte NWC-Verbindung Guthaben abfragen und eine
  kleine externe Rechnung bezahlen; gegebenenfalls frische Testverbindung mit
  ausreichendem Budget verwenden.
- [x] Einen bestehenden Alias extern bezahlen und den neuen Eingang prüfen.

**Erwartet:** Phoenixd-Einstellungen, Wallet-Zuordnungen, NWC-Verbindung,
Budgetverbrauch, Aliase und Historie bleiben erhalten. Kein erneutes Pairing
und keine Wiederholung alter Zahlungs-Toasts erforderlich.

## 3. LND + Phoenixd gemeinsam

Erst nach den Phoenixd-only-Tests auf die Dual-Testumgebung wechseln:

```bash
cd ~/lndk-pay
./scripts/start-dual-backend-test.sh
```

Die vorhandene Testinstanz auf Port 8092 und ihr Datenvolume werden weitergenutzt.
Der ursprüngliche LND/LNDK-Container und seine Zugangsdaten müssen noch existieren.
Der Dual-Build enthält inzwischen auch `lndk-cli`. Zum Weiterbauen im Dualbetrieb
diesen Launcher verwenden; der Phoenixd-only-Launcher entfernt den LND-Zugang
wieder aus der Test-App.

### D1 — Beide Richtungen und getrennte Historie

- [x] **LND + LNDK** auswählen. Eine neue BOLT11-Rechnung erstellen.
- [x] Auf **Phoenixd** wechseln, Pay neu laden und diese Rechnung bezahlen.
  Screenshot vom 18.11.2026, 08:38 Uhr: 21 sats, Phoenixd-Ausgang mit 4 sats
  Gebühren und LND-Eingang jeweils abgeschlossen.
- [x] Eine Phoenixd-Rechnung erstellen, dann auf LND wechseln und bezahlen.
  Screenshot vom 18.11.2026, 08:40 Uhr: 21 sats, LND-Ausgang mit 1 sat Gebühr
  und Phoenixd-Eingang jeweils abgeschlossen; Empfangs-Toast sichtbar.

**Erwartet:** Pro Zahlung gibt es zwei echte Vorgänge: Ausgang beim Sender und
Eingang beim Empfänger. Die Historie zeigt beide getrennt und mit dem richtigen
Backend, auch wenn beide denselben Payment Hash haben.

### D2 — Bestehende Aliase und Offers bleiben ihrer Wallet treu

- [x] Phoenixd-Testalias mit LND als ausgewähltem Zahlungsbackend bezahlen:
  direktes BOLT12-Offer und öffentlicher BOLT11-Fallback erfolgreich.
- [x] Beim Phoenixd-Alias **Offer erneuern** ausführen, während LND ausgewählt ist.
  Das erneuerte Offer wieder bezahlen; Eingang bleibt bei Phoenixd.
- [x] Mit LND ausgewählt einen anderen Testalias erstellen/veröffentlichen.
  Auf Phoenixd wechseln und auch diesen Alias von extern bezahlen: laut Nutzer
  bleiben BOLT12/BIP353 und LNURL bei LND. Auch BOLT11-Fallback nach dem Wechsel
  bestätigt: 24 sats von Phoenixd bezahlt (4 sats Gebühr), auf LND empfangen;
  Empfangstoast korrekt als LND beschriftet (18.11., Screenshot 12:20 Uhr).

**Browser-Benachrichtigungen:** Nach dem Wechsel auf Phoenixd kamen bei der
Wiederholung auch für neue LND-Eingänge die Empfangstoasts an. Das zunächst
beobachtete Ausbleiben ist nicht reproduziert; die Ursache bleibt offen.
Gleiche Beträge/Vorlagen werden nicht als Duplikate behandelt: maßgeblich sind
Empfangsbackend und Payment Hash. Der Browser fragt alle fünf Sekunden ab;
die Historie wird standardmäßig alle zehn Sekunden synchronisiert.

**Erwartet:** Phoenixd-Aliase empfangen weiterhin auf Phoenixd, LND-Aliase auf LND.
Auch das Erneuern verschiebt keinen Alias zur aktuell ausgewählten Wallet.
BIP353 und LNURL eines Alias verwenden dieselbe gespeicherte Empfangswallet.
Keine vorhandenen produktiven Aliasnamen für diesen Test überschreiben.

**Zwischenstand am 18.11.:** Der öffentliche LNURL-Endpunkt für
`test@phoenixd-test.example.com` lieferte Cloudflare-Tunnel-Fehler 1033 statt
JSON. Tunnel wieder starten und anschließend LNURL erneut prüfen. Die App
meldet diesen Fehler jetzt gezielt. Die Zahlung über die BIP353-Adresse lief
in einen Timeout, während das direkte Offer funktionierte; Ursache noch offen.
Mit `bash scripts/diagnose-bip353.sh test@phoenixd-test.example.com` lässt sich
ohne Zahlung vergleichen, ob DNS und gespeicherter Alias dasselbe Offer liefern.

**Nachprüfung:** Die vom Nutzer ausgeführte Diagnose meldet beide Methoden
(`bolt12`, `lnurl`) ohne Fehler und `dns_offer_matches_saved_alias: true`.
Der Systemresolver fällt mit `NoNameservers` aus; der vorhandene HTTPS-Fallback
zu 1.1.1.1 funktioniert. Die LNURL-Grenzen betragen genau 21 sats. Damit sind
Tunnel/Metadaten und der aktuelle DNS-Offer-Vergleich erfolgreich geprüft;
die anschließenden BIP353-Zahlungen sind inzwischen ebenfalls bestätigt (siehe unten).
Die LNURL-Betragsgrenzen allein erklären keinen BIP353-Zahlungs-Timeout.

- [x] Kopieren durch Anklicken funktioniert nach Neustart wieder; der zusätzliche
  Kopierknopf wird auf Nutzerwunsch entfernt.
- [x] Mit LND ausgewählt die Lightning-Adresse über LNURL bezahlt (23 sats),
  außerdem den LNURL-String direkt bezahlt (21 sats).
- [x] BOLT12-Zahlung mit LND über `neu@phoenixd-test.example.com` (23 sats)
  und `test@phoenixd-test.example.com` (21 sats) erfolgreich bestätigt;
  zusätzlich funktioniert die ältere externe Adresse `phoenixd@alex71btc.com`.
  Der Timeout ist aktuell verschwunden. Ein ursächlicher Zusammenhang mit
  dem eingegebenen Betrag ist damit nicht bewiesen.
- [x] Nutzer bestätigt die Betragsvorschläge nach Neubau; Vorschau und Vorbelegung: leeres Betragsfeld wird
  mit dem erkannten BOLT12-Mindestbetrag bzw. LNURL-Festbetrag vorgeschlagen.
  Bereits eingegebene Beträge bleiben erhalten. Die Vorschau kennzeichnet
  BOLT12 als Mindestbetrag und LNURL als exakten Betrag. Bei widersprüchlichen
  Beträgen der beiden Wege gibt es keine automatische Vorbelegung.
- [x] LND-Withdraw per Voucher-QR: 100 sats auf LND eingegangen, mit
  Empfangs-Toast und abgeschlossenem Historieneintrag bestätigt.
- [x] LND-Withdraw per **COPY LNURL** nach erneutem Neubau: Nutzer bestätigt
  Erfolg, Screenshot vom 18.11., 11:39 Uhr zeigt die abgeschlossene Anfrage.
  Ein separater abgeschlossener Historieneintrag für diesen Copy-Test ist im
  Screenshot nicht sichtbar; der echte 100-sat-Eingang per QR ist bereits belegt. Der
  Callback-Parameterfehler (`id_unique_hash` ging verloren) ist korrigiert.
  Zusätzlich wird der kopierte Wallet-Link `https://…?lightning=LNURL1…` jetzt
  wie beim QR-Scan entpackt; zuvor rief LND dessen HTML-Startseite ab.
  Phoenixd funktioniert laut Nutzer bereits mit beiden Eingabewegen.
  Erwartet bei **Link prüfen**: `withdrawRequest`, danach beim manuellen
  Empfang ein echter LND-Eingang. Pro Auszahlung einen noch gültigen Voucher
  verwenden; **Link prüfen** selbst erstellt keine Rechnung und zahlt nichts aus.
  HTTPS-Prüfung und sämtliche Provider-Parameter des Callbacks bleiben erhalten.
- [ ] Neue Zahlung empfangen und im Toast Methode plus Empfangsbackend prüfen,
  jeweils mit gleicher und anderer Wallet als aktivem Zahlungsbackend.
- [ ] Dieselbe Backend-Anzeige mit einer neu gebauten Android-Companion-APK prüfen.
  Der Quellcode ist angepasst; die bisher ausgelieferte APK erhält dadurch noch
  keine neue Anzeige. Der vollständige Gradle-Build war in dieser Sitzung durch
  die Netzwerkumgebung blockiert; die geänderte Java-Klasse ließ sich kompilieren.

### D3 — NWC folgt nicht dem Backend-Schalter

- [x] Auf LND wechseln und über die vorher angelegte Phoenixd-NWC-Verbindung
  bezahlen. Nutzer bestätigt Test 1; Screenshot zeigt 69 sats Ausgang aus der
  Phoenixd-Testverbindung mit Phoenixd-Rohdaten und einen separaten LND-Eingang.
- [x] Mit LND ausgewählt eine neue NWC-Verbindung anlegen.
- [x] Auf Phoenixd wechseln und über diese neue LND-NWC-Verbindung bezahlen.
  Nutzer bestätigt Test 2; Screenshot zeigt abgeschlossene NWC-Zahlungen über
  21 und 25 sats aus der LND-Testverbindung.

**Erwartet:** Die erste Verbindung belastet Phoenixd, die zweite LND.
Guthaben/Budgets und Historie im jeweiligen Client passen zur Verbindung.
Der Backend-Schalter routet keine bestehende NWC-Verbindung um.

Die App zeigt nach Neubau auch bei NWC-Zeilen das gespeicherte Backend explizit
an. Zuvor wurde es durch die spezielle NWC-Methodenbeschriftung überschrieben;
der sichtbare Verbindungsname allein ist kein unabhängiger Backend-Nachweis.
NWC `list_transactions` enthält beide Richtungen, gefiltert auf das Backend der
jeweiligen Verbindung. Beim Phoenixd→LND-Test gehört der Eingang deshalb zur
LND-Historie, der Ausgang zur Phoenixd-Historie. Falls ein vorhandener Eingang
auf derselben Wallet in Amethyst fehlt, ist die konkrete Clientabfrage separat
zu prüfen; daraus folgt kein Fehler der Wallet-Zuordnung.

### D4 — Alte Tabs, Ausfall und Neustart

- [x] Pay in zwei Tabs öffnen. Im ersten das Backend wechseln. Im zweiten eine
  noch vorbereitete Aktion auslösen. Beide Varianten laut Nutzer bestanden:
  veralteter Wechselversuch und Offer-Erzeugung werden mit Neuladehinweis
  blockiert (18.11., Screenshots 12:23 Uhr).
- [ ] Die beiden Hinweise für veraltete Tabs übersetzen: Bei deutscher
  Oberfläche erscheinen „Lightning backend changed. Reload before continuing.“
  und „Lightning backend changed. Reload before switching.“ noch auf Englisch.
- [x] Nur in der Testumgebung eines der Backends vorübergehend unerreichbar
  machen. Eine diesem Backend zugeordnete Aktion versuchen und danach die
  Erreichbarkeit wiederherstellen. Laut Nutzer bei LND und Phoenixd wie
  erwartet fehlgeschlagen, nach Wiederanlauf wieder erfolgreich.
- [ ] LND-Wiederanlauf ohne Browser-Refresh gezielt wiederholen: Nutzer vermutet,
  dass die Alias-Erneuerung erst nach Refresh wieder funktionierte; bei
  Phoenixd sofort. Screenshot zeigt zuvor einen LNDK-DNS-/Verbindungsfehler.
  Startbereitschaft und Refresh-Effekt sind noch nicht voneinander getrennt.
  Automatisierte Tests bestätigen Wiederholung nach Fehler ohne Neuladen,
  unveränderte Alias-Zuordnung und kein Ausweichen auf die andere Wallet.
- [x] Die Dual-Test-App neu starten und Wallet-Auswahl, Aliase, NWC-Verbindungen
  und beide Historien erneut prüfen. Laut Nutzer bleiben die Daten erhalten;
  beide Verbindungen funktionieren weiterhin zum Senden und Empfangen.

**Erwartet:** Ein veralteter Tab fordert zum Neuladen auf oder aktualisiert sich
vor der Aktion. Keine Zahlung wird unbemerkt aus der anderen Wallet ausgeführt.
Ein nicht erreichbares Backend verursacht einen sichtbaren Fehler; die App
wechselt für gebundene Objekte nicht automatisch zur anderen Wallet.
Nach Neustart bleiben alle Zuordnungen erhalten.

Die öffentliche Standard-Empfangsadresse einer bestehenden Installation bleibt
ebenfalls an ihre ursprüngliche Wallet gebunden. Ein Wechsel des aktiven Backends
ist keine Migration dieser Adresse. Alte LND-verschlüsselte Nostr-Schlüssel
benötigen weiterhin den ursprünglichen LND.

## 4. Nostr, Zaps und Android-Push — soweit genutzt

Diese Erweiterungen sind automatisch getestet, aber für die neue Phoenixd-only-
Integration noch nicht vollständig mit echten Clients bestätigt.

- [ ] **Nostr-Identität:** In der Phoenixd-Testinstallation einen Testalias mit
  einem Testprofil verknüpfen. Falls aktiviert, NIP-05 im Client überprüfen.
- [ ] **Zap-Empfang:** Die LNURL-Lightning-Adresse des Testalias im Nostr-Profil
  verwenden und einen kleinen Zap aus einer anderen Wallet senden.
- [ ] **Zap-Ergebnis:** Eingang in Phoenixd und der App prüfen. Der Nostr-Client
  soll den Zap beziehungsweise Zap-Receipt erkennen.
- [ ] **Nostr-Nachricht:** Falls verschlüsselte Zap-Benachrichtigungen eingerichtet
  sind, Eingang der Nachricht prüfen; nach App-Neustart wiederholen.
- [ ] **Android-Push:** Companion mit der Testinstanz koppeln. App im Hintergrund,
  dann Bildschirm aus. Je einen BOLT11/LNURL- und BOLT12-Eingang auslösen.
- [ ] Genau eine Push-Nachricht je Eingang und korrektes Öffnen der passenden
  Zahlung prüfen. Kommentare mit deaktivierter/aktivierter Kommentaroption testen.

**Erwartet:** Phoenixd-only benötigt hierfür keinen LND-Signer. Nostr-Identität
und Schlüssel bleiben nach Neustart erhalten. Zaps laufen über LNURL, nicht
über BIP353. Für Android-Push muss ein UnifiedPush-Distributor eingerichtet sein;
die bereits geprüften Browser-Toasts ersetzen diesen Test nicht.

## 5. LNURL-Login und Withdraw

- [ ] **LNURL-auth mit Phoenixd:** Bei einem Testdienst anmelden; dieselbe Wallet
  nach App-Neustart erneut verwenden. Erwartet: dieselbe dienstbezogene Identität.
- [ ] **LNURL-auth mit LND:** Im Dualbetrieb wiederholen. Erwartet: erfolgreiche
  Anmeldung, aber eine eigene Identität; LND und Phoenixd teilen kein Login-Konto.
- [x] **LNURL-withdraw mit Phoenixd:** Gültiger Voucher von LNbits auf StartOS
  nach Let’s-Encrypt-Einrichtung eingelöst; Eingang von 100 sats bestätigt.
- [x] **LNURL-withdraw mit LND per QR:** Eingang von 100 sats bestätigt.
- [x] **LNURL-withdraw mit LND per COPY LNURL:** Anfrage nach Wrapper-Fix
  erfolgreich; Nutzer bestätigt dies am 18.11., 11:39 Uhr.

Keine Vouchers aus derselben empfangenden Wallet für diesen Test verwenden.
Die früheren HTTP-/TLS-Fehler sind von den inzwischen erfolgreichen QR- und
Copy-Tests zu unterscheiden. LNURL-auth bleibt auf beiden Backends offen.

## 6. Update und fertige Pakete — abschließend gemeinsam

- [ ] Die tatsächlich gebauten Produktionsimages auf amd64 und arm64 starten.
- [ ] Eine bestehende Umbrel-/StartOS-Installation mit vorhandenen Aliasen,
  Historie, Nostr-Konfiguration und NWC-Verbindung aktualisieren.
- [ ] Prüfen: Anmeldung funktioniert; alte LND-Objekte bleiben bei LND; neue
  Phoenixd-Funktionen sind nutzbar; vorhandene Clients müssen nicht neu gekoppelt
  werden; DNS-Reparatur erscheint nur für tatsächlich betroffene Aliase.
- [ ] Bei Migration einer alten Historie das automatisch erstellte Backup unter
  `/data/backups/before-wallet-history-v1` prüfen. Nach weiterem Neustart bleibt
  dieser ursprüngliche Snapshot unverändert.
- [ ] Wiederherstellung des Snapshots ausschließlich in einer getrennten
  Testinstallation prüfen, nicht über dem aktuellen produktiven Datenbestand.
- [ ] App nach Plattformneustart erneut prüfen. LND-Pfad auf den vorgesehenen
  unterstützten LND-Versionen testen, insbesondere BOLT11 und BOLT12/LNDK.
- [ ] Festlegen und prüfen, ob die jeweiligen Store-Pakete eine Installation
  ohne LND erlauben. Das folgt nicht automatisch aus dem funktionierenden
  Phoenixd-only-Docker-Test.

Imagebau, Paketdateien, genaue Versionen/Digests, Merge und Veröffentlichung
bearbeiten wir gemeinsam nach den Funktionstests. Noch kein Release erfolgt.

## Nicht als fehlgeschlagenen Test zählen

- Phoenixd hat kein Keysend über seine HTTP-API. Das Channel-Tool bleibt LND-
  spezifisch. Bestimmte erweiterte Offer-Optionen sind ebenfalls backendabhängig.
- Ein Routing-/Liquiditätsfehler allein belegt keinen Alias- oder NWC-Fehler.
  Die beiden Endpunkte und den tatsächlichen Zahlungsausgang prüfen.
- Bei unklarem Zahlungsausgang nicht mehrfach blind absenden. Erst im Backend
  und beim Empfänger prüfen; unbekannte Vorgänge dürfen nicht automatisch
  erneut bezahlt werden.

## Kurzes Ergebnisprotokoll

| Test | Datum | Backend/Client | Ergebnis / Beobachtung |
|---|---|---|---|
| N1–N4 | 18.11.2026 | Phoenixd / Amethyst | Test 1 laut Nutzer vollständig bestanden; normale Historie korrekt |
| Neustart Phoenixd-only | 18.11.2026 | Phoenixd | Test 2 laut Nutzer vollständig bestanden |
| D1–D4 | 18.11.2026 | LND / Phoenixd | Beide Richtungen, gebundene Aliase einschließlich BOLT11 nach Umschalten, NWC, Neustart, veraltete Tabs und Ausfall bestanden; möglicher Refresh-Bedarf nach LND-Wiederanlauf noch prüfen; LND-Toasts bei aktivem Phoenixd bestätigt; Fehlermeldungen noch übersetzen |
| Nostr/Zaps/Android-Push | | | |
| LNURL-auth/withdraw | 18.11.2026 | Phoenixd / LND / LNbits StartOS | Withdraw je 100 sats bei Phoenixd und LND (QR) bestätigt; LND COPY LNURL Anfrage nach Wrapper-Fix erfolgreich; Auth offen |
| Plattform-Update/Pakete | | | |

## Folgeausbau: Amethyst-Zap-Filter

Die normale NWC-Transaktionshistorie funktioniert laut Nutzer mit LND und
Phoenixd. Amethysts getrennte Listen für Zaps und Nicht-Zaps wurden dagegen
als leer gemeldet. Das ist noch keine abgeschlossene Ursachenanalyse.

Im am 18.11.2026 eingesehenen Amethyst-Quellcode prüft der Zap-Filter
`tx.parsedMetadata()?.nostr != null`; der Nicht-Zap-Filter prüft das Gegenteil.
BOLT12 Pay liefert in `list_transactions` derzeit kein `metadata`-Objekt.
Das erklärt fehlende Zap-Zuordnungen, allein jedoch keine leere Nicht-Zap-Liste.
Installierte Client-Version und konkrete Antworten müssen separat geprüft werden.

- [ ] Installierte Amethyst-Version und Verhalten beider Filter reproduzieren.
- [ ] Vollständige NWC-Transaktionsdaten samt vorhandenen, überprüften
  Zap-Requests/-Receipts, Gegenstelle und Kommentar planen. Keine gewöhnliche
  Zahlung allein aufgrund eines Beschreibungsfeldes als Zap markieren.
- [ ] Auch ausgehende Zaps untersuchen: Nicht jede NWC-Zahlungsanfrage enthält
  schon die Identität oder den bezahlten Beitrag. Fehlende Zuordnungen nicht erfinden.
- [ ] Metadaten für LND und Phoenixd konsistent und ausschließlich im jeweiligen
  Wallet-Kontext bereitstellen; `lookup_invoice` und `list_transactions` abstimmen.
- [ ] Gemischte Historie testen: echter Zap, gewöhnliche Rechnung, BOLT12-Zahlung,
  unbekannte Metadaten, Filterwechsel und mehrere Seiten.

Dies ist ein nachgelagerter Kompatibilitätsausbau; die neue Funktion wurde noch
nicht implementiert oder als Teil des aktuellen Releases zugesagt.

Quellen (Stand des Abrufs 18.11.2026):

- [Amethyst WalletViewModel](https://github.com/vitorpamplona/amethyst/blob/main/commonsUI/src/commonMain/kotlin/com/vitorpamplona/amethyst/commons/ui/screen/loggedIn/wallet/WalletViewModel.kt)
- [NWC-05: Transaktionshistorie und Metadaten](https://github.com/nostr-wallet-connect/nwc/blob/main/05.md)


## Ergänzung 24.11.2026: tatsächlicher Splice-out

- [x] Zwei Auszahlungen von Phoenixd an eigene LND-Adressen zu je 10.000 Sats
  tatsächlich empfangen und bestätigt (Nutzer-Rückmeldung und Screenshots).
- [x] Nach Korrektur der Historienpagination dieselben Ausgänge mit 10.143 bzw.
  10.283 Sats Gesamtbelastung, 143 bzw. 283 Sats Gebühr, Empfängeradresse und
  einer Bestätigung in der Phoenixd-On-Chain-Aktivität sichtbar.
- [x] Weiterer Test: 1.000 Sats Empfängerbetrag, 424 Sats Gebühr, 1.424 Sats
  Abgang; angenommen und anschließend mit 0 Bestätigungen im Mempool sichtbar.
- [ ] Allgemeinen QR-Scanner nach neuem Build ohne Zahlung prüfen: Bitcoin-
  Adresse/BIP21 öffnet On-Chain-Sendedialog; Lightning bleibt im Lightning-Feld.
- [ ] Neue Lightning-Ansicht des Splice-outs als Umbuchung nach Build prüfen.
- [ ] Neue Status-Rückmeldung und Auszahlungs-Toasts live prüfen. Keine weitere
  Zahlung dafür erforderlich; vorhandene unbestätigte Auszahlung verwenden.
- [ ] On-Chain-Eingangsbenachrichtigungen, Companion/ntfy sowie Phoenixd-only-
  Store-Pakete getrennt umsetzen und abnehmen.


Mobile Rückmeldung, 24.11.2026:

- [x] Tailscale-Testseite auf HTTPS-Port 8443 vom Handy erreichbar.
- [x] On-Chain-Ausgang über 1.424 Sats einschließlich 424 Sats Gebühr und
  1.000 Sats Empfängerbetrag zeigt zwölf Bestätigungen.
- [x] StartOS-CA vom Handy entfernt und erneut hinzugefügt; danach erscheint
  der On-Chain-Bestätigungstoast.
- [x] Neuer QR-/Bildimport nach Build laut Nutzer-Rückmeldung am 24.11.2026
  bestanden. Dafür war keine weitere Zahlung erforderlich.


## Neuer Prüfstand: On-Chain-Benachrichtigungen und Zwischenablage

Automatisiert geprüft: getrennte Empfangs-/Bestätigungs-/Splice-/Auszahlungsstufen,
Neustart- und Tab-Deduplizierung, stille alte Historie, Wallet-/Netzwerkbindung,
verschlüsselte Versandwarteschlange mit Fake-Empfänger, gesperrte/neu gekoppelte
Geräte, reine Detailnavigation sowie Copy/Paste im Empfangs-/Sendedialog.
Android-Unit-Tests, Lint und Parallel-Test-APK-Bau sind erfolgreich.

Noch live zu prüfen:

- [ ] Empfangsdialog: QR und Adresse antippen, anschließend in ein Textfeld
  einfügen; genau die angezeigte Bitcoin-Adresse muss enthalten sein.
- [ ] Sendedialog: Adresse oder BIP21-Link aus der Zwischenablage einfügen;
  Betrag prüfen, ohne eine Zahlung auszulösen.
- [ ] Bereits laufender LND-Sendetest mit automatischer UTXO-Auswahl: Empfänger,
  Gebühren, Statusverlauf und Historie laut Nutzer-Rückmeldung abnehmen.
- [ ] Neues Ereignis im offenen Browser: genau ein Toast pro Stufe, auch bei
  zwei offenen Tabs; Antippen zeigt dieselbe Transaktion und lässt das aktive
  Zahlungsbackend unverändert.
- [ ] Separate Companion-Test-App koppeln (bestehender ntfy-Distributor möglich),
  Browser schließen und neue On-Chain-Meldung am Telefon empfangen.
- [ ] Sperrbildschirm und Antippen der Android-Meldung prüfen. Neues Pairing darf
  keine alten Transaktionen als neu melden.

Die veröffentlichte Companion-APK bleibt unverändert. Noch keine Produktions-
oder Store-Veröffentlichung; Phoenixd-only-Plattformpakete folgen separat.


## Rückmeldung 24.11.2026, abends

- [x] Android-Test-Companion empfängt „On-Chain-Auszahlung angenommen: 330 sats“
  für LND und „330 sats On-Chain empfangen“ für Phoenixd; auch der Browser zeigt
  den Phoenixd-Eingang bei aktivem LND an (Nutzer-Rückmeldung und Screenshots).
- [x] Bei Bestätigung der Überweisung kam laut Nutzer eine weitere Meldung
  über den neuen Test-Companion. Damit ist die Bestätigungsstufe am Telefon
  live belegt; keine Aussage über eine zusätzlich geprüfte Browsermeldung.
- [x] Neue Test-APK installiert und nach Start der aktualisierten Server-App
  geprüft: zunächst fehlende Versionsmeldung; nach „Status aktualisieren“ im
  Companion zeigt die Geräteübersicht 1.2.0 und grün „On-chain notifications
  supported“ (Nutzer-Rückmeldung und Screenshot gegen 22:00 Uhr).
- [x] Übergang „Version nicht gemeldet“ zu bestätigter On-Chain-Unterstützung
  live belegt. Die Installations-/Startreihenfolge verhindert die spätere
  Versionsmeldung nicht.
- [ ] Alte Lightning-only-App nach Server-Update weiterbetreiben und
  deaktiviertes altes Gerät separat live prüfen (automatisierte Tests grün).
- [ ] Bestätigungsstufe im Browser sowie Öffnen der zugehörigen Details durch
  Antippen der Android-Meldung separat bestätigen.

Zwischenstand der UI-Farben: Lightning-Betrag blau, On-Chain orange.
Nach der späteren Nutzerkorrektur gilt wieder Lightning Goldorange und
On-Chain-Betrag samt ₿ Blau; der violette Blitz bleibt.


## Weitere Abnahme, 24.11.2026 am späten Abend

- [x] Antippen der Android-On-Chain-Meldung öffnet laut Nutzer die richtige
  einzelne Transaktion. Die isolierte Detailansicht bleibt vorerst bestehen.
- [x] Adresskopie und Einfügen im On-Chain-Sendedialog erneut live bestätigt.
  Der Nutzer hatte diese Bedienung bereits vorab geprüft. Ein separater erneuter
  QR-Tap-Test wird daraus nicht abgeleitet.
- [x] Browser zeigt für dieselbe 1.000-Sats-Zahlung sowohl bestätigten LND-Ausgang
  als auch bestätigten Phoenixd-Eingang. Die alte niedrig bezahlte Transaktion
  ist inzwischen bestätigt und steht nicht mehr zum Beschleunigen zur Verfügung.
- [x] Alter Lightning-only-Companion erneut gekoppelt: sichtbarer Hinweis
  „Check paired devices“ und „Companion version not reported“. Damit ist dieser
  Warnpfad ebenfalls live belegt. Eine erneut empfangene Lightning-Meldung auf
  genau diesem alten Client ist hier noch nicht separat bestätigt.
- [x] Kleine LND-Zahlung an das eigene Phoenixd-Wallet: erste Gebührenanhebung
  per CPFP, danach erneute Anhebung des Child-Sweeps per RBF. Budget und Startrate
  selbst erhöht; Explorer zeigt die ersetzte Child-TX und die neue Version.
- [x] Anschließend Bestätigung durch den Nutzer gemeldet; Screenshot zeigt
  Browsermeldungen für bestätigten LND-Ausgang und Phoenixd-Eingang.
- [x] Companion meldet On-Chain-Unterstützung laut Nutzer inzwischen auch ohne
  manuelles „Status aktualisieren“ unmittelbar.
- [x] Neue Ereignisaktualisierung live bestätigt: Laut Nutzer erscheint die
  Bestätigung rund eine halbe Sekunde nach der Benachrichtigung auch in der
  On-Chain-Historie. Automatisierte Tests einschließlich Verzögerung, parallelem
  Abruf, Tab-Deduplizierung und Walletwechsel sind grün.
- [ ] Phoenixd-Kanal-CPFP separat live abnehmen; die UI kann bei nicht zur
  aktuellen Kanal-Funding-TX gehörender Auswahl eine klare Nichtverfügbarkeit
  anzeigen. Keine Zusage beliebiger RBF-Unterstützung für Phoenixd.
- [ ] Neue Gebührenübersicht im Beschleunigungsdialog live ansehen: Fastest,
  Medium, Slow und Economy mit aktuellen sat/vB, Quelle und Abrufzeit. Vorschläge
  aktualisieren und manuelle Eingabe prüfen; dafür ist keine Testzahlung nötig.

Gebührenanhebung ist implementiert und automatisiert geprüft. Durch den Agenten
wurden keine echten Zahlungen und keine echten Fee-Bumps ausgelöst.

## Rückmeldung und neuer Prüfstand, 25.11.2026 morgens

- [x] Companion meldet laut Nutzer alle wichtigen Ereignisse zuverlässig.
  Screenshots zeigen zusätzlich „Einzahlung jetzt über Lightning verfügbar“,
  einen angenommenen LND-Ausgang und den Phoenixd-Eingang über 9.847 Sats.
- [x] Neuer Testfall identifiziert: 10.000-Sats-UTXO vollständig ausgegeben,
  9.847 Sats Empfängerbetrag plus 153 Sats Gebühr. Kein LND-Wechselgeld für CPFP.
- [x] Direkter RBF-Weg ohne Wechselgeld live geprüft: Nutzer gibt eine ganze
  1.000-Sats-UTXO aus, davon 847 Sats Empfängerbetrag und 153 Sats Gebühr. Die
  Vorschau mit 3 sat/vB zeigt 630 Sats neue Gebühr, 477 Sats Mehrgebühr innerhalb
  des 500-Sats-Limits, eine zusätzliche bestätigte UTXO und 809.823 Sats neues
  Wechselgeld. Empfängerbetrag bleibt 847 Sats.
- [x] Nach Bestätigung der Vorschau zeigt Mempool die alte TX als ersetzt und
  die neue mit 3 sat/vB und 630 Sats Gebühr. Die App verknüpft beide TXIDs und
  zeigt korrekt 1.477 Sats Wallet-Abgang einschließlich Gebühr (Nutzer und
  Screenshots vom 25.11.2026 gegen 08:13 Uhr).
- [x] Blockbestätigung dieser Ersatztransaktion live belegt: Screenshot vom
  25.11.2026 gegen 09:00 Uhr zeigt für `d2d9540226b0f99bef4bb6e4f6839b58c01700270f8cf02f9d6ed2cbc04fcb6`
  den Phoenixd-Eingang über 847 Sats mit einer Bestätigung und 630 Sats
  Sendergebühr; im Hintergrund ist der zugehörige LND-Ausgang ebenfalls bestätigt.
- [x] Nachricht mit LND-Node signieren live geprüft: Der Nutzer hat sich mit
  Node-ID und Signatur sowohl bei TunnelSats als auch bei Amboss angemeldet.
- [x] Nutzer bestätigt Switch Wallet und die übrige Umschaltbedienung als gut;
  Screenshots zeigen LND- und Phoenixd-Wallet mit passenden Backend-Logos und
  Guthaben. Die kleinen Switch-Knöpfe sind live sichtbar.
- [ ] Companion-LND-Meldung bei aktivem Phoenixd öffnen, auch nach erneuter
  Anmeldung. Es muss die einzelne LND-Transaktion erscheinen; Phoenixd bleibt
  das aktive Zahlungsbackend. Erfordert keine Zahlung und keine neue APK.
- [x] Umgekehrten Browserpfad live bestätigt: Klick auf den Empfangs-Toast
  öffnet genau die Phoenixd-Transaktion, während LND ausgewählt bleibt.

Automatisiert geprüft sind insbesondere Original-RBF, Zusatz-UTXO-Leases,
Gebührenlimit, Abbrechen/Ablauf, Bestätigungsrennen, manipulierte Transaktionen,
verlorene Veröffentlichungsantworten, Meldungsstufen bei RBF, Node-Signaturen,
Nachrichteninhalt und Berechtigungen, gemeinsamer Switch und Login-Rücksprung.

### Bedienungsdetails nach der Live-Rückmeldung

Kleinere dezente Switch-Knöpfe, Backend-Logos auch im Wallet-Kopf, Kopierknopf
neben der vollständigen Node-ID in den Wallet-Details für LND und Phoenixd,
Kamera-/Clipboard-SVGs im On-Chain-Sendedialog sowie grüne Adresskopier-Toasts.
Sende- und Empfangsdialoge schließen per Klick daneben. Automatisiert geprüft:
Abbruch mit Freigabe vorbereiteter Inputs, Schutz laufender Sendungen, kein
Schließen beim Herausziehen aus dem Formular, Kopierfehler und Datenschutz.
Der Nutzer bestätigt die Toasts und das Umschalten inzwischen live. Zusätzlich
nach Node-Neustart sichtbare Nichtverfügbarkeitsmeldungen positiv bestätigt;
Screenshots zeigen fehlende Wallet-Daten und anschließend wieder beide Wallets.

Weitere Korrekturen nach den Screenshots: Node-ID-Kopie mit zwei überlappenden
Kästchen statt Clipboard-Symbol und übersetztem Tooltip, Wallet-Überschrift
wieder dezent mit 15 px und vorangestelltem Backend-Logo/-Namen, Galerie-Symbol plus „Bild laden“ und
vollständigem Tooltip in Scanner und QR-Menü. Die Ergebnisansicht gesendeter
Zahlungen bietet „In Aktivitäten ansehen“: lädt die Historie neu, öffnet und
fokussiert genau die aktuelle TXID, auch nach RBF. Sendet keine neue Zahlung
und ändert das Backend nicht. Diese letzten Korrekturen sind automatisiert
geprüft. Kopierknopf und Bildimport inzwischen vom Nutzer live positiv bestätigt.
Die neue Reihenfolge „Backend → Wallet → Switch“ ist laut Nutzer passend und
in den neuen Screenshots sichtbar. Der Sprung vom Zahlungsergebnis zur aktuellen
Transaktion steht noch zur visuellen Live-Abnahme aus.

Beim folgenden Gebührenversuch bleibt der abgebildete Ausgang als LND markiert;
das ist weiterhin ein LND-CPFP-Test, keine Phoenixd-Abnahme. Alle Netzwerkvorschläge
liegen bei 1 sat/vB, die manuelle Startrate ist bereits 2 sat/vB. Für den
Phoenixd-Test muss ein passender unbestätigter Phoenixd-Splice-out gewählt werden.
