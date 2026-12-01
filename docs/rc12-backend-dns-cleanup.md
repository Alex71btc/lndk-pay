# RC12: Backend-Daten und zugehörige DNS-Einträge löschen

Historischer Entwicklungs- und Prüfbericht. Den aktuellen Stand seit v0.3.32,
die bestätigte manuelle Abnahme und offene Release-Punkte enthält der
[abschließende Audit](release-audit-v0.4.0.md). Frühere offene Prüfpunkte unten
beziehen sich auf ihren jeweils angegebenen Entwicklungsstand.

Stand: 30. November 2026. Branch `followup/phoenixd-backend-lifecycle`,
Ausgangspunkt `e9d2dc9` (RC11). Änderungen sind nicht committed.
RC13 ist noch nicht begonnen.

## Verhalten

- LND und Phoenixd verwenden in der Oberfläche denselben Ablauf:
  Verbindung entfernen, anschließend bei Bedarf **Daten löschen…** wählen.
  Die bisherigen einzelnen Phoenixd-Löschcheckboxen entfallen. Die bestehenden
  API-Optionen bleiben für ältere Clients kompatibel.
- Beide Entfernen-Dialoge erklären den separaten endgültigen Löschschritt.
  Der kompakte Daten-Button benötigt weiterhin Passwort und Bestätigung;
  die Ausführung erfolgt beim nächsten App-Neustart.
- Vor dem lokalen Löschen werden die eindeutig zugehörigen Cloudflare-
  BIP353-Einträge entfernt: gespeicherte Alias-Veröffentlichungen, historisch
  veröffentlichte Offers und die Standard-BIP353-Adresse. Auch frühere,
  seit RC12 protokollierte Standard-Veröffentlichungen werden berücksichtigt.
- Die Zuordnung stammt aus lokalen Offer-, Alias- und Veröffentlichungsdaten.
  Ein DNS-Name allein berechtigt nicht zum Löschen. Widersprüchliche Offer-
  Zuordnungen berechtigen ebenfalls nicht zum Löschen.
- Nur Einträge innerhalb der konfigurierten Cloudflare-Zone mit passendem Namen,
  Typ und vollständigem TXT-Inhalt werden gelöscht. Zusätzliche URI-Parameter,
  fremde Offers und andere TXT-Inhalte bleiben erhalten. Lange, in TXT-Segmente
  aufgeteilte Offers werden unterstützt. Alle Ergebnisseiten werden gelesen.
- Direkt vor jedem DELETE wird der einzelne Eintrag erneut gelesen. Ein
  inzwischen geänderter Eintrag bleibt bestehen; ein verschwundener Eintrag
  gilt bereits als erledigt.
- Neu erstellte LND-Offers werden ebenso wie Phoenixd-Offers mit ihrem Backend
  registriert. Standard-Veröffentlichungen speichern zusätzlich Name, Offer,
  Backend und Zone. Pay-Historie, Konsolen-Offers und Konsolen-Aliase zeigen
  das ursprüngliche Backend auch nach einem Backend-Wechsel. Für ein fremdes,
  lokal unbekanntes DNS-Offer wird kein Backend erfunden.
- Alle neuen Hinweise sind auf Deutsch, Englisch, Spanisch, Französisch und
  Polnisch vorhanden. Die Browser-Assets haben aktualisierte Cache-Revisionen.

## Fehler und erneute Ausführung

Ein Cloudflare-Fehler hält die lokale Löschung an. Konfiguration, NWC-Daten und
Datenbank bleiben für den erneuten DNS-Versuch erhalten. Der dauerhafte Auftrag
bleibt auf `applying`; der App-Start und die Wallet-Worker werden bis zur
erfolgreichen Wiederholung angehalten. Nach Behebung des Verbindungs- oder
Cloudflare-Problems die App erneut starten. Bereits entfernte DNS-Einträge
müssen dabei nicht wiederhergestellt werden.

Nach erfolgreich abgeschlossener DNS-Phase wird deren Abschluss dauerhaft
gespeichert. Schlägt anschließend eine lokale Dateischreiboperation fehl,
wiederholt der nächste Start die lokale Bereinigung ohne neue DNS-Änderungen.
Der abgeschlossene Auftrag enthält weder Backend-ID noch DNS-Namen oder
Offers; für den Prüfhinweis bleibt lediglich eine Anzahl erhalten.

Bei manuellem DNS beziehungsweise deaktivierter Automatisierung finden keine
Cloudflare-Aufrufe statt. Einträge außerhalb der konfigurierten Zone oder ohne
eindeutigen Nachweis bleiben ebenfalls bestehen. Die Oberfläche weist auf den
manuellen Prüfbedarf hin.

**Altbestand:** Vor RC12 erstellte LND-Standard-Offers wurden teilweise nicht
lokal gespeichert. Fehlt das exakte Offer auch in Historie und Alias-Daten,
kann dessen Zugehörigkeit nicht sicher nachgewiesen werden. Dieser DNS-Eintrag
wird beibehalten. Die Standard-Adresse wird automatisch bereinigt, sobald ihr
Offer durch lokale Daten eindeutig zugeordnet werden kann. Eine bloße
Übereinstimmung des Adressnamens reicht absichtlich nicht aus.

## Automatisch geprüft

- 683 App-Tests und 11 Root/PWA-Tests bestanden: **694 insgesamt**, gegenüber
  676 bei RC11. Darunter 17 neue DNS-/Provenienz-Tests und ein neuer UI-Test.
- Cloudflare wurde ausschließlich mit `httpx.MockTransport` simuliert.
  Geprüft wurden beide Backends, Standard-Adresse, Aliase, fremde Einträge,
  widersprüchliche Zuordnungen, manuelles DNS, Zonengrenzen, Pagination,
  fehlerhafte Antworten, Änderungen zwischen Abfrage und Löschung,
  Teilfehler und Wiederholungen vor und nach lokalen Schreibfehlern.
- Die UI-Laufzeittests prüfen die Offer-Herkunft bei Backend-Wechseln in allen
  fünf Sprachen und den vereinheitlichten Phoenixd-Entfernen-Dialog.
- Übersetzungskataloge, generierte Assets, UI-Textprüfung, Python-Syntax,
  JavaScript-Syntax beider Seiten und `git diff --check` bestanden.
- Die eingeschränkte Ausführungsumgebung benötigt beim kompletten Python-
  Testlauf einen temporären Teststarter mit begrenzter Selector-Wartezeit:
  Das normale Aufwecken zwischen Threads hängt hier auch in einem unabhängigen
  `asyncio.to_thread`-Minimalbeispiel. Anwendung und Tests bleiben bezüglich
  dieser Laufzeitbesonderheit unverändert.

## Noch offene manuelle RC12-Abnahme

Es wurden keine produktiven DNS-Einträge verändert und keine echten Zahlungen
ausgeführt. Der vorhandene Testcontainer wurde nicht aktualisiert: Der Zugriff
auf den Docker-Socket ist in dieser Sitzung gesperrt. Es wurde kein Image
gebaut, kein Commit erstellt und nichts gepusht oder veröffentlicht.

Nach Bereitstellung auf der isolierten Testinstanz:

1. Desktop und Smartphone: kompakter Daten-Button, lesbarer Löschdialog,
   Abbrechen ohne Änderung und Passwort-Bestätigung prüfen.
2. Bei LND und Phoenixd: Entfernen-Dialog zeigt den Hinweis auf endgültiges
   Löschen. Phoenixd zeigt keine separaten Historien-/Publikationscheckboxen.
3. Gespeicherte Offers aus beiden Backends auf Pay und Konsole ansehen,
   Backend wechseln und prüfen, dass die Herkunft erhalten bleibt.
4. Die Hinweise in allen fünf Sprachen prüfen; Sprachwechsel darf bestehende
   Offers oder Formulareingaben nicht verändern.
5. Lokale Löschung und Neustart nur mit entfernter Test-Wallet und ohne
   produktive Cloudflare-Zugangsdaten prüfen. Der andere Backend-Datensatz
   muss erhalten bleiben. Bei manuellem DNS muss der Prüfhinweis erscheinen.
6. Die automatischen DNS-Schreibtests aus `app/tests/test_privacy_dns.py`
   verwenden ausschließlich simulierte Cloudflare-Antworten.

RC13 bleibt bis zur ausdrücklichen manuellen RC12-Abnahme ausgesetzt.

## Sichere Wiederherstellung bei Cloudflare-Fehlern

Dieser Ablauf gilt für den unverändert geschlossenen App-Start. Der Löschauftrag
liegt im persistenten App-Datenverzeichnis unter `config/privacy-cleanup.json`.

1. App über die Plattform stoppen. Den aktuellen App-Datenstand einschließlich
   Journal extern sichern; vor einem erneuten Löschversuch darf keine zusätzliche
   Sicherung unter `data/backups/` verbleiben. Das ist eine administrative
   Wiederherstellung, keine Freigabe zur Löschung fremder oder ungeprüfter Daten.
2. In den App-Logs die bereinigte Diagnose prüfen. `Cloudflare HTTP 401/403`
   deutet auf Token/Berechtigungen hin; `429` auf Rate-Limit, `5xx` auf einen
   Dienstfehler. Ein Timeout oder Verbindungs-/TLS-Fehler erfordert eine Prüfung
   von DNS, Verbindung, Systemzeit und Zertifikaten. `HTTP 502` ohne ursprünglichen
   Cloudflare-Status kann eine ungültige API-Antwort bedeuten.
3. Bei gestoppter App die bereits gespeicherten `cloudflare`-Einstellungen in
   `config.json` mit einem lokalen Editor prüfen. Nur den benötigten Token und
   die ursprüngliche Zone korrigieren; Dateieigentümer und Modus `0600` erhalten.
   Token nicht in Chat, Shell-Historie oder öffentliche Fehlerberichte kopieren.
   Den übrigen App- und Backend-Zustand sowie das Journal unverändert lassen.
4. Die App starten. Das `applying`-Journal wird vor allen Wallet-Workern erneut
   ausgeführt. Bereits entfernte Einträge sind erledigt; nach `dns_complete`
   wiederholt die Wiederherstellung ausschließlich die lokale Bereinigung.
5. Nach erfolgreichem Start in Setup den Abschluss und den manuellen
   DNS-Prüfbedarf ansehen. Nicht eindeutig zugehörige Records bleiben erhalten.

Nur ein noch `pending` geplanter Auftrag ist über die vorhandene API stornierbar,
solange die App läuft. Einen `applying`-Auftrag nicht löschen, auf `pending`
setzen oder durch Ändern von `dns_mode` überspringen: Remote-Änderungen können
bereits erfolgt sein. Wenn ein Token nicht wiederherstellbar ist, ist eine
bewusste Entscheidung über die verbleibenden Remote-Einträge und den lokalen
Löschabschluss nötig. Ein Wartungsmodus oder ein DNS-Bypass ist nicht implementiert.
