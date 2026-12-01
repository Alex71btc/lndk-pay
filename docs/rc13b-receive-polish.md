# RC13b: Payments und Receive-Feinschliff

Historischer Entwicklungs- und Prüfbericht. Den aktuellen Stand seit v0.3.32,
die bestätigte manuelle Abnahme und offene Release-Punkte enthält der
[abschließende Audit](release-audit-v0.4.0.md). Frühere offene Prüfpunkte unten
beziehen sich auf ihren jeweils angegebenen Entwicklungsstand.

Basis: `32ecd16`, Branch `followup/phoenixd-backend-lifecycle`, mit dem lokal
umgesetzten RC13 (701 App-Tests und 11 Root/PWA-Tests).
RC13 ist laut Nutzerrückmeldung weitgehend manuell abgenommen.
RC13b bleibt bis zur ausdrücklichen Freigabe uncommitted.

## Oberfläche

- Die Karte heißt **Payments** (DE: **Zahlungen**), die Hauptaktion **Pay**
  (DE: **Bezahlen**). Der gelbe Blitz steht links, ein kleiner ausgehender
  Pfeil rechts. Receive hat einen eingehenden Pfeil und eine orange Umrandung.
- Beide Aktionen füllen gleich breite Spalten der gesamten Kartenbreite.
  Desktop: 34 CSS-Pixel Höhe. Auf kleinen Bildschirmen bis 700 Pixel sowie bei
  Touch-Eingabe beträgt die Mindesthöhe 44 Pixel. Pay verwendet das vorhandene
  `--accent`-Orange. Andere orange Buttons und der separate Create-offer-Bereich
  werden nicht umgestaltet.
- Im Receive-Dialog können der QR, der dargestellte Text und der jeweilige
  Copy-Button dasselbe unveränderte Ziel kopieren. Enter und Leertaste werden
  unterstützt; Labels/Tooltips und Toasts unterscheiden Rechnung, Offer und
  Adresse. Die bestehende Wallet-Copy-Funktion übernimmt Clipboard und den
  Fallback innerhalb des modalen Dialogs.
- Der Dialog ist schmaler und scrollt bei langen Inhalten. Lange Invoice-/Offer-
  Texte haben zusätzlich einen begrenzten, scrollbar bedienbaren Bereich.
  Die QR-Größe beträgt maximal 192 Pixel.
- BOLT11 verwendet die Beschriftung „Amount in sats“ ohne BIP21-Hinweis.
  Der Menüpunkt heißt **On-Chain**. Die vorhandene On-Chain-Empfangsfunktion
  einschließlich Adressauswahl und Copy bleibt unverändert.

## Empfangs-Wallets und Offers

Die bisherige doppelte Wallet-Anzeige entfällt: Die allgemeine Anzeige ist nur
bei BOLT11 sichtbar; bei BOLT12 und LNURL steht die tatsächliche Wallet direkt
bei den jeweiligen Empfangsdaten. Vorhandene LND-/Phoenixd-Logos und passende
Farben kennzeichnen sie. Standard-Offer und Standard-BIP353-Adresse behalten ihre
ursprüngliche Wallet, unabhängig von der aktuell aktiven Sende-Wallet. Bei einer
Abweichung steht der vorhandene Warnhinweis vor den Daten.

Unter BOLT12 kann ausdrücklich ein neues Offer für das aktive Backend erstellt
werden, mit optionalem Mindestbetrag und optionaler Beschreibung. Es benutzt
`POST /api/create-offer` und `_create_bound_offer`. Mit dem neuen optionalen
`save_history: true` speichert dieselbe API das Ergebnis vor ihrer Antwort in
dem bestehenden Generated-Offers-Store. Backend-Zuordnung, Beschreibung,
Mindestbetrag und Zeitstempel bleiben dadurch auch nach Schließen des Dialogs
erhalten. Standardadressen und DNS werden dabei nicht verändert.

Offer-Erstellung und Speicherung verwenden die vorhandene Konfigurationssperre.
Ein Backend-Wechsel kann daher nicht zwischen Erstellung und Historieneintrag
eine andere Wallet einschieben. Der Standardwert von `save_history` ist `false`;
der bisherige separate Create-offer-Bereich mit seiner eigenen Historienaktion
bleibt kompatibel und erzeugt keinen zusätzlichen doppelten Eintrag.

## LNURL und Aliasse

Die Empfangsauswahl verwendet die vorhandenen Alias-Daten und
`_build_alias_response`, keine zweite Alias-Verwaltung. Angezeigt werden nur
LNURL-fähige Aliasse mit exakt passender Backend-ID. Die bestehende Zuordnung
von Legacy-Aliassen zu LND wird wie im Alias Manager berücksichtigt; frühere
Phoenixd-Instanzen erhalten keine Zuordnung zur neuen Instanz.

Die Standard-Lightning-Adresse wird separat mit ihrer tatsächlichen Wallet
angezeigt. Eine Auswahl anderer Aliasse ändert sie nicht. Neue Aliasse lassen
sich ausschließlich per ausdrücklicher Formularaktion über `POST /api/alias`
erstellen. Der vorhandene Alias-Erstellungskern wird unter derselben
Konfigurationssperre wie ein Backend-Wechsel aufgerufen. Ein inzwischen
gewechseltes Backend oder ein bereits vergebener Name wird zurückgewiesen.
Bestehende Aliasse werden niemals neu zugeordnet.

**Veröffentlichung:** „Create address“ stellt die neue LNURL-Adresse für die
gewählte Wallet bereit. Der Dialog erklärt diese Wirkung vor der Aktion und
sendet `publish_dns: false`. BIP353-/DNS-Veröffentlichung findet ausschließlich
separat im vorhandenen Alias Manager statt; dafür enthält der Dialog einen Link.
Beim Öffnen des Dialogs, Umschalten einer Empfangsoption oder Auswählen eines
vorhandenen Alias erfolgen keine Erstellungs- oder Veröffentlichungsaufrufe.
Im Privacy-Modus oder ohne konfigurierte LNURL-Domain sind Auswahl und Erstellung
nicht verfügbar. Unbekannte Wallet-Zuordnungen werden nicht erfunden.

Alle Erstellungsaktionen verhindern doppelte Submits. Antworten nach einem
Backend-Wechsel oder Schließen des Dialogs können weder einen neuen Dialog
öffnen noch Ergebnisse in der anderen Wallet anzeigen. Es gibt keinen
automatischen erneuten Erstellungsversuch.

## Companion

Der Nutzer hat Upgrade auf 1.2.1 sowie Lightning- und On-Chain-Benachrichtigungen
bereits erfolgreich abgenommen. Android verlangt und erklärt HTTPS schon in
Setup-Text, URL-Hilfe und URL-Validierung; dort ist keine Änderung nötig.

Im Kopplungsbereich der Weboberfläche fehlte der entsprechende direkte Hinweis.
Er ist nun in allen fünf Sprachen vorhanden. Aus einer HTTP-Ansicht wird kein
unbrauchbarer Kopplungs-QR mehr erstellt: Die Oberfläche fordert zuerst zum
Öffnen der HTTPS-Adresse auf. Über HTTPS bleibt der bestehende Kopplungsablauf
mit einmaligem Token, bestehender Ablaufzeit und Browser-Bestätigung erhalten.
APK, Versionsnummer, Pairing-Protokoll und Benachrichtigungslogik bleiben gleich.

## Prüfung

- **713 App-Tests + 11 Root/PWA-Tests bestanden: 724 insgesamt.**
  Gegenüber RC13 sind zwölf Tests hinzugekommen: Copy/Toasts und Tastatur,
  Offer-Historie, Alias-Auswahl/-Erstellung, Konfigurationssperren, doppelte
  Submits, verspätete Ergebnisse und HTTPS-Kopplung.
- Alle fünf Pay-Kataloge mit jeweils 1.030 Schlüsseln, generierte Assets,
  UI-Textprüfung, Inline-JavaScript beider Seiten, Wallet-/Backend-JavaScript,
  Python-Syntax und `git diff --check` bestanden.
- Vollständige Regression einschließlich RC12 Privacy/DNS Cleanup und RC13
  On-Chain-Fiat/CSV. Der schon bei RC12/RC13 verwendete temporäre Teststarter
  begrenzt ausschließlich die Selector-Wartezeit für die hiesige Laufzeit;
  diese Anpassung ist kein Bestandteil der Anwendung.
- Alle neuen API-Tests verwenden isolierte SQLite-Daten und simulierte Wallets;
  unerwartete externe HTTP-Anfragen lassen den Test scheitern. Keine echten
  Zahlungen, produktiven DNS-Änderungen, Commits, Pushes oder Releases.
- Keine Bereitstellung auf einer Test- oder Produktivinstanz durchgeführt.
  Die visuelle RC13b-Abnahme auf Desktop, Smartphone und installierter PWA
  steht noch aus. HEAD bleibt `32ecd16`.

## Abschließende manuelle Abnahme

Auf der bereits isolierten Testinstanz, zunächst ohne echte Zahlung oder
produktive DNS-Änderung:

1. Desktop: Payments/Pay, gelber Blitz und kleiner Pfeil rechts; beide Aktionen
   gleich breit und etwa 34 Pixel hoch. Smartphone/PWA: mindestens 44 Pixel
   Touch-Fläche, kein horizontaler Überlauf. Andere orange Buttons unverändert.
2. BOLT11: Rechnung mit Betrag/Beschreibung erstellen. Rechnungstext, QR und
   Copy invoice jeweils kopieren und den unveränderten Inhalt sowie den
   Rechnungstoast prüfen. Das Betragslabel enthält keinen BIP21-Hinweis.
3. BOLT12 bei LND und Phoenixd: Standarddaten behalten die ursprüngliche Wallet.
   Neues Offer ohne und mit Mindestbetrag/Beschreibung erstellen, QR/Text/Copy
   prüfen und genau einen neuen Eintrag samt richtiger Herkunft in Generated
   Offers kontrollieren. Standardadressen und DNS bleiben unverändert.
4. LNURL: Standard-Adresse und aktive-Wallet-Aliasse unterscheiden. Auswählen
   erzeugt nichts. Neuen Test-Alias ausdrücklich erstellen und dessen Wallet
   sowie QR/Text/Copy prüfen. BIP353/DNS bleibt unveröffentlicht. Einen vorhandenen
   Namen vom anderen Backend verwenden: verständlicher Konflikt, keine Neuzuordnung.
5. Während langsamer Offer-, Invoice- oder Alias-Erstellung den Dialog schließen
   beziehungsweise das Backend wechseln. Keine alten Ergebnisse in der neuen
   Wallet; ein erstelltes Offer bleibt der ursprünglichen Wallet zugeordnet.
6. Alle fünf Sprachen wechseln, während Formularwerte und Ergebnisse vorhanden
   sind. Eingaben, ausgewählter Alias, Offers und Rechnungen bleiben erhalten.
7. On-Chain-Empfangen, Privacy Cleanup und historische Fiat-Vergleiche als
   Regression prüfen. Für Privacy-Tests ausschließlich isolierte Daten und
   simulierte beziehungsweise ausdrücklich freigegebene Test-DNS-Zonen verwenden.
8. Kopplungsbereich über HTTP: sichtbarer HTTPS-Hinweis, kein Kopplungstoken/-QR.
   Über HTTPS: bestehender Kopplungsablauf. Bereits bestätigte Companion-
   Upgrade-/Benachrichtigungstests müssen dafür nicht erneut ausgeführt werden.

### Kombinierte BIP21-/Lightning-Wegauswahl

Eine eigene Empfangsadresse und eine selbst erzeugte BOLT11-Testrechnung für
**dasselbe Bitcoin-Netzwerk** verwenden. Beispielsweise für 100 Sats:

```text
bitcoin:<eigene On-Chain-Adresse>?amount=0.000001&lightning=<eigene BOLT11-Rechnung>
```

Die Platzhalter vor dem Test ersetzen. Diesen URI nacheinander eingeben,
einfügen und als QR scannen. Erwartet werden Adresse, Netzwerk, Backend und die
beiden jeweiligen Beträge sowie eine ausdrückliche Wegauswahl.

- Abbrechen verändert keine Wallet und zahlt nichts.
- Lightning auswählen: nur Übernahme ins Zahlungsfeld. Für diese Abnahme
  **nicht anschließend Pay drücken**.
- On-Chain auswählen: nur Öffnen der bestehenden Sendemaske mit Adresse und
  100 Sats. Für diese Abnahme **keine Vorschau oder Bestätigung auslösen**.
- Zusätzlich unterschiedliche On-Chain-/Invoice-Beträge, falsches Netzwerk und
  einen ungültigen BIP21-Betrag prüfen. Es gibt keine automatische Gleichsetzung
  der beiden Beträge, keinen Wallet-Fallback und keine automatische Zahlung.

## Offener Cloudflare-Startblocker und Feature Freeze

Die Bewertung aus `docs/rc13-send-receive.md` gilt unverändert: Bei Cloudflare-
Fehlern während endgültiger Löschung bleiben die lokalen Herkunftsnachweise
und der dauerhafte Löschauftrag erhalten; der App-Start ist weiterhin blockiert.
Eine Quarantäne nur des betroffenen Backends wurde nicht implementiert. RC13b
ändert weder die Startup-Sicherheitsarchitektur noch die RC12-DNS-Löschgarantien.

Nach erfolgreicher manueller RC13b-Abnahme folgt der Feature Freeze. Danach
nur Fehlerkorrekturen, Sicherheitsprüfung und Release-Vorbereitung.
