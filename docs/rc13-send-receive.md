# RC13: Send & Receive und On-Chain-Fiat-Historie

Historischer Entwicklungs- und Prüfbericht. Den aktuellen Stand seit v0.3.32,
die bestätigte manuelle Abnahme und offene Release-Punkte enthält der
[abschließende Audit](release-audit-v0.4.0.md). Frühere offene Prüfpunkte unten
beziehen sich auf ihren jeweils angegebenen Entwicklungsstand.

Fortsetzung und aktueller Abnahmeplan: [RC13b](rc13b-receive-polish.md).
RC13 wurde laut Nutzerrückmeldung weitgehend manuell abgenommen. Companion
1.2.1: Upgrade sowie Lightning-/On-Chain-Benachrichtigungen sind bestätigt.

Basis: `32ecd16`, Branch `followup/phoenixd-backend-lifecycle`.
RC12 wurde vom Nutzer vollständig manuell abgenommen. RC13 bleibt bis zur
Freigabe uncommitted; keine Zahlungen, produktiven DNS-Änderungen oder Releases.

## Verhalten

- Gleich große Hauptaktionen **Senden** und **Empfangen**, nebeneinander auch auf
  Mobilgeräten. Senden ist orange ausgefüllt, Empfangen orange umrandet; Pfeile
  zeigen die Richtung. „Aktuelles Offer übernehmen“ entfällt. Der Create-offer-
  Bereich und die separaten On-Chain-Aktionen bleiben erhalten.
- Empfangen bietet BOLT11, BOLT12, LNURL und On-Chain. BOLT11 verwendet die
  vorhandene API zur Rechnungserstellung mit expliziter Backend-ID, Betrag und
  optionaler Beschreibung. Rechnung, QR und Copy bleiben im Dialog erhalten.
  On-Chain öffnet die vorhandene Empfangsfunktion einschließlich gespeicherter
  Phoenixd-Adressen.
- BOLT12 zeigt das vorhandene Standard-Offer und die Standard-BIP353-Adresse.
  LNURL zeigt die vorhandene Lightning-Adresse als Text und QR. Es werden keine
  Offers neu erstellt, Wallet-Zuordnungen geändert oder DNS-Einträge geschrieben.
- Standard-Offer und LNURL-Adresse werden unabhängig ihrem tatsächlichen
  Ursprungs-Backend zugeordnet. Gehört eine Standardadresse zum anderen Backend,
  steht dies vor dem QR ausdrücklich dabei. Unbekannte oder widersprüchliche
  Zuordnungen sowie entfernte/pausierte Empfangs-Wallets liefern keine kopierbare
  Empfangsoption. Externe Lightning-Adressen erhalten keine erfundene lokale
  Wallet-Zuordnung.
- Das universelle Zahlungsfeld erkennt Bitcoin-Adressen und vollständige
  BIP21-URIs. Eingaben öffnen beim Klick auf Senden die On-Chain-Prüfmaske;
  Paste und QR können sie direkt öffnen. Die erste API-Abfrage prüft nur das
  Ziel: kein Funding, keine Reservierung, Signatur oder Zahlung.
- Die bestehende Bitcoin-Validierung wird für Erkennung und Sendevorschau
  gemeinsam verwendet. Sie prüft Netzwerk und Adress-Checksumme sowie exakte
  Integer-Sats aus BIP21, maximal 8 Nachkommastellen und die Bitcoin-Geldgrenze.
  Doppelte Parameter, unbekannte Pflichtparameter, ungültige URI-Struktur und
  abweichende eingegebene Beträge werden zurückgewiesen.
- Kombinierte Bitcoin-/Lightning-URIs verlangen eine ausdrückliche Wegauswahl.
  Adresse, Backend, Netzwerk und die jeweiligen bekannten Beträge werden gezeigt.
  BOLT11 wird lokal mit der vorhandenen Decoder-Bibliothek geprüft, auch ohne LND.
  Die On-Chain-Auswahl öffnet die vorhandene Sendemaske; Lightning füllt nur das
  Zahlungsfeld und verlangt einen erneuten Klick auf Senden. Unterschiedliche
  Beträge der beiden Zahlungswege werden nicht stillschweigend gleichgesetzt.
  Ein reines `bitcoin:?lno=...` ohne On-Chain-Adresse bleibt als BOLT12 verwendbar.
- Dialoge und laufende Leseabfragen sind an die ausgewählte Wallet gebunden.
  Ein Backend-Wechsel verwirft verspätete Ergebnisse und schließt den Dialog.
- Der Alias Manager der Konsole zeigt denselben Backend-Switch und denselben
  gemeinsamen Zustand wie die vorhandenen Schalter. Er erscheint nur, wenn beide
  Backends zum Umschalten verfügbar sind. Die Offer-Herkunft bleibt davon getrennt.
  Wiederholtes Rendern und Sprachwechsel zeigen „Original backend“ genau einmal
  pro Offer; bestehende Nutzernamen und Offer-Beschreibungen werden beibehalten.
- Alle neuen Texte sind in EN, DE, ES, FR und PL vorhanden. Revisionen für Pay-
  Übersetzungen, Wallet-CSS/-JS und Backend-Switch sind erhöht; die bestehende
  PWA lädt weiterhin aus dem Netz.

## Historische Fiat-Werte

Aufgeklappte On-Chain-Transaktionen laden den Vergleich nach Bedarf, für LND und
Phoenixd sowie beim Öffnen einer einzelnen Transaktion. Währung, bevorzugte
Kursquelle, erlaubte Ersatzquellen und persistenter Kurscache sind mit dem Lightning-Verlauf identisch. Historischer Wert, aktueller Gegenwert und Differenz in Fiat
und Prozent verwenden jeweils denselben gemeldeten Sat-Betrag.

Der historische Kurs ist ein UTC-Tagesreferenzwert (`daily_open` oder
`daily_snapshot`), kein minutengenauer Ausführungskurs. Quelle und Basis stehen
im Vergleich. LND liefert üblicherweise die Nettoänderung der Wallet einschließlich
enthaltener Gebühren; Phoenixd kann einen Empfängerbetrag melden. Dieser
Unterschied bleibt sichtbar. Der Vergleich ist keine Gewinn- oder Steuerberechnung.
Der Referenztag folgt dem bereits in der Aktivität verwendeten Zeitstempel;
bei fehlender ursprünglicher Zeit kann dies die erste gesicherte Erfassung sein.

Fehlende historische Kurse werden ausdrücklich als nicht verfügbar angezeigt;
aktuelle Kurse ersetzen sie niemals. Ohne historischen Kurs gibt es keine
Differenz. Bei Nullbetrag bleibt die prozentuale Differenz leer. Fehlerhafte,
konfliktbehaftete oder ersetzte Transaktionen erhalten keinen historischen
Vergleichswert. Der aktuelle Wert kann weiterhin angezeigt werden.

Der CSV-Export enthält zusätzlich Währung, UTC-Tag, historische und aktuelle
Werte/Kurse/Quellen, Kursbasis und Abrufzeit des aktuellen Kurses sowie beide
Differenzen. `fiat_historical_status` ist `available`, `pending` oder
`unavailable`; fehlende Werte bleiben leer. Der Export übernimmt die aktuelle
Währung/Kursquelle der Oberfläche. Unbekannte Tage und fehlende Quellen werden
nicht als heutiger Kurs ausgegeben. Ein Export fragt maximal vier bisher nicht
im Cache erfasste historische Tage ab; weitere kalte Tage sind ausdrücklich
`pending`. Das begrenzt externe Anfragen bei langen Exporten. Ein Öffnen ihrer
Transaktionsdetails füllt dieselben Kurse für einen späteren Export nach.

## Cloudflare-Ausfall: Bewertung für die Release-Prüfung

Die RC12-Tests simulieren einen Teilfehler nach bereits erfolgreichen DNS-
Löschungen. Bestätigt sind: Auftrag bleibt `applying`, sämtliche lokalen
Zuordnungsdaten bleiben erhalten, keine Zugangsdaten in Fehlermeldungen, und ein
späterer Neustart setzt die sichere Prüfung fort. RC13 verändert diesen Ablauf nicht.

`startup_background_tasks()` ruft `_apply_privacy_cleanup_at_startup()` vor allen
Wallet-Workern auf. Ein Cloudflare-Fehler löst `CleanupBlocked` aus und verhindert
somit aktuell den gesamten App-Start, einschließlich des anderen Backends. Es
gibt keinen automatischen Hintergrund-Retry; der dokumentierte Weg ist Neustart.

Eine bloße Fehlerunterdrückung wäre keine geeignete Lösung. Die Sicherheits-
annahme von RC12 ist, dass während der Bereinigung keine API-Anfrage oder Worker
lokale Herkunftsdaten, Zahlungszuordnungen oder DNS neu verändert. Ein Start im
Fehlerfall müsste diese Annahme durch eine ausdrückliche Quarantäne ersetzen:

1. Den dauerhaft gespeicherten Löschauftrag und den betroffenen Backend-Datensatz
   vor allen Workern lesen. Bei unlesbarem oder widersprüchlichem Auftrag weiter
   geschlossen bleiben.
2. Für genau dieses Backend Reaktivierung, neue Zahlungen/Rechnungen/Offers,
   Alias-/DNS-Publikation, NWC und Hintergrundsynchronisation sperren. Die lokalen
   Beweise und das Löschjournal bleiben unverändert erhalten. Auch gemeinsam
   genutzte Mutationen müssen die Bereinigung berücksichtigen.
3. Das andere eindeutig unbeteiligte Backend freigeben, ohne ihm alte Adressen,
   Offers oder Zahlungen zuzuordnen. Öffentliche Endpunkte des betroffenen
   Backends müssen geschlossen bleiben; kein Wallet-Fallback.
4. DNS-Retry unter derselben Konfigurations-/Mutationssperre, mit erneutem
   Herkunfts- und Remote-Inhaltsvergleich vor jedem DELETE. Erst nach dauerhaft
   gespeicherter DNS-Phase darf die lokale Löschung folgen.
5. Crash-/Neustarttests, gleichzeitige API-/NWC-/DNS-Aufrufe, getrennte Backends,
   beide Löschrichtungen und erneute Ausfälle prüfen.

Das ist eine Änderung der Start- und Sicherheitsarchitektur. Empfehlung für
RC13: das bestehende sichere Verhalten beibehalten und die Quarantäne gesondert
vor einer Umsetzung prüfen. Damit bleibt der mögliche Totalausfall ein offener,
konkret benannter Release-Prüfpunkt.

## Automatisch geprüft

- Vollständige finale Regression: **701 App-Tests + 11 Root/PWA-Tests bestanden
  (712 insgesamt)**, gegenüber 683 + 11 bei RC12.
- Darunter 18 zusätzliche Tests für Bitcoin-/BIP21-Eingabe und Paste, sichere
  Wegauswahl, Empfangs-Backend-Zuordnungen, veraltete Antworten, Fiat-Kurscache,
  fehlende Kurse, Differenzen, CSV und Authentifizierung/CSRF. Bestehende Tests
  sichern den gemeinsamen Alias-Manager-Switch und genau eine Herkunftsangabe.
- Alle fünf Übersetzungskataloge und generierten Assets, UI-Textprüfung,
  Python-Syntax, beide Inline-JavaScript-Bereiche, Wallet-/Backend-JavaScript und
  `git diff --check` bestanden.
- Die Python-Regressionsläufe verwenden wie RC12 einen ausschließlich temporären
  Teststarter mit begrenzter Selector-Wartezeit für die hiesige Thread-Aufweck-
  Besonderheit. Diese Laufzeitanpassung ist kein Bestandteil der Anwendung.
- Netzwerk, Wallets und Cloudflare sind in den neuen Tests vollständig simuliert.
  Es gab keine echten Zahlungen und keine produktiven DNS-Änderungen.
- Der Docker-Socket ist in dieser Sitzung nicht zugänglich; der Testcontainer
  wurde nicht aktualisiert. Eine lokale HTML-Vorschau konnte wegen der Browser-
  Richtlinie für Datei-URLs nicht geöffnet werden. Visuelle Desktop-/Mobile-
  und installierte-PWA-Abnahme ist daher ausdrücklich noch offen.
- HEAD bleibt `32ecd16`; keine Commits, Pushes, Images oder Releases erstellt.

## Manuelle RC13-Abnahme

Auf einer isolierten Testinstanz, zunächst ohne reale Zahlung und ohne DNS-Änderung:

1. Desktop, Smartphone und installierte PWA: Hauptaktionen gleich breit;
   Empfangsdialog bedienbar, kein horizontaler Überlauf, Schließen per Escape,
   Schließen-Button und Hintergrund; Tastaturfokus nachvollziehbar.
2. Beide Backends: BOLT11-Testrechnung erzeugen, Betrag/Beschreibung prüfen,
   QR und Copy vergleichen. Standard-Offer/BIP353 und LNURL auf ihre ausdrücklich
   angezeigte Ursprungs-Wallet prüfen. Entfernte und unbekannte Ziele bleiben
   gesperrt. On-Chain öffnet die bekannte Empfangsfunktion.
3. Bitcoin-Adresse und BIP21 mit 1 Sat, Betrag ohne Rundung, ohne Betrag sowie
   falschem Netzwerk eingeben, pasten und scannen. Nur Prüfmaske öffnen;
   Sendevorschau/Bestätigen erst nach gesonderter Freigabe.
4. Kombinierten URI prüfen: beide Wege und Beträge sichtbar; Abbrechen tut
   nichts, Lightning-Auswahl füllt nur das Feld, On-Chain öffnet nur die Maske.
   Backend-Wechsel während einer laufenden Anfrage darf kein altes Ziel öffnen.
5. On-Chain-Verlauf beider Wallets: historische/current Werte, Differenzen,
   negative Differenz, Nullbetrag, fehlender Kurs und Wechsel von Währung/Quelle;
   CSV-Zeile mit derselben Transaktion vergleichen.
6. Alle fünf Sprachen durchschalten, während eine Rechnung und Formularwerte
   vorhanden sind. Daten dürfen nicht verloren gehen. Alias-Manager-Switch mit
   einem und zwei verfügbaren Backends prüfen; Offer-Herkunft bleibt unverändert
   und erscheint jeweils einmal.
7. RC12-Löschfunktion als Regression erneut auf isolierten Daten prüfen.
   Android Companion 1.2.1: Upgrade und Benachrichtigungen inzwischen vom Nutzer bestätigt.

Nach RC13b und erfolgreicher manueller Abnahme folgen ausschließlich
Fehlerkorrekturen, Sicherheitsprüfung und Release-Vorbereitung (Feature Freeze).
