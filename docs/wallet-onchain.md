# Wallet, Fiat und On-Chain auf Pay

Historischer Entwicklungs- und Prüfbericht. Den aktuellen Stand seit v0.3.32,
die bestätigte manuelle Abnahme und offene Release-Punkte enthält der
[abschließende Audit](release-audit-v0.4.0.md). Frühere offene Prüfpunkte unten
beziehen sich auf ihren jeweils angegebenen Entwicklungsstand.

Stand: 24.11.2026. Implementierung in der gemeinsamen Python-/Pay-Codebasis.
Die vorhandenen Dockerfiles übernehmen `backend`, `frontend` und `assets`;
Umbrel und StartOS benötigen dafür keinen eigenen Wallet-Code.
Veröffentlichte Images und Store-Pakete werden durch diese Änderung nicht aktualisiert.

## Verfügbare Funktionen

| Bereich | LND | Phoenixd |
| --- | --- | --- |
| Lightning-Bestand | Eigener `local_balance`, zusätzlich ausstehende Beträge; kein Remote-Bestand | Verfügbares `balanceSat` |
| On-Chain-Bestand | Gesamt, bestätigt, unbestätigt; `locked_balance` und Anchor-Reserve, sofern gemeldet | Summe der von `getbalance.swapIn` gemeldeten Einzahlungsstände; keine zusätzliche allgemeine On-Chain-Wallet |
| Gebührenkredit | Entfällt | `feeCreditSat`, separat; wird nicht zum verfügbaren Guthaben addiert |
| Empfangen | Neue P2WPKH-Adresse, QR und Kopieren | `getswapinaddress`, QR und Kopieren |
| Senden | PSBT-Vorschau, explizite Bestätigung, Finalisieren und Veröffentlichen | `sendtoaddress` als Splice-out aus Lightning |
| Coin Control | Automatisch oder exakte manuelle Outpoints; Betrag und Bestätigungen in der Auswahl | Phoenixd übernimmt die Transaktion und Kanäle |
| Gebühren vor Bestätigung | Angeforderte sat/vB und vollständige Gebühr des finanzierten PSBT | Angeforderte sat/vB; ausdrücklich unbekannte Gesamtgebühr, da die geprüfte API keine Splice-out-Schätzung liefert |
| On-Chain-Aktivität | Ein-/Ausgänge, Nettoänderung, Gebühr, TXID und Bestätigungen | Phoenixd-Ausgänge; optional Explorer-Einzahlungen auf gespeicherte Empfangsadressen mit TXID und Bestätigungen |
| Kanalschließungen | Nur bei explizit passender `closing_tx_hash` oder `resolutions[].sweep_txid` gekennzeichnet | Vorhandene On-Chain-Einträge aus der Phoenixd-Historie; keine manuelle Kanalverwaltung |

Phoenixd 0.9.0/0.9.1 liefert über `getbalance` unbestätigte, schwach und tief
bestätigte Swap-in-Beträge. Bereits für eine Kanalfinanzierung reservierte
Einzahlungen können aus diesen Summen verschwinden. Das allein belegt keine
Lightning-Gutschrift. Die geprüften HTTP-Endpunkte liefern weder einzelne
Swap-in-Eingangs-TXIDs noch deren vollständige Gutschrift-Historie. Die Oberfläche
benennt diese Grenze und zeigt keine erfundene Abfolge an. Liquidität und
Kanalfinanzierung bleiben bei Phoenixd.

### Phoenixd: Testbetrag für einen Swap-in in einen bestehenden Kanal

Quellprüfung für Phoenixd **0.9.3** und dessen Abhängigkeit **lightning-kmp
1.13.2** am 23.11.2026: Bei einem vorhandenen, für Splicing bereiten Kanal
verwendet `Peer.AddWalletInputsToChannel` die Einzahlung für einen Splice-in,
ohne zusätzliche Remote-Liquidität anzufordern (`requestRemoteFunding = null`,
`serviceFee = 0`). Die Mining-Gebühr unterliegt der Liquiditätsrichtlinie.
Eine abgelehnte Gebührenprüfung gibt die reservierten Einzahlungs-UTXOs für
weitere Versuche frei; sie wandelt die Einzahlung nicht in Gebührenkredit um.

Phoenixd setzt standardmäßig `max-relative-fee-percent = 30`. Bei unveränderter
Richtlinie muss daher die Einzahlung mindestens `ceil(Splice-Mining-Gebühr / 0,30)`
Sats betragen, um diese relative Gebührenprüfung zu bestehen; außerdem muss die
absolute `max-mining-fee`-Grenze eingehalten werden. Dies ist kein verbindlicher
Gebührenvoranschlag: Die tatsächliche Gebühr hängt unter anderem von der
LSP-Gebührenrate und den Transaktionsinputs ab. Die zum Absenden der Einzahlung
anfallende Netzwerkgebühr ist ein zusätzlicher, separater Vorgang.

Die Standardparameter sehen drei Bestätigungen der Einzahlung vor, bevor der
Swap-in ausgelöst werden kann. Der genaue Testbetrag und eine tatsächliche
Lightning-Gutschrift sind noch nicht live abgenommen. `estimateliquidityfees`
schätzt den Kauf zusätzlicher Empfangsliquidität; es ist kein exakter
Gebührenvoranschlag für diesen Swap-in in einen bestehenden Kanal.

### Lokale HTTPS-Explorer mit eigener Root-CA

Die StartOS-Interface-Ansicht vom 24.11.2026 zeigt den Mempool-Endpunkt als
`https://192.0.2.10:63832/` mit der eigenen StartOS-Root-CA. Der zuvor
empfohlene HTTP-Aufruf auf demselben Port war falsch. Der Mempool-Dienst hatte
zunächst mehrere Blöcke Rückstand und holte nach einem Neustart auf; der Nutzer
meldet anschließend weiterhin einen HTTPS-Abruffehler aus BOLT12 Pay. Dass der
Browser die Seite öffnen kann, belegt noch nicht das Vertrauen im App-Container.
Die genaue Ursache des realen API-Abruffehlers ist ohne erfolgreichen erneuten
Abruf oder konkrete Fehlermeldung weiterhin nicht abschließend nachgewiesen.

Unter Wallet → Details → Explorer-URL ist für eine gespeicherte HTTPS-Quelle
„Lokales HTTPS-Zertifikat“ aufklappbar. Dort kann die **öffentliche Root-CA**
im PEM-Format (`.crt` oder `.pem`, eine CA, höchstens 32 KB) ausgewählt und mit
„Zertifikat vertrauen“ gespeichert werden. StartOS stellt sie unter
System → Über diesen Server zum Download bereit. Die Zertifikatsdatei wird
direkt an die authentifizierte eigene App übertragen; ein Cloudflare-Tunnel,
eine öffentliche Freigabe oder eine zusätzliche Domain sind dafür nicht nötig.

Die CA gilt ausschließlich für das konkrete gespeicherte HTTPS-Explorer-Ziel
(inklusive Host, Port und Basispfad) und Bitcoin-Netzwerk. Sie wird dauerhaft
in SQLite gespeichert und zwischen den Backend-Ansichten und Browsern geteilt.
Die Antwort enthält nur den SHA-256-Fingerabdruck, nicht den Zertifikatstext.
Die CA wird zusätzlich zum üblichen öffentlichen Vertrauensspeicher geladen;
Zertifikatsketten- und Hostnamenprüfung bleiben aktiv. Private Schlüssel,
Server-Endzertifikate ohne CA-Eigenschaft, mehrere PEM-Blöcke und ungültige
Dateien werden zurückgewiesen. Der Import ist auch bei abgeschalteten
Explorer-Abfragen möglich und aktiviert sie nicht wieder.

Gebühren, Genesis-/Adress-/Transaktions-Abfragen und WSS verwenden dieselbe
quellenspezifische TLS-Einstellung. Import oder Entfernen invalidiert laufende
alte Scans, startet den Live-Kanal neu und trennt Gebühren-Caches nach
CA-Fingerabdruck. Andere Explorer, LND-/Phoenixd-Verbindungen, Kursanbieter und
sonstige App-Verbindungen erhalten dieses Vertrauen nicht. Entfernen stellt
für diese Quelle die übliche Zertifikatsprüfung ohne zusätzliche CA wieder her.
Ein veralteter Dateiimport wird bei einem Wechsel der Ansicht verworfen;
serverseitig muss die Quelle noch mit der gespeicherten Explorer-URL übereinstimmen.

Automatisierte Prüfung mit wegwerfbaren Testzertifikaten und echten OpenSSL-
Handshakes im Speicher: zunächst nicht vertraute CA wird abgelehnt, importierte
CA ermöglicht die passende DNS-/IP-Verbindung, falscher Hostname sowie andere
Quelle/Netzwerk bleiben abgelehnt, nach Entfernen der CA schlägt die Verbindung
wieder fehl. Hinzu kommen HTTPX-/WSS-Kontext, Gebühren-Cache, API-Authentifizierung,
CSRF, Dateibegrenzung, Persistenz und UI-Import/-Entfernen. Die echte
StartOS-HTTPS-Abnahme nach dem Import ist in der folgenden Nutzerrückmeldung
dokumentiert.

Seit dem UI-Schliff vom 24.11.2026 steht bei lokalen HTTPS-Zielen ohne
zusätzliche CA direkt unter dem URL-Feld ein hervorgehobener Hinweis
„StartOS: Zertifikat einmalig hinzufügen“, mit Download-Anleitung und direktem
Button zum Import. Öffentliche HTTPS-Ziele erhalten diesen Hinweis nicht allein
wegen HTTPS. Bei einem tatsächlichen Zertifikatsfehler erscheint zusätzlich
in der On-Chain-Aktivität ein sichtbarer Hinweis außerhalb der eingeklappten
Einzahlungsdetails. Der Button öffnet die Wallet- und Zertifikatseinstellungen
und fokussiert die Dateiauswahl. Ein neuer Fehler öffnet den Importbereich
einmalig; spätere Aktualisierungen respektieren ein bewusstes Zuklappen. Nach
dem Import wird knapp bestätigt, dass das Zertifikat für diese Quelle gespeichert
ist; das behauptet keine zusätzliche Prüfung der Live-Verbindung.

Nutzerabnahme **24.11.2026, etwa 09:24 Uhr**: Die öffentliche StartOS-Root-CA
wurde erfolgreich importiert. Screenshot und Nutzerrückmeldung bestätigen den
Historienabruf über `https://192.0.2.10:63832/`; die bekannte Einzahlung von
**4.877 Sats** erscheint mit ihrer TXID und zugeordnetem, noch unbestätigtem
Splice. Damit ist der StartOS-HTTPS-Historienabruf nach CA-Import live bestätigt.
Live-Verbindung und Gebührenabruf über diese Quelle sind nicht gesondert belegt.

### Gespeicherte Phoenixd-Adressen und optionale Explorer-Historie

Die Erweiterung vom 23.11.2026 speichert bis zu 50 in der App angezeigte Phoenixd-
Empfangsadressen dauerhaft in SQLite. Passwort-/Verbindungsrevisionen ändern
ihre Zuordnung nicht: maßgeblich sind Backend-ID, Node-ID und Bitcoin-Netzwerk.
Im Empfangsdialog lassen sich gespeicherte Adressen einschließlich QR und
Kopieren erneut öffnen. Vor dieser Erweiterung angezeigte Adressen werden
nicht rückwirkend aus einem Saldo rekonstruiert. Sie können einmalig unter
On-Chain-Aktivität → Phoenixd-Einzahlungen → Gespeicherte Empfangsadressen
importiert werden. Solche Importe sind als manuell gekennzeichnet; die App
validiert Adresse und Netzwerk, behauptet aber keine vom Daemon bestätigte
Wallet-Zugehörigkeit. Entfernen ist ebenfalls möglich; anschließend werden
die Transaktionssummen aus den verbleibenden Adressen neu aufgebaut.

Seit der Vereinfachung vom 24.11.2026 gilt die Explorer-Auswahl unter
Wallet → Details für Links, Gebühren und Phoenixd-Einzahlungen gemeinsam.
Speichern übernimmt die HTTP-/HTTPS-Quelle automatisch; eine zweite Aktivierung
unter „Phoenixd-Einzahlungen“ entfällt. Quelle und „Explorer automatisch abfragen“
werden je Bitcoin-Netzwerk auf dem App-Server gespeichert und gelten für beide
Backends und alle Browser. Bei der ersten Verwendung werden bestehende private
Überwachungsquellen und ausgeschaltete Überwachung erhalten; ohne bisherige
Auswahl ist der Netzwerkstandard `mempool.space` mit automatischen Abfragen aktiv.
Regtest hat keinen öffentlichen Standard und benötigt eine eigene Quelle.
Ein veralteter Browser darf eine bereits gespeicherte Server-Auswahl nicht
überschreiben.

Der Schalter oben beendet sowohl Explorer-Gebührenabrufe als auch Einzahlungs-
und Live-Abfragen. Manuelle Gebührenraten, native Wallet-Abfragen und bewusst
geöffnete Explorer-Links bleiben nutzbar. Eine Quellenänderung bei ausgeschaltetem
Schalter schaltet ihn nicht wieder ein. Die aktuelle Phoenixd-Empfangsadresse
wird bei aktivierter Überwachung automatisch gespeichert, auch wenn der Explorer
unter LND ausgewählt wurde; der Hintergrundlauf benötigt keinen geöffneten
Browser. Bei deaktiviertem oder entferntem Phoenixd stoppt auch diese Abfrage.
Bereits laufende Antworten dürfen nach Quellenwechsel, Ausschalten oder Entfernen
der Wallet nicht nachträglich als neue Historie gespeichert werden.

Die Quelle wird vor einer Adressübertragung anhand ihres Genesis-Blocks gegen
das Wallet-Netzwerk geprüft. Historie und Status verwenden feste Esplora-GET-
Endpunkte; ergänzend kann der Mempool-Live-Kanal derselben Quelle Adressereignisse
liefern. Es gibt keine Redirects, geerbten Proxys, Browser-Cookies, Node-Zugangsdaten,
Umgehungen der TLS-Prüfung oder automatische öffentliche Ersatzquelle. Bei Fehlern bleibt
die zuvor gespeicherte Historie mit Hinweis auf ihren veralteten Stand erhalten.
Ein Quellenwechsel hat getrennte Caches und darf alte Daten nicht als frisch
von der neuen Quelle darstellen.

Der Scanner zählt nur Ausgaben, deren Skript einer gespeicherten Adresse
entspricht. Mehrere beobachtete Ausgaben derselben TX werden einmal summiert;
fremde Ausgaben erscheinen nicht. Splice-Transaktionen, die die Einzahlung
ausgeben, erzeugen keinen zweiten Eingang. TXID, stabile erste Erfassungszeit
und Historie bleiben nach Ausgabe der UTXO und nach Neustart erhalten.
Bestätigungen stammen aus TX-Status und Explorer-Blockhöhe. Bei Reorg oder
verschwundener Mempool-TX wird nicht einfach „bestätigt“ angenommen.
Die Gebühr der Einzahlung ist ausdrücklich die Sendergebühr, keine Belastung
oder Gebührenschätzung der späteren Phoenixd-Splice-Transaktion.

Begrenzt sind 50 gespeicherte Adressen, 40 Explorer-Anfragen je Durchlauf,
vier Historienseiten je Adresse und 25 Sekunden pro Durchlauf. Innerhalb dieser
Grenze stoppt das Abfragebudget nach 20 Sekunden, damit bereits gefundene
Einzahlungen noch gespeichert werden. Fehler einer einzelnen gespeicherten
Adresse verwerfen nicht die erfolgreichen Prüfungen anderer Adressen.
Manuelles „Aktualisieren“ stößt eine neue Explorer-Prüfung unabhängig von der
üblichen Cachefrist an und zeigt währenddessen einen Ladezustand.
Hintergrundabfragen teilen eine laufende Verlaufsabfrage, statt ihre Antwort
fortlaufend durch neu gestartete Anfragen zu verdrängen. Alte Seiten
werden über gespeicherte Cursor in weiteren Durchläufen nachgeladen; der Kopf
der Historie wird weiter auf neue Einzahlungen geprüft. Die Oberfläche zeigt
unvollständige oder nicht frisch geprüfte Daten an und maximal die vom
Aktivitätsaufruf angeforderte Eintragszahl. Diese Historie deckt gespeicherte
Adressen ab, nicht automatisch alle jemals von anderen Clients erzeugten
Wallet-Adressen. Ein bestätigter Explorer-Eingang ist weiterhin kein Beleg
für eine Lightning-Gutschrift; die Bestandsanzeige bleibt bei Phoenixd.

### Unbestätigte Einzahlungen und automatische Nachverfolgung

Eine Transaktion besitzt bereits vor der ersten Blockbestätigung eine TXID.
Phoenixds aggregierter Einzahlungsstand enthält diese Einzel-TXID jedoch nicht.
Für laufende Mempool-Eingänge ergänzt die App deshalb `api/v1/ws` des ausdrücklich
gewählten Explorers. Vor dem Abonnement wird dessen Genesis-Block geprüft;
WebSocket-Redirects werden abgelehnt, TLS-Prüfung bleibt eingeschaltet, und es
werden keine Node-Zugangsdaten oder Browser-Cookies übertragen.

Für die aktuell im Empfangsdialog angezeigte gespeicherte Adresse wird ein
Einzelabonnement mit `track-address` verwendet, wie in Mempools eigener
Adressansicht. Mempool 3.2.1 setzt `MAX_TRACKED_ADDRESSES` standardmäßig auf **1**;
eine Sammelanmeldung aller gespeicherten Adressen kann deshalb abgelehnt werden.
Der Fehler in der bisherigen Sammelanmeldung ist am 24.11.2026 korrigiert.
Vor dem Anzeigen eines neuen QR-Codes wird das Einzelabonnement gestartet bzw.
umgestellt; das gilt auch beim Auswählen einer früheren gespeicherten Adresse.
Alle anderen gespeicherten Adressen bleiben in der HTTP-Überwachung. Ohne
aktuellen Dialog wird bevorzugt die letzte native Empfangsadresse verwendet.

Eingehende Transaktionen werden anhand ihrer gespeicherten Ausgabeskripte geprüft
und mit TXID, Betrag, Adresse und null Bestätigungen in derselben persistenten
Historie erfasst. Es gibt eine Verbindung je Wallet/Quelle und einen begrenzten
Wiederverbindungsabstand. Größenlimits und Quelle-/Netzwerk-/Node-Zuordnung gelten
auch hier. Pausieren, Ausschalten, Adressentfernung oder Quellenwechsel dürfen
keine verspäteten Einträge erzeugen.

Der Live-Kanal liefert neu gemeldete Zahlungen ab dem aktiven Abonnement.
Schon vorher im Mempool liegende Zahlungen bleiben auf HTTP-Abfragen oder eine
bereits bekannte TXID angewiesen. „Mempool-Live-Verbindung aktiv“ zeigt eine
bestehende Verbindung in den Überwachungsdetails an; es ist keine Behauptung
vollständiger historischer Mempool-Daten. Ausfälle des Live-Kanals werden separat
angezeigt. Tatsächliche TLS-Verifikationsfehler erhalten einen Zertifikatshinweis;
die Prüfung wird dabei weder abgeschaltet noch auf einen anderen Anbieter
umgeleitet. Ein im Browser vertrautes lokales Zertifikat muss nicht automatisch
im App-Container vertraut sein.

Ist eine noch unbestätigte TXID bereits durch eine zuvor bewusst gewählte Quelle
bekannt, darf sie als Suchhinweis für den neu gewählten Explorer dienen. Es werden
höchstens fünf solche vollständigen Transaktionen pro Durchlauf nachgeladen,
weiterhin innerhalb des gemeinsamen Anfragebudgets. ID, Ausgabeskripte, Beträge
und Status werden anhand der Antwort der aktuellen Quelle neu geprüft. Ein
Anbieterwechsel übernimmt weder ungeprüfte Daten noch einen Bestätigungs- oder
Splice-Status der früheren Quelle. Das ermöglicht insbesondere die Rückkehr vom
öffentlichen Explorer zur eigenen Instanz, deren Adressliste vor der ersten
Bestätigung eventuell leer ist, die aber eine bereits bekannte TXID liefern kann.

Die Adresshistorie wird um `address/{address}/txs/mempool` ergänzt. Wird dieser
optionale Esplora-Endpunkt nicht unterstützt, wird zusätzlich ein vorhandener
`address/{address}/utxo`-Endpunkt auf unbestätigte Ausgaben geprüft; deren
Transaktionen werden über die konkrete TXID geladen und anhand der gespeicherten
Ausgabeskripte validiert. Fehlende optionale Routen werden für diese Quelle
gemerkt, statt bei jeder Adresse erneut abgefragt zu werden. Die normale
Adresshistorie läuft weiter. Eine TXID aus beiden Listen wird nur einmal erfasst,
und der Übergang von null zu einer Bestätigung behält dieselbe Historienzeile.

Meldet Phoenixd unbestätigte Einzahlungen, deren individuelle Transaktionen der
gewählte Explorer noch nicht liefert, zeigt die On-Chain-Aktivität einen
ausdrücklich als Gesamtstand von Phoenixd bezeichneten Zwischenhinweis. Er
enthält keine erfundene TXID, wird nicht als zusätzliche Transaktion gespeichert
und löst keinen Zahlungseingangs-Toast aus. Sobald die tatsächlich bekannten
Wallet-Ausgaben den gemeldeten unbestätigten Gesamtstand abdecken, verschwindet
der Zwischenhinweis zugunsten der Transaktionsdetails. Der Hinweis berücksichtigt
die Einstellung zum Verbergen des Guthabens.

Bei laufender Einzahlung oder ausstehendem Splice beträgt das Explorer-Intervall
15 Sekunden, im Ruhezustand 120 Sekunden. Ein von der Übersicht gemeldeter
Einzahlungsstand aktiviert ebenfalls die kurze Abfragefrist mit zwei Minuten
Nachlauf. Drei Einzahlungsbestätigungen beenden das Nachverfolgen nicht: Die
konkrete Splice-Transaktion muss weiterhin bestätigt werden. Ein nativer Wechsel
der Einzahlungsstufe stößt sofort eine neue Verlaufsprüfung an. Die 40-Anfragen-
und Zeitbudgets pro Durchlauf bleiben bestehen.

Die sichtbare Web-App lädt den Verlauf bei laufendem Einzahlungsprozess auch
eingeklappt nach. Die 15-Sekunden-Nachverfolgung fragt dabei keine Fiat-Kurse ab,
teilt laufende Anfragen und endet nach dem Splice-Abschluss samt Nachlauf.
Versteckte Tabs stellen ihre Browserabfragen ein; bei der Rückkehr wird sofort
aktualisiert. Die aktivierte serverseitige Überwachung bleibt davon unabhängig.
Ein frisch erkannter Splice-Abschluss kann seine Meldung direkt aus der neuen
Verlaufsantwort auslösen, statt auf den nächsten Übersichtsabruf zu warten.

Die gemeinsame Explorer-Auswahl wird beim nächsten Übersichtsabruf auch in
anderen geöffneten Browsern übernommen. Eine leere gespeicherte URL wählt bewusst
den Netzwerkstandard. Bei Ausfall eines privaten Explorers gibt es weiterhin
keinen automatischen öffentlichen Ersatz.

### Splice-in-Verlauf und Browsermeldung

Für eine ausgegebene Einzahlung ohne historischen Kanalnachweis lautet die
Kennzeichnung seit dem UI-Schliff „Einzahlung ausgegeben · Splice-Zuordnung
nicht verfügbar“. Die Details erklären, dass nachträglich hinzugefügten
Adressen der Nachweis fehlen kann, und verweisen auf das aktuelle
Lightning-Guthaben. Es wird weder ein laufender Zuordnungsversuch noch eine
bereits bewiesene Gutschrift behauptet. Beim ersten Test liegt uns zwar der
separate CSV-Abnahmenachweis vor; die App erhält dadurch keinen automatischen
Zugriff auf diese frühere, auf einem anderen Server exportierte Datei.

Die Folgeerweiterung zeigt innerhalb derselben Einzahlung die nächste Phase:
Bestätigungen abwarten, auf Kanalaktualisierung warten, Splice-TX wartet auf Bestätigung,
Splice-in bestätigt. Dazu fragt der aktivierte Watcher die ausgebende Transaktion
jedes beobachteten Einzahlungs-Outpoints ab. Ein Treffer allein genügt nicht:
Die TXID muss in `getinfo.channels[].fundingTxId` eines `Normal`-Kanals dieser
Phoenixd-Node stehen oder durch eine früher gespeicherte solche Zuordnung
belegt sein. Die geladene Funding-TX muss über den gemeldeten Input-Index exakt
diesen Outpoint mit passendem Skript und Betrag ausgeben. Für den Abschluss
muss die Funding-TX auf der Blockchain bestätigt sein. Widersprüchliche
Bestätigungsdaten, bloß ausgegebene UTXOs oder Saldosprünge erzeugen keine
Abschlussmeldung. Teilweise übernommene Ausgaben bleiben als Teilbetrag markiert.

Splice-TXID und Mining-Gebühr der gesamten Transaktion erscheinen in den
Details. Die Splice-Bestätigungszahl steht getrennt neben der bereits bestätigten
Einzahlung. Der bisherige Text „Updating Lightning channel“ wurde durch
„Splice transaction awaiting confirmation“ ersetzt. Die Gebühr wird weder als sicher von dieser Wallet bezahlter Betrag
noch als exakte Lightning-Gutschrift interpretiert. Gespeicherte Kanalzuordnungen
überleben spätere Splices und Neustarts. Eine Reorg setzt den angezeigten
Abschluss zurück; dieselbe später wieder bestätigte TX behält ihre Event-ID.
Die Outspends werden über `GET /tx/{txid}/outspends` als Liste nach Ausgabe-Index
gelesen. Der einzelne Esplora-Pfad `/outspend/{index}` wird von der geprüften
Mempool-Version nicht angeboten und darf hier nicht vorausgesetzt werden.
Mempools Bitcoin-Core- und davon abgeleitetes Electrum-Backend liefern dabei
teilweise nur `{"spent":true}` ohne `txid` und `vin`. In diesem Fall werden
die aktuellen, vom Phoenixd-Node gemeldeten Kanal-Funding-Transaktionen sowie
bereits für diesen Outpoint gespeicherte Zuordnungen auf den exakten
Einzahlungs-Outpoint geprüft. Der Eingangsindex wird aus der Funding-TX ermittelt;
Skript und Betrag müssen weiterhin übereinstimmen. Eine beliebige ausgegebene
UTXO oder ein höherer Lightning-Saldo allein erzeugen keinen Splice-Abschluss.

Empfangsadressen und TXIDs verwenden bei gesperrter oder fehlender Clipboard-API
einen selektierbaren Ersatz innerhalb des geöffneten Dialogs. Nur ein erfolgreicher
Kopiervorgang meldet Erfolg; gespeicherte Adressen haben eigene Kopierknöpfe und
bleiben auch direkt über ihren Explorer-Link erreichbar.

Neue bestätigte Zuordnungen erscheinen über die normale Wallet-Übersicht als
einmalige Browsermeldung auch bei eingeklappter On-Chain-Aktivität. Sichtbare
Ansichten teilen ihre nur aus Event-IDs bestehende Merkliste im Browserspeicher;
Web Locks verhindern parallele Toasts in mehreren Tabs, soweit verfügbar.
Versteckte Tabs konsumieren keine Meldung; verspätete Antworten eines zuvor
ausgewählten Backends dürfen keine Meldung auslösen. Ältere importierte Events
werden als Historie gemerkt, ohne erneut als aktuelle Zahlung aufzutauchen.
Ohne verfügbaren dauerhaften Browserspeicher erfolgt die Deduplizierung über
Session-/Arbeitsspeicher. Dies ist eine Meldung in der geöffneten Web-App;
Companion-/ntfy-Zustellung bei geschlossenem Browser bleibt ein separater Ausbau.

Als Vorbild wurde der öffentliche Phoenix-Android-Quellstand geprüft: In der
Übersicht sind sich bestätigende Einzahlungen und bestätigte, noch nicht in
einen Kanal übernommene Beträge getrennt. Der Zahlungsverlauf kennt den Typ
On-Chain-Einzahlung/Splice; der Hintergrunddienst reicht `PaymentReceived`
einschließlich On-Chain-Zahlungen an die normale Empfangsbenachrichtigung weiter.
Phoenixd 0.9.3 reicht diesen Event-Typ hingegen nicht über seine API weiter;
die App benutzt daher die oben beschriebene konkrete Funding-Zuordnung.

## Fiat-Anzeige

- Die kompakte Standardansicht zeigt die beiden farblich unterschiedenen
  Guthaben und die On-Chain-Aktionen. Netzwerk, Reserven, ausstehende Beträge,
  Kursquelle und Aktualisierungszeit liegen unter „Details“. Auswahlfelder
  verwenden dieselben dunklen Farben wie die übrige Pay-Oberfläche.
- Lightning-Guthaben einschließlich der Einheit verwenden wieder das
  Orange der Oberfläche (`--accent`, derzeit `#F7931A`) ohne Glow; On-Chain-Guthaben
  einschließlich der Einheit, das Ketten-SVG und der kleine Bitcoin-Marker
  verwenden ein gedecktes Mittelblau (`#6B9BD1`). Die Wallet-Fläche bleibt neutral dunkel.
  Lightning Activity steht vor On-Chain
  Activity. Die On-Chain-Liste hat ein eigenes Ketten-SVG, Transaktionskarten
  mit Richtungsanzeige, Status und Datum sowie aufklappbare Gebühren-/TXID-Details.
  Eine vollständige TXID kann mit der vorhandenen Kopierfunktion kopiert werden.
  Geöffnete Transaktionen bleiben bei Aktualisierung und Einheitenwechsel offen.
- On-Chain-Aktivität verwendet stabile Zeitpunkte und zeigt die neuesten
  Vorgänge zuerst. LND meldet bei unbestätigten Transaktionen die Erfassungszeit,
  nach Bestätigung dagegen die Blockzeit. Dieser Wechsel darf ältere Zahlungen
  nicht vor jüngere verschieben. Für neue App-Auszahlungen wird die Sendezeit
  vor dem Broadcast dauerhaft gespeichert; für beobachtete Transaktionen bleibt
  die erste bekannte Zeit erhalten. Bereits bestätigte ältere App-Auszahlungen
  können aus dem gespeicherten Auftragszeitpunkt rekonstruiert werden, falls
  noch keine Sende-/Erfassungszeit gespeichert war. Das ist deren Vorbereitungszeit,
  keine nachträglich behauptete exakte Broadcast-Zeit. Bei erstmals importierten
  bestätigten Transaktionen ohne lokalen Auftrag ist nur die gemeldete Blockzeit bekannt; eine
  frühere Erfassungszeit wird nicht erfunden. Fehlende Zeiten bleiben unbekannt.
  Die Zeitzuordnung liegt in SQLite unter Backend, Node-/Netzwerk-Fingerprint
  und TXID und überlebt Neustarts. Status, Bestätigungszahl und Beträge werden
  bei jedem Abruf weiterhin frisch vom Backend übernommen. Phoenixd behält
  seinen vorhandenen `createdAt`-Zeitpunkt.
- LND-Transaktionsdetails zeigen die von `output_details` gemeldeten Adressen
  und Ausgabebeträge. Nur explizit eigene Ausgaben werden als Empfangsadresse
  bzw. eigene Wallet-Adresse bezeichnet; eigene Ausgaben aus ausgehenden
  Transaktionen werden nicht pauschal als Wechselgeld interpretiert.
  Bei Eingängen erscheinen ausschließlich explizit eigene Empfangsadressen.
  Fremde und nicht zugeordnete Ausgaben werden auch nicht in einem Untermenü
  angezeigt; die vollständige Transaktion bleibt über den TXID-Link erreichbar.
  Meldet LND keine explizit eigene Adresse, erscheint „Empfangsadresse nicht verfügbar“.
  Bei Ausgängen stehen die fremden Zieladressen zuerst, eigene bzw. nicht
  zugeordnete Ausgaben im eingeklappten Bereich. Da LNDs Ausgabedetails keinen
  eindeutigen Wechselgeldstatus melden, bleibt die Bezeichnung neutral;
  der eingeklappte Hinweis nennt Wechselgeld als eine mögliche Zuordnung.
  Beide Klappzustände bleiben bei Aktualisierung, Einheiten- und Sprachwechsel erhalten.
  Ältere `dest_addresses` bleiben ohne Besitzzuordnung und ohne erfundene
  Ausgabebeträge. Bei Ausgängen sind sie im eingeklappten Bereich verfügbar;
  bei Eingängen werden sie nicht als eigene Empfangsadressen ausgegeben.
  Fehlen Adressdaten, benennt die Oberfläche das ausdrücklich.
  Unter Wallet-Details erscheinen die unbestätigten Eingänge der geladenen
  Aktivität mit den zugeordneten eigenen Empfangsadressen. Sichtschutz und
  Einklappen entfernen auch diese Angaben; ein Backendwechsel leert sie.
- TXIDs in der Übersicht und den Details sowie Transaktions- und
  Empfangsadressen sind anklickbar. Standard ist `https://mempool.space/`;
  Testnet, Testnet4 und Signet erhalten ihren passenden Netzwerkpfad.
  Unter Wallet → Details → Explorer-URL kann eine eigene HTTP-/HTTPS-Basis-URL
  mit optionalem Unterpfad gespeichert werden. Sie überschreibt den Standard
  für das jeweilige Netzwerk und wird auf dem App-Server gespeichert. Leer lassen
  und speichern stellt den Standard wieder her. Regtest benötigt einen eigenen
  Explorer und erhält keinen öffentlichen Mainnet-Link.
  Zugangsdaten, Query-Parameter, Fragmente und andere URL-Schemata werden
  abgelehnt. Ein ungültiger gespeicherter Override führt nicht zu einem
  stillen Rückfall auf einen öffentlichen Explorer. Browser-Speicherung ist für
  das Beibehalten dieser Auswahl nicht erforderlich. Bei aktiven automatischen
  Abfragen werden Gebühren sowie gespeicherte Phoenixd-Adressen und deren
  Transaktionen ausschließlich beim ausgewählten Explorer geprüft. Der gemeinsame
  Schalter in den Wallet-Details beendet diese Abfragen.
  Links öffnen mit `noopener`, `noreferrer` und ohne Referrer in einem neuen Tab.
- Die Wallet zeigt den tatsächlichen Node-Alias und einen kleinen Punkt in der
  von LND gemeldeten Node-Farbe. Die vollständige Node-ID steht unter „Details“.
  Die Daten kommen aus der bereits verwendeten authentifizierten Node-Abfrage;
  nicht gemeldete Alias-/Farbwerte werden nicht erfunden. Phoenixd zeigt seine
  Node-ID in den Details, ohne einen LND-Alias oder dessen Farbe zu übernehmen.
- Anzeigeeinheit `sats`, `BTC` oder `fiat`, Währung und bevorzugte Kursquelle werden lokal im Browser
  gespeichert. Guthaben, Empfangsadressen und UTXOs werden nicht dort gespeichert.
- Das Augensymbol verbirgt Wallet-Guthaben mit gleich langen Platzhaltern. Dabei
  werden auch exakte Sats aus Tooltips, Beträge aus der Aufschlüsselung sowie
  Node-Alias, Farbpunkt und Node-ID aus der Darstellung entfernt;
  es wird nicht nur ein CSS-Unschärfefilter über lesbare Zahlen gelegt.
  Der Wallet-Titel klappt den gesamten Inhalt einschließlich Auswahlfeldern
  und Aktionen ein. Beide Einstellungen werden pro Browser gespeichert und
  gelten für beide Backends. Ein früher Bootstrap im Seitenkopf setzt die
  Darstellung vor dem ersten Rendern; der Controller liest die Einstellungen
  vor der ersten Guthabenabfrage. Backend-, Sprach-, Einheiten- und Kurswechsel
  heben den gewählten Sichtschutz nicht auf.
- Sats bleiben die Vorgabe. Fiatbeträge verwenden die üblichen Nachkommastellen
  der Währung, bei EUR/USD zwei. Positive Beträge unter einem halben Cent stehen
  als „< 0,01 €“ statt als null Euro da; exakte Sats bleiben unverändert verfügbar.
- Neben jedem Satsbetrag in Lightning Activity steht der **aktuelle** Fiatwert.
  Der **historische** Wert, dessen UTC-Stichtag, Quelle und Kursbasis erscheinen
  getrennt in den aufklappbaren Zahlungsdetails. Ein fehlender historischer Kurs
  entfernt oder verändert den aktuellen Gegenwert nicht.
- EUR/USD sind auch bei einem Ausfall des Kursanbieters wählbar. Weitere
  Fiatwährungen kommen aus der Schnittmenge der CoinGecko-Währungsliste und den
  im Server gepflegten ISO-Fiat-Codes. Krypto-/Metall-Einheiten werden ausgefiltert.
- Als bevorzugte Quelle sind Kraken (Vorgabe), Coinbase, CoinGecko und Automatik
  wählbar. Bei Ausfall oder fehlenden Daten folgt die nächste verfügbare Quelle:
  zuerst die gewählte Quelle, dann die übrigen in der Reihenfolge Kraken,
  Coinbase, CoinGecko. Automatik beginnt mit Kraken. Die tatsächlich verwendete
  Quelle und ein abweichender Fallback stehen ausdrücklich in den Details.
- Kraken verwendet den öffentlichen Ticker (`XBT`/Fiat); Coinbase den öffentlichen
  Exchange-Ticker (`BTC`/Fiat). Beide benötigen für diese Kursdaten kein Konto
  und keinen API-Schlüssel. Optionale `COINGECKO_API_KEY`-Zugangsdaten werden
  als Demo-API-Schlüssel nur serverseitig verwendet. Es werden keine Adressen, TXIDs oder
  Zahlungsbeträge an den Kursanbieter geschickt.
- Kurse stehen dauerhaft in SQLite unter `(provider, currency, day)`. Bestehende
  alte Kurse werden als CoinGecko-Kurse übernommen und nie als Kraken umbeschriftet.
  Aktuelle Kurse
  werden fünf Minuten gecacht, abgeschlossene historische Tage bis zu einem Jahr,
  der heutige Tageskurs eine Stunde. Fehlende aktuelle Kurse werden 60 Sekunden,
  fehlende historische Kurse eine Stunde negativ gecacht. Vorübergehende Fehler
  sperren für 60 Sekunden nur den betroffenen Anbieter; nicht unterstützte
  Währungspaare sperren nicht dessen andere Währungen. Fallback- und bevorzugte
  Quelle teilen keinen Kurseintrag, sodass die bevorzugte Quelle nach Erholung
  wieder angefragt werden kann.
- Für abgeschlossene Zahlungen gilt der UTC-Tag von `settled_at`, ersatzweise
  `created_at`. Ohne brauchbaren Zeitstempel oder historischen Kurs gibt es
  keinen Fiatwert. Der heutige Kurs ersetzt keinen fehlenden historischen Kurs.
- Die erste Historienansicht lädt höchstens vier noch ungecachte Tage pro
  Anfrage und lädt weitere Seitenwerte anschließend nach. Die Sats-Historie
  bleibt dabei sofort nutzbar. Ein historischer Abruf liefert Kurse mehrerer
  Währungen und wird entsprechend gemeinsam gespeichert.
- Kraken- und Coinbase-Historie verwenden den ersten Handelspreis der exakt
  passenden UTC-Tageskerze als Tagesreferenz; CoinGecko seinen Tages-Snapshot.
  Die Kursbasis wird in den Zahlungsdetails benannt. Es wird kein unvollständiger
  Tages-Schlusskurs als fertiger Kurs ausgegeben. Kraken liefert höchstens die
  letzten 720 Kerzen; eine zurückgegebene Kerze eines anderen Tages wird
  verworfen und kann durch einen anderen Anbieter ersetzt werden. Coinbase-Abfragen
  werden auf einen Tag begrenzt, und auch dort wird der Zeitstempel exakt geprüft.
- Kursanbieter können ältere Tage je nach Zugangsmodell ausschließen. Das ist
  ein fehlender Kurs, kein Fehler in der Sats-Historie.
- Zahlungsbeträge und Gebühren bleiben als Integer in Sats/Millisats erhalten.
  Serverberechnungen für Fiat verwenden `Decimal`; BTC wird aus ganzen Sats formatiert.

## Aktuelle Gebührenvorschläge und UTXO-Abfrage

Der Sendedialog lädt die Gebührenempfehlungen der bereits gewählten
Mempool-Instanz über den authentifizierten, CSRF-geschützten Endpunkt
`POST /api/wallet/fees`. Ohne Override wird die zum Backend-Netzwerk passende
`mempool.space`-API verwendet; ein eigener HTTP-/HTTPS-Server erhält keinen
stillen öffentlichen Fallback. Mempool-Sprachpfade wie `/de/` werden beim
API-Aufruf entfernt, Reverse-Proxy-Unterpfade bleiben erhalten.

Die Oberfläche bietet schnellste, mittlere, langsame und sparsame Priorität
sowie manuelle Eingabe. Quelle, Abrufzeit, verfügbare Mindestgebühr und die
aktuellen Empfehlungen in sat/vB sind sichtbar. Vorgabe ist mittlere Priorität.
Die ausgewählte Rate bleibt frei editierbar; eine Eingabe schaltet auf
„Manuell“. Weder eine verspätete Antwort noch Aktualisieren oder Sprachwechsel
überschreiben eine manuelle Rate. Nach der Zahlungsvorschau bleiben deren
serverseitig gebundene Gebühren unverändert.

Die aktuellen Backend-Sendeverträge verwenden ganze sat/vB. Gebrochene
Empfehlungen werden deshalb ausdrücklich aufgerundet, während der originale
Vorschlagswert in der Auswahl erhalten bleibt. Daten werden nach Netzwerk und
API-URL höchstens 60 Sekunden zwischengespeichert; im offenen Sendedialog wird
bei Bedarf erneut geladen. „Gebühren aktualisieren“ umgeht den Cache.
Bei Ausfall oder ungültigen Empfehlungen bleibt manuelle Eingabe möglich.

Nur der feste Lese-Endpunkt `/api/v1/fees/recommended` wird abgerufen, mit
Zeitlimit, begrenzter Antwortgröße und ohne Weiterleitungen. Es werden keine
Wallet-Adressen, Transaktionen, Cookies oder LND-/Phoenixd-Zugangsdaten an den
Gebührenserver gesendet. Die eigene Instanz muss vom Pay-Server erreichbar sein;
für HTTPS gilt dessen normale Zertifikatsprüfung, einschließlich einer bei
Bedarf eingerichteten eigenen CA-Vertrauenskette.

Die manuelle Live-Prüfung fand einen Fehler in den LND-UTXO-Abfragen:
`ListUnspent` (`/v2/wallet/utxos`) und `ListLeases`
(`/v2/wallet/utxos/leases`) erfordern beide **POST**. Die zuvor verwendeten
GET-Aufrufe sind korrigiert; die Transport-Fixtures weisen GET nun mit 405
zurück und prüfen den Request-Body. Fehlende LND-Leserechte erhalten eine
spezifische Rückmeldung. Der spätere erfolgreiche manuelle Sendetest ist unten
in der Live-Abnahme dokumentiert.

Manuelle Rückmeldung am 22.11.2026 nach dem Fix: UTXO-Liste und Auswahl sowie
manuelle Gebühreneingabe funktionieren. Gebührenempfehlungen werden sowohl
von `mempool.space` als auch von der eigenen Umbrel-Mempool-Instanz über deren
HTTP-Zugang übernommen. Beim HTTPS-Zugang von Umbrel und beim getesteten
StartOS-HTTPS-Zugang schlug der Gebührenabruf bislang fehl, während die Links
im Browser funktionierten. Die konkrete TLS-/HTTP-/Verbindungsursache ist
noch nicht durch einen ausgelesenen Fehler aus dem laufenden Pay-Container
belegt. Ein Zertifikatsproblem im Container ist eine Vermutung, keine bestätigte
Diagnose. Für den anschließenden erfolgreichen Vorschau-/Sendetest wurde der
funktionierende HTTP-Zugang verwendet; Einzelheiten stehen in der Live-Abnahme.

## Gebühren zusätzlich oder vom Betrag abziehen

Standardmäßig erhält der Empfänger den eingegebenen Betrag; die Netzwerkgebühr
kommt zusätzlich hinzu. Im LND-Sendedialog kann ausschließlich für diese Zahlung
„Gebühr vom Betrag abziehen“ angekreuzt werden. Die Auswahl ist bei jeder neuen
Zahlung wieder ausgeschaltet und wird nicht als Browser-Voreinstellung gespeichert.
Die eingeschaltete Option bezeichnet das Betragsfeld als Gesamtbetrag inklusive
Gebühr. Die Vorschau trennt eingegebenen Gesamtbetrag, tatsächlichen
Empfängerbetrag, Netzwerkgebühr und Gesamtbelastung. Beispiel: Bei 5.000 Sats
inklusive einer tatsächlichen Gebühr von 141 Sats erhält der Empfänger 4.859 Sats.

Der Server berechnet den Empfängerbetrag aus den tatsächlich finanzierten,
unsignierten LND-PSBTs. Er beginnt mit einer nach Standard-Relay-Regeln nicht
zu kleinen Empfängerausgabe und fordert höchstens acht Vorschauen an, bis
Empfängerbetrag plus tatsächliche Gebühr exakt dem eingegebenen Gesamtbetrag
entsprechen. Vor jeder weiteren Vorschau werden die eigenen Leases der
verworfenen Transaktion freigegeben. Automatische Coin Selection bleibt dabei
bei LND; eine Probe mit wenigen Inputs darf später weitere Inputs auswählen.
Eine manuelle Auswahl wird bei jedem Schritt exakt eingehalten. So kann auch
eine gewählte UTXO vollständig einschließlich Gebühr ausgegeben werden.
Diese Vorschauen signieren oder veröffentlichen nichts und kosten keine
Transaktionsgebühr.

Reicht der verbleibende Empfängerbetrag nicht für eine gültige Ausgabe, kann
Wechselgeld nicht als gültige Ausgabe erstellt werden oder lässt sich der
Gesamtbetrag nicht stabil einhalten, wird die Vorbereitung mit einer konkreten
Rückmeldung abgebrochen. Die App überschreitet das Budget nicht und lässt keine
verworfene Reservierung absichtlich bestehen. Der endgültige Empfängerbetrag,
die Gebührenbehandlung und der eingegebene Betrag sind an den gespeicherten Token
gebunden. Ändert sich die Gebühr bei der Bestätigung, muss eine neue Vorschau
erstellt werden; der bestätigte Empfängerbetrag wird nicht stillschweigend gekürzt.

Bei einer BIP21-Anforderung mit festem `amount` ist die Checkbox deaktiviert;
auch die API lehnt Gebührenabzug in diesem Fall ab. Der vorgegebene
Empfängerbetrag bleibt verbindlich. Phoenixd bietet im geprüften `sendtoaddress`
weder einen Gebührenabzugsparameter noch eine genaue Splice-out-Gebührenvorschau.
Die Option wird dort ausgeblendet und serverseitig abgelehnt.

## Bestätigung, Reservierung und Wiederaufnahme

Alle `/api/wallet/*`-Routen verlangen die bestehende Pay-Anmeldung.
Schreibende Routen prüfen zusätzlich den bestehenden CSRF-Token. Erfolgreiche
Antworten sind `no-store`. Öffentliche Alias-, LNURL- und Discovery-Antworten
enthalten keine neuen Wallet-Daten.

`prepare` speichert einen zufälligen Bestätigungstoken und eine eindeutige
Request-ID in SQLite. Gespeichert werden Backend-Zuordnung, Node-Identität,
Netzwerk, Phoenixd-Verbindungsrevision, Ziel, eingegebener und tatsächlicher
Empfängerbetrag, Gebührenbehandlung, Gebührenrate, verfügbare
Gesamtgebühr und gewählte Inputs. `confirm` akzeptiert ausschließlich Token und
Backend-ID; zusätzliche Betrags-/Adressfelder werden abgelehnt. Ein
Backend-/Node-/Netzwerkwechsel macht eine alte Bestätigung unbrauchbar.
Die Vorschau läuft nach fünf Minuten ab.

Beim Wechsel zu „Neue Zahlung“ wird der vorherige Dialog sofort geschlossen
und aus der Seite entfernt, bevor das neue Formular dieselben Element-IDs
anlegt. Das nachgelagerte native Schließen-Ereignis darf kein neues Formular
entfernen oder dessen Auftrag abbrechen. Eine unveröffentlichte Vorschau wird
nur anhand des zum geschlossenen Dialog gehörenden Tokens abgebrochen.
Verspätete Statusantworten werden nur im ursprünglichen Dialog und beim noch
passenden Auftrag übernommen. Der QR-Scanner darf seinen Dialog weiterhin
vorübergehend schließen und anschließend wieder öffnen.

LND finanziert eine **unsignierte** Transaktion mit `FundPsbt.raw`.
Eine eigene zufällige 32-Byte-Reservierungskennung und eine sechsminütige
Lease begrenzen die Reservierung auf diesen Auftrag. `coin_select` wird nicht
verwendet. Bei vorgegebenen Inputs darf LND weder weitere UTXOs ergänzen noch
Ersatz auswählen. Der Server prüft die tatsächlichen Inputs, Empfängerausgabe,
Inputwerte, Gesamtgebühr und Leases des PSBT.

Beim Bestätigen gibt die App nur die eigenen Leases frei und lässt denselben
vollständigen Inputsatz atomar erneut finanzieren. Damit erkennt LND inzwischen
ausgegebene oder fremd gesperrte UTXOs und unzureichende Mittel einschließlich
Gebühren. Eine abweichende Gesamtgebühr verlangt ebenfalls eine neue Vorschau.
Vor Veröffentlichung werden Outputs, Inputs, Sequenzen, Version und Locktime
der finalisierten Transaktion nochmals mit der Vorschau verglichen. Die TXID
und die fertige Transaktion werden vor dem Broadcast gespeichert.

Der persistierte Zustand `sending` wird atomar beansprucht. Wiederholte Klicks,
parallele Bestätigungen und Wiederholungen nach einem Neustart senden denselben
Auftrag nicht erneut. Bei einem Timeout nach dem Start der Übermittlung bleibt
der Auftrag unklar, bis der Backend-Status geprüft wurde. Eine unklare Sendung
blockiert weitere neue On-Chain-Sendungen aus diesem Backend. Bekannte TXIDs
werden mit der Backend-Historie abgeglichen.

Phoenixd hat für `sendtoaddress` weder einen Idempotenzschlüssel noch ein
Vorschau-/Signaturverfahren. Der Wrapper speichert deshalb dieselbe Bindung vor
dem einzigen Aufruf und prüft anschließend die Historie. Fehlt nach einem
Timeout die zurückgelieferte TXID, reichen gleicher Betrag und ähnliche Uhrzeit
nicht für eine sichere Zuordnung, weil die geprüfte Historie keine Zieladresse
liefert. Der Auftrag bleibt dann gesperrt und wird nicht automatisch wiederholt.
Eine automatische oder administrative Entsperrung unklarer Phoenixd-Aufträge ist
bewusst nicht implementiert; dafür wäre zuerst eine verlässliche Zuordnung nötig.

Offene Aufträge sind über `/api/wallet/intents` auch ohne Browser-Session-Storage
wieder auffindbar. Die Pay-Ansicht nimmt sie beim Öffnen des Sendedialogs auf.
Das Schließen einer noch unbestätigten Vorschau storniert sie und gibt ihre
eigenen Reservierungen frei. Backendwechsel entfernen Adresse, UTXOs und alte
Bestätigungsansicht aus dem UI; verspätete Antworten überschreiben die neue
Wallet nicht.

## Versionen, API-Rechte und tatsächlich durchgeführte Prüfungen

| Backend | Referenz/Version | Hier geprüft | Nicht hier durchgeführt |
| --- | --- | --- | --- |
| LND | API-Vertrag v0.20.0-beta (`WalletKit` mit `custom_lock_id`); REST/PSBT | Isolierte HTTP-Fixtures, ASGI-Zahlungsablauf, Reservieren/Freigeben, exakte Inputs, Signatur-Ausgabeprüfung, Broadcast-/Timeout-Zustände | Laufender LND-Daemon, echte Signaturen, Regtest-Blockbestätigung, Hardware-/Store-Paket |
| Phoenixd | Quellcode der Tags v0.9.0 und v0.9.1; deren `Api.kt` ist identisch | Version-/Rechteprüfungen, HTTP-Formular/Plaintext-Vertrag, Swap-in-Stände, Splice-out und Timeout in isolierten Fixtures | Laufender Phoenixd-Daemon, tatsächlicher Swap-in/Splice-out, LSP-Abwicklung |
| Vor 0.9.0 / fehlende Phoenixd-Endpunkte | Ungeprüfte Varianten | Verständliche Ablehnung der On-Chain-Funktion; keine Sendung | Behauptete Unterstützung älterer oder abweichender APIs |

Zusätzliche manuelle Nutzerabnahme am 22.11.2026: LND **0.21.8-beta**, Mainnet
(Version/Netzwerk im Screenshot sichtbar). Die Empfangsadresse wurde über Zeus
dem Wallet zugeordnet. Ein echter Eingang von **10.000 Sats** erschien als
unbestätigtes Guthaben und als eingehende unbestätigte Transaktion in der
On-Chain-Aktivität. Anschließende Nutzer-Screenshots zeigen dieselbe Zahlung
als bestätigt mit zunächst einer, später vier Bestätigungen; das unbestätigte Guthaben ist auf null
gefallen und der Betrag im bestätigten Guthaben enthalten. Damit ist der
manuelle LND-Empfang einschließlich Statuswechsel geprüft. Der Nutzer hat
auch die korrekte Empfangsadresse, die Links zu `mempool.space` und den Override
zu seiner eigenen HTTP-Mempool-Instanz als erfolgreich geprüft gemeldet.
Der Nutzer hat auch die gruppierte Darstellung weiterer Ausgaben geprüft und
die zusätzliche Ausgabe im Sender-Wallet als dessen Wechselgeld identifiziert.
Auf Wunsch werden fremde Ausgaben bei Eingängen nun vollständig aus der Ansicht
entfernt. Diese letzte Vereinfachung bei Eingängen ist weiterhin separat zu prüfen.
Eine LND-Auszahlung mit manueller UTXO-Auswahl und Gebührenabzug wurde inzwischen
erfolgreich vom Nutzer abgenommen; Einzelheiten stehen in der Live-Abnahme.
Für Phoenixd liegt hier noch kein abgeschlossener manueller
Swap-in-/Splice-out-Nachweis vor. Zusätzliche Nutzer-Screenshots vom
22.11.2026 zeigen **0.9.3-66420de**, Mainnet: Backendwechsel, Wallet-Übersicht
mit separat angezeigtem Gebührenkredit, Empfangsdialog mit Swap-in-Adresse/QR
und Explorer-Link funktionieren laut Nutzer. Der angezeigte Gebührenkredit
beträgt null; die Ursache eines früher höheren Guthabens ist damit nicht
geklärt. Eine Splice-out-Vorschau für 1.000 Sats bei 1 sat/vB zeigt den Hinweis
auf die fehlende Gebührenschätzung. Eine tatsächliche Phoenixd-Einzahlung oder
Auszahlung war zu diesem Zeitpunkt noch nicht gemeldet.

Am 23.11.2026 hat der Nutzer die laufende Phoenixd-Instanz direkt per `curl`
auf dem tatsächlich konfigurierten lokalen API-Port **2121** abgefragt.
`getinfo` meldet dieselbe Node-ID wie die App, Mainnet und **0.9.3-66420de**.
Die aktuelle `getswapinaddress`-Adresse mit Index 1 stimmt mit dem Empfangsdialog
überein. `getbalance` bestätigt **76.351 Sats** Lightning-Guthaben,
`feeCreditSat: 0` und alle drei Swap-in-Stände mit null. Damit sind
Node-Zuordnung, Empfangsadresse und Guthabenanzeige direkt gegen den Daemon
abgeglichen. Der Nullwert erklärt weiterhin nicht, was mit früherem
Gebührenkredit geschehen ist. Die anschließende Einzahlung ist unten separat
protokolliert; zu diesem Zeitpunkt war ein abgeschlossener Swap-in oder
Splice-out noch nicht belegt.

Anschließende Nutzer-Screenshots am 23.11.2026, 09:48/09:49 Uhr: Eine echte
Einzahlung von **10.000 Sats** auf die abgeglichene Phoenixd-Swap-in-Adresse
erscheint sowohl im Mempool-Explorer als auch in der App als unbestätigter
Einzahlungsstand. Die App zeigt **76.372 Sats** Lightning-Guthaben und weiterhin
null Gebührenkredit. Dies ist der Ausgangsstand für den folgenden Swap-in;
die Differenz zum früheren API-Abgleich wird nicht als Swap-in-Gutschrift gewertet.
Die im Explorer sichtbaren **330 Sats** sind die Gebühr der Einzahlung, kein
Voranschlag für die separate Splice-Transaktion. Bestätigungswechsel, Splice-in
und tatsächliche Lightning-Gutschrift waren zu diesem Zeitpunkt noch offen.

Die leere On-Chain-Aktivitätsliste beim Phoenixd-Eingang wurde damit ebenfalls
live beobachtet. Sie ist eine Grenze der geprüften API: `payments/incoming`
filtert On-Chain-Eingänge aus; `getbalance.swapIn` stellt nur Summen bereit.
Auch nach Bestätigung ist daher über diese API kein einzelner Einzahlungs-Eintrag
mit TXID zu erwarten. Der Hinweis zur eingeschränkten Historie ist im Screenshot
sichtbar. Die bestätigte Erkennung des Einzahlungsstands ersetzt keinen
Nachweis eines abgeschlossenen Splice-in.

Weitere Nutzer-Screenshots um 09:55 Uhr zeigen dieselben 10.000 Sats unter
„Awaiting more confirmations“, unbestätigt null und weiterhin 76.372 Sats
Lightning-Guthaben. Damit wurde auch die nächste gemeldete Swap-in-Stufe live
beobachtet. Der Nutzer meldet eine Bestätigung. Die anschließend implementierte
Explorer-Ergänzung wurde zunächst gegen isolierte Fixtures getestet; die
anschließende manuelle Abnahme ist unten dokumentiert.

Nutzerabnahme nach Neubau um 10:40 Uhr: Die eigene Umbrel-Mempool-Instanz über
HTTP ist als Überwachungsquelle aktiv, die zuvor verwendete Adresse wurde
manuell importiert. Die vorhandene **10.000-Sats**-Einzahlung erscheint mit TXID,
Empfangsadresse, Sendergebühr **330 Sats** und **vier Bestätigungen** in der
On-Chain-Aktivität. Der Nutzer bestätigt das Auf-/Zuklappen der Überwachung und
der Ansicht. Damit ist die Explorer-Ergänzung mit dieser Einzahlung live abgenommen.
QR/Kopieren einer alten Adresse, Neustartpersistenz und Fortführung bei
geschlossenem Browser bleiben separat zu bestätigen.

Der Screenshot um 10:41 Uhr zeigt anschließend **86.202 Sats** Lightning-Guthaben
und **0 Sats** On-Chain-Einzahlungen. Gegenüber dem vorherigen Stand von
76.372 Sats sind das **9.830 Sats** mehr. Ohne weitere zwischenzeitliche Zahlungen
ist das mit **170 Sats** Splice-Kosten vereinbar. Diese Rechnung wurde anschließend
über den vom Nutzer bereitgestellten Phoenixd-CSV-Export direkt bestätigt:
Eintrag `swap_in`, `amount_msat=9830000`, `mining_fee_sat=170`,
`service_fee_msat=0`, `fee_credit_msat=0`, mit konkreter Splice-TXID.
Der CSV-Zeitpunkt ist **23.11.2026, 10:14:51 MEZ**. Damit sind Gutschrift und
Gebühren unabhängig von weiteren zwischenzeitlichen Zahlungen belegt.

Quellprüfung Phoenixd 0.9.3: `PaymentEvents.PaymentReceived` mit einem
`OnChainIncomingPayment` wird im Daemon als `received on-chain payment` mit
Betrag und Gebühren protokolliert. Der API-Event-Stream übernimmt dagegen nur
`LightningIncomingPayment`; auch WebSocket und Webhook liefern daher kein
entsprechendes Splice-in-Ereignis. Der CSV-Writer exportiert `OnChainIncomingPayment`
als Typ `swap_in` mit `amount_msat`, `mining_fee_sat`, `service_fee_msat` und
`tx_id`. `phoenix-cli exportcsv` bzw. `POST /export` erzeugen die Datei lokal
auf dem Phoenixd-Server; der HTTP-Endpunkt liefert den Dateipfad, nicht die
CSV-Daten zum Fernabruf. Das ist ein möglicher manueller Nachweis, aber keine
bereits implementierte Quelle für automatische App-Benachrichtigungen.

Die anschließend implementierte Folgeerweiterung gleicht die gespeicherten
Einzahlungs-Outpoints mit ausgebender TX und Phoenixd-`fundingTxId` ab; ihre
automatische Statusanzeige und Browsermeldung sind in isolierten Tests geprüft.
Die Live-Abnahme dieser neuen Erkennung steht noch aus. Der CSV-Export ist
manueller Abnahmenachweis; er wird nicht automatisch von einem fremden
Server-Dateisystem gelesen und enthält keine fest eingetragenen Nutzerwerte.

Zweiter Live-Test am 23.11.2026, noch vor dem nächsten Neubau: Um 11:18 Uhr
meldet Phoenixd weitere **10.000 Sats unbestätigt** bei unverändert 86.202 Sats
Lightning-Guthaben. Um 11:26 Uhr meldet Phoenixd „Awaiting more confirmations“
mit 10.000 Sats; die neue Einzahlung erscheint inzwischen auch im Explorer-Verlauf.
Beide Verlaufseinträge tragen „Splice-in status not currently verified“.
Das belegt die inzwischen erkannte Einzahlung, aber keinen geprüften Splice-Status.
Die genaue Ursache der anfänglichen Verzögerung ist damit noch offen.
Quellprüfung und Regressionstest belegen zusätzlich den inkompatiblen einzelnen
Outspend-Pfad; korrigiert sind nun der Listen-Endpunkt, die Kopierfunktion und
die Aktualisierungsabläufe. Ihre Live-Abnahme nach Neubau steht noch aus.

Rückmeldung und Screenshots um 11:31 Uhr nach dem Neubau: Der Refresh zeigt
einen laufenden Abruf. Die neue 10.000-Sats-Einzahlung erscheint mit einer
Bestätigung und nun dem konkreten Status „Waiting for deposit confirmations“;
die Sendergebühr beträgt 156 Sats. Phoenixd meldet weiterhin 10.000 Sats in der
Stufe „Awaiting more confirmations“ bei 86.202 Sats Lightning-Guthaben.
Damit ist die Wartephase für die neue Einzahlung live sichtbar. Beim älteren
Eintrag ist der Splice-Status weiterhin ungeprüft; Abschlussmeldung, tatsächliche
Kanalübernahme und die korrigierte Kopierfunktion sind noch nicht live abgenommen.

Um 11:33 Uhr zeigen die Nutzer-Screenshots 96.032 Sats Lightning-Guthaben und
null On-Chain-Einzahlungen, bei drei Bestätigungen der neuen Einzahlung.
Die App zeigt trotzdem einen ungeprüften Splice-Status und keine Abschlussmeldung.
Der anschließende rein lesende Aufruf des Nutzers an seinen eigenen Mempool
liefert für die Einzahlung `[{"spent":false},{"spent":true}]`. Damit ist die
fehlende `txid`/`vin`-Information live belegt, die die bisherige Auswertung
als Fehler behandelt. Der Regressionstest bildet diesen Antworttyp einschließlich
Ausgabe-Index 1 nach; die angepasste Zuordnung verwendet die echte Kanal-Funding-
TXID aus dem Backend. Eine Live-Abnahme dieser Korrektur steht noch aus.

Live-Abnahme nach dem nächsten Neubau um 11:41 Uhr: Die neue 10.000-Sats-
Einzahlung zeigt nun „Splice-in confirmed“ in Grün sowie einen sichtbaren
grünen Abschluss-Toast. Die Details enthalten eine konkrete Splice-TXID und
170 Sats Mining-Gebühr der gesamten Splice-Transaktion. Der vom Nutzer geöffnete
Link führt zur selben Transaktion auf seinem eigenen HTTP-Mempool; dort sind
zwei Bestätigungen und ebenfalls 170 Sats Gebühr sichtbar. Die Einzahlung selbst
hat zu diesem Zeitpunkt fünf Bestätigungen und weiterhin die separate
Sendergebühr von 156 Sats. Damit sind Funding-Zuordnung, Abschlussanzeige,
Browsermeldung und eigener Explorer-Link für diese Einzahlung live belegt.
Wiederholungsfreiheit der Meldung nach erneutem Refresh/Neustart sowie die
Companion-Zustellung sind damit nicht zusätzlich abgenommen.

Ein weiterer Nutzertest meldet anschließend erneut einen erst nach der ersten
Bestätigung sichtbaren Einzeltransaktionseintrag. Vor dem rein lesenden API-
Abgleich war diese Einzahlung bereits bestätigt; die konkrete Explorer-Antwort
im unbestätigten Zustand liegt daher nicht vor. Nachfolgend ergänzt und isoliert
geprüft wurden die separaten Mempool-/UTXO-Abfragen, die ehrliche native
Zwischenanzeige und die automatische Nachverfolgung einschließlich eingeklapptem
Verlauf. Eine Live-Abnahme dieser neuen Abläufe bei null Bestätigungen bleibt offen;
hierfür wurde keine weitere Testüberweisung angefordert oder ausgelöst.

Nutzer-Rückmeldung und Screenshot am Morgen des 24.11.2026: Nach nächtlichem
Ausschalten und Wiederanlauf erscheinen die zuletzt beobachteten Einzahlungen
von 5.000 und 10.000 Sats als „Splice-in bestätigt“; der Nutzer meldet auch einen
Abschluss-Toast. Damit ist die Fortsetzung nach der Unterbrechung für diese
Einträge live belegt. Der älteste, vor Einführung der Zuordnung abgeschlossene
Eingang bleibt ausdrücklich ohne behaupteten Kanalnachweis. Die vorherige
5.000-Sats-Einzahlung war zunächst nur als nativer unbestätigter Gesamtstand
sichtbar. Das belegt die Zwischenanzeige, aber noch keine Live-Abnahme einer
konkreten TXID bei null Bestätigungen. Der anschließend ergänzte Mempool-Live-
Kanal und die präzisere Splice-Beschriftung sind automatisiert geprüft; ihre
Live-Abnahme auf dem eigenen Explorer steht noch aus.

Nutzervergleich am 24.11.2026, etwa 08:42–08:48 Uhr: Eine weitere Einzahlung
von **4.877 Sats** ist im eigenen Mempool-Frontend mit TXID, **0 Bestätigungen**
und **123 Sats Sendergebühr** sichtbar. Der vom Nutzer ausgeführte Abruf
`/api/address/<Empfangsadresse>/txs` derselben privaten Instanz liefert zu diesem
Zeitpunkt jedoch `[]`. Nach bewusstem Wechsel zu `mempool.space` zeigt die App
den Eingang korrekt mit null Bestätigungen und Empfangsadresse. Beim Wechsel
zurück verschwindet er wieder aus der damaligen quellenspezifischen Ansicht.
Damit ist die konkrete Null-Bestätigungs-Anzeige über `mempool.space` live
abgenommen; die private Live-Anbindung ist damit noch nicht abgenommen.

Zusätzlich liefert ein versuchsweise gewählter StartOS-HTTPS-Explorer einen
Abruffehler. Dessen Ursache (Erreichbarkeit, Zertifikat oder anderer Fehler)
ist anhand der bisherigen Rückmeldung nicht bestimmt. HTTPS ist nicht generell
unfähig, diese Abfragen zu liefern. Die jetzt ergänzte Fehlerunterscheidung
benennt einen Zertifikatsfehler erst, wenn dieser tatsächlich auftritt.

Die Korrektur auf das Einzelabonnement und das geprüfte Nachladen bekannter
TXIDs wurde gegen isolierte Fixtures getestet, darunter das Mempool-Standardlimit,
Adresswechsel, leere private Adresslisten, falsche TXIDs/Ausgabeskripte,
Quellenwechsel und Zertifikatsablehnung.

Nutzerabnahme am 24.11.2026, **08:57–08:58 Uhr** nach Übernahme der Korrektur:
Die **4.877 Sats** erscheinen nun auch mit dem eigenen HTTP-Explorer als
unbestätigter Eingang samt TXID in der App. Ein weiterer Screenshot bestätigt
die private Explorer-URL als gespeicherte aktive Quelle; der Transaktionslink
öffnet dieselbe noch unbestätigte Transaktion auf dieser Instanz. Der Nutzer
bestätigt ausdrücklich, dass es jetzt mit seinem Explorer funktioniert.
Damit ist die Null-Bestätigungs-Anzeige nach dem Rückwechsel zur eigenen
Instanz live abgenommen. Es wurde dieselbe bereits über `mempool.space` bekannte
Einzahlung verwendet. Dieser Nachweis unterscheidet nicht zwischen dem geprüften
TXID-Nachladen und einem eigenständigen neuen Live-Ereignis; ein erstmaliger
privater Live-Eingang ohne vorherige Bekanntheit ist damit nicht gesondert belegt.
Für diese Abnahme war keine weitere Überweisung erforderlich.

Die lokale CLI-Datei wird im entpackten Release-Verzeichnis mit `./phoenix-cli`
gestartet; der bloße Name setzt einen passenden Eintrag in `PATH` voraus.
Für diese Instanz lautet der rein lesende Aufruf beispielsweise:

```bash
./phoenix-cli --http-bind-ip 127.0.0.1 --http-bind-port 2121 getinfo
```

Analog sind `getbalance` und `getswapinaddress` verfügbar. Der API-Port ist eine
instanzspezifische Einstellung; **9740** ist lediglich der Phoenixd-Standard.

Phoenixd-On-Chain wird ab 0.9.0 mit den benötigten Endpunkten angeboten.
Die Version allein wird nicht als Sendeberechtigung behandelt: Ein leerer
`sendtoaddress`-Formularaufruf mit explizitem Content-Type prüft zunächst
Endpunkt und Full-access-Authentifizierung. Er kann ohne die drei Pflichtfelder
keine Auszahlung auslösen. Limited-access-Zugang darf weiterhin Guthaben und
Swap-in-Adresse lesen; Splice-out erfordert das Full-access-Passwort.
LND benötigt Lesezugriff auf Guthaben/Historie/UTXOs und WalletKit-Rechte zum
Erzeugen von Adressen, Finanzieren, Freigeben, Finalisieren und Veröffentlichen.

Automatisierte Prüfungen umfassen:

- Backend-Wechsel, fremde Node/anderes Netzwerk und verspätete UI-Antworten.
- Aktuelle/historische/fehlende Kurse, getrennte Währungen, UTC-Tage, negative
  Caches, Provider-Ausfall und Fiatwährungen ohne Krypto-Einheiten.
- Empfangsadressen, QR-/Scanner-Übergabe, BIP21-Beträge und abweichende Beträge,
  Netzwerk-/Checksum-Prüfung inklusive veröffentlichter BIP350-Testvektoren.
- Ein-/Ausgänge und bestätigte, unbestätigte bzw. konfliktbehaftete Transaktionen;
  Kanalschließung nur bei expliziter Zuordnung.
- Exakte manuelle Inputs, verbotene zusätzliche Inputs, inzwischen ausgegebene
  oder anders reservierte UTXOs, unzureichende Mittel und veränderte Gebühren.
- Doppelklick, parallele Bestätigung, Persistenz nach Neustart, Timeout mit und
  ohne auffindbare TXID, manipuliertes Signierergebnis, Authentifizierung und CSRF.
- Sprachwechsel mit Formzustand, Wallet-Auswahl, Browser-Präferenzen und erhaltenen Sats.
- Tatsächliche Node-Identität und validierte Node-Farbe, Wechsel zu Phoenixd ohne
  alte LND-Identität sowie ausgeblendete Identitätsdaten bei aktiviertem Sichtschutz.
- Runden von Fiat auf Währungs-Nachkommastellen, Kennzeichnung von Unter-Cent-Beträgen,
  heutiger Wert neben Sats und davon unabhängiger historischer Wert in Details.
- Getrennte Kurs-Caches je Anbieter, Übernahme vorhandener CoinGecko-Kurse,
  Anbieterwechsel, Ausfall und Erholung der bevorzugten Quelle, ungültige Kurse,
  fehlende Handelspaare und exakt passende Tageskerzen beim historischen Fallback.
- LND-Ausgabeadressen, explizite Besitzzuordnung, mehrere Ausgaben sowie
  fehlende/alte/ungültige Adressdaten ohne erfundene Empfangszuordnung.
- Explorer-Standard, HTTP-/HTTPS-Override mit Unterpfad, Netzwerkwechsel,
  gespeicherte Auswahl, blockierter Browserspeicher, abgelehnte unsichere URLs
  und kein öffentlicher Fallback bei ungültigem gespeichertem Override.
- Empfangs-/TXID-Links ohne Hintergrundabfragen von Adress-/Transaktionsdaten, vollständige TXID beim Kopieren
  und verbergende Privatsphäre-Einstellungen für unbestätigte Empfangsadressen.
- LND-UTXO-/Sperren-Abfrage mit tatsächlich verlangter POST-Methode und
  passenden Request-Bodies sowie konkrete Rückmeldung bei fehlenden API-Rechten.
- Gebührenquellen nach Netzwerk/URL, lokale HTTP-/HTTPS-Instanzen und UI-Sprachpfade,
  Cache/erzwungene Aktualisierung, ungültige/überlange Antworten und fehlender
  öffentlicher Fallback bei privatem Serverausfall. Ohne Weitergabe von Wallet-Zugangsdaten.
- Gebührenprioritäten, nachvollziehbares Aufrunden, manuelle Eingabe trotz
  Ausfall, Erhalt von Zahlungsfeldern, verspätete Antworten und Backendwechsel.
- Zusätzliche Gebühr als Vorgabe und optionaler Gebührenabzug: exaktes Budget,
  vollständige Ausgabe einer gewählten UTXO, größere automatische Inputauswahl
  nach einer Probe, zu kleine Ausgaben/Wechselgeld, Freigabe verworfener Leases,
  Gebührenänderung vor Bestätigung sowie unveränderte feste BIP21-Beträge.
  UI-Tests prüfen die ausgeschaltete Vorgabe, die getrennten Vorschauwerte,
  Sprach-/Scannerwechsel und die Verfügbarkeit je Backend.
- Dialogwechsel nach Versand, sofortiges erneutes Öffnen und Schließen,
  nachgelagerte native Schließen-Ereignisse, einmaliger Abbruch nur der eigenen
  Vorschau und verspätete Statusantworten eines älteren Dialogs. Die DOM-Fixture
  bildet dafür verzögerte Schließen-Ereignisse und die erste verbundene
  Fundstelle bei Element-IDs ab. Der vorherige Code scheitert damit, die
  korrigierte Dialogverwaltung besteht die Prüfung. Bestätigungen können am
  vorhandenen Beleg aktualisiert werden, ohne erneut zu senden.
- Stabile Reihenfolge bei LND-Erfassungs-/Blockzeitwechsel, Bestätigungen nach
  Neustart, ältere App-Aufträge ohne gespeicherte Sendezeit, Speicherung vor dem
  Broadcast, Sortierung vor dem Seitenlimit und Trennung nach Node/Netzwerk.
  Schema-Ergänzung erhält bestehende Aufträge; fehlende Zeiten werden nicht
  durch die aktuelle Uhrzeit ersetzt.

Ergebnis am 24.11.2026 nach Übernahme von 0.3.30, optionalem Gebührenabzug,
Korrektur der Dialoge/Aktivitätssortierung, Ausbau der Phoenixd-Einzahlungen
und Vereinheitlichung der Explorer-Einstellungen:
**485 App-Tests bestanden, darunter 151 Wallet-/UI-/Gebühren-/Explorer-/TLS-Tests;
11 Root-/PWA-Tests bestanden.** Katalog-/UI-Textprüfung, JavaScript-/Python-Syntax
und `git diff --check` ebenfalls bestanden. Das sind automatisierte Prüfungen mit
isolierten Backend-Fixtures, keine bestätigte Daemon- oder Store-Paket-Abnahme.
Die lokale visuelle Vorschau wurde durch die Browser-Sicherheitsrichtlinie
blockiert, weil `file://` nicht zugelassen ist. Die bisherige Desktop-Gestaltung
wurde vom Nutzer anhand der laufenden Testinstanz geprüft, einschließlich
Empfangsadressen, Links zum öffentlichen/eigenen Explorer und die gruppierten
weiteren Ausgaben. Das vollständige Weglassen fremder Ausgaben bei Eingängen
und die Android-Darstellung benötigen noch den manuellen Test nach dem Neubau.

Testbefehle:

```bash
cd app
.venv/bin/python -m unittest discover -s tests -p 'test_*.py'
cd ..
app/.venv/bin/python -m unittest discover -s tests -p 'test_*.py'
python3 scripts/build_i18n.py --check
python3 scripts/check_ui_text.py
node --check app/assets/wallet.js
```

In dieser eingeschränkten Ausführungsumgebung hängt selbst eine unveränderte
FastAPI-Minimal-App mit synchronem `TestClient` ohne regelmäßiges Aufwecken des
Event-Loops. Der vollständige Testsatz wurde deshalb zusätzlich mit auf 10 ms
begrenzter `EpollSelector.select`-Wartezeit im **Testprozess** ausgeführt. Dafür
wurde kein Anwendungscode geändert. Die neuen asynchronen HTTP-Tests benötigen
diese Anpassung nicht. Docker-Socket, externe Netzwerkverbindungen und lokale
TCP-Listener waren nicht zugänglich; es wurden keine echten Zahlungen ausgelöst.

## Nächster Ausbau: Companion und On-Chain-Benachrichtigungen

Am 22.11.2026 als nächster Entwicklungsschritt festgehalten: Nach Fertigstellung
und Abnahme der On-Chain-Funktionen werden auch der Android Companion und die
vorhandenen Benachrichtigungskanäle (einschließlich ntfy) um On-Chain-Ereignisse
erweitert. Diese Erweiterung ist noch nicht implementiert.

- Am 23.11.2026 konkretisiert: Ein neu erkannter On-Chain-Eingang soll den
  grünen Zahlungseingangs-Toast wie bei Lightning verwenden, ausdrücklich mit
  dem Hinweis „On-Chain“. Dasselbe Ereignis soll gleichzeitig die Zustellung
  über den eingerichteten Companion auslösen. Browser-Toast und Companion
  verwenden dieselbe Ereignis-ID mit Wallet/Backend, Netzwerk und TXID.
- Ein abgeschlossener Phoenixd-Splice-in ist ein eigenes Ereignis zur
  Kanalaktualisierung. Er darf keine zweite Zahlungseingangsmeldung für die
  bereits erfasste Einzahlung erzeugen. Für diesen Abschluss soll der Companion
  ebenfalls eine eigene Meldung senden, etwa „Einzahlung jetzt über Lightning
  verfügbar“, mit Bezug zur ursprünglichen Einzahlung und eigener Splice-Event-ID.
  Die vorhandene Splice-in-Meldung in
  der geöffneten Web-App verwendet bislang den allgemeinen Status-Toast;
  der grüne On-Chain-Eingangs-Toast und die Companion-Zustellung folgen noch.
- Eingehende Transaktionen und ihren Wechsel von unbestätigt zu bestätigt
  berücksichtigen; ausgehende Ereignisse und gewünschte Meldestufen vor der
  Umsetzung festlegen.
- Wallet/Backend, TXID und Ereignisstatus eindeutig zuordnen. Historienimport,
  Polling, Neustarts und weitere Bestätigungen dürfen keine wiederholten
  Eingangsmeldungen auslösen.
- Benachrichtigungen im Companion sollen die passende On-Chain-Transaktion
  öffnen. Anzeige von Beträgen und Adressen an die Privatsphäre-Einstellungen
  anpassen.
- LND und Phoenixd anhand ihrer tatsächlich verfügbaren Ereignisdaten getrennt
  behandeln; fehlende Phoenixd-Einzeltransaktionen nicht aus Salden ableiten.

## Separater Ausbau: Channel-Management

Als nächstes getrennt zu planen ist manuelles LND-Channel-Management:
Kanäle öffnen/geordnet schließen, Gebühren ändern und manuelles Rebalancing
mit expliziten Betrags- und Gebührenlimits. Danach können Analysen zu
Liquidität, Einnahmen/Kosten und Peer-Vorschlägen folgen; erst anschließend
optionale Regeln zur Gebühren- und Liquiditätssteuerung. Automatisches
Schließen von Kanälen gehört nicht zum gewünschten Umfang.
Diese Funktionen sind in der Wallet-Erweiterung noch nicht implementiert.

## Noch nötige Live-Abnahme

Diese Punkte sind offen und dürfen nicht aus bestandenen Fixtures abgeleitet werden:

Für die manuellen Empfangs-/Sendetests wurde am 22.11.2026 ausdrücklich die
vorhandene Oberfläche auf Port 8092 mit kleinen echten Mainnet-Beträgen gewählt.
Der Dual-Backend-Launcher übernimmt die bestehende LND-Verbindung und verwendet
die in der Test-App konfigurierte Phoenixd-Instanz. Ein eigenes App-Datenvolume
trennt die Pay-Konfiguration und Historie, erzeugt aber keine separaten
Node-Wallets und kein Regtest-Netzwerk. Für diese manuellen Tests ist keine
weitere Pay-Instanz nötig.

Manuelle Rückmeldung am 22.11.2026: BOLT12 Pay, Umbrel und Zeus zeigen
unterschiedliche vorgeschlagene Empfangsadressen. Der Nutzer hat anschließend
die Zugehörigkeit der konkreten Pay-Adresse zum erwarteten LND-Wallet über
Zeus verifiziert. Diese Prüfung ist als Nutzer-Rückmeldung dokumentiert; es
wurde hier keine eigene Live-Abfrage des Nodes durchgeführt.
Der geprüfte Code fordert beim Öffnen des Empfangsdialogs bei LND über
`GET /v1/newaddress?type=0` eine neue P2WPKH-Empfangsadresse an und zeigt die
Antwort an. Unterschiedliche neue Empfangsadressen allein belegen daher keinen
Fehler. Ein erneutes Öffnen kann eine weitere Adresse erzeugen und ersetzt
nicht die Prüfung der zuvor angezeigten Adresse. Der anschließende manuelle
Mainnet-Test zeigte 10.000 Sats als unbestätigtes Guthaben und als eingehende
unbestätigte Transaktion mit TXID. Die folgenden Screenshots belegen den
Wechsel zu bestätigt mit einer Bestätigung sowie den entsprechenden Wechsel
vom unbestätigten ins bestätigte Guthaben. Der anschließende manuelle LND-Sendetest
mit Gebührenabzug war erfolgreich: Aus der gewählten 10.000-Sats-UTXO wurden
4.859 Sats an den Empfänger, 141 Sats Gebühr und 5.000 Sats an eine eigene
Wallet-Adresse ausgegeben. Der Nutzer bestätigt den Eingang im Ziel-Wallet.
Screenshots zeigen dieselbe Auszahlung unbestätigt in der App und im eigenen
Mempool-Explorer sowie 5.000 Sats Gesamtbelastung. Die Blockbestätigung dieser
Auszahlung war zunächst noch offen. Der nächste Nutzer-Screenshot zeigt eine
Bestätigung für diese Auszahlung und eine zweite, neuere unbestätigte Auszahlung
mit 5.131 Sats Nettoabgang. Dabei sprang die gemeldete Zeit der ersten Zahlung
auf 22:22:09, während die neuere noch 22:20:55 zeigte; dieser Wechsel zur Blockzeit
erklärt die daraufhin korrigierte Reihenfolge (22.11.2026).
Die folgenden Regtest-/Fehlersimulationen bleiben gesonderte Entwicklungsprüfungen;
ein Mainnet-Empfangstest ersetzt sie nicht.

- [ ] Aktuelle Quellen in einer isolierten Docker-/Dual-Backend-Testinstanz bauen;
  vorhandener Launcher: `scripts/start-dual-backend-test.sh`. Verwendete tatsächliche
  LND- und Phoenixd-Version sowie deren Netzwerk im Protokoll festhalten.
- [x] Zugehörigkeit der angezeigten LND-Empfangsadresse über Zeus manuell
  verifiziert (Nutzer-Rückmeldung am 22.11.2026).
- [x] LND 0.21.8-beta/Mainnet: echter Eingang von 10.000 Sats als unbestätigtes
  Guthaben und eingehende unbestätigte Transaktion angezeigt (Nutzer-Screenshots).
- [x] Manueller Mainnet-Empfang mit kleinem Betrag: LND-Eingang mit TXID,
  unbestätigtem Guthaben und Übergang zu bestätigtem Guthaben abgeglichen
  (10.000 Sats, anschließend eine Bestätigung; Nutzer-Screenshots am 22.11.2026).
- [x] Weitere Nutzer-Screenshots zeigen vier Bestätigungen für denselben Eingang.
- [x] Empfangsadresse korrekt angezeigt; öffentliche Mempool-Links und Override
  auf die eigene HTTP-Mempool-Instanz funktionieren (Nutzer-Rückmeldung/Screenshots).
- [x] Mobile Oberfläche: Bitcoin-Empfangsadresse aus Sparrow per QR in den
  Sendedialog übernommen (Nutzer-Rückmeldung am 22.11.2026).
- [x] Manuelle UTXO-Liste und Auswahl nach Korrektur der beiden LND-POST-Abfragen
  funktionieren (Nutzer-Rückmeldung/Screenshots am 22.11.2026).
- [x] Aktuelle Gebührenvorschläge von `mempool.space` und eigener Umbrel-Mempool-
  Instanz über HTTP sowie manuelle Gebühreneingabe funktionieren laut Nutzer.
- [ ] Eigene HTTPS-Gebührenquellen: konkreten Fehler aus dem Pay-Container
  bestimmen und Zertifikatsvertrauen bzw. Endpunkt prüfen (Umbrel/StartOS offen).
- [x] LND/Mainnet: Zahlungsvorbereitung bis zur Bestätigung mit manuell gewählter
  UTXO erfolgreich. Die Vorschau zeigt 5.000 Sats Empfängerbetrag, 1 sat/vB,
  141 Sats Netzwerkgebühr und 5.141 Sats Gesamtbelastung sowie den Status
  „Bereit zur Bestätigung“ (Nutzer-Rückmeldung/Screenshot am 22.11.2026).
  Für den späteren Versand wurde stattdessen die Gebührenabzugsvariante gewählt.
- [ ] Gebührenprioritäten wechseln und die zugehörige Vorschau live abgleichen.
- [x] LND/Mainnet mit optionalem Gebührenabzug tatsächlich gesendet: 5.000 Sats
  Gesamtbetrag, 4.859 Sats Empfängerbetrag, 141 Sats Gebühr (1 sat/vB),
  10.000-Sats-UTXO und 5.000 Sats eigene Ausgabe. Eingang im Ziel-Wallet,
  unbestätigte Wallet-/Aktivitätsanzeige sowie eigener Mempool-Link funktionieren
  laut Nutzer-Rückmeldung/Screenshots am 22.11.2026.
- [x] Bestätigungswechsel der ersten Auszahlung: zunächst unbestätigt, später
  bestätigt mit einer Bestätigung in On-Chain-Aktivität (Nutzer-Screenshot).
- [x] Zweite Auszahlung laut Nutzer ausgeführt; als unbestätigter Ausgang mit
  5.131 Sats Nettoabgang sichtbar. Auswahl-/Gebührendetails dieser zweiten
  Zahlung sind im Screenshot nicht ausgeklappt und daher nicht zusätzlich belegt.
- [x] Stabile Reihenfolge nach Neubau mit den beiden vorhandenen Auszahlungen
  vom Nutzer bestätigt (22.11.2026). Weitere Bestätigungswechsel sind zusätzlich
  durch die automatisierten Sortier-/Neustarttests abgedeckt.
- [ ] Korrigierten Wechsel „Neue Zahlung“ → „Schließen“ nach Neubau live prüfen;
  eine leere Zahlungsmaske genügt, ohne eine weitere Überweisung vorzubereiten.
- [x] Manueller Mainnet-Empfang mit kleinem Betrag: Phoenixd-Swap-in-Stände und
  anschließende Lightning-Gutschrift einschließlich gemeldeter Gebühren abgeglichen
  (erste Einzahlung zusätzlich mit Phoenixd-CSV, zweite mit bestätigter Funding-TX).
- [x] Phoenixd 0.9.3-66420de/Mainnet: echte Einzahlung von 10.000 Sats als
  unbestätigter Swap-in-Stand in der App und im Mempool-Explorer sichtbar;
  Gebührenkredit bleibt null (Nutzer-Screenshots am 23.11.2026).
  Splice-in und Lightning-Gutschrift sind durch die folgenden Abnahmen belegt.
- [x] Dieselbe Phoenixd-Einzahlung mit einer Bestätigung unter „Awaiting more
  confirmations“ und unbestätigtem Guthaben null angezeigt (Nutzer-Screenshots).
- [x] Nach Neubau die Explorer-Überwachung mit eigener Instanz aktivieren,
  die zuvor verwendete Adresse einmal importieren und den bereits vorhandenen
  Eingang mit TXID/Adresse/Bestätigungen in On-Chain-Aktivität abgleichen
  (Nutzer-Screenshots mit vier Bestätigungen und Auf-/Zuklappen am 23.11.2026).
- [x] Nach der Einzahlung Lightning-Guthaben von 76.372 auf 86.202 Sats gestiegen;
  On-Chain-Einzahlungsstand null (Nutzer-Screenshot). Die Differenz entspricht
  9.830 Sats; die zunächst daraus abgeleiteten 170 Sats Splice-Kosten wurden
  anschließend durch den folgenden Daemon-CSV-Abgleich bestätigt.
- [x] Konkreten Splice-in mit dem bereitgestellten Phoenixd-CSV-Export abgeglichen:
  9.830 Sats Gutschrift, 170 Sats Mining-Gebühr, keine Servicegebühr und konkrete
  Splice-TXID im `swap_in`-Eintrag vom 23.11.2026 bestätigt.
- [x] Nach Neubau die neue Funding-Zuordnung, Warte-/Abschlussanzeige und sichtbare
  Browsermeldung mit der zweiten Einzahlung live abgenommen: Screenshot um
  11:41 Uhr mit grünem „Splice-in confirmed“, fünf Einzahlungsbestätigungen,
  konkreter Splice-TXID und 170 Sats Gesamt-Mining-Gebühr; eigener Explorer-Link
  zeigt dieselbe Splice-TX mit zwei Bestätigungen und derselben Gebühr.
- [ ] Erneutes Aktualisieren und Neustart dürfen den bereits angezeigten
  Splice-Abschluss nicht erneut als neue Meldung auslösen (separate Live-Prüfung).
- [ ] Gespeicherte frühere Adresse im Empfangsdialog einschließlich QR/Kopieren
  öffnen; Browser schließen, App neu starten und erhaltene Historie prüfen.
- [x] Phoenixd 0.9.3-66420de/Mainnet: Wallet-Übersicht, Empfangsdialog mit
  Swap-in-Adresse/QR und Explorer-Link sowie Splice-out-Vorschau mit Hinweis
  auf fehlende Gebührenschätzung angezeigt (Nutzer-Screenshots am 22.11.2026).
  Dies war zunächst nur eine Vorschau; die tatsächlichen Auszahlungen wurden
  am 24.11.2026 abgenommen und sind weiter unten dokumentiert.
- [x] Phoenixd: Node-ID, Gebührenkredit und angezeigte Swap-in-Adresse direkt
  mit `curl` gegen `getinfo`, `getbalance` und `getswapinaddress` abgeglichen
  (Nutzer-Ausgaben am 23.11.2026, lokaler API-Port 2121).
- [ ] Mit einem LND-Regtest-Wallet Adresse erstellen, Eingang beobachten, Block
  erzeugen und den Wechsel zu bestätigt prüfen.
- [x] Manuelle Zahlung an ein zweites Wallet mit ausgewählter UTXO und
  abgeglichener Gebühr/Empfänger-/eigener Ausgabe (Nutzer-Rückmeldung/Screenshots).
- [ ] Automatische UTXO-Auswahl beim tatsächlichen Versand getrennt abnehmen.
- [ ] Nach der Vorschau eine gewählte UTXO separat ausgeben oder mit einer fremden
  Lease sperren; die Bestätigung muss abbrechen, ohne Ersatz-UTXO/Broadcast.
- [ ] Antworten nach Broadcast künstlich verlieren lassen; Neustart und erneuter
  Klick dürfen keinen zweiten On-Chain-Aufruf erzeugen.
- [ ] Phoenixd mit Limited-/Full-access testen; Swap-in über alle gemeldeten
  Bestätigungsstufen und tatsächliche Lightning-Gutschrift beobachten.
- [x] Phoenixd-Splice-out an die eigene LND-Wallet: zwei Eingänge zu je
  10.000 Sats bestätigt; nach dem Historien-Fix Gebühren von 143 bzw. 283 Sats
  und jeweils eine Bestätigung angezeigt (Nutzer-Screenshots, 24.11.2026).
- [x] Weitere Phoenixd-Auszahlung: 1.000 Sats Empfängerbetrag, 424 Sats Gebühr,
  1.424 Sats Gesamtbelastung; zunächst an Backend übermittelt, anschließend
  unbestätigt mit TXID und 0 Bestätigungen angezeigt (24.11.2026).
- [ ] Unklaren Phoenixd-Timeout beim tatsächlichen Versand gesondert abnehmen;
  automatisierte Tests belegen keinen erneuten Aufruf und keine Betragszuordnung.
- [ ] Desktop und Android: QR scannen/kopieren, Zurück/Abbrechen, Backendwechsel
  und Sprachwechsel; tatsächlichen Empfang im Ziel-Wallet bestätigen.
- [ ] Identischen Quellstand in Docker sowie Umbrel-/StartOS-Testpaket prüfen.

## Primärquellen

- [StartOS 0.4: Root-CA herunterladen und vertrauen](https://docs.start9.com/start-os/0.4.0.x/trust-ca.html)
- [HTTPX: expliziter SSL-Kontext und Zertifikatsprüfung](https://www.python-httpx.org/advanced/ssl/)

- [LND WalletKit v0.20.0-beta](https://github.com/lightningnetwork/lnd/blob/v0.20.0-beta/lnrpc/walletrpc/walletkit_server.go)
- [LND-Zeitquellen für bestätigte/unbestätigte Transaktionen](https://github.com/lightningnetwork/lnd/blob/master/lnwallet/btcwallet/btcwallet.go)
- [LND FundPsbt](https://lightning.engineering/api-docs/api/lnd/wallet-kit/fund-psbt/)
- [LND ListUnspent (POST)](https://lightning.engineering/api-docs/api/lnd/wallet-kit/list-unspent/)
- [LND ListLeases (POST)](https://lightning.engineering/api-docs/api/lnd/wallet-kit/list-leases/)
- [Mempool API](https://mempool.space/docs/api/rest)
- [Esplora API: Adresshistorie, Seitennavigation, TX-Status und Blockhöhe](https://github.com/Blockstream/esplora/blob/master/API.md)
- [Mempool v3.2.1: HTTP-Routen einschließlich `tx/:txId/outspends`](https://github.com/mempool/mempool/blob/v3.2.1/backend/src/api/bitcoin/bitcoin.routes.ts)
- [Mempool v3.2.1: Bitcoin-Core-Outspends ohne ausgebende TXID](https://github.com/mempool/mempool/blob/v3.2.1/backend/src/api/bitcoin/bitcoin-api.ts)
- [Mempool v3.2.1: Electrum-Backend auf Basis des Bitcoin-Core-Backends](https://github.com/mempool/mempool/blob/v3.2.1/backend/src/api/bitcoin/electrum-api.ts)
- [Mempool v3.2.1: Standardlimit von einer überwachten Adresse](https://github.com/mempool/mempool/blob/v3.2.1/backend/src/config.ts)
- [Mempool v3.2.1: Live-Abonnements für Adressen und Mempool-Transaktionen](https://github.com/mempool/mempool/blob/v3.2.1/backend/src/api/websocket-handler.ts)
- [Mempool v3.2.1: WebSocket-URL und Adressabonnement im eigenen Client](https://github.com/mempool/mempool/blob/v3.2.1/frontend/src/app/services/websocket.service.ts)
- [Phoenixd API v0.9.0](https://github.com/ACINQ/phoenixd/blob/v0.9.0/src/commonMain/kotlin/fr/acinq/phoenixd/Api.kt)
- [Phoenixd API v0.9.1](https://github.com/ACINQ/phoenixd/blob/v0.9.1/src/commonMain/kotlin/fr/acinq/phoenixd/Api.kt)
- [Phoenixd API-Datentypen v0.9.1](https://github.com/ACINQ/phoenixd/blob/v0.9.1/src/commonMain/kotlin/fr/acinq/phoenixd/json/JsonSerializers.kt)
- [Phoenixd v0.9.3: Liquiditätsrichtlinie und Standardgrenzen](https://github.com/ACINQ/phoenixd/blob/v0.9.3/src/commonMain/kotlin/fr/acinq/phoenixd/Phoenixd.kt)
- [Phoenixd v0.9.3: Export und WebSocket-/Webhook-Endpunkte](https://github.com/ACINQ/phoenixd/blob/v0.9.3/src/commonMain/kotlin/fr/acinq/phoenixd/Api.kt)
- [Phoenixd v0.9.3: CSV-Splice-in-Nachweis](https://github.com/ACINQ/phoenixd/blob/v0.9.3/src/commonMain/kotlin/fr/acinq/phoenixd/csv/WalletPaymentCsvWriter.kt)
- [Phoenix Android: Einzahlungsphasen in der Übersicht](https://github.com/ACINQ/phoenix/blob/master/phoenix-android/src/main/kotlin/fr/acinq/phoenix/android/home/HomeBalance.kt)
- [Phoenix Android: Empfangsbenachrichtigungen im Hintergrund](https://github.com/ACINQ/phoenix/blob/master/phoenix-android/src/main/kotlin/fr/acinq/phoenix/android/BusinessManager.kt)
- [Phoenixd v0.9.3: Abhängigkeitsversionen](https://github.com/ACINQ/phoenixd/blob/v0.9.3/gradle/libs.versions.toml)
- [lightning-kmp v1.13.2: Swap-in in bestehende Kanäle](https://github.com/ACINQ/lightning-kmp/blob/v1.13.2/modules/core/src/commonMain/kotlin/fr/acinq/lightning/io/Peer.kt)
- [lightning-kmp v1.13.2: Gebührenprüfung](https://github.com/ACINQ/lightning-kmp/blob/v1.13.2/modules/core/src/commonMain/kotlin/fr/acinq/lightning/payment/LiquidityPolicy.kt)
- [lightning-kmp v1.13.2: Bestätigungsparameter](https://github.com/ACINQ/lightning-kmp/blob/v1.13.2/modules/core/src/commonMain/kotlin/fr/acinq/lightning/NodeParams.kt)
- [CoinGecko historische Tagesdaten](https://docs.coingecko.com/reference/coins-id-history)
- [Kraken öffentliche Marktdaten](https://support.kraken.com/articles/360000919986-public-endpoint-examples-you-can-try-them-directly-in-a-web-browser-)
- [Kraken OHLC und Historiengrenze](https://docs.kraken.com/api-reference/market-data/get-ohlc-data)
- [Coinbase öffentliche Marktdaten](https://docs.cdp.coinbase.com/exchange/introduction/welcome)
- [Coinbase Ticker](https://docs.cdp.coinbase.com/api-reference/exchange-api/rest-api/products/get-product-ticker)
- [Coinbase Tageskerzen](https://docs.cdp.coinbase.com/api-reference/exchange-api/rest-api/products/get-product-candles)
- [BIP350 und Testvektoren](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki)


## Nachtrag 24.11.2026: Splice-out-Historie und allgemeiner QR-Scan

Der tatsächliche Phoenixd-Aufruf `payments/outgoing?limit=10&all=true` lieferte
zunächst zehn alte Lightning-Zahlungen aus März 2025. Die On-Chain-Ansicht las
bisher nur die erste Seite und filterte anschließend auf `txId`. Die neueren
Splice-outs erreichten diese Filterung daher nicht. Die geprüfte Phoenixd-
SQL-Abfrage enthält keine Sortierung nach neuesten Einträgen.

Die App liest nun zuerst die letzten sieben Tage und lädt die ältere Historie
mit Seiten zu 200 Einträgen nach. Ein Abruf ist auf 20 Sekunden und jeweils
50 Seiten je Phase begrenzt. Unterbrochene alte Scans setzen ihren Offset beim
nächsten Abruf fort; spätere Aktualisierungen fragen neue Einträge mit einer
Minute Überlappung ab. Ein Cache bündelt normale Abfragen für 15 Sekunden,
bleibt an die Wallet-Identität gebunden und speichert ausschließlich On-Chain-
Metadaten. Alte Lightning-Invoices und Preimages werden darin nicht behalten.
Teilweise fehlende Historie wird ausgewiesen, bekannte Auszahlungen bleiben
sichtbar. Der Server hält höchstens acht Wallet-Caches und je 2.000 Einträge.

Bereits angenommene App-Auszahlungen bleiben außerdem über die gespeicherten
Sendeabsichten sichtbar, auch nach einem Neustart oder bei fehlender
Daemon-Historie. Sie werden über dieselbe TXID mit nativen Daten angereichert.
Ohne gemeldete Gebühr zeigt die App ausdrücklich den Empfängerbetrag und eine
noch unbekannte Gebühr; sie erfindet keinen Nettoabgang. Ein Splice-out wird als
Umbuchung zusätzlich in der Lightning-Ansicht dargestellt. Dies ist eine
zweite Ansicht derselben Auszahlung, kein BOLT11/BOLT12-Zahlungsdatensatz und
keine zweite Buchung im Lightning-/NWC- oder CSV-Export.

Phoenixd `completedAt` ist bei On-Chain-Zahlungen der Kanalzeitpunkt `lockedAt`.
Er belegt keine Blockbestätigung. Den Blockstatus bekannter Auszahlungs-TXIDs
liest die App daher beim ausdrücklich gespeicherten Explorer. Zunächst erfolgt
ein Genesis-Abgleich, dann ein Tip- und höchstens fünf TX-Status-Abgleiche pro
Durchlauf, mit einem Gesamtbudget von zwölf Sekunden. Es gelten dieselbe
Root-CA, Zertifikatsprüfung und Quellenbindung wie bei Einzahlungen. Opt-out
beendet auch diese Explorer-Abfragen; es gibt keinen öffentlichen Fallback.

Der Statusknopf zeigt nun die laufende Abfrage und deren Abschluss. Angenommene
Auszahlungen und neu beobachtete Bestätigungen haben eigene Browser-Toasts;
alte bestätigte Historie wird nicht erneut als neue Auszahlung gemeldet.
On-Chain-Eingangsbenachrichtigungen sowie Companion-/ntfy-Erweiterungen bleiben
der gesonderte Folgeausbau.

Der allgemeine QR-Scanner erkennt Bitcoin-Adressen und vollständige BIP21-URIs
vor der Lightning-Normalisierung und öffnet das On-Chain-Sendeformular. Ein
vorhandener `lightning=`-Parameter entfernt weder Adresse noch Bitcoin-Betrag.
Dezimalbeträge bis acht Nachkommastellen werden mit Integerarithmetik in Sats
angezeigt; Netzwerk, Prüfsumme und Pflichtparameter prüft unverändert die
serverseitige Vorschau. Ein Scan allein erzeugt keine Sendeabsicht und keine
Zahlung. Eine bereits offene unklare Zahlung wird weder überschrieben noch
neu ausgelöst. Der separate Lightning-Bereich heißt ausdrücklich
„Lightning-Zahlung senden“.

Live-Beleg: Die Nutzer-Screenshots zeigen am 24.11.2026 für die beiden ersten
Auszahlungen 10.143 bzw. 10.283 Sats Nettoabgang, je 10.000 Sats Empfängerbetrag
und je eine Bestätigung. Der weitere Test zeigt 1.424 Sats Nettoabgang,
1.000 Sats Empfängerbetrag, 424 Sats Gebühr und 0 Bestätigungen. Der allgemeine
QR-Routenwechsel und die zusätzliche Lightning-Umbuchungsansicht sind danach
implementiert und automatisiert geprüft; eine eigene Live-Abnahme steht aus.

Primärquellen der API-Prüfung:

- [Phoenixd 0.9.3: ausgehende Zahlungen und sendtoaddress](https://github.com/ACINQ/phoenixd/blob/v0.9.3/src/commonMain/kotlin/fr/acinq/phoenixd/Api.kt)
- [Phoenixd: Historienabfragen ohne neueste-zuerst-Sortierung](https://github.com/ACINQ/phoenixd/blob/v0.9.3/src/commonMain/sqldelight/phoenixdb/fr/acinq/phoenixd/db/sqldelight/PaymentsOutgoing.sq)
- [Phoenixd: API-Beträge und Untertypen](https://github.com/ACINQ/phoenixd/blob/v0.9.3/src/commonMain/kotlin/fr/acinq/phoenixd/json/JsonSerializers.kt)
- [Lightning-kmp: Splice-Betrag inklusive Gebühren und Kanal-/Blockzeitpunkte](https://github.com/ACINQ/lightning-kmp/blob/v1.13.2/modules/core/src/commonMain/kotlin/fr/acinq/lightning/db/PaymentsDb.kt)

## Plattformprüfung: Phoenixd-only neben Dual-Betrieb

Die App selbst wurde bereits ohne LND/LNDK in der isolierten Phoenixd-only-
Umgebung getestet. Die Store-Pakete haben jedoch weiterhin feste LND-
Startabhängigkeiten. Am 24.11.2026 wurden die lokalen veröffentlichten
0.3.30-Paketquellen schreibgeschützt geprüft:

| Plattform | Gegenwärtige Kopplung | Erforderliche Anpassung für dieselbe App in beiden Betriebsarten |
| --- | --- | --- |
| Umbrel Community Store | `umbrel-app.yml`: `dependencies: [lightning]`; `web.depends_on: lndk`; feste LND-Datenbindung und LNDK-Warteschleife | Installation ohne Lightning erlauben; Webdienst unabhängig starten; LND-Zugang und LNDK nur bei bewusst eingerichtetem LND aktivieren; fehlende optionale Exports/Mounts behandeln |
| StartOS 0.3.30-Paket | `Dependency.required('lnd')`; unbedingter Dependency-Mount und `lndBridgeEnv`; `assets/start.sh` wartet vor Uvicorn auf LND-Dateien und startet LNDK | LND optional deklarieren und alle Mount-/Bridge-/Startpfade entsprechend bedingen; Webdienst ohne LND starten; im Dual-Modus bisherigen Bridge-Zugang erhalten |

Ein bloßes Entfernen des Eintrags aus dem Manifest reicht nicht: Die jeweiligen
Startskripte würden weiterhin auf LND warten oder fehlende Mounts voraussetzen.
Ziel bleibt ein auswählbarer Phoenixd-only-/Dual-Betrieb ohne Migration der
bestehenden App-Daten. Die Paketänderungen selbst wurden hier noch nicht
vorgenommen oder veröffentlicht; das ist eine separate Paketimplementierung
mit Installations- und Upgrade-Tests. Bereits vorhandene Daten und laufende
Store-Installationen wurden bei dieser Prüfung nicht verändert.
UI-Vorgabe des Nutzers vom 25.11.2026: Das Backend-Logo und die zusätzliche
Backend-Kennzeichnung im Wallet-Kopf werden nur im Dual-Betrieb benötigt.
Phoenixd-only soll dort schlicht „Wallet“ anzeigen; der Switch entfällt ebenfalls.


### Mobile Abnahme und Bilddateien im QR-Scanner

Am 24.11.2026 bestätigt der Nutzer den mobilen Tailscale-Testzugang über
HTTPS-Port 8443. Der mobile Screenshot zeigt die 1.424-Sats-Auszahlung mit
12 Bestätigungen und die 10.283-Sats-Auszahlung mit 15 Bestätigungen. Entfernen
und erneutes Einfügen der öffentlichen StartOS-CA vom Handy aus funktionierten;
anschließend wurde der On-Chain-Bestätigungstoast beobachtet. Damit sind diese
mobilen Bedienpfade live belegt. Eine aktuelle Host-Serve-Konfiguration konnte
aus der Work-Umgebung wegen des nicht erreichbaren Tailscale-Sockets nicht direkt
ausgelesen werden; es wurde keine Serve-/Funnel-Einstellung verändert.

Unter QR gibt es jetzt zusätzlich „QR aus Bild laden“; dieselbe Auswahl steht
im geöffneten Scanner zur Verfügung. Eine Bilddatei oder ein Screenshot bis
15 MB wird über die lokale Datei-API an die bereits eingesetzte
`Html5Qrcode.scanFile`-Funktion übergeben. Es gibt keinen Upload-Endpunkt.
Der Bildmodus fordert keinen Kamerazugriff an und bleibt auch ohne sicheren
Kamerakontext nutzbar. Eine verweigerte Kameraberechtigung schließt den Scanner
nicht mehr; Bildauswahl und erneuter Kamerastart bleiben erreichbar.

Die Bildauswertung hat einen eigenen Decoder und verwirft verspätete Ergebnisse
nach Schließen oder erneutem Öffnen des Scanners. Ein fehlender QR-Code führt
zu einer sichtbaren Meldung mit erneuter Dateiauswahl. Erkannter Inhalt läuft
über dieselbe Bitcoin-/BIP21-/Lightning-Erkennung wie ein Kamerascan. Weder ein
Foto noch ein erkannter Zahlungslink löst selbstständig eine Zahlung aus.
Die Bildworkflow-Tests prüfen Dateigrenze, Kamera-Stopp, lokalen API-Aufruf,
Fehler/Wiederholung, Modus ohne Kamera/HTTPS und veraltete Ergebnisse. Der Nutzer
bestätigt am 24.11.2026 auch den neuen QR-/Bildimport nach dem Neubau als
bestanden. Dafür war keine weitere Zahlung erforderlich.

Die verwendete Bibliotheksversion ist unverändert 2.3.8; für diese Version
wurden `scanFile`, der Zeichenketten-Rückgabewert und die getrennte Nutzung
von Bild- und Kamerascans anhand des Quellcodes überprüft:
[html5-qrcode 2.3.8](https://github.com/mebjas/html5-qrcode/blob/v2.3.8/src/html5-qrcode.ts).


## Empfang kopieren und Ziel einfügen

Im Empfangsdialog kopieren sowohl der QR-Code als auch die sichtbare Adresse
die reine Bitcoin-Adresse. Beide Ziele sind mit Enter/Leertaste bedienbar. Die
vorhandene Kopierschaltfläche bleibt erhalten. Nach Auswahl einer gespeicherten
Adresse kopieren alle drei Ziele diese Adresse. Der bestehende Textarea-Fallback
funktioniert auch innerhalb des modalen Dialogs, wenn die Clipboard-API fehlt
oder ihre Berechtigung verweigert wird. Erfolg oder Fehler erscheinen im Dialog.

Im Sendedialog fügt „Aus Zwischenablage einfügen“ eine Adresse oder einen ganzen
BIP21-Link ein. Beträge werden exakt in ganzzahlige Sats übernommen. Bei
verweigertem Lesezugriff bleibt manuelles Einfügen möglich. Ein verspätetes
Clipboard-Ergebnis kann weder eine vorbereitete/unklare Zahlung noch einen
inzwischen gewechselten Wallet-Dialog ändern. Einfügen löst keine Vorschau und
keine Zahlung aus.

## Gemeinsame On-Chain-Benachrichtigungen

Der Server führt Empfang, erste Bestätigung, belegte Phoenixd-Splice-Fertigstellung,
angenommene Auszahlung und erste Auszahlungsbestätigung als getrennte, dauerhaft
deduplizierte Ereignisse. Browser und Companion verwenden dieselbe Ereignis-ID.
Alte Historienimporte werden nicht als neue Eingänge gemeldet. Beträge werden
im Browser bei aktiviertem Augensymbol ausgeblendet. Klicks öffnen die zugehörige
Transaktion ohne Umschaltung des aktiven Zahlungsbackends. Ausfälle der
Benachrichtigungswarteschlange ändern keinen bereits akzeptierten Zahlungsausgang.

Die Android-Zustellung nutzt das vorhandene verschlüsselte UnifiedPush, auch
mit ntfy als Distributor. Details und das Test-APK-Verhalten sind in
[android-payment-notifications.md](android-payment-notifications.md) beschrieben.
Diese Erweiterung ist automatisiert geprüft; die neue Android-Zustellung ist
noch nicht live am Telefon abgenommen.


## Nächster Ausbau: Gebührenanhebung

Am 24.11.2026 gewünscht: bei geeigneten unbestätigten Transaktionen die Aktion
„Gebühr erhöhen“, mit sichtbarem Gebührenbudget, Vorschau und eigener Bestätigung.
Die erste Umsetzung ist jetzt implementiert und isoliert geprüft; ein echter
Bump wurde durch den Agenten nicht ausgeführt.

- LND WalletKit `BumpFee` arbeitet auf einem Outpoint. Für bereits im Sweeper
  registrierte Inputs ist RBF vorgesehen; neue eigene unbestätigte Outputs
  können per CPFP ausgegeben werden. Ein gewöhnlicher gesendeter PSBT wird
  dadurch nicht automatisch zu einem beliebig ersetzbaren Sweeper-Vorgang.
  Zuerst eigene unbestätigte Wechselgeld-/Empfangsausgänge und PendingSweeps
  aus dem nativen Wallet prüfen. Ein fehlender nutzbarer eigener Ausgang muss
  als nicht verfügbar erklärt werden. Kein stilles `force` und kein offenes
  Standardbudget aus dem Sweeper übernehmen.
- Phoenixd 0.9.3 hat `POST /bumpfee` mit `feerateSatByte`. Der eingesehene
  Quellcode (Api.kt, Zeilen 464–481) wählt einen normalen Kanal, schätzt die
  Splice-CPFP-Rate und ruft `spliceCpfp` auf. Es gibt keinen TXID-Parameter:
  die UI darf keine ausschließlich einzelne beschleunigte Zahlung versprechen.
  Textantworten wie bereits bestätigt/höhere Fee/kein Kanal sind kein Erfolgs-
  TXID. Die entstehende Kindtransaktion ist separat nachzuverfolgen.
- Beide Wege gehören zur bereits vorhandenen Zahlung, mit korrekter Historie,
  Wallet-/Netzwerkbindung und Schutz vor doppelter Ausführung. Kein erneutes
  Senden des Empfängerbetrags. Vor einem Live-Test isoliert prüfen.

Primärquellen:

- [LND BumpFee](https://lightning.engineering/api-docs/api/lnd/wallet-kit/bump-fee/)
- [LND: unbestätigte Transaktionen](https://docs.lightning.engineering/lightning-network-tools/lnd/unconfirmed-bitcoin-transactions)
- [Phoenixd 0.9.3 Api.kt](https://github.com/ACINQ/phoenixd/blob/v0.9.3/src/commonMain/kotlin/fr/acinq/phoenixd/Api.kt#L464)


### Implementierter Teststand der Gebührenanhebung

Unbestätigte native On-Chain-Einträge bieten in den Details „Gebühr erhöhen“.
Vorbereitung und Bestätigung sind getrennte, authentifizierte CSRF-geschützte
Endpunkte. Eine Vorschau generiert weder eine Child-Transaktion noch einen
Sweep-Auftrag. Token, Request-ID, Wallet-Fingerprint, Ausgang/Kanal, Startsatz,
Budget und Ablauf werden in `wallet_accelerations` gespeichert. Änderungen am
Backend, bestätigte Transaktionen, ausgegebene/geleaste Ausgänge und eine
inzwischen erhöhte Sweep-Rate verhindern die Ausführung einer veralteten Vorschau.

LND verwendet `/v2/wallet/utxos`, die Leases und
`GET /v2/wallet/sweeps/pending` als native Belege. Ein eigener unbestätigter
Ausgang ermöglicht CPFP; ein dort bereits registrierter Sweep-Input ermöglicht
RBF des Child-Sweeps. Das ersetzt nicht pauschal jede gewöhnliche Sender-TX.
Der bestätigte Auftrag ruft `/v2/wallet/bumpfee` mit `sat_per_vbyte`, explizitem
`budget`, `immediate=true` und `deadline_delta=6` auf. Budget und automatische
Gebührenanpassung innerhalb sechs Blöcken werden vor und in der Prüfung
angezeigt. Das Budget bleibt unter dem Ausgangswert mit verbleibendem Rest;
kein stilles 50-Prozent-Standardbudget und kein `force`. Die endgültige Gebühr
wird nicht als exakte Schätzung dargestellt.

Phoenixd lässt nur eine native Splice-out-Transaktion zu, deren TXID exakt zur
Funding-TX des ersten normalen Kanals aus `getinfo` passt. Der Kanal wird vor
Bestätigung erneut geprüft. Dies verhindert eine scheinbar TXID-bezogene Aktion,
die tatsächlich einen anderen Kanal beschleunigen würde. Die UI erklärt den
Kanalumfang und die unbekannte Zusatzgebühr samt fehlendem Kostenlimit. Erst
nach gesonderter Zustimmung wird `POST /bumpfee` ausgeführt. Eine reine
Textantwort ohne 64-stellige Child-TXID ist kein Erfolg. Zurückgegebene Child-IDs
werden verknüpft und native Gebührenanhebungen als eigene Transaktionsart,
nicht als erneute Empfängerzahlung behandelt.

Ein angenommener Auftrag bleibt in der Historie erreichbar. Wiederholtes
Bestätigen desselben Tokens fragt nur Status ab. Nach Timeout oder Neustart
bleibt ein unklarer Auftrag gesperrt; ein nativer Sweep-Beleg mit passender
Rate oder eine bestätigte zugehörige Transaktion kann ihn auflösen. Gewöhnliche
neue Sendungen sind während eines unklaren Gebührenauftrags ebenfalls gesperrt.
Bei bekanntem angenommenem Auftrag ist eine neue, explizit höhere Anhebung
möglich. Kein automatisches Wiederholen des Originalempfängerbetrags.

Isoliert geprüft: Ablauf/Walletwechsel/ausgegebener Ausgang, Budget und
Ratenprüfung, Neustart/Idempotenz, unklare Antworten, CPFP und vorhandener RBF-
Sweep, Phoenixd-Umfang und Zustimmung, numerische TXID-Textantworten,
Authentifizierung/CSRF und manipulierte Bestätigungsparameter. Der DOM-Test
bedient die ausgelieferte Historienaktion bis zur Bestätigung, einschließlich
Doppelklickschutz, Statusabfrage und Phoenixd-Kostenhinweis.

Nutzerabnahme am späten Abend des 24.11.2026: kleine LND-Zahlung an das eigene
Phoenixd-Wallet, Browsermeldungen für Ausgang und Eingang, danach LND-CPFP
und erneute Gebührenanhebung des Child-Sweeps per RBF. Der Explorer zeigt die
ersetzte Child-TX und ihre neue Version. Anschließend meldet der Nutzer die
Bestätigung und zeigt beide Browser-Bestätigungstoasts. Phoenixd-Kanal-CPFP
steht weiterhin zur separaten Live-Abnahme aus.

### Historie nach On-Chain-Benachrichtigungen

Browsermeldungen werden alle fünf Sekunden abgeholt; die Wallet-Abfragen bleiben
im normalen Betrieb bei 30 Sekunden. Ein neues On-Chain-Ereignis stößt zusätzlich
sofort reine Leseabfragen für Guthaben und native Historie der aktiven Wallet an,
auch bei eingeklappter Historie. Wallet und Netzwerk müssen zum Ereignis passen;
das Zahlungsbackend und geöffnete Dialoge werden dadurch nicht gewechselt.

Ein bereits laufender Abruf wird zuerst beendet, damit dessen älterer Stand
nicht die Ereignisaktualisierung verschluckt. Hinkt der gemeldete Status danach
noch hinterher, folgen höchstens drei weitere Abfragen im Abstand von zwei
Sekunden. Sobald Transaktion/Bestätigung bzw. Phoenixd-Splice-Stufe sichtbar
ist, endet die Zusatzabfrage. Walletwechsel und unsichtbare Tabs beenden sie
ebenfalls. Mehrere gleichzeitige Ereignisse werden zusammengefasst. Jede
sichtbare Ansicht erhält ihr Aktualisierungssignal, auch wenn ein anderer Tab
den einmaligen Toast beansprucht; Signal und Deduplizierung speichern keine
Beträge oder Adressen.

Die neue Aktualisierung ist isoliert geprüft. Der Nutzer hat am späten Abend
des 24.11.2026 bestätigt, dass die Historie nach der Bestätigungsmeldung mit
nur ungefähr einer halben Sekunde Verzögerung nachzieht.
Die Wallet-Farben sind wieder Lightning Goldorange und On-Chain Blau.

### Aktuelle Gebührenvorschläge beim Beschleunigen

Auch „Gebühr erhöhen“ zeigt Fastest, Medium, Slow und Economy gleichzeitig mit
ihren aktuellen Netzwerk-Sätzen. Beim Öffnen und manuellen Aktualisieren wird
der Gebühren-Cache umgangen; Quelle und Abrufzeit sind sichtbar. Manuelle
Sätze bleiben bei einer Aktualisierung erhalten. Ohne erreichbare Vorschläge
bleibt die manuelle Eingabe möglich; die Prioritätsknöpfe sind deaktiviert.

Bei LND wird ein ausgewählter Vorschlag nötigenfalls auf den Mindest-Startsatz
des Ausgangs angehoben (höher als der bisherige Satz); diese Grenze ist sichtbar.
Die Oberfläche erklärt, dass LNDs Startsatz für die zusätzliche Transaktion gilt
und der effektive Satz einschließlich unbestätigter Vorgänger niedriger sein
kann. Die Auswahl ist keine Zusage einer bestimmten Bestätigungszeit und ändert
das bewusst gesetzte Gebührenbudget nicht. Vorschau und Ausführung bleiben
getrennt. Automatisiert geprüft; erneute Live-Abnahme erfolgt später.

## Erweiterungen am 25.11.2026

### LND: ursprüngliche Zahlung ohne Wechselgeld ersetzen

Wenn kein eigener unbestätigter Ausgang oder Child-Sweep vorhanden ist, prüft
die Gebührenanhebung jetzt einen direkten RBF-Weg. Dieser ist auf in dieser App
erstellte LND-Zahlungen mit genau einem unveränderten Empfängerausgang ohne
Wechselgeld begrenzt. Gespeicherte ursprüngliche PSBT, signierte Transaktion,
Wallet-Fingerprint und aktuelle native Historie müssen übereinstimmen. Bekannte
Wallet-Folgetransaktionen und Konflikte verhindern diesen Weg.

WalletKit `FundPsbt.coin_select` erhält die ursprüngliche PSBT und ergänzt nur
bestätigte verfügbare Gebühren-Inputs sowie neues Wechselgeld. Original-Inputs,
Empfänger, Betrag, Version und Locktime werden geprüft. Der Server kontrolliert
zusätzliche Inputs, Beträge und Lease-IDs gegen die native UTXO-Liste. Die
Vorschau zeigt Gesamtgebühr, Mehrgebühr, Empfängerbetrag, neue Inputs und
Wechselgeld. Das gesetzte Budget begrenzt hier die einmalige Mehrgebühr gegenüber
der ursprünglichen Zahlung; es gibt keine automatische Sechs-Block-Erhöhung.

Erst Bestätigen signiert und veröffentlicht die Ersatztransaktion. Die Zahlung
wird vor und nach dem Signieren erneut auf ausstehende Bestätigung geprüft;
die endgültigen Outputs, Inputs und Gebühren müssen der Vorschau entsprechen.
Es gibt keinen RemoveTransaction-Aufruf und kein Freigeben der ursprünglich
ausgegebenen Inputs. Abbrechen, Ablauf und eindeutige Fehler geben nur die
zusätzlich geleasten Gebühren-Inputs frei. Nach unklarer Veröffentlichung wird
nicht erneut gesendet; gespeicherte TXID und native Historie dienen zum Abgleich.

Die Historie verknüpft ursprüngliche und ersetzende Transaktion und markiert
die alte als ersetzt. Die ursprüngliche Zahlungsabsicht und alte Meldungslinks
folgen der Ersatz-TXID. Beobachtete Meldungsstufen werden für beteiligte eigene
Wallets im selben Netzwerk übernommen: Eine Ersatztransaktion ist keine zweite
Zahlung; ihre spätere Bestätigung bleibt ein eigenes Ereignis.

### Node-Nachrichten signieren und Wallet direkt umschalten

Unter Wallet → Details bietet LND das Signieren einer Nachricht mit seiner
Node-Identität an. UTF-8-Inhalt einschließlich Leerzeichen und Zeilenumbrüchen
bleibt unverändert. Der authentifizierte, CSRF-geschützte Endpunkt verwendet
`/v1/signmessage` mit der normalen doppelten Hashbildung. Signatur und Node-ID
werden nur im Dialog ausgegeben und nicht in einer Historie gespeichert. Die
Signatur ist kopierbar. Diese Funktion signiert keine Bitcoin-Adresse; die
Phoenixd-API bietet diesen Node-Signieraufruf nicht an.

Ein weiterer Switch-Knopf steht unmittelbar neben Wallet und dem Backend-Namen.
Er verwendet dieselbe Umschaltfunktion wie der Zahlungsbereich und denselben
Schutz vor veraltetem Backend sowie Doppelklicks. Bei nur einem verfügbaren
Backend wird der Knopf ausgeblendet. Umschalten ändert keine Historienzuordnung.
Beide Knöpfe sind klein und dezent; beide Bereiche zeigen das Backend-Logo.
Die vollständige Node-ID bleibt in den Wallet-Details und lässt sich dort für
LND und Phoenixd mit dem kleinen Kopierknopf aus zwei überlappenden Kästchen
kopieren. Sein Tooltip erklärt die Aktion. Die ausgeblendete
Wallet entfernt auch diesen Kopierknopf und die Node-ID aus der Anzeige.

Die On-Chain-Sende- und Empfangsdialoge schließen auch durch einen Klick auf den
Hintergrund. Dabei wird eine vorbereitete Zahlung wie beim Close-Knopf
abgebrochen und ihre zusätzlichen Reservierungen freigegeben. Während einer
laufenden Vorbereitung oder Sendung wird dieser Hintergrundklick ignoriert;
auch Herausziehen aus dem Formular schließt es nicht. Scan- und Einfügeknöpfe
verwenden dieselben SVG-Symbole wie das Lightning-Zahlungsfeld, mit übersetzten
zugänglichen Beschriftungen. Erfolgreiches Kopieren einer On-Chain-Adresse zeigt
den grünen Toast, auch bei Klick auf Adresse/QR und bei gespeicherten Adressen.
Der Bildimport im Scanner und im QR-Menü zeigt ein Galerie-Symbol mit kurzem
Text und einem ausführlichen Tooltip. Nach dem Senden öffnet „In Aktivitäten
ansehen“ die aktuelle TXID in der frisch geladenen Historie, klappt den Eintrag
auf und setzt den Fokus darauf. Diese Aktion bleibt lesend, behält die
Zahlungsabsicht und folgt der bereits abgeglichenen Ersatz-TXID nach RBF.

### Companion-Link unabhängig vom aktiven Backend

Die Detailansicht lädt weiterhin aus der Wallet des gespeicherten Ereignisses,
unabhängig vom aktuell gewählten Zahlungsbackend. Der Abruf berücksichtigt auch
ältere Einträge und RBF-Ersatz-TXIDs. Eine nötige Anmeldung bewahrt jetzt den
vollständigen Rücksprung-Link: Die gesamte innere Query wird als `next`-Wert
kodiert, damit insbesondere `event` nicht als separater Login-Parameter verloren
geht. Auch eine bereits angemeldete Login-Seite erhält das erlaubte lokale Ziel.
Das aktive Backend wird beim Öffnen einer Meldung nicht verändert.

Alle neuen Abläufe sind mit isolierten API- und Oberflächentests geprüft. Live
belegt sind inzwischen der angenommene direkte RBF einer vollständig ausgegebenen
1.000-Sats-UTXO (847 Sats Empfänger, Gebühr von 153 auf 630 Sats) sowie erfolgreiche
Node-Signatur-Anmeldungen bei TunnelSats und Amboss. Inzwischen ist auch die
Blockbestätigung dieser Ersatztransaktion per Nutzer-Screenshot belegt. Die
angepasste Wallet-Kopfzeile, Kopierknopf und Bildimport sind live positiv bestätigt;
der Sprung vom Zahlungsergebnis zur Historie steht noch zur Live-Abnahme aus.
