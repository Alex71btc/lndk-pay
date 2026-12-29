# WP5b – Android Companion 1.2.3 für BOLT12 Pay v0.4.6

29.12.2026 · Basis `4b32fcadd218a2fce72fcc9f087842c218a46c58` auf `feat/v0.4.6-wp1a`, gültige GPG-Signatur. Lokaler Release-Kandidat geprüft. Die praktische Abnahme ist abgeschlossen.

## Änderung

In `android-companion/app/src/main/java/com/bolt12pay/companion/PushServiceImpl.java` liefert die paketinterne statische Methode `describePayment` die Android-Ressourcen-ID. Der bisherige Aufrufer löst sie mit getString auf. Zaps über method oder payment_type behalten Vorrang. Nur der exakte Methodenwert `amp` wählt `push_method_amp`. Titel, Backend-Zusatz, optionale Kommentare und Fiat-Werte, private Ersatzanzeige und Historienziel bleiben unverändert.

Unter `android-companion/app/src/main/res/` enthalten die sechs strings.xml in values, values-en, values-de, values-es, values-fr und values-pl den neuen Text. Englisch „AMP Payment Received“, Deutsch „AMP-Zahlung erhalten“. Beispiel ohne Fiat oder Kommentar:

> ⚡ 21 sats erhalten\
> AMP-Zahlung erhalten · LND

`android-companion/app/build.gradle.kts` setzt ausschließlich die Version auf 1.2.3 und Code 22. Keine Änderung an Paket, Signierkonfiguration, SDK oder Abhängigkeiten. Keine Änderungen an Server, Push-Protokoll v1, Nostr, Kopplung, TLS, Scanner oder Speicherung. Die bisherigen Methoden und der generische Rückfall bleiben für v0.4.5.1 erhalten. Keine neue Live-Kopplung mit dem Altserver durchgeführt.

## Gezielte Nachweise

- Gradle 8.13 offline, `:app:testReleaseUnitTest` mit vier Klassen. 13 bestanden, keine Fehler oder übersprungenen Tests. Neue `PaymentNotificationTest.java` im Android-Testpaket mit vier Tests zur produktiven Methodenwahl (AMP, Zap-Priorität, BOLT11/MPP, Offer, LNURL, Lightning-Adresse, Keysend, unbekannt und fehlend) und zu zwei IDs, Wiederholung sowie erneuter PushSettings-Instanziierung mit denselben simulierten SharedPreferences. Bestehende PaymentCommentTest (3), PaymentFiatTest (4) und PushSettingsTest (2). Der ID-Test belegt die Logik im gemeinsamen Speicher, keinen Prozessneustart oder reale Push-Zustellung.
- Python unittest, 7 bestanden. Fünf bestehende Datenschutzprüfungen in `app/tests/test_companion_notification_privacy.py`, ergänzte Katalogprüfung in `app/tests/test_companion_i18n.py` und die gezielte Versionsprüfung in `app/tests/test_companion_scanner.py`. Nur deren beide Versionswerte angepasst.
- Anschließend `:app:assembleRelease` einschließlich lintVitalRelease erfolgreich. aapt bestätigt alle sechs AMP-Ressourceneinträge. Git-Whitespace-Prüfung ohne Befund. Keine Vollregression.

## Lokale signierte Test-APK

- Datei außerhalb des Worktrees unter `~/Documents/Codex/2026-12-20/new-chat-3/work/bolt12-pay-companion-1.2.3-wp5b.apk`, bytegleich zum lokalen Gradle-Ausgabeartefakt.
- SHA-256 der Test-APK `8d595d4be209dde46f074a71bfa40cec798b7bc0230b51c1898c4347fcff4736`.
- aapt bestätigt `com.bolt12pay.companion`, 1.2.3 / 22 gegenüber 1.2.2 / 21. apksigner bestätigt für beide APKs jeweils einen Signierer und gültige v2- und v3-Signaturen. Identisches erwartetes Zertifikat mit SHA-256 `0983dd584c4f3a10a9cd5fdea66647ef150b890b492191655e50d6dca5e4c673`.
- Veröffentlichte APK im Downloadpfad unverändert mit SHA-256 `22f13fd79799ca4c332cc4cb73734d53d801d171d105fb36d25e3cee3d2aa7a6`. README und WP5a-Bericht unverändert. Kein Austausch vor praktischer Freigabe.

## Grenzen und Smartphone-Abnahme durch den Maintainer

Der Server liefert ganze Sats. Bruchteile werden abgeschnitten, unter einem Sat kann 0 erscheinen. Keine Rekonstruktion aus weiteren Feldern. Keine ausgehenden Lightning- oder AMP-Pushs. Der bestehende begrenzte Ereignisspeicher bleibt unverändert.

1. Über die vorhandene 1.2.2 installieren. Falls Android kein Update zulässt, abbrechen und die installierte Version erhalten. Serveradresse, Kopplung, Einstellungen und Benachrichtigungsberechtigung vergleichen.
2. Bei geschlossener Oberfläche zwei verschiedene Beträge an dieselbe wiederverwendbare AMP-Rechnung empfangen. Beide Anzeigen einzeln auf Betrag, AMP-Text, Backend und passenden Historieneintrag prüfen.
3. Gewöhnlichen Lightning-Eingang und Zap mit ihren bisherigen Bezeichnungen kontrollieren. Optionalen Fiat-Wert und Sperrbildschirm-Datenschutz beachten.
4. Im nativen Kopplungsscanner Zoom, Taschenlampe und Tippfokus kurz prüfen, ohne neu zu koppeln. WP5a fand Zoom und kontinuierlichen Autofokus, aber keine eindeutige Implementierung der dokumentierten Taschenlampe oder des Tippfokus. Keine Scanneränderung in WP5b.

Keine Installation oder reale Zahlung durch den Entwickleragenten. Der Kandidat wurde weder veröffentlicht noch in den Repository-Downloadpfad übernommen.

## Abschluss WP5c – 29.12.2026

Der Maintainer hat alle sieben Funktionsprüfungen bestanden. Das direkte Update von 1.2.2 erhielt Kopplung und Einstellungen. Zwei AMP-Eingänge derselben Rechnung hatten korrekte Beträge, Beschriftungen und Historienlinks. Gewöhnliche Lightning-, Zap- und Hintergrundbenachrichtigungen funktionierten. Der native Scanner unterstützte Tippfokus und Zoom. Eine Taschenlampe fehlt und ist ausdrücklich nicht erforderlich.

Die abgenommene APK wurde anschließend unverändert in den Downloadpfad übernommen. Bytevergleich, Paket-ID, 1.2.3 / Code 22, Prüfsumme und Zertifikat wurden erneut geprüft. Kein Neubau und keine erneute Signierung. Die oben beschriebenen offenen Schritte beziehen sich auf den vorherigen Stand WP5b.
