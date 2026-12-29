# BOLT12 Pay v0.4.6 – WP4b: Final Nostr Security & Integration Review

**Datum:** 29.12.2026\
**Prüfstatus:** WP4b im vereinbarten risikobasierten Umfang abgeschlossen; **kein bestätigter Release-Blocker**. Keine uneingeschränkte Sicherheitsgarantie und keine Verifikation des vollständigen Git-Diffs.\
**Quellstand:** vom Entwickler bereitgestelltes `bolt12-pay-wp4b-review.zip`, Stammverzeichnis `v046-wp1a/`; Arbeitsbranch laut Auftrag `feat/v0.4.6-wp1a`; signierter Ausgangscheckpoint `3700bd55bc3a30e27f6b7fe74b517ea8a0f3b948` (nicht durch Git-Metadaten des ZIP verifiziert).

## 1. Auftrag und Vorgehen

Risikobasierte Sicherheits- und Integrationsprüfung der WP3-/WP4-Nostr-Funktionen im Feature-Freeze: administrative Authentifizierung, Sitzungsisolation, NIP-39-Veröffentlichungen, NIP-46-Signer, Notification-Signer, Relay-Sicherheit und Regressionen. Geprüft wurden relevante Implementierungsabschnitte, bestehende Tests, gezielte zusätzliche Negativtests und vom Entwickler dokumentierte Praxisergebnisse. **Keine produktiven Schlüssel, Zahlungen oder Veröffentlichungen für die Prüfung verwendet; keine Anwendungscode-Änderung, Builds, Commits, Pushes oder Releases durch diese Prüfung.**

## 2. Nachweise und Testergebnisse

| Nachweis | Ergebnis | Einordnung |
|---|---|---|
| `wp4b-testresults.txt` | **99 passed, 37 subtests passed**, 12 warnings, 16,74 s | Lokal vom Entwickler mit Python 3.12 ausgeführt: `test_nip46_signer.py`, `test_nip39.py`, `test_notification_signer.py`, `test_notification_key_removal.py`. |
| `wp4b-security-edges-results(1).txt` | **130 passed**, 12 warnings, 22,45 s | Lokal vom Entwickler mit Python 3.12 ausgeführt. Zusätzliche Datei `test_wp4b_security_edges.py` erbt die bestehende `Nip39ApiTests`-Testsuite; **130 ist deshalb nicht die Anzahl neu geschriebener Negativtests**. |
| `test_wp4b_security_edges.py` | Zwei spezifische neue Szenarien | Logout bei ausstehender Remote-Signatur; zweite Admin-Sitzung kann fremde Verbindung weder übernehmen noch beenden. Beide sind Bestandteil des erfolgreichen Laufs. |
| Entwicklerabnahme WP3/WP4/WP4a.6 | Erfolgreiche praktische Funktionsprüfungen laut Entwickler | Einschließlich Amber/Bunker46, Nostr-Anmeldung, Signierung, Zap-Benachrichtigungen und Wiederanlauf. **Nicht unabhängig in der Prüfungsumgebung reproduziert.** |

**Warnungen:** vier `CryptographyDeprecationWarning`-Stellen aus `dnspython` (DSA) und acht FastAPI-`on_event`-Deprecation-Warnungen. Keine fehlgeschlagenen Tests. Diese Warnungen sind für sich genommen keine bestätigten WP4b-Sicherheitslücken; künftige Wartung getrennt vom Feature-Freeze behandeln.

## 3. Codeprüfung – positive Beobachtungen

| Bereich | Geprüfte Implementierung / Beobachtung |
|---|---|
| NIP-46, Signaturvalidierung | `app/backend/nip46_signer.py`: Ereignis-ID, Signatur, Autor/Empfänger, Antwort-/Request-Zuordnung und Zeitfenster werden geprüft; NIP-44-V2-Authentisierung vor Entschlüsselung. Zeit- und Frame-Limits vorhanden. |
| Berechtigungen | NIP-39-Veröffentlichung und persistenter Notification-Signer fordern unterschiedliche Signierberechtigungen (`sign_event:10011` bzw. `nip04_encrypt,sign_event:4`). |
| NIP-39-Sitzungsbindung | `app/backend/app.py` (untersuchte NIP-39-Pfade): Verbindungszustand und Signaturpläne an Admin-Sitzung gebunden; Authentisierung/CSRF in den betrachteten Routen; einmalige Pläne vor asynchronen Schritten verbraucht; Prüfung der extern signierten Ereignisse gegen den vorbereiteten Inhalt. |
| Widerruf/Isolation | Bestehende und ergänzte Negativtests bestätigen die betrachteten Logout-, Widerrufs- und Zweitsitzungsfälle, einschließlich verspäteter Signaturantwort ohne Veröffentlichung. |
| Relay-SSRF/TLS | `app/backend/zap_relay_security.py`: Prüfung öffentlicher DNS-Ziele, Verbindung an geprüfte IP gebunden, TLS-Hostname beibehalten, keine Redirects. |
| NIP-39-Eingabevalidierung | `app/backend/nip39.py`: begrenzte Eingabefelder und Relay-Anzahl; explizite WSS-Scopes in den untersuchten Pfaden. |

Diese Feststellungen beziehen sich auf die **untersuchten Pfade**, nicht auf eine formal vollständige Prüfung sämtlicher Endpunkte.

## 4. Findings / Risikobewertung

### F-01 – Bestätigte kritische oder hohe Schwachstellen

**Keine nachgewiesen.** In den untersuchten Abschnitten und den vorliegenden Testläufen wurde kein reproduzierbarer Release-Blocker festgestellt. Das ist keine Aussage, dass keine unbekannten Schwachstellen existieren.

### F-02 – Prozesslokale Admin-/Signer-Sitzungen

**Status:** Betriebsannahme, **kein bestätigter Fehler**. Die zentrale Sitzungsverwaltung enthält prozesslokalen Zustand. `app/entrypoint.sh` startet `uvicorn backend.app:app --host 0.0.0.0 --port 8081 --no-proxy-headers` ohne `--workers`; damit ist im mitgelieferten Einstiegsskript ein Single-Worker-Prozess vorgesehen. Ein abweichendes Produktions-Override oder ein Multi-Worker-Start wurde nicht unabhängig geprüft. **Bedingung für Release-Betrieb:** dieses Prozessmodell beibehalten bzw. bei Änderungen Sitzungssemantik erneut prüfen.

### F-03 – HTTPS/Cookie-/Proxy-Grenzen

**Status:** nicht abschließend aus realen Installationen verifiziert, **kein bestätigter Fehler**. Das Startskript deaktiviert die Übernahme von Proxy-Headern (`--no-proxy-headers`). Die tatsächlich eingesetzten TLS-Terminierungen, Host-/Cookie-Einstellungen und vorgeschalteten Proxies in Umbrel/StartOS wurden nicht live auditiert. **Bedingung:** Administrationszugriff über vertrauenswürdige HTTPS-/Tunnel-Konfiguration und keine unbeabsichtigte öffentliche Freigabe. Kein neues Funktionstest-Arbeitspaket erforderlich, solange die bewährte Konfiguration unverändert bleibt.

### F-04 – Begrenzte Prüftiefe

**Status:** dokumentierte Restrisiken, keine reproduzierten Schwachstellen. Nicht lückenlos verifiziert: vollständige CSRF-/Admin-Routeninventur, sämtliche CSP-/Stored-XSS-Sinks, NIP-39-Head-/Quorum-Konfliktkombinationen, globale Ressourcenerschöpfung durch ungewöhnlich große WebSocket-Frames, alle Secret-Store-Races sowie alle Fehlerpfade der Notification-Zahlungsisolation. Vorhandene Schutzmechanismen und Tests reduzieren das Risiko, ersetzen aber keinen vollständigen Audit.

### F-05 – Git-Diff-Abdeckung

**Status:** Nachweisgrenze. Das ZIP enthält keinen vollständig nutzbaren Git-Verlauf. Ein exakter Diff zum signierten WP2d-Checkpoint **einschließlich untracked Dateien** konnte daher nicht vollständig bestätigt werden. Vor Veröffentlichung muss der Maintainer den tatsächlichen Release-Worktree gegen den vorgesehenen Checkpoint und den geprüften Snapshot abgleichen; dies ist eine **Release-Integritätskontrolle**, kein zusätzlicher Sicherheitstest.

## 5. Frühere Regressionsrisiken

Die im Auftrag genannten früheren Risiken **Stored XSS** und **unzureichende API-Authentifizierung** wurden als relevante Prüfschwerpunkte berücksichtigt. Für die betrachteten Nostr-API-Pfade wurden Authentisierungs- und Sitzungsprüfungen festgestellt. **Eine vollständige XSS-/Endpunktinventur wurde nicht durchgeführt**; daher keine pauschale Entwarnung für alle alten und neuen UI-/API-Pfade.

## 6. Release-Empfehlung und Grenzen

**Empfehlung:** WP4b als **abgeschlossen mit dokumentierten Betriebsannahmen und Restrisiken** behandeln und zur Release-Vorbereitung v0.4.6 übergehen. Keine spekulativen Refactorings, Dependency-Updates oder weitere Vollregression im Feature-Freeze. **Keine bestätigten sicherheitsbedingten Release-Blocker** aus dieser Prüfung.

Vor Veröffentlichung im üblichen Maintainer-Release-Prozess:

1. Den finalen Git-Worktree einschließlich untracked Dateien sichten und sicherstellen, dass der veröffentlichte Code dem abgenommenen Stand entspricht; signierten Checkpoint/Commit gemäß bestehendem Ablauf erstellen.
2. Single-Worker-Betrieb sowie bestehende vertrauenswürdige HTTPS-/Proxy-Konfiguration nicht unbeabsichtigt verändern.
3. Bestehende projektspezifische Release-Checkliste verwenden (Android-Companion, Docker-Multiarch, Umbrel, StartOS, Tags/Signaturen). Diese Tätigkeiten sind **noch nicht durch diesen Bericht ausgeführt oder freigegeben**.

**Prüfungsgrenze:** Snapshot-basierte, risikobasierte Review und vom Entwickler gelieferte lokale Testprotokolle; kein unabhängiger Zugriff auf den produktiven Server, vollständige Git-Historie oder die tatsächlichen Laufzeitkonfigurationen. Der Bericht ist eine fachliche Empfehlung zur Fortsetzung des Release-Prozesses, **keine formale Zertifizierung**.

## 7. Referenzen / Prüfartefakte

- `bolt12-pay-wp4b-review.zip` – Quellcode-Snapshot.
- `wp4b-code-review-zwischenstand.md` – vorausgehende Codebeobachtungen und offene Punkte.
- `wp4b-testresults.txt` – Python-3.12-Testergebnis, 99 Tests / 37 Subtests.
- `test_wp4b_security_edges.py` – zwei ergänzte Negativszenarien; Klasse erbt bestehende Tests.
- `wp4b-security-edges-results(1).txt` – Python-3.12-Testergebnis, 130 Tests.
- `BOLT12 Pay – Release-Ablauf` und `Bolt12 update flow startos  Umbrel NEU` – bereitgestellte Release-/Updateabläufe, **nicht Gegenstand einer vollständigen Release-Ausführung**.
