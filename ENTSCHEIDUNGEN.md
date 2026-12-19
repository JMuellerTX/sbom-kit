# SBOM Enterprise Kit – Empfehlungen und Entscheidungen

Stand: 02.12.2026. Diese Datei hält fest, was für das Kit empfohlen und was entschieden wurde,
und in welchem Zustand die Umsetzung ist. Technische Einzelheiten (Meldungsnamen, Schalter,
Exit-Codes) stehen in `README.md`, `Instruction_SBOM_Enterprise.md` und `docs\`.

Ziel der Entscheidungen vom 02.12.: Ein Projekt soll das Kit ohne Umwege nutzen können, sobald es
gebaut wird. Maßstab war der Testlauf gegen ein C++/MSBuild-Projekt mit Version in `build.ps1`,
lokaler Werkzeugablage, MSI-Installern und proprietären SDKs.

Die Spalte „Stand“ bedeutet:

- **umgesetzt und geprüft**: im Kit enthalten, von einem unabhängigen Review bestätigt.
- **in Arbeit**: beauftragt, noch nicht im Kit. Bis dahin gilt das alte Verhalten.
- **offen**: noch nicht entschieden.

## 1. Grundsätze

Diese Grundsätze galten für jede Entscheidung und erklären, warum manche Fälle streng bleiben.

| Grundsatz | Bedeutung |
|---|---|
| Nichts geprüft ist nie grün | Ein leeres SBOM, ein fehlender Scan oder ein fehlendes Gate-Ergebnis endet mit Exit 2. |
| Kein stiller Verlust | Fällt etwas aus dem SBOM, steht es in einer benannten Zeile und in der Laufzusammenfassung. |
| Auto-Modus ist ein Einstieg | Er erzwingt das weiche Gate und markiert Platzhalter. Eine Freigabe braucht ein Manifest. |
| Manifest-Modus bleibt streng | Lockerungen des Auto-Modus gelten dort nicht, beim harten Gate erst recht nicht. |
| Repo-Inhalt ist keine Vertrauensquelle | Dateien im gescannten Repo dürfen keinen Lieferumfang aus dem SBOM nehmen können. |

## 2. Entscheidungen vom 01.12.2026

| Nr. | Thema | Empfehlung | Entscheidung | Stand |
|---|---|---|---|---|
| S86 | Leerer automatischer Syft-Gesamtscan neben einem Teil mit Komponenten | Nur Warnung statt Exit 2; im Manifest bestellte leere Teile bleiben Exit 2 | wie empfohlen | umgesetzt und geprüft |
| S87 | Cargo-Ausgabeordner mit eigenem Namen landen im SBOM | Am Inhalt erkennen und ausschließen | wie empfohlen | umgesetzt und geprüft |
| S88 | Ausdrücklich gesetzter, aber unbrauchbarer Syft-Pfad | Konfigurationsfehler, Exit 2 | wie empfohlen | umgesetzt und geprüft |
| S97 | Weiches Gate mit Exit 2 signierte trotzdem | Bei Exit 2 nie signieren, auch nicht weich | wie empfohlen | umgesetzt und geprüft |
| – | Signatur verweigert: Jenkins und TeamCity luden unsigniert hoch, GitHub und GitLab nicht | Alle vier gleich: kein Upload | gleiches Verhalten | umgesetzt und geprüft |
| – | Hartes Gate bestanden, Signatur aber verweigert | Exit 2 lassen | Exit 2 bleibt | umgesetzt und geprüft |
| – | `sbomkit_ci.sh gate` ohne Python endete mit 127 | Auf Exit 2 korrigieren | Exit 2 | umgesetzt und geprüft |

Was bei der Umsetzung dazukam, weil Reviews und der Testlauf es verlangten:

- **S87 abgesichert:** Ausgeschlossen werden nur Cargo-Zwischenordner. Nötig sind zwei Kennzeichen
  und die echte Ordnerstruktur. Ordner mit git-verfolgten Dateien, mit Paketdateien oder mit
  Glob-Zeichen im Namen werden nie ausgeschlossen. Antwortet git nicht, wird nichts ausgeschlossen.
- **S97 auf allen Wegen:** Auch der direkte Pipeline-Aufruf mit Schlüssel signiert erst nach dem
  Gate. Jede signierte Datei muss im Laufprotokoll mit unverändertem Hash stehen.
- **Versionsquelle:** Liefert sie keine Version (im Testlauf `<#` aus `build.ps1`), endet der
  Manifest-Modus mit Exit 2. Eine `VERSION`-Datei aus PowerShell 5.1 (UTF-16) wird gelesen.
- **Erkanntes Ökosystem ohne Beschreibung:** Nur mit `--allow-partial` zulässig, beim harten Gate
  gesperrt.
- **Ausgeschlossene Abhängigkeiten:** Entfernt wird nur im Auto-Modus und nur außerhalb des
  Auslieferordners. Im Manifest-Modus bleibt ein Widerspruch ein Befund.
- **Sichtbarkeit:** Erfundene Produktangaben des Auto-Manifests sind als Platzhalter markiert.
  Lizenzwerte in Hash-Form werden verworfen und gezählt.

## 3. Entscheidungen vom 02.12.2026

| Nr. | Thema | Empfehlung | Entscheidung | Stand |
|---|---|---|---|---|
| E1 | Upload bei Gate-Exit 2, wenn keine Signatur konfiguriert ist | Auch dann nicht hochladen | ja | umgesetzt und geprüft |
| E2 | Versionsquelle für Projekte ohne eigene Versionsdatei | Muster-Option im Manifest | Muster-Option | umgesetzt und geprüft |
| E3 | Git-ignorierte Ordner im Auto-Modus | Auslassen, außer Auslieferordnern | auslassen | umgesetzt und geprüft |
| E4 | MSI im Auslieferordner macht das harte Gate unmöglich | Mit Werkzeug öffnen, sonst benannte MSI zulassen | ja | umgesetzt und geprüft |
| E5 | Proprietäre Komponenten ohne purl | Im Manifest zulassen, Unterbau als unbekannt kennzeichnen | ja | umgesetzt und geprüft |

### E1 – Kein Upload bei Gate-Exit 2

- **Anlass:** Die Upload-Sperre hing an „Signatur verweigert“. Ohne konfigurierte Signatur luden
  alle vier CI-Systeme bei weichem Gate auch ein SBOM hoch, dessen Gate „nichts geprüft“ ergab.
- **Entscheidung:** Vor jedem Upload steht das Gate-Urteil des laufenden Builds fest und ist nicht 2.
  Das gilt unabhängig von der Signatur. Ein fehlendes Gate-Ergebnis zählt als nicht bestanden.
- **Unverändert:** Das weiche Gate mit Exit 1 (Befunde) lädt weiter hoch. Die Build-Farbe bleibt.

### E2 – Muster-Option für die Versionsquelle

- **Anlass:** Das Testprojekt führt seine Version nur als `$Version = '1.0.7'` in `build.ps1`.
  Bisher half nur eine eigene `VERSION`-Datei.
- **Entscheidung:** `product.version_source` nimmt zusätzlich eine Datei mit einem Suchmuster an.
  Das Muster muss genau eine Zeile treffen. Kein Treffer oder mehrere verschiedene Werte sind Exit 2.
- **Unverändert:** Die bisherige Form (nur Dateipfad) bleibt gültig. Der Auto-Modus rät kein Muster,
  er schlägt höchstens eine eindeutige Fundstelle vor.

### E3 – Git-ignorierte Ordner im Auto-Modus auslassen

- **Anlass:** Im Testlauf kamen 375 von 579 Komponenten aus der git-ignorierten Werkzeugablage,
  darunter der Scanner selbst und ein JDK. Zwei Drittel der Schwachstellenbefunde hingen daran.
- **Entscheidung:** Der Auto-Modus scannt git-ignorierte Ordner nicht mehr. Ausgenommen sind
  erkannte Auslieferordner und Build-Ausgaben des Projekts. Jeder ausgelassene Ordner wird benannt.
- **Grenze:** Das gilt nur im Auto-Modus. Im Manifest-Modus bestimmt allein `exclude_paths`, weil
  `.gitignore` Repo-Inhalt ist. Antwortet git nicht, wird nichts ausgelassen.

### E4 – MSI im Auslieferordner

- **Anlass:** Das Kit kann MSI nicht öffnen. Jede ungeprüfte Datei macht das harte Gate rot. Im
  Testlauf waren 24 von 276 Dateien MSI, die meisten in ZIPs verschachtelt.
- **Entscheidung, Weg 1:** Ist ein Entpacker wie 7-Zip vorhanden, öffnet das Kit die MSI und prüft
  den Inhalt, auch bei MSI in ZIPs.
- **Entscheidung, Weg 2:** Ohne Entpacker kann das Manifest einzelne MSI mit Namen und Hash
  benennen. Sie gelten dann als „deklariert, nicht geöffnet“ und machen das harte Gate nicht rot.
- **Grenze:** Nicht deklarierte ungeprüfte Dateien bleiben Exit 2. Die Zahl der nicht geöffneten
  Dateien steht im Protokoll und in der Laufzusammenfassung.

### E5 – Proprietäre Komponenten ohne purl

- **Anlass:** Zugekaufte SDKs und proprietäre Bibliotheken haben kein purl. Das Manifest verlangte
  eines, also ließen sie sich nicht eintragen. Beispiele: Agent-SDK, Laufzeitbibliotheken, eine
  FIPS-validierte Kryptobibliothek eines Herstellers.
- **Entscheidung:** Das Manifest nimmt solche Komponenten mit Name, Version, Lieferant, Lizenz und
  Hash an. Im SBOM steht für sie ausdrücklich „Unterbau unbekannt“ (`compositions` mit
  `aggregate: unknown`). Das ist eine andere Aussage als „hat keine Abhängigkeiten“.
- **Folge für den Scan:** Eine Komponente ohne Kennung findet kein Schwachstellen-Scanner. Die Zahl
  dieser Komponenten wird ausgewiesen. Meldungen dazu kommen nur über den Hersteller.
- **Liefert der Hersteller ein eigenes SBOM,** wird es wie bisher eingelesen und angehängt. Dann ist
  der Unterbau bekannt und die Kennzeichnung entfällt.

Ergänzende Entscheidungen zu E4 und zum Upload (02.12., Stand: umgesetzt und geprüft):

| Thema | Empfehlung | Entscheidung |
|---|---|---|
| Abgelaufenes Prüfdatum einer MSI-Deklaration | Bleibt Exit 2 | ja, bleibt streng |
| 7-Zip nur über Umgebungsvariable einstellbar | Eigener Pipeline-Schalter wie bei Syft und Grype | ja |
| Upload nimmt alle Signaturdateien im Ausgabeordner mit | Nur die Signaturen des laufenden Laufs hochladen | ja |
| Buildnummer fehlt in der gelesenen Version (Skript sagt 1.0.7, Build liefert 1.0.7.0) | Ausdrücklicher Schalter, der die Buildnummer anhängt | ja |
| Fertiges SBOM im Auslieferordner ablegen, damit Verbraucher es finden | Standardmäßig an, sobald ein Auslieferordner angegeben ist | ja |

### E6 – Leitlinie: immer ein SBOM bauen, fehlende SBOMs kennzeichnen

Vorgabe des Anwenders vom 02.12., Stand: umgesetzt und geprüft. Sie ist der Maßstab für E3 und E5.

- **Das Problem:** Ein vollständiges SBOM braucht die SBOMs aller zugelieferten SDKs. Die gibt es
  erst, wenn deren Projekte selbst eines bauen. Jedes Projekt wartet damit auf alle anderen.
- **Die Vorgabe:** Das Kit baut in jedem Projekt sofort ein SBOM. Fehlt für ein SDK, ein Paket oder
  eine Bibliothek das SBOM des Lieferanten, bleibt die Komponente im SBOM und wird als
  „SBOM des Lieferanten fehlt, Unterbau unbekannt“ gekennzeichnet. Das Produkt selbst trägt eine
  ehrliche Vollständigkeitsaussage und den Reifegrad des Laufs.
- **Kennzeichnen statt blockieren:** Ein fehlendes Lieferanten-SBOM ist kein Abbruchgrund, auch nicht
  beim harten Gate. Es wird immer gezählt und benannt.
- **Die Kette schließt sich von selbst:** Es gibt eine feste Ablagekonvention. Ein Projekt legt sein
  SBOM neben sein Artefakt, ein verbrauchendes Projekt sucht genau dort. Führt ein SDK-Team das Kit
  ein und liefert neu aus, verschwindet beim Verbraucher die Kennzeichnung ohne weitere Änderung.
- **Viele Projekte gleichzeitig:** Jeder Lauf schreibt eine kleine Statusdatei. Ein Werkzeug im Kit
  fasst die Statusdateien vieler Projekte zusammen: Reifegrad je Projekt und eine Rangliste, welches
  SDK in wie vielen Projekten ohne SBOM ist. Dort lohnt das Nachziehen zuerst.

Was die Leitlinie nicht aufhebt:

- „Nichts geprüft ist nie grün“ bleibt. Null Komponenten, kein Scan oder ein fehlendes Gate-Ergebnis
  enden weiter mit Exit 2.
- Die Erkennung von SDK-Ordnern fügt nur Kennzeichnungen hinzu. Sie schließt nichts aus.
- Ein beiliegendes Lieferanten-SBOM gilt als „nicht verifiziert“, solange Signatur oder Hash nicht
  geprüft sind.

### E7 – Ablage im Auslieferordner: verschieben statt löschen

Entscheidung des Anwenders vom 02.12., Stand: umgesetzt und geprüft.

- **Anlass:** Ein Review belegte, dass die Ablage beim Ersetzen einer früheren Lieferung fremde
  Dateien in `dist\sbom\` löschte, darunter Attestierungen eines anderen Produkts.
- **Entscheidung:** Das Kit löscht im Auslieferordner nichts mehr. Was weichen muss, wird in ein
  Archiv verschoben: `<out-dir>\.sbomkit-archive\<Zeitstempel>-<Lauf>\`.
- **Was verschoben wird:** die eigene frühere Ablage und jede Datei, die unter einem Namen liegt,
  den die neue Ablage braucht. Dateien unter anderen Namen bleiben unberührt liegen.
- **Keine Verweigerung wegen fremder Datei:** Verschieben ist verlustfrei. Die Ablage findet statt,
  die Kette blockiert nicht.
- **Das Archiv:** liegt außerhalb des Auslieferordners und ignoriert sich selbst (`.gitignore` mit
  `*`, vom Kit angelegt). Aufräumen, Upload, CI-Archivierung und Scans fassen es nie an. Das Kit
  löscht dort nie; der Ordner darf von Hand gelöscht werden.
- **Sichtbar:** Jede verschobene Datei steht mit Hash und Ziel im Protokoll, in der Indexdatei des
  Archivs und als Zähler in Laufzusammenfassung und Statusdatei.
- **Neu streng:** Ein Ausgabeordner innerhalb des Auslieferordners ist Exit 2. Sonst würden die
  Kit-Ausgaben und das Archiv mit ausgeliefert.

Vorbilder: Gradle entfernt nur Ausgaben, die es aus eigener Historie kennt. rsync verschiebt mit
`--backup-dir` Ersetztes in eine getrennte Hierarchie. pytest legt in seinen Cache-Ordner selbst eine
`.gitignore` mit `*`.

### E8 – Die Kette schließt sich

Entscheidung des Anwenders vom 02.12., Stand: umgesetzt und geprüft.

- **Anlass:** Hatte ein Projekt ein SDK im Manifest deklariert, wurde ein später mitgeliefertes
  Lieferanten-SBOM nie eingelesen. Die Kennzeichnung „SBOM fehlt“ blieb für immer.
- **Entscheidung:** Eine Deklaration unterdrückt nur die doppelte Komponente. Ein gefundenes
  Lieferanten-SBOM wird immer eingelesen und an die deklarierte Komponente gehängt.
- **Abgleich:** Der Verbraucher vergleicht das gefundene SBOM mit der mitgelieferten Ablageliste.
  Weicht der Hash ab, wird es nicht eingelesen und benannt. Das ist keine Echtheitsprüfung; der
  Status bleibt „nicht verifiziert“.
- **Namen:** Produktname und Ordnername werden ohne Groß- und Kleinschreibung, Leerraum, `-`, `_`
  und `.` verglichen. Ein gefundenes, aber nicht zuordenbares SBOM wird benannt und gezählt.
- **Reifegrad 2** gibt es nur, wenn die SDK-Prüfung lief, mindestens eine Komponente prüfte und
  keine fehlt. Mit abgeschalteter Prüfung bleibt es bei Stufe 1 mit Vermerk.
- **Nachweis:** Ein Ende-zu-Ende-Test führt Projekt A bis zur Ablage und nimmt die Lieferung in
  Projekt B auf, in bash und PowerShell 7, mit und ohne Deklaration.

### Weitere Korrekturen aus dem Review vom 02.12.

| Thema | Jetzt |
|---|---|
| Verweigerte Ablage bei hartem Gate | In allen vier CI-Systemen rot, nicht nur in zwei |
| Buildnummer mit Zeilenende | In bash, PowerShell und Python gleich abgewiesen |
| Suchmuster der Versionsquelle | Läuft mit 10 Sekunden Zeitgrenze; gefährliche Formen werden vorab abgewiesen |
| Abgelaufenes Prüfdatum einer deklarierten Komponente ohne Datei | Exit 2, wie bei der MSI-Deklaration |
| Upload nach gescheiterter Signatur | Verweigert, auch bei direktem Aufruf des CI-Wrappers |
| Abgelegtes SBOM im nächsten Scan | Der Ablageordner ist ausdrücklich vom Scan ausgenommen |

## 4. Bewusst so gelassen

| Thema | Empfehlung | Stand |
|---|---|---|
| Projektteile, die nur der Gesamtscan abdeckt | Kein `--allow-partial` verlangen; die Ordner stehen in der Laufzusammenfassung | bleibt so, keine Antwort des Anwenders nötig |
| Leerraum in Komponentenversionen fremder Pakete | Nur zählen, kein Befund | bleibt so |
| Ausgeschlossene Komponenten ohne Fundort im Auto-Modus | Gelten als nicht ausgeliefert und werden entfernt | bleibt so |
| Erfundene Produktangaben in einem eingecheckten Manifest | Nach dem Pilottest zum Befund machen | offen |
| Standardordner `target` von Cargo an der Repo-Wurzel | Wie die Ordner mit eigenem Namen behandeln | offen |
| Lieferanten-SBOMs auf Echtheit prüfen (Signatur oder fester Hash) | Nur geprüfte als „verifiziert“ führen | offen |
| Vom Kit abgelegte, danach veränderte Datei im Auslieferordner | Beim nächsten Lauf ebenfalls archivieren | offen; heute bleibt sie bis zur nächsten Ablage liegen und wird benannt |
| Testordner-Erkennung über `pom.xml` mit Test-Abhängigkeit | Enger fassen | offen; betroffene Ordner stehen im Protokoll |
| Gate-Ergebnis in der Statusdatei | Nachtragen | offen; die Übersicht zeigt „not recorded“ |
| `Jenkinsfile.release` | Auf die Ablage umstellen | offen; nutzt feste Dateinamen |

## 5. Bekannte Grenzen

Diese Punkte ändert keine der Entscheidungen. Wer das Kit einsetzt, muss sie kennen.

- **Werkzeuge:** syft, grype und cosign lädt das Kit nicht selbst. Ohne syft bricht es ab.
- **Statusdatei:** Schema 1.2. Leser der Hauptversion 1 bleiben verträglich.
- **Archiv:** Es wächst, weil das Kit dort nie löscht. Ein Jenkins-Job mit Arbeitsbereich-Reinigung
  entfernt es mit.
- **Laufbindung der Signatur:** Sie schützt vor veralteten und vertauschten Dateien. Sie schützt
  nicht vor jemandem mit Schreibrecht im Arbeitsverzeichnis.
- **Empfängerprüfung:** Sie braucht das Artefakt, und das SBOM muss dessen SHA-512 tragen. Der
  entsteht nur, wenn der Pipeline-Lauf das Artefakt übergeben bekam.
- **Statisch gelinkte Bibliotheken:** Ohne Manifesteintrag findet sie kein Scanner.
- **Länge der Befehlszeile (Repo-Runde 2, 11.12.2026):** Windows erlaubt 32.767 Zeichen. Die
  Laufzusammenfassung geht deshalb in beiden Shells als Datei an `sbom_run_state.py summary
  --set-file` (NUL-getrennte `key=value`-Sätze); vorher endete bash an einem großen Repo mit
  „Argument list too long“ (Exit 126). Weiter mit der Repo-Größe wachsen, aber gemessen unter der
  Grenze (größtes Repo der Runde): `--exclude-glob` je Ausschluss an den statischen Leser
  (15.015 Zeichen), `--exclude` je Ausschluss an cdxgen (13.815) und `--inputs` je Teil-SBOM an
  `merge_sboms.py` bzw. cyclonedx-cli (3.358). Ein Repo mit etwa doppelt so vielen Testordnern
  erreicht die Grenze dort. Der Generatorstart scheitert dann (laut Quelltext ein Job mit Exit -1
  in `DISPATCH_RESULT`; im Auto-Modus mit `--allow-partial` womöglich nur als Warnung). Nicht
  nachgestellt, nicht umgebaut.
- **Lehre aus dem Review der Runde 2 (P1-1):** Datei statt Befehlszeile umgeht die stille
  MSYS-Pfadumrechnung von Git Bash (auf der Befehlszeile wurde `sbom=/c/x` zu `sbom=C:/x`). Jede
  Pfadübergabe per Datei braucht eine eigene `cygpath -m`-Normalisierung und einen Test mit
  MSYS-Eingabepfaden. Umgesetzt im bash-Schreiber für die Pfadschlüssel `sbom`, `manifest`,
  `artifact`, `artifact_N`, `dist_dir`, `kit_dir`, `python_exe`, `sbom_status` (nur Werte, die mit
  `/` beginnen, nur unter Windows); alle übrigen Werte bleiben unverändert. Ohne das endete ein
  harter, signierter bash-Lauf mit `--out-dir /c/...` mit `SIGN_REFUSED_NOT_THIS_RUN` (rc 2).
- **CodeView hinter den Abschnitten (Repo-Runde 2, 11.12.2026):** Alte Linker legen den
  Debug-Datensatz (NB10/RSDS, Pfad der PDB) hinter die Abschnitte, ohne ihn einzublenden
  (`AddressOfRawData` 0). Die Ship-Hygiene nimmt genau diesen Datensatz aus den angehängten Daten:
  Eintrag im Debug-Verzeichnis (Datenverzeichnis 6) vom Typ CodeView, Zeiger ab Bildende, Größe
  exakt Kopf plus NUL-terminierter Pfad ohne Steuerzeichen (oder auf DWORD gerundet mit Nullen),
  höchstens 4.096 Bytes. Nach dem Review (P2-1): höchstens **ein** solcher Datensatz je Image;
  RSDS-Pfad muss gültiges UTF-8 sein, NB10-Pfad ist ANSI (Codepage des Bauhosts, Bytes 0x20–0xFF)
  und höchstens 259 Bytes lang (`_MAX_PATH` der alten Linker). Alles andere (zweiter Datensatz,
  Daten davor oder dahinter, Füllbytes ungleich Null, andere Größe, anderer Typ, anderer Zeiger)
  bleibt „not checked“.
- **Nicht gemessen:** echte Läufe in Jenkins, TeamCity, GitLab und GitHub; Linux, macOS und
  bash 3.2; Python 3.9 und 3.10 auf dem Endstand. Belegt ist Windows mit Python 3.14 in bash,
  Windows PowerShell 5.1 und PowerShell 7.

## 6. Was ein Projekt tun muss

Reihenfolge für ein neues Projekt:

1. syft, grype und cosign bereitstellen und der Pipeline übergeben.
2. Einmal im Auto-Modus laufen lassen. Das Ergebnis ist eine Vorschau, kein Freigabe-SBOM.
3. Das erzeugte Auto-Manifest als `.sbom\manifest.json` einchecken und ergänzen:
   Produktname, Lieferant, Versionsquelle (Datei oder Muster), Auslieferordner.
4. Zugekaufte und proprietäre Komponenten im Manifest eintragen (E5).
5. Was nicht ausgeliefert wird, über `exclude_paths` mit Begründung ausschließen.
6. Im Manifest-Modus mit hartem Gate laufen lassen. Erst dieses SBOM ist für eine Freigabe gedacht.

## 7. Entscheidungen vom 09.12.2026 (Anwender) und Zusammenführung der Kopie aus dem Feldlauf

Die Kit-Kopie aus einem externen Testlauf über 48 Projekte (Python, JavaScript, Java, Rust, Docker, Doku) wurde
dreiseitig gegen `ebda403` zusammengeführt (keine Konflikte: das versionierte Kit war seit `ebda403` unverändert).
Übernommen: statische Leser für Python, Maven, Gradle, Cargo, Dockerfile, Makefile; Werkzeug-Metadaten-Normalisierung;
`@`-Produktnamen und Rückfall auf den Python-Merge; Ausgabeordner-Entscheidungsregel im Auto-Modus; Cargo-Ausgabe in
Hygiene, Artefaktwahl und Header-Suche; Lizenzen aus Go-/Cargo-Cache und `node_modules`; Pfad-`bom-ref` mit Präfix;
Submodule in der git-ignore-Prüfung; Wiederherstellung der Aufrufer-Umgebung in PowerShell.

Angepasst übernommen (Review 09.12.):

- **K1 Projekt-Python:** der beratende Rückfall (`PROJECT_PYTHON_MISMATCH`) gilt nur im Auto-Modus mit dem
  Auto-Manifest; mit Manifest bleibt Exit 2 (Lockerungen des Auto-Modus gelten im Manifest-Modus nicht).
- **K6 Go-Lizenzen:** `go` wird wie jedes Werkzeug über `resolve_tool` gesucht (nie im Projekt, nie im
  Arbeitsverzeichnis); der Quell-Wächter gegen nackte Programmnamen gilt jetzt für alle Skripte.
- **Statischer Python-Leser:** der Literal-Auswerter ist begrenzt (Länge, Tiefe) und wirft nie.

**Offen – Anwenderentscheidung nötig (K2):** Die Kopie ließ für Repositories ohne Laufzeitabhängigkeiten
(Doku/Spezifikation) ein SBOM mit 0 Komponenten durch, bis zum harten Gate (`zero_dependencies_expected`, aus dem
Repo-Inhalt abgeleitet). Das widerspricht „Nichts geprüft ist nie grün“ (Abschnitt 1). Übernommen ist nur die
Einordnung (`repo_kind`, Zeile `NON_CODE_OR_SPEC_REPO`); 0 Komponenten bleiben Exit 2, kein Manifestschlüssel
schaltet das ab.

Anwenderentscheidungen vom 09.12.2026 zu den offenen Fragen vom 03.12. (umgesetzt mit Tests in
`tests/test_entscheidungen_2026_12_09.py`, jeweils erst rot, dann grün, mit Mutationsprobe):

- **2.1** Statisch gelesenes Conan-Recipe zählt im Manifest-Modus und beim harten Gate als erzeugt: bestätigt (so
  umgesetzt seit dem ersten Projektlauf).
- **2.4** `coverage`-Ordner werden von der SDK-Container-Suche in keiner Tiefe betreten; gezählt und benannt
  (`SDK_CONTAINER_SEARCH_COVERAGE_SKIPPED`). Die übrige Suche bleibt unverändert.
- **2.5** `UNKNOWN` (Syft) und `unknown` (Kit) sind eine Schreibweise: `unknown`; das Original bleibt als Eigenschaft,
  eine purl-Version in derselben Schreibweise folgt; gezählt (`VERSION_UNKNOWN_UNIFIED`).
- **2.3** SHA-256 entfernter Datei-Einträge geht an die eine verbleibende Komponente mit demselben Fundort, nur wenn
  alle Datei-Einträge an ihren Fundorten denselben SHA-256 ergeben (Review 09.12.: mehrere Fundorte verschiedenen
  Inhalts = mehrdeutig, kein Hash, gezählt; unabhängig von der Reihenfolge); nie bei
  mehreren Komponenten am Ort, nie bei Manifest/Lockfile als Ort (dessen Hash ist nicht der des Pakets), nie über einen
  anderen SHA-256 hinweg (Konflikt, bleibt). Jeder Fall gezählt (`FILE_ENTRY_HASHES_TRANSFERRED`).
- **2.2** Weicher Modus, Scan gescheitert: `enforce_gate.py --mode soft` endet mit Exit 2 (Zeile `SOFT_WARN_SCAN_FAILED`
  bleibt, mit Hinweis auf Exit 2). Damit endet auch der Pipeline-Aufruf (bash und PowerShell geben den Exit-Code von
  Stufe 3 unverändert weiter) wie der CI-Gate-Schritt; keine „SucceededWithIssues“-Meldung neben Exit 2.

## 8. Entscheidungen vom 09.12.2026 (nachts, Anwender) – Phase 1b

Hinweis (Gegenprüfung 6): K2 ist seit 10.12.2026 experimentell und standardmäßig aus; ohne Schalter gilt der Weg vor
K2 (Abschnitt 11).

- **K2 Doku-/Spezifikations-Repo darf grün werden** (Anwender: „Ja, Doku-Repo darf grün werden“). Umgesetzt so, dass
  „Nichts geprüft ist nie grün“ und „Repo-Inhalt ist keine Vertrauensquelle“ (Abschnitt 1) gelten bleiben – die
  Auslegung ist dem Anwender zur Bestätigung vorgelegt:
  - Grün entsteht nie durch Selbstauskunft des Repos (kein Manifestschlüssel, keine Datei im Repo schaltet es allein
    frei; die Bestätigung per Manifestschlüssel aus Abschnitt 9 ersetzt nur den Schalter),
    sondern durch eine vom Kit durchgeführte, ausgewiesene Prüfung des ganzen Baums (`scripts/non_code_check.py`,
    Zeile `NON_CODE_CHECK: ... N of N files checked`): Build-/Paket-/CI-/Container-Deklarationen aller Ökosysteme,
    Quellcode nach Endungsliste, Binär- und Archivdateien nach Magic-Bytes (nicht nach Endung; nur PDF, Bilder und
    Office-/OpenDocument-/EPUB-Dokumente sind erlaubte Binärformate), Submodule und verschachtelte Repositories,
    Skripte mit Downloads. Links/Junctions werden nicht verfolgt und machen die Prüfung unvollständig, ebenso jede
    nicht lesbare Datei oder jeder nicht lesbare Ordner.
  - Nur „0 Funde und N von N Dateien geprüft“ ist grün: eigene, laute Klasse
    `PASS: NON_CODE_OR_SPEC_REPO - 0 components by verification (N of N files checked ...)`; die SBOM ist bewusst
    komponentenlos mit Wurzel, Komposition `complete` und Eigenschaft `sbomkit:non_code_or_spec_repo` (Grund);
    Gate-Bericht `non_code_verified`, Laufzusammenfassung `non_code_check`.
  - Jeder Fund (auch ein einziges Binärartefakt oder Download-Skript) oder eine unvollständige Prüfung: der bisherige
    Weg (Exit 2), der Fund wird genannt.
  - Auto-Modus mit Auto-Manifest: die Kit-Prüfung genügt. Manifest-Modus und hartes Gate: zusätzlich die Bestätigung
    des Betreibers mit Pflicht-Begründung (`--confirm-no-software-components "<reason>"` /
    `-ConfirmNoSoftwareComponents`), die in SBOM und Gate-Bericht erscheint; die Bestätigung allein reicht nie. Beim
    harten Gate bleibt außerdem ein Scanner nötig (ohne Scanner-Bericht: Exit 2 wie bisher).
  - Die Verbraucher (enrich, verify, evaluate/enforce) wenden dieselbe Regel auf die Ergebnisdatei dieses Laufs an;
    die Pipelines löschen eine alte Ergebnisdatei vor der Prüfung.

## 9. Review 2 vom 09.12.2026 und Antworten des Anwenders (spät nachts)

Anwender: „1. ja. 2. als Fund melden und nicht grün. Sicherstellen dass man dies abstellen kann damit eine Software
gebaut werden kann. 3. Ja. 4. Ja. 5. Ja.“

- **K2-Auslegung bestätigt** (Abschnitt 8). Das Review fand aber, dass die Sperrliste der Prüfung 23 von 26
  Software-Fällen grün durchließ (Git-LFS-Zeiger, selbstentpackende Installer, PowerShell-Module, Polyglotte,
  eingebettete Office-Objekte, Gitlinks, Sparse-Checkout u. a.). Deshalb ist die Prüfung jetzt eine **Erlaubnisliste**:
  Eine Datei besteht nur als bekanntes Dokumentformat, geprüft am Inhalt (ganze Datei, nicht nur Kopf), sonst ist sie
  ein Fund. Im Git-Arbeitsbaum wird zusätzlich der Index mit der Platte verglichen.
- **Gegenprobe mit den Generatoren:** Besteht die Prüfung, findet das Kit aber trotzdem Komponenten (SDK-Suche, syft),
  hat die Prüfung etwas übersehen: `ERROR: NON_CODE_CHECK_CONTRADICTED`, Exit 2. Die Lockerungen des Nicht-Code-Wegs
  tragen dann nichts.
- **Bindung an den Lauf:** Die Ergebnisdatei trägt die Lauf-ID; die Verbraucher nehmen sie nur neben der Laufmarke
  derselben ID an, verify und Gate nur für eine SBOM ohne Komponenten mit der Eigenschaft dieser Lauf-ID.
  `enforce_gate.py --mode hard` prüft die Betreiber-Bestätigung selbst.
- **Alte Office-Dateien und Schriften (Antwort 2):** Standard ist Fund, nicht grün. Je Fundklasse (`legacy_office`,
  `fonts`) abstellbar mit Pflicht-Begründung: Schalter `--accept-non-code-finding` / `-AcceptNonCodeFinding`,
  Manifestschlüssel `non_code_check.accept_findings`, CI-Variable `SBOMKIT_ACCEPT_NON_CODE_FINDINGS`. Angenommene
  Dateien bleiben gezählt und benannt (Ergebnis, SBOM-Eigenschaft, Gate-Zeile, Laufzusammenfassung
  `non_code_accepted`). Eine alte Office-Datei mit Makros oder eingebetteten Objekten ist nie annehmbar – soweit die
  Prüfung sie erkennt; was sie liest und wo die Grenzen liegen, steht in Abschnitt 10 (Review 3: die frühere
  Namenssuche erkannte nur Word-/Excel-VBA).
- **Bestätigung auch als Manifestschlüssel und CI-Variable (Antwort 3):** `non_code_check.confirm_no_software_components`,
  `SBOMKIT_CONFIRM_NO_SOFTWARE_COMPONENTS`. Sie reicht weiterhin nie allein; der Manifestschlüssel ersetzt nur den
  Schalter, nicht die Kit-Prüfung.
- **Cargo beim harten Gate (bestätigt):** Der CI-Schritt `generate` läuft immer weich. Seine eigene Annahme der
  Cargo-Zwischenordner heißt jetzt `soft_gate_default` und wird vom Gate-Schritt mit `SBOMKIT_GATE_HARD=1` nicht als
  Annahme gewertet (`FATAL_SHIP_CARGO_NOT_ACCEPTED`). Nur `SBOMKIT_ACCEPT_CARGO_INTERMEDIATES=1` (Betreiber) trägt ein
  hartes Gate.

## 10. Reviews 3 bis 5 vom 09./10.12.2026: K2-Formatprüfung und ihre Grenzen

Seit Gegenprüfung 6 ist die ganze K2-Prüfung experimentell und standardmäßig aus (Abschnitt 11).

**Prinzip (Review 5): fail-closed statt immer mehr Erkennung.**

- Automatisch grün werden nur: Text/Markup ohne aktive Inhalte, Bilder/Medien, OOXML/ODF/EPUB ohne Einbettungen
  (eingebettete OOXML-Dokumente werden als Dokument geprüft).
- Nie ohne Annahme grün: PDF (`pdf`), alte Office-Dateien (`legacy_office`), Schriften (`fonts`), Dateien des
  Dateibrowsers (`os_metadata`) und YAML/JSON-Daten mit Container-/Job-Schlüsselwörtern (`data_config`). Die
  Formatprüfungen dieser Klassen sind eine zweite Linie: Was sie finden, ist `software` und nie annehmbar.
- **PDF als annehmbare Klasse `pdf` ist ein Vorgriff des Koordinators** (Commit „Review 5 C“, getrennt
  rücknehmbar); die Bestätigung des Anwenders steht aus. Begründung: In jeder Review-Runde fanden sich neue
  PDF-Umgehungen (Review 3: fünf, 4: vier, 5: vier); ein Namensscanner bleibt eine Runde zurück.

Die Erlaubnisliste prüft den Inhalt der erlaubten Formate jetzt im Modul `scripts/non_code_formats.py`:

- **Container-/Job-Deklarationen in YAML/JSON/TOML (Review 5: fail-closed statt mehr Erkennung):** Steht in einer
  solchen Datei (nach Normalisierung von BOM, UTF-16, CR-Zeilenenden) irgendwo ein Container- oder Job-Schlüsselwort
  ALS SCHLÜSSEL (Block- oder Flussform), ist die Datei ein Fund – außer der Leser beweist eine Ausnahme. Es gibt keinen
  YAML-Parser als Abhängigkeit; gelesen werden Schlüsselzeilen mit Spalte und Dokument, JSON als Baum (`json.loads`).
  - Klasse `software` (nie annehmbar):
    - Kubernetes-artige Objekte: `apiVersion` mit API-Version und `kind`, auch als JSON, in Flussform, mit Wert in der
      Folgezeile oder nicht als eine Abbildung lesbar.
    - Compose: oberste `services`-Abbildung mit Compose-Schlüsseln (`build`, `<<`, `extends`, `ports`, `volumes`, …)
      oder einem Image-Wort.
    - `containers`/`initContainers`/`dockerfile` und `docker-image://` (Docker Bake).
    - Image-Referenzen mit Tag, Digest, Registry, Variable oder Template. Ein nacktes Wort zählt neben
      Compose-/Job-Schlüsseln (`steps`, `script`, `run`, `uses`, `jobs`, `stages`, `pipeline`, `runs-on`, `vmImage`,
      `commands`, `entrypoint`; ein Ansible-Play `hosts` + `tasks`/`roles`/`handlers`).
    - Image-Maps mit `name`/`repository`/`registry`/`tag`/`digest` (Helm, auch in beliebiger Reihenfolge).
    - Alles, was der Leser nicht modelliert (Merge-Key `<<`, `?`-Schlüssel, Anker/Alias/Tag, Flussabbildung,
      Tab-Einrückung), zusammen mit `services`, `build`, `apiVersion`, `kind` oder Container-Schlüsseln.
  - Klasse `data_config` (annehmbar mit Begründung: „YAML/JSON-Daten mit Container-/Job-Schlüsselwörtern, vom
    Bediener als reine Daten bestätigt“):
    - Job-Schlüsselwörter ohne Image-Referenz.
    - Bildnamen neben `services`, das keine Compose-Abbildung ist.
    - Pfadartige Image-Werte außerhalb jedes Kontexts (`image: docs/diagram`).
    - `image` in nicht modellierter Form ohne Compose-/Kubernetes-Schlüssel, auch ein Anker/Alias/Tag als Wert
      (`image: *background`, Theme-Vorlage) außerhalb eines Compose-/Job-Kontexts und ohne `services`; mit ihnen
      bleibt er `software`.
    - Backstage-Deskriptoren (`apiVersion: backstage.io/...`).
    - Nie für Kubernetes-Objekte oder Compose-Dienste mit Images/`build` – die bleiben `software`.
  - Bewiesene Ausnahmen (grün):
    - Spezifikationsdokumente (`openapi`/`swagger`/`asyncapi`/`$schema` auf ihrer obersten Ebene) unterhalb dieser
      Ebene.
    - Werte, die syntaktisch keine Image-Referenz sein können (Großbuchstaben im Repository-Pfad, Leerraum, `://`,
      führendes `/`).
    - Ein Bildpfad oder nacktes Wort außerhalb jedes `services`-/Job-Kontexts (`image: alice`, `image: og.png`).
    - Eine einstufige Flussabbildung nur aus JSON-Schema-Schlüsselwörtern (`image: {type: string}`).
    - Blockskalar-Inhalt (`example: |`) und ganze Kommentarzeilen werden übersprungen.
  - `.txt` wird ebenso gelesen, zählt aber nur als `software` (Prosa mit „steps:“ bleibt Text).
  - Bekannte Grenzen: Compose `include:` (das Ziel wird als eigene Datei geprüft, wenn es im Repo liegt);
    TOML `image = "alpine"` ohne Kontext.
  - Jekyll `_config.yml` mit `theme`/`remote_theme`/`plugins`/`gems` und `antora-playbook.yml` sind Funde wie
    `mkdocs.yml` (Site-Generator mit Erweiterungen); Hugo-Konfigurationen gehören zur offenen Frage `ci_config`.
- **Zip-Dokumente:** Die Datei muss bei Offset 0 mit dem Zip-Kopf beginnen (nichts davor). Jedes Mitglied wird am
  Inhalt geprüft (ein PE unter `word/media/image1.png` ist ein Fund). Externe Vorlagen/OLE-Verknüpfungen
  (`TargetMode="External"`) sind Funde. Review 4: doppelte Mitgliedsnamen sind ein Fund; ein eingebettetes
  OOXML-Dokument (`*/embeddings/*.xlsx|docx|pptx`, z. B. die Tabelle eines Word-Diagramms, bis 32 MiB) wird wie ein
  eigenes Dokument geprüft und darf selbst nichts einbetten; OLE-Einbettungen (`.bin`) bleiben Funde. Vorlagen
  (`.dotx`, `.xltx`, `.potx`, `.ppsx`, `.ott`, …) gelten wie ihre Dokumentformate, Makrovorlagen nicht.
- **Alte Office-Dateien (`legacy_office`):**
  - Das OLE-Verzeichnis wird gelesen. Der Hauptstrom des Formats muss da sein (WordDocument, Workbook/Book,
    PowerPoint Document, VisioDocument).
  - Windows-Installer-Pakete (msi/msp/mst, an der Wurzel-CLSID) werden abgewiesen.
  - Die Speicher `VBA`, `_VBA_PROJECT(_CUR)`, `Macros`, `ObjectPool`, `MBD*`, `Ole10Native`, `ObjInfo` sind nie
    annehmbare Funde.
  - In `.xls` werden die BoundSheet-Sätze gelesen (Excel-4.0-Makroblätter, VBA-Modulblätter) und FILEPASS
    (Verschlüsselung).
  - In `.ppt` wird der Satzbaum des Stroms `PowerPoint Document` gelesen (ExOleObjStg, ExOleEmbed/Link, ExControl,
    VBAInfo, Verschlüsselung).
  - In `.doc` wird das Verschlüsselungs-Bit des FIB gelesen.
- **Schriften (`fonts`):** Tabellenverzeichnis bzw. Längenfelder (sfnt, WOFF, WOFF2, EOT) müssen zur Dateigröße passen.
  Angehängte Daten und Programm-/Archiv-Signaturen sind Funde (Klasse `software`). Review 4: Die Signaturtabelle
  (DSIG) eines TTC 2.0 gehört zur Datei (20 von 27 Windows-TTC waren vorher falsch „angehängt“).
- **Bilder:**
  - PNG muss mit IEND enden, GIF mit seinem Endbyte; bei WebP und BMP muss das Größenfeld stimmen.
  - JPEG wird bis zur Endmarke gelesen; was dahinter liegt, ist ein Fund, wenn es eine Programm- oder
    Archiv-Signatur trägt.
- **PDF (Review 4 berichtigt; Review 5: jede PDF ist ein Fund der annehmbaren Klasse `pdf`):** Die Aktivsuche
  unten ist die zweite Linie. Was sie findet, ist `software`. Eine PDF, die sie nicht vollständig prüfen kann,
  bleibt `pdf`; ihr Fund sagt „not fully inspected (…)“, damit der Bediener weiß, was er annimmt. Neu in Review 5:
  Jeder Flate-Strom der Datei, der ein Objektstrom sein kann, wird im Budget entpackt und auf Aktionen durchsucht,
  gleich was sein Wörterbuch sagt (schließt V1–V3: vorgetäuschte Objektköpfe oder `>>stream` in
  Kommentaren/Strings, Objektstrom ohne `/Type`). „Kann ein Objektstrom sein“ heißt: Der entpackte Anfang besteht
  aus Ganzzahlpaaren (Objektnummer, Versatz) – ohne sie findet ein Reader die Objekte nicht – oder ist eine weitere
  Flate-Lage. Schrift-, Bild-, XRef-, Metadaten- und die meisten Inhaltsströme beginnen nicht so und werden nicht
  durchsucht (an echten Dateien lagen 95 von 108 Treffern in solchen Binärdaten, Falsch-Rot `software`).
  Ein solcher Strom, der nicht vollständig entpackt (defekt, abgeschnitten, über dem Budget, mehr als 4 Flate-Lagen),
  wird so weit durchsucht, wie er entpackt, und macht die Datei „not fully inspected“; der Scan geht mit dem nächsten
  Strom weiter. Eine `/OpenAction` per Referenz auf ein Objekt, das nicht als Klartextobjekt in der Datei steht (es
  liegt in einem Objektstrom) oder hinter der Referenzgrenze liegt, macht die Datei ebenfalls „not fully inspected“:
  Ihre Aktionsart ist unbekannt. Grenze: Ströme mit anderen Filtern (LZW, ASCII85, ASCIIHex, …) werden nur als
  benannte Objektströme geprüft (siehe unten) – deshalb ist jede PDF ohnehin ein Fund der Klasse `pdf`.
  - Namen werden mit aufgelösten `#xx`-Escapes gelesen; ein Name endet an jedem PDF-Leerraum, auch NUL.
  - JavaScript, JS, AA, Launch, EmbeddedFile(s), EF, RichMedia, GoToE, XFA, SubmitForm und ImportData sind Funde,
    wo immer sie stehen.
  - `/OpenAction` ist nur ein Auslöser: ein Zielarray (`[3 0 R /Fit]`, „Seite 1 einpassen“ – 26 % der echten PDF),
    oder eine Aktion `/GoTo` sind kein Fund; eine Aktion anderer Art (`/URI`, `/GoToR`, `/Named`, …) ist einer –
    inline wie per Referenz auf ein Objekt der Datei (Review 5). Eine Referenz in einen Objektstrom wird nicht
    aufgelöst (die Datei ist dann „not fully inspected“, siehe oben); die Aktionen selbst werden über die Namen oben
    gesucht. Ein Linkziel oder eine Dateiangabe (`/URI`, `/F`, `/UF`) auf einen UNC-Pfad oder `file:` ist überall ein
    Fund (NTLM-Leck, lokales Programm; auch `/GoToR` auf eine Freigabe). Ein `<…>` mit Zeichen außer Hex-Ziffern
    und Leerraum ist kein Hex-String und damit kein Ziel (an echten Dateien stand `/F<` 18-mal in Binärdaten).
  - Objektströme werden in einem Durchgang über die Objekte gefunden. Gelesen wird genau das direkte `/Length`,
    dahinter muss `endstream` stehen. Die Filterkette wird in ihrer Reihenfolge angewandt (nur FlateDecode, höchstens
    4 Filter). Jeder Strom muss vollständig und innerhalb des Budgets (64 MiB je Strom, 256 MiB je Datei) entpacken.
    Sonst ist die Datei seit Review 5 ein Fund der Klasse `pdf` mit „not fully inspected (…)“: kein direktes
    `/Length`, anderer Filter, Prädiktor, abgeschnittene Daten, Budget überschritten, benannter, aber nicht gefundener
    Objektstrom, verschlüsselte Objektströme (sie entpacken nicht). Ohne Annahme nie grün – aber dieselbe Annahme `pdf`
    nimmt sie an wie eine vollständig geprüfte PDF (bekannte Grenze F9, Abschnitt 11).
  - Daten nach dem letzten `%%EOF` sind ein Fund.
- **HTML/SVG/XHTML/CSS:**
  - Funde sind:
    - Elemente `script` (auch mit Namensraum-Präfix), `iframe`, `object`, `embed`, `frame`, `applet`, `base`,
    - jedes `on*`-Attribut,
    - `javascript:`/`vbscript:` nach Auflösung von Entitäten und Leerzeichen,
    - externe Stylesheets bzw. `@import`.
  - RTF: `\object`, `\objemb`, `\objdata` u. a. sind Funde.
  - XML: Skript-Elemente mit Präfix, XSLT, Ant/Maven-`<project>`.
- **Getarnte Inhalte:** Notebooks als `.json`/`.txt`, base64-kodierte Programme (PE/ELF) und Data-URIs mit
  ausführbarem Medientyp in Textdateien. Base64-Läufe ab 40 Zeichen (auch umbrochen) werden dekodiert, und zwar in allen vier
  Ausrichtungen. Die ersten 64 KiB werden wie eine Binärdatei geprüft: starke Programm-/Archiv-Signaturen, ein
  `MZ` am Anfang mit `PE\0\0` dahinter, ein `\x7fELF` am Anfang. Bilder, Hashes und Integritätswerte bleiben Doku.
  Review 4: Ein Base64-Zip, das selbst ein erlaubtes Zip-Dokument ist (Upload-Beispiel eines DOCX in API-Doku, bis
  48 MiB Base64), wird wie dieses Dokument geprüft; jedes andere Zip bleibt ein Fund.
- **Steuerbytes in Text (Review 4):** Ein Textdokument darf keine Steuerbytes enthalten. Ausgenommen sind bis zu 16
  NUL/^Z ganz am Dateiende (RichEdit/WordPad schreiben ein NUL hinter jedes RTF – 206 von 601 echten RTF; DOS-Text
  endet mit ^Z). Ein Steuerbyte mitten im Text bleibt ein Fund.
- **Erlaubnisliste erweitert (Falsch-Rot):** `.po`/`.pot` (Text-`.pot` ist eine gettext-Vorlage), `CNAME`, `.nojekyll`,
  `.vale.ini`, `.dtd`, `.asn1`, `.feature`, Medien (`.mp4`, `.webm`, `.mp3`, … mit Magic-Prüfung); Review 4:
  `.gitkeep`, `.keep`, `.adr-dir`, `.prettierrc`, `.jsonc`, `.dmn`, `.excalidraw`.
- **Dateien des Dateibrowsers (Review 4, Klasse `os_metadata`):** `.DS_Store` und `Thumbs.db` sind ein Fund einer
  eigenen, annehmbaren Klasse. Das ist die strengere Wahl, die sich noch abstellen lässt: nie von selbst grün, aber
  annehmbar mit Begründung (wie `legacy_office`/`fonts`), statt eines bloßen Hinweises.
  - Geprüft wird (Review 5) nur die Gestalt. `.DS_Store`: Bud1-Kopf, Kopf-Offsets stimmen überein, Wurzelblock und
    alle Blockadressen liegen in der Datei, kein Block über 1 MiB, nach dem letzten Block höchstens 4 KiB.
    `Thumbs.db`: ein Strom `Catalog` und sonst nur Ströme mit Ziffernnamen, jeder mit JPEG-Anfang. Dazu kommen:
    keine Installer-/Makrokennung, kein roher Programmkopf.
  - Nicht geprüft wird der Inhalt der Einträge bzw. der Vorschaubilder; komprimierte oder kodierte Nutzlast findet
    die Prüfung nicht. Eine Annahme heißt: diesen Dateien wird vertraut.
  - Eine Datei dieses Namens ohne diese Gestalt (z. B. ein Word-Dokument als `Thumbs.db`) ist `software`.
- **Neu als Fund:** `action.yml`, `*pom*.xml`, `.readthedocs.yaml`, `.pre-commit-config.yaml`.
- **Git-ignorierte Pfade** (z. B. ein lokal gebautes `site/`) gehören nicht zum Repository. Sie werden genannt
  (`git-ignored, not part of the repository: N (...)`), aber nicht geprüft und nicht gezählt.
  - Begründung: K2 urteilt über das Repository. In einem frischen CI-Checkout gibt es diese Pfade nicht.
  - Was ein Bau später erzeugt und ausliefert, prüft die Ship-Hygiene an `dist`.
  - Nicht ignorierte, aber unverfolgte Dateien werden weiter geprüft.
- **Herkunft jeder Annahme:** wird benannt – Kommandozeile, CI-Variable, Manifest außerhalb des Repos oder Manifest im
  Repo („repository self-declared“). Das gilt im Ergebnis-JSON, in der SBOM-Eigenschaft, in der Gate-Zeile und in der
  Zusammenfassung (`non_code_accepted=<Klasse>=<n> via <Quelle>`). Ob das harte Gate Annahmen aus einem In-Repo-Manifest
  ablehnen soll, entscheidet der Anwender. Vorbereitet ist `non_code_check.py --refuse-in-repo-acceptance`; keine
  Pipeline übergibt den Schalter heute.
  - Vertrauensgrenze (Review 4): „CI variable“ und „command line“ heißen: vom Aufrufer gesetzt. Liegt die
    Job-Definition (Jenkinsfile, Workflow) im geprüften Repository, ist auch das eine Aussage dieses Repositorys. Das
    Kit kann das nicht unterscheiden; es ist dieselbe Grenze wie die CI-Datei selbst.
- **Begründungen:** Platzhalter (`?`, `-`, `TODO`, `n/a`, …, dieselbe Liste wie `component_metadata`) und Texte unter 4
  Zeichen werden abgewiesen. Schema und Validator sind dabei deckungsgleich; der Validator vergleicht zusätzlich
  ohne Groß-/Kleinschreibung und Randleerzeichen und prüft das Subsystem.

**Laufzeit und Speicher (Review 4):**

- Jede Datei hat ein Zeitbudget von 60 s (darüber: „nicht geprüft“), die ganze Prüfung eines von 1800 s (der Rest:
  „nicht geprüft“, mit Anzahl). Ein Wächter beendet eine Prüfung, die länger als Budget + 300 s läuft
  (`NON_CODE_CHECK_TIMEOUT`, Exit 2). Ein unerwarteter Fehler in einer Datei macht diese Datei „nicht geprüft“; ein
  Fehler außerhalb davon endet mit `NON_CODE_CHECK_CRASHED`, Exit 2 (die Pipeline hält an), nie als „software found“.
- Alle Muster sind linear (keine überlappenden Quantoren, `[ \t]` statt `\s` an Zeilenanfängen, begrenzte
  Fenster). Die Verstärker des Reviews sind zu: OLE-FAT nie größer als die Datei und kein Sektor doppelt;
  PDF-Objektströme linear mit Entpack-Budget; Zip-Mitglieder werden nur in begrenzten Teilen gelesen (`mimetype`
  höchstens 200 Byte, `.rels` 1 MiB, eingebettete Dokumente 32 MiB, mehr als 20000 Mitglieder = nicht geprüft).
- Grenzen der Dateigröße bleiben: Text bis 64 MiB, Binärdateien bis 512 MiB (darüber „nicht geprüft“). Eine Datei
  wird zum Prüfen ganz gelesen; der Speicher wächst also mit der größten erlaubten Datei.
- Ein Python-Regex, der trotz allem lange liefe, gibt den Interpreter nicht frei; der Wächter greift dann erst nach
  seinem Ende. Deshalb sind die Muster selbst linear gebaut und durch Tests mit den Prüferdateien gebunden
  (`tests/test_review4_k2_2026_12_09.py`, je mit Zeit- und Speichergrenze).

**Bekannte Grenzen (bewusst, mit Begründung):**

- Excel-4.0-Makros, die nicht in einem Makroblatt stehen, sind nicht erkannt, ebenso Word-DDE-Felder und
  Feldfunktionen.
- Inhalte verschlüsselter Office-Dateien werden nicht entschlüsselt (Verschlüsselung = Fund).
- Visio-`.vsd`: Nur Hauptstrom und Speichernamen werden geprüft.
- Rohes `<script>` in Markdown ist kein Fund (Doku über HTML zeigt Beispiele; Markdown wird nicht als Seite
  ausgeliefert).
- PNG/GIF werden streng auf angehängte Daten geprüft. JPEG, TIFF, ICO und Medien nur auf Programm- und
  Archiv-Signaturen (Kamera-Anhänge hinter der JPEG-Endmarke sind üblich).
- Ein Repo nur mit `.gitignore` ist grün: Es enthält wirklich keine Software.
- HTML mit einem externen Stylesheet (Google Fonts u. ä.) ist ein Fund: Es lädt fremdes CSS zur Laufzeit.
- Konfigurationsbeispiele (`nginx.conf`, `*.ini`, `.env.example`) stehen nicht auf der Liste und sind Funde
  (Anwenderfrage zusammen mit `ci_config`).
- Base64-Beispiele eines OLE-Dokuments oder Archivs in API-Doku sind Funde (nur erlaubte Zip-Dokumente werden als
  Dokument geprüft).
- Ein manipulierter Ship- oder Gate-Bericht ist eine allgemeine Vertrauensgrenze (die Berichte entstehen im selben
  Lauf). Gleiches gilt für ein Gate, das ohne Ship-Check aufgerufen wird. `evaluate_gate.py` kann bewusst auch nur
  Scanner-Berichte bewerten; die Pipelines führen den Ship-Check immer aus und brechen bei `incomplete`/`error` ab.
  Neu ist: Ein Cargo-Zähler, der nicht zu seinen aufgelisteten Ordnern passt, macht den Bericht ungültig.

## 11. Gegenprüfung 6 vom 10.12.2026: K2 experimentell und standardmäßig aus

Vorbereitung des Koordinators; vom Anwender am 10.12.2026 entschieden: Phase 1 wird mit standardmäßig abgeschalteter
Prüfung zusammengeführt, ein Neuansatz des Lesers folgt später (die Klasse `pdf` und die übrigen offenen Fragen bleiben
offen). Anlass: Die sechste
Gegenprüfung fand 39 von 53 gültigen Umgehungen ohne Annahme grün, 5 davon in üblicher Schreibweise. Die gemeinsame
Ursache: Der YAML-Leser überspringt Zeilen still, die er nicht als Schlüssel lesen kann. Jede der sechs Runden fand neues
falsches Grün; deshalb wird K2 vorerst nicht zugesagt.

- **Standard aus.** `non_code_check.py` liest dann keine Datei, schreibt kein Ergebnis und endet mit Exit 4. Die
  Pipelines melden `NON_CODE_CHECK: off - ... did not run, no file was checked` (nie „0 Funde“ und nie „nothing
  verified“: das ist der Wortlaut von `FATAL_NOTHING_VERIFIED`; im Manifest-Modus steht die Zeile vor jedem Schritt,
  auch vor einem Aufruffehler mit Exit 2) und schreiben `non_code_check=off` in die Laufzusammenfassung. Ein Repo ohne Komponenten nimmt den Weg vor K2: In beiden Shells
  Exit 2 mit `FATAL_NOTHING_VERIFIED` (keine CI-/Build-Datei geprüft), im Auto- und Manifest-Modus und über die
  CI-Wrapper. Eine Bestätigung oder Annahme ohne Schalter bleibt wirkungslos und wird so genannt. Code-Repos zeigen
  in der Zusammenfassung jetzt `off` statt früher `not_applicable`; die Zeile `NON_CODE_CHECK: off` erscheint nur
  bei `repo_kind=non_code_or_spec`, ohne Analyse oder wenn etwas wirkungslos angegeben wurde (Code-Läufe ohne
  Rauschen, Review 7).
- **Einschalten nur durch den Betreiber** (Review 7, Entscheidung des Koordinators, fail-closed):
  `--enable-non-code-check` / `-EnableNonCodeCheck`, CI-Variable `SBOMKIT_NON_CODE_CHECK=1` oder
  `non_code_check.enabled = true` (nur ein JSON-`true`) in einem Manifest **außerhalb** des geprüften Repos.
  `enabled = true` im Manifest des Repos selbst schaltet nicht ein – auch nicht über `..`, Link oder Junction (geprüft
  wird der lexikalische und der aufgelöste Pfad) und nicht über eine andere Schreibweise desselben Orts wie
  `\\localhost\C$\...` oder `\\?\C:\...` (Review 8: zusätzlich entscheidet die Dateiidentität – liegt einer der
  Elternordner des Manifests auf demselben Datenträger mit derselben Datei-ID wie die Wurzel, ist es im Repo;
  fail-closed: ein Ordner, der sich nicht statten lässt, oder eine Datei-ID 0 gilt als „im Repo“, die Zeile nennt
  „membership not provable“); die Zeile nennt es „given but without effect“. „Außerhalb“ heißt außerhalb dessen,
  was die Autoren des geprüften Repos kontrollieren: Wählt der Betreiber in einem Monorepo einen Unterordner als
  Wurzel und legt das Manifest an anderer Stelle desselben Checkouts ab, gilt es als außerhalb – das ist seine
  Wahl, der Kit kann sie nicht von einem Betreiber-Manifest unterscheiden. Vorrang:
  Kommandozeile und CI schalten ein; `enabled = false` in einem Manifest schaltet sie nicht ab, die Einschaltzeile
  nennt diesen Widerspruch; `SBOMKIT_NON_CODE_CHECK=0` heißt nur „kein Schalter aus CI“, andere Werte sind Exit 2
  (`SBOMKIT_SWITCH_INVALID`). Ist eingeschaltet, bleiben Bestätigung und Annahmen aus dem Repo-Manifest nutzbar (die
  Frage „In-Repo-Annahmen im harten Gate“ bleibt beim Anwender). Dann meldet die Prüfung
  `NON_CODE_CHECK: switched on via <Quelle> (experimental - not a guarantee)`, und der Text in SBOM-Eigenschaft und
  `PASS: NON_CODE_OR_SPEC_REPO` endet mit `experimental - not a guarantee`.
- **Manifest lesen:** Ein doppelter Schlüssel im Abschnitt `non_code_check` (auch der Abschnitt selbst doppelt) ist
  Exit 2. Gelesen wird so tolerant wie vom gemeinsamen Manifest-Leser (`sbom_common.load_manifest`: JSONC, YAML);
  vorher las die Prüfung strikt JSON und hätte ein JSONC-Manifest in jedem Lauf mit Exit 2 abgebrochen. Doppelte
  Schlüssel in anderen Abschnitten prüft der gemeinsame Leser nicht (offen, nicht Teil dieser Runde).
  Review 8: Aus einem YAML-Manifest (`.yaml`/`.yml`) wird der Abschnitt `non_code_check` nicht gelesen – Exit 2
  („use a JSON manifest or the operator switches“), auch wenn die Prüfung aus ist. Nach dem gemeinsamen YAML-Leser
  sind ein doppelter Schlüssel (der letzte gewinnt) und `yes`/`on`/`True` (als `true` gelesen) nicht mehr von einem
  sauberen Wert zu unterscheiden; ein zweiter YAML-Leser nur für diesen Abschnitt wäre die größere Änderung (Anker,
  Merge-Schlüssel, Tags). Bestätigung und Annahmen gehen weiter über Kommandozeile, CI-Variablen oder ein
  JSON-Manifest. Ein YAML-Manifest ohne diesen Abschnitt wird wie bisher gelesen.
- **Zweite Linie:** Das Ergebnis trägt `enabled_by`. `enrich_sbom.py`, `verify_sbom_compliance.py` und
  `evaluate_gate.py` (beim Schreiben des Gate-Berichts) nehmen ein Ergebnis ohne diesen Eintrag nicht an.
  `enforce_gate.py` bewertet den Gate-Bericht, nicht die Ergebnisdatei – das ist die dokumentierte Vertrauensgrenze
  aus Abschnitt 10.
- Code, Klassen und Tests von K2 bleiben erhalten; die K2-Tests laufen mit eingeschaltetem Schalter.

**Bekannte Grenzen (Gegenprüfung 6, eingeschaltet):**

- F1: Zeilen, die der Leser nicht als Schlüssel liest, werden still übersprungen. Ein Tab vor einem Kommentar hinter
  `image:` oder `apiVersion:`, Escapes in Schlüssel oder Wert, Tag/Anker am Schlüssel, der Wert in der Folgezeile oder
  eine Zeilenfortsetzung lassen Compose-, Kubernetes- und Helm-Dateien grün werden.
- F2: Ein Schlüssel `openapi`/`$schema` auf oberster Ebene nimmt eine Compose-Datei als Spezifikation aus.
- F3: Nicht modellierte Strukturen bleiben grün: Image in einem Blockskalar einer Liste, doppelte JSON-Schlüssel,
  Compose `include` mit fernem Ziel.
- F4: Deklarationen unter anderem Namen: Compose als `.md`, `.cff`, `.raml` oder ohne Endung, Dockerfile als `.txt`.
- F5: Job- und Bau-Dateien als Daten: Ansible-Rollen und -Plays mit Blockskalar, Azure-`extends`, GitLab-`include`,
  Bake- und Devcontainer-JSON werden grün statt `data_config`.
- F6: TOML mit Image oder Dockerfile (`fly.toml`) wird nicht gelesen.
- F7: Unicode-Zeilentrenner (NEL, LS, PS) verändern die Zeilenaufteilung.
- F8: PDF in anderen Dokumenten oder unter anderem Namen (als Mitglied von ODT/DOCX/EPUB, als `.txt`, als
  Base64-Data-URI in Markdown, ohne Endung) bleibt grün.
- F9: Eine nicht vollständig geprüfte PDF (anderer Filter, Prädiktor, Verschlüsselung, Objektstrom ohne `/Type`) fällt
  unter dieselbe Annahme `pdf` wie eine vollständig geprüfte; aktive Inhalte darin sieht die Prüfung nicht.

## 12. Weitergabepaket unter dist/ (11.12.2026)

Auftrag des Anwenders: Das Kit wird automatisch nach `dist\` exportiert. Stand: umgesetzt, gezielt getestet.

- **Ein Befehl:** `scripts/build_kit_dist.py` (Python wie `export_kit.py`; keine zusätzlichen bash-/PowerShell-Hüllen,
  die dasselbe zweimal bauen). Es ruft `export_kit.py` auf und ersetzt es nicht: Der Export eines Commits bleibt der
  einzige Weg aus dem Repository (Entscheidung vom 09.12.2026).
- **Name:** `sbom-kit-<version>-<commit>`. Das Kit führt keine eigene Release-Nummer; die einzige Version, unter der
  es sich nennt, ist die Werkzeugversion in jedem SBOM und Gate-Bericht (`sbom-kit-enricher`,
  `sbom-kit-gate`, heute `1.0.0`). Beide müssen übereinstimmen, sonst Exit 2. Der Commit (7 Zeichen)
  unterscheidet die Stände.
- **Schutzgeländer:** sauberer Arbeitsbaum und HEAD auf `main`; Abweichung nur mit ausdrücklichem Schalter
  (`--allow-dirty`, `--allow-non-main`), dann Probepaket mit Vermerk in `WEITERGABE.txt` und Namensendung `-probe`.
  Ohne Namensliste des Leck-Wächters kein Paket. Inhalte, die nie ausgeliefert werden (`.git`, `_laeufe`, Caches,
  `*.pyc`, `.env`, Agenten-Anleitungen), sind Exit 1.
- **Rauchtest aus dem Paket, nicht aus dem Repository:** Hilfe der Einstiegsskripte in bash und PowerShell 7,
  `compileall`, `bash -n`, PowerShell-Parser, Offline-Demo; das Paket muss danach bytegleich sein. Ergebnis
  „N of M“ in `WEITERGABE.txt`; nur M von M ergibt ein Paket. Die Einstiegsskripte haben keine Versionsausgabe; die
  Version steht im Paketnamen und in `WEITERGABE.txt`.
- **Leck-Wächter zweimal:** über den Export (in `export_kit.py`) und über das fertige Paket samt `WEITERGABE.txt`.
- **E7 gilt auch hier:** Ein vorhandenes Ziel (Ordner, ZIP oder Prüfsummendatei) wird nie gelöscht oder
  überschrieben; Abbruch mit Exit 2, nichts geändert. Entfernt werden nur Dateien, die derselbe Lauf vor einem
  Fehler angelegt hat (wie `EXPORT_REMOVED` in `export_kit.py`).
- **`dist/` im Arbeitsbaum** muss von git ignoriert sein (im Repository ist es das über `/*` in `.gitignore`); sonst
  Exit 2.
- **Grenzen:** Ohne bash und PowerShell 7 baut das Skript kein Paket (Exit 2). Gemessen nur unter Windows mit
  Python 3.14, Git Bash und PowerShell 7.
- **Review vom 11.12.2026 (Auflagen umgesetzt):** ZIP-Einträge `0644`, Shell-Skripte und in git ausführbare Dateien
  `0755` (`git archive` schreibt 0, das hätte unter Linux/macOS `0600` ergeben). Jede entpackte Datei wird gegen
  ihren Blob in `HEAD` geprüft, weil `git archive` mit `core.autocrlf=true` CRLF schreibt und die `.gitattributes`
  der Repo-Wurzel für den exportierten Unterbaum nicht gilt; dazu prüft der Rauchtest CR in Shell-Skripten. Eine
  eigene `sbom-kit/.gitattributes` wurde nicht versioniert (sie wäre eine weitere Datei in jedem Paket und in jedem
  Projekt, das das Kit einbindet; der Blob-Abgleich schließt den Fehler ohne sie). Der Rauchtest sieht
  `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP` und das Benutzer-site nicht. Eine unbrauchbare Namensliste ist Exit 2
  vor dem Bau, kein Leck-Fund.
- **Aufräumen und E7:** E7 schützt, was vor dem Lauf da war, und fremde Dateien. Was derselbe Lauf eben exklusiv
  angelegt hat und was nie vollständig wurde, ist keine Lieferung; es wird entfernt (wie `EXPORT_REMOVED` in
  `export_kit.py`). Danach wird nachgesehen: Bleibt etwas liegen, nennt `DIST_REMOVE_FAILED` den Pfad als
  unvollständig, und der nächste Bau trifft auf `DIST_TARGET_EXISTS` statt es zu überschreiben.
- **Offen (Befund an `export_kit.py`, nicht geändert):** Dessen Leck-Wächter läuft mit dem Temp-Ordner als
  Arbeitsordner und ohne `--rootdir`. pytest 9 geht dann jeden Ordner vom Laufwerk bis zum Wächter durch und listet
  die Nachbarn; ein Temp-Ordner, den ein anderer Prozess gleichzeitig löscht, bricht das Sammeln ab (Exit 2, im
  Testlauf dreimal in einer Sitzung). `build_kit_dist.py` gibt dem Aufruf den rootdir über `PYTEST_ADDOPTS` mit und
  setzt ihn beim eigenen Wächterlauf selbst. Die eigentliche Korrektur (`--rootdir` in `export_kit.py`) ist eine
  Änderung an bestehendem Code und wartet auf einen vollen Testlauf.

## 13. Repo-Runde 3 vom 11.12.2026 (Kit aus dem dist-Paket)

- **Skriptquelltext ohne Paketmanifest:** Ein Repository mit Python-/JavaScript-/Ruby-/PHP-/Perl-/Lua-Quelltext,
  der Fremdpakete importiert, aber ohne jedes Paketmanifest, wird wie bisher als `repo_kind=non_code_or_spec`
  eingeordnet. Die Einordnung lockert nichts (Exit 2 bleibt); die eingeschaltete Nicht-Code-Prüfung zählt solche
  Dateien als Software (nicht auf ihrer Dokumentliste), in beiden Shells gemessen. Irreführend war nur der Name: Er
  heißt „kein Paketmanifest, kein Binärformat, keine kompilierte Quelle“, nicht „kein Code“. Die Analyse hält die
  Skripte jetzt fest (`script_sources_without_manifest`) und nennt sie in `SCRIPT_SOURCES_WITHOUT_MANIFEST`: Ihre
  Importe sind aus dem Repository nicht ermittelbar und stehen nicht im SBOM. Der Wert `non_code_or_spec` wurde
  bewusst nicht umbenannt oder aufgeteilt: Er ist der Auslöser der Nicht-Code-Prüfung im Auto-Modus, und deren
  Meldung „software found“ mit den Dateinamen ist für genau diese Repositories die richtige Auskunft. Shell-, Batch-
  und PowerShell-Skripte zählen nicht mit (sie rufen Programme auf, importieren keine Pakete).
  Review der Runde 3 („Merge ja, mit Auflagen“), umgesetzt: Gezählt wird nach Dateiendung; Importe werden nicht
  gelesen (eine `.d.ts` zählt wie jede `.ts`), ein Skript ohne Endung (nur `#!`-Zeile) wird nicht erfasst. Die
  Zeile sagt „kein Paketmanifest, das das Kit erkennt“ und nennt Dateien, die wie ein Paketmanifest heißen, aber
  nicht gelesen werden (`Pipfile`, `requirements-*.txt`, `requirements/*.txt`, `environment.yml`, `cpanfile`, ...);
  der Rat lautet dann, deren Pakete zu deklarieren. Git-ignorierte Dateien zählen nicht mit, nach derselben Regel und
  mit denselben Funktionen wie die Nicht-Code-Prüfung (vorher: Skripte nur in einem ignorierten Ordner wurden
  gezählt, die Prüfung übersprang sie, der Lauf endete grün, während die Zeile „counts these files as software“
  sagte). Bezugsgröße der Zählung: „N of M file(s) seen“, die gesuchten Endungen stehen im Analyse-JSON.
  Bekannte Grenze (Monorepo): Ein erkanntes Manifest irgendwo macht das ganze Repository zu `code`; ein
  Skriptordner ohne eigenes Manifest neben einem Dienst mit Manifest wird nicht benannt.
  Nachprüfung (12.12.2026): Manifest-Kandidaten werden nur nach dem Namen gewählt (auch `requirements/REQ-001.txt`
  einer Spezifikation, auch ein `requirements.txt` in einem Ordner, den die Erkennung auslässt, etwa `docs/` oder
  `legacy/`); der Rat ist deshalb bedingt („if those files list packages“). Der Abgleich mit den ignorierten Ordnern
  prüft je Pfad nur dessen Vorfahren (vorher jeder Pfad gegen jeden Ordner: 300 000 × 2 000 = 159 s). Ist
  `non_code_check.py` nicht nutzbar oder scheitert git, steht der Grund im JSON und in der Zeile, und jede Datei
  zählt (nie weniger als die Prüfung sieht). Null gezählte, aber ignorierte Skripte ergeben eine eigene Zeile.
- **Weitergabepaket (offene P3 aus dem dist-Review):** Einträge in `HEAD` unter dem Kit-Ordner, die keine
  regulären Dateien sind (Link `120000`, Submodul `160000`, andere Modi), sind Exit 1
  (`DIST_EXPORT_UNSUPPORTED_ENTRY`) - vorher wurde ein Link als Textdatei mit seinem Ziel entpackt, hatte dieselbe
  Blob-Kennung und ging still ins Paket. Der Hinweis bei `DIST_EXPORT_NOT_COMMITTED_BYTES` nennt `core.autocrlf` nur
  noch für eine Abweichung, die genau eine LF-zu-CRLF-Umwandlung ist; andere Abweichungen (z. B. `export-ignore` aus
  `$GIT_DIR/info/attributes`) werden als solche benannt. `export-subst` greift beim Export eines Baums
  (`HEAD:sbom-kit`) nie und wird deshalb nicht mehr als Ursache genannt. Review der Runde 3: Die Art der
  Abweichung ist ein Feld (Tupel), nicht das Ende des Meldungstexts (eine Datei darf „... (CRLF line ends)“
  heißen). Bekannte Grenze: Eine Datei, die im Commit schon LF und CRLF mischt und per `eol=crlf` umgewandelt wird,
  ist keine reine LF-zu-CRLF-Umwandlung und heißt „other difference“ (abgelehnt wird sie trotzdem).

## 14. Repo-Runde 4 vom 12.12.2026 (Kit aus dem dist-Paket, Review nur lesend)

Grundsatz wie bisher: Was nicht belegt gelesen ist, wird benannt, nicht ins SBOM geschrieben.

- **Installationen in Dockerfiles und Skripten** (`DOCKER_RUN_INSTALLS_NOT_IN_SBOM`,
  `SCRIPT_INSTALLS_NOT_IN_SBOM`): Ein Paketname in einem Befehl belegt weder Version noch Quelle noch das, was
  mitinstalliert wird. Deshalb keine Komponente, sondern Datei, Zeile, Werkzeug und Pakete wie geschrieben.
  `${VAR}` wird nur durch eine ARG-Vorgabe derselben Stage ersetzt (Docker-Regel: globale ARG nur bei erneuter
  Deklaration), sonst bleibt es stehen. Ein Dockerfile mit Installationen, aber ohne lesbares Basisimage ist kein
  „nothing to declare“, sondern `tool_unavailable` mit Grund (`static_open`).
- **Makefile-Includes:** Pfade relativ zum Ordner des übergebenen Makefiles (make-Arbeitsverzeichnis), auch für
  Includes in eingebundenen Dateien. Optionale Includes generierter Abhängigkeitsdateien (`.d`) sind keine
  Deklaration und blockieren „nothing to declare“ nicht; jedes andere nicht verfolgbare Include schon.
  `-luuid` ist nur neben Windows-Systembibliotheken die SDK-Bibliothek, sonst libuuid (Komponente).
- **Skripte außerhalb der Manifest-Wurzeln:** Zählung nach Endung, je Datei gegen Manifeste ihrer Sprache im
  eigenen Ordner oder darüber; `.go` ohne `go.mod` zählt mit. Imports werden nicht gelesen (P3-6, optional, nicht
  umgesetzt: eine Standardbibliotheksliste für Python 3.9 gibt es nur fest verdrahtet; das Risiko eines falschen
  „nur Standardbibliothek“ ist größer als der Nutzen).
- **git-ignoriert heißt „von git nicht verfolgt“, nicht „nicht Teil des Produkts“:** Ordner, die die Scans
  behalten (`GIT_IGNORED_DIR_KEPT`), werden mit ihrer Skriptzahl genannt.
- **Builder-Stages:** nur die letzte Stage und ihre Vorfahren bilden das Image; Builder-Basisimages bekommen
  `scope: excluded` und `sbomkit:docker:stage=builder`. `--target` ist statisch unbekannt.
- **Python-Extras/Gruppen:** Extras `optional`, Entwicklungsgruppen `excluded`; mehrfach deklariert gewinnt der
  stärkste Scope.
- **Merge-Schlüssel:** nur die Schreibweise von `unknown` wird gefaltet; alle anderen Versionen behalten
  Groß-/Kleinschreibung (Lieferanten-SBOM-Zuordnung bleibt sonst unverändert).
- **P3-5 nicht umgesetzt:** Das Auto-Manifest schreibt `lifecycle_phase: build`. Für reines statisches Lesen wäre
  „vor dem Build“ treffender, aber das Kit-Vokabular (`before build` / `build` / `after build`) ist kein
  CycloneDX-Wert (`pre-build`); eine Änderung braucht eine Abbildungsentscheidung des Anwenders und kann einen
  nach dem Build laufenden Auto-Modus falsch beschreiben. Offen als Frage.
- **Lifecycle-Wert (Review der Runde 4, P2-5, behoben):** `before build`/`after build` standen unverändert in
  `metadata.lifecycles[].phase` – ungültiges CycloneDX 1.6 (cyclonedx-cli 0.27.2: „BOM is not valid“). Berichtigung:
  nicht ein, sondern sechs Schreiber (`enrich_sbom.py`, `build_bom_api_to_cdx.py`, `conan_graph_to_cdx.py`,
  `detect_vendored_headers.py`, `ingest_upstream_sboms.py`, `scan_lfs_and_staging.py`; der Reviewer nannte drei).
  Eine Abbildung `sbom_common.cdx_lifecycle` (`before build`→`pre-build`, `build`→`build`, `after build`→`post-build`,
  Enum-Werte unverändert, anderes als benannter Lebenszyklus `{"name": ...}`); `cisa:generationContext` und das
  Manifest-Vokabular bleiben unverändert (Abwärtskompatibilität). Abgebildet wird nur, was im Manifest oder im
  Eingangs-SBOM steht. Ohne cyclonedx-cli: `WARNING: SBOM_NOT_SCHEMA_VALIDATED`, Laufzusammenfassung
  `schema_validation` (beide Shells).
