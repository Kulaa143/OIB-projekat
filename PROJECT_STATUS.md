# PROJECT STATUS — Dependency Security Analyzer

**Rok za predaju:** 14. decembar 2026.
**Poslednje ažuriranje:** 6. decembar 2026. (Dan 3: graf zavisnosti)

## Završeni dani

- [x] **Dan 1 (2026-12-04):** okruženje, struktura projekta, modeli, baza, DI, osnovni Dashboard (commit `63235a4`, na GitHub-u)
- [x] **Dan 2 (2026-12-05):** upload i parsiranje CycloneDX JSON SBOM-a (commit `44e6ebb`, na GitHub-u)
- [x] **Migracija na .NET 8 LTS (2026-12-05):** projekat premešten na `D:\DependencySecurityAnalyzer`, klasični `.sln`, .NET 10 → .NET 8 (commit-ovi `78ad41d` i `72542de`, na GitHub-u)
- [x] **Dan 3 (2026-12-06):** graf zavisnosti, stranica Components. **Sve provere su izvršene** (clean, restore, build, 168 testova, migracije, browser). **Još nije commit-ovano**, jer se čeka odobrenje.

## Završene funkcionalnosti

### Dan 1
- Git (2.56.1); solution sa web i test projektom
- EF Core + SQLite, automatska primena migracija na startu
- Modeli: `Project`, `AnalysisRun`, `Component`, `Dependency`, `Vulnerability`, `Finding`
- Dashboard sa stvarnim brojevima iz baze, responzivni layout, generička stranica za grešku

### Dan 2
- Stranica **SBOM Upload** (`/Sbom/Upload`): naziv projekta + `.json` fajl, stanje učitavanja, jasne poruke o greškama
- `SbomFileValidator`: fajl postoji, nije prazan, ≤ 5 MB (podesivo), ekstenzija `.json`, čišćenje imena fajla
- `CycloneDxParser`:
  - bezbedno JSON parsiranje (MaxDepth 64);
  - provera `bomFormat`/`specVersion` (**1.4, 1.5, 1.6**);
  - čitanje `metadata.component` i `components` (uključujući ugnježdene), sa poljima name/version/type/purl/bom-ref;
  - limiti dužine polja i broja komponenti
- `EcosystemResolver`: OSV ekosistem iz PURL tipa
- Pravilo stabilnog identifikatora (bom-ref → PURL → name@version) i pravilo duplikata
- `SbomImportService`: validacija → parsiranje → upis u jednoj transakciji
- Stranice **Import Details** i **Projects**; prijateljska stranica za HTTP greške

### Migracija na .NET 8 (2026-12-05)
- `net10.0` → `net8.0`, EF Core 8.0.34, `global.json` bira .NET 8 SDK, `UseStaticFiles()` umesto `MapStaticAssets()`
- `DependencySecurityAnalyzer.sln` je jedini solution fajl

### Dan 3 (2026-12-06)
- **Parser:** čita CycloneDX `dependencies` (`ref` → `dependsOn`) uz strogu proveru strukture; neispravna struktura odbija SBOM. Uveden je limit od 100.000 referenci (`SbomUpload:MaxDependencies`). Pravila iz Dana 2 su očuvana, uključujući odbijanje konfliktnih bom-ref vrednosti.
- **`DependencyGraphAnalyzer`** (u memoriji, bez baze):
  - grane samo iz eksplicitnih deklaracija;
  - odvojene kategorije problema: nedostajući `ref`, nedostajući `dependsOn` cilj, self-reference, duplirane veze, spojene stavke istog `ref`-a;
  - **BFS** daje najkraću dubinu i najkraću putanju od korena;
  - klasifikacija Root / Direct / Transitive / Unreachable / Isolated;
  - **iterativni DFS sa tri boje** daje ciklične grane i reprezentativne cikluse (bez nabrajanja svih putanja);
  - složenost O(V + E), bez rekurzije.
- **Import:** komponente, grane, dubine i upozorenja se upisuju **jednom transakcijom**. Upozorenja se sada trajno čuvaju (`AnalysisRun.ImportWarnings`), pa se vide i kasnije, a ne samo jednom posle upload-a.
- **Migracija `AddDependencyGraphInfo`:** `AnalysisRun` dobija `HasDependencyData`, `MissingRefCount`, `MissingDependsOnCount`, `SelfReferenceCount`, `DuplicateDependencyCount` i `ImportWarnings`. Nove tabele nisu dodate.
- **`ComponentGraphService`:** učitava graf iz baze (3 upita, bez N+1), ponovo računa kategorije, cikluse i putanje, i priprema statistiku.
- **Stranica Components** (`/Components?runId=N`):
  - izbor importa i 8 statističkih kartica;
  - interaktivni graf (Cytoscape.js): hijerarhija po dubini, boje po kategoriji, crvene ciklične grane, zoom, pomeranje, klik na čvor;
  - panel detalja (PURL, verzija, ekosistem, dubina, roditelji, zavisnosti, najkraća putanja, ciklus);
  - filteri (direktne, tranzitivne, nedostupne, izolovane, ekosistem, maksimalna dubina) i tabela;
  - stanja učitavanja i greške;
  - napomena „Declared dependencies, not code reachability“.
- **JSON endpoint** `/Components/GraphData?runId=N`.
- **Import Details:** kolona Depth, trajna upozorenja, informacija o postojanju dependency podataka, dugme „View dependency graph“.
- Stavka **Components** u meniju je aktivna.
- **Cytoscape.js 3.35.0** (MIT): preuzet sa npm registra uz proveru SHA-512 integriteta, služi se lokalno (`wwwroot/lib/cytoscape/`, uz `LICENSE` i `SOURCE.txt`).
- **Novi primeri:** `Samples/graph-complex.json` (svi posebni slučajevi) i `Samples/invalid-dependencies.json`.

## Trenutno stanje aplikacije

- **Okruženje:** lokacija `D:\DependencySecurityAnalyzer`; cilj **.NET 8 (`net8.0`)**, SDK 8.0.202, runtime 8.0.3.
- **Build (2026-12-06):** `dotnet clean` + `dotnet restore` + `dotnet build DependencySecurityAnalyzer.sln` daju 0 upozorenja, 0 grešaka.
- **Testovi (2026-12-06):** `dotnet test DependencySecurityAnalyzer.sln` daje **168/168 prošlo** (93 postojeća + 75 novih).
- **Migracije:** `InitialCreate`, `AddComponentType`, `AddDependencyGraphInfo`. `has-pending-model-changes` kaže da nema razlika. Nova migracija je automatski primenjena na lokalnu bazu.
- **Ručna browser provera (2026-12-06):** Components stranica, graf, filteri, panel detalja, stari import bez podataka, XSS pokušaj, 404, mobilni prikaz, konzola bez grešaka (detalji u `Documentation/Testiranje.md`).
- **Test podaci u lokalnoj bazi:** projekti „Demo Shop“ (2 importa iz Dana 2), „Graph Demo“ (importi #3 i #4) i „XSS Test“ (import #5, ime komponente namerno sadrži HTML). To su uzorci iz ručnih provera, a ne lažna statistika. Mogu se obrisati brisanjem fajla `src/DependencySecurityAnalyzer.Web/dependency-analyzer.db`; baza se ponovo kreira pri startu.

## Poznati problemi / ograničenja

- **Graf ≠ izvršavanje koda:** dubina i putanje opisuju **deklarisane** zavisnosti iz SBOM-a, a ne dokaz da se kod izvršava. Ovo je namerno ograničenje metode i jasno je naznačeno u interfejsu.
- **Ciklusi:** broj ciklusa je broj povratnih grana koje DFS nađe. Prikazuje se jedan reprezentativni ciklus po povratnoj grani (najviše 100), a ne sve moguće ciklične putanje.
- **Najkraća putanja:** prikazuje se jedna najkraća putanja; sve putanje se ne nabrajaju.
- **Odsutna stavka vs. prazan `dependsOn`:** komponenta bez ijedne veze prikazuje se kao Isolated. Aplikacija ne razlikuje „komponenta nema svoju stavku u `dependencies`“ od „komponenta ima stavku sa praznim `dependsOn`“ (u oba slučaja nema izlaznih grana). Ulazne grane se normalno vide.
- **Stari importi:** importi napravljeni pre Dana 3 nemaju grane (`HasDependencyData = false`). Stranica to jasno kaže; za graf treba ponovo učitati SBOM.
- **Veliki grafovi:** graf sa više od 1500 komponenti se ne crta automatski (dugme „Draw graph anyway“); tabela i statistika rade uvek.
- **Sortiranje:** tabela komponenti sortira imena kako ih vraća SQLite (velika slova pre malih, npr. „Newtonsoft.Json“ pre „express“).
- **Sidebar:** stavka „Dependency Graph“ je i dalje *soon*. Graf je za sada na stranici Components; predlog je da Dan 7 nadogradi ovaj graf označavanjem ranjivih čvorova.
- **Fajl veći od 10 MB:** web server prekida konekciju pre koda aplikacije (browser prikazuje grešku konekcije). Ništa se ne čuva.
- Ekosistem za OS pakete (`pkg:deb`, `pkg:rpm`, `pkg:apk`) i `pkg:generic` je namerno „Unknown“.
- Podržan je samo CycloneDX **JSON** 1.4–1.6 (ne XML, ne SPDX).
- Ime projekta se poredi tačno (osetljivo na velika i mala slova).
- Nema brisanja projekata iz interfejsa.
- **Disk C: je kritično pun** (oko **36 MB** slobodno 2026-12-06). `%TEMP%` sadrži oko 470 MB ostataka Visual Studio-a i VS Code-a (`vscode-stable-user-x64` oko 270 MB, `VSTelem` oko 196 MB). Nisu obrisani bez odobrenja. Tokom Dana 3 privremeni fajlovi build-a su preusmereni na `D:\dsa-temp`.
- Instalirani .NET 8 je stariji (SDK 8.0.202, runtime 8.0.3) i nema najnovije bezbednosne zakrpe; treba ga ažurirati kada bude prostora na C:.
- Pri prvom pokretanju posle migracije na .NET 8 log je jednom prijavio grešku konekcije ka SQLite bazi. Nije se ponovila (ni na Danu 3), a uzrok nije utvrđen.

## Plan po danima

| Dan | Datum | Cilj |
|---|---|---|
| 1 | 04.12. | ✅ Postavka projekta, modeli, baza, Dashboard |
| 2 | 05.12. | ✅ Projects stranica + SBOM Upload + CycloneDX JSON parser + testovi |
| 3 | 06.12. | ✅ Graf zavisnosti: `dependencies`, direktne/tranzitivne, BFS dubina, ciklusi, putanje + Components stranica (Cytoscape.js) + testovi |
| 4 | 07.12. | OSV.dev klijent: upiti, CVE alijasi, CVSS, greške/timeout + testovi |
| 5 | 08.12. | Procena izloženosti (koristi `Depth`/`HasDependencyData`) + podesivi risk scoring + testovi |
| 6 | 09.12. | Vulnerabilities lista + detalji + ručna verifikacija + testovi |
| 7 | 10.12. | Recommendations + označavanje ranjivih čvorova u grafu (Dependency Graph) |
| 8 | 11.12. | Dashboard grafici (Chart.js) + Analysis History + stanja učitavanja/grešaka |
| 9 | 12.12. | Bezbednosno ojačavanje, end-to-end test sa primer SBOM fajlovima |
| 10 | 13.12. | Završna dokumentacija, priprema odbrane, završna provera |

## Preostali zadaci

- Commit i push Dana 3 (čeka odobrenje).
- Sve stavke za Dan 4–10 iz tabele iznad.
- Osloboditi prostor na disku C: (čeka odobrenje).

## Uputstvo za sledeću sesiju

1. Pročitati `CLAUDE.md` i ovaj fajl.
2. Proveriti da je Dan 3 commit-ovan i poslat (`git status`, `git log`).
3. Proveriti slobodan prostor na C: pre restore-a ili instalacija. Za build se može postaviti `$env:TEMP='D:\dsa-temp'; $env:TMP='D:\dsa-temp'`.
4. Pokrenuti `dotnet build DependencySecurityAnalyzer.sln` i `dotnet test DependencySecurityAnalyzer.sln` (očekivano 168/168, net8.0).
5. Sačekati odobrenje za **Dan 4** (OSV.dev). Za upit koristiti `Component.Ecosystem`, `Name` i `Version`. Komponente bez ekosistema ili verzije ne mogu se pouzdano proveriti, pa to treba jasno prikazati, a ne izmišljati.
