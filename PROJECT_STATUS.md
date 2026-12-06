# STANJE PROJEKTA — Dependency Security Analyzer

**Rok za predaju:** 14. decembar 2026.
**Poslednje ažuriranje:** 6. decembar 2026. (Dan 4: OSV.dev integracija — implementirano i provereno, **nije commit-ovano**)

## Završeni dani

- [x] **Dan 1 (2026-12-04):** okruženje, struktura projekta, modeli, baza, DI, osnovna kontrolna tabla (commit `63235a4`, na GitHub-u)
- [x] **Dan 2 (2026-12-05):** otpremanje i parsiranje CycloneDX JSON SBOM-a (commit `44e6ebb`, na GitHub-u)
- [x] **Migracija na .NET 8 LTS (2026-12-05):** projekat premešten na `D:\DependencySecurityAnalyzer`, klasični `.sln`, .NET 10 → .NET 8 (commit-ovi `78ad41d` i `72542de`, na GitHub-u)
- [x] **Dan 3 (2026-12-06):** graf zavisnosti, stranica Komponente (commit `2d25d9b`, na GitHub-u)
- [x] **Lokalizacija (2026-12-06):** korisnički interfejs i dokumentacija prevedeni na srpski (latinica). Build, 168 testova i provera u browseru su izvršeni. Lokalni commit `4e6933f`, **još nije push-ovan**.
- [x] **Dan 4 (2026-12-06):** OSV.dev integracija. Build, 274 testa, provera migracija i provera u browseru (sa pravim OSV.dev) su izvršeni. **Izmene nisu commit-ovane** (čeka odobrenje).

## Završene funkcionalnosti

### Dan 1
- Git (2.56.1); solution sa web i test projektom
- EF Core + SQLite, automatska primena migracija na startu
- Modeli: `Project`, `AnalysisRun`, `Component`, `Dependency`, `Vulnerability`, `Finding`
- Kontrolna tabla sa stvarnim brojevima iz baze, responzivni raspored, generička stranica za grešku

### Dan 2
- Stranica **Otpremanje SBOM-a** (`/Sbom/Upload`): naziv projekta + `.json` fajl, stanje učitavanja, jasne poruke o greškama
- `SbomFileValidator`: fajl postoji, nije prazan, ≤ 5 MB (podesivo), ekstenzija `.json`, čišćenje imena fajla
- `CycloneDxParser`:
  - bezbedno JSON parsiranje (MaxDepth 64);
  - provera `bomFormat`/`specVersion` (**1.4, 1.5, 1.6**);
  - čitanje `metadata.component` i `components` (uključujući ugnježdene), sa poljima name/version/type/purl/bom-ref;
  - limiti dužine polja i broja komponenti
- `EcosystemResolver`: OSV ekosistem iz PURL tipa
- Pravilo stabilnog identifikatora (bom-ref → PURL → name@version) i pravilo duplikata
- `SbomImportService`: validacija → parsiranje → upis u jednoj transakciji
- Stranice **Detalji uvoza** i **Projekti**; prijateljska stranica za HTTP greške

### Migracija na .NET 8 (2026-12-05)
- `net10.0` → `net8.0`, EF Core 8.0.34, `global.json` bira .NET 8 SDK, `UseStaticFiles()` umesto `MapStaticAssets()`
- `DependencySecurityAnalyzer.sln` je jedini solution fajl

### Dan 3 (2026-12-06)
- **Parser:** čita CycloneDX `dependencies` (`ref` → `dependsOn`) uz strogu proveru strukture; neispravna struktura odbija SBOM. Uveden je limit od 100.000 referenci (`SbomUpload:MaxDependencies`). Pravila iz Dana 2 su očuvana, uključujući odbijanje konfliktnih bom-ref vrednosti.
- **`DependencyGraphAnalyzer`** (u memoriji, bez baze):
  - grane samo iz eksplicitnih deklaracija;
  - odvojene kategorije problema: nedostajući `ref`, nedostajući `dependsOn` cilj, samoreferenca, duplirane veze, spojene stavke istog `ref`-a;
  - **BFS** daje najkraću dubinu i najkraću putanju od korena;
  - klasifikacija Root / Direct / Transitive / Unreachable / Isolated (u interfejsu: korenska, direktna, tranzitivna, nedostupna, izolovana);
  - **iterativni DFS sa tri boje** daje ciklične grane i reprezentativne cikluse (bez nabrajanja svih putanja);
  - složenost O(V + E), bez rekurzije.
- **Uvoz:** komponente, grane, dubine i upozorenja se upisuju **jednom transakcijom**. Upozorenja se trajno čuvaju (`AnalysisRun.ImportWarnings`).
- **Migracija `AddDependencyGraphInfo`:** `AnalysisRun` dobija `HasDependencyData`, `MissingRefCount`, `MissingDependsOnCount`, `SelfReferenceCount`, `DuplicateDependencyCount` i `ImportWarnings`. Nove tabele nisu dodate.
- **`ComponentGraphService`:** učitava graf iz baze (3 upita, bez N+1), ponovo računa kategorije, cikluse i putanje, i priprema statistiku.
- **Stranica Komponente** (`/Components?runId=N`): izbor uvoza, 8 statističkih kartica, interaktivni graf (Cytoscape.js), panel detalja, filteri, tabela, stanja učitavanja i greške, napomena „Deklarisane zavisnosti, a ne dostupnost ranjivog koda.“
- **JSON endpoint** `/Components/GraphData?runId=N`.
- **Detalji uvoza:** kolona Dubina, trajna upozorenja, podatak o postojanju sekcije `dependencies`, dugme „Prikaži graf zavisnosti“.
- **Cytoscape.js 3.35.0** (MIT): preuzet sa npm registra uz proveru SHA-512 integriteta, služi se lokalno (`wwwroot/lib/cytoscape/`).
- **Novi primeri:** `Samples/graph-complex.json` i `Samples/invalid-dependencies.json`.

### Lokalizacija na srpski (2026-12-06)
- **Interfejs:** meni, Kontrolna tabla, Projekti, Otpremanje SBOM-a, Detalji uvoza, Komponente, stranice za grešku/404; naslovi, kartice, tabele, dugmad, filteri, opisi (tooltip), poruke o uspehu/grešci, stanja učitavanja i prazna stanja. `<html lang="sr-Latn">`.
- **Poruke servisa:** sve poruke koje korisnik vidi (`SbomFileValidator`, `CycloneDxParser`, `SbomImportService`, `DependencyGraphAnalyzer.DescribeIssues`, `HomeController.Status`, `SbomController`) i JS poruke (`sbom-upload.js`, `components-graph.js`).
- **Prikaz enum vrednosti:** novi `Models/DisplayText.cs` (status analize, npr. `Imported` → „Uvezeno“) i `POSITION_LABELS` u `components-graph.js` (npr. `Direct` → „Direktna“). Vrednosti u bazi i logici ostaju na engleskom.
- **Raspored:** panel detalja komponente ima širu kolonu oznaka (`col-5`), jer su srpske oznake duže.
- **Testovi:** promenjeni su samo očekivani tekstovi poruka u 6 test fajlova; logika testova i aplikacije nije menjana.
- **Dokumentacija:** `CLAUDE.md` preveden na srpski (pravilo o jeziku interfejsa promenjeno u „srpski, latinica“); `README.md` (dodati osnovni pojmovi), `Documentation/*.md` (ujednačeni termini: uvoz, otpremanje, samoreferenca, nazivi stranica; rečnik pojmova u `Odbrana.md`; odeljak o lokalizaciji u `Arhitektura.md`), `Samples/README.md`.
- **Na engleskom namerno ostaju:** imena klasa/metoda/promenljivih, JSON polja (`ref`, `dependsOn`, `bom-ref`), API putanje, tabele/kolone, enum vrednosti, standardni nazivi (SBOM, CycloneDX, PURL, OSV, CVE, CVSS, JSON, BFS, DFS), nazivi ekosistema (npm, PyPI, NuGet, Maven), CycloneDX tipovi komponenti (`library`, `application`), naziv proizvoda „Dependency Security Analyzer“, „UTC“, „Status“.

### Dan 4 (2026-12-06) — OSV.dev
- **`PackageUrl`:** strogo parsiranje PURL-a (tip, namespace, ime, verzija; `%40` → `@`; qualifiers/subpath se preskaču).
- **`OsvPackageQueryBuilder`:** ime paketa iz PURL-a po ekosistemu (Maven `groupId:artifactId`, npm `@scope/ime`, Go pun put modula, Packagist `vendor/paket`, ostali samo ime). Ako identitet nije pouzdan, upit se **ne šalje** (status „Upit nije moguće formirati“ + razlog).
- **`OsvClient`** (typed `HttpClient` preko `IHttpClientFactory`): `POST /v1/query`, async, timeout 15 s, do 10 stranica (`page_token`), limit 10 MB po odgovoru, greške (mreža, timeout, HTTP, neispravan JSON/struktura) vraća kao rezultat, a ne kao izuzetak.
- **`OsvVulnerabilityMapper`:** OSV ID, alijasi (CVE, GHSA…), opis, datumi (i sa 9 decimala), CVSS **vektor** po dokumentovanom pravilu, `SourceSeverity` iz `database_specific.severity`, bezbedni linkovi. `CvssScore` ostaje `null` (OSV ne daje broj).
- **`VulnerabilityScanService`:** grupisanje istih paketa (jedan upit), najviše 4 paralelna upita, delimičan otkaz ne zaustavlja ostale, upsert ranjivosti po `OsvId`, `Finding` sa `FirstDetectedAt`/`LastConfirmedAt`, 6 statusa po komponenti, jedan `SaveChanges`.
- **Ponovljena provera:** nalazi se ne brišu; ručna verifikacija ostaje; nalazi koje poslednja provera nije vratila prikazuju se kao „ranije pronađeno“.
- **Migracija `AddVulnerabilityScanInfo`:** `Component` (`VulnerabilityCheckStatus`, `VulnerabilityCheckedAt`, `VulnerabilityCheckMessage`), `Finding` (`FirstDetectedAt`, `LastConfirmedAt`), `Vulnerability` (`SourceSeverity`, `References`), `AnalysisRun` (`VulnerabilityScanCompletedAt`). Bez novih tabela; primenjena na lokalnu bazu bez resetovanja.
- **Interfejs (Detalji uvoza):** panel „Provera ranjivosti (OSV.dev)“ (dugme sa stanjem učitavanja, vreme poslednje provere, brojevi po statusu, napomena da neuspeh ≠ bezbedno i da se CVSS broj ne izmišlja) i kolona „Ranjivosti (OSV)“ (status, poruka, OSV ID sa linkom, CVE, ozbiljnost izvora, oznaka „ranije pronađeno“).
- **Konfiguracija:** sekcija `Osv` u `appsettings.json`.
- **Audit pre commit-a:** kartica na kontrolnoj tabli preimenovana iz „Ranjivosti“ u „OSV zapisi“ (uz objašnjenje), a na Detaljima uvoza „različitih ranjivosti“ → „različitih OSV zapisa“, jer se broje OSV ID-jevi, a ne jedinstveni problemi (83 zapisa = 79 CVE-ova u lokalnoj bazi). Dodato 5 testova za ponovljenu proveru i alijase. Logika nije menjana.
- **Testovi:** 106 novih (ukupno 274; od toga 5 dodato u auditu pre commit-a).

## Trenutno stanje aplikacije

- **Okruženje:** lokacija `D:\DependencySecurityAnalyzer`; cilj **.NET 8 (`net8.0`)**, SDK 8.0.202, runtime 8.0.3.
- **Disk:** na C: je oko **22 GB** slobodno (2026-12-06), posle premeštanja ličnih fakultetskih materijala na D: i uklanjanja starog NuGet keša.
- **NuGet keš je na D:** korisničke promenljive okruženja `NUGET_PACKAGES = D:\DevCache\nuget\packages` i `NUGET_HTTP_CACHE_PATH = D:\DevCache\nuget\http-cache`. Projekat se ne menja; `project.assets.json` koristi samo `D:\DevCache\nuget\packages`. Visual Studio, VS Code i terminali pokrenuti pre ove izmene moraju se ponovo pokrenuti da bi videli nove promenljive.
- **Lokalni alat `dotnet-ef` 8.0.34** (manifest `dotnet-tools.json` u korenu projekta) radi iz keša na D:. Posle premeštanja keša, .NET keš za pronalaženje alata (`C:\Users\W10\.dotnet\toolResolverCache\1\dotnet-ef`) pokazivao je na obrisani folder na C:, pa je preimenovan u `dotnet-ef.bak`; `dotnet tool restore` je napravio novi, ispravan zapis.
- **Build (2026-12-06, Dan 4):** `dotnet build DependencySecurityAnalyzer.sln` daje 0 upozorenja i 0 grešaka.
- **Testovi (2026-12-06, Dan 4):** **274/274 prošlo** (168 postojećih + 106 novih).
- **Migracije:** `InitialCreate`, `AddComponentType`, `AddDependencyGraphInfo`, `AddVulnerabilityScanInfo`. `dotnet ef migrations has-pending-model-changes` kaže da nema razlika.
- **Ručna provera Dana 4 (2026-12-06):** pravi OSV.dev upiti za uvoze #3 (23 nalaza) i #7 (78 nalaza, uključujući Maven `jackson-databind`); ponovljena provera bez duplikata; konzola bez grešaka; mobilni prikaz bez horizontalnog skrolovanja. Rezervna kopija baze pre Dana 4: `D:\dsa-temp\dependency-analyzer.before-day4.db`.
- **Ručna browser provera lokalizacije (2026-12-06):** Kontrolna tabla, Projekti, Otpremanje SBOM-a, Detalji uvoza, Komponente (graf, panel detalja, filteri, tabela), poruka o uspehu, serverske greške (neispravan JSON, ne-CycloneDX, neispravan `dependsOn`), JS greške (pogrešna ekstenzija, fajl > 5 MB), 404 stranica, mobilni prikaz (375 px, bez horizontalnog skrolovanja, meni „Meni“), prikaz slova čćšžđ ČĆŠŽĐ.
- **Test podaci u lokalnoj bazi:** projekti „Demo Shop“, „Graph Demo“, „XSS Test“ (uvozi #1–#5) i dva uvoza iz provere lokalizacije (#6 i #7). Uvoz #6 ima pokvaren naziv projekta („Lokalizacija cc��d“), jer je curl u Windows komandnoj liniji poslao naziv u pogrešnom kodiranju; uvoz #7, poslat kao UTF-8, prikazuje „Lokalizacija čćšžđ ČĆŠŽĐ“ ispravno. Svi su uzorci, a ne lažna statistika; brišu se brisanjem fajla `src/DependencySecurityAnalyzer.Web/dependency-analyzer.db`.

## Poznati problemi / ograničenja

- **Graf ≠ izvršavanje koda:** dubina i putanje opisuju **deklarisane** zavisnosti iz SBOM-a, a ne dokaz da se kod izvršava. Ovo je namerno ograničenje metode i jasno je naznačeno u interfejsu.
- **Stara upozorenja na engleskom:** upozorenja uvoza se čuvaju u bazi u trenutku uvoza, pa uvozi napravljeni pre lokalizacije (#1–#5) i dalje prikazuju engleska upozorenja. Postojeći podaci namerno nisu menjani; novi uvozi imaju srpska upozorenja.
- **Kontrola za izbor fajla:** tekst dugmeta („Choose file“ / „Одабери фајл“) ispisuje sam browser prema jeziku operativnog sistema i ne može se prevesti bez zamene kontrole.
- **HTML entiteti:** Razor podrazumevano kodira slova č, ć, š, ž, đ kao HTML entitete (npr. `&#x161;`). Browser ih prikazuje ispravno; to nije greška.
- **Ciklusi:** broj ciklusa je broj povratnih grana koje DFS nađe. Prikazuje se jedan reprezentativni ciklus po povratnoj grani (najviše 100), a ne sve moguće ciklične putanje.
- **Najkraća putanja:** prikazuje se jedna najkraća putanja; sve putanje se ne nabrajaju.
- **Odsutna stavka vs. prazan `dependsOn`:** komponenta bez ijedne veze prikazuje se kao izolovana; aplikacija ne razlikuje ova dva slučaja.
- **Stari uvozi:** uvozi napravljeni pre Dana 3 nemaju grane (`HasDependencyData = false`). Stranica to jasno kaže; za graf treba ponovo učitati SBOM.
- **Veliki grafovi:** graf sa više od 1500 komponenti se ne crta automatski (dugme „Ipak nacrtaj graf“); tabela i statistika rade uvek.
- **Sortiranje:** tabela komponenti sortira imena kako ih vraća SQLite (velika slova pre malih).
- **Meni:** stavka „Graf zavisnosti“ je i dalje *uskoro*. Graf je za sada na stranici Komponente; predlog je da Dan 7 nadogradi ovaj graf označavanjem ranjivih čvorova.
- **Fajl veći od 10 MB:** web server prekida konekciju pre koda aplikacije. Ništa se ne čuva.
- Ekosistem za OS pakete (`pkg:deb`, `pkg:rpm`, `pkg:apk`) i `pkg:generic` je namerno nepoznat, pa se takve komponente ne šalju OSV-u („Upit nije moguće formirati“).
- **CVSS broj (Dan 4):** OSV daje samo CVSS vektor, pa je `CvssScore` uvek `null`. Dan 5 mora odlučiti da li se osnovni skor računa iz vektora po zvaničnoj CVSS formuli (jasno označeno kao izračunato) ili rizik ostaje nepoznat.
- **OSV ograničenja (Dan 4):** upiti idu po paketu (`/v1/query`, ne `/v1/querybatch`); nema automatskog ponovnog pokušaja; `Finding.FixedVersion` se još ne popunjava (Dan 7); isti problem može imati dva OSV zapisa (npr. `GHSA-…` i `PYSEC-…` sa istim CVE-om) i oba se prikazuju; nalazi se ne brišu automatski (namerno).
- **Statusi „Provera nije uspela“ i „Provera nije kompletna“** nisu izazvani ručno u browseru; pokriveni su automatskim testovima.
- **Provera blokira zahtev:** OSV provera radi unutar HTTP zahteva (za demo SBOM-ove traje nekoliko sekundi). Za vrlo velike SBOM-ove bilo bi bolje pozadinsko izvršavanje, ali to nije urađeno.
- Podržan je samo CycloneDX **JSON** 1.4–1.6 (ne XML, ne SPDX).
- Ime projekta se poredi tačno (osetljivo na velika i mala slova).
- Nema brisanja projekata iz interfejsa.
- Instalirani .NET 8 je stariji (SDK 8.0.202, runtime 8.0.3) i nema najnovije bezbednosne zakrpe. Na C: sada ima dovoljno prostora za ažuriranje, ali ono nije urađeno; čeka posebnu odluku.

## Plan po danima

| Dan | Datum | Cilj |
|---|---|---|
| 1 | 04.12. | ✅ Postavka projekta, modeli, baza, Kontrolna tabla |
| 2 | 05.12. | ✅ Projekti + Otpremanje SBOM-a + CycloneDX JSON parser + testovi |
| 3 | 06.12. | ✅ Graf zavisnosti: `dependencies`, direktne/tranzitivne, BFS dubina, ciklusi, putanje + stranica Komponente (Cytoscape.js) + testovi |
| — | 06.12. | ✅ Lokalizacija interfejsa i dokumentacije na srpski (latinica) |
| 4 | 06.12. | ✅ OSV.dev klijent: upiti iz PURL-a, CVE alijasi, CVSS vektor, greške/timeout, statusi provere + testovi |
| 5 | 08.12. | Procena izloženosti (koristi `Depth`/`HasDependencyData`) + podesivi risk scoring + testovi |
| 6 | 09.12. | Ranjivosti (lista) + Detalji ranjivosti + ručna verifikacija + testovi |
| 7 | 10.12. | Preporuke + označavanje ranjivih čvorova u grafu (Graf zavisnosti) |
| 8 | 11.12. | Grafici na kontrolnoj tabli (Chart.js) + Istorija analiza + stanja učitavanja/grešaka |
| 9 | 12.12. | Bezbednosno ojačavanje, end-to-end test sa primer SBOM fajlovima |
| 10 | 13.12. | Završna dokumentacija, priprema odbrane, završna provera |

## Preostali zadaci

- Commit izmena Dana 4 (čeka odobrenje).
- Push commit-a `4e6933f`, `d253ce1` i budućeg commit-a Dana 4 (čeka odobrenje).
- Sve stavke za Dan 5–10 iz tabele iznad. **Sav novi tekst u interfejsu pisati na srpskom (latinica).**

## Uputstvo za sledeću sesiju

1. Pročitati `CLAUDE.md` i ovaj fajl.
2. Proveriti Git stanje (`git status`, `git log`); izmene Dana 4 možda još nisu commit-ovane.
3. Pokrenuti `dotnet tool restore` i `dotnet ef --version` (očekivano 8.0.34).
4. Pokrenuti `dotnet build` i `dotnet test DependencySecurityAnalyzer.sln` (očekivano 0 upozorenja i 274/274, net8.0).
5. Sačekati odobrenje za **Dan 5** (procena izloženosti i skor rizika). Prvo odlučiti o CVSS broju: OSV daje samo vektor (`Vulnerability.CvssVector`), a `CvssScore` je `null`. Izloženost koristi `Component.Depth` i `AnalysisRun.HasDependencyData`. Nalaze sa oznakom „ranije pronađeno“ i komponente sa statusom `Failed`/`Incomplete` treba jasno tretirati u prikazu rizika.
