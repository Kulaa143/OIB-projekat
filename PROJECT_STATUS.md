# STANJE PROJEKTA — Dependency Security Analyzer

**Rok za predaju:** 14. decembar 2026.
**Poslednje ažuriranje:** 9. decembar 2026. (Faza 8 — bezbednosni audit i ojačavanje, implementirano i provereno; **nije commit-ovano**, čeka odobrenje. Sve faze do 6.5 su na GitHub-u.)

## Završeni dani

- [x] **Dan 1 (2026-12-04):** okruženje, struktura projekta, modeli, baza, DI, osnovna kontrolna tabla (commit `63235a4`, na GitHub-u)
- [x] **Dan 2 (2026-12-05):** otpremanje i parsiranje CycloneDX JSON SBOM-a (commit `44e6ebb`, na GitHub-u)
- [x] **Migracija na .NET 8 LTS (2026-12-05):** projekat premešten na `D:\DependencySecurityAnalyzer`, klasični `.sln`, .NET 10 → .NET 8 (commit-ovi `78ad41d` i `72542de`, na GitHub-u)
- [x] **Dan 3 (2026-12-06):** graf zavisnosti, stranica Komponente (commit `2d25d9b`, na GitHub-u)
- [x] **Lokalizacija (2026-12-06):** korisnički interfejs i dokumentacija prevedeni na srpski (latinica). Build, 168 testova i provera u browseru su izvršeni. Lokalni commit `4e6933f`, **još nije push-ovan**.
- [x] **Dan 4 (2026-12-06):** OSV.dev integracija. Build, 274 testa, provera migracija i provera u browseru (sa pravim OSV.dev) su izvršeni. Lokalni commit `6373f8c`, **još nije push-ovan** (zajedno sa `4e6933f` i `d253ce1`).
- [x] **Faza 0 (2026-12-06):** provera i zaštita stanja pre novog plana faza (samo čitanje): Git čist, build 0 upozorenja, 274/274 testa, baza ispravna (`integrity_check`, strani ključevi). Ništa nije menjano.
- [x] **Faza 1 (2026-12-06):** podrška za CycloneDX 1.7, Syft primeri, potvrda nepoznate dubine testovima, dokumentacija. Build 0 upozorenja, **287/287** testova, provera u browseru na privremenoj bazi. **Izmene nisu commit-ovane** (čeka odobrenje).
- [x] **Faza 2 (2026-12-06):** CSS dizajn tokeni, ispravke WCAG kontrasta, vidljiv fokus, „Preskoči na sadržaj“, prelamanje dugih vrednosti. Build 0 upozorenja, **313/313** testova, provera u browseru (desktop, tastatura, 375 px) na privremenoj bazi. **Izmene nisu commit-ovane** (čeka odobrenje).
- [x] **Faza 3 (2026-12-06):** merenje performansi na zasebnoj privremenoj bazi (1.000 / 5.000 / 10.000 komponenti); dokazan problem sa prikazom velikih lista, rešen paginacijom. Build 0 upozorenja, **333/333** testova. **Izmene nisu commit-ovane** (čeka odobrenje).
- [x] **Faza 4 (2026-12-06):** CVSS osnovni skor iz vektora (v3.1, v3.0, v2; v4 i neispravan vektor ostaju nepoznati), procena izloženosti iz dubine, `RiskScore = CVSS × faktor`, kategorije, podesivi faktori, prikaz na stranici Detalji uvoza. Build 0 upozorenja, **403/403** testova, provera u browseru na privremenoj bazi sa stvarnim OSV podacima. **Izmene nisu commit-ovane** (čeka odobrenje).
- [x] **Faza 4A (2026-12-06):** stranice Ranjivosti i Detalji ranjivosti, grupisanje OSV zapisa po CVE-u, filteri i sortiranje po riziku, verzije sa ispravkom iz OSV-a, ručna verifikacija. Build 0 upozorenja, **436/436** testova, provera u browseru (desktop i 375 px) na privremenoj bazi. **Izmene nisu commit-ovane** (čeka odobrenje).
- [x] **Faza 5 (2026-12-06):** stranica Graf zavisnosti: čvorovi obojeni prema riziku i statusu ranjivosti, legenda kao filter, filter položaja, fokus na ranjive komponente i njihove putanje, pretraga, panel detalja sa povezanim ranjivostima, rad sa velikim grafovima. Build 0 upozorenja, **472/472** testa, provera u browseru (desktop i 375 px, uključujući sintetički graf od 2001 čvora) na privremenoj bazi. **Izmene nisu commit-ovane** (čeka odobrenje).
- [x] **Faza 5A (2026-12-06):** stranice Preporuke (po komponenti, prioritet po riziku, „OSV podatak“ naspram „Heuristički predlog“, verzije sa ispravkom samo iz OSV-a, link na Detalje ranjivosti) i Istorija analiza (svi uvozi sa brojevima i stanjem OSV provere: samo uvoz / završena / nepotpuna / neuspela / bez upita). Bez migracije. Build 0 upozorenja, **502/502** testa, provera u browseru (desktop i 375 px, uključujući stvarno neuspelu proveru) na privremenoj bazi. **Izmene nisu commit-ovane** (čeka odobrenje).
- [x] **Vizuelni redizajn (2026-12-07):** „Technical / Professional“, teal akcenat, tamni meni i svetao sadržaj. Novi tokeni i zajedničke komponente u `site.css`, ikonice u meniju, podnaslov stranice, nova kontrolna tabla (raspodela nalaza po CVSS-u i po procenjenom riziku, matrica dubina × ozbiljnost, poslednji uvoz sa akcijama), redizajniran graf (istaknuta putanja od korena do izabrane komponente, bolja legenda i kontrole), ujednačene ostale stranice. Bez nove biblioteke, bez promene baze i poslovnih algoritama. Build 0 upozorenja, **543/543** testa, provera u browseru (desktop, tablet 768 px, mobilni 375 px, prazna baza) na privremenoj kopiji baze. **Nije commit-ovano.**
- [x] **Faza 6 (2026-12-07):** grafikoni na kontrolnoj tabli (Chart.js 4.6.3, lokalno): procenjeni rizik, nalazi po dubini zavisnosti (po CVSS ozbiljnosti) i komponente sa najviše ranjivosti (klik otvara nalaze). Svaki grafikon ima tabelu sa istim podacima. Trend kroz istoriju namerno nije urađen. Bez promene baze i algoritama. Build 0 upozorenja, **553/553** testa, provera u browseru (desktop, tablet 768 px, mobilni 375 px, prazna baza) na privremenoj bazi. Dopuna: klik na komponentu filtrira po tačnom `ComponentId`, a ne tekstualnom pretragom. **Nije commit-ovano.**
- [x] **Faza 6.5, korak 1 (2026-12-07):** rezervna kopija projekta i baze u `D:\dsa-backup\2026-12-07_faza6.5-korak1\` (projekat sa `.git`, baza kopirana SQLite Online Backup API-jem, sadržaj proveren), pregled Git izmena i stanja baze. Ništa u projektu nije menjano.
- [x] **Git checkpoint (2026-12-07):** izmene Faza 1–6 i redizajna commit-ovane u 4 commit-a (`3fe1ae4` backend, `c3b1b06` interfejs i grafikoni, `e1c7f1c` testovi, `b5642da` dokumentacija) i push-ovane na GitHub zajedno sa `4e6933f`, `d253ce1` i `6373f8c`. Napomene „nije commit-ovano“ i „nije push-ovano“ u stavkama iznad opisuju stanje pre ovog checkpoint-a.
- [x] **Faza 6.5, korak 2 (2026-12-07):** sređivanje projekta bez promene funkcionalnosti, baze i arhitekture (detalji ispod). Build 0 upozorenja, **552/552** testa, provera u browseru (desktop i 375 px) na privremenoj kopiji baze. Commit-ovano i push-ovano 07.12. (jedan commit „Faza 6.5“).
- [x] **Faza 7 (2026-12-08):** samo analiza alata (Grype, OSV-Scanner, Semgrep, Syft, Dependency-Track, MCP alati) i preporuka. Ništa nije menjano ni instalirano.
- [x] **Faza 8 (2026-12-09):** read-only bezbednosni audit, zatim odobrene popravke P1–P6 (detalji ispod). Build 0 upozorenja, **581/581** test, provera u browseru (1440, 768 i 375 px) na privremenoj bazi `D:\dsa-temp\phase8\phase8-fix.db`, u Production režimu. **Nije commit-ovano** (čeka odobrenje).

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
  - provera `bomFormat`/`specVersion` (**1.4, 1.5, 1.6**; od Faze 1 i **1.7**);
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

### Faza 1 (2026-12-06) — CycloneDX 1.7 i Syft
- **Parser:** `CycloneDxParser.SupportedSpecVersions` proširen sa `"1.7"`. To je jedina izmena koda; logika za `dependencies` i nepoznatu dubinu nije menjana.
- **Provera kompatibilnosti:** zvanične JSON šeme 1.4, 1.5, 1.6 i 1.7 upoređene su za polja koja parser čita. Tačno šta je provereno, a šta nije, opisano je u `Documentation/Algoritmi.md`, odeljak „Šta je stvarno provereno za 1.7“.
- **Syft primeri:** `Samples/syft-go-module-1.7.json` i `Samples/syft-os-packages-1.7.json` su neizmenjene kopije Syft test fajlova (Anchore, Apache-2.0). Originalni `LICENSE` i `COPYRIGHT` su u `Samples/third-party/syft/`; NOTICE nije dodat, jer ga Syft nema.
- **Testovi:** novi `Sbom/SyftCycloneDxCompatibilityTests.cs` (12 testova) i slučaj `1.7` u `SupportedVersions_AreAccepted`. Ukupno 287.
- **Provera u browseru** na praznoj privremenoj bazi (`D:\dsa-temp\phase1-browser\phase1.db`); lokalna baza projekta nije menjana (provereno MD5 heševima).
- **Bez novih paketa, migracija i izmena baze.** Syft nije pokretan.

### Faza 3 (2026-12-06) — performanse
- **Merenje** na `D:\dsa-temp\phase3\perf.db` (Release, Production). Lokalna baza nije dirana (MD5). Svi brojevi su u `Documentation/Testiranje.md`, Faza 3.
- **Uvoz:** 1.000 komponenti ~0,36 s, 5.000 ~3,2 s, 10.000 (maksimum) ~5,3 s. Nije optimizovano (jednokratna radnja, nema dokazanog problema za korisnika).
- **Memorija servera:** 107 MB na startu, do ~580 MB na vrhu (Server GC); ne raste sa brojem zahteva.
- **Dokazan problem:** Detalji uvoza za 10.000 komponenti: 6,4 MB HTML-a, 100.104 DOM elemenata, relayout 749 ms. Tabela na stranici Komponente: 90.216 elemenata, relayout 1.123 ms.
- **Rešenje:**
  - paginacija Detalja uvoza (100 redova; `Models/PageInfo.cs`, `Models/ImportDetailsViewModel.cs`, parametar `page` u `SbomController.Details`);
  - „Prikaži još 200“ u tabeli Komponente (`components-graph.js`, dugme u `Views/Components/Index.cshtml`);
  - zbir provere i dalje broji sve komponente.
- **Posle:** Detalji uvoza 72 KB, 1.113 elemenata, relayout 7 ms, ~324 ms po zahtevu; Komponente 2.017 elemenata, relayout 13 ms.
- **Testovi:** `Ui/PaginationTests.cs` (18) i `Sbom/LargeSbomImportTests.cs` (2, uvoz 10.000 komponenti; samo ispravnost, bez provere vremena).

### Faza 2 (2026-12-06) — dizajn sistem, kontrast, pristupačnost
- **Dizajn tokeni** u `wwwroot/css/site.css` (`:root`): sve boje na jednom mestu; kartice i paneli dele iste tokene za ivicu i radijus.
- **WCAG ispravke** (izmereno pre i posle, vidi `Testiranje.md`):
  - naslovi sekcija u meniju i „uskoro“: 3.75 → 6.96 : 1 (stavke „uskoro“ su kasnije uklonjene iz menija);
  - izolovani čvor: 2.51 → 4.67 : 1;
  - grane grafa: 1.46 → 3.43 : 1;
  - izabrani čvor: 2.10 → 4.41 : 1;
  - fokus na tamnom meniju: 1.33 → 8.33 : 1.
- **Pristupačnost:** link „Preskoči na sadržaj“, vidljiv `:focus-visible` obris, `aria-current="page"` na aktivnoj stavci menija, `aria-disabled` na stavkama „uskoro“ (stavke kasnije uklonjene), `prefers-reduced-motion`.
- **Duge vrednosti:** `overflow-wrap: anywhere` za `dd` u panelima i klasu `value-break` (kolona Verzija na stranicama Detalji uvoza i Komponente). Syft digest se sada prelama unutar kartice na 375 px. Ovo je rešena stavka iz Faze 1.
- **Graf:** `components-graph.js` čita boje iz CSS tokena (jedan izvor istine).
- **Testovi:** novi `Ui/DesignTokenContrastTests.cs` (26 testova). Test `.csproj` kopira `site.css` u izlazni folder.
- **Nisu menjani** kontroleri, servisi, modeli ni baza; nema novih biblioteka ni teme.

### Faza 4 (2026-12-06) — skor rizika

- `Services/Risk/CvssCalculator.cs`: osnovni CVSS skor iz vektora po zvaničnim FIRST formulama (v3.1 sa Roundup preko celih brojeva, v3.0, v2). CVSS v4, neispravan ili nepostojeći vektor → „CVSS: nepoznat“ uz razlog.
- `Services/Risk/RiskScoringService.cs` + `RiskScoringOptions`: izloženost iz dubine (1 → 1.00, 2 → 0.85, 3+ → 0.70). Nepoznata dubina, SBOM bez `dependencies` i korenska komponenta daju „Nepoznata izloženost“. `RiskScore` se zaokružuje na jednu decimalu (računanje u `decimal` tipu). Kategorije su Kritičan/Visok/Srednji/Nizak.
- Faktori se podešavaju u `appsettings.json` (sekcija `RiskScoring`). Neispravna vrednost sprečava pokretanje (`ValidateOnStart`).
- Skor se **računa pri prikazu**: bez migracije, `Vulnerability.CvssScore` ostaje `null` (izvorni OSV podaci se ne menjaju).
- Stranica Detalji uvoza: ispod svakog nalaza se prikazuju:
  - CVSS sa oznakom „izračunato iz vektora“ (vektor u opisu);
  - skor i kategorija rizika ili „Rizik: nije izračunat (razlog)“;
  - oznaka izloženosti sa objašnjenjem i faktorom.
- Testovi: `Risk/CvssCalculatorTests.cs` (42) i `Risk/RiskScoringServiceTests.cs` (28).
- Dokumentacija: Algoritmi (poglavlja 2–4), Arhitektura, Testiranje, Odbrana.

### Faza 4A (2026-12-06) — Ranjivosti i ručna verifikacija

- `Services/Vulnerabilities/VulnerabilityGrouping.cs`: grupe po potpuno istom skupu CVE identifikatora (bez lančanja, bez poređenja teksta).
- `VulnerabilityReportService`: lista grupa jednog uvoza (filteri rizika, verifikacije, izloženosti, OSV provere i pretraga; sortiranje po riziku, CVSS-u ili ID-ju; 25 po stranici) i detalji grupe sa putanjom od korena. Koristi postojeće `IRiskScoringService` i `IComponentGraphService`.
- `FindingVerificationService`: Neverifikovano / Potvrđeno / Odbačeno, obrazloženje (obavezno za potvrdu i odbacivanje, do 2000 znakova) i datum; menja samo ta tri polja.
- `VulnerabilitiesController` sa prikazima `Views/Vulnerabilities/Index.cshtml` i `Details.cshtml`; meni „Ranjivosti“ je aktivan.
- `Finding.FixedVersion` se popunjava pri OSV proveri iz `affected[].ranges` (`OsvVulnerabilityMapper.ReadFixedVersions`); verzija se ne izmišlja.
- Detalji uvoza: link „detalji“ uz svaki OSV zapis; red sa nalazom se prelama, pa tabela više nije šira od kartice.
- Bez novih tabela i migracija.
- Testovi: `Vulnerabilities/VulnerabilityGroupingTests.cs` (15), `Vulnerabilities/VulnerabilityReportAndVerificationTests.cs` (17; od Faze 6.5 podeljen na `VulnerabilityReportServiceTests` i `FindingVerificationServiceTests`), +1 u `VulnerabilityScanServiceTests`.

### Faza 5 (2026-12-06) — Graf zavisnosti

- `GraphController` (`/Graph`, `/Graph/Data`) i `Views/Graph/Index.cshtml`; meni „Graf zavisnosti“ je aktivan.
- `VulnerabilityReportService.GetComponentSummariesAsync` i `DetermineState`: stanje čvora iz postojećih podataka o riziku (bez novog servisa i bez novih upita po komponenti).
- `Models/Graph/ComponentVulnerabilitySummary.cs`: `ComponentVulnerabilitySummary`, `GraphFindingView`, `NodeVulnerabilityState`.
- `wwwroot/js/graph-common.js` (izdvojen raspored i tokeni boja, koristi ga i stranica Komponente) i `wwwroot/js/dependency-graph.js`.
- `site.css`: tokeni `--risk-critical/high/medium/low/noscore`, `--vuln-none/unknown/rejected` i klase legende.
- Bez novih biblioteka, tabela i migracija.
- Testovi: `Vulnerabilities/NodeVulnerabilityStateTests.cs` (16; od Faze 6.5 u `Graph/`), +3 u `VulnerabilityReportAndVerificationTests` (od Faze 6.5 `Graph/ComponentVulnerabilitySummaryTests`), +17 u `DesignTokenContrastTests`.

### Faza 5A (2026-12-06) — Preporuke i Istorija analiza

- `Services/Recommendations/RecommendationService.cs` + `RecommendationsController` + `Views/Recommendations/Index.cshtml`.
- `Services/History/AnalysisHistoryService.cs` + `HistoryController` + `Views/History/Index.cshtml`.
- `Models/RecommendationReport.cs`, `Models/AnalysisHistory.cs`; `DisplayText` za `ScanState`.
- `IVulnerabilityReportService.GetFindingRowsAsync`: postojeće učitavanje nalaza je samo izloženo (bez dupliranja).
- Meni: „Preporuke“ i „Istorija analiza“ su aktivni; sve stavke menija sada rade.
- `site.css`: tabela istorije postaje kartica po uvozu ispod 768 px.
- Bez novih biblioteka, tabela i migracija.
- Testovi: `Reports/RecommendationServiceTests.cs` (14), `Reports/AnalysisHistoryServiceTests.cs` (16).

### Vizuelni redizajn (2026-12-07)

- **Paleta (tokeni u `site.css`, kontrast proveren testovima):**
  - teal `#0b7d74` za dugmad, linkove, fokus, izbor i aktivne filtere (predloženi `#0F9D91` ima samo 3.4 : 1 sa belim tekstom, pa je potamnjen na 5.0 : 1);
  - svetli teal `#3fd1c2` na tamnom meniju;
  - ozbiljnost: Critical tamnocrvena, High narandžastocrvena, Medium ćilibar, Low zelena, nepoznato/bez skora neutralno siva. Teal se nikad ne koristi kao boja ozbiljnosti (test `SeverityColours_AreNotTheAccent`).
- **Zajedničke komponente:** dugmad (primarno, sekundarno, `btn-ghost`, opasno), forme i `filter-bar`, filteri kao „čipovi“, tabele (zaglavlje, hover), obojeni bedževi `tone-*` (jedan rečnik statusa za celu aplikaciju), alert stanja, `empty-state`, `mono` samo za PURL, CVE, OSV ID i verzije. Uklonjene obojene leve ivice kartica.
- **Layout:** SVG ikonice u meniju, podnaslov stranice (`ViewData["Subtitle"]`), dugme „Otpremi SBOM“ u gornjoj traci (na telefonu samo ikonica).
- **Kontrolna tabla:** traka sa 4 metrike; „Raspodela nalaza“ za najnoviji uvoz sa uspešnom OSV proverom (CVSS ozbiljnost i procenjeni rizik kao HTML/CSS trake, bez biblioteke za grafikone); matrica dubina × CVSS ozbiljnost; panel „Poslednji uvoz“ sa dugmetom „Proveri ranjivosti“; tabela poslednjih analiza sa stanjem OSV provere. Novi `Models/RiskOverview.cs` (čista agregacija postojećih nalaza) i `DashboardViewModel`; `HomeController` koristi postojeće `IAnalysisHistoryService` i `IVulnerabilityReportService`.
- **Graf zavisnosti:** veći čvorovi i oznake sa pozadinom, diskretnije grane (grane od korena malo deblje), „bez poznatih ranjivosti“ kao obrub, tačkasta ivica za nepoznatu dubinu, izabrani čvor sa teal obrubom i senkom, **istaknuta najkraća putanja od korena** (teal) koja odgovara putanji u panelu detalja, traka sa alatima (umanji, uvećaj, uklopi, poništi), putanja u detaljima kao lista. Algoritmi (BFS/DFS, dubina), API i ograničenje od 1500 čvorova nisu menjani.
- **Ostale stranice:** Komponente (ista vizuelna logika), Ranjivosti, Detalji ranjivosti (odvojeni delovi „Procena aplikacije“, „Iz OSV podataka“ i „Ručna verifikacija“), Preporuke, Istorija, Projekti (uklonjeno dupliranje dugmeta „Otpremi SBOM“), Otpremanje (ispravljen zastareo tekst o OSV proveri), Detalji uvoza.
- **Testovi:** `Reports/RiskOverviewTests.cs` (21) i 20 novih provera u `Ui/DesignTokenContrastTests.cs`.

### Faza 6 (2026-12-07) — grafikoni i vizuelna analitika

- **Biblioteka:** Chart.js **4.6.3** (MIT), jedan fajl `wwwroot/lib/chartjs/dist/chart.umd.min.js` (≈ 222 KB), preuzet sa npm registra uz proveru SHA-512 integriteta (`wwwroot/lib/chartjs/SOURCE.txt`), bez CDN-a. ECharts je razmotren i odbačen: oko 1 MB i mogućnosti koje projektu ne trebaju. Učitava se samo na kontrolnoj tabli i samo kada ima podataka.
- **Grafikoni (svi za isti uvoz, naveden u zaglavlju panela):**
  - **A — Procenjeni rizik:** broj aktivnih nalaza po kategoriji (Kritičan, Visok, Srednji, Nizak; „0.0“ samo ako postoji). „Nije izračunat“ je uvek prikazan, kao šuplja siva traka, nikad kao 0 ili kao boja ozbiljnosti.
  - **C — Nalazi po dubini zavisnosti:** složene trake (direktne, dubina 2, dubina 3+, nepoznata), podeljene po **CVSS ozbiljnosti** (OSV podatak). Ne prikazuje se ako SBOM nema `dependencies`.
  - **B — Komponente sa najviše ranjivosti:** prvih 8; dužina = broj različitih ranjivosti (OSV zapisi istog CVE-a broje se jednom), boja = najviši procenjeni rizik; tooltip daje i broj nalaza i dubinu; klik vodi na Ranjivosti tog uvoza filtrirane po tačnoj komponenti (`/Vulnerabilities?runId=…&componentId=…`).
- **Dopuna Faze 6 — filter po komponenti:** novo polje `VulnerabilityFilter.ComponentId`, primenjeno u postojećem `VulnerabilityReportService.ApplyFilter` (bez novog servisa, bez promene agregacije). Filter se kombinuje sa ostalim filterima, čuva se pri promeni stranice i u formi (skriveno polje); na stranici Ranjivosti piše koja je komponenta izabrana, uz link „Prikaži sve komponente“. ID komponente iz drugog uvoza ne prikazuje ništa i daje jasnu poruku (uvozi se nikad ne mešaju). Testovi: 4 nova u `Vulnerabilities/VulnerabilityReportAndVerificationTests.cs` (od Faze 6.5 `VulnerabilityReportServiceTests`).
  - **D — Trend kroz istoriju:** **nije urađen** (uvozi su različiti SBOM-ovi i projekti, nalazi čuvaju samo poslednju proveru, OSV baza se menja; vidi Algoritmi, 14).
  - **E — Toplotna mapa dubina × ozbiljnost:** nije poseban grafikon; isti podaci su u grafikonu C i u tabeli ispod njega (postojeća matrica).
- **Tačnost:** sve brojeve računa `RiskOverview` na serveru (nova funkcija `TopComponentsOf`); JavaScript (`wwwroot/js/dashboard-charts.js`) samo crta. Odbačeni nalazi su isključeni iz svih grafikona; zbir svakog grafikona je jednak broju aktivnih nalaza (test).
- **Pristupačnost:** svaki canvas ima `role="img"` i `aria-label` sa brojevima; legende sa brojevima su HTML; „Podaci grafikona u tabeli“ (`<details>`) sadrži iste podatke. Bez animacija.
- **Stara HTML traka za CVSS i rizik je uklonjena** (zamenili su je grafikoni A i C; CVSS brojevi su u legendi grafikona C i u tabeli).
- **Testovi:** 6 novih u `Reports/RiskOverviewTests.cs`.

### Faza 6.5 (2026-12-07) — sređivanje projekta

Cilj: projekat preglednije organizovati i ukloniti mrtav kod, **bez promene funkcionalnosti, baze, arhitekture i dizajna**. Nema novih biblioteka ni migracija.

- **A — imena fajlova:** `Claude.md` → `CLAUDE.md` (u Git-u zabeleženo sa `git mv -f`, jer Git na Windows-u ne vidi promenu samo velikih i malih slova); `Services/Osv/OsvPackageQuery.cs` → `OsvPackageQueryBuilder.cs` (fajl nosi ime glavne klase; imena tipova i namespace nisu menjani).
- **B — `RecentAnalyses`:** uklonjeni nekorišćeno svojstvo `DashboardSummary.RecentAnalyses`, klasa `RecentAnalysisItem`, parametar `recentCount` i jedan suvišan SQL upit iz `DashboardService`. Tabelu poslednjih uvoza na kontrolnoj tabli i dalje puni `AnalysisHistoryService` (bez promene). Uklonjena su 2 testa koja su proveravala samo uklonjeni deo.
- **C — jQuery:** uklonjeni `wwwroot/lib/jquery`, `jquery-validation`, `jquery-validation-unobtrusive` (16 fajlova), `Views/Shared/_ValidationScriptsPartial.cshtml` i učitavanje `jquery.min.js` u `_Layout.cshtml`. Nijedan naš JS fajl nije koristio jQuery, Bootstrap 5 ga ne zahteva, a validacija u browser-u nije bila uključena. Validacija na serveru nije menjana.
- **D — CSS:** iz `site.css` uklonjena pravila bez ijedne upotrebe u prikazima, JS-u i kodu: `.badge-soon`, `.stat-card`, `.stat-label`, `.stat-value`, `.skeleton` sa `@keyframes skeleton`, `.pagination`, `.legend-ring` (61 linija). Iz grupnih selektora uklonjen je samo nekorišćeni deo (`.panel` i `.metric-value` ostaju).
- **E — raspored testova:** `Osv/PackageUrlTests` → `Sbom/`, `Services/DashboardServiceTests` → `Reports/`, `Vulnerabilities/NodeVulnerabilityStateTests` → `Graph/`; test `Day2Rule_…` preimenovan u `ConflictingBomRefs_AreRejected_EvenWithDependencies`.
- **F — podela velike test klase:** `VulnerabilityReportAndVerificationTests` (24 testa) → `VulnerabilityReportServiceTests` (13), `FindingVerificationServiceTests` (8), `Graph/ComponentVulnerabilitySummaryTests` (3), sa zajedničkim podacima u `VulnerabilityTestData`.
- **G — `TimeProvider`:** `VulnerabilityScanService` prima opcioni `TimeProvider` (u aplikaciji sistemski sat, isti obrazac kao `FindingVerificationService`; DI registracija nije menjana). Testovi umesto 8 × `Task.Delay(20)` pomeraju `TestClock`. Dodat 1 test.
- **H — dokumentacija:** pregled testova po folderima na početku `Testiranje.md` i odeljak o Fazi 6.5 na kraju; ispravljeni zastareli opisi (stavke „uskoro“, `FixedVersion` „Dan 7“, `Samples/README.md`); u `Arhitektura.md` objašnjeno koje kolone se namerno ne popunjavaju.
- **Nije menjano:** baza i migracije, modeli i DB kolone, JSON/SBOM primeri, `.claude/launch.json`, verzije .NET-a, Bootstrap-a, Cytoscape-a i Chart.js.

### Faza 8 (2026-12-09) — bezbednosni audit i ojačavanje

Prvo read-only audit (kod, napadački ulazi kroz pravu formu, Production režim, nedostupan OSV, privremena baza), pa popravke po odobrenom planu. Bez novih biblioteka, bez migracija, bez promene šeme baze.

- **P1 (S1, kritično):** SBOM sa lancem zavisnosti od 1.500+ komponenti rušio je proces (stack overflow u EF Core obilasku grafa). `SbomImportService` sada dodaje veze posebno; i dalje jedna transakcija. Test: lanac od 10.000 komponenti.
- **P2 (S2):** neispravan UTF-8 → jasna poruka (400) umesto HTTP 500 (`CycloneDxParser`). Test sa 3 slučaja.
- **P3 (R1):** posle 10 uzastopnih mrežnih grešaka OSV provera prestaje da šalje upite (`Osv:MaxConsecutiveNetworkFailures`, 0 isključuje). Preostali paketi su „neuspešno — upit nije poslat“, nikad „bez poznatih ranjivosti“; broj upita u poruci je broj stvarno poslatih. 10.000 komponenti bez interneta: 12 s (ranije 1.000 komponenti: 510 s). 5 novih testova + 1 slučaj.
- **P4 (R2 + R3):** `OsvClient` čita zaglavlja pa telo sa limitom (`ResponseHeadersRead`) i ima sopstveni rok za ceo zahtev (2 testa). Fajl > 10 MB sada daje „Greška 400“ umesto „Greška 0“ (`HomeController.Status` bez parametara; provereno ručno).
- **P5 (S3):** bezbednosna zaglavlja i CSP na svim odgovorima (`Services/SecurityHeaders.cs`, middleware u `Program.cs`), uklonjeno `Server` zaglavlje. 17 testova (uključujući proveru da nijedan prikaz nema inline JavaScript). U browseru: Chart.js, Cytoscape i meni rade, nijedan CSP prekršaj.
- **P6 (S4):** profil `production` u `launchSettings.json` i uputstvo u README-u.
- **Nije urađeno (nije odobreno):** HTTP/E2E testovi (paket `Microsoft.AspNetCore.Mvc.Testing`), jedinstveni indeks na `Project.Name` (migracija).
- Detalji: `Documentation/Arhitektura.md` (Bezbednosno ojačavanje), `Documentation/Testiranje.md` (Faza 8), `Documentation/Odbrana.md`.

## Trenutno stanje aplikacije

- **Okruženje:** lokacija `D:\DependencySecurityAnalyzer`; cilj **.NET 8 (`net8.0`)**, SDK 8.0.202, runtime 8.0.3.
- **Disk:** na C: je oko **22 GB** slobodno (2026-12-06), posle premeštanja ličnih fakultetskih materijala na D: i uklanjanja starog NuGet keša.
- **NuGet keš je na D:** korisničke promenljive okruženja `NUGET_PACKAGES = D:\DevCache\nuget\packages` i `NUGET_HTTP_CACHE_PATH = D:\DevCache\nuget\http-cache`. Projekat se ne menja; `project.assets.json` koristi samo `D:\DevCache\nuget\packages`. Visual Studio, VS Code i terminali pokrenuti pre ove izmene moraju se ponovo pokrenuti da bi videli nove promenljive.
- **Lokalni alat `dotnet-ef` 8.0.34** (manifest `dotnet-tools.json` u korenu projekta) radi iz keša na D:. Posle premeštanja keša, .NET keš za pronalaženje alata (`C:\Users\W10\.dotnet\toolResolverCache\1\dotnet-ef`) pokazivao je na obrisani folder na C:, pa je preimenovan u `dotnet-ef.bak`; `dotnet tool restore` je napravio novi, ispravan zapis.
- **Build (2026-12-09, Faza 8):** `dotnet build DependencySecurityAnalyzer.sln --no-incremental` daje 0 upozorenja i 0 grešaka.
- **Testovi (2026-12-09, Faza 8):** **581/581 prošlo** (Faza 8: +29). Pre toga, posle Faze 6.5: 552 (274 posle Dana 4 + 13 u Fazi 1 + 26 u Fazi 2 + 20 u Fazi 3 + 70 u Fazi 4 + 33 u Fazi 4A + 36 u Fazi 5 + 30 u Fazi 5A + 41 u redizajnu + 10 u Fazi 6 − 2 uklonjena + 1 novi u Fazi 6.5). Pregled po folderima: `Documentation/Testiranje.md`.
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
- **Meni:** sve stavke su aktivne od Faze 5A.
- **Preporuke i Istorija, šta je ostalo (Faza 5A):**
  - aplikacija ne bira jednu „najmanju“ verziju sa ispravkom kada OSV navodi više verzija ili kada različiti nalazi imaju različite ispravke (namerno, Algoritmi 10.2);
  - predlog za roditeljsku zavisnost koristi samo jednu najkraću putanju;
  - preporuke se računaju pri svakom otvaranju stranice (za vrlo veliki uvoz sa mnogo nalaza nije mereno);
  - istorija nema poređenje dva uvoza (šta je novo ili otklonjeno) — nije bilo traženo;
  - stanje „OSV provera nepotpuna“ zbog prekinute provere i stanje „nijedna komponenta nema upit“ pokriveni su automatskim testovima, ali nisu izazvani u browseru;
  - jednom je, odmah posle ponovnog pokretanja servera, EF Core zabeležio grešku veze za zahtev koji je browser prekinuo; ponovljeni zahtevi rade i greška se nije ponovila.
- **Redizajn, šta je ostalo:**
  - na telefonu su filteri grafa iznad samog grafa, pa graf počinje tek posle jednog ekrana skrolovanja;
  - matrica dubina × ozbiljnost na telefonu se skroluje unutar svoje tabele (stranica nema horizontalni skrol);
  - otvoren meni na telefonu se zatvara samo dugmetom „Meni“ (kao i ranije);
  - kontrolna tabla pronalazi uvoz za „Raspodelu nalaza“ među 25 najnovijih uvoza (prva stranica istorije);
  - grafikoni su dodati u Fazi 6 (vidi ispod).
- **Grafikoni, šta je ostalo (Faza 6):**
  - nema trenda kroz istoriju (namerno, podaci nisu uporedivi);
  - ako korisnik na stranici Ranjivosti promeni uvoz dok je izabrana komponenta, filter komponente ostaje, pa se dobija poruka „Izabrana komponenta nema nalaza u ovom uvozu“; filter se uklanja linkom „Prikaži sve komponente“ ili dugmetom „Poništi“;
  - na telefonu se duga imena komponenti na osi skraćuju sa „…“ (puno ime je u tooltipu i tabeli);
  - canvas sam po sebi nije čitljiv čitaču ekrana; zato postoje `aria-label` i tabela sa istim podacima;
  - grafikoni pokazuju samo jedan uvoz (isti izbor kao ranije: najnoviji sa uspešnom OSV proverom).
- **Graf zavisnosti, šta je ostalo (Faza 5):**
  - fokus režim prikazuje samo **jednu** najkraću putanju po ranjivoj komponenti, ne sve;
  - graf (canvas) nije dostupan čitaču ekrana; isti podaci su dostupni preko pretrage i panela detalja, kao i na stranicama Komponente i Ranjivosti;
  - `/Graph/Data` za vrlo veliki uvoz vraća ceo graf i sve nalaze u jednom odgovoru (mereno samo do 2001 čvora);
  - boja čvora se računa iz trenutnih faktora u `appsettings.json`; promena faktora menja boje i za stare uvoze (isto kao na stranici Ranjivosti).
- **Fajl veći od 10 MB:** web server odbija zahtev pre koda aplikacije; od Faze 8 korisnik vidi „Greška 400“ sa objašnjenjem (ranije „Greška 0“). Ništa se ne čuva.
- **Bezbednost, šta je ostalo (Faza 8):**
  - nema HTTP/E2E testova kroz pravi zahtev (traže novi paket; tokovi su provereni ručno);
  - dva istovremena uvoza sa istim **novim** imenom projekta mogu da naprave dva projekta istog imena (jedinstveni indeks traži migraciju); u lokalnoj aplikaciji malo verovatno;
  - CSP dozvoljava `'unsafe-inline'` za stilove (nekoliko `style` atributa); skripte su ograničene na sopstvene fajlove;
  - aplikacija nema HTTPS sertifikat ni naloge; namenjena je za `localhost`.
- Ekosistem za OS pakete (`pkg:deb`, `pkg:rpm`, `pkg:apk`, `pkg:alpm`) i `pkg:generic` je namerno nepoznat, pa se takve komponente ne šalju OSV-u („Upit nije moguće formirati“). Ovo je važno za Syft SBOM kontejnerske slike: OS paketi se uvoze, ali se ne proveravaju. OSV za njih traži ekosistem sa verzijom distribucije (npr. `Debian:12`). Ograničenje je dokumentovano u Fazi 1 i nije implementirano (vidi `Algoritmi.md`, 1A.10).
- **Syft SBOM bez `dependencies`:** Syft primeri u projektu nemaju sekciju `dependencies`, pa su dubina i izloženost nepoznate. Aplikacija ih ne izmišlja.
- **Mobilni prikaz, duga verzija korena:** uočeno u Fazi 1, **rešeno u Fazi 2** (`overflow-wrap: anywhere`; provereno na 375 px).
- **Performanse, šta je ostalo (Faza 3):**
  - uvoz najvećeg SBOM-a traje ~5 s;
  - Detalji uvoza za 10.000 komponenti i dalje učitavaju sve komponente sa nalazima zbog tačnog zbira (~330 ms);
  - `/Components/GraphData` za 10.000 komponenti vraća 5,5 MB JSON-a;
  - OSV provera velikog SBOM-a nije merena (namerno, da ne bismo opteretili javni servis);
  - crtanje grafa sa više od 1.500 čvorova: izmereno u Fazi 5 samo za 2001 čvor (oko 1,2 s, na zahtev).
- **Pristupačnost, šta nije urađeno (Faza 2):**
  - nije rađen test sa čitačem ekrana (NVDA i sl.);
  - objašnjenja u `title` atributima (npr. na karticama) nisu dostupna na dodirnim ekranima;
  - graf (canvas) nije dostupan čitaču ekrana, ali tabela ispod grafa sadrži iste podatke i radi tastaturom;
  - Bootstrap boje (`#0d6efd` linkovi i dugmad) imaju tačno 4.5 : 1, što je minimum.
- **Kompatibilnost verzija:** parser proverava samo strukturu polja koja koristi, a ne celu JSON šemu. Šeme 1.4 i 1.5 nisu sačuvane u projektu (pročitane su preko interneta).
- **CVSS broj:** OSV daje samo CVSS vektor, pa je `CvssScore` u bazi uvek `null`. **Rešeno u Fazi 4:** osnovni skor se računa iz vektora (v3.1, v3.0, v2) i označava kao „izračunato iz vektora“. CVSS v4 se ne računa (nema jednostavne formule), pa su takvi nalazi bez skora rizika.
- **Skor rizika, šta je ostalo (Faza 4):**
  - sortiranje po riziku, grupisanje po CVE-u i oznaka „Ručno verifikovano“ urađeni su u Fazi 4A;
  - polja `Finding.ExposureFactor` i `Finding.RiskScore` u bazi ostaju prazna (namerno).
- **Širina tabele komponenti:** uočeno u Fazi 4, **rešeno u Fazi 4A** (red sa nalazom se prelama; tabela pri 1024 px staje u karticu).
- **OSV ograničenja (Dan 4):** upiti idu po paketu (`/v1/query`, ne `/v1/querybatch`); nema automatskog ponovnog pokušaja; `Finding.FixedVersion` se popunjava od Faze 4A, samo iz OSV opsega (ranije je bio planiran za Dan 7); isti problem može imati dva OSV zapisa (npr. `GHSA-…` i `PYSEC-…` sa istim CVE-om) i oba se prikazuju; nalazi se ne brišu automatski (namerno).
- **Statusi „Provera nije uspela“ i „Provera nije kompletna“** nisu izazvani ručno u browseru; pokriveni su automatskim testovima.
- **Provera blokira zahtev:** OSV provera radi unutar HTTP zahteva (za demo SBOM-ove traje nekoliko sekundi). Za vrlo velike SBOM-ove bilo bi bolje pozadinsko izvršavanje, ali to nije urađeno.
- **Ranjivosti i verifikacija, šta je ostalo (Faza 4A):**
  - verifikacija je po nalazu, pa se dva OSV zapisa istog CVE-a na istoj komponenti verifikuju posebno;
  - čuva se samo poslednja ručna odluka, bez istorije promena (nova tabela namerno nije uvedena);
  - kada OSV navodi više verzija sa ispravkom, aplikacija ne bira onu koja važi za verziju iz SBOM-a;
  - nalazi sačuvani pre Faze 4A dobijaju verzije sa ispravkom tek posle ponovljene OSV provere;
  - filteri rade po uvozu; zbirni pregled svih uvoza je stranica Istorija analiza (Faza 5A);
  - kategorija „Bez rizika (0.0)“ se vidi samo sa filterom „Svi“.
- Podržan je samo CycloneDX **JSON** 1.4–1.7 (ne XML, ne SPDX).
- Ime projekta se poredi tačno (osetljivo na velika i mala slova).
- Nema brisanja projekata iz interfejsa.
- Instalirani .NET 8 je stariji (SDK 8.0.202, runtime 8.0.3) i nema najnovije bezbednosne zakrpe. Na C: sada ima dovoljno prostora za ažuriranje, ali ono nije urađeno; čeka posebnu odluku.

## Plan po fazama (od 2026-12-06)

Dani 1–4 su završeni (vidi gore). Ostatak rada ide po fazama koje je korisnik odobrio. Svaka faza počinje tek posle izričitog odobrenja.

| Faza | Sadržaj | Datum | Status |
|---|---|---|---|
| 0 | Provera i zaštita stanja | 06.12. | ✅ |
| 1 | CycloneDX 1.7, Syft primeri, nepoznata dubina, dokumentacija | 07.12. (urađeno 06.12.) | ✅ implementirano, čeka commit |
| 2 | CSS dizajn sistem, kontrast, pristupačnost, ujednačeni elementi (bez nove teme; dark/light režim je van plana). **Obavezna stavka iz Faze 1:** duge vrednosti bez razmaka (npr. Syft digest u verziji korena, 78 znakova) moraju se prelamati unutar kartice na mobilnom prikazu (375 px), na stranici Detalji uvoza i svuda gde se prikazuju verzija, PURL ili `bom-ref` | 08.12. (urađeno 06.12.) | ✅ implementirano, čeka commit (stavka iz Faze 1 rešena) |
| 3 | Merenje performansi na posebnoj bazi | 08.12. (urađeno 06.12.) | ✅ implementirano, čeka commit (paginacija Detalja i tabele Komponente) |
| 4 | Skor rizika: CVSS v3.0/3.1 i v2 iz vektora (oznaka „Izračunato iz vektora“), v4 ostaje nepoznat | 09.12. (urađeno 06.12.) | ✅ implementirano, čeka commit |
| 4A | Ranjivosti, Detalji ranjivosti, ručna verifikacija (obavezno) | 10.12. (urađeno 06.12.) | ✅ implementirano, čeka commit |
| 5 | Stranica Graf zavisnosti (koristi `ComponentGraphService`; graf na stranici Komponente ostaje) | 11.12. (urađeno 06.12.) | ✅ implementirano, čeka commit |
| 5A | Preporuke, Istorija analiza (obavezno) | 11–12.12. (urađeno 06.12.) | ✅ implementirano, čeka commit |
| R | Vizuelni redizajn (teal, kontrolna tabla, graf, ujednačene stranice) | urađeno 07.12. | ✅ implementirano, čeka commit |
| 6 | Grafikoni (Chart.js 4.6.3, lokalno; ECharts razmotren i odbačen) | 12.12. (urađeno 07.12.) | ✅ implementirano, čeka commit |
| 6.5 | Zaštita stanja (rezervna kopija, Git checkpoint) i sređivanje projekta | 07.12. | ✅ commit-ovano i push-ovano (kao i Faze 1–6 i R) |
| 7 | Opciono: Grype i MCP alati | urađeno 08.12. | ✅ samo analiza, bez izmena |
| 8 | Bezbednost i end-to-end test | 13.12. (urađeno 09.12.) | ✅ implementirano i provereno, čeka commit (E2E samo ručno) |
| 9 | Dokumentacija i odbrana | 13.12. | |
| — | Rezerva i predaja | 14.12. | |

Ako zakasnimo, skraćuje se ovim redom: Faza 7, zatim dodatni grafikoni iz Faze 6, zatim optimizacije iz Faze 3.

## Preostali zadaci

- Odobrenje i commit Faze 8, zatim Faza 9 iz tabele iznad. **Sav novi tekst u interfejsu pisati na srpskom (latinica).**
- Privremeni fajlovi van projekta, koji se mogu obrisati uz odobrenje: `D:\dsa-temp\phase1-browser\` (privremena baza za browser proveru Faza 1 i 2), `D:\dsa-temp\phase3\` (baza za merenje performansi, oko 8 MB), `D:\dsa-temp\phase4\`, `D:\dsa-temp\phase4a\`, `D:\dsa-temp\phase5\` i `D:\dsa-temp\phase5a\` (privremene baze za browser proveru Faza 4, 4A, 5 i 5A; Faza 5 sadrži i sintetički SBOM od 2001 komponente, oko 0,3 MB), `D:\dsa-temp\redesign\` (kopija baze iz Faze 5A i prazna baza za proveru redizajna i Faze 6), `D:\dsa-temp\phase65\` (kopija rezervne baze za browser proveru Faze 6.5), `D:\dsa-temp\phase8\` (privremene baze audita i popravki, generisani test SBOM-ovi, uključujući fajlove od 5–11 MB), `D:\dsa-temp\chartjs-dl\` (preuzeti npm paket Chart.js, oko 1 MB) i `D:\dsa-temp\zip-review\` (oko 1 GB raspakovanih arhiva).

## Uputstvo za sledeću sesiju

1. Pročitati `CLAUDE.md` i ovaj fajl.
2. Proveriti Git stanje (`git status`, `git log`); ako Faza 8 još nije commit-ovana, izmene su u radnom folderu (vidi odeljak Faza 8).
3. Pokrenuti `dotnet tool restore` i `dotnet ef --version` (očekivano 8.0.34).
4. Pokrenuti `dotnet build` i `dotnet test DependencySecurityAnalyzer.sln` (očekivano 0 upozorenja i 581/581, net8.0).
5. Sačekati odobrenje za commit Faze 8 i za **Fazu 9** (dokumentacija i odbrana). Ne uvoditi novu biblioteku za grafikone; Chart.js je jedina. Nove grafikone praviti tako da brojeve računa server (`RiskOverview`), a JS samo crta; boje uzimati iz tokena u `site.css`; uz svaki grafikon dati tabelu sa istim podacima.
