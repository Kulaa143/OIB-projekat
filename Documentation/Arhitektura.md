# Arhitektura

## 1. Slojevita arhitektura

Aplikacija je jedan ASP.NET Core MVC projekat podeljen u slojeve (foldere). Svaki sloj ima jednu odgovornost:

| Sloj | Folder | Odgovornost | Primer |
|---|---|---|---|
| Kontroleri | `Controllers/` | Primaju HTTP zahtev, pozivaju servis i biraju prikaz. **Ne sadrže poslovnu logiku.** | `HomeController`, `SbomController`, `ProjectsController`, `ComponentsController`, `VulnerabilitiesController` |
| Modeli | `Models/` | Opisuju podatke (entitete) i podatke za prikaz. | `Project`, `Finding`, `Sbom/ParsedSbom`, `Graph/DependencyGraphResult` |
| Servisi | `Services/` | Logika aplikacije i bezbednosne analize. | `DashboardService`, `ProjectService`, `Services/Sbom/*`, `Services/Graph/*`, `Services/Osv/*`, `Services/Risk/*`, `Services/Vulnerabilities/*` |
| Podaci | `Data/` | Pristup bazi (EF Core `DbContext`) i migracije. | `AppDbContext` |
| Prikazi | `Views/` | HTML stranice (Razor + Bootstrap). | `Home/Index.cshtml` |

**Tok jednog zahteva (primer: Dashboard):**

```
Browser --GET /--> HomeController.Index()
                     └─> IDashboardService.GetSummaryAsync()
                           └─> AppDbContext (SQL upit na SQLite)
                     <── DashboardSummary (brojevi)
                   View("Index", summary) --> HTML --> Browser
```

**Zašto ovako?** Ako bi kontroler sam pisao SQL upite, logika bi bila rasuta i teška za testiranje. Ovako servis možemo testirati bez web servera.

**Primer iz stvarnog života:** u restoranu konobar (kontroler) prima porudžbinu i odnosi je kuvaru (servisu). Kuvar uzima namirnice iz magacina (baze). Konobar ne kuva.

## 2. Dependency Injection (DI)

**Šta je to:** umesto da klasa sama pravi objekte koji joj trebaju (`new DashboardService(...)`), ona ih traži u konstruktoru, a ASP.NET Core joj ih „ubrizgava“.

U `Program.cs` registrujemo servise:

```csharp
builder.Services.AddDbContext<AppDbContext>(o => o.UseSqlite(connectionString));
builder.Services.AddScoped<IDashboardService, DashboardService>();
```

- `AddScoped` znači **jedna instanca po HTTP zahtevu**. Isti životni vek ima i `DbContext`.
- `AddSingleton` znači **jedna instanca za celu aplikaciju**. Koristi se za `SbomFileValidator`, `CycloneDxParser` i `DependencyGraphAnalyzer` jer nemaju stanje: ne pamte ništa između poziva.
- `Configure<SbomUploadOptions>` čita sekciju `SbomUpload` iz `appsettings.json` (limit veličine, broja komponenti i broja referenci u `dependencies`), pa se limiti menjaju bez izmene koda.

### SBOM servisi (Dan 2)

| Klasa | Odgovornost | Komunicira sa |
|---|---|---|
| `SbomController` | prikazuje formu, prima fajl, prikazuje rezultat; od Dana 4 i pokreće OSV proveru | `ISbomImportService`, `IProjectService`, `IVulnerabilityScanService` |
| `SbomImportService` | koordinira uvoz: validacija → parsiranje → analiza grafa → upis u bazu | `ISbomFileValidator`, `ICycloneDxParser`, `IDependencyGraphAnalyzer`, `AppDbContext` |
| `SbomFileValidator` | provere fajla **pre čitanja sadržaja** (postoji, veličina, ekstenzija) i čišćenje imena fajla | — |
| `CycloneDxParser` | JSON → provera CycloneDX strukture i verzije → lista komponenti (uz pravila za duplikate) i stavke `dependencies` | `EcosystemResolver` |
| `EcosystemResolver` | PURL tip → OSV ekosistem | — |
| `ProjectService` | čitanje projekata i detalja uvoza | `AppDbContext` |

**Zašto je `SbomImportService` odvojen od parsera?** Parser zna samo za CycloneDX, a ne zna za bazu. Servis za uvoz ne zna kako izgleda JSON. Tako parser možemo testirati bez baze, a uvoz bez HTTP-a. `SbomImportRequest` namerno ne koristi `IFormFile`, nego obične vrednosti (ime, dužina, funkcija za otvaranje stream-a).

### Servisi grafa zavisnosti (Dan 3)

| Klasa | Odgovornost | Komunicira sa |
|---|---|---|
| `DependencyGraphAnalyzer` (singleton) | **čista logika u memoriji, bez baze:** pravi grane iz `ref → dependsOn`, odbacuje neispravne reference, BFS dubina, klasifikacija, iterativni DFS za cikluse, poruke upozorenja | — (radi nad ključevima `bom-ref`) |
| `ComponentGraphService` (scoped) | čita jedan uvoz iz baze (3 upita), ponovo pokreće analizator nad sačuvanim granama i priprema statistiku, čvorove i grane za stranicu | `AppDbContext`, `IDependencyGraphAnalyzer` |
| `ComponentsController` | stranica `/Components?runId=N` i JSON `/Components/GraphData?runId=N` | `IComponentGraphService` |
| `wwwroot/js/components-graph.js` | crta graf (Cytoscape.js), filteri, panel detalja, tabela | JSON iz `GraphData` |

**Zašto je analizator odvojen od baze?** Isti algoritam se koristi **pri uvozu** (pre nego što postoje ID-jevi iz baze) i **pri ponovnom učitavanju** iz baze. Zato radi nad tekstualnim ključevima (`bom-ref`), a ne nad entitetima. Tako je i lak za testiranje: 38 testova ga proverava bez ijednog upita ka bazi.

**Primer iz stvarnog života:** analizator je kartograf koji od spiska puteva („grad A ima put do grada B“) nacrta mapu i izmeri udaljenosti od glavnog grada. `ComponentGraphService` je arhivar koji iz arhive (baze) izvadi spisak puteva i preda ga kartografu.

**Primer iz stvarnog života (SBOM servisi):** na carini službenik (validator) prvo proveri da li paket ima dozvoljenu veličinu i oznaku. Tek onda inspektor (parser) otvori paket i proveri sadržaj prema propisu. Na kraju se prihvaćena roba evidentira u magacinu (baza).

### OSV.dev servisi (Dan 4)

| Klasa | Odgovornost | Komunicira sa |
|---|---|---|
| `PackageUrl` (`Services/Sbom`) | strogo parsiranje PURL-a: tip, namespace, ime, verzija (qualifiers i subpath se preskaču, `%40` → `@`) | — |
| `OsvPackageQueryBuilder` (statička) | od sačuvane komponente pravi upit `(ekosistem, ime paketa, verzija)` **ili** razlog zašto upit nije pouzdan | `PackageUrl`, `EcosystemResolver` |
| `OsvClient` (typed HttpClient) | `POST https://api.osv.dev/v1/query`, stranice rezultata (`page_token`), limit veličine odgovora, pretvaranje grešaka u `OsvQueryResult` (nikad izuzetak za OSV probleme) | `HttpClient` iz `IHttpClientFactory` |
| `OsvVulnerabilityMapper` (statička) | kopira OSV zapis u entitet `Vulnerability` (ID, alijasi, opis, datumi, CVSS vektor, ozbiljnost izvora, linkovi); čista logika, bez I/O | — |
| `VulnerabilityScanService` (scoped) | orkestracija: upiti → grupisanje → paralelni pozivi (najviše 4) → upis ranjivosti i nalaza → statusi → jedan `SaveChanges`; vreme provere uzima iz `TimeProvider`-a (sistemski sat, a u testovima test sat) | `IOsvClient`, `AppDbContext` |
| `SbomController.ScanVulnerabilities` | POST akcija (anti-forgery), poruka o ishodu, *Post/Redirect/Get* | `IVulnerabilityScanService` |
| `VulnerabilityScanSummary` (`Models`) | brojevi po statusu i broj potvrđenih / ranijih nalaza; računa se iz komponenti | — |

**Podela odgovornosti:** parser SBOM-a ne zna za OSV; `OsvClient` ne zna za bazu ni za interfejs; mapper ne zna za HTTP; kontroler ne obrađuje HTTP odgovore OSV-a. Zato se svaki deo testira posebno (klijent sa lažnim `HttpMessageHandler`-om, servis sa lažnim `IOsvClient`-om).

**Registracija (`Program.cs`):** `Configure<OsvOptions>` čita sekciju `Osv` (adresa, timeout 15 s, najviše 4 istovremena upita, najviše 10 stranica, najviše 10 MB po odgovoru). `AddHttpClient<IOsvClient, OsvClient>` daje typed klijent: `IHttpClientFactory` upravlja konekcijama (nema iscrpljivanja socket-a), a adresa i timeout se postavljaju na jednom mestu. OSV.dev je javni API bez ključa, pa nema tajni.

**Primer iz stvarnog života:** `OsvPackageQueryBuilder` je službenik koji popunjava zahtev za proveru tačnim podacima („Maven, `com.fasterxml.jackson.core:jackson-databind`, 2.9.8“) i odbija da pošalje nepotpun zahtev. `OsvClient` je kurir koji nosi zahtev u spoljnu ustanovu i vraća odgovor ili izveštaj „nisam stigao“ (greška, timeout). `VulnerabilityScanService` je šef koji raspodeli posao kuririma, sakupi odgovore i zavede ih u arhivu.
- Kontroler zavisi od **interfejsa** `IDashboardService`, ne od konkretne klase. To olakšava testiranje i zamenu implementacije (princip *Dependency Inversion* iz SOLID-a).

### Servisi za skor rizika (Faza 4)

| Klasa | Odgovornost | Komunicira sa |
|---|---|---|
| `CvssCalculator` (statička) | osnovni CVSS skor iz vektora (v3.1, v3.0, v2) po zvaničnim FIRST formulama; v4 i neispravan vektor daju „nepoznato“ uz razlog | — |
| `RiskScoringOptions` | faktori izloženosti iz sekcije `RiskScoring` (1.00 / 0.85 / 0.70); `IsValid()` traži vrednosti u (0, 1] | `appsettings.json` |
| `RiskScoringService` (singleton, `IRiskScoringService`) | procena izloženosti iz dubine, `RiskScore = CVSS × faktor`, kategorija; vraća `RiskAssessment` sa razlogom za svaku vrednost | `CvssCalculator`, `RiskScoringOptions` |
| `ImportDetailsViewModel.Create(..., riskScoring)` | računa procene samo za nalaze sa prikazane stranice tabele | `IRiskScoringService` |
| `DisplayText` | srpske oznake: „Procenjena izloženost“, „Nepoznata izloženost“, „Kritičan/Visok/Srednji/Nizak“ | — |

**Registracija (`Program.cs`):** `AddOptions<RiskScoringOptions>().Bind(...).Validate(o => o.IsValid()).ValidateOnStart()`. Sa neispravnim faktorom aplikacija odbija da se pokrene. Servis je **singleton**, jer nema stanja i ne koristi bazu.

**Zašto se skor računa pri prikazu, a ne čuva:** izvorni OSV podaci (`Vulnerability`) ostaju netaknuti, promena faktora važi odmah, a nije potrebna migracija. Polja `Finding.ExposureFactor` i `Finding.RiskScore` u bazi ostaju prazna.

**Primer iz stvarnog života:** `CvssCalculator` je kalkulator koji iz oznaka na deklaraciji („mrežni napad, bez lozinke, potpun uticaj“) izračuna zvaničnu ocenu opasnosti. `RiskScoringService` je procenitelj koji tu ocenu umanji ako je opasna stvar „dublje u magacinu“ (tranzitivna zavisnost), a odbije da da broj ako ne zna gde se stvar nalazi.

### Ranjivosti i ručna verifikacija (Faza 4A)

| Klasa | Odgovornost | Komunicira sa |
|---|---|---|
| `VulnerabilityGrouping` (statička) | ključ grupe = skup CVE identifikatora zapisa; bez lančanja i bez poređenja teksta | — |
| `VulnerabilityReportService` (scoped) | lista grupa jednog uvoza (filteri, sortiranje po riziku, paginacija) i detalji grupe; samo čita bazu | `AppDbContext`, `IRiskScoringService`, `IComponentGraphService` (lista uvoza, najkraća putanja) |
| `FindingVerificationService` (scoped) | provera unosa i upis tri polja ručne verifikacije na `Finding` | `AppDbContext` |
| `VulnerabilitiesController` | `Index` (GET sa filterima), `Details` (GET), `Verify` (POST, anti-forgery, Post/Redirect/Get) | oba servisa |
| `Models/VulnerabilityReport.cs` | `VulnerabilityFilter`, `FindingReportRow`, `VulnerabilityGroupView`, view modeli stranica | — |
| `OsvVulnerabilityMapper.ReadFixedVersions` | verzije sa ispravkom iz OSV opsega; poziva je `VulnerabilityScanService` | — |

**Ponovna upotreba umesto dupliranja:** skor rizika se uzima iz postojećeg `IRiskScoringService`, a lista uvoza i putanje od korena iz postojećeg `IComponentGraphService`. Novih tabela i migracija nema: koriste se postojeća polja `Finding` (`FixedVersion`, `VerificationStatus`, `VerificationNote`, `VerifiedAt`).

**Primer iz stvarnog života:** `VulnerabilityReportService` je arhivar koji složi prijave po broju predmeta (CVE). Dve prijave iz različitih izvora sa istim brojem predmeta stavi u istu fasciklu, ali ih ne prepisuje u jednu. `FindingVerificationService` je inspektor koji na fasciklu stavi svoju ocenu i potpis sa datumom, a originalne prijave ne dira.

### Stranica Graf zavisnosti (Faza 5)

| Deo | Odgovornost | Komunicira sa |
|---|---|---|
| `GraphController` | `Index` (stranica, izbor uvoza) i `Data` (JSON: graf + stanje ranjivosti po komponenti); bez poslovne logike | `IComponentGraphService`, `IVulnerabilityReportService` |
| `VulnerabilityReportService.GetComponentSummariesAsync` | za svaku komponentu uvoza: stanje čvora, najveći rizik i CVSS, lista nalaza | postojeći `LoadRowsAsync` i `IRiskScoringService` |
| `VulnerabilityReportService.DetermineState` (statička) | pravilo boje čvora (Algoritmi, 9.1) | — |
| `Models/Graph/ComponentVulnerabilitySummary.cs` | `ComponentVulnerabilitySummary`, `GraphFindingView`, konstante `NodeVulnerabilityState` | — |
| `wwwroot/js/graph-common.js` | zajednički JS za oba grafa: čitanje tokena boja, oznaka čvora, raspored po nivoima | koriste ga `components-graph.js` i `dependency-graph.js` |
| `wwwroot/js/dependency-graph.js` | crtanje, filteri, pretraga, panel detalja | `/Graph/Data`, Cytoscape.js |

**Ponovna upotreba umesto dupliranja:** nema novog servisa, nove biblioteke, nove tabele ni migracije. Kontroler koristi dva postojeća servisa (već registrovana u DI). Raspored čvorova je izdvojen iz `components-graph.js` u `graph-common.js`, pa postoji na jednom mestu. Graf na stranici Komponente ostaje nepromenjen.

**Primer iz stvarnog života:** stranica je mapa gradskog vodovoda na kojoj su cevi (zavisnosti) iste kao na tehničkom crtežu (stranica Komponente), ali su ventili obojeni prema izveštaju inspekcije (rizik). Mapa ne tvrdi da kroz cev zaista teče voda; samo pokazuje gde je deklarisana veza.

### Preporuke i Istorija analiza (Faza 5A)

| Deo | Odgovornost | Komunicira sa |
|---|---|---|
| `RecommendationService` (scoped) | preporuke po komponenti, prioritet po riziku, filter „OSV navodi / ne navodi ispravku“, paginacija; samo čita | `IVulnerabilityReportService`, `IComponentGraphService`, `AppDbContext` (statusi provere) |
| `RecommendationService.Build` (statička) | pravila iz Algoritmi, 10.2, za jednu komponentu | — |
| `IVulnerabilityReportService.GetFindingRowsAsync` | izlaže postojeće učitavanje nalaza sa skorom rizika (ranije privatno), da se ne bi pisalo ponovo | — |
| `AnalysisHistoryService` (scoped) | svi uvozi, najnoviji prvi, filter po projektu, brojevi i stanje OSV provere; samo čita | `AppDbContext` |
| `AnalysisHistoryService.DetermineScanState` (statička) | pravila iz Algoritmi, 11 | — |
| `RecommendationsController`, `HistoryController` | samo GET; bez poslovne logike | po jedan servis |
| `Models/RecommendationReport.cs`, `Models/AnalysisHistory.cs` | view modeli, `RecommendationSource` (OSV / heuristika), `ScanState` | — |

**Bez migracije:** svi potrebni podaci već postoje (`Finding.FixedVersion`, statusi provere komponenti, `VulnerabilityScanCompletedAt`, `HasDependencyData`). Stanje provere uvoza se izvodi, a ne čuva, pa ne može da se razlikuje od stvarnih statusa komponenti.

**Primer iz stvarnog života:** Istorija analiza je knjiga dolazaka kod lekara: svaki pregled je poseban zapis sa datumom i nalazima, a stari zapisi se ne prepisuju. Preporuke su lekarov spisak terapija. Uz lek koji je proizvođač zvanično odobrio za tu bolest stoji „OSV podatak“. Uz savet tipa „proverite i drugi organ“ stoji „heuristički predlog“.

### Kontrolna tabla posle redizajna

| Deo | Odgovornost | Komunicira sa |
|---|---|---|
| `HomeController.Index` | sastavlja kontrolnu tablu; nema poslovne logike | `IDashboardService` (ukupni brojevi), `IAnalysisHistoryService` (poslednji uvozi i stanje provere), `IVulnerabilityReportService.GetFindingRowsAsync` (nalazi sa skorom rizika) |
| `Models/RiskOverview.cs` (statičke funkcije `PickRun`, `From`, `ToBucket`, `ToDepthGroup`, `TopComponentsOf`) | prebrojava postojeće nalaze po CVSS kategoriji, procenjenom riziku, dubini i komponenti (Algoritmi, 12 i 14) | `VulnerabilityGrouping` (CVE grupe) |
| `Views/Home/Index.cshtml` | od `RiskOverview` pravi JSON za grafikone (`<script type="application/json">`), legende i tabele sa istim podacima | — |
| `wwwroot/js/dashboard-charts.js` (Faza 6) | samo crta grafikone (Chart.js); boje čita iz CSS tokena; ne računa ništa | Chart.js 4.6.3 |
| `DashboardViewModel` | sve što stranica prikazuje | — |

Nije dodat nov servis ni tabela. Ponovo su iskorišćeni postojeći servisi, a nova logika je samo brojanje, pa je testirana bez baze (`Reports/RiskOverviewTests.cs`).

## 3. Baza podataka (EF Core + SQLite)

- **SQLite** je baza u jednom fajlu (`dependency-analyzer.db`) i ne zahteva instalaciju servera.
- **Entity Framework Core** je ORM: C# klase pretvara u tabele, a LINQ upite u SQL.
- **Migracije** (`Data/Migrations/`) opisuju kako se šema baze menja kroz vreme. Na startu aplikacija poziva `Database.Migrate()`, pa se baza sama kreira ili ažurira.
- Connection string se nalazi u `appsettings.json`, a ne u kodu.

### Model podataka

```
Project 1───N AnalysisRun 1───N Component 1───N Finding N───1 Vulnerability
                                   │  ▲
                                   │  │  Dependency (Parent → Child)
                                   └──┘
```

| Entitet | Značenje | Važna polja |
|---|---|---|
| `Project` | Projekat koji analiziramo | `Name`, `Description` |
| `AnalysisRun` | Jedno učitavanje SBOM-a (snimak stanja) | `SbomFileName`, `Status`, `StartedAt`, `ErrorMessage`; od Dana 3: `HasDependencyData`, `MissingRefCount`, `MissingDependsOnCount`, `SelfReferenceCount`, `DuplicateDependencyCount`, `ImportWarnings` (JSON lista) |
| `Component` | Paket iz SBOM-a = **čvor grafa** | `BomRef` (stabilni identifikator), `Name`, `Version`, `Type`, `Ecosystem`, `Purl`, `IsRoot`, `Depth`; od Dana 4: `VulnerabilityCheckStatus`, `VulnerabilityCheckedAt`, `VulnerabilityCheckMessage` |
| `Dependency` | **Grana grafa**: Parent zavisi od Child | `ParentComponentId`, `ChildComponentId` |
| `Vulnerability` | Podaci iz OSV.dev, **ne menja ih ručna verifikacija** | `OsvId`, `Aliases` (CVE, GHSA…), `Summary`, `Details`, `CvssVector`, `CvssScore` (uvek `null` iz OSV-a, vidi Algoritmi), `SourceSeverity`, `References`, `PublishedAt`, `ModifiedAt`, `RetrievedAt` |
| `Finding` | „Komponenta X ima ranjivost Y“ + naša analiza | od Dana 4: `FirstDetectedAt`, `LastConfirmedAt`; `VerificationStatus`, `VerificationNote`, `VerifiedAt`; `ExposureStatus`, `ExposureFactor`, `RiskScore` postoje, ali se od Faze 4 skor **računa pri prikazu** (`RiskScoringService`) i ne upisuje |

**Kolone koje se namerno ne popunjavaju:** `Finding.ExposureStatus`, `Finding.ExposureFactor`, `Finding.RiskScore` i `Vulnerability.CvssScore` postoje u šemi, ali se izloženost, CVSS iz vektora i skor rizika **računaju pri prikazu** (`RiskScoringService`, `CvssCalculator`), pa se ne upisuju. `AnalysisRun.Status` je za uspešan uvoz uvek `Imported` (neuspešan uvoz se ne čuva). Kolone su zadržane da bi se izbegla migracija; o njihovom uklanjanju se odlučuje posebno.

### Važne projektne odluke

1. **Komponente pripadaju `AnalysisRun`-u, ne direktno projektu.** Svako učitavanje SBOM-a je poseban snimak, pa stranica **Istorija analiza** može da prikaže kako se stanje menjalo.
2. **`Vulnerability` se čuva jednom i deli se.** Ista ranjivost (npr. u `lodash`) može se pojaviti u više projekata. Jedinstveni indeks na `OsvId` sprečava duplikate.
3. **Ručna verifikacija se čuva na `Finding`-u, ne na `Vulnerability`-ju.** Tako originalni OSV podaci nikad ne bivaju izmenjeni. Brisanje projekta ne briše OSV podatke (`DeleteBehavior.Restrict`).
4. **`CvssScore` i `RiskScore` su `double?` (mogu biti `null`).** Kada OSV ne daje CVSS, ne izmišljamo broj.
5. **Status `Imported`** (Dan 2) znači da je SBOM učitan i komponente sačuvane. Od Dana 3 je pri uvozu izračunat i graf zavisnosti, ali provera ranjivosti i rizik još nisu urađeni. Zato status nije `Completed`.
6. **Isto ime projekta = isti projekat.** Novo otpremanje sa istim imenom dodaje novi `AnalysisRun` u istoriju tog projekta (poređenje je tačno, osetljivo na velika i mala slova).
7. **Enum vrednosti se čuvaju kao tekst** (`"Unverified"`, `"Estimated"`), pa je baza čitljiva i u alatu kao što je DB Browser for SQLite.
8. **Graf se čuva u postojećim tabelama** (Dan 3, migracija `AddDependencyGraphInfo`). Grane idu u `Dependencies`, a dubina u `Component.Depth`. Nova tabela nije potrebna. `AnalysisRun` dobija samo podatke koji se **ne mogu ponovo izračunati** (nepostojeće reference nisu komponente) i trajna upozorenja. Ciklusi i kategorije se ne čuvaju, nego računaju pri učitavanju, da ne bi postojala dva izvora istine.
9. **Jedinstveni indeks `(ParentComponentId, ChildComponentId)`** u bazi dodatno sprečava duplirane grane, čak i kada bi analizator imao grešku.
10. **Rezultat OSV provere se čuva na postojećim tabelama** (Dan 4, migracija `AddVulnerabilityScanInfo`, bez nove tabele). Status provere je na `Component` (svaka komponenta ima svoj ishod: uspešno, neuspešno, nepotpuno, upit nije moguć). Na `AnalysisRun` je samo `VulnerabilityScanCompletedAt`; brojevi po statusu se računaju iz komponenti (`VulnerabilityScanSummary`), da ne postoje dva izvora istine. Postojeće kolone dobijaju podrazumevane vrednosti (`NotChecked`, prazna lista linkova), pa stari podaci ostaju ispravni bez resetovanja baze.
11. **Nalazi se nikad ne brišu automatski.** Ponovljena provera osvežava `LastConfirmedAt` vraćenih nalaza; nalaz koji OSV više ne vraća zadržava stariji datum i prikazuje se kao „ranije pronađeno“. Tako se ručna verifikacija ne gubi, a zastareo nalaz se ne predstavlja kao ponovo potvrđen.
12. **Jedan OSV zapis = jedan red u `Vulnerabilities`** (jedinstveni `OsvId`), povezan sa više komponenti preko `Finding`-a. Ponovna provera osvežava kopiju OSV zapisa umesto da pravi duplikat. Zapisi sa istim CVE alijasom (npr. `GHSA-…` i `PYSEC-…`) se **ne spajaju**; to su dva izvorna zapisa istog problema (vidi Algoritmi 1A.9).

### Pravila brisanja (kaskade)

| Brisanje | Posledica |
|---|---|
| `Project` | brišu se njegovi `AnalysisRun`, `Component`, `Dependency` i `Finding` zapisi |
| `Vulnerability` koja se koristi u nekom `Finding`-u | **zabranjeno** (greška), da bi OSV podaci bili zaštićeni |

## 4. Korisnički interfejs

- **Jezik interfejsa:** srpski (latinica), `<html lang="sr-Latn">`. Prevedeni su samo tekstovi koje korisnik vidi (naslovi, meni, dugmad, poruke o greškama i upozorenja). Imena klasa, metoda, promenljivih, JSON polja, API putanje (`/Sbom/Upload`, `/Components/GraphData`), tabele u bazi i enum vrednosti ostaju na engleskom.
- **Prikaz enum vrednosti:** enum se u bazi čuva na engleskom (`Imported`), a za prikaz se prevodi na jednom mestu: `Models/DisplayText.cs` (npr. `Imported` → „Uvezeno“). U grafu isto radi mapa `POSITION_LABELS` u `components-graph.js` (`Direct` → „Direktna“). Tako prevod ne utiče na logiku i podatke.
- `Views/Shared/_Layout.cshtml`: zajednički izgled, sa tamnom bočnom navigacijom i gornjom trakom.
- Sve stranice iz menija su urađene. Ranije su nedovršene stranice bile prikazane kao onemogućene (*uskoro*); te oznake su uklonjene kada su stranice napravljene.
- Na malim ekranima bočni meni se otvara dugmetom **Meni** (`wwwroot/js/site.js`).
- Razor automatski HTML-enkoduje sve izraze `@...`. To štiti od XSS napada kada budemo prikazivali opise ranjivosti iz OSV-a.
- **Komponente** (Dan 3, `/Components`): izbor uvoza, 8 statističkih kartica, filteri, interaktivni graf (zoom, pomeranje, klik na čvor), panel detalja, lista ciklusa i upozorenja, tabela komponenti. Stranica ima stanje učitavanja i greške, a jasna napomena kaže da graf prikazuje *deklarisane* zavisnosti, a ne izvršavanje koda.
- **Graf zavisnosti** (Faza 5, `/Graph`): isti graf kao na stranici Komponente, ali obojen prema riziku i statusu ranjivosti. Ima legendu koja je ujedno i filter, filter položaja, režim „Samo ranjive komponente i njihove putanje od korena“, pretragu i panel detalja sa povezanim ranjivostima. Stanja učitavanja i greške su prikazana; napomena kaže da boja pokazuje procenjeni rizik, a ne dokaz izvršavanja koda.
- **Preporuke** (Faza 5A, `/Recommendations`): kartica po pogođenoj komponenti, poređane po riziku, sa preporukama označenim kao „OSV podatak“ ili „Heuristički predlog“ i listom nalaza sa linkovima na Detalje ranjivosti.
- **Istorija analiza** (Faza 5A, `/History`): tabela svih uvoza (na mobilnom kartica po uvozu) sa datumom, projektom, brojevima i stanjem OSV provere; linkovi na Detalje uvoza, Ranjivosti i Preporuke.
- **Chart.js 4.6.3** (MIT licenca, Faza 6) se služi lokalno iz `wwwroot/lib/chartjs/`, bez CDN-a, preuzet sa npm registra uz proveru SHA-512 integriteta (`SOURCE.txt`). Učitava se samo na kontrolnoj tabli i samo kada ima šta da se nacrta.
- **Cytoscape.js 3.35.0** (MIT licenca) se služi **lokalno** iz `wwwroot/lib/cytoscape/`, bez CDN-a. Preuzet je sa zvaničnog npm registra, a SHA-512 integritet paketa je proveren pre upotrebe (`wwwroot/lib/cytoscape/SOURCE.txt`). Nema novih NuGet paketa.

### Velike liste i paginacija (Faza 3)

- **Zašto:** merenje je pokazalo da Detalji uvoza za 10.000 komponenti šalju 6,4 MB HTML-a i prave 100.000 DOM elemenata, pa svaki ponovni raspored traje ~0,75 s. Stranica Komponente je imala isti problem u tabeli (vidi `Testiranje.md`, Faza 3).
- **Detalji uvoza:**
  - `SbomController.Details(id, page)` pravi `ImportDetailsViewModel` (`Models/ImportDetailsViewModel.cs`), a računanje stranica radi `Models/PageInfo.cs`;
  - kontroler ne sadrži logiku stranica, samo prosleđuje broj stranice;
  - zbir provere ranjivosti se i dalje računa iz svih komponenti, pa ne zavisi od prikazane stranice;
  - jedna stranica ima 100 redova.
- **Komponente:** `components-graph.js` pravi red tabele tek kada treba da se prikaže (`getRow`) i prikazuje najviše 200 redova koji odgovaraju filterima, uz dugme „Prikaži još“. Podaci, filteri, statistika i graf su nepromenjeni.
- **Primer iz stvarnog života:** kao telefonski imenik. Ceo imenik postoji, ali se lista strana po strana, a ne sve odjednom.
- **Nije menjano:** servisi, upiti, baza i arhitektura. Nema novih biblioteka.

### Dizajn sistem i pristupačnost (Faza 2)

- **Dizajn tokeni:** sve boje interfejsa definisane su jednom, kao CSS promenljive u `:root` bloku fajla `wwwroot/css/site.css` (npr. `--app-text`, `--app-sidebar-muted`, `--pos-direct`, `--graph-edge`). Stilovi koriste samo te promenljive.
  - **Primer iz stvarnog života:** kao paleta boja koju ceo tim koristi umesto da svako meša svoju nijansu.
- **Jedan izvor boja za graf:** `components-graph.js` više nema svoje boje. Čita ih iz CSS tokena (`getComputedStyle`), pa se legenda, statističke kartice i čvorovi grafa uvek slažu. Vrednost u JS-u je samo rezervna, za slučaj da se stylesheet ne učita.
- **Kontrast (WCAG 2.1 AA):** tekst mora imati odnos najmanje 4.5 : 1 prema pozadini. Grafički elementi koji nose značenje (čvorovi, grane, obris fokusa, oznaka izabranog čvora) moraju imati najmanje 3 : 1. Ispravljene su 4 boje koje nisu zadovoljavale ovaj zahtev (vidi `Testiranje.md`, Faza 2). Test `Ui/DesignTokenContrastTests.cs` čita tokene iz pravog `site.css` i računa kontrast po WCAG formuli.
- **Tastatura:**
  - link „Preskoči na sadržaj“ je prvi element na stranici i vidi se tek kada dobije fokus;
  - svi linkovi, dugmad i redovi tabele imaju vidljiv obris fokusa (`:focus-visible`), od redizajna teal na svetloj i svetli teal na tamnoj pozadini;
  - aktivna stavka menija ima `aria-current="page"` (stavke „uskoro“ sa `aria-disabled="true"` više ne postoje).
- **Duge vrednosti:** verzije, PURL i `bom-ref` mogu biti dugi stringovi bez razmaka (npr. Syft digest od 78 znakova). Pravilo `overflow-wrap: anywhere` važi za `dd` u panelima i za klasu `value-break`, pa se takve vrednosti prelamaju unutar kartice. U tabelama je ćelija široka 7–18 rem, pa se kratke verzije ne lome.
- **Smanjeno kretanje:** ako korisnik u operativnom sistemu uključi „smanji animacije“ (`prefers-reduced-motion`), animacije se isključuju (npr. klizanje menija).
- **Šta se nije menjalo:** kontroleri, servisi, modeli i baza. Nema nove teme (dark/light režim je van plana), novih biblioteka ni promene rasporeda stranica.

### Vizuelni redizajn (2026-12-07)

- **Stil:** „Technical / Professional“: tamni meni, svetla pozadina, bele površine, jedan sans-serif font sistema, monospace samo za identifikatore (PURL, CVE, OSV ID, verzije).
- **Uloge boja:**
  - **teal** (`--app-primary` `#0b7d74` na svetlom, `--app-accent` `#3fd1c2` na tamnom meniju) je samo za akcije, aktivnu stavku menija, fokus, izbor i aktivne filtere;
  - **ozbiljnost** (`--risk-*`, `--sev-*`): Critical tamnocrvena, High narandžastocrvena, Medium ćilibar, Low zelena, nepoznato/bez skora siva;
  - teal se nikad ne koristi kao boja ozbiljnosti (to proverava test).
- **Zajedničke klase** u `site.css`:
  - `panel`, `panel-head`, `panel-title`, `filter-bar`, `filter-chip`, `metric-strip`;
  - `tone-*` bedževi; `DisplayText.BadgeClass` vraća `tone-*` umesto Bootstrap boja;
  - `empty-state`, `btn-ghost`, `mono`.
  - Bootstrap komponente (dugmad, forme, tabele, alert, paginacija) su prilagođene preko Bootstrap CSS promenljivih, bez menjanja Bootstrap fajlova.
- **Layout:** SVG ikonice u meniju (dekorativne, `aria-hidden`), opcioni podnaslov stranice (`ViewData["Subtitle"]`), dugme „Otpremi SBOM“ u gornjoj traci.
- **Grafovi (Cytoscape):** iste boje iz tokena; izabrani čvor ima teal obrub i senku; na stranici Graf zavisnosti istaknuta je putanja od korena (Algoritmi, 13). Oblik i ivica čvora nose značenje zajedno sa bojom: romb za nepoznat status, obrub za „bez poznatih ranjivosti“, isprekidana ivica za odbačene nalaze, tačkasta za nepoznatu dubinu.
- **Nije menjano:** algoritmi, API, baza, migracije, biblioteke. Nema CDN-a ni nove teme.

## 5. Bezbednosne mere (trenutno stanje)

- Stack trace se korisniku nikad ne prikazuje van *Development* okruženja (`UseExceptionHandler`). Stranica *Error* prikazuje samo generičnu poruku i referentni ID. Profil **http** radi u *Development*-u (za razvoj); za demonstraciju postoji profil **production** (Faza 8, vidi README).
- Za odgovore kao 404 i 413 postoji prijateljska stranica (`UseStatusCodePagesWithReExecute` → `Home/Status`).
- U kodu nema tajni; konfiguracija je u `appsettings.json`.

### Upload SBOM-a (Dan 2)

| Pretnja | Zaštita |
|---|---|
| Ogroman fajl (iscrpljivanje memorije/diska) | limit 5 MB u validatoru (jasna poruka); web server odbija svaki zahtev veći od 10 MB (`RequestSizeLimit`, `RequestFormLimits`); JS proverava veličinu pre slanja |
| Izvršavanje otpremljenog sadržaja | fajl se **nikad ne snima na disk** i **nikad ne izvršava**: čita se samo kao tekst/JSON u memoriji |
| Opasno ime fajla (`../../x.json`) | `SanitizeFileName` zadržava samo poslednji deo imena, uklanja kontrolne znakove i skraćuje na 255 znakova; ime služi **samo za prikaz** |
| Duboko ugnježden JSON | `MaxDepth = 64` u `JsonDocument` |
| Previše komponenti | najviše 10.000 komponenti |
| Prepredeni tekst u SBOM-u (XSS) | Razor automatski HTML-enkoduje sve vrednosti; JS poruke koriste `textContent` |
| CSRF (lažni zahtev sa drugog sajta) | `[ValidateAntiForgeryToken]` na POST akciji |
| Otkrivanje internih detalja | poruke greške su unapred napisane i bezbedne; sadržaj fajla se ne loguje |
| Dvostruko slanje / ponavljanje posle osvežavanja | dugme se onemogućava tokom slanja; posle uspeha *Post/Redirect/Get* |

### Graf zavisnosti (Dan 3)

| Pretnja | Zaštita |
|---|---|
| Beskonačna petlja zbog ciklusa | BFS i DFS pamte posećene komponente; ciklus se samo prijavljuje |
| Rušenje procesa zbog dubokog lanca (*stack overflow*) | DFS je **iterativan** (eksplicitni stek), bez rekurzije |
| Ogroman broj grana (iscrpljivanje memorije/CPU) | najviše 100.000 referenci (`SbomUpload:MaxDependencies`); algoritmi su O(V + E) |
| Izmišljanje podataka | nepostojeće reference se **ne pretvaraju** u komponente; samo se broje i prijavljuju |
| XSS kroz ime paketa u grafu | Cytoscape crta tekst na `<canvas>`-u (nije HTML); panel detalja i tabela koriste `textContent`; JSON se šalje kao podatak, ne kao HTML. Ručno provereno sa imenom `<img src=x onerror=alert(1)>` |
| Ogromna poruka upozorenja | upozorenja su zbirna, sa najviše 5 primera po kategoriji, a vrednosti su skraćene na 80 znakova; čuva se najviše 50 poruka |
| Pogrešno tumačenje rezultata | interfejs i dokumentacija jasno kažu da je dubina **deklarisana** zavisnost, a ne dokaz izvršavanja koda |

### OSV.dev integracija (Dan 4)

| Pretnja / rizik | Zaštita |
|---|---|
| Lažno „nema ranjivosti“ zbog pogrešnog imena paketa | ime se izvodi iz PURL-a po pravilima ekosistema (npr. Maven `groupId:artifactId`); ako identitet nije pouzdan, upit se **ne šalje** i status je „Upit nije moguće formirati“ |
| Neuspela provera prikazana kao „bezbedno“ | poseban status za grešku, timeout, HTTP grešku, neispravan odgovor i nepotpun rezultat; svaka poruka kaže „Ovo NE znači da komponenta nema ranjivosti“ |
| Nedostupan ili spor OSV | timeout 15 s po zahtevu; greška jedne komponente ne zaustavlja ostale |
| Ogroman odgovor (memorija) | najviše 10 MB po odgovoru, najviše 10 stranica po paketu (posle toga status „Provera nije kompletna“) |
| Opterećenje javnog API-ja | isti paket i verzija se šalju jednom po proveri; najviše 4 istovremena upita |
| XSS kroz OSV tekst ili ID | Razor HTML-enkoduje sve; ID u linku je `Uri.EscapeDataString`; linkovi imaju `rel="noopener noreferrer"`; čuvaju se samo `http/https` reference (nema `javascript:`) |
| Predugački ili neispravni podaci | ID duži od 100 znakova → odgovor je neispravan (ID se ne skraćuje, jer bi postao drugi identitet); opis, alijasi i linkovi imaju limite |
| CSRF na pokretanje provere | `[ValidateAntiForgeryToken]` na POST akciji |
| Curenje podataka u logove | telo OSV odgovora se ne loguje; loguju se samo paket, status i vrsta greške |
| Delimičan upis | sve promene jedne provere se čuvaju jednim `SaveChanges` (sve ili ništa) |

### Skor rizika (Faza 4)

| Pretnja / rizik | Zaštita |
|---|---|
| Izmišljen CVSS broj | broj se računa samo iz ispravnog v3.0/v3.1/v2 vektora po zvaničnoj formuli; v4, neispravan ili nepostojeći vektor → „CVSS: nepoznat“ |
| Mešanje izvornih i izračunatih podataka | izračunati skor se ne upisuje u `Vulnerability.CvssScore` (ostaje `null`); u interfejsu piše „izračunato iz vektora“, a vektor se vidi u opisu |
| Procena predstavljena kao dokaz | oznake „Procenjena izloženost“ i „Nepoznata izloženost“; nigde se ne tvrdi da je ranjivi kod dostupan ili izvršen |
| Pogrešna konfiguracija faktora | `ValidateOnStart`: faktor mora biti u (0, 1], inače aplikacija ne startuje |
| XSS kroz vektor iz OSV-a | vektor se prikazuje u `title` atributu preko Razor-a (HTML-enkodovano) |

### Ranjivosti i ručna verifikacija (Faza 4A)

| Pretnja / rizik | Zaštita |
|---|---|
| CSRF na verifikaciju | `[ValidateAntiForgeryToken]` na `Verify` |
| XSS kroz obrazloženje ili OSV tekst | sve se prikazuje preko Razor-a (HTML-enkodovano); provereno u browseru sa `<script>` u obrazloženju |
| Otvoreno preusmeravanje | posle POST-a adresa se pravi samo od celobrojnih vrednosti (`Url.Action` + `#finding-{id}`) |
| Prevelik ili prazan unos | obrazloženje do 2000 znakova, obavezno za potvrdu i odbacivanje; nepoznat status se odbija |
| Izmena izvornih OSV podataka | servis menja samo tri polja verifikacije; testovi to proveravaju |
| Pogrešno spajanje različitih ranjivosti | grupisanje samo po potpuno istom CVE skupu, bez lančanja i bez poređenja teksta |
| Neispravni parametri u adresi | nepoznate vrednosti filtera se ignorišu; pretraga je ograničena na 100 znakova; nepostojeći uvoz ili zapis daje 404 |

### Graf zavisnosti (Faza 5)

| Pretnja / rizik | Zaštita |
|---|---|
| XSS kroz naziv paketa, PURL ili OSV tekst | panel i pretraga koriste samo `textContent`; oznake čvorova Cytoscape crta na canvasu |
| Neispravan link ka ranjivosti | adresa se pravi od `Url.Action` i celobrojnih ID-jeva (uz `encodeURIComponent`) |
| Preopterećenje browsera | crta se samo filtrirani deo grafa; iznad 1500 čvorova samo na zahtev |
| Lažna sigurnost („zeleno“) | zeleno samo kada je OSV provera uspela bez nalaza; sve ostalo je „Status nepoznat“ |
| Nepostojeći uvoz | `/Graph?runId=…` i `/Graph/Data?runId=…` daju 404 |

### Preporuke i Istorija analiza (Faza 5A)

| Pretnja / rizik | Zaštita |
|---|---|
| Izmišljena „bezbedna“ verzija | prikazuje se samo `FixedVersion` iz OSV-a, tačno kako je sačuvana; testovi proveravaju da bez nje nema preporuke „Ažurirajte“ |
| Lažna sigurnost | upozorenje o nepotpunoj listi; „nepoznato“ umesto 0 kod neuspele provere i starih uvoza |
| Izmena istorije | oba servisa samo čitaju (`AsNoTracking`); testovi proveravaju da nema promena |
| XSS kroz nazive i OSV tekst | sve se prikazuje preko Razor-a (HTML-enkodovano) |
| Neispravni parametri | nepoznate vrednosti filtera se ignorišu, stranica se ograničava; nepostojeći uvoz na stranici Preporuke daje 404 |

### Grafikoni na kontrolnoj tabli (Faza 6)

| Pretnja / rizik | Zaštita |
|---|---|
| XSS kroz ime paketa | podaci idu kao JSON u `<script type="application/json">`; `System.Text.Json` po podrazumevanim pravilima kodira `<`, `>` i `&`, pa ime ne može da zatvori `<script>`. Chart.js crta tekst na canvasu (nije HTML); `aria-label`, legende i tabele prolaze kroz Razor (HTML-enkodovano) |
| Podmetnuta biblioteka | Chart.js je lokalan, iz zvaničnog npm paketa sa proverenim SHA-512 integritetom; nema CDN-a |
| Obmanjujući prikaz | JS ne računa rizik; „nepoznato“ je posebna siva kategorija, nikad 0; neuspela provera se ne prikazuje kao „nema ranjivosti“; trend kroz istoriju namerno nije prikazan |
| Neispravan link sa trake | adresa se pravi na serveru (`Url.Action`) i sadrži samo celobrojne ID-jeve (`runId`, `componentId`); kontroler odbacuje `componentId ≤ 0`, a ID iz drugog uvoza ne daje nalaze |

### Bezbednosno ojačavanje (Faza 8, 2026-12-09)

Nalazi read-only audita i njihove popravke. Detalji testova i merenja su u `Testiranje.md` (odeljak Faza 8).

| ID | Problem pre popravke | Rešenje |
|---|---|---|
| S1 | SBOM sa dugim lancem zavisnosti (A → B → C …, već od 1.500 komponenti) **rušio je ceo proces** (stack overflow, ne može da se uhvati). EF Core je pri `Add(run)` rekurzivno pratio veze `DependsOn → ChildComponent`. | `SbomImportService` prvo dodaje uvoz sa komponentama **bez veza**, pa svaku vezu posebno (`_db.Dependencies.Add`). Obe strane su već praćene, pa nema dubokog obilaska. I dalje je jedan `SaveChanges`, dakle jedna transakcija. |
| S2 | Neispravan UTF-8 unutar stringa davao je HTTP 500. `JsonDocument` prihvata takve bajtove; greška nastaje tek pri čitanju stringa. | `CycloneDxParser` hvata tu grešku i vraća poruku „Fajl nije ispravno kodiran: očekuje se UTF-8 tekst.“ |
| S3 | Nije bilo bezbednosnih HTTP zaglavlja; `Server: Kestrel` je otkrivao server. | `Services/SecurityHeaders.cs` + middleware u `Program.cs` (posle obrade grešaka, pa važi i za stranice greške): `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`; `AddServerHeader = false`. |
| S4 | Jedini dokumentovan način pokretanja bio je *Development* (stack trace pri grešci). | Novi profil `production` u `launchSettings.json` i uputstvo u README-u. Profil `http` je ostao isti. |
| R1 | Bez interneta, provera je čekala istek vremena za **svaki** paket (izmereno: 1.000 komponenti → 510 s). | Posle `MaxConsecutiveNetworkFailures` (10) uzastopnih mrežnih grešaka (nema veze ili istek vremena) ostali upiti se **ne šalju**; ti paketi dobijaju status „neuspešno“ sa porukom „Upit nije poslat … Ovo NE znači da komponenta nema ranjivosti“. HTTP greške (npr. 503) ne broje se, jer je OSV tada dostupan. Izmereno posle popravke: 10.000 komponenti → 12 s. |
| R2 | `OsvClient` je ceo odgovor učitavao u memoriju **pre** provere `MaxResponseBytes`. | `SendAsync` sa `HttpCompletionOption.ResponseHeadersRead`; telo čita `ReadLimitedAsync` i staje na limitu. Pošto `HttpClient.Timeout` tada pokriva samo zaglavlja, ceo zahtev dobija sopstveni limit (`TimeoutSeconds`). |
| R3 | Fajl veći od 10 MB prikazivao je stranicu „Greška 0“. MVC je pri ponovnom izvršavanju POST zahteva pokušavao da pročita preveliku formu čim akcija ima parametar. | `HomeController.Status()` nema parametre; kod čita iz `?code=`, inače iz statusa odgovora. |

**Content-Security-Policy** (`default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`):
- skripte samo iz `wwwroot`; u prikazima nema inline JavaScript-a (to proverava test `View_HasNoInlineJavaScript`), a blok podataka za grafikone je `<script type="application/json">`, koji se ne izvršava;
- `'unsafe-inline'` važi **samo za stilove** (nekoliko `style="…"` atributa za visinu grafikona i prelom teksta); stil ne može da izvrši kod;
- `img-src data:` je potreban za Bootstrap ikonice nacrtane kao data: SVG;
- provereno u browseru: Chart.js, Cytoscape.js, Bootstrap i mobilni meni rade bez ijednog CSP prekršaja.

**Namerno nije urađeno:** jedinstveni indeks na `Project.Name` (traži migraciju; istovremeni uvoz sa istim novim imenom je malo verovatan u lokalnoj aplikaciji) i HTTP/E2E testovi (traže novi paket `Microsoft.AspNetCore.Mvc.Testing`). Oba su u spisku poznatih ograničenja.
