# Arhitektura

## 1. Slojevita arhitektura

Aplikacija je jedan ASP.NET Core MVC projekat podeljen u slojeve (foldere). Svaki sloj ima jednu odgovornost:

| Sloj | Folder | Odgovornost | Primer |
|---|---|---|---|
| Kontroleri | `Controllers/` | Primaju HTTP zahtev, pozivaju servis i biraju prikaz. **Ne sadrže poslovnu logiku.** | `HomeController`, `SbomController`, `ProjectsController`, `ComponentsController` |
| Modeli | `Models/` | Opisuju podatke (entitete) i podatke za prikaz. | `Project`, `Finding`, `Sbom/ParsedSbom`, `Graph/DependencyGraphResult` |
| Servisi | `Services/` | Logika aplikacije i bezbednosne analize. | `DashboardService`, `ProjectService`, `Services/Sbom/*`, `Services/Graph/*` |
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
| `VulnerabilityScanService` (scoped) | orkestracija: upiti → grupisanje → paralelni pozivi (najviše 4) → upis ranjivosti i nalaza → statusi → jedan `SaveChanges` | `IOsvClient`, `AppDbContext` |
| `SbomController.ScanVulnerabilities` | POST akcija (anti-forgery), poruka o ishodu, *Post/Redirect/Get* | `IVulnerabilityScanService` |
| `VulnerabilityScanSummary` (`Models`) | brojevi po statusu i broj potvrđenih / ranijih nalaza; računa se iz komponenti | — |

**Podela odgovornosti:** parser SBOM-a ne zna za OSV; `OsvClient` ne zna za bazu ni za interfejs; mapper ne zna za HTTP; kontroler ne obrađuje HTTP odgovore OSV-a. Zato se svaki deo testira posebno (klijent sa lažnim `HttpMessageHandler`-om, servis sa lažnim `IOsvClient`-om).

**Registracija (`Program.cs`):** `Configure<OsvOptions>` čita sekciju `Osv` (adresa, timeout 15 s, najviše 4 istovremena upita, najviše 10 stranica, najviše 10 MB po odgovoru). `AddHttpClient<IOsvClient, OsvClient>` daje typed klijent: `IHttpClientFactory` upravlja konekcijama (nema iscrpljivanja socket-a), a adresa i timeout se postavljaju na jednom mestu. OSV.dev je javni API bez ključa, pa nema tajni.

**Primer iz stvarnog života:** `OsvPackageQueryBuilder` je službenik koji popunjava zahtev za proveru tačnim podacima („Maven, `com.fasterxml.jackson.core:jackson-databind`, 2.9.8“) i odbija da pošalje nepotpun zahtev. `OsvClient` je kurir koji nosi zahtev u spoljnu ustanovu i vraća odgovor ili izveštaj „nisam stigao“ (greška, timeout). `VulnerabilityScanService` je šef koji raspodeli posao kuririma, sakupi odgovore i zavede ih u arhivu.
- Kontroler zavisi od **interfejsa** `IDashboardService`, ne od konkretne klase. To olakšava testiranje i zamenu implementacije (princip *Dependency Inversion* iz SOLID-a).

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
| `Finding` | „Komponenta X ima ranjivost Y“ + naša analiza | od Dana 4: `FirstDetectedAt`, `LastConfirmedAt`; `ExposureStatus`, `ExposureFactor`, `RiskScore`, `VerificationStatus`, `VerificationNote`, `VerifiedAt` |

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
- Stranice koje još nisu urađene prikazane su kao onemogućene (*uskoro*), da bi struktura bila vidljiva bez lažnih podataka.
- Na malim ekranima bočni meni se otvara dugmetom **Meni** (`wwwroot/js/site.js`).
- Razor automatski HTML-enkoduje sve izraze `@...`. To štiti od XSS napada kada budemo prikazivali opise ranjivosti iz OSV-a.
- **Komponente** (Dan 3, `/Components`): izbor uvoza, 8 statističkih kartica, filteri, interaktivni graf (zoom, pomeranje, klik na čvor), panel detalja, lista ciklusa i upozorenja, tabela komponenti. Stranica ima stanje učitavanja i greške, a jasna napomena kaže da graf prikazuje *deklarisane* zavisnosti, a ne izvršavanje koda.
- **Cytoscape.js 3.35.0** (MIT licenca) se služi **lokalno** iz `wwwroot/lib/cytoscape/`, bez CDN-a. Preuzet je sa zvaničnog npm registra, a SHA-512 integritet paketa je proveren pre upotrebe (`wwwroot/lib/cytoscape/SOURCE.txt`). Nema novih NuGet paketa.

## 5. Bezbednosne mere (trenutno stanje)

- Stack trace se korisniku nikad ne prikazuje van *Development* okruženja (`UseExceptionHandler`). Stranica *Error* prikazuje samo generičnu poruku i referentni ID.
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
