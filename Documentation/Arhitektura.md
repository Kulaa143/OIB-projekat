# Arhitektura

## 1. Slojevita arhitektura

Aplikacija je jedan ASP.NET Core MVC projekat podeljen u slojeve (foldere). Svaki sloj ima jednu odgovornost:

| Sloj | Folder | Odgovornost | Primer |
|---|---|---|---|
| Kontroleri | `Controllers/` | Primaju HTTP zahtev, pozivaju servis i biraju prikaz. **Ne sadrže poslovnu logiku.** | `HomeController`, `SbomController`, `ProjectsController` |
| Modeli | `Models/` | Opisuju podatke (entitete) i podatke za prikaz. | `Project`, `Finding`, `Sbom/ParsedSbom` |
| Servisi | `Services/` | Logika aplikacije i bezbednosne analize. | `DashboardService`, `ProjectService`, `Services/Sbom/*` |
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
- `AddSingleton` znači **jedna instanca za celu aplikaciju**. Koristi se za `SbomFileValidator` i `CycloneDxParser` jer nemaju stanje: ne pamte ništa između poziva.
- `Configure<SbomUploadOptions>` čita sekciju `SbomUpload` iz `appsettings.json` (limit veličine i broja komponenti), pa se limiti menjaju bez izmene koda.

### SBOM servisi (Dan 2)

| Klasa | Odgovornost | Komunicira sa |
|---|---|---|
| `SbomController` | prikazuje formu, prima fajl, prikazuje rezultat | `ISbomImportService`, `IProjectService` |
| `SbomImportService` | koordinira import: validacija → parsiranje → upis u bazu | `ISbomFileValidator`, `ICycloneDxParser`, `AppDbContext` |
| `SbomFileValidator` | provere fajla **pre čitanja sadržaja** (postoji, veličina, ekstenzija) i čišćenje imena fajla | — |
| `CycloneDxParser` | JSON → provera CycloneDX strukture i verzije → lista komponenti, uz pravila za duplikate | `EcosystemResolver` |
| `EcosystemResolver` | PURL tip → OSV ekosistem | — |
| `ProjectService` | čitanje projekata i detalja importa | `AppDbContext` |

**Zašto je `SbomImportService` odvojen od parsera?** Parser zna samo za CycloneDX, a ne zna za bazu. Import servis ne zna kako izgleda JSON. Tako parser možemo testirati bez baze, a import bez HTTP-a. `SbomImportRequest` namerno ne koristi `IFormFile`, nego obične vrednosti (ime, dužina, funkcija za otvaranje stream-a).

**Primer iz stvarnog života:** na carini službenik (validator) prvo proveri da li paket ima dozvoljenu veličinu i oznaku. Tek onda inspektor (parser) otvori paket i proveri sadržaj prema propisu. Na kraju se prihvaćena roba evidentira u magacinu (baza).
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
| `AnalysisRun` | Jedno učitavanje SBOM-a (snimak stanja) | `SbomFileName`, `Status`, `StartedAt`, `ErrorMessage` |
| `Component` | Paket iz SBOM-a = **čvor grafa** | `BomRef` (stabilni identifikator), `Name`, `Version`, `Type`, `Ecosystem`, `Purl`, `IsRoot`, `Depth` |
| `Dependency` | **Grana grafa**: Parent zavisi od Child | `ParentComponentId`, `ChildComponentId` |
| `Vulnerability` | Podaci iz OSV.dev, **nepromenljivi** | `OsvId`, `Aliases` (CVE), `CvssScore`, `RetrievedAt` |
| `Finding` | „Komponenta X ima ranjivost Y“ + naša analiza | `ExposureStatus`, `ExposureFactor`, `RiskScore`, `VerificationStatus`, `VerificationNote`, `VerifiedAt` |

### Važne projektne odluke

1. **Komponente pripadaju `AnalysisRun`-u, ne direktno projektu.** Svako učitavanje SBOM-a je poseban snimak, pa stranica *Analysis History* može da prikaže kako se stanje menjalo.
2. **`Vulnerability` se čuva jednom i deli se.** Ista ranjivost (npr. u `lodash`) može se pojaviti u više projekata. Jedinstveni indeks na `OsvId` sprečava duplikate.
3. **Ručna verifikacija se čuva na `Finding`-u, ne na `Vulnerability`-ju.** Tako originalni OSV podaci nikad ne bivaju izmenjeni. Brisanje projekta ne briše OSV podatke (`DeleteBehavior.Restrict`).
4. **`CvssScore` i `RiskScore` su `double?` (mogu biti `null`).** Kada OSV ne daje CVSS, ne izmišljamo broj.
5. **Status `Imported`** (Dan 2) znači da je SBOM učitan i komponente sačuvane, ali da analiza grafa i ranjivosti još nije pokrenuta. Zato status nije `Completed`.
6. **Isto ime projekta = isti projekat.** Novi upload sa istim imenom dodaje novi `AnalysisRun` u istoriju tog projekta (poređenje je tačno, osetljivo na velika i mala slova).
7. **Enum vrednosti se čuvaju kao tekst** (`"Unverified"`, `"Estimated"`), pa je baza čitljiva i u alatu kao što je DB Browser for SQLite.

### Pravila brisanja (kaskade)

| Brisanje | Posledica |
|---|---|
| `Project` | brišu se njegovi `AnalysisRun`, `Component`, `Dependency` i `Finding` zapisi |
| `Vulnerability` koja se koristi u nekom `Finding`-u | **zabranjeno** (greška), da bi OSV podaci bili zaštićeni |

## 4. Korisnički interfejs

- `Views/Shared/_Layout.cshtml`: zajednički izgled, sa tamnom bočnom navigacijom i gornjom trakom.
- Stranice koje još nisu urađene prikazane su kao onemogućene (*soon*), da bi struktura bila vidljiva bez lažnih podataka.
- Na malim ekranima bočni meni se otvara dugmetom **Menu** (`wwwroot/js/site.js`).
- Razor automatski HTML-enkoduje sve izraze `@...`. To štiti od XSS napada kada budemo prikazivali opise ranjivosti iz OSV-a.

## 5. Bezbednosne mere (trenutno stanje)

- Stack trace se korisniku nikad ne prikazuje van *Development* okruženja (`UseExceptionHandler`). Stranica *Error* prikazuje samo generičnu poruku i referentni ID.
- Za odgovore kao 404 i 413 postoji prijateljska stranica (`UseStatusCodePagesWithReExecute` → `Home/Status`).
- U kodu nema tajni; konfiguracija je u `appsettings.json`.

### Upload SBOM-a (Dan 2)

| Pretnja | Zaštita |
|---|---|
| Ogroman fajl (iscrpljivanje memorije/diska) | limit 5 MB u validatoru (jasna poruka); web server odbija svaki zahtev veći od 10 MB (`RequestSizeLimit`, `RequestFormLimits`); JS proverava veličinu pre slanja |
| Izvršavanje uploadovanog sadržaja | fajl se **nikad ne snima na disk** i **nikad ne izvršava**: čita se samo kao tekst/JSON u memoriji |
| Opasno ime fajla (`../../x.json`) | `SanitizeFileName` zadržava samo poslednji deo imena, uklanja kontrolne znakove i skraćuje na 255 znakova; ime služi **samo za prikaz** |
| Duboko ugnježden JSON | `MaxDepth = 64` u `JsonDocument` |
| Previše komponenti | najviše 10.000 komponenti |
| Prepredeni tekst u SBOM-u (XSS) | Razor automatski HTML-enkoduje sve vrednosti; JS poruke koriste `textContent` |
| CSRF (lažni zahtev sa drugog sajta) | `[ValidateAntiForgeryToken]` na POST akciji |
| Otkrivanje internih detalja | poruke greške su unapred napisane i bezbedne; sadržaj fajla se ne loguje |
| Dvostruko slanje / ponavljanje posle osvežavanja | dugme se onemogućava tokom slanja; posle uspeha *Post/Redirect/Get* |
