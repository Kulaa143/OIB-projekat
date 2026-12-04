# Arhitektura

## 1. Slojevita arhitektura

Aplikacija je jedan ASP.NET Core MVC projekat podeljen u slojeve (foldere). Svaki sloj ima jednu odgovornost:

| Sloj | Folder | Odgovornost | Primer |
|---|---|---|---|
| Kontroleri | `Controllers/` | Primaju HTTP zahtev, pozivaju servis i biraju prikaz. **Ne sadrže poslovnu logiku.** | `HomeController` |
| Modeli | `Models/` | Opisuju podatke (entitete) i podatke za prikaz. | `Project`, `Finding` |
| Servisi | `Services/` | Logika aplikacije i bezbednosne analize. | `DashboardService` |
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
| `Component` | Paket iz SBOM-a = **čvor grafa** | `BomRef`, `Name`, `Version`, `Ecosystem`, `Purl`, `IsRoot`, `Depth` |
| `Dependency` | **Grana grafa**: Parent zavisi od Child | `ParentComponentId`, `ChildComponentId` |
| `Vulnerability` | Podaci iz OSV.dev, **nepromenljivi** | `OsvId`, `Aliases` (CVE), `CvssScore`, `RetrievedAt` |
| `Finding` | „Komponenta X ima ranjivost Y“ + naša analiza | `ExposureStatus`, `ExposureFactor`, `RiskScore`, `VerificationStatus`, `VerificationNote`, `VerifiedAt` |

### Važne projektne odluke

1. **Komponente pripadaju `AnalysisRun`-u, ne direktno projektu.** Svako učitavanje SBOM-a je poseban snimak, pa stranica *Analysis History* može da prikaže kako se stanje menjalo.
2. **`Vulnerability` se čuva jednom i deli se.** Ista ranjivost (npr. u `lodash`) može se pojaviti u više projekata. Jedinstveni indeks na `OsvId` sprečava duplikate.
3. **Ručna verifikacija se čuva na `Finding`-u, ne na `Vulnerability`-ju.** Tako originalni OSV podaci nikad ne bivaju izmenjeni. Brisanje projekta ne briše OSV podatke (`DeleteBehavior.Restrict`).
4. **`CvssScore` i `RiskScore` su `double?` (mogu biti `null`).** Kada OSV ne daje CVSS, ne izmišljamo broj.
5. **Enum vrednosti se čuvaju kao tekst** (`"Unverified"`, `"Estimated"`), pa je baza čitljiva i u alatu kao što je DB Browser for SQLite.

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
- U kodu nema tajni; konfiguracija je u `appsettings.json`.
- Ograničenje veličine upload-a i validacija fajla biće dodati na Dan 2, zajedno sa SBOM upload-om.
