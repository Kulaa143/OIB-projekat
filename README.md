# Dependency Security Analyzer

Univerzitetski projekat za predmet **Osnove informacione bezbednosti**.

**Tema:** Prioritizacija ranjivih softverskih zavisnosti pomoću analize grafa zavisnosti i procene izloženosti.

Aplikacija učitava CycloneDX JSON SBOM dokument, gradi graf direktnih i tranzitivnih zavisnosti, proverava poznate ranjivosti preko OSV.dev servisa i rangira nalaze po transparentnoj formuli rizika.

> **Važno ograničenje:** aplikacija **ne dokazuje** da se ranjivi kod zaista izvršava. Graf zavisnosti daje samo **procenu izloženosti** (*Estimated exposure*). Ako graf nije potpun, izloženost je *Unknown*. Korisnik nalaz potvrđuje ručno (*Manually verified*).

## Tehnologije

- C# / .NET 10 / ASP.NET Core MVC
- Entity Framework Core 10 + SQLite
- Bootstrap 5, JavaScript (kasnije Chart.js i Cytoscape.js)
- xUnit za automatske testove

## Preduslovi

- .NET 10 SDK (provera: `dotnet --list-sdks` mora da prikaže `10.0.x`)
- Visual Studio 2026, VS Code / Cursor sa C# ekstenzijom, ili samo komandna linija. **Visual Studio 2022 ne podržava .NET 10.**

## Pokretanje

Iz korena projekta:

```powershell
dotnet tool restore
dotnet run --project src/DependencySecurityAnalyzer.Web --launch-profile http
```

Zatim otvori `http://localhost:5062`.

Baza `dependency-analyzer.db` se automatski kreira pri prvom pokretanju (migracije se primenjuju na startu), pa nije potreban nikakav ručni korak.

## Testovi

```powershell
dotnet test
```

## Struktura

```
src/DependencySecurityAnalyzer.Web/     Web aplikacija (MVC)
  Controllers/   HTTP zahtevi i navigacija (bez poslovne logike)
  Models/        Domenski modeli (Project, Component, Vulnerability, ...)
  Services/      Poslovna i bezbednosna logika
  Data/          AppDbContext i EF Core migracije
  Views/         Razor stranice (korisnički interfejs)
tests/DependencySecurityAnalyzer.Tests/ xUnit testovi
Documentation/                          Dokumentacija na srpskom
PROJECT_STATUS.md                       Trenutno stanje projekta
```

## Dokumentacija

- [Arhitektura](Documentation/Arhitektura.md)
- [Algoritmi](Documentation/Algoritmi.md)
- [Testiranje](Documentation/Testiranje.md)
- [Priprema za odbranu](Documentation/Odbrana.md)
