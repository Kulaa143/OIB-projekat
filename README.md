# Dependency Security Analyzer

Univerzitetski projekat za predmet **Osnove informacione bezbednosti**.

**Tema:** Prioritizacija ranjivih softverskih zavisnosti pomoću analize grafa zavisnosti i procene izloženosti.

Aplikacija učitava CycloneDX JSON SBOM dokument, gradi graf direktnih i tranzitivnih zavisnosti, proverava poznate ranjivosti preko OSV.dev servisa i rangira nalaze po transparentnoj formuli rizika.

> **Važno ograničenje:** aplikacija **ne dokazuje** da se ranjivi kod zaista izvršava. Graf zavisnosti daje samo **procenu izloženosti** (*Estimated exposure*). Ako graf nije potpun, izloženost je *Unknown*. Korisnik nalaz potvrđuje ručno (*Manually verified*).

## Tehnologije

- C# / .NET 8 (LTS) / ASP.NET Core MVC
- Entity Framework Core 8 + SQLite
- Bootstrap 5, JavaScript, Cytoscape.js 3.35 (graf zavisnosti, lokalno u `wwwroot/lib`), kasnije Chart.js
- xUnit za automatske testove

## Preduslovi

- .NET 8 SDK (provera: `dotnet --list-sdks` mora da prikaže `8.0.x`). Fajl `global.json` u korenu projekta bira .NET 8 SDK; ako on nije instaliran, `dotnet` prijavljuje jasnu grešku.
- Visual Studio 2022 (17.8 ili noviji), VS Code / Cursor sa C# ekstenzijom, ili samo komandna linija.

## Pokretanje

Iz korena projekta:

```powershell
dotnet tool restore
dotnet run --project src/DependencySecurityAnalyzer.Web --launch-profile http
```

U Visual Studio-u otvori `DependencySecurityAnalyzer.sln`, izaberi profil **http** i pritisni **F5**.

Zatim otvori `http://localhost:5062`.

Baza `dependency-analyzer.db` se automatski kreira pri prvom pokretanju (migracije se primenjuju na startu), pa nije potreban nikakav ručni korak.

## Učitavanje SBOM-a

1. Pokreni aplikaciju i otvori `http://localhost:5062`.
2. U meniju izaberi **SBOM Upload**.
3. Upiši naziv projekta (npr. `Demo Shop`) i izaberi fajl `Samples/valid-cyclonedx-1.5.json`.
4. Klikni **Upload and import**. Otvoriće se stranica *Import Details* sa listom komponenti.

Podržano: **CycloneDX JSON 1.4, 1.5 i 1.6**, najviše **5 MB**. Ostali primeri (ispravni i namerno neispravni) i njihovo očekivano ponašanje opisani su u [Samples/README.md](Samples/README.md).

## Graf zavisnosti (stranica Components)

1. Učitaj `Samples/graph-complex.json` (sadrži sve posebne slučajeve: više roditelja, ciklus, self-reference, nedostajuće reference, izolovane i nedostupne komponente).
2. Na stranici *Import Details* klikni **View dependency graph** ili u meniju izaberi **Components**.
3. Na stranici su statistika, interaktivni graf (zoom točkićem, pomeranje prevlačenjem, klik na čvor za detalje), filteri i tabela komponenti.

Dubina u grafu je **deklarisana** zavisnost iz SBOM-a, a ne dokaz da se kod izvršava.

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
Samples/                                Primeri SBOM fajlova (demo podaci)
Documentation/                          Dokumentacija na srpskom
PROJECT_STATUS.md                       Trenutno stanje projekta
```

## Dokumentacija

- [Arhitektura](Documentation/Arhitektura.md)
- [Algoritmi](Documentation/Algoritmi.md)
- [Testiranje](Documentation/Testiranje.md)
- [Priprema za odbranu](Documentation/Odbrana.md)
