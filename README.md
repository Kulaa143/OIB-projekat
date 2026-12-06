# Dependency Security Analyzer

Univerzitetski projekat za predmet **Osnove informacione bezbednosti**.

**Tema:** Prioritizacija ranjivih softverskih zavisnosti pomoću analize grafa zavisnosti i procene izloženosti.

Aplikacija učitava CycloneDX JSON SBOM dokument, gradi graf direktnih i tranzitivnih zavisnosti, proverava poznate ranjivosti preko OSV.dev servisa i rangira nalaze po transparentnoj formuli rizika.

Korisnički interfejs je na **srpskom jeziku (latinica)**. Izvorni kod (imena klasa, metoda, promenljivih), JSON polja, API putanje i standardne oznake (SBOM, CycloneDX, PURL, OSV, `bom-ref`, `dependsOn`) ostaju na engleskom.

### Osnovni pojmovi

- **SBOM** (*Software Bill of Materials*) – „spisak sastojaka” softvera: lista svih paketa (komponenti) koje aplikacija koristi, sa verzijama.
- **CycloneDX** – standardni format za SBOM; aplikacija čita njegovu JSON varijantu (verzije 1.4–1.6).
- **PURL** (*Package URL*) – jedinstvena oznaka paketa, npr. `pkg:npm/lodash@4.17.20`.
- **OSV** (*Open Source Vulnerabilities*, OSV.dev) – javna baza poznatih ranjivosti otvorenog koda.
- **Direktna zavisnost** – paket koji aplikacija koristi neposredno; **tranzitivna** – paket koji koristi neki drugi paket.

> **Važno ograničenje:** aplikacija **ne dokazuje** da se ranjivi kod zaista izvršava (dostupnost ranjivog koda, *reachability*). Graf zavisnosti daje samo **procenjenu izloženost** (*Estimated exposure*). Ako graf nije potpun, izloženost je **nepoznata** (*Unknown exposure*). Korisnik nalaz potvrđuje ručno (**ručno verifikovano**, *Manually verified*).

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
2. U meniju izaberi **Otpremanje SBOM-a**.
3. Upiši naziv projekta (npr. `Demo Shop`) i izaberi fajl `Samples/valid-cyclonedx-1.5.json`.
4. Klikni **Otpremi i uvezi**. Otvoriće se stranica **Detalji uvoza** sa listom komponenti.

Podržano: **CycloneDX JSON 1.4, 1.5 i 1.6**, najviše **5 MB**. Ostali primeri (ispravni i namerno neispravni) i njihovo očekivano ponašanje opisani su u [Samples/README.md](Samples/README.md).

## Graf zavisnosti (stranica Komponente)

1. Učitaj `Samples/graph-complex.json` (sadrži sve posebne slučajeve: više roditelja, ciklus, samoreferencu, nedostajuće reference, izolovane i nedostupne komponente).
2. Na stranici **Detalji uvoza** klikni **Prikaži graf zavisnosti** ili u meniju izaberi **Komponente**.
3. Na stranici su statistika, interaktivni graf (zoom točkićem, pomeranje prevlačenjem, klik na čvor za detalje), filteri i tabela komponenti.

Dubina u grafu je **deklarisana** zavisnost iz SBOM-a, a ne dokaz da se kod izvršava (dostupnost ranjivog koda nije dokazana).

## Provera ranjivosti (OSV.dev)

1. Na stranici **Detalji uvoza** klikni **Proveri ranjivosti** (potreban je internet; OSV.dev je besplatan javni API bez ključa).
2. Svaka komponenta dobija status: *Provereno – nema poznatih ranjivosti*, *Provereno – pronađene ranjivosti*, *Provera nije uspela*, *Upit nije moguće formirati* ili *Provera nije kompletna*. Samo prvi znači da OSV nema podataka o ranjivostima te verzije.
3. Uz komponentu se prikazuju OSV ID (link na osv.dev), CVE alijasi i ozbiljnost koju navodi izvor. Nalazi koje poslednja provera nije ponovo vratila označeni su kao *ranije pronađeno*.

Ime paketa za upit izvodi se iz PURL-a (npr. Maven `groupId:artifactId`). OSV daje CVSS **vektor**, a ne broj, pa aplikacija ne prikazuje izmišljen brojčani skor. Podešavanja su u sekciji `Osv` u `appsettings.json`.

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
