# Dependency Security Analyzer

Univerzitetski projekat za predmet **Osnove informacione bezbednosti**.

**Tema:** Prioritizacija ranjivih softverskih zavisnosti pomoću analize grafa zavisnosti i procene izloženosti.

Aplikacija učitava CycloneDX JSON SBOM dokument, gradi graf direktnih i tranzitivnih zavisnosti, proverava poznate ranjivosti preko OSV.dev servisa i rangira nalaze po transparentnoj formuli rizika.

Korisnički interfejs je na **srpskom jeziku (latinica)**. Izvorni kod (imena klasa, metoda, promenljivih), JSON polja, API putanje i standardne oznake (SBOM, CycloneDX, PURL, OSV, `bom-ref`, `dependsOn`) ostaju na engleskom.

### Osnovni pojmovi

- **SBOM** (*Software Bill of Materials*) – „spisak sastojaka” softvera: lista svih paketa (komponenti) koje aplikacija koristi, sa verzijama.
- **CycloneDX** – standardni format za SBOM; aplikacija čita njegovu JSON varijantu (verzije 1.4–1.7).
- **PURL** (*Package URL*) – jedinstvena oznaka paketa, npr. `pkg:npm/lodash@4.17.20`.
- **OSV** (*Open Source Vulnerabilities*, OSV.dev) – javna baza poznatih ranjivosti otvorenog koda.
- **Direktna zavisnost** – paket koji aplikacija koristi neposredno; **tranzitivna** – paket koji koristi neki drugi paket.

> **Važno ograničenje:** aplikacija **ne dokazuje** da se ranjivi kod zaista izvršava (dostupnost ranjivog koda, *reachability*). Graf zavisnosti daje samo **procenjenu izloženost** (*Estimated exposure*). Ako graf nije potpun, izloženost je **nepoznata** (*Unknown exposure*). Korisnik nalaz potvrđuje ručno (**ručno verifikovano**, *Manually verified*).

## Tehnologije

- C# / .NET 8 (LTS) / ASP.NET Core MVC
- Entity Framework Core 8 + SQLite
- Bootstrap 5, JavaScript, Cytoscape.js 3.35 (graf zavisnosti) i Chart.js 4.6 (grafikoni na kontrolnoj tabli), oba lokalno u `wwwroot/lib`, bez CDN-a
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

Profil **http** radi u okruženju *Development*: kod neočekivane greške prikazuje se detaljna stranica sa stack trace-om (korisno pri razvoju). Za demonstraciju i odbranu koristi profil **production**, koji prikazuje samo generičnu stranicu greške sa referentnim ID-jem:

```powershell
dotnet run --project src/DependencySecurityAnalyzer.Web --launch-profile production
```

Zatim otvori `http://localhost:5062`.

Baza `dependency-analyzer.db` se automatski kreira pri prvom pokretanju (migracije se primenjuju na startu), pa nije potreban nikakav ručni korak.

## Učitavanje SBOM-a

1. Pokreni aplikaciju i otvori `http://localhost:5062`.
2. U meniju izaberi **Otpremanje SBOM-a**.
3. Upiši naziv projekta (npr. `Demo Shop`) i izaberi fajl `Samples/valid-cyclonedx-1.5.json`.
4. Klikni **Otpremi i uvezi**. Otvoriće se stranica **Detalji uvoza** sa listom komponenti.

Podržano: **CycloneDX JSON 1.4, 1.5, 1.6 i 1.7**, najviše **5 MB**. Ostali primeri (ispravni i namerno neispravni) i njihovo očekivano ponašanje opisani su u [Samples/README.md](Samples/README.md).

### SBOM napravljen alatom Syft (opciono)

[Syft](https://github.com/anchore/syft) (Anchore, Apache-2.0) je alat koji pravi SBOM iz foldera, fajla ili kontejnerske slike. **Nije deo aplikacije**: aplikacija ga ne pokreće, ne instalira i ne zavisi od njega. Korisnik ga može pokrenuti sam, van aplikacije, pa dobijeni fajl otpremiti kao i svaki drugi SBOM:

```powershell
syft dir:. -o cyclonedx-json=sbom.json
```

Syft podrazumevano pravi CycloneDX **1.7**. U folderu `Samples` su dva neizmenjena primera iz Syft testova (`syft-go-module-1.7.json`, `syft-os-packages-1.7.json`; licenca u `Samples/third-party/syft/`). Važno:
- Ovi Syft primeri nemaju sekciju `dependencies`, pa su veze i dubina **nepoznate**. Aplikacija ih ne izmišlja, nego prikazuje upozorenje.
- Sistemski paketi (`deb`, `rpm`, `apk`, `alpm`) se uvoze, ali se za njih **ne šalje upit OSV-u** (nepoznat ekosistem), pa dobijaju status „Upit nije moguće formirati“. Vidi `Documentation/Algoritmi.md`, odeljak 1A.10.

## Struktura grafa (stranica Komponente)

1. Učitaj `Samples/graph-complex.json` (sadrži sve posebne slučajeve: više roditelja, ciklus, samoreferencu, nedostajuće reference, izolovane i nedostupne komponente).
2. Na stranici **Detalji uvoza** klikni **Prikaži graf zavisnosti** ili u meniju izaberi **Komponente**.
3. Na stranici su statistika, interaktivni graf (zoom točkićem, pomeranje prevlačenjem, klik na čvor za detalje), filteri i tabela komponenti.

Dubina u grafu je **deklarisana** zavisnost iz SBOM-a, a ne dokaz da se kod izvršava (dostupnost ranjivog koda nije dokazana).

## Provera ranjivosti (OSV.dev)

1. Na stranici **Detalji uvoza** klikni **Proveri ranjivosti** (potreban je internet; OSV.dev je besplatan javni API bez ključa).
2. Svaka komponenta dobija status: *Provereno – nema poznatih ranjivosti*, *Provereno – pronađene ranjivosti*, *Provera nije uspela*, *Upit nije moguće formirati* ili *Provera nije kompletna*. Samo prvi znači da OSV nema podataka o ranjivostima te verzije.
3. Uz komponentu se prikazuju OSV ID (link na osv.dev), CVE alijasi i ozbiljnost koju navodi izvor. Nalazi koje poslednja provera nije ponovo vratila označeni su kao *ranije pronađeno*.

Ime paketa za upit izvodi se iz PURL-a (npr. Maven `groupId:artifactId`). OSV daje CVSS **vektor**, a ne broj. Podešavanja su u sekciji `Osv` u `appsettings.json`.

## Skor rizika

Ispod svakog nalaza na stranici **Detalji uvoza** prikazuje se:

- **CVSS** osnovni skor, *izračunat iz vektora* po zvaničnoj formuli (v3.1, v3.0, v2). CVSS v4 i neispravan vektor daju „CVSS: nepoznat“; broj se ne izmišlja.
- **Izloženost**: *Procenjena izloženost* iz dubine zavisnosti (direktna 1.00, dubina 2 0.85, dubina 3+ 0.70) ili *Nepoznata izloženost*. Ovo je procena iz grafa, a ne dokaz da se ranjivi kod izvršava.
- **Rizik** = CVSS × faktor izloženosti, sa kategorijom Kritičan / Visok / Srednji / Nizak. Bez CVSS-a ili bez poznate izloženosti piše „Rizik: nije izračunat“ uz razlog.

Faktori se podešavaju u sekciji `RiskScoring` u `appsettings.json` (vrednost mora biti veća od 0 i najviše 1). Detalji formule su u `Documentation/Algoritmi.md`.

## Ranjivosti i ručna verifikacija

- Stranica **Ranjivosti** prikazuje nalaze izabranog uvoza, grupisane po CVE-u. Dva OSV zapisa za isti CVE (npr. GHSA i PYSEC) su u istoj grupi, a oba ID-ja ostaju vidljiva. Podrazumevano su sortirani po skoru rizika. Filteri: rizik, verifikacija, izloženost, poslednja ili ranija OSV provera i pretraga.
- Stranica **Detalji ranjivosti** prikazuje izvorne OSV zapise i, za svaku pogođenu komponentu, putanju od korena, procenjenu izloženost, CVSS, rizik i verzije sa ispravkom koje navodi OSV.
- **Ručna verifikacija:** Neverifikovano, Potvrđeno ili Odbačeno, uz obrazloženje (obavezno za potvrdu i odbacivanje) i datum. Ne menja OSV podatke i ostaje posle ponovne OSV provere.

## Graf zavisnosti (stranica Graf zavisnosti)

- U meniju izaberi **Graf zavisnosti** (posle OSV provere za uvoz). Boja čvora pokazuje najveći *procenjeni* rizik njegovih nalaza: kritičan, visok, srednji, nizak, „rizik nije izračunat“, „svi nalazi ručno odbačeni“, „nema poznatih ranjivosti“ (samo posle uspešne provere) ili „status nepoznat“.
- Legenda je ujedno i filter. Postoje i filter položaja (direktne, tranzitivne, nepoznata dubina), režim **Samo ranjive komponente i njihove putanje od korena** i pretraga po nazivu, verziji ili PURL-u.
- Klik na čvor prikazuje naziv, verziju, PURL, dubinu, roditelje, zavisnosti, putanju od korena i povezane ranjivosti sa linkom na Detalje ranjivosti. Nepoznata dubina se prikazuje kao nepoznata, uz razlog.
- Graf sa više od 1500 čvorova se ne crta automatski.

## Preporuke

- Stranica **Preporuke** prikazuje pogođene komponente izabranog uvoza, poređane po najvećem skoru rizika, sa trenutnom verzijom, putanjom i nalazima (link na Detalje ranjivosti).
- **OSV podatak:** ažuriranje na verziju sa ispravkom koju navodi OSV. Verzija se prikazuje tačno kako je navodi izvor i nikad se ne izmišlja; aplikacija ne tvrdi da je ažuriranje bezbedno.
- **Heuristički predlog:** npr. ispitivanje direktne zavisnosti preko koje je paket uvučen, zamena paketa kada ispravka ne postoji, pregled putanje, ručna procena ili verifikacija.
- Ručno odbačeni nalazi ne ulaze u preporuke. Ako provera nije uspela za neke komponente, stranica upozorava da lista može biti nepotpuna.

## Istorija analiza

- Stranica **Istorija analiza** prikazuje sve uvoze, najnovije prve, sa filterom po projektu: datum, projekat, fajl, broj komponenti, zavisnosti, OSV zapisa i nalaza, i stanje OSV provere.
- Moguća stanja provere su: *Samo uvoz*, *OSV provera završena*, *nepotpuna*, *nije uspela* ili *nijedna komponenta nema upit*.
- Kod starijih uvoza nedostajući podaci su prikazani kao *nepoznato*, a ne kao 0. Ništa se ne briše niti menja.

## Izgled (vizuelni redizajn)

- Tamni meni i svetao sadržaj. Teal boja označava akcije, aktivnu stavku, fokus i izbor. Boje ozbiljnosti su: Critical tamnocrvena, High narandžastocrvena, Medium ćilibar, Low zelena, nepoznato siva.
- **Kontrolna tabla** prikazuje:
  - ukupne brojeve;
  - grafikone za najnoviji provereni uvoz: procenjeni rizik, nalazi po dubini zavisnosti (po CVSS ozbiljnosti) i komponente sa najviše ranjivosti (klik otvara njihove nalaze);
  - uz svaki grafikon tabelu sa istim brojevima („Podaci grafikona u tabeli“);
  - poslednji uvoz sa dugmetom „Proveri ranjivosti“;
  - poslednje analize.
- Na **Grafu zavisnosti** klik na čvor ističe teal bojom najkraću deklarisanu putanju od korena.
- Sve boje su tokeni u `wwwroot/css/site.css`, a kontrast proveravaju testovi.

## Testovi

```powershell
dotnet test
```

Pregled testova po folderima i šta koji deo pokriva nalazi se na početku dokumenta [Testiranje](Documentation/Testiranje.md).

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
