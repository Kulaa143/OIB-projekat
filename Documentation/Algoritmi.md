# Algoritmi

> Status: **Uvoz SBOM-a (Dan 2), graf zavisnosti (Dan 3), OSV provera (Dan 4), skor rizika (Faza 4) i stranice Ranjivosti sa ručnom verifikacijom (Faza 4A) su implementirani.**

## 0. Uvoz CycloneDX SBOM-a (Dan 2, implementirano)

### Šta je SBOM i CycloneDX
**SBOM** (*Software Bill of Materials*) je „spisak sastojaka“ softvera: lista svih paketa (biblioteka) koje aplikacija koristi, sa verzijama. **CycloneDX** je standardni format za SBOM; mi podržavamo njegovu **JSON** varijantu.

Primer jedne komponente:
```json
{ "type": "library", "bom-ref": "pkg:npm/lodash@4.17.20",
  "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20" }
```

### Podržane verzije
**CycloneDX 1.4, 1.5, 1.6 i 1.7** (lista `CycloneDxParser.SupportedSpecVersions`; 1.7 je dodata u Fazi 1, 2026-12-06). Starije verzije (npr. 1.2, 1.3) i novije (npr. 1.8) se odbijaju sa porukom koja navodi podržane verzije. Nova verzija se dodaje u listu tek nakon provere specifikacije i testa.

#### Šta je stvarno provereno za 1.7 (Faza 1)

Parser čita samo sledeća polja: `bomFormat`, `specVersion`, `metadata.component`, `components[]` (`name`, `version`, `type`, `purl`, `bom-ref`, ugnježdeni `components`) i `dependencies[]` (`ref`, `dependsOn`). Sva ostala polja (npr. `properties`, `cpe`, `metadata.tools`, `provides`) se ignorišu. Zato je za novu verziju dovoljno proveriti da ova polja nisu promenila značenje ni tip.

| Izvor | Verzija | Kako je provereno |
|---|---|---|
| Zvanična JSON šema `bom-1.4.schema.json` | 1.4 | Pročitana sa `raw.githubusercontent.com/CycloneDX/specification` (samo čitanje; deo šeme, uključujući sve gornje definicije) |
| Zvanična JSON šema `bom-1.5.schema.json` | 1.5 | Isto kao 1.4 |
| `bom-1.6.schema.json` | 1.6 | Lokalna kopija iz Grype arhive (`grype/presenter/cyclonedx/testdata`), `$id` = 1.6 |
| `schema/cyclonedx/cyclonedx.json` | 1.7 | Lokalna kopija iz Syft arhive, `$id` = 1.7 |

Rezultat poređenja polja koja čitamo:
- **U sve četiri verzije je isto:** `bomFormat` je string sa jedinom dozvoljenom vrednošću `"CycloneDX"`; `specVersion` je string; `metadata.component` je komponenta; komponenta zahteva `type` i `name`; `name`, `version` i `purl` su stringovi; `bom-ref` je string (`refType`); `components` je niz komponenti; `dependency` zahteva `ref`, a `dependsOn` je niz referenci (stringova).
- **Razlike koje ne utiču na parser:**
  - 1.4 zahteva i gornje polje `version` (redni broj BOM-a); od 1.5 nije obavezno, a parser ga ne čita.
  - Lista dozvoljenih vrednosti za `type` raste: 1.4 ima 8 vrednosti, 1.5 ima 12, a 1.6 i 1.7 imaju 13 (dodat je `cryptographic-asset`). Parser ne proverava listu; `type` čuva kao tekst (najviše 50 znakova).
  - 1.6 i 1.7 dodaju `provides` u `dependency`, a parser ga ignoriše.
  - Od 1.6 `version` je zasebna definicija sa `maxLength` 1024. Parser i dalje ima svoje ograničenje od 100 znakova (kao kolona u bazi); duža verzija se odbija jasnom porukom, isto kao pre Faze 1.

**Šta NIJE dokazano:**
- Nije rađena potpuna validacija dokumenta prema JSON šemi; parser proverava samo strukturu polja koja koristi (to je i ranije bilo tako).
- Šeme 1.4 i 1.5 nisu sačuvane u projektu. Pročitane su preko interneta, a deo teksta dugačkih šema nije pročitan doslovno. Sve gore navedene definicije jesu pročitane doslovno.
- Stvarni Syft primeri u projektu su samo za 1.7. Za 1.4, 1.5 i 1.6 važe postojeći testovi parsera, koji koriste ručno napisane dokumente i primer `valid-cyclonedx-1.5.json`.
- Promena polja `specVersion` u istom dokumentu ne dokazuje kompatibilnost sa drugom verzijom, pa se takav test ne koristi kao dokaz.

### Koraci obrade (tok podataka)

```
Upload forma ─► SbomController ─► SbomImportService
                                     1. ime projekta (obavezno, ≤ 200 znakova)
                                     2. SbomFileValidator  (fajl postoji, nije prazan, ≤ 5 MB, ekstenzija .json)
                                     3. CycloneDxParser    (JSON → provera strukture → komponente + dependencies)
                                     4. DependencyGraphAnalyzer (grane, BFS dubina, ciklusi, upozorenja; Dan 3)
                                     5. AppDbContext       (Project + AnalysisRun + Component + Dependency, jedna transakcija)
```

**Parser (`CycloneDxParser.Parse`):**
1. **JSON parsiranje:** `System.Text.Json.JsonDocument` sa `MaxDepth = 64`. Neispravan JSON daje poruku sa brojem linije; interna poruka parsera se ne prikazuje.
2. **Da li je CycloneDX:** vrh dokumenta mora biti objekat, a `bomFormat` mora biti tačno `"CycloneDX"`. Ovo hvata ispravan JSON koji nije SBOM, na primer `package.json`.
3. **Verzija:** `specVersion` mora postojati i biti u listi podržanih.
4. **Koren:** `metadata.component` je sama aplikacija i čuva se sa `IsRoot = true`. Ako ga nema, dodaje se upozorenje.
5. **Komponente:** čita se niz `components`. Ugnježdene komponente (`components` unutar komponente) se „spljošte“ u jednu listu. Svaka komponenta mora biti objekat i mora imati `name`.
6. **Polja:** `name` (obavezno), `version`, `type`, `purl` i `bom-ref` (opciona). Ako opciono polje nedostaje ili je `null`, vrednost je `null` i ništa ne puca. Ako polje ima pogrešan tip (npr. `"version": 5`), dokument se odbija.
7. **Ograničenja dužine** su ista kao kolone u bazi (`name` 300, `version` 100, `type` 50, `purl` i identifikator 1000). Duža vrednost se odbija, a ne skraćuje tiho.
8. **Ograničenje broja komponenti:** najviše 10.000 (`SbomUpload:MaxComponents`).

### Stabilni identifikator komponente (pravilo)
Svaka komponenta dobija ključ `Key` (u bazi kolona `Component.BomRef`):

| Prioritet | Izvor | Primer |
|---|---|---|
| 1 | `bom-ref` iz fajla | `pkg:npm/lodash@4.17.20` |
| 2 | PURL, ako nema `bom-ref` | `pkg:npm/minimist@1.2.5` |
| 3 | `name@version` (ili samo `name`) | `name-and-version@2.0.0` |

`bom-ref` ima prednost jer ga CycloneDX koristi u sekciji `dependencies` za opis grana grafa (Dan 3). Komponente bez `bom-ref`-a dobijaju upozorenje: možda neće moći da se povežu u graf, pa će im izloženost biti *Unknown*.

### Pravilo za duplikate
Ako dve komponente imaju **isti ključ**:
- **isti paket** (isti `name`, `version` i `purl`): zadržava se prva, ostale se ignorišu i prijavljuje se upozorenje;
- **različiti paketi**: dokument je dvosmislen (ne zna se na koji paket se grane odnose), pa se **ceo uvoz odbija**.

Isto važi i za komponentu koja ima isti ključ kao koren.

### Određivanje ekosistema (`EcosystemResolver`)
Ekosistem se uzima **samo iz tipa PURL-a**, jer je to standardizovan i pouzdan podatak:

| PURL tip | OSV ekosistem |
|---|---|
| `npm` | npm |
| `pypi` | PyPI |
| `maven` | Maven |
| `nuget` | NuGet |
| `golang` | Go |
| `cargo` | crates.io |
| `gem` | RubyGems |
| `composer` | Packagist |
| `hex` | Hex |
| `pub` | Pub |

Svi ostali slučajevi, kao `pkg:generic/...`, `pkg:deb/...` ili komponenta bez PURL-a, daju **nepoznat ekosistem (`null`)**. Ekosistem **ne nagađamo** iz imena paketa. Neispravan PURL (koji ne počinje sa `pkg:tip/`) se ignoriše uz upozorenje.

### Šta se upisuje u bazu
- `Project`: postojeći projekat sa istim imenom (tačno poklapanje) ili novi;
- `AnalysisRun`: `SbomFileName` (očišćeno ime), `SbomSpecVersion`, `Status = Imported`, vreme;
- `Component`: koren i sve jedinstvene komponente (`BomRef`, `Name`, `Version`, `Type`, `Purl`, `Ecosystem`, `IsRoot`) i, od Dana 3, izračunata `Depth`;
- `Dependency`: prihvaćene grane grafa (Dan 3);
- `AnalysisRun`: od Dana 3 i podaci o grafu i upozorenja (vidi sekciju 1.8).

Neispravan fajl ne upisuje **ništa** u bazu.

## 1. Graf zavisnosti (Dan 3, implementirano)

> **Najvažnije ograničenje:** graf opisuje zavisnosti koje su **deklarisane** u SBOM-u. Dubina pokazuje kako je paket *uključen* u aplikaciju, a **ne** dokazuje da se njegov kod ikada izvršava. Zato je izloženost zasnovana na grafu samo **procena** (*Estimated exposure*). Interfejs to piše na stranici Components.

### 1.1 Osnovni pojmovi
- **Graf** je skup **čvorova** povezanih **granama**. Kod nas je čvor `Component`, a grana `Dependency` (Parent → Child, „Parent zavisi od Child“).
- Graf je **usmeren**: `express → body-parser` znači da express koristi body-parser, a ne obrnuto.
- **Koren** je sama aplikacija (`metadata.component`, `IsRoot = true`).
- **Dubina** (`Depth`) je **najkraća** udaljenost od korena, merena brojem grana: koren 0, **direktna** zavisnost 1, **tranzitivna** 2 ili više.

**Primer iz stvarnog života:** tvoja aplikacija je kuća. Direktne zavisnosti su majstori koje si ti angažovao (dubina 1). Tranzitivne su podizvođači koje su oni doveli (dubina 2), pa njihovi pomoćnici (dubina 3). Da je neko na spisku podizvođača ne znači da je zaista radio u tvojoj kući; to samo kaže da je *mogao*.

### 1.2 Čitanje sekcije `dependencies` (`CycloneDxParser.ReadDependencies`)
```json
"dependencies": [
  { "ref": "demo-shop-api", "dependsOn": ["pkg:npm/express@4.17.1", "pkg:npm/lodash@4.17.20"] },
  { "ref": "pkg:npm/express@4.17.1", "dependsOn": ["pkg:npm/body-parser@1.19.0"] }
]
```
- Grane se prave **isključivo** iz parova `ref` → `dependsOn`. Nikad se ne pretpostavljaju iz redosleda komponenti, PURL-a ili imena.
- **Struktura** se proverava kao i ostatak SBOM-a (pravilo iz Dana 2: neispravna struktura odbija ceo dokument):
  - `dependencies` mora biti niz, a svaka stavka objekat;
  - `ref` je obavezan neprazan string;
  - `dependsOn` je opcioni niz nepraznih stringova (`null` ili izostavljen znači „nema zavisnosti“, tj. list);
  - najviše 1000 znakova po referenci i najviše 100.000 referenci ukupno (`SbomUpload:MaxDependencies`).
- Reference se porede **tačno** (osetljivo na velika i mala slova, bez skraćivanja razmaka), jer je `bom-ref` identifikator.
- Ostala polja (npr. `provides` iz CycloneDX 1.6) se ignorišu.
- Parser **ne proverava** da li reference postoje. To radi `DependencyGraphAnalyzer`, koji nepostojeće reference prijavljuje kao upozorenja.
- Ako sekcija `dependencies` ne postoji, SBOM se prihvata uz upozorenje i `HasDependencyData = false`: dubina i izloženost su nepoznati (*Unknown*). Nijedna veza ni dubina se ne izmišljaju. Ovo je čest slučaj kod alata Syft (npr. SBOM jednog `go.mod` fajla ili liste OS paketa), što je potvrđeno testovima nad stvarnim Syft primerima (Faza 1).
- Pravilo iz Dana 2 ostaje: ako isti `bom-ref` označava dva **različita** paketa, SBOM se odbija. Takve komponente se nikad ne spajaju.

### 1.3 Pravljenje grana (`DependencyGraphAnalyzer.Analyze`, korak 1)
Za svaku stavku i svaku vrednost u `dependsOn`:

| Situacija | Kategorija | Šta radimo |
|---|---|---|
| `ref` ne postoji među komponentama | **nedostajući `ref`** (`MissingRefCount`) | cela stavka se ignoriše (nemamo kome da pripišemo grane) |
| cilj iz `dependsOn` ne postoji | **nedostajući `dependsOn` cilj** (`MissingDependsOnCount`) | ta grana se ignoriše; komponenta se **ne izmišlja** |
| `A → A` | **samoreferenca** (*self-reference*, `SelfReferenceCount`) | ignoriše se; ne broji se kao ciklus |
| ista grana drugi put | **duplikat** (`DuplicateDependencyCount`) | čuva se jednom |
| druga stavka sa istim `ref` | spajanje | `dependsOn` liste se spajaju (duplikati se uklanjaju) |
| sve ostalo | ispravna grana | dodaje se u listu grana i u **listu suseda** |

**Lista suseda** (*adjacency list*) je rečnik „komponenta → lista komponenti od kojih direktno zavisi“. Pomoću nje svaki algoritam za čvor odmah dobija njegove direktne zavisnosti.

### 1.4 BFS: najkraća dubina
**BFS** (*Breadth-First Search*, pretraga u širinu) obilazi graf **sloj po sloj**, pomoću reda (*queue*, „ko prvi dođe, prvi izlazi“):

```
depth[root] = 0; red = [root]
dok red nije prazan:
    trenutni = red.izvadi()
    za svako dete trenutnog:
        ako dete već ima dubinu: preskoči      ← zaštita od ciklusa i duplih obilazaka
        depth[dete] = depth[trenutni] + 1
        roditeljNaNajkracojPutanji[dete] = trenutni
        red.dodaj(dete)
```

**Zašto BFS daje najkraću dubinu?** BFS prvo obiđe sve komponente na udaljenosti 1, zatim sve na udaljenosti 2, i tako dalje. Zato prvi put kada stigne do neke komponente, stigao je **najkraćim** putem. Kasnije putanje do iste komponente su iste dužine ili duže i ignorišu se. Rezultat ne zavisi od toga koja putanja je u fajlu navedena prva (test `MultiplePathsOfDifferentLength_DepthIsTheShortest`).

**Primer (`graph-complex.json`):** `qs` je dostupan putem `app → express → qs` (2) i `app → express → body-parser → qs` (3). BFS mu dodeljuje dubinu **2**.

**Najkraća putanja:** BFS pamti preko kog roditelja je prvi put stigao do komponente. Praćenjem roditelja unazad do korena dobija se jedna najkraća putanja, npr. `graph-demo-app → express → body-parser → debug → ms`. Svih mogućih putanja može biti eksponencijalno mnogo, pa se ne nabrajaju. To će trebati na Danu 5–7, za prikaz putanje do ranjive komponente.

### 1.5 Klasifikacija komponenti (odvojene kategorije)

| Kategorija | Uslov | Primer u `graph-complex.json` |
|---|---|---|
| **Root** | sama aplikacija | `graph-demo-app` |
| **Direct** | dubina = 1 | `express`, `lodash`, `Newtonsoft.Json` |
| **Transitive** | dubina ≥ 2 | `body-parser`, `qs`, `debug`, `ms` |
| **Unreachable** | ima bar jednu granu, ali **nema putanje od korena** (ili koren nije poznat) | `orphan-parent`, `orphan-child` |
| **Isolated** | **nema nijednu granu** | `left-pad`, `requests` |

Ako je komponenta i direktna i tranzitivna (npr. `lodash`: koren → lodash i express → lodash), važi **najkraća** dubina, pa je **Direct**.

**Unreachable i Isolated** imaju `Depth = null`. Na Danu 5 to će značiti *Unknown exposure*. Razlikujemo ih jer znače različite stvari:
- izolovana komponenta verovatno je samo izostavljena iz `dependencies` (nepotpun SBOM);
- nedostupna komponenta ima poznate veze, ali nijedna ne vodi od aplikacije.

Nedostajući `ref` i nedostajući `dependsOn` nisu komponente, već **neispravne reference**, pa se broje posebno.

### 1.6 Ciklusi: iterativni DFS sa tri boje
**Ciklus** je putanja koja se vraća u istu komponentu, npr. `debug → ms → debug`. U npm svetu ovo se stvarno dešava. Zato SBOM sa ciklusom **nije** neispravan i **ne odbija se**.

**DFS** (*Depth-First Search*, pretraga u dubinu) ide „što dublje može“, pa se vraća. Svaka komponenta ima boju:
- **bela**: još nije posećena;
- **siva**: nalazi se na trenutnoj DFS putanji (u obradi);
- **crna**: završena (obiđene su sve njene zavisnosti).

Ako iz trenutne komponente postoji grana ka **sivoj** komponenti, ta grana se vraća u trenutnu putanju, dakle **zatvara ciklus**. Takva grana se zove **povratna grana** (*back edge*). Za svaku povratnu granu beležimo:
- **ciklične grane**, za crveno označavanje u grafu;
- **jedan reprezentativni ciklus**: deo trenutne putanje od te sive komponente do kraja, plus ta grana. Primer: `debug → ms → debug`.

**Šta se NE radi:** ne pokušavamo da nabrojimo **sve** moguće ciklične putanje, jer njihov broj može rasti eksponencijalno. `CycleCount` je broj povratnih grana koje je DFS našao. Svaka od njih zatvara bar jedan ciklus. Čuva se najviše 100 reprezentativnih ciklusa, ali je ukupan broj tačan.

DFS kreće prvo od korena, a zatim od svake još neposećene komponente, pa nalazi i cikluse koji nisu dostupni od korena.

**Zašto iterativno, a ne rekurzivno?** Rekurzivna funkcija za svaki nivo dubine troši prostor na *call stack*-u. Lanac od 50.000 zavisnosti bi izazvao `StackOverflowException`, koji ruši ceo proces. Zato koristimo **eksplicitni stek** (`List` sa putanjom i indeksom sledećeg deteta). Test `VeryLongChain_DoesNotOverflowTheStack` proverava lanac od 50.000 komponenti.

### 1.7 Zašto nema beskonačnih petlji
- **BFS:** komponenta ulazi u red samo jednom (kada prvi put dobije dubinu).
- **DFS:** u sivu komponentu se ne ulazi ponovo (to je ciklus), a crna se preskače.

Svaka komponenta i svaka grana obrađuju se konstantan broj puta, pa je složenost **O(V + E)** (V = broj komponenti, E = broj grana). Test sa 10.000 komponenti i oko 50.000 grana završava se za delić sekunde.

### 1.8 Čuvanje i ponovno učitavanje
- **Pri uvozu** se sve izračuna **u memoriji, pre upisa**. Komponente, grane (`Dependency`), dubine i upozorenja se upisuju u **jednom** `SaveChanges`, a to je jedna transakcija. Ne može ostati delimično sačuvan graf (test `FailureWhileSavingEdges_RollsBackComponentsAndRun`).
- **`AnalysisRun` čuva:**
  - `HasDependencyData`;
  - brojeve `MissingRefCount`, `MissingDependsOnCount`, `SelfReferenceCount` i `DuplicateDependencyCount`;
  - listu `ImportWarnings` (JSON kolona, najviše 50 poruka).

  Ovo se mora čuvati jer nepostojeće reference **nisu komponente**, pa se posle uvoza ne bi mogle ponovo izračunati.
- **Ciklusi, kategorije i najkraće putanje se ne čuvaju**, već se ponovo računaju iz sačuvanih grana pri otvaranju stranice (`ComponentGraphService`). Tako ne postoje dva izvora istine koja se mogu razići. Test `ReloadedDepths_MatchDepthsStoredAtImport` proverava da se ponovo izračunate dubine poklapaju sa sačuvanim.
- **Odvojenost uvoza:** svaki uvoz pravi svoje `Component` redove, a grane povezuju samo komponente istog uvoza. Učitavanje uzima samo grane čiji roditelj pripada traženom uvozu (test `TwoImportsOfSameProject_HaveSeparateComponentsAndEdges`).
- **Bez N+1 upita:** stranica koristi tačno tri upita: uvoz, sve komponente uvoza i sve grane uvoza.
- Uvozi napravljeni **pre Dana 3** nemaju grane i imaju `HasDependencyData = false`. Stranica to jasno kaže („Nema podataka o zavisnostima.“) i ne izmišlja im veze.

### 1.9 Prikaz (stranica Komponente)
- **Raspored:** svaki nivo dubine je jedan horizontalni red (koren gore). Nedostupne komponente su ispod najdubljeg nivoa, a izolovane ispod njih. Pozicije računa naš JS (Cytoscape *preset* layout), pa je raspored predvidiv i lak za objašnjenje.
- **Boje:** koren (tamno plava), direktne (plava), tranzitivne (ljubičasta), nedostupne (narandžasta), izolovane (siva). Ciklične grane su crvene i isprekidane.
- **Filteri** važe i za graf i za tabelu.
- **Veliki grafovi:** graf sa više od 1500 komponenti se ne crta automatski (korisnik može da zatraži crtanje), a tabela radi uvek.

## 1A. Provera ranjivosti preko OSV.dev (Dan 4, implementirano)

**OSV.dev** je besplatna javna baza poznatih ranjivosti otvorenog koda (Google). Za jedan paket i verziju vraća listu zapisa o ranjivostima. Aplikacija koristi `POST https://api.osv.dev/v1/query`.

### 1A.1 Pravljenje upita iz PURL-a (`OsvPackageQueryBuilder`)

OSV traži `ekosistem`, `ime paketa` i `verziju`. **Ime iz SBOM polja `name` nije dovoljno.** Za Maven je `name` samo `jackson-databind`, a OSV traži `com.fasterxml.jackson.core:jackson-databind`. Upit sa pogrešnim imenom vraća **prazan odgovor `{}`**, koji bi izgledao kao „nema ranjivosti“. Ovo je provereno na stvarnom API-ju. Zato se identitet paketa uzima iz PURL-a.

`PackageUrl.TryParse` (format `pkg:tip/namespace/ime@verzija?qualifiers#subpath`):
1. obavezan prefiks `pkg:` (velika/mala slova nisu bitna);
2. odbacuju se `#subpath` i `?qualifiers` (ne identifikuju paket);
3. verzija je posle **poslednjeg** `@`, ali samo ako je taj `@` posle poslednjeg `/` (tako se `pkg:npm/@babel/core` ne čita kao verzija `babel/core`); prazna verzija → neispravno;
4. tip mora počinjati slovom (slova, cifre, `.`, `+`, `-`); ime je poslednji segment, namespace su segmenti između;
5. segmenti se dekoduju (`%40babel` → `@babel`); prazni segmenti su neispravni.

Pravila za ime paketa:

| PURL tip | Ekosistem | Pravilo | Primer |
|---|---|---|---|
| `maven` | Maven | namespace (groupId) **obavezan** → `groupId:artifactId` | `com.fasterxml.jackson.core:jackson-databind` |
| `npm` | npm | bez namespace → ime; namespace mora početi sa `@` → `@scope/ime` | `lodash`, `@babel/core` |
| `golang` | Go | namespace **obavezan** → pun put modula | `github.com/gin-gonic/gin` |
| `composer` | Packagist | namespace (vendor, jedan segment) **obavezan** → `vendor/paket` | `laravel/framework` |
| ostali (`pypi`, `nuget`, `cargo`, `gem`, `hex`, `pub`) | iz `EcosystemResolver` | namespace **nije dozvoljen** → ime | `requests`, `Newtonsoft.Json` |

**Upit se NE šalje** (status „Upit nije moguće formirati“, uz razlog) kada:
- komponenta nema PURL ili je PURL neispravan;
- ekosistem je nepoznat ili ga OSV ne podržava (npr. `pkg:generic`, `pkg:deb`);
- sačuvani ekosistem ne odgovara tipu PURL-a;
- ime se ne može pouzdano odrediti po pravilima iznad;
- verzija u SBOM-u i verzija u PURL-u se razlikuju;
- verzija ne postoji ni u SBOM-u ni u PURL-u.

Verzija je `component.Version`, a ako nje nema, verzija iz PURL-a. Korenska komponenta (sama aplikacija) se ne proverava.

### 1A.2 Tok provere (`VulnerabilityScanService.ScanAsync`)

1. Učitava se uvoz sa komponentama, nalazima i ranjivostima. Uzima se **jedan trenutak** `checkedAt` za celu proveru.
2. Za svaku komponentu (osim korena) pravi se upit. Komponente sa istim ključem `(ekosistem, ime, verzija)` se grupišu, pa se **isti paket i verzija šalju samo jednom**.
3. Upiti idu paralelno, najviše `MaxConcurrency` (4) u isto vreme (`SemaphoreSlim`). Neočekivani izuzetak jednog upita označava samo tu grupu kao neuspešnu, a ostale se nastavljaju. Otkazivanje od strane korisnika prekida sve i ništa se ne čuva.
4. Svi zapisi iz uspešnih i nepotpunih odgovora skupljaju se po OSV ID-ju. Povučeni zapisi (`withdrawn`) se preskaču. Postojeći `Vulnerability` redovi se nalaze po `OsvId` i **osvežavaju**, a novi se dodaju. Ista ranjivost iz više paketa je jedan red.
5. Za svaku komponentu:
   - **neuspeh** → status `Failed` + poruka; postojeći nalazi se ne diraju i **ne** potvrđuju;
   - **uspeh / nepotpuno** → za svaki vraćeni ID: postojeći nalaz dobija `LastConfirmedAt = checkedAt`, a novi `FirstDetectedAt = LastConfirmedAt = checkedAt`. Status je `Incomplete` (ako stranice nisu sve pročitane), `VulnerabilitiesFound` ili `NoKnownVulnerabilities`;
   - u svim slučajevima `VulnerabilityCheckedAt = checkedAt`.
6. `AnalysisRun.VulnerabilityScanCompletedAt = checkedAt`; sve se čuva **jednim** `SaveChanges`. Ako upis ne uspe, ništa se ne menja i korisnik dobija poruku.

### 1A.3 Statusi provere (`VulnerabilityCheckStatus`)

| Status | Prikaz | Značenje |
|---|---|---|
| `NotChecked` | Nije provereno | provera još nije pokrenuta |
| `NoKnownVulnerabilities` | Provereno – nema poznatih ranjivosti | OSV je vratio kompletan, prazan odgovor |
| `VulnerabilitiesFound` | Provereno – pronađene ranjivosti | OSV je vratio kompletan odgovor sa bar jednom aktivnom ranjivošću |
| `Failed` | Provera nije uspela | mreža, timeout, HTTP greška ili neispravan odgovor |
| `NotQueryable` | Upit nije moguće formirati | identitet paketa nije pouzdan, upit nije poslat |
| `Incomplete` | Provera nije kompletna | dostignut limit stranica; nalazi su delimični |

Samo `NoKnownVulnerabilities` znači „nema poznatih ranjivosti“. Ostali problematični statusi to **nikad** ne znače, i to piše u poruci uz komponentu.

### 1A.4 Stranice rezultata i nepotpuna provera

OSV vraća `next_page_token` kada ima još rezultata. `OsvClient` ga šalje nazad kao `page_token` i čita najviše `MaxPages` (10) stranica. Ako i posle toga postoji sledeća stranica, ishod je `Incomplete`. Komponenta tada dobija status „Provera nije kompletna“ i poruku da su nalazi delimični. Pronađeni nalazi se čuvaju, ali se komponenta **ne broji** kao uspešno proverena. Ako bilo koja stranica ne uspe, ceo upit je neuspešan i delimični podaci se ne koriste.

### 1A.5 Greške OSV-a (`OsvClient`)

| Situacija | Ishod | Poruka korisniku |
|---|---|---|
| Mreža/DNS/konekcija (`HttpRequestException`) | `Unavailable` | „OSV.dev servis nije dostupan (mrežna greška).“ |
| Isteklo vreme (`HttpClient.Timeout`, 15 s) | `Timeout` | „OSV.dev nije odgovorio na vreme.“ |
| HTTP status nije 2xx (400, 429, 500…) | `HttpError` + kod | „OSV.dev je vratio HTTP grešku {kod}.“ |
| Nije JSON, pogrešna struktura, zapis bez ID-ja, ID > 100 znakova, odgovor > 10 MB | `InvalidResponse` | „OSV.dev je vratio neispravan ili neočekivan odgovor.“ |

Svaka poruka završava se rečenicom „Ovo NE znači da komponenta nema ranjivosti.“ Retry (ponovni pokušaj) nije implementiran; korisnik može ponoviti proveru dugmetom.

### 1A.6 Mapiranje OSV zapisa (`OsvVulnerabilityMapper`)

| OSV polje | `Vulnerability` | Pravilo |
|---|---|---|
| `id` | `OsvId` | trim; nikad se ne skraćuje |
| `aliases` | `Aliases` | bez praznih i duplikata, najviše 50 (CVE, GHSA, PYSEC…) |
| `summary`, `details` | `Summary`, `Details` | trim; skraćivanje na 1000 / 50.000 znakova uz „…“; nedostaje → `null` |
| `published`, `modified` | `PublishedAt`, `ModifiedAt` | RFC 3339 → UTC; OSV šalje i 9 decimala sekunde, pa se višak preko 7 odseca; neispravno → `null` |
| `severity[]` | `CvssVector` | pravilo izbora ispod |
| — | `CvssScore` | **uvek `null`** (vidi 1A.7) |
| `database_specific.severity` | `SourceSeverity` | samo ako je tekst (npr. `HIGH`, `MODERATE`); inače `null` |
| `references[]` | `References` | samo apsolutni `http/https`, prvo `ADVISORY`, bez duplikata, najviše 20 |
| — | `RetrievedAt` | trenutak provere |

### 1A.7 CVSS: vektor da, broj ne

U OSV šemi, `severity[].score` za tipove `CVSS_V2/V3/V4` je **vektor** (npr. `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`), a ne broj. Provereno na stvarnim odgovorima: brojčani skor se ne pojavljuje. Pravilo projekta glasi: broj se čuva samo ako ga izvor eksplicitno daje. Zato je `CvssScore = null`. Vektor se **ne pretvara** u broj, a ozbiljnost se ne izmišlja.

**Pravilo izbora jednog vektora** (kada ih ima više):
1. koristi se lista `severity` na nivou zapisa; tek ako u njoj nema CVSS-a, koristi se `affected[].severity` paketa koji odgovara upitu (isti ekosistem i ime);
2. prednost ima `CVSS_V3`: među njima prvo verzija 3.1, zatim prvi u listi;
3. ako V3 ne postoji, uzima se prvi `CVSS_V4`, a zatim prvi `CVSS_V2`;
4. tipovi koji nisu CVSS (npr. `Ubuntu`) se ignorišu.

Ako ista ranjivost dolazi iz više paketa, koristi se zapis prvog paketa (OSV zapis je isti).

**Odluka (Faza 4):** osnovni skor se **izračunava** iz vektora po zvaničnoj CVSS formuli (v3.0, v3.1, v2) i označava kao „izračunato iz vektora“. `CvssScore` u bazi i dalje ostaje `null`, jer izvor ne daje broj. Detalji su u poglavlju 2.

### 1A.8 Ponovljena provera i zastareli nalazi

- Ručna verifikacija je na `Finding`-u i **nikad** se ne briše niti menja proverom.
- `Finding.FirstDetectedAt` je prva provera koja je vratila nalaz, a `LastConfirmedAt` poslednja.
- Nalaz je **potvrđen poslednjom proverom** ako je `LastConfirmedAt == Component.VulnerabilityCheckedAt` i status komponente je `VulnerabilitiesFound` ili `Incomplete` (`Finding.WasConfirmedByLatestCheckOf`). Svi ostali nalazi se prikazuju sa oznakom **„ranije pronađeno“**.
- Primer: prva provera vrati A i B; korisnik verifikuje A; druga provera vrati samo A. Rezultat: A je potvrđen, verifikacija je sačuvana; B ostaje u bazi sa starijim `LastConfirmedAt` i oznakom „ranije pronađeno“.
- Ako ponovljena provera **ne uspe**, stari nalazi ostaju, ali nisu potvrđeni (i oni dobijaju oznaku „ranije pronađeno“). Njihovi datumi se ne menjaju.
- Ako OSV **ponovo vrati** ranije pronađen nalaz, koristi se isti `Finding` red: `FirstDetectedAt` ostaje, `LastConfirmedAt` dobija novo vreme, a verifikacija ostaje kakva je bila.
- Ako OSV više ne vrati **nijednu** ranjivost, status je „Provereno – nema poznatih ranjivosti“, a stari nalazi ostaju vidljivi sa oznakom „ranije pronađeno“.
- Kod **nepotpune** provere potvrđuju se samo nalazi sa pročitanih stranica; ostali dobijaju oznaku „ranije pronađeno“ (možda postoje na nepročitanim stranicama).
- Povučen (`withdrawn`) zapis se ne pretvara u nov nalaz. Postojeći nalaz za taj zapis ostaje kao „ranije pronađeno“, a sačuvana kopija OSV zapisa se ne osvežava.

### 1A.9 OSV zapis ≠ jedinstveni bezbednosni problem

**OSV zapis** je jedan zapis u bazi OSV.dev, sa jednim ID-jem (`GHSA-…`, `PYSEC-…`, `GO-…`). **Bezbednosni problem** je stvarna mana u softveru, najčešće sa jednim CVE brojem. Različite baze (GitHub Advisory, PyPI Advisory) mogu opisati isti problem, pa OSV za isti CVE ponekad vrati dva zapisa, a svaki navodi CVE kao alijas.

- **Šta aplikacija radi:** svaki OSV ID je jedan red u `Vulnerabilities` i jedan nalaz po komponenti. Zapisi se **ne spajaju** po alijasu, jer bi spajanje menjalo izvorne podatke: dva zapisa mogu imati različit opis, CVSS vektor, ozbiljnost i opseg pogođenih verzija.
- **Brojanje:** kartica „OSV zapisi“ na kontrolnoj tabli i „različitih OSV zapisa“ na stranici Detalji uvoza broje **OSV ID-jeve**, a ne jedinstvene probleme. U lokalnoj bazi (audit 2026-12-06) 83 OSV zapisa pokrivaju 79 različitih CVE-ova: 4 CVE-a paketa `requests` imaju po dva zapisa (`GHSA-…` i `PYSEC-…`).
- **Predlog za Dan 6** (stranica Ranjivosti; ne radi se sada):
  - grupisati prikaz po CVE alijasu („1 problem, 2 OSV zapisa“), uz zadržavanje svakog zapisa;
  - zapis bez CVE alijasa je sam svoja grupa;
  - prikazati oba broja: „OSV zapisi“ i „jedinstveni problemi (po CVE)“;
  - za skor rizika (Dan 5) odlučiti kako se tretiraju zapisi istog problema, da se rizik ne bi brojao dvaput.

### 1A.10 Poznata ograničenja (Dan 4)

- Koristi se `/v1/query` po paketu, a ne `/v1/querybatch`. Batch bi bio brži, ali vraća samo ID-jeve, pa bi trebalo još jedan upit po ranjivosti.
- Nema automatskog ponovnog pokušaja (retry) posle greške.
- `Finding.FixedVersion` se od Faze 4A popunjava iz `affected[].ranges` (vidi poglavlje 6).
- OSV ponekad ima dva zapisa za isti problem (npr. `GHSA-…` i `PYSEC-…` sa istim CVE alijasom). Oba se čuvaju i prikazuju, jer su to dva izvorna zapisa; spajanje po alijasu namerno nije urađeno (vidi 1A.9).
- Nalazi se ne brišu automatski (namerno, zbog ručne verifikacije).
- **Sistemski (OS) paketi nisu podržani** (dokumentovano u Fazi 1, nije implementirano). Syft za kontejnersku sliku ili Linux sistem daje pakete sa PURL tipovima `deb`, `rpm`, `apk` i `alpm`. `EcosystemResolver` za njih nema mapiranje, pa je ekosistem `null`. Provera daje status „Upit nije moguće formirati“ sa razlogom „Ekosistem PURL tipa … nije poznat ili ga OSV ne podržava“. To **ne znači** da paket nema ranjivosti. OSV za ove pakete traži ekosistem sa verzijom distribucije (npr. `Debian:12`, `Alpine:v3.16`), koja se nalazi u PURL kvalifikatoru `distro`. Zato podrška nije izmena od jedne linije: potrebno je pouzdano mapiranje distribucija i testovi. O tome se odlučuje u nekoj od kasnijih faza.

## 2. CVSS osnovni skor iz vektora (Faza 4, implementirano)

**Klasa:** `Services/Risk/CvssCalculator.cs` (statička, bez stanja, bez pristupa mreži ili bazi).

**Zašto:** OSV daje samo CVSS **vektor** (vidi 1A.7). Vektor u potpunosti određuje osnovni (*base*) skor, pa izračunavanje po zvaničnoj formuli nije pogađanje. Rezultat se u interfejsu uvek označava kao **„izračunato iz vektora“**, a pun vektor se vidi u opisu (*tooltip*) pored skora. Izračunati broj se **ne upisuje** u `Vulnerability.CvssScore`. Izvorni OSV podaci ostaju netaknuti, a skor se računa pri svakom prikazu.

**Podržane verzije:**

| Vektor | Ishod |
|---|---|
| `CVSS:3.1/...` | izračunat skor, formula iz CVSS v3.1 specifikacije (FIRST) |
| `CVSS:3.0/...` | izračunat skor, formula iz CVSS v3.0 specifikacije |
| bez prefiksa, sa `Au:` (npr. `AV:N/AC:L/Au:N/C:P/I:P/A:P`, može i u zagradama) | izračunat skor, CVSS v2 formula |
| `CVSS:4.0/...` | **nepoznat**: v4 nema jednostavnu formulu (koristi tabele „makro-vektora“), pa se ne računa |
| neispravan, nepotpun ili nepoznat vektor | **nepoznat**, uz razlog |

**Provera ispravnosti vektora:** svaka osnovna metrika mora postojati tačno jednom i imati dozvoljenu vrednost. Prazan deo (npr. `/` na kraju), nepoznata metrika i ponovljena metrika daju nepoznat skor. Vremenske i okruženjske metrike (`E`, `RL`, `RC`, `CR`, `MAV`…) su dozvoljene, ali se **ignorišu**, jer opisuju konkretno okruženje koje aplikacija ne poznaje.

### 2.1 CVSS v3.x formula (ukratko)

```
ISS = 1 − (1 − C) × (1 − I) × (1 − A)
Impact:  S:U → 6.42 × ISS
         S:C → 7.52 × (ISS − 0.029) − 3.25 × (ISS − 0.02)^15
Exploitability = 8.22 × AV × AC × PR × UI
Impact ≤ 0 → skor 0.0
S:U → Roundup(min(Impact + Exploitability, 10))
S:C → Roundup(min(1.08 × (Impact + Exploitability), 10))
```

Težine: AV N/A/L/P = 0.85/0.62/0.55/0.2; AC L/H = 0.77/0.44; PR N/L/H = 0.85/0.62/0.27 (uz S:C: L = 0.68, H = 0.50); UI N/R = 0.85/0.62; C/I/A H/L/N = 0.56/0.22/0.

**Roundup se razlikuje po verziji:**
- v3.0: `ceil(x × 10) / 10`;
- v3.1: računa se preko celih brojeva (Dodatak A specifikacije), da šum u pokretnom zarezu ne pretvori 4.0 u 4.1. Primer: `4.000000000000001` daje 4.0 u v3.1, a 4.1 u v3.0. Test to proverava.

### 2.2 CVSS v2 formula

```
Impact = 10.41 × (1 − (1 − C) × (1 − I) × (1 − A))
Exploitability = 20 × AV × AC × Au
f = 0 ako je Impact = 0, inače 1.176
Base = round_to_1_decimal(((0.6 × Impact) + (0.4 × Exploitability) − 1.5) × f)
```

Težine: AV L/A/N = 0.395/0.646/1.0; AC H/M/L = 0.35/0.61/0.71; Au M/S/N = 0.45/0.56/0.704; C/I/A N/P/C = 0/0.275/0.660.

### 2.3 Kako je provereno

- `Risk/CvssCalculatorTests.cs` poredi rezultat sa **objavljenim** skorovima poznatih vektora. Primeri: 9.8 (najčešći kritičan vektor), 10.0 (Log4Shell), 7.2 (lodash CVE-2021-23337), 7.5 (Heartbleed, v3.0), 5.0 i 9.3 (Heartbleed i Log4Shell, v2). Svaki rezultat se poklopio.
- U browseru (privremena baza, stvarni OSV odgovori) proverene su i vrednosti iz stvarnih vektora: `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` daje 8.1, a `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L` daje 6.5. Obe vrednosti su objavljene NVD vrednosti.

## 3. Procena izloženosti (Faza 4, implementirano)

**Klasa:** `Services/Risk/RiskScoringService.cs`, metoda `EstimateExposure`.

Ovo je **heuristika**: procena zasnovana na grafu zavisnosti, a **ne** dokaz da se ranjivi kod izvršava. Zato se koristi oznaka **„Procenjena izloženost“**, a nikad „dostupno“ ili „potvrđeno“.

| Situacija | Izloženost | Faktor (podrazumevano) |
|---|---|---|
| Direktna zavisnost (dubina 1) | Procenjena | `DirectFactor` = 1.00 |
| Tranzitivna, dubina 2 | Procenjena | `Depth2Factor` = 0.85 |
| Tranzitivna, dubina 3 ili više | Procenjena | `Depth3PlusFactor` = 0.70 |
| Dubina nepoznata (graf ne povezuje komponentu sa korenom) | **Nepoznata** | nema |
| SBOM nema sekciju `dependencies` (`HasDependencyData = false`) | **Nepoznata** | nema (čak i ako postoji neka dubina) |
| Ranjivost na samoj korenskoj komponenti (aplikaciji) | **Nepoznata** | nema (koren nije zavisnost) |

Dubina je **najkraća** deklarisana udaljenost od korena (BFS, poglavlje 1.4). Ako do paketa vode putanje dužine 1 i 3, koristi se 1 (najveća izloženost), što je opreznija procena.

Oznaka **„Ručno verifikovano“** dolazi u Fazi 4A (ručna verifikacija nalaza).

## 4. Ocena rizika (Faza 4, implementirano)

```
RiskScore = CVSS (izračunat iz vektora) × ExposureFactor
```

- **Zaokruživanje:** na jednu decimalu, polovina naviše. Računa se u `decimal` tipu, jer je u `double` tipu 7.5 × 0.7 = 5.2499999…, što bi dalo 5.2 umesto 5.3. Zahvaljujući zaokruživanju svaki rezultat pada u tačno jednu kategoriju.
- **Nema CVSS-a** (nema vektora, v4 ili neispravan vektor): `RiskScore` ne postoji. Prikazuje se „Rizik: nije izračunat (CVSS skor nije dostupan)“. Izloženost se i dalje prikazuje.
- **Nepoznata izloženost:** `RiskScore` ne postoji. Prikazuje se „Rizik: nije izračunat (izloženost je nepoznata)“. CVSS se i dalje prikazuje.
- **Kategorije:** Kritičan (Critical) 9.0–10.0, Visok (High) 7.0–8.9, Srednji (Medium) 4.0–6.9, Nizak (Low) 0.1–3.9. Skor 0.0 (vektor bez ikakvog uticaja) dobija oznaku „Bez rizika (0.0)“.

**Primer** (lodash ranjivost sa CVSS 9.8):

| Dubina | Računanje | Rizik | Kategorija |
|---|---|---|---|
| 1 | 9.8 × 1.00 | 9.8 | Kritičan |
| 2 | 9.8 × 0.85 = 8.33 | 8.3 | Visok |
| 3+ | 9.8 × 0.70 = 6.86 | 6.9 | Srednji |
| nepoznata | — | nije izračunat | — |

**Podešavanje** (`appsettings.json`, sekcija `RiskScoring`):

```json
"RiskScoring": { "DirectFactor": 1.00, "Depth2Factor": 0.85, "Depth3PlusFactor": 0.70 }
```

Svaki faktor mora biti veći od 0 i najviše 1. Sa neispravnom vrednošću aplikacija **odbija da se pokrene** (`ValidateOnStart`), umesto da tiho računa pogrešne skorove. Pošto se skor računa pri prikazu, nova vrednost važi odmah posle restarta, bez ponovne OSV provere.

**Zašto se skor ne čuva u bazi:** polja `Finding.ExposureFactor` i `Finding.RiskScore` postoje od Dana 1, ali se namerno ne popunjavaju. Sačuvan skor bi zastareo posle promene faktora, a računanje je trivijalno brzo. Zato nije bila potrebna nova migracija.

**Ograničenja (Faza 4):**
- Skor se prikazuje po **nalazu** (OSV zapis × komponenta), na stranici Detalji uvoza, samo za komponente sa prikazane stranice tabele.
- Dva OSV zapisa za isti CVE (vidi 1A.9) dobijaju svaki svoj skor. Na stranici Ranjivosti (Faza 4A) prikazani su u istoj grupi, a grupa se rangira po **najvećem** riziku svojih nalaza, pa se rizik ne broji dvaput.
- `SourceSeverity` (npr. `HIGH` iz GitHub baze) se prikazuje odvojeno i **ne učestvuje** u formuli.

## 5. Grupisanje OSV zapisa po CVE-u (Faza 4A, implementirano)

**Klasa:** `Services/Vulnerabilities/VulnerabilityGrouping.cs` (statička, bez I/O).

**Problem:** OSV ponekad vraća dva zapisa za isti problem, na primer `GHSA-j8r2-6x86-q33q` i `PYSEC-2023-74`, oba sa aliasom CVE-2023-32681 (vidi 1A.9). Na listi bi to izgledalo kao dve ranjivosti.

**Pravilo:**
1. **CVE skup zapisa** čine svi identifikatori oblika `CVE-GGGG-NNNN…` iz OSV ID-ja i alijasa. Pre poređenja se pretvaraju u velika slova i uklanjaju se duplikati.
2. Dva zapisa su u istoj grupi **samo ako su im CVE skupovi potpuno jednaki**.
3. Zapis bez CVE-a je sam svoja grupa (ključ je njegov OSV ID).
4. **Nema lančanja.** Skupovi {CVE-1}, {CVE-1, CVE-2} i {CVE-2} daju tri grupe. Zapis koji pominje dva CVE-a ne može da spoji nepovezane zapise.
5. **Naziv, opis i ime paketa se nikad ne porede.** Primer: dva lodash zapisa sa istim opisom „Prototype pollution“, ali različitim CVE-om, ostaju odvojeni (test `SimilarSummaryButDifferentCve_IsNotGrouped`).

**Šta grupa jeste, a šta nije:** grupa samo prikazuje zapise jedan pored drugog. Zapisi se **ne spajaju**: svaki zadržava svoj ID, opis, CVSS vektor, ozbiljnost izvora, reference i vreme preuzimanja. Ručna verifikacija je i dalje **po nalazu** (komponenta × OSV zapis), pa se dva zapisa istog CVE-a na istoj komponenti verifikuju posebno.

**Provereno na stvarnim podacima:** u privremenoj bazi 23 OSV zapisa čine 19 grupa. Četiri CVE-a paketa `requests` imaju po dva zapisa (GHSA i PYSEC), a svi ostali po jedan.

## 6. Verzije sa ispravkom (Faza 4A, implementirano)

**Metoda:** `OsvVulnerabilityMapper.ReadFixedVersions`. Poziva je `VulnerabilityScanService` pri svakoj uspešnoj proveri i rezultat upisuje u `Finding.FixedVersion`.

- Čitaju se samo događaji `fixed` iz `affected[].ranges[].events[]`, i to samo za stavku `affected` sa **istim ekosistemom i imenom** kao upit.
- Opsezi tipa `GIT` se preskaču, jer je njihova vrednost `fixed` commit hash, a ne verzija paketa.
- Više vrednosti (npr. `3.10.2, 4.17.21` za različite grane) se čuva redom iz OSV-a, bez duplikata. Aplikacija **ne bira** koja važi za verziju iz SBOM-a, jer bi za to trebalo poređenje verzija posebno za svaki ekosistem. Interfejs to jasno kaže.
- Ako tekst prelazi 100 znakova, čuva se koliko celih vrednosti stane, uz oznaku `, …`.
- Ako OSV ne navodi ispravku, vrednost je `null` i piše „OSV podaci ne navode verziju sa ispravkom“. Verzija se **nikad ne izmišlja**.
- Nalazi sačuvani pre Faze 4A dobijaju vrednost tek posle ponovljene OSV provere.

## 7. Stranica Ranjivosti: filteri i sortiranje (Faza 4A)

**Servis:** `Services/Vulnerabilities/VulnerabilityReportService.cs` (samo čitanje, `AsNoTracking`).

1. Učitavaju se svi nalazi izabranog uvoza, zajedno sa komponentom i OSV zapisom.
2. Za svaki nalaz `IRiskScoringService` računa CVSS, izloženost i rizik (Faza 4).
3. Nalazi se grupišu po pravilu iz poglavlja 5.
4. **Filteri rade nad nalazima:** grupa ostaje ako joj odgovara bar jedan nalaz i prikazuju se samo odgovarajući nalazi.
   - Rizik: Kritičan / Visok / Srednji / Nizak / Nije izračunat.
   - Verifikacija: Neverifikovano / Potvrđeno / Odbačeno.
   - Izloženost: Procenjena / Nepoznata.
   - OSV provera: potvrđeni poslednjom proverom / ranije pronađeni.
   - Pretraga: OSV ID, alias (CVE), opis ili ime komponente. Ako tekst odgovara zapisu, ostaje cela grupa.
5. **Sortiranje** (podrazumevano po riziku): najveći `RiskScore` grupe prvi, zatim CVSS, zatim ID. Grupe **bez** skora rizika idu posle svih grupa sa skorom, ali se nikad ne sakrivaju. Moguće je sortirati i po CVSS-u ili po identifikatoru.
6. Prikazuje se 25 grupa po stranici (`PageInfo`). Filteri ostaju u adresi pri prelasku na drugu stranicu.

Neispravne vrednosti filtera u adresi (npr. `risk=Nonsense`) se ignorišu, pa nema stranice sa greškom.

## 8. Ručna verifikacija (Faza 4A)

**Servis:** `Services/Vulnerabilities/FindingVerificationService.cs`.

| Status | Oznaka u interfejsu | Obrazloženje |
|---|---|---|
| `Unverified` | Neverifikovano | nije obavezno |
| `Verified` | Ručno verifikovano – potvrđeno | **obavezno** |
| `Rejected` | Ručno odbačeno | **obavezno** |

- Upisuju se **samo** `VerificationStatus`, `VerificationNote` (do 2000 znakova, bez razmaka na krajevima) i `VerifiedAt` (UTC). OSV zapis se ne učitava za izmenu, pa ga verifikacija ne može promeniti (test `Verify_SavesStatusNoteAndDate_AndDoesNotChangeOsvData`).
- `VerifiedAt` je vreme poslednje ručne odluke, i pri vraćanju na „Neverifikovano“. Tako se razlikuje „nikad pregledano“ (`null`) od „pregledano pa vraćeno“.
- OSV provera ne dira ova polja, a nalazi se ne brišu kada ih nova provera ne vrati (1A.8). Verifikacija zato preživljava ponovno skeniranje (test `FixedVersion_IsTakenFromOsvRanges_AndManualVerificationSurvivesRescan`).
- Ručni status **ne menja** CVSS, izloženost ni skor rizika. Ti podaci su automatski i prikazuju se u odvojenom delu stranice („Automatski podaci“ i „Ručna verifikacija“).

## 9. Stranica Graf zavisnosti: boja čvora i veliki grafovi (Faza 5)

**Fajlovi:** `Controllers/GraphController.cs`, `VulnerabilityReportService.GetComponentSummariesAsync` i `DetermineState`, `wwwroot/js/graph-common.js`, `wwwroot/js/dependency-graph.js`.

Stranica ne pravi novi graf. Čvorove, grane, dubinu i putanje daje postojeći `ComponentGraphService` (odeljak 1), a rizik postojeći `RiskScoringService` (odeljak 4) preko `VulnerabilityReportService`. `/Graph/Data?runId=…` vraća oba dela u jednom JSON odgovoru.

### 9.1 Pravilo boje čvora (`DetermineState`)

Pravila se primenjuju redom; prvo koje važi određuje stanje.

| # | Uslov | Stanje | Izgled |
|---|---|---|---|
| 1 | korenska komponenta | `root` | tamni zaobljeni pravougaonik |
| 2 | postoji nalaz koji **nije ručno odbačen** i bar jedan ima skor rizika | kategorija **najvećeg rizika**: `critical` / `high` / `medium` / `low` | crvena / narandžasta / oker / plava, veći krug |
| 3 | postoje neodbačeni nalazi, ali nijedan nema skor rizika (nema CVSS-a, CVSS v4 ili nepoznata izloženost) | `noScore` | ljubičasta, veći krug |
| 4 | svi nalazi su ručno odbačeni | `rejectedOnly` | beo krug sa isprekidanim sivim okvirom |
| 5 | nema nalaza, a poslednja OSV provera je uspela bez rezultata | `noKnown` | zelena |
| 6 | sve ostalo (nije provereno, neuspešno, upit nije moguć, nepotpuno) | `unknown` | siv **romb** |

- Odlučuje **rizik** (CVSS × faktor izloženosti), a ne sam CVSS. Primer: CVSS 9.8 na dubini 3 daje 6.9 (Srednji), a CVSS 7.5 kao direktna zavisnost daje 7.5 (Visok), pa je čvor sa oba nalaza „Visok“.
- Nalazi iz ranije provere („ranije pronađeno“) se računaju, jer se nikad ne brišu automatski (1A.8).
- Ručno **potvrđen** nalaz se računa isto kao neverifikovan. Ručno **odbačen** nalaz ne boji čvor, ali ostaje u listi nalaza u panelu detalja.
- **Nepoznato nikad nije zeleno:** zeleno je samo stanje 5. Komponenta bez nalaza čija provera nije uspela je siva.
- Stanje nije samo boja: `unknown` ima drugi oblik, a `rejectedOnly` isprekidan okvir, pa se razlikuju i bez razlikovanja boja. Boje su tokeni u `site.css` (`--risk-*`, `--vuln-*`); testovi proveravaju kontrast od najmanje 3 : 1 i da su sve boje različite.

### 9.2 Filteri

- **Status ranjivosti:** potvrdna polja koja su ujedno i legenda (jedno polje po stanju).
- **Položaj:** direktne (dubina 1), tranzitivne (dubina 2+) ili nepoznata dubina (nedostupne i izolovane).
- **Samo ranjive komponente i njihove putanje od korena:** prikazuju se čvorovi u stanjima 2–3 i, za svaki, **jedna** najkraća putanja do korena. Putanja se pravi hodom naviše: od čvora dubine *d* ide se na bilo kog roditelja dubine *d − 1*, sve do korena. Čvorovi na putanji ostaju vidljivi i kada njihovo stanje nije izabrano, da putanja ne bi bila prekinuta.
- Koren se uvek prikazuje.

### 9.3 Pretraga i detalji

- Pretraga poredi naziv, `naziv@verzija` i PURL bez obzira na velika i mala slova; prikazuje najviše 20 rezultata. Rezultat se može izabrati i kada je čvor sakriven filterom; tada panel to jasno kaže.
- Panel prikazuje naziv, verziju, ekosistem, PURL, položaj, dubinu, roditelje i zavisnosti (najviše 30 imena, pa „i još N“), najkraću putanju, ciklus, status OSV provere i povezane ranjivosti (OSV ID, CVE, CVSS, rizik ili „rizik nije izračunat“, izloženost, verifikacija, oznaka „ranije pronađeno“) sa linkom na Detalje ranjivosti.
- **Nepoznata dubina** se ispisuje sa razlogom: „SBOM nema podatke o zavisnostima“ ili „graf ne sadrži deklarisanu putanju od korenske komponente“. Komponenta bez nalaza i bez uspešne provere dobija tekst „To ne znači da komponenta nema ranjivosti.“
- Sav tekst iz SBOM-a i OSV-a upisuje se preko `textContent`, nikad kao HTML.

### 9.4 Veliki grafovi

- Pozicije se računaju **jednom** za sve čvorove (`graph-common.js`, isto pravilo kao na stranici Komponente), pa čvor ne menja mesto kada se filteri promene.
- Cytoscape dobija **samo** čvorove koji prolaze filtere i grane između njih. Pri promeni filtera stari elementi se uklanjaju i novi dodaju u jednom `cy.batch` koraku.
- Ako filterima odgovara više od **1500** čvorova, graf se ne crta automatski; prikazuje se poruka i dugme „ipak nacrtajte graf“.
- Za graf sa više od 1500 komponenti filter „Samo ranjive komponente…“ je uključen od početka. Ako nijedna komponenta nije ranjiva (ili OSV provera nije pokrenuta), poruka kaže kako da se vidi ceo graf.
- Mereno u Fazi 5 na sintetičkom SBOM-u (2001 čvor): crtanje svih čvorova na zahtev traje oko 1,2 s.

## 10. Preporuke (Faza 5A)

**Servis:** `Services/Recommendations/RecommendationService.cs` (`Build` je statička i testira se bez baze).

Preporuke se prave **po pogođenoj komponenti** jednog uvoza, iz podataka koji već postoje:
- nalazi, OSV zapisi, verzije sa ispravkom i skor rizika dolaze iz `IVulnerabilityReportService.GetFindingRowsAsync` (isti redovi kao na stranici Ranjivosti);
- dubina, najkraća putanja i broj roditelja dolaze iz `IComponentGraphService`.

Ništa se ne upisuje u bazu.

### 10.1 Koji nalazi ulaze u preporuku

- **Ručno odbačeni nalazi ne ulaze**; samo se prebrojavaju. Komponenta kojoj su svi nalazi odbačeni nema preporuku, a stranica kaže koliko je takvih.
- Ručno potvrđeni i neverifikovani nalazi ulaze.
- Nalazi iz ranije provere („ranije pronađeno“) ulaze, jer se nikad ne brišu automatski (1A.8).

### 10.2 Pravila

| # | Uslov | Preporuka | Izvor |
|---|---|---|---|
| 1 | bar jedan aktivni nalaz ima `FixedVersion` iz OSV-a | Ažurirajte paket na verziju sa ispravkom koju navodi OSV | **OSV podatak** |
| 1a | nijedan aktivni nalaz nema `FixedVersion` | Pratite izvorni OSV zapis; razmotrite zamenu ili ublažavanje | heuristika |
| 2 | dubina ≥ 2 i poznata putanja | Ispitajte direktnu zavisnost na najkraćoj putanji (`putanja[1]`) | heuristika |
| 3 | dubina nepoznata | Pregledajte kako je paket uključen u projekat (razlog: nema putanje od korena ili SBOM nema `dependencies`) | heuristika |
| 4 | neki aktivni nalaz nema skor rizika | Ručno procenite nalaze bez skora | heuristika |
| 5 | neverifikovan nalaz kritičnog ili visokog rizika | Ručno verifikujte (graf nije dokaz izvršavanja koda) | heuristika |
| 6 | nalaz koji poslednja OSV provera nije vratila | Proverite da li je OSV zapis izmenjen ili povučen | heuristika |

**Pravilo 1, šta tačno piše:**
- verzije se prikazuju uz svaki nalaz tačno onako kako ih navodi OSV;
- ako ispravku ima samo deo nalaza, piše „za *k* od *n* nalaza“ i da ažuriranje možda ne rešava sve;
- ako OSV navodi više verzija (za različite grane razvoja), aplikacija ne bira jednu, nego to naglašava;
- uvek piše da aplikacija ne tvrdi da je novija verzija bez drugih ranjivosti, i da posle ažuriranja treba ponovo uvesti SBOM i pokrenuti proveru.

**Zašto se ne računa „najmanja bezbedna verzija“:** to bi zahtevalo poređenje verzija za svaki ekosistem (npm, PyPI, Maven, NuGet imaju različita pravila) i spajanje opsega više zapisa. Greška u tome bi dala izmišljenu „bezbednu“ verziju, što pravila projekta zabranjuju.

### 10.3 Prioritet

Komponente se ređaju ovim redom:
1. po najvećem skoru rizika aktivnih nalaza (komponente bez skora idu na kraj, ali se ne sakrivaju);
2. zatim po najvećem CVSS-u;
3. zatim po broju nalaza;
4. zatim po imenu.

Prioritet je *procena* (CVSS × faktor izloženosti), a ne dokaz da se ranjivi kod izvršava.

### 10.4 Upozorenje o nepotpunoj listi

Ako neke komponente uvoza imaju status „Provera nije uspela“, „Provera nije kompletna“ ili „Nije provereno“, stranica kaže da lista može biti nepotpuna i navodi broj takvih komponenti. Odsustvo preporuke tada ne znači odsustvo ranjivosti.

## 11. Istorija analiza: status OSV provere uvoza (Faza 5A)

**Servis:** `Services/History/AnalysisHistoryService.cs`.

Stanje provere celog uvoza (`ScanState`) **ne čuva se u bazi**. Izvodi se iz postojećih podataka: vremena završetka provere (`AnalysisRun.VulnerabilityScanCompletedAt`) i broja komponenti (bez korena) po statusu provere.

Pravila se primenjuju redom:

| # | Uslov | Stanje |
|---|---|---|
| 1 | provera nikad nije završena i sve komponente su „Nije provereno“ | Samo uvoz – OSV provera nije pokrenuta |
| 1a | provera nije završena, a neke komponente imaju rezultat (prekinuta provera) | OSV provera nepotpuna |
| 2 | ima neuspelih komponenti, nijedna nije dobila odgovor i nijedna nije nepotpuna | OSV provera nije uspela |
| 3 | ima neuspelih, nepotpunih ili neproverenih komponenti | OSV provera nepotpuna |
| 4 | nijedna komponenta nije imala upit (npr. samo OS paketi), a nijedna nije pala | OSV provera – nijedna komponenta nema upit |
| 5 | sve ostalo | OSV provera završena (broj komponenti „bez upita“ se prikazuje posebno) |

**Stariji uvozi:**
- Uvozi pre Dana 3 imaju `HasDependencyData = false`, pa se broj zavisnosti prikazuje kao „nepoznato“, a ne 0.
- Uvozi pre Dana 4 nemaju vreme provere i sve komponente su „Nije provereno“, pa su „Samo uvoz“.
- Kada provera nije uspela, broj OSV zapisa je „nepoznato“, a ne 0. Kod nepotpune provere broj je označen sa „(možda nepotpuno)“.

**Brojevi po uvozu:**
- komponente bez korena;
- zavisnosti (grane);
- OSV zapisi (različiti OSV ID-jevi među nalazima, a ne broj CVE-a);
- nalazi.

Računaju se sa tri grupisana upita za sve uvoze na stranici (25 po stranici), a ne posebnim upitom za svaki uvoz.

## 12. Kontrolna tabla: raspodela nalaza (vizuelni redizajn)

**Kod:** `Models/RiskOverview.cs` (čista funkcija `RiskOverview.From`, bez pristupa bazi), poziva je `HomeController`.

Kontrolna tabla ne uvodi nova pravila. Samo **prebrojava** nalaze koje već računaju postojeći servisi.

1. **Koji uvoz se prikazuje:** najnoviji uvoz čije je stanje OSV provere „završena“ ili „nepotpuna“ (Algoritmi, 11). Uvozi bez provere i uvozi sa potpuno neuspelom proverom se preskaču, jer bi prazna raspodela tada lažno izgledala kao „nema ranjivosti“. Traži se među 25 najnovijih uvoza (prva stranica istorije).
2. **Koji nalazi ulaze:** svi nalazi tog uvoza osim ručno odbačenih (isto pravilo kao boja čvora u grafu, Algoritmi, 9). Odbačeni se prikazuju kao poseban broj.
3. **Dve raspodele, namerno odvojene:**
   - *Ozbiljnost prema CVSS-u* = kategorija osnovnog CVSS skora (OSV podatak);
   - *Procenjeni rizik* = kategorija skora `CVSS × faktor izloženosti` (Faza 4).
   Ista ranjivost može biti „Kritična“ po CVSS-u, a „Srednja“ po proceni (npr. 9.8 × 0.70 = 6.9 na dubini 3).
4. **Bez skora:** ako OSV nema CVSS vektor, nalaz je „Bez CVSS-a“. Ako je dubina nepoznata, rizik je „Nije izračunat“. Broj se nikad ne izmišlja.
5. **Matrica dubina × ozbiljnost:** redovi su direktne (dubina 1), dubina 2, dubina 3+ i nepoznata dubina, a kolone su CVSS kategorije. Matrica se ne prikazuje ako nijedan nalaz nema poznatu dubinu (npr. SBOM bez `dependencies`).

U redizajnu su ove raspodele bile HTML trake; od Faze 6 ih prikazuju grafikoni (odeljak 14). Pravila brojanja su ista.

**Primer iz stvarnog života:** kao tabla u ambulanti koja broji pacijente po težini dijagnoze (CVSS) i po hitnosti prijema (procena). Tabla ne postavlja dijagnozu, samo prebrojava ono što su lekari već upisali.

## 13. Graf zavisnosti: istaknuta putanja (vizuelni redizajn)

**Kod:** `tracePath` u `wwwroot/js/dependency-graph.js`.

Kada korisnik izabere komponentu, graf teal bojom ističe **jednu najkraću deklarisanu putanju** od korena do nje. Putanja se ne računa novim algoritmom. Od izabranog čvora ide se naviše kroz roditelja koji je tačno jedan nivo bliže korenu (isto kao postojeća funkcija `pathToRoot` za fokus režim). Ako više roditelja ispunjava uslov, bira se onaj koji je naveden u putanji sa servera (`shortestPath`, BFS iz Dana 3). Zato su istaknuta putanja i putanja u panelu detalja iste. Ovo je samo prikaz: ne dokazuje da se ranjivi kod izvršava.

## 14. Grafikoni na kontrolnoj tabli (Faza 6)

**Kod:** `Models/RiskOverview.cs` (brojanje), `Views/Home/Index.cshtml` (priprema JSON-a i tabela), `wwwroot/js/dashboard-charts.js` (samo crtanje, Chart.js).

**Osnovno pravilo:** server broji, JavaScript crta. U JS-u nema računanja rizika ni brojanja nalaza. Svi grafikoni koriste isti uvoz i iste aktivne nalaze kao odeljak 12 (bez ručno odbačenih).

| Grafikon | Šta broji | Boja |
|---|---|---|
| A. Procenjeni rizik | nalaze po kategoriji procenjenog rizika | boja kategorije; „Nije izračunat“ šuplja siva |
| C. Nalazi po dubini | nalaze po grupi dubine (1, 2, 3+, nepoznata), podeljene po CVSS ozbiljnosti | boja CVSS kategorije |
| B. Komponente sa najviše ranjivosti | po komponenti: različite ranjivosti (CVE grupe) | najviši procenjeni rizik komponente |

**Zašto je grafikon C obojen CVSS-om, a ne rizikom?** Rizik već zavisi od dubine (faktor izloženosti). Grafikon „rizik po dubini“ bi samo ponovio formulu. CVSS po dubini pokazuje nešto novo: gde u grafu su ozbiljni problemi.

**Komponente sa najviše ranjivosti (`RiskOverview.TopComponentsOf`):**
1. Aktivni nalazi se grupišu po komponenti.
2. *Broj ranjivosti* = broj različitih ključeva `VulnerabilityGrouping.GroupKey` (odeljak 5). Dva OSV zapisa istog CVE-a (npr. `GHSA-…` i `PYSEC-…`) broje se **jednom**.
3. *Broj nalaza* = broj redova (komponenta × OSV zapis); prikazuje se u tooltipu i tabeli.
4. *Najviši rizik* = kategorija najvećeg `RiskScore` među nalazima; ako nijedan nema skor, „Nije izračunat“.
5. Redosled: više ranjivosti → ozbiljniji rizik → ime → verzija. Prikazuje se prvih 8 (`TopComponentLimit`).

**Klik na traku:** otvara `/Vulnerabilities?runId=<uvoz>&componentId=<Component.Id>`. Filter `ComponentId` u `VulnerabilityReportService.ApplyFilter` zadržava samo nalaze čija je komponenta tačno ta (poređenje celobrojnog ID-ja). Ne koristi se tekstualna pretraga: ona traži i u OSV ID-jevima, alijasima i opisima, pa bi, na primer, pretraga „qs“ mogla da prikaže i drugi paket čiji opis pominje „qs“. Pošto se nalazi učitavaju samo za izabrani uvoz, ID komponente iz drugog uvoza ne daje nijedan nalaz.

**Provera doslednosti (test `Distributions_CountEveryFindingOnce`):** zbir grafikona A, zbir CVSS raspodele, zbir matrice dubina i zbir nalaza u grafikonu B jednaki su broju aktivnih nalaza. Nijedan nalaz nije brojan dva puta ni izostavljen.

**Zašto nema trenda kroz istoriju (D)?**
- uvozi su različiti SBOM-ovi, često različitih projekata, pa niz brojeva kroz vreme ne meri promenu istog softvera;
- nalazi čuvaju samo stanje **poslednje** OSV provere uvoza (nema snimka po proveri);
- OSV baza se stalno dopunjuje, pa ista verzija paketa danas može imati više zapisa nego juče.
Trend bi zato izgledao kao informacija, a bio bi obmanjujuć.

**Zašto nema posebne toplotne mape (E)?** Matrica dubina × CVSS već postoji kao tabela, a grafikon C prikazuje iste brojeve. Treći prikaz istih podataka ne bi doneo ništa novo.

**Primer iz stvarnog života:** kao izveštaj o kvarovima u voznom parku. Mehaničar (server) prebroji kvarove po vozilu i ozbiljnosti, a štampač (JavaScript) samo nacrta stubiće. Ako dva servisera prijave isti kvar pod različitim brojevima, broji se jednom.
