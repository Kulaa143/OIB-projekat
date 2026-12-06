# Algoritmi

> Status: **Uvoz SBOM-a (Dan 2) i graf zavisnosti (Dan 3) su implementirani.** Izloženost i skor rizika su još plan (Dan 5).

## 0. Uvoz CycloneDX SBOM-a (Dan 2, implementirano)

### Šta je SBOM i CycloneDX
**SBOM** (*Software Bill of Materials*) je „spisak sastojaka“ softvera: lista svih paketa (biblioteka) koje aplikacija koristi, sa verzijama. **CycloneDX** je standardni format za SBOM; mi podržavamo njegovu **JSON** varijantu.

Primer jedne komponente:
```json
{ "type": "library", "bom-ref": "pkg:npm/lodash@4.17.20",
  "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20" }
```

### Podržane verzije
**CycloneDX 1.4, 1.5 i 1.6** (lista `CycloneDxParser.SupportedSpecVersions`). U tim verzijama polja koja čitamo imaju isto značenje. Starije verzije (npr. 1.2) se odbijaju sa porukom koja navodi podržane verzije. Ako zatreba nova verzija, dodaje se u listu tek nakon provere specifikacije i testa.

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
- Ako sekcija `dependencies` ne postoji, SBOM se prihvata uz upozorenje i `HasDependencyData = false`: dubina i izloženost su nepoznati (*Unknown*).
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

**Otvoreno pitanje za Dan 5:** formula rizika traži brojčani CVSS. Treba odlučiti da li će se osnovni skor **izračunati** iz vektora po zvaničnoj CVSS specifikaciji (to je računanje, a ne izmišljanje, ali mora biti testirano i jasno označeno kao „izračunato iz vektora“) ili će rizik ostati nepoznat. Do te odluke `RiskScore` se ne računa.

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
- `Finding.FixedVersion` se još ne popunjava (verzije sa ispravkom iz `affected[].ranges` su predviđene za preporuke, Dan 7).
- OSV ponekad ima dva zapisa za isti problem (npr. `GHSA-…` i `PYSEC-…` sa istim CVE alijasom). Oba se čuvaju i prikazuju, jer su to dva izvorna zapisa; spajanje po alijasu namerno nije urađeno (vidi 1A.9).
- Nalazi se ne brišu automatski (namerno, zbog ručne verifikacije).

## 2. Procena izloženosti (planirano: Dan 5)

Ovo je **heuristika**: procena zasnovana na grafu, a ne dokaz izvršavanja koda.

| Situacija | Exposure factor |
|---|---|
| Direktna zavisnost (dubina 1) | 1.00 |
| Tranzitivna, dubina 2 | 0.85 |
| Tranzitivna, dubina 3+ | 0.70 |
| Nepoznata putanja | nema faktora → *Unknown exposure* |

## 3. Ocena rizika (planirano: Dan 5)

```
RiskScore = CVSS × ExposureFactor
```

- Ako CVSS nije dostupan, `RiskScore = null`; broj se ne izmišlja.
- Kategorije: Critical 9.0–10.0, High 7.0–8.9, Medium 4.0–6.9, Low 0.1–3.9.
- Faktori će biti podesivi kroz `appsettings.json`.
