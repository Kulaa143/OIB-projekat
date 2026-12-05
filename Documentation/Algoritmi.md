# Algoritmi

> Status: **SBOM import je implementiran (Dan 2).** Graf zavisnosti, izloženost i skor rizika su još plan.

## 0. Import CycloneDX SBOM-a (Dan 2, implementirano)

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
                                     3. CycloneDxParser    (JSON → provera strukture → komponente)
                                     4. AppDbContext       (Project + AnalysisRun + Component, jedna transakcija)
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
- **različiti paketi**: dokument je dvosmislen (ne zna se na koji paket se grane odnose), pa se **ceo import odbija**.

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
- `Component`: koren i sve jedinstvene komponente (`BomRef`, `Name`, `Version`, `Type`, `Purl`, `Ecosystem`, `IsRoot`). `Depth` ostaje `null` do Dana 3.

Sekcija `dependencies` se **još ne čita**; to je posao Dana 3. Neispravan fajl ne upisuje **ništa** u bazu.

## 1. Graf zavisnosti (planirano: Dan 3)

- **Čvor** = `Component`, **grana** = `Dependency` (Parent → Child).
- **Koren** grafa je sama aplikacija (CycloneDX `metadata.component`, `IsRoot = true`).
- **Dubina** (`Depth`) je najkraća udaljenost od korena. Računa se pretragom u širinu (BFS): 1 = direktna zavisnost, 2 i više = tranzitivna.
- **Ciklusi** (A → B → A) se izbegavaju tako što se pamte već posećeni čvorovi.
- Ako komponenta nije povezana sa korenom, `Depth = null` i izloženost je **Unknown**.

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
