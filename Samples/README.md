# Primeri SBOM fajlova (SAMPLE DATA)

Ovi fajlovi su **demo podaci** za ručno testiranje i za automatske testove. Ne sadrže tajne ni lične podatke. Imena paketa su prava (npr. `lodash`), ali **fajlovi ne sadrže nikakve podatke o ranjivostima**; ranjivosti se proveravaju preko OSV.dev servisa (od Dana 4), tek kada korisnik pokrene proveru.

| Fajl | Namena | Očekivani rezultat uvoza |
|---|---|---|
| `valid-cyclonedx-1.5.json` | ispravan SBOM sa 6 komponenti (jedna je ugnježdena), 4 ekosistema | uspeh, 6 komponenti + koren |
| `empty-sbom.json` | ispravan SBOM bez komponenti | uspeh, 0 komponenti, upozorenje |
| `missing-optional-fields.json` | komponente bez verzije/tipa/PURL/bom-ref, neispravan PURL | uspeh, 5 komponenti, upozorenja |
| `duplicate-bom-refs.json` | ista komponenta navedena dva puta | uspeh, duplikati ignorisani, upozorenje |
| `conflicting-bom-refs.json` | isti `bom-ref` za dva različita paketa | **odbijeno** |
| `invalid-json.json` | neispravan JSON (nedovršen) | **odbijeno** |
| `unsupported-version.json` | CycloneDX 1.2 | **odbijeno** |
| `not-cyclonedx.json` | ispravan JSON, ali `package.json`, a ne SBOM | **odbijeno** |
| `graph-complex.json` | graf zavisnosti sa svim posebnim slučajevima (Dan 3), vidi tabelu ispod | uspeh, 11 komponenti + koren, 11 veza, upozorenja |
| `invalid-dependencies.json` | `dependsOn` je string umesto niza | **odbijeno** |
| `syft-go-module-1.7.json` | **stvarni Syft izlaz** (CycloneDX 1.7): koren je fajl `go.mod`, 1 Go paket, bez sekcije `dependencies` | uspeh, 1 komponenta + koren, upozorenje, dubina nepoznata |
| `syft-os-packages-1.7.json` | **stvarni Syft izlaz** (CycloneDX 1.7): 6 OS paketa (deb, rpm, apk, alpm), bez sekcije `dependencies` | uspeh, 6 komponenti + koren, upozorenje, dubina nepoznata, ekosistem nepoznat |

## Primeri iz alata Syft (treća strana)

Dva `syft-*` fajla su **neizmenjene kopije** test fajlova iz projekta [Syft](https://github.com/anchore/syft) (Copyright (c) Anchore, Inc.), koji je objavljen pod licencom **Apache License 2.0**. Originalna licenca i copyright fajl su kopirani bez izmena u [`third-party/syft/`](third-party/syft/) (`LICENSE`, `COPYRIGHT`). Syft projekat nema `NOTICE` fajl, pa ga ni mi ne dodajemo.

| Fajl u projektu | Originalna putanja u Syft repozitorijumu | Izmena |
|---|---|---|
| `syft-go-module-1.7.json` | `syft/format/cyclonedxjson/testdata/identify/1.7.json` | nema (samo novo ime fajla) |
| `syft-os-packages-1.7.json` | `syft/format/cyclonedxjson/testdata/snapshot/TestCycloneDxSourcePackageEncoder.golden` | nema (samo novo ime i ekstenzija `.json`) |

Izvor je ZIP arhiva grane `main` Syft repozitorijuma (preuzeo korisnik). Tačan commit nije poznat, jer ga arhiva ne navodi. Sadržaj je upoređen bajt po bajt sa originalom (`cmp`). Ovi fajlovi su test podaci: sadrže prave nazive paketa, ali **ne sadrže podatke o ranjivostima**. Delovi kao što su `bom-ref` `redacted` i digest u verziji korena potiču iz samog Syft testa.

## Očekivani graf za `graph-complex.json` (Dan 3)

| Slučaj | Gde u fajlu | Očekivano |
|---|---|---|
| Direktne zavisnosti | koren → `express`, `lodash`, `Newtonsoft.Json` | dubina 1 (3 komponente) |
| Više roditelja | `lodash` (koren i `express`), `qs` (`express` i `body-parser`) | jedna komponenta, više ulaznih veza |
| Više putanja različite dužine | koren → express → qs (2) i koren → express → body-parser → qs (3) | `qs` ima dubinu **2** (najkraća) |
| Tranzitivne zavisnosti | `body-parser` (2), `qs` (2), `debug` (3), `ms` (4) | 4 tranzitivne |
| Ciklus | `debug` → `ms` → `debug` | 1 ciklus, SBOM se ne odbija |
| Samoreferenca (*self-reference*) | `lodash` → `lodash` | ignorisano, upozorenje |
| Nedostajući `dependsOn` cilj | `express` → `pkg:npm/ghost@1.0.0` | veza ignorisana, `ghost` se **ne** izmišlja |
| Nedostajući `ref` | stavka za `pkg:npm/phantom@2.0.0` | stavka ignorisana, upozorenje |
| Duplirana veza | koren → express dva puta; dve stavke za `express` | 2 duplikata uklonjena, liste spojene |
| Nedostupne komponente | `orphan-parent` → `orphan-child` | imaju vezu, ali nema putanje od korena (2) |
| Izolovane komponente | `left-pad`, `requests` | bez ijedne veze (2) |
| List bez zavisnosti | `qs` sa praznim `dependsOn` | ispravno, nema izlaznih veza |
