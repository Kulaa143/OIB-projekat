# Primeri SBOM fajlova (SAMPLE DATA)

Ovi fajlovi su **demo podaci** za ručno testiranje i za automatske testove. Ne sadrže tajne ni lične podatke. Imena paketa su prava (npr. `lodash`), ali **fajlovi ne sadrže nikakve podatke o ranjivostima**; ranjivosti će se proveravati preko OSV.dev servisa od Dana 4.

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
