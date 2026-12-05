# Primeri SBOM fajlova (SAMPLE DATA)

Ovi fajlovi su **demo podaci** za ručno testiranje i za automatske testove. Ne sadrže tajne ni lične podatke. Imena paketa su prava (npr. `lodash`), ali **fajlovi ne sadrže nikakve podatke o ranjivostima**; ranjivosti će se proveravati preko OSV.dev servisa od Dana 4.

| Fajl | Namena | Očekivani rezultat importa |
|---|---|---|
| `valid-cyclonedx-1.5.json` | ispravan SBOM sa 6 komponenti (jedna je ugnježdena), 4 ekosistema | uspeh, 6 komponenti + koren |
| `empty-sbom.json` | ispravan SBOM bez komponenti | uspeh, 0 komponenti, upozorenje |
| `missing-optional-fields.json` | komponente bez verzije/tipa/PURL/bom-ref, neispravan PURL | uspeh, 5 komponenti, upozorenja |
| `duplicate-bom-refs.json` | ista komponenta navedena dva puta | uspeh, duplikati ignorisani, upozorenje |
| `conflicting-bom-refs.json` | isti `bom-ref` za dva različita paketa | **odbijeno** |
| `invalid-json.json` | neispravan JSON (nedovršen) | **odbijeno** |
| `unsupported-version.json` | CycloneDX 1.2 | **odbijeno** |
| `not-cyclonedx.json` | ispravan JSON, ali `package.json`, a ne SBOM | **odbijeno** |
