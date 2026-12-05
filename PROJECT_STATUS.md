# PROJECT STATUS — Dependency Security Analyzer

**Rok za predaju:** 14. decembar 2026.
**Poslednje ažuriranje:** 5. decembar 2026. (Dan 2 + migracija na .NET 8)

## Završeni dani

- [x] **Dan 1 (2026-12-04):** okruženje, struktura projekta, modeli, baza, DI, osnovni Dashboard (commit `63235a4`, na GitHub-u)
- [x] **Dan 2 (2026-12-05):** upload i parsiranje CycloneDX JSON SBOM-a (commit `44e6ebb`, na GitHub-u)
- [x] **Migracija na .NET 8 LTS (2026-12-05):** projekat premešten na `D:\DependencySecurityAnalyzer`, dodat klasični `.sln`, sa .NET 10 prebačeno na .NET 8 (**još nije commit-ovano**)

## Završene funkcionalnosti

### Dan 1
- Git (2.56.1); solution sa web i test projektom
- EF Core + SQLite, automatska primena migracija na startu

### Migracija na .NET 8 (2026-12-05)
- `TargetFramework`: `net10.0` → `net8.0` (web i test projekat)
- EF Core paketi (`Microsoft.EntityFrameworkCore.Sqlite`, `.Design`): 10.0.15 → **8.0.34**; alat `dotnet-ef`: 10.0.15 → **8.0.34**
- Novi `global.json`: bira .NET 8 SDK (`8.0.100`, `rollForward: latestFeature`)
- `Program.cs`: `MapStaticAssets()`/`WithStaticAssets()` (postoje tek od .NET 9) zamenjeni sa `UseStaticFiles()`
- Klasični `DependencySecurityAnalyzer.sln` (pored `.slnx`); .NET 8 SDK ne čita `.slnx`
- Postojeće migracije i baza su nepromenjeni; EF Core 8 potvrđuje da nema razlika između modela i migracija
- Modeli: `Project`, `AnalysisRun`, `Component`, `Dependency`, `Vulnerability`, `Finding`
- Dashboard sa stvarnim brojevima iz baze, responzivni layout, generička stranica za grešku

### Dan 2
- Stranica **SBOM Upload** (`/Sbom/Upload`): naziv projekta + `.json` fajl, stanje učitavanja (spinner, onemogućeno dugme), jasne poruke o greškama
- `SbomFileValidator`: fajl postoji, nije prazan, ≤ 5 MB (podesivo), ekstenzija `.json`, čišćenje imena fajla
- `CycloneDxParser`: bezbedno JSON parsiranje (MaxDepth 64), provera `bomFormat`/`specVersion` (**1.4, 1.5, 1.6**), čitanje `metadata.component` i `components` (uključujući ugnježdene), polja name/version/type/purl/bom-ref, limiti dužine i broja komponenti (10.000)
- `EcosystemResolver`: OSV ekosistem iz PURL tipa (10 ekosistema), u ostalim slučajevima `null`
- Pravilo stabilnog identifikatora (bom-ref → PURL → name@version) i pravilo duplikata (isti paket se ignoriše, različiti paketi → odbijanje)
- `SbomImportService`: validacija → parsiranje → upis u jednoj transakciji; neispravan fajl ne upisuje ništa
- Stranica **Import Details** (`/Sbom/Details/{id}`) sa podacima o importu, korenom i tabelom komponenti
- Stranica **Projects** (`/Projects`) sa listom projekata i brojem importa
- Prijateljska stranica za HTTP greške (404 i sl.)
- Nova kolona `Component.Type` (migracija `AddComponentType`), novi status `AnalysisStatus.Imported`
- Primeri u `Samples/` (8 fajlova: ispravni i namerno neispravni)
- Ispravka: tabela „Recent analyses“ na Dashboard-u više ne broji koren kao komponentu

## Trenutno stanje aplikacije

- Lokacija: `D:\DependencySecurityAnalyzer`; cilj: **.NET 8 (`net8.0`)**, build sa .NET 8 SDK 8.0.202, runtime 8.0.3
- `dotnet build DependencySecurityAnalyzer.sln` (posle clean-a): uspešan, 0 upozorenja, 0 grešaka
- `dotnet test DependencySecurityAnalyzer.sln`: **93/93 prošlo na net8.0** (izvršeno 2026-12-05)
- Ručno provereno na .NET 8: Dashboard (sa stilovima), SBOM Upload (novi import sačuvan kao analiza #2), Projects, Import Details, postojeći podaci očuvani
- U lokalnoj bazi postoji projekat **„Demo Shop“** sa dva importa iz ručnih testova. To su uzorci, ne lažna statistika; mogu se obrisati brisanjem fajla `src/DependencySecurityAnalyzer.Web/dependency-analyzer.db` (baza se ponovo kreira pri startu)

## Poznati problemi / ograničenja

- **Fajl veći od 10 MB:** web server prekida konekciju pre nego što se pokrene kod aplikacije, pa browser prikazuje svoju grešku o konekciji umesto naše poruke. Ništa se ne čuva. U normalnom radu JS provera zaustavlja takav fajl pre slanja. Fajlovi između 5 i 10 MB dobijaju jasnu poruku.
- Sekcija `dependencies` iz SBOM-a se **još ne čita** (Dan 3).
- Ekosistem za OS pakete (`pkg:deb`, `pkg:rpm`, `pkg:apk`) i `pkg:generic` je namerno „Unknown“.
- Podržan je samo CycloneDX **JSON** (ne XML), verzije 1.4–1.6. SPDX nije podržan.
- Ime projekta se poredi tačno (osetljivo na velika i mala slova): „demo“ i „Demo“ su dva projekta.
- Upozorenja importa se prikazuju samo jednom, odmah posle upload-a (najviše 10), i ne čuvaju se u bazi.
- Nema brisanja projekata iz interfejsa.
- **Disk C: je skoro pun** (oko 0,25 GB). Projekat je na D:, ali su NuGet keš i .NET SDK na C:, pa preuzimanje novih paketa može da padne. Treba osloboditi prostor na C:.
- Instalirani .NET 8 je stariji (SDK 8.0.202, runtime 8.0.3, mart 2024) i nema najnovije bezbednosne zakrpe. Preporuka je ažurirati na najnoviji .NET 8 kada bude prostora na C:.
- U root folderu postoje i `.sln` i `.slnx`. .NET 8 SDK koristi `.sln`; `.slnx` nije potreban za .NET 8 i može se obrisati uz odobrenje.
- Pri prvom pokretanju posle migracije, log je jednom prijavio grešku konekcije ka SQLite bazi. Stranice su radile (HTTP 200). U tri sledeća pokretanja greška se nije ponovila, a uzrok nije utvrđen, jer je taj log prepisan.

## Plan po danima

| Dan | Datum | Cilj |
|---|---|---|
| 1 | 04.12. | ✅ Postavka projekta, modeli, baza, Dashboard |
| 2 | 05.12. | ✅ Projects stranica + SBOM Upload + CycloneDX JSON parser + testovi |
| 3 | 06.12. | Graf zavisnosti: čitanje `dependencies`, direktne/tranzitivne, dubina, ciklusi, putanje + Components stranica + testovi |
| 4 | 07.12. | OSV.dev klijent: upiti, CVE alijasi, CVSS, greške/timeout + testovi |
| 5 | 08.12. | Procena izloženosti + podesivi risk scoring + testovi |
| 6 | 09.12. | Vulnerabilities lista + detalji + ručna verifikacija + testovi |
| 7 | 10.12. | Recommendations + Dependency Graph (Cytoscape.js) |
| 8 | 11.12. | Dashboard grafici (Chart.js) + Analysis History + stanja učitavanja/grešaka |
| 9 | 12.12. | Bezbednosno ojačavanje, end-to-end test sa primer SBOM fajlovima |
| 10 | 13.12. | Završna dokumentacija, priprema odbrane, završna provera |

## Preostali zadaci

Sve stavke za Dan 3–10 iz tabele iznad.

## Uputstvo za sledeću sesiju

1. Pročitati `CLAUDE.md` i ovaj fajl.
2. Proveriti da je migracija na .NET 8 commit-ovana i poslata (`git status`, `git log`).
3. Pokrenuti `dotnet build DependencySecurityAnalyzer.sln` i `dotnet test DependencySecurityAnalyzer.sln` (očekivano 93/93, net8.0).
4. Sačekati odobrenje za **Dan 3** (graf zavisnosti). Na Dan 3 čitati `dependencies` iz SBOM-a i povezivati grane preko `Component.BomRef`. Koristiti već postojeći `metadata.component` kao koren.
