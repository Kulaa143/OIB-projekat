# Testiranje

## Kako se pokreću testovi

```powershell
dotnet test
```

## Pristup

- Framework: **xUnit**.
- Testovi baze koriste **pravi SQLite u memoriji** (`Data Source=:memory:`), a ne EF „InMemory“ provajder. Razlog: samo pravi SQLite proverava strane ključeve, jedinstvene indekse i migracije, isto kao u aplikaciji.
- Pomoćna klasa `TestDatabase` otvara konekciju, primenjuje migracije i pravi nove `AppDbContext` instance. Svaki test dobija svoju praznu bazu, pa testovi ne utiču jedan na drugi.

## Postojeći testovi (Dan 1)

### `Data/AppDbContextTests.cs`

| Test | Šta proverava |
|---|---|
| `SaveAndLoad_FullGraph_RelationshipsArePersisted` | projekat → analiza → komponente → grana → nalaz → ranjivost se ispravno čuvaju i učitavaju, uključujući CVE alijase |
| `NewFinding_HasSafeDefaults` | novi nalaz je `Unverified`, izloženost `Unknown`, bez skora i bez izmišljene fiksne verzije |
| `Vulnerability_WithoutCvss_IsStoredAsNull` | nedostajući CVSS ostaje `null` |
| `DuplicateOsvId_IsRejected` | ista OSV ranjivost ne može se sačuvati dva puta |
| `DuplicateBomRefInSameRun_IsRejected` | `bom-ref` je jedinstven unutar jednog SBOM-a |
| `DeletingProject_RemovesItsData_ButKeepsOsvVulnerabilities` | kaskadno brisanje radi, a OSV podaci ostaju |
| `DeletingVulnerability_UsedByFinding_IsBlocked` | ranjivost koja se koristi ne može se obrisati |
| `ManualVerification_DoesNotChangeVulnerabilityRecord` | ručna verifikacija menja `Finding`, ali ne i OSV zapis |

### `Services/DashboardServiceTests.cs`

| Test | Šta proverava |
|---|---|
| `EmptyDatabase_ReturnsZeros` | prazna baza daje nule (nema lažne statistike) |
| `Counts_MatchDatabase_AndRootIsNotCountedAsComponent` | brojevi odgovaraju bazi; koren (sama aplikacija) se ne broji kao zavisnost, ni u karticama ni u tabeli poslednjih analiza |
| `RecentAnalyses_AreNewestFirst_AndLimited` | poslednje analize su sortirane od najnovije i ograničene na zadati broj |
| `NegativeRecentCount_Throws` | neispravan ulaz se odbija |

## Testovi za SBOM import (Dan 2)

Testovi koriste fajlove iz foldera `Samples/`. Test projekat ih kopira pored test DLL-a (`<None Include="..\..\Samples\*.json" ...>`), a čita ih pomoćna klasa `SampleFiles`. Manji, ciljani slučajevi pišu JSON direktno u testu.

### `Sbom/CycloneDxParserTests.cs` (30 testova)

| Zahtev | Testovi |
|---|---|
| Ispravan CycloneDX fajl | `ValidSbom_ExtractsAllComponentsAndFields`, `ValidSbom_NestedComponentsAreFlattened`, `ValidSbom_EcosystemsAreDerivedFromPurl`, `SupportedVersions_AreAccepted` (1.4/1.5/1.6) |
| Prazan SBOM | `EmptySbom_IsAcceptedWithWarning`, `SbomWithoutComponentsProperty_IsAcceptedWithWarning` |
| Neispravan JSON | `InvalidJson_IsRejected`, `ExcessiveNesting_IsRejectedSafely` |
| Nepodržana verzija | `UnsupportedVersion_IsRejected`, `MissingSpecVersion_IsRejected` |
| Ispravan JSON, ali nije CycloneDX | `ValidJsonButNotCycloneDx_IsRejected`, `TopLevelValueNotObject_IsRejected` (3 slučaja), `SpdxStyleFormat_IsRejected` |
| Nedostaju opciona polja | `MissingOptionalFields_DoNotCrash_AndAreNull`, `InvalidPurl_IsIgnoredWithWarning`, `UnknownPurlType_GivesNullEcosystem` |
| Nedostaje bom-ref | `MissingBomRef_FallsBackToPurl_ThenNameAtVersion`, `MissingBomRef_ProducesWarning` |
| Duplikati bom-ref | `IdenticalDuplicates_AreRemovedWithWarning`, `SameBomRefForDifferentPackages_IsRejected`, `ComponentWithSameKeyAsRoot_IsTreatedAsDuplicate` |
| Ostale strukturne greške | `ComponentsNotArray_IsRejected`, `ComponentWithoutName_IsRejected`, `FieldWithWrongType_IsRejected`, `TooManyComponents_IsRejected`, `TooLongName_IsRejected` |

### `Sbom/SbomFileValidatorTests.cs` (20 testova)

| Zahtev | Testovi |
|---|---|
| Fajl veći od limita | `FileExceedingSizeLimit_IsRejected`, `FileExactlyAtLimit_IsAccepted` |
| Prazan / izostavljen fajl | `EmptyFile_IsRejected`, `MissingFile_IsRejected` (3 slučaja) |
| Samo `.json` | `WrongExtension_IsRejected` (4 slučaja, uključujući `sbom.json.exe`), `UppercaseExtension_IsAccepted`, `ValidJsonFile_HasNoErrors` |
| Nepoverljivo ime fajla | `SanitizeFileName_RemovesPathsAndControlCharacters` (7 slučajeva: `../`, `..\`, apsolutna putanja, kontrolni znakovi...), `SanitizeFileName_LimitsLength` |

### `Sbom/EcosystemResolverTests.cs` (17 testova)
- `KnownPurlTypes_MapToOsvEcosystem`: 10 slučajeva (npm, PyPI, Maven, NuGet, Go, crates.io, RubyGems, Packagist, scoped npm paket, velika slova).
- `UnknownOrInvalidPurls_ReturnNull`: 7 slučajeva (prazno, nije PURL, `pkg:generic`, `pkg:deb`...).

### `Sbom/SbomImportServiceTests.cs` (14 testova; pravi SQLite u memoriji)

| Test | Šta proverava |
|---|---|
| `ValidSbom_SavesProjectRunAndComponents` | ceo tok: projekat, analiza (`Imported`, verzija, ime fajla), 6 komponenti + koren, sva polja |
| `SecondImportWithSameProjectName_ReusesProject` | isti naziv → isti projekat, nova analiza u istoriji |
| `EmptySbom_SavesRunWithOnlyRoot` | prazan SBOM se čuva, uz upozorenje |
| `InvalidSbom_SavesNothing` (4 slučaja) | neispravan JSON, nepodržana verzija, nije CycloneDX, konfliktni bom-ref → **ništa** u bazi |
| `FileExceedingSizeLimit_IsRejectedBeforeReading` | prevelik fajl se odbija, a sadržaj se **uopšte ne otvara** |
| `MissingProjectName_IsRejected` (3), `TooLongProjectName_IsRejected` | validacija imena projekta |
| `UnsafeFileName_IsStoredSanitized` | `../../secret/valid.json` se čuva kao `valid.json` |
| `DuplicateComponents_AreSavedOnce` | duplikati se ne upisuju dva puta |

### Ručna provera u browseru (Dan 2)
- Upload `valid-cyclonedx-1.5.json` → stranica *Import Details* sa 6 komponenti i ekosistemima npm, PyPI, NuGet i Maven.
- Upload `package.json` sadržaja → crvena poruka „not a CycloneDX SBOM“, HTTP 400, ništa sačuvano.
- Fajl od 6 MB (zaobiđena JS provera) → „The file is too large. Maximum allowed size is 5 MB.“
- Fajl od 12 MB → web server prekida konekciju (vidi ograničenja u `PROJECT_STATUS.md`); ništa sačuvano.
- `/Sbom/Details/999` → stranica „Error 404“.

## Rezultati

| Datum | Komanda | Rezultat |
|---|---|---|
| 2026-12-04 | `dotnet test` | **12 prošlo, 0 palo, 0 preskočeno** |
| 2026-12-05 | `dotnet test` | **93 prošlo, 0 palo, 0 preskočeno** (Dan 1: 12, Dan 2: 81) |
| 2026-12-05 | `dotnet test DependencySecurityAnalyzer.sln` posle migracije na .NET 8 | **93 prošlo, 0 palo, 0 preskočeno** (net8.0) |
