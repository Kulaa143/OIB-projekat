# Testiranje

## Kako se pokreću testovi

```powershell
dotnet test
```

## Pristup

- Framework: **xUnit**.
- Testovi baze koriste **pravi SQLite u memoriji** (`Data Source=:memory:`), a ne EF „InMemory“ provajder. Razlog: samo pravi SQLite proverava strane ključeve, jedinstvene indekse i migracije, isto kao u aplikaciji.
- Pomoćna klasa `TestDatabase` otvara konekciju, primenjuje migracije i pravi nove `AppDbContext` instance. Svaki test dobija svoju praznu bazu, pa testovi ne utiču jedan na drugi.
- **Lokalizacija (2026-12-06):** poruke koje vidi korisnik prevedene su na srpski, pa testovi koji proveravaju tekst poruke sada očekuju srpski tekst (npr. `"\"ref\" je obavezan"`). Promenjeni su samo očekivani tekstovi, a ne logika testova ni aplikacije.
- **Napomena:** ručne provere u browseru za Dan 2 i Dan 3 rađene su pre lokalizacije, pa citirane poruke (npr. „not a CycloneDX SBOM“) potiču iz tadašnjeg engleskog interfejsa. Provera srpskog interfejsa opisana je u odeljku „Ručna provera lokalizacije“.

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

## Testovi za uvoz SBOM-a (Dan 2)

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
- Otpremanje `valid-cyclonedx-1.5.json` → stranica **Detalji uvoza** sa 6 komponenti i ekosistemima npm, PyPI, NuGet i Maven.
- Otpremanje `package.json` sadržaja → crvena poruka „not a CycloneDX SBOM“, HTTP 400, ništa sačuvano.
- Fajl od 6 MB (zaobiđena JS provera) → „The file is too large. Maximum allowed size is 5 MB.“
- Fajl od 12 MB → web server prekida konekciju (vidi ograničenja u `PROJECT_STATUS.md`); ništa sačuvano.
- `/Sbom/Details/999` → stranica „Error 404“.

## Testovi za graf zavisnosti (Dan 3)

Ukupno **75 novih testova**. Svih 93 postojećih testova je zadržano. Jedna postojeća provera je promenjena, jer je Dan 3 namerno promenio ponašanje:

> `SbomImportServiceTests.ValidSbom_SavesProjectRunAndComponents` je na Danu 2 proveravao `Assert.Null(lodash.Depth)` uz komentar „graph analysis is not part of the uvoz“. Od Dana 3 uvoz računa dubinu, a primer deklariše `demo-shop-api → lodash`, pa je očekivano `Assert.Equal(1, lodash.Depth)`. Ovo nije prilagođavanje testa da bi kod prošao, već je **zahtev Dana 3** (čuvanje izračunate dubine). Promena je obeležena komentarom u testu. Pomoćna metoda `CreateService` dobila je novi parametar konstruktora (`DependencyGraphAnalyzer`); očekivani rezultati ostalih testova nisu menjani.

### `Graph/DependencyGraphAnalyzerTests.cs` (38 testova, bez baze)

| Zahtev | Testovi |
|---|---|
| Jednostavan graf | `SimpleGraph_DirectDependenciesHaveDepthOne` |
| Više nivoa | `MultipleLevels_DepthGrowsAndDeeperComponentsAreTransitive` |
| Više roditelja | `ComponentWithMultipleParents_IsStoredOnceWithAllEdges` |
| Više putanja (najkraća dubina) | `MultiplePathsOfDifferentLength_DepthIsTheShortest` (duža putanja je navedena **prva**), `DirectAndTransitiveAtTheSameTime_IsDirect` |
| Najkraća putanja | `ShortestPath_StartsAtRootAndEndsAtComponent`, `ShortestPath_ForUnreachableComponent_IsEmpty` |
| Koren bez zavisnosti / bez korena | `RootWithoutDependencies_AllOtherComponentsAreIsolated`, `OnlyRoot_NoComponents_Works`, `NoRoot_NoDepthIsCalculated_ConnectedComponentsAreUnreachable`, `RootKeyNotAmongComponents_IsTreatedAsMissingRoot`, `EmptyInput_GivesEmptyResult` |
| Izolovane i nedostupne (odvojeno) | `IsolatedComponent_HasNoEdgesAtAll`, `UnreachableComponents_HaveEdgesButNoPathFromRoot`, `ComponentThatDependsOnReachableOne_ButIsNotReachableItself_IsUnreachable` |
| Ciklusi | `SimpleCycle_IsDetected_AndDoesNotLoopForever`, `LongerCycle_RepresentativeCycleListsAllMembers`, `CycleThroughRoot_IsDetected_RootKeepsDepthZero`, `TwoSeparateCycles_AreBothCounted`, `CycleNotReachableFromRoot_IsStillDetected`, `DiamondWithoutCycle_IsNotReportedAsCycle`, `ManyCycles_TotalIsExact_ButRepresentativeCyclesAreCapped` |
| Samoreferenca | `SelfReference_IsIgnoredAndReported_NotCountedAsCycle`, `RootSelfReference_IsIgnored` |
| Nedostajuće reference | `MissingDependsOnTarget_EdgeIsSkipped_ComponentIsNotInvented`, `MissingRef_EntryIsSkipped_IncludingItsDependsOn`, `MissingRefAndMissingDependsOn_AreCountedSeparately`, `SameMissingTargetDeclaredTwice_IsReportedOnce`, `ReferencesAreCaseSensitive_LikeCycloneDxBomRefs` |
| Duplirane veze | `DuplicateEdgeInSameEntry_IsStoredOnce`, `TwoEntriesForSameRef_AreMerged` |
| Ostalo | `LeafWithEmptyDependsOn_IsValid`, `Edges_KeepDeclarationOrder` |
| Performanse / robusnost | `VeryLongChain_DoesNotOverflowTheStack` (lanac od 50.000 + ciklus), `LargeGraph_IsAnalyzedQuickly` (10.000 komponenti, oko 50.000 grana, < 5 s) |
| Upozorenja | `DescribeIssues_ReportsEachCategorySeparately`, `DescribeIssues_WithoutConnectivity_DoesNotReportIsolated`, `DescribeIssues_ShortensLongValues_AndLimitsExamples` |

### `Sbom/CycloneDxParserDependencyTests.cs` (23 testa)

| Zahtev | Testovi |
|---|---|
| Čitanje sekcije | `ValidSample_DependenciesAreRead`, `ComplexSample_IsAccepted_AndKeepsEntriesAsDeclared`, `EntryWithoutDependsOn_IsALeaf`, `ReferencesAreNotTrimmed`, `OtherProperties_LikeProvides_AreIgnored` |
| Sekcija ne postoji / prazna | `MissingDependenciesSection_IsAcceptedWithWarning`, `NullDependencies_IsTreatedAsMissing`, `EmptyDependenciesArray_IsAPresentButEmptySection` |
| Nepostojeće reference nisu greška parsera | `UnknownReferences_AreNotAParserError` |
| Neispravna struktura → odbijanje | `InvalidDependencyStructure_IsRejected` (10 slučajeva: nije niz, stavka nije objekat, nema `ref`, prazan `ref`, `ref` nije string, `dependsOn` nije niz, broj, prazan string, `null`), `InvalidDependenciesSample_IsRejected`, `TooLongReference_IsRejected`, `TooManyDependencyReferences_AreRejected` |
| Pravilo iz Dana 2 | `Day2Rule_ConflictingBomRefs_StillRejectsTheSbom` |

### `Graph/DependencyGraphPersistenceTests.cs` (14 testova, pravi SQLite u memoriji)

| Test | Šta proverava |
|---|---|
| `ComplexSample_SavesValidEdgesDepthsAndCounts` | `graph-complex.json`: 11 grana, sve dubine, `null` za nepovezane, brojači nedostajućih/self/duplikata, **nema izmišljenih komponenti** |
| `ImportWarnings_AreStoredWithTheRun` | upozorenja se trajno čuvaju |
| `SbomWithoutDependencies_SavesNoEdges_AndAllDepthsUnknown` | SBOM bez `dependencies` |
| `InvalidDependencies_SaveNothing` | neispravna sekcija → ništa u bazi |
| `FailureWhileSavingEdges_RollsBackComponentsAndRun` | **transakcija:** test SQLite okidač ruši upis grana, pa ne ostaje ni projekat, ni uvoz, ni komponente |
| `TwoImportsOfSameProject_HaveSeparateComponentsAndEdges` | nijedna grana ne povezuje komponente različitih uvoza |
| `SameSbomImportedTwice_EachRunHasItsOwnCopyOfTheGraph` | isti fajl dva puta → dva nezavisna grafa |
| `ReloadedGraph_HasCorrectStatistics` | statistika posle učitavanja iz baze |
| `ReloadedDepths_MatchDepthsStoredAtImport` | ponovo izračunate dubine = sačuvane dubine |
| `ReloadedGraph_NodeDetailsArePrepared` | kategorije, broj roditelja/dece, najkraća putanja, ciklične grane |
| `OldRunWithoutDependencyData_IsShownAsUnknown` | uvoz napravljen pre Dana 3 |
| `UnknownRun_ReturnsNull`, `RunList_IsNewestFirst` | nepostojeći uvoz, redosled liste |
| `InlineSbom_SelfReferenceAndCycleOnly_IsImportedNotRejected` | ciklus i samoreferenca ne odbijaju SBOM |

### Ručna provera u browseru (Dan 3, 2026-12-06)
- Migracija `AddDependencyGraphInfo` je automatski primenjena na postojeću lokalnu bazu pri startu; stari uvozi su sačuvani.
- Otpremanje `graph-complex.json` → statistika: Components 11, Direct 3, Transitive 4, Unreachable 2, Isolated 2, Cycles 1, Missing refs 1, Missing dependsOn 1. To se tačno poklapa sa tabelom u `Samples/README.md`.
- Graf: hijerarhija po dubini, ciklus `debug ↔ ms` crven i isprekidan; klik na čvor prikazuje detalje i najkraću putanju i ističe susede; točkić miša zumira.
- Filteri (Transitive isključen, ekosistem PyPI, maksimalna dubina 1, Reset) menjaju graf i tabelu.
- Otpremanje `invalid-dependencies.json` → HTTP 400, poruka „"dependsOn" must be an array“, ništa sačuvano.
- Stari uvoz (pre Dana 3) → poruka „No dependency information“, sve komponente izolovane, nema izmišljenih veza.
- **Detalji uvoza** prikazuje sačuvana upozorenja, kolonu Depth i dugme „View dependency graph“ (`/Components?runId=3`).
- XSS: SBOM sa imenom `<img src=x onerror=alert(1)>` i referencom `<svg onload=alert(2)>` → sve prikazano kao tekst, 0 ubačenih HTML elemenata.
- `/Components?runId=999` i `/Components/GraphData?runId=999` → 404.
- Mobilni prikaz (375 px): bez horizontalnog skrolovanja, graf visine 420 px.
- Konzola browsera: bez grešaka i upozorenja (osim namernih 404 iz prethodne tačke).

## Rezultati

| Datum | Komanda | Rezultat |
|---|---|---|
| 2026-12-04 | `dotnet test` | **12 prošlo, 0 palo, 0 preskočeno** |
| 2026-12-05 | `dotnet test` | **93 prošlo, 0 palo, 0 preskočeno** (Dan 1: 12, Dan 2: 81) |
| 2026-12-05 | `dotnet test DependencySecurityAnalyzer.sln` posle migracije na .NET 8 | **93 prošlo, 0 palo, 0 preskočeno** (net8.0) |
| 2026-12-06 | `dotnet test DependencySecurityAnalyzer.sln` posle clean + restore + build (Dan 3) | **168 prošlo, 0 palo, 0 preskočeno** (Dan 1: 12, Dan 2: 81, Dan 3: 75) |
| 2026-12-06 | `dotnet build` + `dotnet test DependencySecurityAnalyzer.sln` posle lokalizacije | **168 prošlo, 0 palo, 0 preskočeno**; build 0 upozorenja, 0 grešaka |

## Ručna provera lokalizacije (2026-12-06)

- Kontrolna tabla, Projekti, Otpremanje SBOM-a, Detalji uvoza i Komponente prikazuju srpski tekst; status `Imported` se prikazuje kao „Uvezeno“.
- Novi uvoz `graph-complex.json` → poruka „SBOM je uspešno uvezen. Broj sačuvanih komponenti: 11.“, srpska upozorenja, ista statistika kao pre prevoda (11 / 3 / 4 / 2 / 2 / 1 / 1 / 1), pa je logika nepromenjena.
- Serverske greške (HTTP 400): `invalid-dependencies.json` → „Neispravna zavisnost na dependencies[0]: "dependsOn" mora biti niz.“; `not-cyclonedx.json` → „Dokument nije CycloneDX SBOM: ...“; `invalid-json.json` → „Fajl nije ispravan JSON (problem blizu linije 9).“
- JS provere: `.txt` fajl → „Podržani su samo CycloneDX JSON fajlovi (.json).“; fajl od 6 MB → „Fajl je prevelik. Najveća dozvoljena veličina je 5,0 MB.“
- `/Sbom/Details/999` → „Tražena stranica nije pronađena.“ (HTTP 404).
- Komponente: graf, legenda, panel detalja (Položaj, Zahtevaju je, Zavisi od, Najkraća deklarisana putanja, U ciklusu), filteri i tabela („Prikazano 11 od 11 komponenti“) na srpskom; oznake čvorova u grafu ostaju tehnički identifikatori (ime@verzija).
- Naziv projekta „Lokalizacija čćšžđ ČĆŠŽĐ“ se ispravno čuva i prikazuje (UTF-8).
- Mobilni prikaz (375 px): bez horizontalnog skrolovanja, dugme „Meni“ otvara bočni meni, kartice i tekst se uklapaju.
- Pretraga pogleda, JS i C# stringova nije pronašla preostali engleski tekst namenjen korisniku.
