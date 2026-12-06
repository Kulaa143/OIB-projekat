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

## Testovi za OSV.dev integraciju (Dan 4)

**Nijedan test ne kontaktira pravi OSV.dev.** Odgovori su lažni (*mock*): `FakeHttpMessageHandler` zamenjuje mrežu za `OsvClient`, a `FakeOsvClient` zamenjuje klijenta za `VulnerabilityScanService`. Svi identifikatori ranjivosti u testovima su izmišljeni i jasno sintetički (`CVE-2099-…`, `GHSA-test-…`), da ih niko ne bi pomešao sa pravim podacima. Ukupno **106 novih testova** (fajlovi u `tests/DependencySecurityAnalyzer.Tests/Osv/`).

### `Osv/PackageUrlTests.cs` (14 testova)
Jednostavan PURL, Maven namespace i qualifiers, npm scope kao `%40` i kao `@`, Go namespace sa više segmenata, subpath i velika slova u tipu, scope bez verzije (ne čita se kao verzija), 7 neispravnih vrednosti (bez `pkg:`, bez imena, prazna verzija, neispravan tip…).

### `Osv/OsvPackageQueryBuilderTests.cs` (23 testa)
- **Maven:** `groupId:artifactId`; bez groupId → upit se ne šalje.
- **npm:** scope `%40babel` i `@babel` → `@babel/core`; bez scope-a; namespace bez `@` → ne šalje se.
- **Go:** pun put modula; bez namespace → ne šalje se.
- **Packagist:** `vendor/paket`; bez vendora → ne šalje se.
- PyPI, NuGet, crates.io; neočekivan namespace → ne šalje se.
- Bez PURL-a, neispravan PURL, nepodržan ekosistem (`pkg:generic`), ekosistem ne odgovara PURL-u, bez verzije, verzija samo u PURL-u / samo u SBOM-u, različite verzije, isti ključ za isti paket i verziju.

### `Osv/OsvVulnerabilityMapperTests.cs` (20 testova)
Ceo zapis (ID, opis, CVE alijas, vektor, `SourceSeverity`, datumi, linkovi, `CvssScore = null`); CVE i GHSA alijasi bez duplikata i praznih; zapis bez alijasa; zapis bez opisa, CVSS-a i datuma (sve `null`); izbor vektora V3 > V4 > V2 i 3.1 > 3.0; tip koji nije CVSS; `affected[].severity` samo za odgovarajući paket; datum sa 9 decimala; neispravni datumi; filtriranje linkova (`javascript:`, `ftp:`, relativni) i redosled ADVISORY; limit linkova; `database_specific` koji nije tekst; skraćivanje dugog opisa; osvežavanje stare kopije.

### `Osv/OsvClientTests.cs` (22 testa)
Jedna ranjivost, više ranjivosti, `{}` (nema ranjivosti), sadržaj zahteva (`package.ecosystem`, `package.name`, `version`, bez `page_token` na prvoj stranici), 6 vrsta neispravnog odgovora (nije JSON, pogrešan tip, zapis bez ID-ja, prazan ID, `null` zapis, `null`), predugačak ID, prevelik odgovor, HTTP 400/429/500/503, mrežna greška, **timeout** (handler koji nikad ne odgovori, timeout 100 ms), otkazivanje od strane pozivaoca, dve stranice sa slanjem `page_token`-a, **limit stranica → Incomplete**, greška na drugoj stranici → ceo upit neuspešan.

### `Osv/VulnerabilityScanServiceTests.cs` (27 testova, pravi SQLite u memoriji)

| Test | Šta proverava |
|---|---|
| `VulnerabilityFound_IsStoredAndLinked` | nalaz, datumi, status, alijas, vektor, `CvssScore = null`, `SourceSeverity` |
| `NoVulnerabilities_StatusNoKnown_NoFindings` | prazan odgovor → „nema poznatih ranjivosti“ |
| `VulnerabilityWithoutCveAndCvss_IsStored` | bez CVE-a, opisa i CVSS-a |
| `SamePackageVersionTwice_IsQueriedOnce_BothComponentsLinked` | deduplikacija upita |
| `SameVulnerabilityOnTwoPackages_IsStoredOnce` | jedna ranjivost, dve komponente |
| `ExistingVulnerability_IsReusedAndRefreshed_NotDuplicated` | upsert po `OsvId` |
| `RepeatedScan_KeepsVerification_AndMarksStaleFindings` | ručna verifikacija sačuvana, zastareo nalaz „ranije pronađeno“ |
| `PartialFailure_OtherComponentsContinue_FailureIsNotNoVulnerabilities` | delimičan otkaz |
| `EveryFailureKind_HasOwnMessage` (4 slučaja) | poruka za svaku vrstu greške |
| `FailedRescan_KeepsOldFindings_ButDoesNotConfirmThem` | neuspešna ponovljena provera |
| `UnexpectedClientException_FailsOnlyThatComponent` | neočekivan izuzetak jednog upita |
| `ComponentWithoutReliableIdentity_IsNotQueried` | „Upit nije moguće formirati“, 0 poslatih upita |
| `IncompleteResult_IsMarkedIncomplete_FindingsStillStored` | nepotpun rezultat se ne broji kao kompletna provera |
| `WithdrawnRecord_IsNotAFinding` | povučeni zapisi |
| `DuplicateIdInOneAnswer_GivesOneFinding` | duplikat u odgovoru |
| `RootComponent_IsNotQueried_AndRunGetsScanTime` | koren se ne proverava; status analize ostaje `Imported` |
| `StaleFinding_KeepsVerification_AndIsConfirmedAgainWhenReturned` | *(audit)* tri provere: nalaz nestane, pa se vrati; isti `Finding` (isti ID), `FirstDetectedAt` nepromenjen, verifikacija `Rejected` + obrazloženje sačuvani, stari `LastConfirmedAt` se ne pomera dok nalaz nije ponovo vraćen |
| `AllFindingsGone_StatusNoKnown_OldVerifiedFindingKeptAsEarlier` | *(audit)* OSV više ne vraća ništa: status „nema poznatih ranjivosti“, verifikovan nalaz ostaje kao „ranije pronađeno“ |
| `FailedRescan_KeepsVerificationAndDates` | *(audit)* neuspela ponovljena provera ne menja datume ni verifikaciju |
| `IncompleteRescan_FindingNotOnReadPages_IsNotConfirmed` | *(audit)* nepotpuna provera potvrđuje samo nalaze sa pročitanih stranica |
| `SameCveInTwoOsvRecords_IsStoredAsTwoRecords_NotMerged` | *(audit)* `GHSA-…` i `PYSEC-…` sa istim CVE-om su dva OSV zapisa; ne spajaju se |
| `UnknownRun_ReturnsNull` | nepostojeći uvoz |
| `FailureMessages_NeverSayNoVulnerabilities` | svaka poruka greške sadrži „Ovo NE znači…“ |
| `Integration_ImportedSample_IsScannedWithPurlBasedNames` | **integracija:** uvoz `valid-cyclonedx-1.5.json` kroz `SbomImportService`, pa provera; Maven upit je `com.fasterxml.jackson.core:jackson-databind`, nikad samo `jackson-databind` |

### Ručna provera u browseru (Dan 4, 2026-12-06)
- Migracija `AddVulnerabilityScanInfo` je automatski primenjena na postojeću lokalnu bazu pri startu (bez resetovanja); stari uvozi su ostali i dobili status „Nije provereno“.
- **Prava provera na OSV.dev** (internet), uvoz #3 (`graph-complex.json`): 11 upita, 6 komponenti sa ranjivostima, 5 bez poznatih ranjivosti, 23 nalaza; CVE alijasi i ozbiljnost izvora (HIGH/MODERATE/LOW) prikazani; linkovi vode na `https://osv.dev/vulnerability/{id}` sa `rel="noopener noreferrer"`.
- Uvoz #7 (`valid-cyclonedx-1.5.json`): 6 upita, 78 nalaza; Maven komponenta `jackson-databind` dobija stvarne nalaze (uključujući CRITICAL), čime je potvrđeno pravilo imena iz PURL-a.
- **Ponovljena provera** uvoza #7: 78 potvrđenih nalaza, 0 „ranije pronađeno“, bez duplikata. Kontrolna tabla: 83 OSV zapisa i 101 nalaz (23 + 78). OSV zapisi zajednički za oba uvoza čuvaju se jednom. Audit lokalne baze: 83 OSV zapisa pokrivaju 79 različitih CVE-ova, jer 4 CVE-a (paket `requests`) imaju po dva zapisa, `GHSA-…` i `PYSEC-…`.
- Dugme prikazuje „Provera u toku…“ i onemogućava se tokom provere.
- Konzola browsera: bez grešaka. Mobilni prikaz (375 px): bez horizontalnog skrolovanja (tabela se skroluje unutar svog okvira).
- Statusi „Provera nije uspela“ i „Provera nije kompletna“ nisu izazvani u browseru (to bi zahtevalo gašenje mreže ili izmenu konfiguracije); pokriveni su automatskim testovima.

## Rezultati

| Datum | Komanda | Rezultat |
|---|---|---|
| 2026-12-04 | `dotnet test` | **12 prošlo, 0 palo, 0 preskočeno** |
| 2026-12-05 | `dotnet test` | **93 prošlo, 0 palo, 0 preskočeno** (Dan 1: 12, Dan 2: 81) |
| 2026-12-05 | `dotnet test DependencySecurityAnalyzer.sln` posle migracije na .NET 8 | **93 prošlo, 0 palo, 0 preskočeno** (net8.0) |
| 2026-12-06 | `dotnet test DependencySecurityAnalyzer.sln` posle clean + restore + build (Dan 3) | **168 prošlo, 0 palo, 0 preskočeno** (Dan 1: 12, Dan 2: 81, Dan 3: 75) |
| 2026-12-06 | `dotnet build` + `dotnet test DependencySecurityAnalyzer.sln` posle lokalizacije | **168 prošlo, 0 palo, 0 preskočeno**; build 0 upozorenja, 0 grešaka |
| 2026-12-06 | `dotnet build` + `dotnet test DependencySecurityAnalyzer.sln` (Dan 4) | **269 prošlo, 0 palo, 0 preskočeno** (168 postojećih + 101 novi); build 0 upozorenja, 0 grešaka; `dotnet ef migrations has-pending-model-changes` → nema razlika |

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
