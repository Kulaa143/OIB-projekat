# Testiranje

## Kako se pokreću testovi

```powershell
dotnet test
```

## Pregled testova (stanje posle Faze 8, 2026-12-09)

Ukupno **581 test**, svi prolaze. Folderi u `tests/DependencySecurityAnalyzer.Tests/` prate slojeve aplikacije:

| Folder | Testova | Test klase | Šta pokrivaju |
|---|---|---|---|
| `Data/` | 8 | `AppDbContextTests` | šema baze, jedinstveni indeksi, kaskadno brisanje, zaštita OSV zapisa |
| `Sbom/` | 137 | `CycloneDxParserTests`, `CycloneDxParserDependencyTests`, `SbomFileValidatorTests`, `SbomImportServiceTests`, `EcosystemResolverTests`, `PackageUrlTests`, `SyftCycloneDxCompatibilityTests`, `LargeSbomImportTests` | uvoz i provera SBOM-a, neispravni dokumenti, PURL, ekosistemi, Syft, veliki SBOM |
| `Graph/` | 71 | `DependencyGraphAnalyzerTests`, `DependencyGraphPersistenceTests`, `NodeVulnerabilityStateTests`, `ComponentVulnerabilitySummaryTests` | dubina, direktne i tranzitivne zavisnosti, ciklusi, putanje, boja čvora, sažetak po komponenti |
| `Osv/` | 102 | `OsvClientTests`, `OsvPackageQueryBuilderTests`, `OsvVulnerabilityMapperTests`, `VulnerabilityScanServiceTests` | OSV.dev upiti, greške i istek vremena API-ja (lažni odgovori, bez mreže), upis nalaza |
| `Risk/` | 70 | `CvssCalculatorTests`, `RiskScoringServiceTests` | CVSS iz vektora, nedostajući CVSS, faktori izloženosti, kategorije |
| `Vulnerabilities/` | 36 | `VulnerabilityGroupingTests`, `VulnerabilityReportServiceTests`, `FindingVerificationServiceTests` | grupisanje po CVE-u, filteri, detalji, ručna verifikacija |
| `Reports/` | 59 | `DashboardServiceTests`, `RiskOverviewTests`, `RecommendationServiceTests`, `AnalysisHistoryServiceTests` | kontrolna tabla, grafikoni, preporuke, istorija analiza |
| `Ui/` | 98 | `DesignTokenContrastTests`, `PaginationTests`, `SecurityHeadersTests` | WCAG kontrast boja iz `site.css`, straničenje, bezbednosna zaglavlja i CSP (bez inline JavaScript-a u prikazima) |

Pomoćne klase u korenu test projekta: `TestDatabase` (pravi SQLite u memoriji), `SampleFiles` (čitanje primera iz `Samples/`) i `TestClock` (test sat; servis dobija vreme od njega, pa testovi ne moraju da čekaju). U `Vulnerabilities/VulnerabilityTestData.cs` su zajednički test podaci za izveštaj, verifikaciju i sažetak po komponenti.

Odeljci ispod su hronološki zapis po danima i fazama. Imena fajlova u njima su ona iz vremena kada su testovi nastali; promene rasporeda iz Faze 6.5 opisane su pri kraju dokumenta, a testovi Faze 8 na samom kraju.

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

### `Services/DashboardServiceTests.cs` (od Faze 6.5: `Reports/DashboardServiceTests.cs`)

| Test | Šta proverava |
|---|---|
| `EmptyDatabase_ReturnsZeros` | prazna baza daje nule (nema lažne statistike) |
| `Counts_MatchDatabase_AndRootIsNotCountedAsComponent` | brojevi odgovaraju bazi; koren (sama aplikacija) se ne broji kao zavisnost |

Testovi `RecentAnalyses_AreNewestFirst_AndLimited` i `NegativeRecentCount_Throws` uklonjeni su u Fazi 6.5 zajedno sa nekorišćenim svojstvom `RecentAnalyses`. Tabelu poslednjih uvoza na kontrolnoj tabli puni `AnalysisHistoryService`, čiji testovi proveravaju redosled.

## Testovi za uvoz SBOM-a (Dan 2)

Testovi koriste fajlove iz foldera `Samples/`. Test projekat ih kopira pored test DLL-a (`<None Include="..\..\Samples\*.json" ...>`), a čita ih pomoćna klasa `SampleFiles`. Manji, ciljani slučajevi pišu JSON direktno u testu.

### `Sbom/CycloneDxParserTests.cs` (31 test)

| Zahtev | Testovi |
|---|---|
| Ispravan CycloneDX fajl | `ValidSbom_ExtractsAllComponentsAndFields`, `ValidSbom_NestedComponentsAreFlattened`, `ValidSbom_EcosystemsAreDerivedFromPurl`, `SupportedVersions_AreAccepted` (1.4/1.5/1.6/1.7) |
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
| Pravilo iz Dana 2 | `ConflictingBomRefs_AreRejected_EvenWithDependencies` (do Faze 6.5: `Day2Rule_ConflictingBomRefs_StillRejectsTheSbom`) |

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

### `Osv/PackageUrlTests.cs` (14 testova; od Faze 6.5: `Sbom/PackageUrlTests.cs`)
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

## Faza 1: CycloneDX 1.7 i Syft primeri (2026-12-06)

Cilj: prihvatiti CycloneDX 1.7, koji Syft pravi podrazumevano, bez narušavanja verzija 1.4–1.6, i potvrditi da SBOM bez sekcije `dependencies` ne dobija izmišljene veze ni dubine. Logika za nepoznatu dubinu **nije menjana**; samo je potvrđena novim testovima.

### `Sbom/SyftCycloneDxCompatibilityTests.cs` (12 testova; poslednja 3 koriste pravi SQLite u memoriji)

| Test | Šta proverava |
|---|---|
| `VersionsOutsideSupportedRange_AreRejected` (1.3, 1.8, 2.0) | verzije van liste se odbijaju; poruka navodi „1.4, 1.5, 1.6, 1.7“ |
| `SyftGoModule_IsAcceptedAsVersion17` | stvarni Syft 1.7 dokument se prihvata |
| `SyftGoModule_ExtractsComponentPurlAndEcosystem` | ime, verzija, tip, PURL i ekosistem `Go`; Syft `bom-ref` sa `?package-id=` se čuva kao neprozirni identifikator |
| `SyftGoModule_RootIsTheScannedFile` | koren tipa `file` (`go.mod`) sa digestom od 78 znakova u polju `version` |
| `SyftOsPackages_KeepsPurlButLeavesEcosystemUnknown` | 6 OS paketa (deb, rpm, apk, alpm): PURL se čuva, ekosistem je `null` (ne nagađa se) |
| `SyftSamples_WithoutDependencySection_ProduceNoDependencies` (oba primera) | `HasDependencySection = false`, prazna lista veza, upozorenje |
| `SyftImport_SavesNoEdges_AndAllDepthsUnknown` (oba primera) | posle uvoza: `HasDependencyData = false`, 0 redova `Dependency`, `Depth == null` za svaku komponentu osim korena |
| `SyftImport_GraphHasNoEdgesDepthsOrPaths` | `ComponentGraphService`: 0 grana, 0 direktnih i tranzitivnih, najveća dubina 0; svaki čvor osim korena ima `Depth == null`, 0 roditelja, 0 dece i praznu putanju |

Pored toga, theory `SupportedVersions_AreAccepted` u `CycloneDxParserTests` dobio je slučaj `1.7`.

**Šta je provereno, a šta nije:**
- Kompatibilnost verzija 1.4–1.7 utvrđena je poređenjem zvaničnih JSON šema za polja koja parser čita (detalji u `Algoritmi.md`, odeljak „Šta je stvarno provereno za 1.7“).
- Postojeći testovi za 1.4, 1.5 i 1.6 ponovo su pokrenuti bez izmena i svi prolaze.
- Stvarni Syft primeri postoje samo za 1.7. Test koji samo menja `specVersion` u istom dokumentu namerno **nije** dodat, jer ne dokazuje kompatibilnost.

### Ručna provera u browseru (Faza 1, privremena baza)

Aplikacija je pokrenuta sa **praznom privremenom bazom** (`D:\dsa-temp\phase1-browser\phase1.db`, preko promenljive okruženja `ConnectionStrings__DefaultConnection`). Lokalna baza projekta nije menjana, što je potvrđeno MD5 heševima fajlova `.db`, `-wal` i `-shm` pre i posle provere.
- Sve 4 migracije su primenjene na praznu bazu pri startu.
- Otpremanje `syft-go-module-1.7.json`:
  - poruka „SBOM je uspešno uvezen. Broj sačuvanih komponenti: 1.“;
  - CycloneDX verzija 1.7;
  - „Podaci o zavisnostima: Ne (dubina je nepoznata)“;
  - upozorenje o nedostajućoj sekciji `dependencies`.
- Stranica Komponente za taj uvoz:
  - statistika: 1 komponenta, 0 direktnih, 0 tranzitivnih, 1 izolovana;
  - „Veze: 0 · Najveća dubina: 0“;
  - u tabeli je dubina „—“, a položaj „Izolovana“.
- Otpremanje dokumenta sa `specVersion` „1.8“: HTTP 400 i poruka „Nepodržana CycloneDX verzija "1.8". Podržane verzije: 1.4, 1.5, 1.6, 1.7.“ Stranica za otpremanje navodi verzije 1.4–1.7.
- Desktop i mobilni prikaz (375 px): stranice rade i stranica nema horizontalno skrolovanje. **Uočeno:** na mobilnom prikazu duga verzija korena (Syft digest od 78 znakova) na stranici Detalji uvoza prelazi desnu ivicu kartice. Ne lomi se u novi red. Ostavljeno za Fazu 2 (CSS).
- Konzola browsera: bez grešaka aplikacije.
- OSV provera za Syft uvoz nije pokretana u browseru (nije cilj Faze 1).

## Faza 2: dizajn sistem, kontrast i pristupačnost (2026-12-06)

### Merenje kontrasta pre izmena

Kontrast je izračunat po WCAG 2.1 formuli. Pragovi su 4.5 : 1 za tekst i 3 : 1 za grafičke elemente i fokus. Bootstrap boje koje koristimo (linkovi, dugmad, bedževi, `text-muted`) već su zadovoljavale AA i nisu menjane.

| Element | Boja pre | Odnos pre | Boja posle | Odnos posle |
|---|---|---|---|---|
| Naslovi sekcija u meniju, stavke „uskoro“ (tamna pozadina; stavke „uskoro“ su kasnije uklonjene) | `#64748b` | 3.75 (tekst) ✗ | `#94a3b8` | 6.96 ✓ |
| Izolovani čvor u grafu, tačka u legendi, ivica kartice | `#94a3b8` | 2.51 (grafika) ✗ | `#64748b` | 4.67 ✓ |
| Grane grafa | `#cbd5e1` | 1.46 (grafika) ✗ | `#7c8aa0` | 3.43 ✓ |
| Oznaka izabranog čvora | `#38bdf8` | 2.10 (grafika) ✗ | `#0d6efd` | 4.41 ✓ |
| Obris fokusa na tamnom meniju | Bootstrap senka 25 % | 1.33 ✗ | `#38bdf8` obris | 8.33 ✓ |

### `Ui/DesignTokenContrastTests.cs` (26 testova, bez baze)

Test čita `:root` tokene iz pravog `wwwroot/css/site.css`. Test projekat ga kopira u izlazni folder (`Ui/site.css`).

| Test | Šta proverava |
|---|---|
| `ContrastFormula_MatchesKnownValues` (3 slučaja) | formula daje poznate vrednosti: crno/belo 21, ista boja 1, `#767676`/belo 4.54 |
| `TextColours_MeetWcagAA` (9 parova) | tekst ≥ 4.5 : 1 (glavni tekst, sekundarni i prigušeni tekst, meni, akcenat, oznaka „DSA“, natpisi u grafu) |
| `GraphicalObjects_MeetWcag3To1` (13 parova) | čvorovi svih 5 položaja, grane, ciklične grane, izabrani čvor, legenda, obrisi fokusa ≥ 3 : 1 |
| `PositionColours_AreDistinct` | 5 boja položaja su međusobno različite |

Ako neko kasnije promeni token u preslabu boju, test pada. Na primer, stara vrednost `--app-sidebar-muted: #64748b` daje 3.75 : 1, pa bi `TextColours_MeetWcagAA` pao.

**Šta ovaj test NE pokriva:**
- boje iz Bootstrap-a (proverene ručno, tabela iznad);
- poluprovidne pozadine (npr. aktivna stavka menija; ručno izračunato 6.32 : 1);
- tekst u slikama;
- stvarni prikaz u browseru (to je pokriveno ručnom proverom ispod).

### Ručna provera u browseru (Faza 2, privremena baza)

Provera je rađena na privremenoj bazi iz Faze 1 (`D:\dsa-temp\phase1-browser\phase1.db`), u koju je dodat uvoz `graph-complex.json`. Lokalna baza projekta nije menjana (MD5 heševi pre i posle su isti), a `.claude/launch.json` je vraćen na stanje iz HEAD-a.

- **Desktop:**
  - meni ima naslove sekcija i stavke „uskoro“ u boji `rgb(148,163,184)` (`#94a3b8`);
  - aktivna stavka ima `aria-current="page"` (tačno jedna na stranici);
  - graf `graph-complex.json` crta grane u novoj, vidljivoj boji; izolovani čvorovi su tamniji, a ciklična grana je i dalje crvena isprekidana;
  - CSS tokeni su ispravno pročitani u browseru (`--pos-isolated=#64748b`, `--graph-edge=#7c8aa0`).
- **Tastatura:**
  - prvi Tab prikazuje link „Preskoči na sadržaj“ sa plavim obrisom;
  - sledeći Tab-ovi prikazuju svetloplav obris na stavkama menija;
  - Enter na redu tabele bira komponentu (`left-pad`), a čvor dobija plavi obris.
- **Mobilni prikaz (375 px):**
  - Syft digest u verziji korena na stranici Detalji uvoza sada se prelama unutar kartice (desna ivica vrednosti 351 px, kartice 360 px);
  - nijedan `dd` u panelima ne izlazi iz kartice.
- **Horizontalno skrolovanje na 375 px:** nema ga na 8 stranica: Kontrolna tabla, Projekti, Otpremanje SBOM-a, Detalji uvoza #1 i #2, Komponente #1 i #2, stranica 404. Nijedna kartica, panel ni poruka ne izlazi iz ekrana.
- **Mobilni meni** se otvara dugmetom „Meni“; tekst je čitljiv.
- **Konzola:** nema JavaScript grešaka. Prijavljeni su samo HTTP 400 i 404, koje su namerno izazvane (odbijen SBOM 1.8 i nepostojeća stranica), i jedna stara greška navigacije iz Faze 1.

## Faza 3: merenje performansi (2026-12-06)

### Postupak

- **Baza:** samo zasebna privremena SQLite baza `D:\dsa-temp\phase3\perf.db`, nova i prazna (sve 4 migracije su primenjene pri startu). Lokalna baza projekta nije dirana: MD5 heševi fajlova `.db`, `-wal` i `-shm` isti su pre i posle. Privremena konfiguracija u `.claude/launch.json` je posle merenja vraćena na stanje iz HEAD-a.
- **Aplikacija:** `Release` build, okruženje `Production` (bez opširnog logovanja), `http://localhost:5062`. Računar ima 4 logička procesora, .NET 8.0.3.
- **SBOM fajlovi:** sintetički, generisani u browseru, nisu sačuvani u projektu; nazivi paketa su `dsa-perf-synthetic-N`.
  - Oblik grafa: koren → komponente 0–19; komponenta *i* → 20+3*i*, 21+3*i*, 22+3*i* (stablo); svaka 10. komponenta ima i drugog roditelja (*i* → *i*+1).
  - U generatoru za merenje su bile i povratne grane *i* → *i*/2, ali one **ne prave ciklus**, jer *i*/2 nije predak čvora *i*. Ovu grešku je otkrio automatski test. U testu `LargeSbomImportTests` povratna grana zato vodi do roditelja, pa nastaje 10 pravih ciklusa.
- **Vreme:** meri se u browseru (`fetch` + `performance.now()`), 3 ponavljanja po stranici. Uvoz je mereno kao „POST + preusmerenje na Detalje“. Vreme samog uvoza je procena: ukupno vreme minus vreme učitavanja Detalja.
- **Memorija:** radni skup (*working set*) procesa servera, iz Windows-a (`Get-Process`).
- **OSV provera nije merena:** 10.000 upita prema javnom servisu OSV.dev bilo bi opterećenje tuđeg servisa, a sintetički paketi ionako ne postoje.

### Uvoz

| SBOM | Veličina | Veze | POST + Detalji | Procena samog uvoza |
|---|---|---|---|---|
| 1.000 komponenti (prvi zahtev, „hladan“ start) | 263 KB | da | 1.980 ms | — (uključuje JIT zagrevanje) |
| 1.000 komponenti (ponovljeno) | 263 KB | da | 438 ms | ~360 ms |
| 5.000 komponenti | 1,3 MB | da | 3.603 ms | ~3,2 s |
| 10.000 komponenti (maksimum, `MaxComponents`) | 2,6 MB | da | 6.249 ms | ~5,3 s |
| 10.000 komponenti | 1,6 MB | ne | 4.309 ms | ~3,5 s |

**Memorija servera:**
- pri startu: 107 MB;
- posle 5 uvoza: 306 MB (vrh 344 MB);
- posle 40 učitavanja Detalja za 10.000 komponenti: 484 MB (vrh 580 MB).

Rast se zaustavlja i ne raste sa brojem zahteva, pa ne ukazuje na curenje memorije. To je ponašanje .NET *Server GC*-a, koji memoriju oslobađa lenjo. Privremena baza posle 5 uvoza: 3,8 MB + 4,1 MB WAL.

**Zaključak za uvoz:** ~5 s za najveći dozvoljeni SBOM je jednokratna radnja sa indikatorom učitavanja. To nije problem koji opravdava promenu koda (pravilo: optimizovati samo dokazan problem). Moguća kasnija optimizacija je merenje koraka (parsiranje, graf, `SaveChanges`) i eventualno brži upis, ali to nije urađeno.

### Stranice pre optimizacije

| Stranica | Veličina odgovora | Vreme servera + prenos (3×) | DOM elemenata | Ponovni raspored (*relayout*) |
|---|---|---|---|---|
| Detalji uvoza, 1.000 komponenti | 649 KB | 96 / 69 / 82 ms | — | — |
| Detalji uvoza, 5.000 | 3,2 MB | 348 / 375 / 367 ms | — | — |
| Detalji uvoza, 10.000 | **6,4 MB** | 828 / 931 / 934 ms | **100.104** | **749 ms** |
| Komponente, 10.000 (HTML) | 14 KB | 384 / 316 / 221 ms | 90.216 (posle JS tabele) | **1.123 ms** |
| `/Components/GraphData`, 10.000 | 5,5 MB JSON | 787 / 383 / 455 ms | — | — |
| Kontrolna tabla | 8 KB | 36 / 28 / 25 ms | — | — |
| Projekti | 6 KB | 28 / 8 / 8 ms | — | — |

Detalji uvoza za 10.000 komponenti u browseru:
- `load` posle 1.124 ms;
- visina stranice 535.788 px;
- skok na kraj stranice traje 1.150 ms do sledećeg okvira (*frame*).

**Problem je dokazan:** svaki ponovni raspored (promena veličine prozora, rotacija telefona) zamrzne stranicu na 0,75–1,1 s, a stranica Detalji šalje 6,4 MB HTML-a. Graf sa više od 1.500 čvorova se ionako ne crta automatski (postojeće pravilo iz Dana 3), pa crtanje grafa nije mereno.

### Optimizacija (samo za dokazan problem)

1. **Detalji uvoza: paginacija na serveru**, 100 redova po stranici (`?page=N`).
   - Zbir provere (brojevi po statusu, potvrđeni nalazi) i dalje se računa iz **svih** komponenti.
   - Neispravan broj stranice (0, negativan, prevelik, `abc`) svodi se na ispravnu stranicu i nikad ne izaziva grešku.
2. **Komponente: tabela prikazuje najviše 200 redova** koji odgovaraju filterima, uz dugme „Prikaži još 200“.
   - Redovi se prave tek kada se prvi put prikažu.
   - Promena filtera vraća prikaz na prvih 200 redova.
   - Statistika, filteri, graf i panel detalja rade nad svim podacima kao i ranije.

Nije menjana arhitektura, servisi ni upiti. Nema novih biblioteka.

### Stranice posle optimizacije (ista baza, isti fajlovi)

| Stranica | Veličina | Vreme (3×) | DOM elemenata | Relayout |
|---|---|---|---|---|
| Detalji uvoza, 10.000, stranica 1 | **72 KB** (bilo 6,4 MB) | 836 / 654 / 518 ms (prvi zahtev posle starta) | — | — |
| Detalji uvoza, 10.000, stranica 50 (u browseru) | 72 KB | `load` 673 ms | **1.113** (bilo 100.104) | **7 ms** (bilo 749) |
| Detalji uvoza, 10.000, 20 uzastopnih stranica | 72 KB | **prosek 324 ms** | — | — |
| Detalji uvoza, `?page=999`, `?page=-1`, `?page=abc` | 72 KB | ~330 ms, HTTP 200 | — | — |
| Detalji uvoza, 5.000 | 72 KB | 116 / 121 / 121 ms | — | — |
| Detalji uvoza, 1.000 | 72 KB | 29 / 25 / 24 ms | — | — |
| Komponente, 10.000 | — | `load` 414 ms, GraphData gotov za 754 ms | **2.017** (bilo 90.216) | **13 ms** (bilo 1.123) |

Funkcionalna provera na stranici Komponente (10.000 komponenti):
- **na početku:** „Prikazano prvih 200 od 10000 komponenti koje odgovaraju filterima (ukupno 10000)“;
- **„Prikaži još 200“:** prikazuje 400 redova;
- **filter „Najveća dubina = 2“:** 80 redova (20 + 60) i dugme se skriva;
- **„Poništi“:** vraća prikaz na 200 redova;
- **klik na red:** popunjava panel detalja i označava red;
- **uvoz sa 1.000 komponenti:** graf se i dalje crta.

Na mobilnom prikazu (375 px) navigacija po stranicama staje u ekran (desna ivica 340 px) i nema horizontalnog skrolovanja. U konzoli nema novih JavaScript grešaka.

**Šta je ostalo:** Detalji uvoza za 10.000 komponenti i dalje traju ~330 ms na serveru. Razlog je to što se, radi tačnog zbira, učitavaju sve komponente sa nalazima, a prikazuje se samo 100. Za sadašnje granice to je prihvatljivo. Moguća kasnija optimizacija je računanje zbira SQL upitom i učitavanje samo jedne stranice.

### Novi automatski testovi (Faza 3)

| Fajl | Testovi | Šta proverava |
|---|---|---|
| `Ui/PaginationTests.cs` | 18 | granice stranica (prva, druga, poslednja puna i delimična), svođenje neispravnog broja stranice (0, negativan, `int.MinValue`, prevelik, `int.MaxValue`), prazna lista, prethodna/sledeća, neispravna veličina stranice, isecanje stranice; `ImportDetailsViewModel`: zbir broji **sve** komponente (250), a stranica ima 100; koren nije u tabeli |
| `Sbom/LargeSbomImportTests.cs` | 2 | uvoz SBOM-a sa 10.000 komponenti (maksimum): sve komponente, 11.010 grana, sve dubine poznate, 20 direktnih; `ComponentGraphService`: 10.001 čvor, 20 direktnih, 9.980 tranzitivnih, 10 ciklusa. Vreme se namerno **ne** proverava, jer zavisi od računara. |

## Faza 4: skor rizika (2026-12-06)

### Novi automatski testovi

- `Risk/CvssCalculatorTests.cs` (42 slučaja):
  - 13 v3.1, 3 v3.0 i 8 v2 vektora sa **objavljenim** skorovima (npr. 9.8, 10.0 Log4Shell, 7.2 lodash CVE-2021-23337, 7.5 Heartbleed v3.0, 5.0 Heartbleed v2, 9.3 Log4Shell v2);
  - vremenske i okruženjske metrike se ignorišu;
  - v4 vraća „nepoznat“ uz verziju 4.0;
  - 14 neispravnih vektora vraća „nepoznat“: prazan, nepotpun, nepoznata vrednost, ponovljena metrika, nepoznata metrika, `/` na kraju, mala slova u prefiksu, `CVSS:2.0/`, nepotpun v2;
  - razlika Roundup funkcije između v3.0 i v3.1.
- `Risk/RiskScoringServiceTests.cs` (28 slučajeva):
  - dubina 1/2/3/7 → faktor 1.00/0.85/0.70/0.70, rizik 9.8/8.3/6.9/6.9;
  - tačno zaokruživanje: 7.5 × 0.7 = 5.3, a ne 5.2;
  - nepoznata dubina, SBOM bez `dependencies` i korenska komponenta → „Nepoznata izloženost“, bez skora;
  - bez CVSS-a (null, v4, neispravan vektor) → bez skora, a izloženost je i dalje procenjena;
  - podesivi faktori se zaista koriste; neispravni faktori (0, 1.5, −0.1, NaN) se odbijaju;
  - podrazumevani faktori odgovaraju specifikaciji;
  - granice kategorija (0.0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0);
  - računanje ne menja `Vulnerability.CvssScore` ni `CvssVector`;
  - view model računa skor samo za nalaze sa prikazane stranice.

Ukupno: **403 testa, svi prolaze** (pre Faze 4 ih je bilo 333). Build: 0 upozorenja, 0 grešaka.

### Ručna provera u browseru (privremena baza)

- Baza: nova `D:\dsa-temp\phase4\phase4.db` (migracije primenjene od nule). Heševi prave baze (`dependency-analyzer.db`, `-shm`, `-wal`) su isti pre i posle provere. `launch.json` je vraćen u stanje iz HEAD-a.
- Uvezen je `Samples/graph-complex.json` i pokrenuta je **stvarna** OSV provera: 11 upita, 6 komponenti sa ranjivostima, 23 nalaza.
- Rezultat:
  - direktne zavisnosti (lodash, express, Newtonsoft.Json) imaju faktor 1.00;
  - body-parser i qs (dubina 2) imaju faktor 0.85; na primer CVSS 7.5 daje rizik 6.4 (Srednji);
  - `requests` (nepovezan sa korenom) ima „Nepoznata izloženost“ i „Rizik: nije izračunat (izloženost je nepoznata)“, a CVSS se i dalje prikazuje;
  - jedan PYSEC zapis bez vektora ima „CVSS: nepoznat (CVSS vektor nije dostupan.)“.
- Skorovi izračunati iz stvarnih vektora poklapaju se sa objavljenim vrednostima. Primeri: `AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` daje 7.2, `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` daje 8.1, a `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L` daje 6.5.
- Mobilni prikaz (375 px): linije rizika se prelamaju unutar ćelije, stranica nema horizontalno prelivanje. Konzola nema novih grešaka.
- **Uočeno, nije uzrokovano Fazom 4:** pri širini od oko 1024 px tabela komponenti je šira od kartice (721 px prema 685 px), pa se skroluje horizontalno. Širinu određuje postojeći red sa nalazom (`text-nowrap`): ista je i kada se linije rizika sakriju. Biće rešeno na stranici Ranjivosti (Faza 4A).

## Faza 4A: Ranjivosti i ručna verifikacija (2026-12-06)

### Novi automatski testovi (33)

- `Vulnerabilities/VulnerabilityGroupingTests.cs` (15):
  - isti CVE → ista grupa;
  - **sličan opis, a različit CVE → različite grupe**; isti opis bez CVE-a → različite grupe;
  - nadskup CVE-a → druga grupa (nema lančanja);
  - normalizacija (mala slova, razmaci, CVE kao OSV ID); neispravni „CVE“ alijasi se ignorišu;
  - grupisanje ne menja zapise;
  - verzije sa ispravkom: samo za isti paket, GIT opsezi se preskaču, redosled bez duplikata, `null` kada ih nema, skraćivanje na cele vrednosti.
- `Vulnerabilities/VulnerabilityReportAndVerificationTests.cs` (17; od Faze 6.5 podeljeno na `VulnerabilityReportServiceTests` i `FindingVerificationServiceTests`):
  - grupa GHSA + PYSEC zadržava oba zapisa;
  - sortiranje po riziku, a grupa bez skora ide na kraj;
  - različiti uvozi se ne mešaju; isti opis ne spaja grupe;
  - filteri rizika (4 slučaja), izloženosti, verifikacije i pretrage (alias i ime komponente);
  - detalji: cela grupa, putanja od korena i verzija sa ispravkom; nepostojeći uvoz ili zapis → `null`;
  - verifikacija: upis statusa, obrazloženja i datuma bez promene OSV podataka; neispravan unos se odbija (4 slučaja) i ništa se ne menja; predugačko obrazloženje; vraćanje na „Neverifikovano“; nepostojeći nalaz.
- `Osv/VulnerabilityScanServiceTests.cs` (+1): verzija sa ispravkom se čita iz OSV opsega, a ručna verifikacija ostaje posle ponovne provere.

Ukupno: **436 testova, svi prolaze** (pre Faze 4A ih je bilo 403). Build: 0 upozorenja, 0 grešaka.

### Ručna provera u browseru (privremena baza)

- **Baza:** kopija privremene baze iz Faze 4 (`D:\dsa-temp\phase4a\phase4a.db`). Heševi prave baze su isti pre i posle provere, a `launch.json` je vraćen u stanje iz HEAD-a.
- **Ponovljena stvarna OSV provera:** popunjene su verzije sa ispravkom (npr. lodash CVE-2021-23337 → 4.17.21).
- **Ranjivosti:**
  - 23 OSV zapisa čine 19 grupa;
  - četiri CVE-a paketa `requests` imaju po dva zapisa (GHSA + PYSEC) u istoj grupi, sa oznakom „2 zapisa, isti CVE“;
  - lista je sortirana po riziku (8.1, 7.5, 7.2, …), a četiri grupe `requests` bez skora rizika su na kraju;
  - filteri su provereni: Verifikacija = Potvrđeno, Izloženost = Nepoznata, pretraga „qs“; neispravni parametri daju 200, a nepostojeća ranjivost 404.
- **Detalji ranjivosti:**
  - prikazani su izvorni OSV zapisi i za svaku komponentu: putanja `graph-demo-app@1.0.0 → lodash@4.17.20`, procenjena izloženost uz napomenu da ne dokazuje izvršavanje, CVSS, rizik, verzija sa ispravkom i datumi OSV provere;
  - kod `requests` se vide oba zapisa i „Nepoznata izloženost“.
- **Verifikacija:**
  - „Potvrđeno“ sa praznim obrazloženjem je odbijeno porukom, a status je ostao „Neverifikovano“;
  - sa obrazloženjem koje sadrži `<script>alert(1)</script>` verifikacija je sačuvana, tekst je prikazan kao tekst (0 ubačenih `<script>` elemenata), a CVSS je ostao 7.2.
- **Detalji uvoza:** 23 linka „detalji“ ka novoj stranici. Tabela komponenti pri širini od 1024 px sada staje u karticu (685 px, ranije 721 px).
- **Mobilni prikaz (375 px):** lista i detalji nemaju horizontalno prelivanje.
- **Greške:** nema serverskih grešaka; jedina greška u konzoli je 404 iz namerne provere nepostojeće ranjivosti.

## Faza 5: Graf zavisnosti (2026-12-06)

### Novi automatski testovi (36)

- `Vulnerabilities/NodeVulnerabilityStateTests.cs` (16, bez baze; od Faze 6.5: `Graph/NodeVulnerabilityStateTests.cs`): pravilo boje čvora.
  - jedan nalaz → kategorija njegovog rizika (4 slučaja: 9.8, 7.5, 5.3, 2.0);
  - odlučuje najveći **rizik**, a ne CVSS (9.8 na dubini 3 = 6.9 < 7.5 direktno);
  - bez CVSS-a, CVSS v4 ili sa nepoznatom dubinom → `noScore`, nikad `noKnown`;
  - nalaz sa skorom ima prednost nad nalazom bez skora;
  - odbačeni nalazi ne boje čvor; samo odbačeni → `rejectedOnly`; potvrđeni se računaju;
  - bez nalaza: `noKnown` samo posle uspešne provere; svih 5 ostalih statusa → `unknown`;
  - koren je uvek `root`.
- `Vulnerabilities/VulnerabilityReportAndVerificationTests.cs` (+3, pravi SQLite u memoriji; od Faze 6.5: `Graph/ComponentVulnerabilitySummaryTests.cs`): `GetComponentSummariesAsync` vraća stanje, oba OSV zapisa i najveći rizik po komponenti samo za traženi uvoz; odbačen nalaz ne podiže stanje, ali ostaje u listi; nepostojeći uvoz → prazna lista.
- `Ui/DesignTokenContrastTests.cs` (+17): 8 novih boja stanja ima kontrast od najmanje 3 : 1 na pozadini grafa i na kartici (16 slučajeva), a sve boje stanja su međusobno različite.

Ukupno: **472 testa, svi prolaze** (pre Faze 5 ih je bilo 436). Build: 0 upozorenja, 0 grešaka.

### Ručna provera u browseru (privremena baza)

- **Baza:** kopija baze iz Faze 4A (`D:\dsa-temp\phase5\phase5.db`). Heševi prave baze su isti pre i posle provere, a `launch.json` je vraćen u stanje iz HEAD-a.
- **Uvoz #1 (`graph-complex.json`, skeniran):**
  - nacrtano 12 od 12 čvorova; stanja: lodash i Newtonsoft.Json „Visok“, express, body-parser i qs „Srednji“, requests „rizik nije izračunat“ (nepoznata dubina), ostali „nema poznatih ranjivosti“;
  - klik na čvor qs: istaknuti su susedi, a panel prikazuje dubinu 2, roditelje express i body-parser, putanju `graph-demo-app → express → qs` i 5 nalaza sa linkovima ka Detaljima ranjivosti;
  - pretraga „lodash“ + Enter bira čvor; lodash prikazuje i ručno potvrđen nalaz (CVE-2021-23337);
  - requests: dubina „Nepoznata: graf ne sadrži deklarisanu putanju od korenske komponente“, „rizik nije izračunat · Nepoznata izloženost“;
  - filteri: „Samo ranjive…“ → 7 od 12; „Nepoznata dubina“ → 5 od 12; bez „nema poznatih“ → 2 od 12; „Poništi“ → 12 od 12.
- **Uočeno i ispravljeno tokom provere:** napomena „komponenta trenutno nije nacrtana“ se nije pojavljivala kada filter sakrije već izabranu komponentu; sada se osvežava posle svakog crtanja.
- **Veliki graf (sintetički SBOM, 2001 čvor, bez OSV provere):** fokus režim je uključen od početka i prikazuje poruku da nema ranjivih komponenti; posle isključivanja graf se ne crta (poruka i dugme); crtanje na zahtev traje oko 1,2 s.
- **Mobilni prikaz (375 px):** bez horizontalnog prelivanja; graf je 343 × 420 px.
- **Stranica Komponente** posle izdvajanja `graph-common.js`: graf se i dalje crta, bez grešaka.
- **Greške:** `/Graph?runId=999` i `/Graph/Data?runId=999` → 404; svi ostali zahtevi 200; nema JS grešaka.

## Faza 5A: Preporuke i Istorija analiza (2026-12-06)

### Novi automatski testovi (30)

- `Reports/RecommendationServiceTests.cs` (14):
  - verzija sa ispravkom iz OSV-a → preporuka „OSV podatak“ koja ne tvrdi da je ažuriranje bezbedno, a verzija je tačno ona iz OSV-a;
  - bez verzije sa ispravkom → nema preporuke za ažuriranje, samo heuristički predlozi;
  - delimična ispravka („1 od 2“); više verzija → napomena o granama;
  - tranzitivna zavisnost → predlog za direktnu zavisnost na putanji; direktna → bez tog predloga;
  - nepoznata dubina → pregled putanje i ručna procena;
  - neverifikovan visok rizik → ručna verifikacija; potvrđen → ne;
  - ranije pronađen nalaz → ponovna provera;
  - odbačeni nalazi su isključeni; samo odbačeni → nema preporuke;
  - sa bazom (pravi SQLite u memoriji): redosled po riziku (komponenta bez skora na kraju), broj neuspelih provera, filter ispravke, servis ne menja podatke, nepostojeći uvoz i prazna baza.
- `Reports/AnalysisHistoryServiceTests.cs` (16):
  - `DetermineScanState`: 11 slučajeva (samo uvoz, prekinuta, završena sa paketima bez upita, neuspela, nepotpuna, nijedna sa upitom);
  - sa bazom: svi uvozi, najnoviji prvi, sa brojevima (komponente bez korena, zavisnosti, 2 OSV zapisa i 3 nalaza);
  - stariji uvoz bez novih podataka (zavisnosti nepoznate, „Samo uvoz“);
  - filter po projektu, nepostojeći projekat, neispravna stranica, paginacija (28 uvoza → 2 stranice);
  - servis samo čita.

Ukupno: **502 testa, svi prolaze** (pre Faze 5A ih je bilo 472). Build: 0 upozorenja, 0 grešaka.

### Ručna provera u browseru (privremena baza)

- **Baza:** kopija baze iz Faze 5 (`D:\dsa-temp\phase5a\phase5a.db`). Server je pokrenut sa `Osv__BaseUrl=http://127.0.0.1:9/` (namerno nedostupan OSV), da bi se dobila stvarna neuspela provera. Heševi prave baze su isti pre i posle provere, a `launch.json` je vraćen u stanje iz HEAD-a.
- **Istorija analiza:**
  - tri različita stanja: #3 „OSV provera nije uspela“ (odgovor 0, neuspešno 2, OSV zapisi „nepoznato“), #2 „Samo uvoz – OSV provera nije pokrenuta“ (2000 komponenti, OSV zapisi „—“), #1 „OSV provera završena“ (11 komponenti, 11 zavisnosti, 23 zapisa i 23 nalaza);
  - linkovi Detalji uvoza, Ranjivosti i Preporuke vraćaju 200; filter projekta daje 1 red; neispravni parametri daju 200.
- **Preporuke (uvoz #1):**
  - 6 komponenti po riziku: lodash 8.1, Newtonsoft.Json 7.5, qs 6.4, body-parser 6.4, express 6.1, requests (rizik nije izračunat);
  - verzije sa ispravkom iz OSV-a uz svaki nalaz (npr. lodash CVE-2021-23337 → 4.17.21), a za qs napomena o više grana;
  - qs i body-parser imaju predlog „Ispitajte direktnu zavisnost express@4.17.1“;
  - requests ima „Pregledajte kako je paket uključen“ i „Ručno procenite nalaze bez skora rizika“;
  - link na Detalje ranjivosti vraća 200;
  - filter „OSV ne navodi ispravku“ → 0 od 6, sa porukom.
- **Preporuke za druge uvoze:** #3 prikazuje „Lista može biti nepotpuna… neuspešno 2“ i da nema aktivnih nalaza „ne mora da znači da ranjivosti nema“; #2 prikazuje „provera nije pokrenuta“; `runId=999` → 404.
- **Uočeno i ispravljeno tokom provere:**
  - neuspela provera je prikazivala „0 OSV zapisa“; sada piše „nepoznato“;
  - tabela istorije je bila šira od kartice pri 800 px; sada se oznake prelamaju, a dugmad su jedno ispod drugog;
  - na 375 px tabela je imala unutrašnje vodoravno skrolovanje; sada je svaki uvoz kartica sa oznakama polja;
  - tekst o više roditelja je ispravljen.
- **Mobilni prikaz (375 px):** Preporuke i Istorija bez vodoravnog prelivanja.
- **Greške:** jednom, odmah posle ponovnog pokretanja servera, EF Core je zabeležio grešku veze sa bazom za zahtev koji je browser prekinuo dok se server pokretao. Ponovljeni zahtevi rade, a greška se nije ponovila. U konzoli su samo očekivani 404 odgovori iz namernih provera.

## Vizuelni redizajn (2026-12-07)

### Novi automatski testovi (41)

- `Reports/RiskOverviewTests.cs` (21):
  - CVSS ozbiljnost i procenjeni rizik se broje odvojeno (9.8 na dubini 3 je „Kritičan“ po CVSS-u i „Srednji“ po riziku);
  - nedostajući CVSS daje „Bez CVSS-a“, a nikad broj;
  - nepoznata dubina zadržava CVSS, ali rizik nije izračunat;
  - SBOM bez zavisnosti daje samo „nepoznatu dubinu“;
  - ručno odbačeni nalazi su isključeni i posebno prebrojani;
  - granice kategorija i grupe dubine;
  - izbor uvoza preskače uvoze bez provere i sa neuspelom proverom.
- `Ui/DesignTokenContrastTests.cs` (+20):
  - teal tekst i beli tekst na teal dugmetu (4.5 : 1);
  - tekst na obojenim bedževima (svih 9 tonova, 4.5 : 1);
  - teal kao grafički element (3 : 1);
  - nove boje položaja na beloj površini;
  - teal nije boja ozbiljnosti.

Ukupno: **543 testa, svi prolaze** (pre redizajna 502). Build: 0 upozorenja, 0 grešaka.

### Ručna provera u browseru (privremena baza)

- Kopija baze iz Faze 5A u `D:\dsa-temp\redesign\` i prazna baza. Korisnička baza nije menjana (MD5 isti pre i posle). `launch.json` je samo privremeno dobio konfiguraciju za privremenu bazu i vraćen je u originalno stanje.
- **Kontrolna tabla:**
  - metrike i raspodela za uvoz #1 (CVSS: Visok 6, Srednji 13, Nizak 3, Bez CVSS-a 1; rizik: Visok 3, Srednji 9, Nizak 3, Nije izračunat 8);
  - matrica dubina × ozbiljnost;
  - poslednji uvoz (#3) sa stanjem „OSV provera nije uspela“.
- **Prazna baza:** kontrolna tabla, Graf i Ranjivosti prikazuju prazno stanje sa dugmetom „Otpremi SBOM“.
- **Graf zavisnosti:** izbor komponente `qs` preko pretrage ističe putanju „graph-demo-app → express → qs“ (teal); legenda i filter čipovi rade; konzola bez grešaka.
- **Širine:**
  - 1440 px, 768 px i 375 px;
  - stranice: Kontrolna tabla, Graf, Komponente, Ranjivosti, Detalji ranjivosti, Preporuke, Istorija, Projekti, Otpremanje, Detalji uvoza;
  - `scrollWidth` stranice nije veći od širine prozora ni na jednoj;
  - mobilni meni se otvara.
- **Pronađeno i ispravljeno:** na 768 px tabela Istorije je bila pomerena ulevo, jer se pravilo „tabela do ivice panela“ primenilo i na panel bez paddinga (`p-0`). Pravilo sada preskače takve panele.
- **Konzola:** bez grešaka. Server log ima samo poznato upozorenje o HTTPS portu.
- **Nije izazvano u browseru:** dugme „Proveri ranjivosti“ na kontrolnoj tabli nije kliknuto, da se ne bi slali pravi upiti na OSV.dev. Forma je ista kao na stranici Detalji uvoza (POST sa antiforgery tokenom).

## Rezultati

| Datum | Komanda | Rezultat |
|---|---|---|
| 2026-12-04 | `dotnet test` | **12 prošlo, 0 palo, 0 preskočeno** |
| 2026-12-05 | `dotnet test` | **93 prošlo, 0 palo, 0 preskočeno** (Dan 1: 12, Dan 2: 81) |
| 2026-12-05 | `dotnet test DependencySecurityAnalyzer.sln` posle migracije na .NET 8 | **93 prošlo, 0 palo, 0 preskočeno** (net8.0) |
| 2026-12-06 | `dotnet test DependencySecurityAnalyzer.sln` posle clean + restore + build (Dan 3) | **168 prošlo, 0 palo, 0 preskočeno** (Dan 1: 12, Dan 2: 81, Dan 3: 75) |
| 2026-12-06 | `dotnet build` + `dotnet test DependencySecurityAnalyzer.sln` posle lokalizacije | **168 prošlo, 0 palo, 0 preskočeno**; build 0 upozorenja, 0 grešaka |
| 2026-12-06 | `dotnet build` + `dotnet test DependencySecurityAnalyzer.sln` (Dan 4) | **269 prošlo, 0 palo, 0 preskočeno** (168 postojećih + 101 novi); build 0 upozorenja, 0 grešaka; `dotnet ef migrations has-pending-model-changes` → nema razlika |
| 2026-12-06 | `dotnet build` + `dotnet test DependencySecurityAnalyzer.sln` (Faza 0, posle audita Dana 4) | **274 prošlo, 0 palo, 0 preskočeno** (269 + 5 testova iz audita) |
| 2026-12-06 | `dotnet build --no-incremental` + `dotnet test DependencySecurityAnalyzer.sln` (Faza 1) | **287 prošlo, 0 palo, 0 preskočeno** (274 + 1 slučaj `1.7` + 12 Syft testova); build 0 upozorenja, 0 grešaka |
| 2026-12-06 | `dotnet build --no-incremental` + `dotnet test DependencySecurityAnalyzer.sln` (Faza 2) | **313 prošlo, 0 palo, 0 preskočeno** (287 + 26 testova kontrasta); build 0 upozorenja, 0 grešaka; `git diff --check` bez grešaka |
| 2026-12-06 | `dotnet build --no-incremental` + `dotnet test DependencySecurityAnalyzer.sln` (Faza 3) | **333 prošlo, 0 palo, 0 preskočeno** (313 + 18 paginacija + 2 veliki SBOM); build 0 upozorenja, 0 grešaka; `git diff --check` bez grešaka |
| 2026-12-06 | isto (Faza 4) | **403 prošlo** (333 + 70) |
| 2026-12-06 | isto (Faza 4A) | **436 prošlo** (403 + 33) |
| 2026-12-06 | isto (Faza 5) | **472 prošlo, 0 palo, 0 preskočeno** (436 + 36); build 0 upozorenja, 0 grešaka |
| 2026-12-06 | isto (Faza 5A) | **502 prošlo, 0 palo, 0 preskočeno** (472 + 30); build 0 upozorenja, 0 grešaka |
| 2026-12-07 | isto (vizuelni redizajn) | **543 prošlo, 0 palo, 0 preskočeno** (502 + 41); build 0 upozorenja, 0 grešaka |
| 2026-12-07 | isto (Faza 6, grafikoni) | **549 prošlo, 0 palo, 0 preskočeno** (543 + 6); build 0 upozorenja, 0 grešaka |
| 2026-12-07 | isto (Faza 6, filter po komponenti) | **553 prošlo, 0 palo, 0 preskočeno** (549 + 4); build 0 upozorenja, 0 grešaka |
| 2026-12-07 | isto (Faza 6.5, sređivanje) | **552 prošlo, 0 palo, 0 preskočeno** (553 − 2 + 1); build 0 upozorenja, 0 grešaka |
| 2026-12-09 | isto (Faza 8, bezbednosno ojačavanje) | **581 prošlo, 0 palo, 0 preskočeno** (552 + 29); build 0 upozorenja, 0 grešaka |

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

## Faza 6: grafikoni (2026-12-07)

### Novi automatski testovi u `Reports/RiskOverviewTests.cs` (6, bez baze)

| Test | Šta dokazuje |
|---|---|
| `TopComponents_CountsTwoOsvRecordsOfTheSameCveOnce` | `GHSA` i `PYSEC` zapis istog CVE-a = 1 ranjivost, ali 2 nalaza (nema dvostrukog brojanja) |
| `TopComponents_LeavesRejectedFindingsOut` | odbačeni nalazi ne ulaze ni u broj ni u najviši rizik |
| `TopComponents_WithoutAnyRiskScore_IsNoScore_NotLow` | bez CVSS-a ili bez dubine → „Nije izračunat“, ne „Nizak“ ni 0 |
| `TopComponents_OrderedByCount_ThenRisk_ThenName_AndLimited` | redosled i ograničenje na 8 |
| `TopComponents_IsEmpty_WhenThereAreNoActiveFindings` | prazan grafikon kada nema aktivnih nalaza |
| `Distributions_CountEveryFindingOnce` | zbir svakog grafikona = broj aktivnih nalaza |

### Filter po tačnoj komponenti (dopuna Faze 6), `Vulnerabilities/VulnerabilityReportAndVerificationTests.cs` (4, pravi SQLite u memoriji; od Faze 6.5: `VulnerabilityReportServiceTests`)

| Test | Šta dokazuje |
|---|---|
| `ComponentFilter_ShowsOnlyThatComponent_EvenWhenTextSearchWouldMatchOthers` | pretraga „pollution“ vraća i lodash, a filter `ComponentId` samo qs; uvoz ostaje izabran |
| `ComponentFilter_KeepsBothOsvRecordsOfTheComponent_AndCombinesWithOtherFilters` | oba OSV zapisa istog CVE-a ostaju; pretraga koja pogađa celu grupu ne dovodi druge komponente; kombinacija sa filterom rizika |
| `ComponentFilter_ComponentOfAnotherImport_ShowsNothing_AndNoSelectedComponent` | ID komponente iz drugog uvoza → 0 nalaza, uvozi se ne mešaju |
| `ComponentFilter_MakesTheFilterActive` | filter po komponenti se računa kao aktivan filter |

Postojeći testovi iz redizajna i dalje pokrivaju izbor uvoza (neuspela provera se preskače, „nepoznato“ nije 0).

Napomena: prvi pokušaj testa sa CVE-om `CVE-2024-1` nije prošao, jer to nije ispravan CVE (posle godine dolaze bar 4 cifre), pa ga grupisanje s pravom ne prepoznaje. Ispravljeni su test podaci, ne kod.

### Ručna provera u browseru (privremena baza `D:\dsa-temp\redesign\`)

- **Desktop (800 px okno):** uvoz #1 (23 aktivna nalaza). Grafikon A: 0 / 3 / 9 / 3 i „Nije izračunat“ 8 (zbir 23). Grafikon C: direktne 7, dubina 2 8, dubina 3+ 0, nepoznata 8 (zbir 23). Grafikon B: qs 5, lodash 4, requests 4 (siva, rizik nije izračunat), body-parser 3, express 2, Newtonsoft.Json 1.
- **Tooltip** na `qs`: „Ranjivosti (CVE grupe): 5, Nalazi (OSV zapisi): 5, Najviši procenjeni rizik: Srednji, Dubina: tranzitivna (2)“.
- **Klik** na `qs` (posle dopune) → `/Vulnerabilities?runId=1&componentId=4`: izabran je i dalje uvoz #1, poruka „Prikazani su samo nalazi komponente qs 6.7.0 iz ovog uvoza.“, „Prikazano: 5 od 19 grupa“, svih 5 nalaza pripada `qs 6.7.0`. Link „Prikaži sve komponente“ vodi na `/Vulnerabilities?runId=1&page=1`. `componentId=999999` → „Izabrana komponenta nema nalaza u ovom uvozu“ i 0 grupa. `componentId=4&risk=High` → 0 grupa (najviši rizik za qs je Srednji). Konzola bez grešaka.
- **Tablet (768 px):** A i C jedan pored drugog, bez horizontalnog skrolovanja.
- **Mobilni (375 px):** grafikoni jedan ispod drugog (širina 313 px), oznake čitljive, duga imena skraćena sa „…“; `scrollWidth` = 375 (nema horizontalnog skrolovanja).
- **Prazna baza:** poruka „Još nema uvezenih SBOM dokumenata.“; nema canvas-a, Chart.js se ne učitava.
- Najnoviji uvoz (#3) ima neuspelu OSV proveru, pa grafikoni pokazuju uvoz #1, a zaglavlje to jasno kaže.
- Konzola browsera: bez poruka i grešaka.
- Korisnička baza nije menjana (MD5 tri fajla isti pre i posle); `.claude/launch.json` je vraćen u originalno stanje.

## Faza 6.5: sređivanje testova (2026-12-07)

Logika postojećih testova nije menjana; promenjeni su raspored, imena fajlova i način dobijanja vremena.

- **Premešteni fajlovi** (namespace prati folder):
  - `Osv/PackageUrlTests.cs` → `Sbom/` (testira `Services/Sbom/PackageUrl`);
  - `Services/DashboardServiceTests.cs` → `Reports/` (folder `Services/` u testovima više ne postoji);
  - `Vulnerabilities/NodeVulnerabilityStateTests.cs` → `Graph/` (klasa je u `Models/Graph/`).
- **Podeljen** `Vulnerabilities/VulnerabilityReportAndVerificationTests.cs` (24 testa, 3 teme):
  - `Vulnerabilities/VulnerabilityReportServiceTests.cs` (13): lista, grupisanje, filteri, filter po komponenti, detalji;
  - `Vulnerabilities/FindingVerificationServiceTests.cs` (8): ručna verifikacija;
  - `Graph/ComponentVulnerabilitySummaryTests.cs` (3): sažetak po komponenti za stranicu Graf zavisnosti;
  - zajednički podaci (`SeedAsync`, `CreateReport`, `ComponentIdOf`, CVSS vektori) su u `Vulnerabilities/VulnerabilityTestData.cs`, umesto da se kopiraju tri puta.
- **Preimenovan test:** `Day2Rule_ConflictingBomRefs_StillRejectsTheSbom` → `ConflictingBomRefs_AreRejected_EvenWithDependencies` (ime opisuje pravilo, a ne dan rada).
- **Uklonjena 2 testa** za uklonjeno nekorišćeno svojstvo `DashboardSummary.RecentAnalyses`: `RecentAnalyses_AreNewestFirst_AndLimited` i `NegativeRecentCount_Throws`.
- **`TimeProvider` umesto `Task.Delay(20)`:** `VulnerabilityScanService` je vreme provere uzimao direktno iz sistemskog sata, pa su testovi čekali 20 ms (8 mesta) da bi druga provera dobila kasnije vreme. Na Windows-u sat ume da se pomera u koracima od oko 15 ms, pa je to bilo blizu granice. Servis sada prima opcioni `TimeProvider` (isti obrazac kao `FindingVerificationService`; u aplikaciji je to sistemski sat), a testovi koriste `TestClock` i pomeraju ga za 1 minut. `TestClock` je zamenio i privatnu klasu `FixedTime` iz testova verifikacije.
- **Novi test:** `CheckTimestamp_ComesFromTheGivenClock` (`Osv/VulnerabilityScanServiceTests.cs`) proverava da vreme provere i `FirstDetectedAt` dolaze iz zadatog sata.

**Broj testova:** pre Faze 6.5 553; posle 552 (553 − 2 uklonjena + 1 novi). Spisak imena svih testova pre i posle je upoređen: osim navedenih promena, nijedan test nije izgubljen ni dodat.

## Faza 8: bezbednosni audit i ojačavanje (2026-12-09)

### Kako je rađen audit

- Prvi korak je bio **samo čitanje i merenje**: pregled koda, postojećih testova i dinamičke provere aplikacije.
- Aplikacija je pokretana direktno iz izgrađenog DLL-a u okruženju **Production**, na portu 5091, nad **privremenom kopijom baze** u `D:\dsa-temp\phase8\`. Prava baza i `.claude/launch.json` nisu otvarani ni menjani.
- OSV adresa je namerno postavljena na nedostupnu (`http://127.0.0.1:9/`, istek 3 s), pa nijedan podatak nije poslat na OSV.dev, a scenario „OSV nije dostupan“ je stvarno izveden.
- Ulazni fajlovi su generisani skriptom (neispravan UTF-8, UTF-16, skraćen JSON, 70 nivoa ugnježdavanja, 5 MB tačno i +1 bajt, preko 10 MB, 10.001 komponenta, lanci od 1.000 do 5.000, stabla od 1.000 do 10.000, XSS vrednosti, nepoznata polja) i slati pravom formom sa antiforgery tokenom (`curl`).
- Usklađenost migracija i modela proverena je privremenim programom u scratchpad-u (EF `IMigrationsModelDiffer`, baza u memoriji): **0 razlika**.

### Nalazi i novi automatski testovi (29)

| Nalaz | Kako je potvrđen | Novi testovi |
|---|---|---|
| S1: dug lanac zavisnosti ruši proces (stack overflow) | lanac od 1.000 je radio, 1.500 / 2.000 / 5.000 su srušili server; novi test je pre popravke srušio i test proces | `LargeSbomImportTests.LongDependencyChain_IsImportedWithoutStackOverflow` (lanac od 10.000: sve veze i dubine sačuvane) |
| S2: neispravan UTF-8 → HTTP 500 | `InvalidOperationException` u logu iz `CycloneDxParser` | `CycloneDxParserTests.InvalidUtf8_IsRejectedWithMessage` (3 slučaja: u `bomFormat`, u nazivu komponente, u `dependsOn`) |
| S3: bez bezbednosnih zaglavlja | `curl -I` | `Ui/SecurityHeadersTests`: `Apply_SetsAllSecurityHeaders`, `Policy_AllowsOnlyOwnScripts`, `View_HasNoInlineJavaScript` (15 prikaza; prikazi se kopiraju pored test DLL-a) |
| R1: bez interneta provera čeka svaki istek vremena | 1.000 komponenti → 510 s | `VulnerabilityScanServiceTests`: `RepeatedNetworkFailures_StopTheCheck_RemainingAreFailedNotSent` (Unavailable, Timeout), `NetworkFailuresSeparatedByAnswers_DoNotStopTheCheck`, `HttpErrors_DoNotStopTheCheck_BecauseOsvIsReachable`, `EarlyStop_CanBeTurnedOff`, nova poruka u `EveryFailureKind_HasOwnMessage` |
| R2: ceo OSV odgovor u memoriji pre provere limita | analiza koda (`PostAsJsonAsync` → `ResponseContentRead`) | `OsvClientTests`: `EndlessResponseWithoutLength_StopsAtLimit_WithoutBufferingEverything` (beskonačno telo bez `Content-Length`), `BodyThatNeverFinishes_IsTimeout` |
| R3: „Greška 0“ za fajl veći od 10 MB | ručno (`curl`) | nema automatskog testa (traži HTTP test host); provereno ručno posle popravke |

**Broj testova:** pre Faze 8 552; posle **581** (+29, nijedan uklonjen). Spisak imena pre i posle je upoređen.

### Provera posle popravki (nova privremena baza `phase8-fix.db`, Production)

| Provera | Pre | Posle |
|---|---|---|
| Lanac 1.500 / 2.000 komponenti | proces srušen | uvezeno za 2,0 s / 1,8 s |
| SBOM 5.000 / 10.000 (lanac) | proces srušen | uvezeno za 2,6 s / 4,5 s |
| Stablo 10.000 komponenti | 4,3 s | 3,9 s |
| Neispravan UTF-8 | HTTP 500 | 400 + „Fajl nije ispravno kodiran: očekuje se UTF-8 tekst.“ |
| Fajl > 10 MB | „Greška 0“ | „Greška 400 — … možda je prevelik ili neispravan.“ |
| OSV nedostupan | 1.000 komponenti: 510 s | 10.000 komponenti: 12 s, 13 poslatih upita, svih 10.000 „neuspešno“, nijedna „bez poznatih ranjivosti“ |
| Zaglavlja (`/`, statički fajl, 404) | samo `X-Frame-Options` na stranicama sa formom; `Server: Kestrel` | CSP, `nosniff`, `DENY`, `no-referrer` na svim odgovorima; nema `Server` zaglavlja |

### Ručna provera u browseru (posle popravki)

- 10 stranica (kontrolna tabla, projekti, otpremanje, detalji uvoza, komponente, graf, ranjivosti, detalji ranjivosti, preporuke, istorija) na **1440, 768 i 375 px**: bez horizontalnog overflow-a, grafikoni i graf se iscrtavaju, **nijedan CSP prekršaj** ni greška u konzoli.
- Graf lanca od 1.501 čvora: fokus režim, pa „ipak nacrtajte graf“ → nacrtano 1.501 od 1.501, bez greške.
- Mobilni meni (375 px) se otvara (`aria-expanded="true"`).
- Pokušaj da se stranice aplikacije učitaju u `<iframe>` sada blokira browser (`frame-ancestors 'none'`), što potvrđuje da zaštita od uokvirivanja radi.

### Šta nije pokriveno

- **HTTP/E2E testovi** (kontroleri, antiforgery, zaglavlja kroz pravi zahtev, R3): traže paket `Microsoft.AspNetCore.Mvc.Testing`, koji nije dodat bez odobrenja. Tokovi su provereni ručno.
- Pravi upiti ka OSV.dev nisu slati tokom audita (namerno).
- Istovremeni zahtevi (dva uvoza sa istim novim imenom projekta, dva skeniranja istog uvoza) analizirani su iz koda, nisu reprodukovani.
