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
| `Counts_MatchDatabase_AndRootIsNotCountedAsComponent` | brojevi odgovaraju bazi; koren (sama aplikacija) se ne broji kao zavisnost |
| `RecentAnalyses_AreNewestFirst_AndLimited` | poslednje analize su sortirane od najnovije i ograničene na zadati broj |
| `NegativeRecentCount_Throws` | neispravan ulaz se odbija |

## Rezultati

| Datum | Komanda | Rezultat |
|---|---|---|
| 2026-12-04 | `dotnet test` | **12 prošlo, 0 palo, 0 preskočeno** |
