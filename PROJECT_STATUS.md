# PROJECT STATUS — Dependency Security Analyzer

**Rok za predaju:** 14. decembar 2026.
**Poslednje ažuriranje:** 4. decembar 2026. (Dan 1)

## Završeni dani

- [x] **Dan 1 (2026-12-04):** okruženje, struktura projekta, modeli, baza, DI, osnovni Dashboard

## Završene funkcionalnosti

- Instalirani .NET 10 SDK (10.0.404) i Git (2.56.1)
- Solution `DependencySecurityAnalyzer.slnx` sa web i test projektom
- EF Core 10.0.15 + SQLite, migracija `InitialCreate`, automatska primena migracija na startu
- Domenski modeli: `Project`, `AnalysisRun`, `Component`, `Dependency`, `Vulnerability`, `Finding` + enumi
- Relacije, jedinstveni indeksi i pravila brisanja (OSV podaci zaštićeni od brisanja)
- DI: `AppDbContext`, `IDashboardService` → `DashboardService`
- Dashboard na engleskom sa stvarnim brojevima iz baze i praznim stanjem („No analyses yet.“)
- Responzivni layout sa bočnom navigacijom (budući moduli označeni sa *soon*)
- Generička stranica za grešku, bez stack trace-a
- `dotnet-ef` kao lokalni alat (`dotnet-tools.json`)
- 12 xUnit testova (baza + Dashboard servis)
- Dokumentacija na srpskom: README, Arhitektura, Algoritmi (plan), Testiranje, Odbrana

## Trenutno stanje aplikacije

- `dotnet build`: uspešan, 0 upozorenja, 0 grešaka
- `dotnet test`: **12/12 prošlo** (izvršeno 2026-12-04)
- Aplikacija se pokreće na `http://localhost:5062` i prikazuje Dashboard (provereno u browseru, desktop i mobilni prikaz, bez grešaka u konzoli)
- Git repozitorijum je inicijalizovan (grana `main`), ali **još nema commit-a**

## Poznati problemi / napomene

- Na disku C: je bilo samo 0,67 GB slobodnog prostora, pa je prva instalacija .NET-a pala. Posle čišćenja `%TEMP%` ostalo je oko 4 GB. **Prostor je i dalje tesan**; preporuka je osloboditi još prostora.
- Visual Studio 2022 ne podržava .NET 10. Koristiti VS 2026, VS Code/Cursor ili CLI.
- Bočni meni na mobilnom zatvara se samo ponovnim klikom na **Menu** (kozmetika).
- Git identitet (`user.name` / `user.email`) nije podešen; to mora uraditi korisnik pre prvog commit-a.

## Plan po danima

| Dan | Datum | Cilj |
|---|---|---|
| 1 | 04.12. | ✅ Postavka projekta, modeli, baza, Dashboard |
| 2 | 05.12. | Projects stranica + SBOM Upload + CycloneDX JSON parser (validacija, limit veličine) + testovi |
| 3 | 06.12. | Graf zavisnosti: direktne/tranzitivne, dubina, ciklusi, putanje + Components stranica + testovi |
| 4 | 07.12. | OSV.dev klijent: upiti, CVE alijasi, CVSS, greške/timeout + testovi |
| 5 | 08.12. | Procena izloženosti + podesivi risk scoring + testovi |
| 6 | 09.12. | Vulnerabilities lista + detalji + ručna verifikacija + testovi |
| 7 | 10.12. | Recommendations + Dependency Graph (Cytoscape.js) |
| 8 | 11.12. | Dashboard grafici (Chart.js) + Analysis History + stanja učitavanja/grešaka |
| 9 | 12.12. | Bezbednosno ojačavanje, end-to-end test sa primer SBOM fajlovima |
| 10 | 13.12. | Završna dokumentacija, priprema odbrane, završna provera |

## Preostali zadaci

Sve stavke za Dan 2–10 iz tabele iznad.

## Uputstvo za sledeću sesiju

1. Pročitati `CLAUDE.md` i ovaj fajl.
2. Pokrenuti `dotnet build` i `dotnet test` da se potvrdi polazno stanje.
3. Sačekati odobrenje za **Dan 2** (SBOM upload i CycloneDX parser).
4. Na Dan 2 dodati limit veličine upload-a (Kestrel/`RequestSizeLimit`) i validaciju tipa fajla.
