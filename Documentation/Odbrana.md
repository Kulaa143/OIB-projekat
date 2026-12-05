# Priprema za odbranu

Pitanja koja asistent verovatno može postaviti, sa kratkim odgovorima. Dokument se dopunjuje svakog dana.

## Opšte

**Šta aplikacija radi?**
Učitava SBOM (spisak svih paketa koje projekat koristi), gradi graf zavisnosti, proverava poznate ranjivosti preko OSV.dev servisa i rangira ih po riziku koji uzima u obzir koliko je ranjivi paket „daleko“ od aplikacije u grafu.

**Da li aplikacija dokazuje da je ranjivost iskoristiva?**
Ne. Graf pokazuje samo da paket *postoji* u zavisnostima. Da li se ranjiva funkcija zaista poziva, graf ne može da dokaže. Zato koristimo izraze *Estimated exposure*, *Unknown exposure* i *Manually verified*.

## Arhitektura (Dan 1)

**Zašto MVC i slojevi?**
Da bi svaki deo imao jednu odgovornost. Kontroler prima zahtev, servis radi logiku, a `DbContext` pristupa bazi. Logiku u servisima možemo testirati bez pokretanja web servera.

**Šta je Dependency Injection?**
Klasa ne pravi sama svoje zavisnosti, nego ih traži u konstruktoru. ASP.NET Core ih kreira i prosleđuje. Primer: `HomeController` traži `IDashboardService` i ne zna kako servis radi.

**Zašto SQLite?**
Baza je jedan fajl i ne zahteva server, što je idealno za lokalnu aplikaciju i demonstraciju.

**Šta je migracija?**
Opis promene šeme baze u C# kodu. Aplikacija na startu primenjuje sve migracije koje još nisu primenjene.

**Zašto se ranjivost čuva odvojeno od nalaza?**
`Vulnerability` su originalni podaci iz OSV-a i ne smemo ih menjati. `Finding` povezuje ranjivost sa konkretnom komponentom i čuva našu analizu (izloženost, skor) i ručnu verifikaciju.

**Zašto `CvssScore` može biti prazan?**
Neke OSV ranjivosti nemaju CVSS. Izmišljanje broja bi dalo lažnu sliku rizika, zato ostavljamo `null` i to jasno prikazujemo.

## SBOM import (Dan 2)

**Šta je SBOM i zašto CycloneDX?**
SBOM je spisak svih softverskih komponenti (paketa i verzija) od kojih je aplikacija sastavljena. CycloneDX je otvoren standard (OWASP) za takav spisak; podržavamo JSON verzije 1.4, 1.5 i 1.6.

**Kako se proverava fajl? Kojim redom?**
1. Ime projekta je obavezno. 2. Fajl mora postojati, ne sme biti prazan, mora biti ≤ 5 MB i imati ekstenziju `.json`. Ovo se proverava *pre* čitanja sadržaja. 3. Sadržaj mora biti ispravan JSON. 4. `bomFormat` mora biti `"CycloneDX"`. 5. `specVersion` mora biti podržan. 6. Svaka komponenta mora biti objekat sa poljem `name`.

**Zašto se ekstenzija proverava kada se ionako proverava sadržaj?**
Ekstenzija je samo brzi prvi filter i korisnički razlog („pogrešan tip fajla“). Pravu sigurnost daje provera sadržaja, jer se ekstenziji ne može verovati.

**Šta ako fajl ima `../../` u imenu?**
Ime fajla od korisnika je nepoverljivo. Čuvamo samo poslednji deo imena, bez kontrolnih znakova, i to samo za prikaz. Fajl se nikad ne snima na disk, pa se ime nikad ne koristi kao putanja.

**Zašto se fajl ne snima na disk?**
Nema potrebe: SBOM se pročita jednom, a rezultat (komponente) ide u bazu. Ako fajl ne postoji na disku, ne može se slučajno ni izvršiti ni dohvatiti preko servera.

**Kako je određen ekosistem? Zašto ne iz imena paketa?**
Iz tipa PURL-a (`pkg:npm/...` → `npm`). Ime paketa nije pouzdano: paket `requests` postoji i na PyPI-ju i na npm-u. Ako PURL ne postoji ili tip nije poznat, ekosistem je „Unknown“. Ne nagađamo, jer bi pogrešan ekosistem dao pogrešne ranjivosti.

**Šta je `bom-ref` i šta ako ga nema?**
To je identifikator komponente unutar SBOM-a; preko njega sekcija `dependencies` opisuje ko od koga zavisi. Ako ga nema, kao identifikator koristimo PURL, a zatim `name@version`. Takva komponenta verovatno neće moći da se poveže u graf, pa korisnik dobija upozorenje.

**Kako se rešavaju duplikati?**
Isti identifikator i isti paket: zadržava se jedan zapis, uz upozorenje. Isti identifikator, a različiti paketi: SBOM je dvosmislen i odbija se, jer bi graf mogao da poveže pogrešne pakete.

**Šta ako import padne na pola?**
Validacija i parsiranje se završe pre bilo kakvog upisa. Upis je jedan `SaveChanges`, a to je jedna transakcija: ili se sačuva sve, ili ništa.

**Zašto status `Imported`, a ne `Completed`?**
Jer analiza (graf, ranjivosti, rizik) još nije urađena. Status `Completed` bi lažno tvrdio da je analiza gotova.

**Kako je zaštićen prikaz teksta iz OSV-a?**
Razor automatski HTML-enkoduje svaki `@izraz`, pa se eventualni `<script>` u opisu prikazuje kao običan tekst (zaštita od XSS-a).
