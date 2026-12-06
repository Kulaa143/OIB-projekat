# Priprema za odbranu

Pitanja koja asistent verovatno može postaviti, sa kratkim odgovorima. Dokument se dopunjuje svakog dana.

## Opšte

**Šta aplikacija radi?**
Učitava SBOM (spisak svih paketa koje projekat koristi), gradi graf zavisnosti, proverava poznate ranjivosti preko OSV.dev servisa i rangira ih po riziku koji uzima u obzir koliko je ranjivi paket „daleko“ od aplikacije u grafu.

**Da li aplikacija dokazuje da je ranjivost iskoristiva?**
Ne. Graf pokazuje samo da paket *postoji* u zavisnostima. Da li se ranjiva funkcija zaista poziva (dostupnost ranjivog koda, *reachability*), graf ne može da dokaže. Zato koristimo izraze **procenjena izloženost** (*Estimated exposure*), **nepoznata izloženost** (*Unknown exposure*) i **ručno verifikovano** (*Manually verified*).

## Rečnik pojmova

| Pojam | Objašnjenje | Primer iz stvarnog života |
|---|---|---|
| **SBOM** (*Software Bill of Materials*) | spisak svih komponenti (paketa i verzija) od kojih je softver sastavljen | deklaracija sastojaka na pakovanju hrane |
| **CycloneDX** | otvoren OWASP standard za zapis SBOM-a; mi čitamo JSON format | standardizovan obrazac deklaracije, isti za sve proizvođače |
| **PURL** (*Package URL*) | jedinstvena oznaka paketa: tip (ekosistem), ime i verzija, npr. `pkg:npm/lodash@4.17.20` | bar-kod proizvoda |
| **`bom-ref`** | identifikator komponente unutar jednog SBOM-a; sekcija `dependencies` ga koristi za opis veza | redni broj stavke na spisku |
| **Ekosistem** (*ecosystem*) | registar paketa kome paket pripada (npm, PyPI, NuGet, Maven) | prodavnica iz koje je sastojak kupljen |
| **Direktna / tranzitivna zavisnost** | paket koji aplikacija koristi neposredno / paket koji koristi neki drugi paket | sastojak recepta / sastojak gotovog sosa iz recepta |
| **Korenska komponenta** (*root*) | sama aplikacija (`metadata.component`); od nje počinje graf | vrh porodičnog stabla |
| **Graf zavisnosti** | čvorovi su komponente, a usmerene grane „A zavisi od B“ | mapa puteva između gradova |
| **BFS** (*Breadth-First Search*, pretraga u širinu) | obilazak sloj po sloj od korena; daje najkraću dubinu | talasi koji se šire od kamena bačenog u vodu |
| **DFS** (*Depth-First Search*, pretraga u dubinu) | ide što dublje može, pa se vraća; koristimo ga za pronalaženje ciklusa | obilazak lavirinta uz pravilo „prati jedan zid“ |
| **Ciklus** | putanja koja se vraća u isti paket (`debug → ms → debug`) | kružni tok |
| **OSV** (*Open Source Vulnerabilities*, OSV.dev) | javna baza poznatih ranjivosti otvorenog koda sa API-jem; koristi se od Dana 4 | javni registar opozvanih proizvoda |
| **CVE / GHSA / alijas** | CVE je globalni ID ranjivosti (`CVE-2021-23337`), GHSA je ID iz GitHub Advisory baze; isti problem može imati više ID-jeva (alijase) | ista osoba sa brojem lične karte i brojem pasoša |
| **CVSS vektor** | tekstualni opis osobina ranjivosti (`AV:N` = napad preko mreže…); iz njega se po formuli može izračunati skor 0–10 | opis simptoma, a ne konačna dijagnoza |
| **Typed HttpClient / IHttpClientFactory** | klasa koja dobija gotov, podešen `HttpClient` (adresa, timeout); fabrika upravlja konekcijama | službeno vozilo koje vozni park održava, a vozač samo vozi |
| **Dostupnost ranjivog koda** (*reachability*) | da li se ranjiva funkcija zaista poziva; **SBOM i graf to ne mogu da dokažu** | to što je lek u ormariću ne znači da ga neko pije |
| **Nalaz** (*finding*) | „komponenta X ima ranjivost Y“ + naša procena i ručna verifikacija | zapisnik inspektora o jednom problemu |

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
Neke OSV ranjivosti nemaju CVSS. Izmišljanje broja bi dalo lažnu sliku rizika, zato ostavljamo `null` i to jasno prikazujemo. Od Dana 4 znamo i više: OSV za CVSS daje samo **vektor**, nikad broj, pa je `CvssScore` posle OSV provere uvek `null` (vidi odeljak „Provera ranjivosti“).

## Uvoz SBOM-a (Dan 2)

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
Iz tipa PURL-a (`pkg:npm/...` → `npm`). Ime paketa nije pouzdano: paket `requests` postoji i na PyPI-ju i na npm-u. Ako PURL ne postoji ili tip nije poznat, ekosistem je nepoznat (u bazi `null`, u interfejsu „Nepoznat“). Ne nagađamo, jer bi pogrešan ekosistem dao pogrešne ranjivosti.

**Šta je `bom-ref` i šta ako ga nema?**
To je identifikator komponente unutar SBOM-a; preko njega sekcija `dependencies` opisuje ko od koga zavisi. Ako ga nema, kao identifikator koristimo PURL, a zatim `name@version`. Takva komponenta verovatno neće moći da se poveže u graf, pa korisnik dobija upozorenje.

**Kako se rešavaju duplikati?**
Isti identifikator i isti paket: zadržava se jedan zapis, uz upozorenje. Isti identifikator, a različiti paketi: SBOM je dvosmislen i odbija se, jer bi graf mogao da poveže pogrešne pakete.

**Šta ako uvoz padne na pola?**
Validacija i parsiranje se završe pre bilo kakvog upisa. Upis je jedan `SaveChanges`, a to je jedna transakcija: ili se sačuva sve, ili ništa.

**Zašto status `Imported`, a ne `Completed`?**
Jer analiza (graf, ranjivosti, rizik) još nije urađena. Status `Completed` bi lažno tvrdio da je analiza gotova.

**Kako je zaštićen prikaz teksta iz OSV-a?**
Razor automatski HTML-enkoduje svaki `@izraz`, pa se eventualni `<script>` u opisu prikazuje kao običan tekst (zaštita od XSS-a).

## Graf zavisnosti (Dan 3)

**Šta je direktna, a šta tranzitivna zavisnost?**
Direktna je paket koji aplikacija sama navodi (koren → paket, dubina 1). Tranzitivna je paket koji je doveo neki drugi paket (dubina 2 ili više). Primer: aplikacija koristi `express` (direktna), a `express` koristi `body-parser` (tranzitivna, dubina 2).

**Kako se računa dubina i zašto baš BFS?**
BFS obilazi graf sloj po sloj od korena: prvo sve na udaljenosti 1, pa sve na udaljenosti 2... Zato je prvi put kada BFS stigne do komponente uvek najkraćim putem. Ta udaljenost je `Depth`. DFS bi mogao prvo da ode dugim putem i dodeli pogrešnu (veću) dubinu.

**Šta ako do komponente vodi više putanja?**
Komponenta se čuva jednom, sa svim ulaznim granama (više roditelja), a dubina je najkraća putanja. Primer: `qs` ima putanje dužine 2 i 3, pa je dubina 2. Ako je paket i direktan i tranzitivan (npr. `lodash`), on je direktan.

**Šta je ciklus i šta radite sa njim?**
Ciklus je putanja koja se vraća u isti paket (`debug → ms → debug`). U stvarnim SBOM-ovima se dešava, pa SBOM **ne odbijamo**. BFS ne ulazi dva puta u isti čvor, pa nema beskonačne petlje. Cikluse prijavljujemo i crtamo crvenom isprekidanom linijom.

**Kako otkrivate cikluse?**
DFS sa tri boje: bela (neposećena), siva (na trenutnoj putanji), crna (završena). Grana ka sivoj komponenti vraća se u trenutnu putanju, dakle zatvara ciklus. Za svaku takvu granu beležimo jedan reprezentativni ciklus. Ne nabrajamo sve moguće ciklične putanje, jer ih može biti eksponencijalno mnogo.

**Zašto DFS nije rekurzivan?**
Rekurzija troši call stack za svaki nivo. Lanac od nekoliko desetina hiljada zavisnosti srušio bi proces (`StackOverflowException`, koji se ne može uhvatiti). Zato koristimo eksplicitni stek. Test proverava lanac od 50.000 komponenti.

**Koja je složenost algoritama?**
O(V + E): svaka komponenta i svaka grana obrađuju se konstantan broj puta. Test sa 10.000 komponenti i 50.000 grana prolazi brzo.

**Koja je razlika između izolovane i nedostupne komponente?**
- Izolovana nema nijednu granu; verovatno je izostavljena iz `dependencies`.
- Nedostupna ima grane, ali nijedna putanja ne vodi do nje od korena.

Obe imaju `Depth = null`, pa će izloženost biti nepoznata (*Unknown exposure*). Razdvajamo ih jer znače različit problem u SBOM-u.

**Šta ako `dependsOn` pokazuje na paket kojeg nema u SBOM-u?**
Tu granu preskačemo, brojimo je kao „missing dependsOn“ i prijavljujemo upozorenje. Paket **ne izmišljamo**: ne znamo mu ni verziju ni PURL, pa bi svaki zapis bio izmišljen. Isto važi za nepostojeći `ref` (cela stavka se preskače i broji se kao „missing ref“). To su dve odvojene kategorije.

**Šta je samoreferenca (*self-reference*)?**
Paket koji zavisi sam od sebe (`A → A`). To nema smisla, pa granu ignorišemo i prijavljujemo. Ne brojimo je kao ciklus.

**Šta sa dupliranim vezama?**
Ista grana se čuva jednom (skup grana u analizatoru i jedinstveni indeks u bazi). Broj uklonjenih duplikata se čuva i prikazuje.

**Da li dubina dokazuje da se ranjivi kod izvršava?**
**Ne.** SBOM kaže samo da je paket deklarisan kao zavisnost. Aplikacija možda nikada ne poziva ranjivu funkciju. Zato koristimo naziv **procenjena izloženost** (*Estimated exposure*), stranica to eksplicitno navodi, a za potvrdu postoji ručna verifikacija (Dan 6).

**Kako ste osigurali da ne ostane pola grafa u bazi?**
Sve se izračuna u memoriji, pa se komponente, grane i dubine upišu jednim `SaveChanges`, koji je jedna transakcija. Test namerno ruši upis grana (SQLite okidač) i proverava da u bazi nema ni projekta ni komponenti.

**Kako se ne mešaju grafovi dva uvoza istog projekta?**
Svaki uvoz pravi sopstvene `Component` redove, a grane povezuju ID-jeve tih redova. Pri učitavanju uzimamo samo grane čiji roditelj pripada traženom uvozu. Test proverava da nijedna grana ne povezuje komponente dva različita uvoza.

**Zašto se ciklusi ne čuvaju u bazi, a dubina se čuva?**
Ciklusi i kategorije se mogu tačno izračunati iz sačuvanih grana za O(V + E), pa ih računamo pri učitavanju; tako nema dva izvora istine. Dubinu čuvamo jer će je koristiti Dan 5 (risk skor). Test proverava da se ponovo izračunata dubina poklapa sa sačuvanom. Brojeve nepostojećih referenci moramo da čuvamo, jer one nisu komponente i ne mogu se kasnije ponovo izračunati.

**Kako je stranica zaštićena od XSS-a kroz ime paketa?**
Cytoscape crta tekst na canvas-u, a ne kao HTML. Panel detalja i tabela koriste `textContent`, a Razor enkoduje sve ostalo. Provereno je sa imenom `<img src=x onerror=alert(1)>`: prikazuje se kao tekst.

**Odakle je Cytoscape.js i kako znate da nije izmenjen?**
Preuzet je sa zvaničnog npm registra (verzija 3.35.0, MIT licenca). SHA-512 heš paketa je upoređen sa vrednošću `integrity` iz registra. Služi se lokalno, bez CDN-a, pa aplikacija radi i bez interneta.

## Provera ranjivosti preko OSV.dev (Dan 4)

**Kako aplikacija pronalazi ranjivosti?**
Za svaku komponentu šalje `POST https://api.osv.dev/v1/query` sa ekosistemom, imenom paketa i verzijom. OSV vraća listu poznatih ranjivosti za tu verziju. Isti paket i verzija šalju se samo jednom, a najviše 4 upita idu istovremeno.

**Zašto se ime paketa uzima iz PURL-a, a ne iz polja `name`?**
Zato što OSV za neke ekosisteme traži puno ime. Za Maven to je `groupId:artifactId` (`com.fasterxml.jackson.core:jackson-databind`), a SBOM `name` je samo `jackson-databind`. Proverili smo na pravom API-ju: sa kratkim imenom OSV vraća prazan odgovor, što bi lažno izgledalo kao „nema ranjivosti“. Sa punim imenom vraća desetine ranjivosti. Slično važi za npm scope (`@babel/core`), Go (pun put modula) i Packagist (`vendor/paket`).

**Šta ako PURL nije pouzdan?**
Upit se **ne šalje**, a komponenta dobija status „Upit nije moguće formirati“ sa razlogom (nema PURL-a, nepoznat ekosistem, nema groupId, različite verzije…). Bolje je reći „ne znamo“ nego poslati pogrešan upit i dobiti lažno „čisto“.

**Kako razlikujete „nema ranjivosti“ od „provera nije uspela“?**
Postoji šest statusa: „Nije provereno“, „Provereno – nema poznatih ranjivosti“, „Provereno – pronađene ranjivosti“, „Provera nije uspela“, „Upit nije moguće formirati“ i „Provera nije kompletna“. Samo drugi znači da OSV nema podataka o ranjivostima. Uz sve problematične statuse piše „Ovo NE znači da komponenta nema ranjivosti“.

**Šta ako je OSV nedostupan ili spor?**
`OsvClient` ne baca izuzetak, nego vraća ishod `Failed` sa vrstom greške (mreža, timeout 15 s, HTTP greška, neispravan odgovor). Ta komponenta dobija status „Provera nije uspela“, a ostale komponente se normalno proveravaju (delimičan otkaz ne zaustavlja ceo proces).

**Šta je stranica rezultata i šta znači „Provera nije kompletna“?**
Kad paket ima mnogo ranjivosti, OSV ih vraća u delovima i šalje `next_page_token` za sledeći deo. Čitamo najviše 10 stranica. Ako ih ima još, rezultat je delimičan: nalaze čuvamo, ali komponenta dobija status „Provera nije kompletna“ i ne broji se kao uspešno proverena.

**Zašto se CVSS broj ne prikazuje?**
OSV daje CVSS **vektor** (npr. `CVSS:3.1/AV:N/AC:L/...`), koji opisuje osobine ranjivosti, ali ne i gotov broj. Pravilo projekta je da se broj čuva samo ako ga izvor eksplicitno daje. Vektor ne pretvaramo u broj i ne izmišljamo ozbiljnost. Ozbiljnost (npr. HIGH) prikazujemo samo kada je navodi izvorna baza (`database_specific.severity`). Da li će se skor izračunati iz vektora po zvaničnoj formuli, odlučuje se na Danu 5.

**Kako birate vektor kada ih ima više?**
Prvo lista `severity` na nivou zapisa, a ako tamo nema CVSS-a, `affected[].severity` za tačno taj paket. Prednost ima CVSS v3 (3.1 pre 3.0), zatim v4, pa v2. Pravilo je fiksno i dokumentovano, pa je rezultat ponovljiv.

**Kako se sprečava dupliranje ranjivosti?**
`OsvId` je jedinstven u bazi. Pre upisa tražimo postojeće redove po ID-ju i osvežavamo ih; nove dodajemo. Ista ranjivost u dve komponente je jedan red `Vulnerability` i dva `Finding`-a.

**Šta se dešava pri ponovljenoj proveri sa ručno verifikovanim nalazima?**
Nalazi se nikad ne brišu automatski, a verifikacija je na `Finding`-u, pa ostaje netaknuta. Nalaz koji OSV ponovo vrati dobija novi `LastConfirmedAt`. Nalaz koji ga više ne vraća zadržava stari datum i prikazuje se kao „ranije pronađeno“, a nikad kao ponovo potvrđen.

**Kako ste testirali bez interneta i bez izmišljanja OSV podataka?**
Testovi koriste lažni `HttpMessageHandler` i lažni OSV klijent sa jasno sintetičkim ID-jevima (`CVE-2099-…`). Proveravaju logiku, a ne stvarno stanje baze OSV. Pravi OSV je proveren ručno u browseru, a ti rezultati se ne upisuju u testove.

**Primer iz stvarnog života:** provera je kao zahtev za proveru vozila u registru ukradenih vozila. Ako dobijemo odgovor „nema zapisa“, vozilo nije prijavljeno. Ako registar ne radi, to **ne znači** da vozilo nije ukradeno, nego da provera nije obavljena. A ako u zahtev upišemo pogrešan broj šasije, dobićemo lažno „nema zapisa“, pa zato zahtev ne šaljemo dok podaci nisu pouzdani.

**Zašto kontrolna tabla kaže „OSV zapisi“, a ne „Ranjivosti“?**
Jer broj prikazuje OSV ID-jeve, a ne jedinstvene probleme. Isti CVE može imati dva OSV zapisa, npr. jedan iz GitHub Advisory baze (`GHSA-…`) i jedan iz PyPI baze (`PYSEC-…`). U našoj bazi 83 OSV zapisa pokrivaju 79 različitih CVE-ova. Zapise ne spajamo, jer mogu imati različite opise, CVSS vektore i opsege verzija, a izvorne podatke ne menjamo. Grupisanje po CVE-u je predlog za stranicu Ranjivosti (Dan 6).
