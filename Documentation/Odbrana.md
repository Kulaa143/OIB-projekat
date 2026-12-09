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
SBOM je spisak svih softverskih komponenti (paketa i verzija) od kojih je aplikacija sastavljena. CycloneDX je otvoren standard (OWASP) za takav spisak; podržavamo JSON verzije 1.4, 1.5, 1.6 i 1.7.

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

**Šta je Syft i zašto nije deo aplikacije? (Faza 1)**
Syft (Anchore, Apache-2.0) je alat koji *pravi* SBOM: pregleda folder, fajl ili kontejnersku sliku i ispiše spisak paketa. Naša aplikacija SBOM *analizira*. Syft je opcion korak koji korisnik pokreće sam, van aplikacije. Aplikacija ga ne pokreće i ne zavisi od njega, pa nema dodatnog izvršnog fajla ni dodatnog rizika. Pošto Syft podrazumevano pravi CycloneDX 1.7, dodali smo podršku za tu verziju.

**Kako znate da je 1.7 kompatibilna sa onim što parser čita?**
Uporedili smo zvanične JSON šeme 1.4, 1.5, 1.6 i 1.7 za tačno ona polja koja parser koristi (`bomFormat`, `specVersion`, `metadata.component`, `name`, `version`, `type`, `purl`, `bom-ref`, `components`, `dependencies.ref`, `dependsOn`). Ta polja imaju isti tip i značenje u sve četiri verzije. Razlike (nove vrednosti za `type`, polje `provides`) parser ne koristi. Pored toga, testovi koriste dva neizmenjena SBOM-a koja je napravio sam Syft. Nismo radili punu validaciju prema šemi, i to otvoreno navodimo.

**Šta se desi sa Syft SBOM-om bez sekcije `dependencies`?**
Uvozi se, ali dobija upozorenje i oznaku „dubina je nepoznata“. Ne izmišljamo veze, a ne pretpostavljamo ni da su sve komponente direktne. Svaka komponenta je prikazana kao izolovana, a izloženost joj je nepoznata. To potvrđuju testovi nad stvarnim Syft primerima: 0 veza i `Depth = null`.

**Zašto se za Debian/Alpine pakete ne proveravaju ranjivosti?**
OSV za sistemske pakete traži ekosistem sa verzijom distribucije (npr. `Debian:12`). Ne želimo da ga nagađamo, pa takvi paketi dobijaju status „Upit nije moguće formirati“. To ne znači da su bezbedni. Ovo je dokumentovano ograničenje.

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

## Performanse (Faza 3)

**Kako ste merili performanse?**
Na posebnoj, privremenoj bazi, sa sintetičkim SBOM fajlovima od 1.000, 5.000 i 10.000 komponenti (10.000 je najveći dozvoljeni broj). Aplikacija je radila u `Release` režimu. Merili smo vreme uvoza, veličinu i vreme učitavanja stranica, broj DOM elemenata, vreme ponovnog rasporeda stranice i memoriju procesa servera. Prava lokalna baza nije dirana, što smo potvrdili heševima fajlova.

**Šta ste optimizovali i zašto baš to?**
Samo ono što je merenje pokazalo kao problem: stranica Detalji uvoza za 10.000 komponenti imala je 6,4 MB HTML-a i 100.000 DOM elemenata, a svaka promena veličine prozora zamrzavala ju je na ~0,75 s. Uveli smo paginaciju (100 redova) i sada stranica ima 72 KB i 1.113 elemenata, a ponovni raspored traje 7 ms. U tabeli na stranici Komponente uveli smo „Prikaži još“ (200 redova): 90.216 → 2.017 elemenata, 1.123 → 13 ms.

**Zašto niste ubrzali uvoz od ~5 s?**
To je jednokratna radnja za najveći dozvoljeni SBOM, sa indikatorom učitavanja, i nije pravi problem za korisnika. Optimizacija bez dokazanog problema samo komplikuje kod.

**Da li paginacija menja brojeve u zbiru?**
Ne. Zbir (koliko komponenti ima ranjivosti, koliko provera nije uspelo) računa se iz svih komponenti, a samo tabela prikazuje jednu stranicu. To proverava test.

**Šta ako neko u adresu upiše `?page=-5` ili `?page=abc`?**
Dobija ispravnu stranicu (prvu ili poslednju), a ne grešku. Broj stranice se svodi u dozvoljeni opseg (`PageInfo.Create`).

## Dizajn i pristupačnost (Faza 2)

**Šta je WCAG kontrast i kako ste ga proverili?**
WCAG 2.1 je standard pristupačnosti weba. Kontrast je odnos svetline teksta i pozadine, od 1 : 1 (ista boja) do 21 : 1 (crno na belom). Nivo AA traži najmanje 4.5 : 1 za tekst i 3 : 1 za grafičke elemente koji nose značenje (čvorovi grafa, grane, obris fokusa). Boje nismo procenjivali „od oka“: izmerili smo ih po WCAG formuli za relativnu svetlinu. Automatski test čita boje iz pravog `site.css`, pa build pada ako neko kasnije izabere preslabu boju.

**Šta je bilo loše pre Faze 2?**
Četiri boje: naslovi sekcija u meniju (3.75 : 1), izolovani čvorovi u grafu (2.5 : 1), grane grafa (1.5 : 1) i obris fokusa na tamnom meniju (1.3 : 1). Ostale boje su već zadovoljavale AA. Popravljene su tamnijim ili svetlijim nijansama iste palete, pa izgled aplikacije ostaje prepoznatljiv.

**Zašto je važan vidljiv fokus?**
Korisnik koji radi samo tastaturom (tasterom Tab) mora da vidi gde se nalazi. Zato svaki link, dugme i red tabele dobija jasan obris kada je fokusiran. Pomoću `:focus-visible` obris se ne pojavljuje pri kliku mišem.

**Zašto boje grafa sada dolaze iz CSS-a?**
Ranije su iste boje bile napisane i u CSS-u i u JavaScript-u, pa je postojao rizik da se razlikuju. Sada postoji jedan izvor (CSS tokeni), a test proverava njihov kontrast.

**Kako ste rešili dugi Syft digest na telefonu?**
Pravilom `overflow-wrap: anywhere`: dug string bez razmaka sme da se prelomi bilo gde, samo ako ne staje u red. Kratke vrednosti se ne lome.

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

## Skor rizika (Faza 4)

**Kako računate rizik?** `RiskScore = CVSS × ExposureFactor`. Faktor zavisi od dubine zavisnosti: direktna 1.00, dubina 2 0.85, dubina 3 i više 0.70. Rezultat se zaokružuje na jednu decimalu i svrstava u kategoriju: Kritičan 9.0–10.0, Visok 7.0–8.9, Srednji 4.0–6.9, Nizak 0.1–3.9.

**OSV ne daje CVSS broj, odakle vam on?** OSV daje CVSS **vektor**, a vektor u potpunosti određuje osnovni skor. Računamo ga zvaničnom FIRST formulom (v3.1, v3.0, v2), pa to je računanje, a ne pogađanje. U interfejsu piše „izračunato iz vektora“, a vektor se vidi u opisu. Tačnost je proverena testovima na poznatim ranjivostima (Log4Shell 10.0, Heartbleed 7.5, lodash 7.2) i na stvarnim OSV podacima.

**Zašto ne računate CVSS v4?** v4 nema jednostavnu formulu: koristi tabele „makro-vektora“ i interpolaciju. Netačna implementacija bi dala izmišljen broj, pa v4 skor ostaje nepoznat.

**Šta ako nema CVSS-a ili se ne zna dubina?** Nema broja. Prikazuje se „Rizik: nije izračunat“ uz tačan razlog. Specifikacija kaže da se broj ne izmišlja kada podatak nedostaje.

**Da li „Procenjena izloženost“ znači da je ranjivi kod dostupan?** Ne. To je procena iz grafa zavisnosti: kraća putanja do paketa verovatno znači veću izloženost. Graf ne dokazuje da aplikacija poziva ranjivu funkciju. Zato nikad ne koristimo reč „dostupno“ ili „potvrđeno“.

**Zašto se skor ne čuva u bazi?** Računanje je trivijalno brzo. Sačuvan skor bi zastareo kada se promene faktori. Ovako izvorni OSV podaci ostaju netaknuti, a nije potrebna migracija.

**Kako se menjaju faktori?** U `appsettings.json`, sekcija `RiskScoring`. Neispravna vrednost (≤ 0, > 1) sprečava pokretanje aplikacije, da se ne bi tiho računali pogrešni skorovi.

**Zašto računanje u `decimal` tipu?** U `double` tipu je 7.5 × 0.7 = 5.2499999…, pa bi zaokruživanje dalo 5.2 umesto 5.3. Test to proverava.

## Ranjivosti i ručna verifikacija (Faza 4A)

**Kako grupišete ranjivosti?** Po skupu CVE identifikatora. Dva OSV zapisa su u istoj grupi samo ako imaju **potpuno isti** skup CVE-a. Naslov, opis i paket se ne porede, jer sličan tekst ne znači isti problem. Zapisi se ne spajaju: oba ID-ja, opisa i izvora ostaju vidljiva.

**Zašto ne spajate i zapise koji dele samo jedan CVE?** Zbog lančanja. Kada bi {CVE-1} i {CVE-1, CVE-2} bili ista grupa, a {CVE-1, CVE-2} i {CVE-2} takođe, sva tri zapisa bi završila u istoj grupi iako prvi i treći nemaju ništa zajedničko.

**Kako se rangira grupa?** Po najvećem skoru rizika među njenim nalazima, zatim po CVSS-u. Grupe bez skora (nema CVSS-a ili je izloženost nepoznata) idu na kraj, ali se nikad ne sakrivaju.

**Šta znači „Ručno verifikovano – potvrđeno“?** Korisnik je pregledao nalaz i potvrdio da je relevantan, uz obavezno obrazloženje. „Ručno odbačeno“ znači da ga smatra nerelevantnim, takođe uz obrazloženje. Čuvaju se status, obrazloženje i datum.

**Da li verifikacija menja OSV podatke ili rizik?** Ne. Servis menja samo tri polja na nalazu, a testovi proveravaju da OSV zapis ostaje isti. Na stranici su „Automatski podaci“ i „Ručna verifikacija“ u odvojenim delovima.

**Šta se dešava sa verifikacijom posle nove OSV provere?** Ostaje. Provera ne dira polja verifikacije i ne briše nalaze. Nalaz koji nova provera ne vrati dobija oznaku „ranije pronađeno“.

**Odakle verzija sa ispravkom?** Iz OSV opsega pogođenih verzija (događaj `fixed`) za isti paket. Ako OSV navodi više verzija (za različite grane), prikazuju se sve uz napomenu da aplikacija ne bira koja važi za vašu verziju. Ako OSV ne navodi ispravku, to se jasno kaže; verzija se nikad ne izmišlja.

## Graf zavisnosti (Faza 5)

**Po čemu se ova stranica razlikuje od grafa na stranici Komponente?** Graf je isti (isti servis, isti raspored), ali boja čvora pokazuje rizik i status ranjivosti, a ne položaj. Stranica Komponente ostaje za pregled strukture i tabelu.

**Kako se određuje boja čvora?** Po najvećem *skoru rizika* među nalazima koji nisu ručno odbačeni (Algoritmi, 9.1). Ako nijedan nalaz nema skor, čvor je ljubičast („rizik nije izračunat“). Zeleno je samo ako je OSV provera uspela i nije našla ništa.

**Zašto „nepoznato“ nije zeleno?** Zato što neuspela ili nepokrenuta provera ne znači da ranjivosti nema. Bezbednosni alat koji prikaže zeleno kada ne zna daje lažnu sigurnost.

**Da li crven čvor znači da se ranjivi kod izvršava?** Ne. Boja pokazuje *procenjeni* rizik iz CVSS-a i dubine deklarisane zavisnosti. Graf ne dokazuje da se ranjiva funkcija poziva; to proverava korisnik ručnom verifikacijom.

**Šta se dešava sa ručno odbačenim nalazom?** Ne boji čvor, ali ostaje vidljiv u panelu detalja sa oznakom „Ručno odbačeno“. Ako su svi nalazi odbačeni, čvor je beo sa isprekidanim okvirom, da se ne bi pomešao sa „nema ranjivosti“.

**Kako radi „Samo ranjive komponente i njihove putanje od korena“?** Za svaku ranjivu komponentu ide se naviše, uvek na roditelja koji je jedan nivo bliže korenu, dok se ne stigne do korena. Tako se vidi jedna najkraća putanja kojom je ranjivi paket uvučen u aplikaciju.

**Kako stranica radi sa velikim grafom?** Browser crta samo čvorove koji prolaze filtere. Iznad 1500 čvorova graf se ne crta automatski, a kod velikog grafa je fokus na ranjive komponente uključen od početka. Sintetički graf od 2001 čvora nacrtan je na zahtev za oko 1,2 s.

**Zašto nije dodata nova biblioteka ili novi servis?** Nisu bili potrebni. Graf daje postojeći `ComponentGraphService`, rizik postojeći `RiskScoringService`, a crta postojeći Cytoscape.js. Novo je samo pravilo boje i JS stranice.

**Kako je stranica zaštićena od XSS-a?** Nazivi paketa i OSV tekst upisuju se samo preko `textContent`, a Cytoscape crta oznake na canvasu, pa se HTML iz SBOM-a nikad ne izvršava.

## Preporuke i Istorija analiza (Faza 5A)

**Odakle aplikacija zna na koju verziju treba ažurirati?** Iz OSV zapisa: događaj `fixed` u opsezima pogođenih verzija za isti paket. To je jedina preporuka označena kao „OSV podatak“. Ako OSV ne navodi ispravku, preporuke za ažuriranje nema.

**Da li aplikacija tvrdi da je nova verzija bezbedna?** Ne. Kaže samo da je ta ranjivost ispravljena u navedenoj verziji prema OSV-u. Nova verzija može imati druge ranjivosti, pa preporuka kaže da se posle ažuriranja SBOM ponovo uveze i proveri.

**Zašto ne računate jednu „najmanju bezbednu verziju“?** Zato što svaki ekosistem drugačije poredi verzije, a OSV često navodi više verzija za različite grane. Greška bi značila izmišljenu bezbednu verziju, što je zabranjeno. Zato se prikazuju verzije iz OSV-a, a izbor ostaje korisniku.

**Šta je heuristički predlog?** Savet izveden iz grafa ili iz nedostajućih podataka, na primer „ispitajte direktnu zavisnost express preko koje je qs uvučen“. Nije potvrđen nijednim izvorom i zato ima drugačiju oznaku.

**Kako se određuje prioritet?** Po najvećem skoru rizika aktivnih nalaza komponente, odnosno CVSS × faktor izloženosti. Komponente bez skora idu na kraj, ali se ne sakrivaju.

**Šta se dešava sa ručno odbačenim nalazima?** Ne ulaze u preporuke, ali se prebrojavaju i prikazuju. Ako su svi nalazi komponente odbačeni, ona nema preporuku.

**Kako Istorija analiza razlikuje uvoz, uspešnu, neuspelu i nepotpunu proveru?** Iz vremena završetka provere i statusa komponenti (Algoritmi, 11). Ništa novo se ne čuva u bazi. Zato nije bila potrebna migracija, a stanje ne može da se razlikuje od stvarnih statusa.

**Kako se prikazuju stari uvozi?** Ono što tada nije postojalo prikazuje se kao nepoznato, a ne kao nula. Primeri: zavisnosti pre Dana 3, OSV provera pre Dana 4, broj ranjivosti posle neuspele provere.

**Da li Istorija ili Preporuke menjaju podatke?** Ne. Oba servisa samo čitaju, a testovi proveravaju da nema promena.

## Vizuelni redizajn (2026-12-07)

**Zašto teal i zašto baš ta nijansa?** Teal je jedina akcentna boja i znači „akcija ili izbor“. Predloženi `#0F9D91` sa belim tekstom ima samo 3.4 : 1, a tekst traži 4.5 : 1. Zato je za dugmad i linkove uzet tamniji `#0b7d74` (5.0 : 1), a za tamni meni svetliji `#3fd1c2`. Sve parove proverava `DesignTokenContrastTests`.

**Zašto teal nije i boja ozbiljnosti?** Da „izabrano“ i „opasno“ nikad ne izgledaju isto. Ozbiljnost ima svoju skalu (tamnocrvena, narandžastocrvena, ćilibar, zelena, siva), a test proverava da se skale ne preklapaju.

**Da li su brojevi na kontrolnoj tabli izmišljeni ili procenjeni?** Ne. Svi brojevi se broje iz baze. Raspodela koristi iste kategorije kao ostatak aplikacije, za najnoviji uvoz sa uspešnom OSV proverom. CVSS ozbiljnost (OSV podatak) i procenjeni rizik (CVSS × faktor izloženosti) prikazani su odvojeno. Nalazi bez CVSS-a ili bez poznate dubine prikazani su kao „Bez CVSS-a“ ili „Nije izračunat“, a ne kao 0.

**Zašto nema istorijskog trenda?** Uvozi su različiti SBOM-ovi, često različitih projekata, pa niz brojeva kroz vreme ne bi bio uporediv. Trend bi zato bio obmanjujuć.

**Da li je dodat Chart.js ili neka druga biblioteka?** U redizajnu ne (trake su bile HTML/CSS). Chart.js je dodat u Fazi 6 (vidi ispod).

**Šta znači teal putanja u grafu?** To je jedna najkraća *deklarisana* putanja od aplikacije do izabrane komponente, ista kao u panelu detalja. Pokazuje kako je paket uključen, a ne da se njegov kod izvršava.

**Da li je redizajn menjao poslovnu logiku?** Ne. Algoritmi grafa, skor rizika, OSV integracija, baza i API su isti. Dodata je samo funkcija `RiskOverview` koja broji postojeće nalaze za kontrolnu tablu, i ona ima svoje testove.

## Grafikoni (Faza 6)

**Zašto Chart.js, a ne ECharts?** Chart.js je već bio u planu tehnologija, jedan je fajl od oko 222 KB i dovoljan je za trakaste grafikone. ECharts ima oko 1 MB i mnogo mogućnosti koje projektu ne trebaju (mape, 3D, složene toplotne mape). Dve biblioteke za istu stvar bi samo otežale održavanje.

**Ko računa brojeve na grafikonima?** Server (`RiskOverview`). JavaScript dobija gotove brojeve kao JSON i samo ih crta. Zato je logika testirana xUnit testovima i ista je kao na ostalim stranicama.

**Kako ste sprečili dvostruko brojanje?** Grafikon „Komponente sa najviše ranjivosti“ broji CVE grupe, pa se `GHSA` i `PYSEC` zapis istog CVE-a broje jednom. Test `Distributions_CountEveryFindingOnce` proverava da je zbir svakog grafikona jednak broju aktivnih nalaza.

**Kako se prikazuje „nepoznato“?** Kao posebna siva, šuplja traka „Nije izračunat“, nikad kao 0 i nikad bojom ozbiljnosti. Ako OSV provera nije uspela, taj uvoz se ne prikazuje kao „nema ranjivosti“, nego se uzima poslednji uspešno provereni uvoz, a zaglavlje kaže koji je to uvoz.

**Zašto je grafikon po dubini obojen CVSS-om?** Procenjeni rizik već sadrži dubinu, pa bi „rizik po dubini“ samo ponovio formulu. CVSS po dubini pokazuje da li su ozbiljni problemi u direktnim ili dubljim zavisnostima.

**Zašto nema grafikona trenda?** Uvozi su različiti SBOM-ovi i projekti, nalazi čuvaju samo poslednju proveru, a OSV baza raste. Linija kroz vreme bi izgledala kao napredak ili pogoršanje, a to ne bi bila istina.

**Da li su grafikoni pristupačni?** Svaki ima `aria-label` sa brojevima, HTML legendu sa brojevima i tabelu sa istim podacima. Nema animacija.

**Kako klik na komponentu u grafikonu bira nalaze?** Po celobrojnom ID-ju komponente (`componentId`) unutar izabranog uvoza, a ne pretragom po imenu. Pretraga bi pogađala i opise drugih ranjivosti, pa bi mogla da prikaže i druge pakete. Testovi proveravaju da filter vraća samo nalaze te komponente.

## Bezbednosni audit i ojačavanje (Faza 8)

**Kako ste proveravali bezbednost?** Prvo read-only audit: pregled koda, pa napadački ulazi kroz pravu formu (neispravan UTF-8, preduboki JSON, fajlovi na granici veličine, 10.001 komponenta, dugi lanci zavisnosti, XSS u nazivima) nad privremenom kopijom baze, u Production režimu i sa namerno nedostupnim OSV-om. Tek posle odobrenog plana su urađene popravke, svaka sa testom.

**Koji je bio najozbiljniji nalaz?** SBOM sa dugim lancem zavisnosti (A → B → C …, već od 1.500 komponenti) rušio je ceo proces. EF Core je pri dodavanju uvoza rekurzivno pratio veze između komponenti, pa je stek bio iscrpljen (stack overflow ne može da se uhvati `try/catch`-om). Popravka: prvo se dodaju komponente, pa svaka veza posebno, i dalje u jednoj transakciji. Test uvozi lanac od 10.000 komponenti.

**Da li je baza ostala ispravna kada se proces srušio?** Da. Do upisa nije ni došlo, a `SaveChanges` je jedna transakcija, pa delimičnog uvoza nije bilo. To je provereno posle pada.

**Šta radi Content-Security-Policy?** Browser izvršava samo naše JavaScript fajlove iz `wwwroot`. Čak i kada bi neka vrednost iz SBOM-a ili OSV opisa prošla HTML enkodovanje, browser je ne bi izvršio. Test proverava da u prikazima nema inline skripti, a u browseru je provereno da Chart.js i Cytoscape rade bez ijednog CSP prekršaja. `'unsafe-inline'` je dozvoljen samo za stilove, koji ne mogu da izvrše kod.

**Šta se dešava kada nema interneta?** Posle 10 uzastopnih mrežnih grešaka provera prestaje da šalje upite. Preostali paketi su „neuspešno — upit nije poslat“, nikad „bez poznatih ranjivosti“. Pre popravke 1.000 komponenti je čekalo 510 s; sada 10.000 komponenti završi za oko 12 s.

**Zašto nema korisničkih naloga?** Aplikacija je lokalna i sluša samo na `localhost` (provereno: `127.0.0.1` i `::1`), pa nije dostupna drugim uređajima u mreži. Nalozi bi dodali složenost bez stvarne koristi.

**Šta nije pokriveno?** HTTP/E2E testovi (traže dodatni paket) i jedinstveni indeks na imenu projekta (traži migraciju). Oba su svesno ostavljena i zapisana kao ograničenja.
