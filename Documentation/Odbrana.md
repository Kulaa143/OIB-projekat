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

**Kako je zaštićen prikaz teksta iz OSV-a?**
Razor automatski HTML-enkoduje svaki `@izraz`, pa se eventualni `<script>` u opisu prikazuje kao običan tekst (zaštita od XSS-a).
