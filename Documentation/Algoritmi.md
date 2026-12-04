# Algoritmi

> Status: algoritmi još nisu implementirani (Dan 1 je postavka projekta). Ovaj dokument opisuje **plan** i biće dopunjen kada svaki algoritam bude urađen i testiran.

## 1. Graf zavisnosti (planirano: Dan 3)

- **Čvor** = `Component`, **grana** = `Dependency` (Parent → Child).
- **Koren** grafa je sama aplikacija (CycloneDX `metadata.component`, `IsRoot = true`).
- **Dubina** (`Depth`) je najkraća udaljenost od korena. Računa se pretragom u širinu (BFS): 1 = direktna zavisnost, 2 i više = tranzitivna.
- **Ciklusi** (A → B → A) se izbegavaju tako što se pamte već posećeni čvorovi.
- Ako komponenta nije povezana sa korenom, `Depth = null` i izloženost je **Unknown**.

## 2. Procena izloženosti (planirano: Dan 5)

Ovo je **heuristika**: procena zasnovana na grafu, a ne dokaz izvršavanja koda.

| Situacija | Exposure factor |
|---|---|
| Direktna zavisnost (dubina 1) | 1.00 |
| Tranzitivna, dubina 2 | 0.85 |
| Tranzitivna, dubina 3+ | 0.70 |
| Nepoznata putanja | nema faktora → *Unknown exposure* |

## 3. Ocena rizika (planirano: Dan 5)

```
RiskScore = CVSS × ExposureFactor
```

- Ako CVSS nije dostupan, `RiskScore = null`; broj se ne izmišlja.
- Kategorije: Critical 9.0–10.0, High 7.0–8.9, Medium 4.0–6.9, Low 0.1–3.9.
- Faktori će biti podesivi kroz `appsettings.json`.
