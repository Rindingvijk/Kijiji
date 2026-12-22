# kijiji stift-iconen — tools

Alles om de icon set te onderhouden en uit te breiden. Werkt op Windows met PowerShell 5.1+ en Microsoft Edge of Google Chrome (headless). Er hoeft niets geïnstalleerd te worden.

| Bestand | Doel |
| :--- | :--- |
| `marker.js` | Zet lijn-iconen om naar gevulde "stift"-iconen met variabele lijndikte (deterministisch, per icoon geseed). Ondersteunt alle SVG-vormen en relatieve paden. |
| `build.ps1` | Zet **alle** `../svg-lijn/*.svg` om naar `../svg-stift/*.svg` en ververst `../catalogus.html`. |
| `catalog.ps1` | Bouwt alleen `../catalogus.html` opnieuw (groepen uit `groups.txt`). |
| `export-flutter.ps1` | Compileert alle `../svg-stift/*.svg` verliesvrij naar de zero-dependency Flutter-registry (`apps/client_flutter/lib/presentation/widgets/stift_icons_data.dart`; optioneel `-OutFile <pad>` voor een worktree). |
| `groups.txt` | Groepen en volgorde in de catalogus. Niet-ingedeelde iconen komen onder "Overig". |
| `import-tabler.ps1` + `tabler-imports.txt` | Fallback: haalt iconen die we (nog) niet zelf getekend hebben uit [Tabler Icons](https://tabler.io/icons) (MIT, vastgepind op v3.59.0) en zet ze klaar in `svg-lijn/` met een hand-getekende "wobble". |
| `LICENSE-tabler-icons.txt` | MIT-licentie van Tabler Icons (verplicht meeleveren bij iconen met `data-source="tabler:…"`). |

## Nieuw icoon toevoegen

**A. Zelf tekenen (voorkeur — echte kijiji-stijl)**
1. Maak `../svg-lijn/<naam>.svg` (kebab-case) op het 48×48 grid:
   `fill="none" stroke="currentColor" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"`.
2. Stijlregels: losse hand-getekende lijnen (licht golvende `Q`-curves), hoeken die net doorschieten, cirkels die over hun beginpunt heen lopen, geen opsmuk (rook, sparkles, streepjes). Gevulde stipjes: `<circle … fill="currentColor" stroke="none"/>`.
3. Draai `powershell -ExecutionPolicy Bypass -File design/icons/tools/build.ps1`.

**B. Niet beschikbaar en geen tijd om te tekenen → uit Tabler**
1. Zoek het icoon op https://tabler.io/icons (outline) en voeg een regel toe aan `tabler-imports.txt`: `onze-naam = tabler-naam`.
2. Draai `import-tabler.ps1` en daarna `build.ps1`. Bestaande (zelfgetekende) bestanden worden nooit overschreven; gebruik `-Force` om een Tabler-import te vernieuwen.
3. Wil je het icoon later in échte kijiji-stijl? Teken het zelf (A) — dat vervangt de import.

## Garanties
- `build.ps1` is deterministisch: ongewijzigde bronnen geven byte-identieke `svg-stift/`-bestanden.
- Alle output gebruikt `fill="currentColor"`, dus kleur komt uit de app (bijv. `#261A16` in de dock, `#1E1512` op de oranje actieve medaillon).
