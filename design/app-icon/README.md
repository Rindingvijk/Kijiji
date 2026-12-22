# kijiji · app-icoon

> **Definitief (besluit 2026-12-18): de losse k zonder streepjes.** De canonieke, in Git opgenomen productie-set staat in **`definitief/`** (inclusief Android adaptive, iOS 18 donker/getint, notificatie-icoon, web-favicons en splash-screens). De tussentijdse build-map **`export/`** staat in `.gitignore` en wordt alleen on-demand gegenereerd door `tools/build.ps1`.

Bron: de **echte k** (en de streepjes) uit `../logo/kijiji_combined_v2.jpeg`, automatisch overgetrokken naar vector (`tools/trace.js` → `../logo/k-trace.json`). Er is geen nieuw lettertype of nagetekende letter gebruikt.

Open **`overzicht.html`** voor een lokale preview van de canonieke **`definitief/`**-set op echte formaten (werkt direct op een schone Git-checkout zonder losse build-stap).

## Mappen

| Map | Status | Inhoud |
| :--- | :--- | :--- |
| `definitief/` | **In Git (canoniek)** | Complete productie-set van de losse k (zonder accenten) + Android-notificatie-icoon (`ic_stat_kijiji`) |
| `export/` | **Gitignored (on-demand)** | Volledige tussen-output van `tools/build.ps1` (`basis/`, `streepjes/`, `sparkles/`, `gedeeld/`); nooit committen |

Thema's: **licht** = Kijiji Mustard `#E5B22D` achtergrond, bruine accenten · **donker** = Espresso `#1E1512` achtergrond, mosterdgele accenten. De sticker-k (witte die-cut rand + drop shadow) is in beide gelijk.

## Inhoud van `definitief/`

| Map | Inhoud |
| :--- | :--- |
| `svg/` | Vector-masters: `rounded-`, `square-`, `circle-`, `maskable-` (licht/donker), `sticker-op-licht/donker` (transparant), `android-adaptive-foreground/monochrome`, `ios-tinted`, `mono-lijn` / `mono-vol` (`currentColor`), `notificatie.svg`, `splash-*`, `splash-center-*` |
| `png/` | App-icoon licht/donker in 1024, 512, 256, 128, 64, 48, 32, 16 · vierkant 1024 · rond 512 · losse sticker 1024/512 · mono lijn/vol in bruin en wit |
| `ios/AppIcon.appiconset/` | Klaar voor Xcode 14+: 1024 licht + **iOS 18 donker** (transparant) + **getint**, met `Contents.json` |
| `ios/losse-maten/` | 20 tot en met 180 px, voor oudere tooling |
| `android/res/` | `mipmap-mdpi…xxxhdpi`: `ic_launcher`, `ic_launcher_round`, adaptive `ic_launcher_foreground` + `ic_launcher_monochrome` (Android 13 themed icons) · `drawable-mdpi…xxxhdpi/ic_stat_kijiji.png` · `mipmap-anydpi-v26/*.xml` · `values/ic_launcher_background.xml` |
| `android/playstore-512.png` | Play Store-icoon |
| `web/` | `favicon.ico` (16/32/48), `favicon.svg`, `favicon-16/32/48.png`, `apple-touch-icon.png`, `android-chrome-192/512`, `maskable-192/512`, `site.webmanifest`, `head-snippet.html` |
| `splash/` | Splash 1290×2796 licht/donker + `splash-midden-*-1152.png` (transparant, voor `flutter_native_splash`) |

## Opnieuw bouwen

```powershell
powershell -ExecutionPolicy Bypass -File design/app-icon/tools/build.ps1
```

Er hoeft niets geïnstalleerd te worden: het script gebruikt Edge of Chrome headless, bouwt de gitignored `export/`-tussenmap, kopieert de definitieve productie-set naar `definitief/` en ververst `overzicht.html` via `tools/overview.ps1`. Accenten, plaatsing, kleuren en kanteling staan bovenaan `tools/build.ps1` (`$PLACE`, `$THEMES`, `$TILT`, functie `Accents`).

> Deze map bevat ontwerp-assets. Het plaatsen in `apps/client_flutter` (iOS `Runner/Assets.xcassets`, Android `res/`, `web/`) is een aparte implementatiestap.
