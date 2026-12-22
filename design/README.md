# Kijiji Design System & Canonical Assets (`design/`)

> **Single Source of Truth:** All open-source Kijiji brand, token, app-icon, hand-drawn stift icon, illustration, and sticker assets live here in Git and are shared across the **Flutter App**, the **Admin Dashboard**, and the **Kijiji Website**. Written design rules and UX grammar remain solely in [`docs/design/DESIGN.md`](../docs/design/DESIGN.md).

## 1. Directory Layout

| Path | Purpose | Blast-Radius Tier |
| :--- | :--- | :--- |
| `design/tokens.json` | Canonical color palette, WCAG contrast pairs, radii, shadows, and typography tokens | Tier 3 |
| `design/tokens.css` | Generated `:root` CSS custom properties (`--kijiji-*`) for Web & Admin Dashboard | Tier 3 |
| `design/tools/build-tokens.ps1` | Deterministic generator (`tokens.json` -> `tokens.css`) + Flutter `theme.dart` drift check | **Tier 1 (`HITL_REQUIRED`)** |
| `design/logo/` | Canonical Kijiji logo (`kijiji_combined_v2.jpeg`, `kijiji_logo.png`) and traced vector source (`k-trace.json`) | Tier 3 |
| `design/app-icon/definitief/` | Production app-icon set (Android, iOS, Web favicons, Splash, SVG/PNG) | Tier 3 |
| `design/app-icon/tools/` | App-icon build & preview generators (`build.ps1`, `overview.ps1`, `render.js`, `trace.js`) | **Tier 1 (`HITL_REQUIRED`)** |
| `design/icons/svg-lijn/` | Editable 48×48 hand-drawn line icon sources (220+ SVGs) | Tier 3 |
| `design/icons/svg-stift/` | Deterministic filled marker ("stift") SVGs (`fill="currentColor"`, Single Source of Truth) | Tier 3 |
| `design/icons/tools/` | Icon build, catalog, Tabler import, Flutter exporter, and MIT license file | **Tier 1 (`HITL_REQUIRED`)** |
| `design/illustrations/` | Canonical Kijiji illustrations | Tier 3 |
| `design/stickers/` | Canonical Kijiji stickers (empty states, onboarding, badges) | Tier 3 |
| `design/_moodboard/` | **Gitignored local scratch & inspiration only** (watermarked/external references, inbox, old concepts — **never committed**) | Untracked (`.gitignore`) |

## 2. Blast-Radius Governance (Tier 1 vs Tier 3)

Enforced by `docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md` and `.agents/hooks/guard.mjs`:

- **Tier 1 (`HITL_REQUIRED`):** `design/tools/**` and `design/**/tools/**` — executable build/export scripts require explicit human review/approval (matching `docs-site/scripts/**`).
- **Tier 3 (Design / UI Leaf):** `design/**` (all static assets, SVGs, tokens, and docs) and `apps/client_flutter/assets/**`.

## 3. Common Workflows

### Adding or Updating a Hand-Drawn Stift Icon
1. Add or edit the 48×48 line source in `design/icons/svg-lijn/<name>.svg` (kebab-case).
2. Convert all line icons to deterministic filled marker SVGs and refresh `design/icons/catalogus.html`:
   ```powershell
   powershell -ExecutionPolicy Bypass -File design/icons/tools/build.ps1
   ```
3. Regenerate the zero-dependency Flutter icon registry (`apps/client_flutter/lib/presentation/widgets/stift_icons_data.dart`):
   ```powershell
   powershell -ExecutionPolicy Bypass -File design/icons/tools/export-flutter.ps1
   ```

### Editing Design Tokens
1. Edit `design/tokens.json` (and mirror any palette/radius changes in `apps/client_flutter/lib/presentation/theme.dart`).
2. Regenerate `design/tokens.css` and verify zero drift against Flutter `theme.dart`:
   ```powershell
   powershell -ExecutionPolicy Bypass -File design/tools/build-tokens.ps1 -CheckThemeDrift
   ```

### Local Moodboard & Rough Sketches
- Drop external references, AI drafts, or rough sketches into `design/_moodboard/inbox/`. Because `design/_moodboard/` is listed in `.gitignore`, copyrighted or watermarked reference files can never be staged or pushed.

## 4. Channel Consumption (Flutter, Admin Dashboard & Kijiji Website)

- **Flutter Client (`apps/client_flutter/`):** Consumes `stift_icons_data.dart` (exported from `design/icons/svg-stift/`), `lib/presentation/theme.dart` (verified against `design/tokens.json`), and runtime bundled PNG/JPG copies in `apps/client_flutter/assets/`.
- **Admin Dashboard (`apps/admin_web/`):** Directly consumes `design/tokens.css` and `design/icons/svg-stift/*.svg`.
- **Kijiji Website (separate private repository):** Pulls `design/tokens.css`, `design/tokens.json`, `design/icons/svg-stift/*.svg`, `design/logo/*`, `design/illustrations/*`, `design/stickers/*`, `design/app-icon/definitief/web/*`, and read-only `docs/design/DESIGN.md` via its local sync script.

## 5. Open-Source Attribution

Icons containing `data-source="tabler:..."` are derived from [Tabler Icons](https://tabler.io/icons) under the MIT License. Keep [`design/icons/tools/LICENSE-tabler-icons.txt`](icons/tools/LICENSE-tabler-icons.txt) intact whenever distributing these icon assets.
