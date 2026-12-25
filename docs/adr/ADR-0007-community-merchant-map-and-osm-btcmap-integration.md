# ADR-0007: Embedded Interactive Community Merchant Map, Privacy-First Tile Proxy & Admin-Mediated OpenStreetMap / BTCMap Integration

- **Status:** `Accepted (Approved by Human Operator Ramon Korpel 2026-12-20 after 3/3 Round 2 independent verification: security-auditor PASS, code-reviewer PASS, qa-strategist PASS; Amended via §9 Amendment 1 Approved by Founder / Human Operator Ramon Korpel — 2026-12-25; Amended via §10 Amendment 2 Approved by Founder / Human Operator Ramon Korpel — 2026-12-25)`
- **Date:** `2026-12-20`
- **Authors:** `architect`
- **Reviewers:** `security-auditor`, `qa-strategist`, `deploy-ops`, `code-reviewer`, `design`
- **Phase:** `Phase 5 (Deployment & Operations Readiness — Post-Alignment Architecture Extension)`
- **Governing Baselines:** [`ADR-0002`](ADR-0002-client-platform-and-shared-core.md), [`ADR-0003`](ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md), [`ADR-0004`](ADR-0004-community-relay-and-blossom-stack.md), [`ADR-0005`](ADR-0005-supporting-services-push-scanning-and-cicd.md), [`ADR-0006`](ADR-0006-kijiji-neutral-platform-presence-admin-and-classroom.md), [`BOUNDED_CONTEXTS_AND_TIER_MAP.md`](../architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md), [`AUTOMATED_BUGFIX_PREREQUISITES.md`](../AUTOMATED_BUGFIX_PREREQUISITES.md)

---

## 1. Context

In the current Market UI (`apps/client_flutter/lib/presentation/tabs/market_tab.dart` and `apps/client_flutter/lib/presentation/screens/market_product_detail_sheet.dart:1135-1479`), tapping the Sun-Gold **`BTCMap · <Community>`** card (`Key('market_btcmap_card')`) or a verified merchant's map-pin button (`Key('market_merchant_pin_<id>')`) opens a placeholder `LocalMerchantMapSheet` that merely displays a merchant list and copies external `https://btcmap.org/...` or `https://www.openstreetmap.org/...` URLs to the clipboard.

During the `2026-12-20` architecture selection with Human Operator **Ramon Korpel**, five non-negotiable requirements were established for replacing that link-copy stub with a real, embedded, privacy-preserving interactive Merchant Map inside Kijiji:

1. **Zero External Redirects (100% In-App Interactive Map):** Tapping the `BTCMap` card or a merchant's location-pin (`StiftIconId.location`, already wired at `market_tab.dart:769`) MUST open a **real interactive OpenStreetMap raster map INSIDE the Kijiji app** — never redirecting members out to `btcmap.org`, `openstreetmap.org`, or Google/Apple Maps.
2. **Pure FOSS Flutter Map Stack (`flutter_map` + `latlong2`) With Zero GPS Permissions:** Render maps using 100% permissive FOSS Dart/Flutter packages (**`flutter_map`** [`BSD-3-Clause`] + **`latlong2`** [`Apache-2.0`]) with **zero** Google Maps SDK, **zero** Mapbox proprietary tokens/telemetry, and **zero** device GPS/location/Bluetooth-scan permissions (`0` `ACCESS_FINE_LOCATION`, `0` `ACCESS_COARSE_LOCATION`, `0` `BLUETOOTH_SCAN`).
3. **Privacy-First Bounding-Box Tile Proxy & Disk Cache (`/tiles/{z}/{x}/{y}.png`):** Serve OpenStreetMap raster tiles strictly through each Community Relay + Caddy edge stack (`https://<community-host>/tiles/{z}/{x}/{y}.png`), bounded to the community's configured geographic bounding box (`z = 10..17`, `~10–30 MB` typical disk cache per community), with an optional Kijiji platform fallback tile proxy (`https://<DEFAULT_PLATFORM_LNURL_DOMAIN>/tiles/{z}/{x}/{y}.png`) for native clients when a community has not enabled its own tile cache yet. Upstream OSM NEVER sees member IP addresses, and the Web Companion keeps its strict **`img-src 'self' data:`** CSP completely unchanged.
4. **Hard Privacy Separation Between Public Verified Shops and Zero-GPS Members:** Community members remain **100% Zero-GPS forever** (`ZERO_GPS_VIOLATION` remains unconditionally enforced on all member posts, `member_p2p` listings, `pickup_area`, DMs, personal `kind:0` profiles, and `NIP-52` events). ONLY an explicitly opted-in, `NIP-43`-verified merchant (`CommunityRole::VerifiedMerchant`) may publish a **public storefront location** (`public_shop_lat`, `public_shop_lon` rounded to 5 decimal places `~1.1 m`, public street/landmark label, optional `osm_node_id`).
5. **Admin-Mediated OpenStreetMap Publishing & Read-Only Daily Regional BTCMap Cache (Zero Per-Merchant OSM Accounts):** Local shopkeepers must NEVER be forced to create individual OpenStreetMap accounts. Instead, a Community `Owner`/`BoardAdmin` optionally links **ONE** community OpenStreetMap account via OAuth 2.0 (PKCE) inside the self-hosted `/admin/` Dashboard to publish/update opted-in verified shops with canonical tags (`currency:XBT=yes`, `payment:lightning=yes`, `name=...`) so **BTCMap** indexes them automatically. Optionally, the Community Relay also runs a read-only 24-hour background sync of public BTCMap merchants inside the community's bounding box, served at **`GET /api/v1/map/merchants`** with **zero** client egress to third-party APIs.

This ADR defines the exact bounded-context seams, Caddy/Rust SSRF & bounding-box controls, OpenStreetMap Tile Usage Policy compliance, OAuth2 credential protection, dual-storage migrations, offline R3.2 deterministic testability contract, and Blast-Radius Tier 1–3 ownership map — strictly preserving the accepted `ADR-0002`–`ADR-0006` stack (**zero new server runtimes, zero `reqwest`, zero new C-ABI exports, zero `/app/` CSP relaxation**).

---

## 2. Decision Drivers

- **Zero-GPS Member Safety Invariant (`ADR-0002`, `ADR-0003`, `ADR-0004`, `NEG-05`):** Vulnerable community members (e.g., `#program-mothers`, P2P sellers) must NEVER have their home location exposed or phone GPS queried. `AndroidManifest.xml` MUST remain strictly `INTERNET`-only (`0` location/scan permissions), Caddy `Permissions-Policy: geolocation=()` stays locked, and `core_protocol_engine::directory_and_gps::enforce_zero_gps_on_event` stays 100% pure with zero Nostr-event carve-outs.
- **Privacy & Strict Web CSP Parity (`SEC-P3-04`, `scripts/verify_web_sri_and_csp.mjs`):** Members must talk strictly to their active Community Relay (or native-only platform fallback), hiding member IP addresses and viewing pan/zoom patterns from `tile.openstreetmap.org` and `api.btcmap.org`. Web Companion (`/app/*`) MUST keep `img-src 'self' data:` and `connect-src 'self' wss:` completely intact.
- **FOSS Sovereignty & `$5/mo` BYOR / Start9 / Umbrel Footprint (`ADR-0004`, `ADR-0005`, `ADR-0006`):** Permissive OSI licenses only (`BSD-3-Clause` / `Apache-2.0` / `MIT`), zero proprietary map SDKs or SaaS billing keys, zero extra server containers, `~0 MB` extra daemon RAM, and hard-capped disk cache (`10–50 MB` typical) so `$5/mo` `1–2 GB` RAM nodes never exhaust RAM or SSD.
- **OpenStreetMap Tile Usage Policy & ODbL Compliance:** Identifying `User-Agent`, strictly on-demand tile fetching (never bulk-scraping), minimum `>= 7 d` (`604_800 s`) cache TTL, never sending `Cache-Control: no-cache` upstream, conservative outbound rate limits, single-flight coalescing, and visible `© OpenStreetMap contributors` attribution inside the map UI.
- **Strict Accepted-ADR Stack Discipline:** Reuse `Rust` (`Axum`/`sqlx`/`hyper`/`tokio`, **`0` `reqwest`** per `deny.toml`), `Caddy` (`caddy:2.9.1-alpine`, zero third-party Go/xcaddy plugins), `Flutter/Dart` (`flutter_map` + `latlong2` added via Human-approved Tier-1 `pubspec.yaml` update), and dual `SQLite WAL` + `PostgreSQL 16+` embedded `include_str!` migrations.
- **R3 Automated Bug-Fixing Readiness (`AUTOMATED_BUGFIX_PREREQUISITES.md`):**
  - **Zero new C-ABI exports** (exact 17 production exports in `crates/app-runtime/src/ffi_cabi.rs` remain locked).
  - **100% Offline Deterministic Tests (`R3.2`):** Injectable `KijijiMapTileProvider` returning an in-RAM 1×1 transparent PNG in `flutter test --no-pub`, plus pure-Rust `TileUpstreamPort`, `OsmPublisherPort`, `BtcMapSyncPort`, `ClockPort`, and `EntropyPort` test doubles (`0` network calls, `0` flakes across 3× runs).
  - **Two-Stage Pillar R3.3 Redaction Parity:** OSM OAuth2 secrets and storefront coordinate fields scrubbed across BOTH Stage-1 `crates/core-redaction` and Stage-2 `infra/compose/otel-collector.yaml`.
  - **Fail-Closed Default-Deny Blast-Radius Tiers (`R3.4`, `R3.7`, `QA-P3-03`).**

---

## 3. Options Considered

### Option 1 — Embedded FOSS `flutter_map` + BBox-Bounded Community/Platform Tile Proxy (`/tiles/{z}/{x}/{y}.png`) + Admin-Mediated OSM Publishing & Daily Relay BTCMap Cache *(Recommended)*
- **Summary:** Embed `flutter_map` (`BSD-3-Clause`) + `latlong2` (`Apache-2.0`) inside `LocalMerchantMapSheet` (zero external redirects, zero GPS permissions, zero "Locate Me" dot); route `/tiles/{z}/{x}/{y}.png` through Caddy (`{$PCA_RELAY_HOST}` strict integer regex + empty-query guard; `404` blocked on `{$PCA_MEDIA_HOST}`) to `services/relay-server`, which enforces Mercator bounding-box bounds (`z = 10..17`), disk-quota LRU caching (`~10–30 MB` typical, `50 MiB` default cap), single-flight coalescing, Tier-1 `ssrf.rs` pinning, `max_redirects = 0`, and OSM Tile Usage Policy compliance; offer native-only fallback to `https://<DEFAULT_PLATFORM_LNURL_DOMAIN>/tiles/{z}/{x}/{y}.png`; store opted-in `VerifiedMerchant` storefront coordinates in a dedicated relay table (`verified_merchant_storefronts`, 5-decimal fixed-point `lat_e5`/`lon_e5`) keeping all Nostr events 100% `ZERO_GPS_VIOLATION`-pure; allow Community `Owner`/`BoardAdmin` to optionally connect ONE OSM OAuth2 PKCE account in `/admin/` to publish/update verified shops to OSM v0.6; and optionally run a daily 24h relay-side BTCMap bbox cache served at authenticated `GET /api/v1/map/merchants`.
- **Pros:**
  - **Zero external redirects** and **zero member IP leakage** to upstream OSM or BTCMap servers.
  - **Zero Web CSP weakening:** `/tiles/*` is served strictly same-origin on `{$PCA_RELAY_HOST}`, keeping `img-src 'self' data:` and `verify_web_sri_and_csp.mjs` 100% intact.
  - **Zero GPS permissions & zero Nostr Zero-GPS carve-outs:** `AndroidManifest.xml` stays `INTERNET`-only; `enforce_zero_gps_on_event` and `member_p2p` listings remain unconditionally Zero-GPS.
  - **Zero per-merchant OSM accounts:** One Community Admin account publishes verified shops cleanly with canonical `currency:XBT=yes` + `payment:lightning=yes` tags for automatic BTCMap indexing.
  - **3G-fast & `$5/mo` BYOR-friendly:** Local on-device LRU tile cache + `10–30 MB` community disk cache + zero extra containers + `~0 MB` steady-state RAM overhead.
  - **100% deterministic offline tests (`R3.2`):** Injectable RAM 1×1 PNG `TileProvider` guarantees `0` network calls and `0` flakes in `flutter test --no-pub`.
- **Cons:**
  - Adds two permissive FOSS Dart packages (`flutter_map`, `latlong2`) to Tier-1 `apps/client_flutter/pubspec.yaml` / `pubspec.lock`, requiring pre-baked `PUB_CACHE` refresh for offline CI and reproducible APK builds.
  - Community Hosts who opt into local map tiles must configure their town's geographic bounding box (`PCA_MAP_BBOX`) in `.env` or `/admin/` (mitigated cleanly on native mobile/desktop via the optional platform fallback proxy).
  - If shared platform fallback tile traffic scales across many communities globally, the platform host must swap its `PCA_TILE_UPSTREAM_BASE_URL` from `tile.openstreetmap.org` to a self-hosted FOSS OSM tile renderer (documented operational scaling trigger in §6.2).

### Option 2 — Direct Client-Side Fetches to Public `tile.openstreetmap.org` & `api.btcmap.org` + Per-Merchant OSM Accounts (or External Browser Redirects)
- **Summary:** Have the Flutter client fetch raster tiles directly from `https://tile.openstreetmap.org/{z}/{x}/{y}.png` and merchant pins directly from `https://api.btcmap.org/...`, or launch external browser tabs to `btcmap.org` / `openstreetmap.org`, requiring individual merchants to manage their own OSM accounts.
- **Pros:**
  - Zero server-side tile caching or `/admin/` OAuth2 code in `services/relay-server`.
- **Cons:**
  - **Severe Member Privacy Leak:** Exposes every member's IP address, viewport pan/zoom coordinates, and active timestamps directly to third-party OSM and BTCMap infrastructure.
  - **Breaks Web Companion Strict CSP (`SEC-P3-04`):** Would require relaxing `img-src 'self' data:` and `connect-src 'self' wss:` to allow external third-party origins, weakening our audited XSS/exfiltration boundary.
  - **Violates OSM Tile Usage Policy & UX Requirements:** Uncached mobile fleets risk immediate OSM IP/User-Agent bans; external browser redirects break the in-app experience; requiring non-technical local merchants to register and maintain individual OSM accounts fails grassroots adoption.

### Option 3 — Proprietary Mobile Map SDKs (Google Maps SDK / Mapbox) + Device GPS ("Near Me")
- **Summary:** Integrate Google Maps SDK or Mapbox native plugins alongside OS GPS permissions (`ACCESS_FINE_LOCATION` / `ACCESS_COARSE_LOCATION`) to render vector maps and show a "blue dot" user-location marker.
- **Pros:**
  - Polished proprietary vector rendering and turnkey turn-by-turn directions.
- **Cons:**
  - **Violates FOSS & Reproducible APK Guarantees (`ADR-0002`, `ADR-0005`):** Proprietary Google Play Services / Mapbox SDKs break F-Droid, Zapstore, and `--network=none` reproducible FOSS builds and introduce per-load SaaS billing/token lock-in.
  - **Violates Core Zero-GPS Security Invariant (`ZERO_GPS_VIOLATION`):** Requesting Android/iOS GPS permissions creates physical surveillance risk for vulnerable community members and directly violates `ADR-0002`–`ADR-0006`.

---

## 4. Decision

**Adopt Option 1: Embedded Pure-FOSS `flutter_map` (`BSD-3-Clause`) + `latlong2` (`Apache-2.0`) Inside `LocalMerchantMapSheet` (Zero External Redirects, Zero GPS Permissions), Hardened BBox-Bounded Community/Platform Tile Proxy (`/tiles/{z}/{x}/{y}.png`, `z = 10..17`), Strictly Isolated Verified-Merchant Storefront Pin Storage (`public_shop_lat_e5`/`public_shop_lon_e5`, 5-Decimal Precision), Admin-Mediated Single-Account OSM OAuth2 PKCE Publishing (`currency:XBT=yes`, `payment:lightning=yes`), Optional 24h Relay-Side BTCMap Regional Cache (`GET /api/v1/map/merchants`), and Offline Injectable 1×1 PNG `TileProvider` Testability (`R3.2`).**

### Structural Topology Overview

```mermaid
flowchart TD
    subgraph Client["Kijiji Flutter Client (Tier 2/3 — 0 GPS Perms, 0 External Redirects, 17 Locked C-ABI Exports)"]
        MarketUI["MarketTabBody (BTCMap Card + StiftIconId.location Pin) -> LocalMerchantMapSheet (flutter_map + latlong2)"]
        TileSvc["Tier-2 MapTileService + Bounded On-Device LRU Cache (<= 25 MiB Native; Browser Cache Only on Web)"]
        TestTile["Test Seam: OfflineTransparentTileProvider (67-Byte 1x1 PNG in RAM; 0 Network in flutter test)"]
        MarketUI --> TileSvc
        MarketUI -. "Widget Tests Only" .-> TestTile
    end

    subgraph Node["Sovereign Community Node (BYOR $5/mo | Start9 | Umbrel | Managed — Zero Extra Containers)"]
        Caddy["Tier-1 Caddy Edge (PCA_RELAY_HOST: Strict ^/tiles/10..17 Regex, GET/HEAD, Empty Query; PCA_MEDIA_HOST: 404 on /tiles/*)"]
        TileProxy["Tier-2 map_tiles.rs (Tier-1 Mercator BBox Gate + ClockPort Disk LRU <= 50 MiB / 4096 Files + Single-Flight <= 64)"]
        MapApi["Tier-2 map_merchants.rs (Authenticated GET /api/v1/map/merchants + Optional 24h Regional BTCMap Sync)"]
        AdminOsm["Tier-1 admin_api OSM Sync (Owner/BoardAdmin Only, OAuth2 PKCE <= 16, AEAD+AAD Token, Zero-XXE XML)"]
        Store["Tier-1 Dual SQLite WAL / PG16+ (0004_*/0005_*: verified_merchant_storefronts, btcmap_cached_merchants, osm_oauth_credentials)"]
        Caddy --> TileProxy
        Caddy --> MapApi
        Caddy --> AdminOsm
        MapApi --> Store
        AdminOsm --> Store
    end

    subgraph External["Pinned Public HTTPS Upstreams (Tier-1 ssrf.rs, Port 443, max_redirects=0, 0 reqwest, 0 Member IPs)"]
        OsmTiles["tile.openstreetmap.org (On-Demand Raster Tiles; Explicit User-Agent; >= 7d Cache TTL)"]
        OsmApi["api.openstreetmap.org/api/0.6 + www.openstreetmap.org/oauth2 (Admin Publish: currency:XBT=yes, payment:lightning=yes)"]
        BtcMapApi["api.btcmap.org (Optional 24h BBox Read-Only Pull; <= 2 MiB Cap)"]
        PlatformTiles["Optional Native-Only Platform Fallback Tile Proxy (https://DEFAULT_PLATFORM_LNURL_DOMAIN/tiles/z/x/y.png)"]
    end

    TileSvc -->|"1st: Active Community HTTPS /tiles/* (Web Strictly 'self' Only)"| Caddy
    TileSvc -. "2nd: Native-Only Fallback When Community Tiles Disabled" .-> PlatformTiles
    MarketUI -->|"NIP-98 Authenticated GET /api/v1/map/merchants"| Caddy
    TileProxy -->|"Stripped Client Headers; <= 2 req/s; PNG Verified"| OsmTiles
    AdminOsm -->|"Explicit Admin Action Only (FF_MAP_OSM_PUBLISH_ENABLED)"| OsmApi
    MapApi -. "Opt-In 24h Background Pull (FF_MAP_BTCMAP_SYNC_ENABLED)" .-> BtcMapApi
    PlatformTiles -->|"Same BBox-Allowlisted Proxy Rules"| OsmTiles
```

---

### 4.1 FOSS Map Widget, Zero External Redirects & License Compliance (`BC-02` / `BC-03` / `BC-04`)

1. **Zero External Redirects & Interactive In-App Entrypoints:**
   - Tapping **`Key('market_btcmap_card')`** (`BTCMap · <Community>`) OR any verified merchant card's location-pin icon button (`Key('market_merchant_pin_<id>')` using **`StiftIconId.location`** in `apps/client_flutter/lib/presentation/tabs/market_tab.dart`) opens **`LocalMerchantMapSheet`** (`apps/client_flutter/lib/presentation/screens/local_merchant_map_sheet.dart`, extracted from the legacy link-copy stub in `market_product_detail_sheet.dart:1135-1479`).
   - **Strictly Zero External Navigation:** `LocalMerchantMapSheet` NEVER invokes `url_launcher`, `window.open`, Android `ACTION_VIEW` intents, or external redirects to `btcmap.org`, `openstreetmap.org`, or Google/Apple Maps. The legacy clipboard link-copy card is replaced by the live interactive OpenStreetMap canvas with pan, pinch-zoom (`z = 10..17`), camera bounds locked to the community's `LatLngBounds` (`CameraConstraint.contain`), tappable merchant pins, a compact in-sheet merchant detail card linking directly to the in-app Shop Profile / Pay / Zap flow, and a calm **"Center on Community"** button (**zero** "Locate Me" / GPS dot button!).
   - **Visual Trust Separation Between Pin Types:**
     - **Community Verified Shop Pins (`source = "community_verified"`):** Rendered with Kijiji Sun-Gold / Bitcoin Orange marker styling + `StiftIconId.verified` / `StiftIconId.location`, displaying verified shop name, specialty, active discount badge (if any), landmark label, and in-app *"Open Shop"* / *"Pay / Zap"* actions.
     - **Regional BTCMap Pins (`source = "btcmap_regional"`):** Rendered with a visually distinct muted neutral marker and explicit non-spoofable label **`"BTCMap · External listing (not verified by this community)"`** — never displaying Kijiji's verified-shop badge or impersonating a community merchant.
   - **Mandatory OpenStreetMap Attribution (`ODbL`):** A compact, WCAG-AA readable bottom-right attribution pill displays **`© OpenStreetMap contributors`** strictly as plain in-app text (with an optional local in-sheet attribution info dialog, zero external browser redirects).
2. **FOSS Dependency Additions & License Audit (`apps/client_flutter/pubspec.yaml` — Tier 1):**
   - Add strictly two direct pure-Dart FOSS map packages under `dependencies:` in `apps/client_flutter/pubspec.yaml` (pinned via `pubspec.lock` and pre-baked into offline `PUB_CACHE` for hermetic `--no-pub` CI & `--network=none` reproducible APKs):
     - **`flutter_map`** — License: **`BSD-3-Clause`** (permissive OSI FOSS; 100% Dart/Flutter rendering; zero native platform views, zero Google Maps SDK, zero Mapbox SDK/tokens, zero location/GPS plugins).
     - **`latlong2`** — License: **`Apache-2.0`** (permissive OSI FOSS; pure Dart coordinate/distance utilities).
   - **Transitive License & Binary-Hygiene Gate:** Every transitive package pulled by `flutter_map` and `latlong2` MUST carry an OSI-permissive license compatible with `deny.toml` (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`), add **0** Android native `.so` / Google Play Services / Mapbox binaries, and add **0** permissions to `AndroidManifest.xml` or `Info.plist`.
3. **3G-Friendly On-Device Bounded Tile Cache (`apps/client_flutter/lib/application/map_tile_service.dart`, Tier 2):**
   - **Local Client-Side Tile URL Construction (Fail-Closed Origin Pinning — `SEC-ADR07-01`):**
     - `GET /api/v1/map/merchants` MUST **NEVER** return a server-supplied `tile_url_template` (eliminating server-directed tracking/SSRF origin injection). Clients construct tile URLs **strictly locally** from `tile_proxy_enabled: bool` + pinned origin + hardcoded literal path **`/tiles/{z}/{x}/{y}.png`**:
     1. When `tile_proxy_enabled == true`: construct `https://<active_relay_host>/tiles/{z}/{x}/{y}.png` using the authenticated active community's pinned `active_relay_host` (validated strictly via `isValidPublicFqdn` + HTTPS port `443`; never accepting arbitrary tile URLs from server DTOs or untrusted Nostr events!).
     2. On **native platforms ONLY (`!kIsWeb`)**, when `tile_proxy_enabled == false`: optionally construct **`https://<platformLnurlDomain>/tiles/{z}/{x}/{y}.png`** using strictly `AppRuntimeFacade.platformLnurlDomain` (`DEFAULT_PLATFORM_LNURL_DOMAIN`, zero hardcoded domain literals per `INV-M23-06`).
     3. On **Web Companion (`kIsWeb`)**, NEVER load tiles cross-origin: if `tile_proxy_enabled == false`, gracefully render the merchant list view + calm *"Interactive map tiles are not enabled on this community server yet"* notice — keeping `/app/*` CSP `img-src 'self' data:` **100% unchanged**!
   - **Bounded On-Device Cache & Injectable Offline Seams (`QA-ADR07-03`):** On native platforms, `MapTileService` / `KijijiCachedNetworkTileProvider` injects **`nowUnix` clock**, **`byteFetcher`**, and **`cacheDir`/storage** seams so PNG magic validation (`\x89PNG\r\n\x1a\n`), `<= 256 KiB` size cap, `7 d` TTL (`604_800 s`), and **`25 MiB` `ClockPort`-driven LRU eviction** are 100% unit-testable offline with zero filesystem/network flakes. On Web (`kIsWeb`), relies strictly on standard same-origin HTTP browser caching (`0 bytes` written to `IndexedDB`/`localStorage`, preserving `DAG-04` and `OQ-008`!).

---

### 4.2 Privacy-First Community Relay / Caddy Tile Proxy & Cache (`/tiles/{z}/{x}/{y}.png`)

1. **Caddy Edge Layer (`infra/caddy/Caddyfile` & `infra/caddy/Caddyfile.local`, Tier 1):**
   - **Primary Relay Origin (`{$PCA_RELAY_HOST}`):** Add a strictly bounded tile matcher **before** the fail-closed `404` catch-all while preserving ALL existing global headers (`Strict-Transport-Security`, `Content-Security-Policy`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `Permissions-Policy: geolocation=(), microphone=(), camera=(), interest-cohort=()`, `-Server`) and zero weakening of `scripts/verify_web_sri_and_csp.mjs`:
     ```caddyfile
     # Reject any query-string cache-busting attempt on `/tiles/*`
     @tile_bad_query {
         path /tiles/*
         expression {http.request.uri.query} != ""
     }
     handle @tile_bad_query {
         respond 400
     }

     # Bounded OSM Raster Tile Proxy (`ADR-0007`: GET/HEAD only, z=10..17, canonical integer x/y, no leading zeros)
     @tile_routes {
         method GET HEAD
         path_regexp tile ^/tiles/(1[0-7])/(0|[1-9][0-9]{0,5})/(0|[1-9][0-9]{0,5})\.png$
     }
     handle @tile_routes {
         reverse_proxy relay-server:8080 {
             header_up -Cookie
             header_up -Authorization
         }
     }
     ```
     - Any non-matching `/tiles/*` request (e.g., `POST`/`PUT`/`DELETE`, path traversal `..`, `z < 10` or `z > 17`, leading zeros `00012`, non-`.png` extensions, extra segments) falls through immediately to Caddy's fail-closed **`handle { respond 404 }`** without touching `relay-server`.
     - **OAuth Callback Access-Log Hygiene (`SEC-ADR07-02`):** Caddy MUST omit or redact query strings on `/admin/osm-callback` access logs (e.g., `log_skip` on `/admin/osm-callback` or Caddy `format filter` redacting `request>uri_query` and stripping the `?…` query suffix from `request>uri`) so transient OAuth2 `code`/`state` values NEVER land in edge access logs.
   - **Isolated Media Origin (`{$PCA_MEDIA_HOST}`):** Add `/tiles /tiles/*` to `@blocked_media_routes` so the isolated Blossom media host strictly returns **`404`** on all tile paths (preserving full origin isolation!).
2. **Relay Tile Proxy Engine (`services/relay-server/src/ws_transport/map_tiles.rs` + Tier-1 pure math/SSRF in `crates/core-protocol-engine`):**
   - **Fail-Closed Boot Gate (`startup_preflight.rs`):**
     - `FF_MAP_TILE_PROXY_ENABLED` defaults to **`false`**.
     - **BBox-Probe Privacy Disclosure (`SEC-ADR07-04`):** Enabling `FF_MAP_TILE_PROXY_ENABLED=true` inherently reveals the community's approximate geographic `PCA_MAP_BBOX` to unauthenticated callers via `200` vs. `404` tile probes. **Location-sensitive or high-risk communities MUST keep `FF_MAP_TILE_PROXY_ENABLED=false`** (relying on non-location directory cards or native platform fallback).
     - If `FF_MAP_TILE_PROXY_ENABLED=true`, boot **FAILS CLOSED** (`ErrorCode::RelayFailClosedMisconfigured`) unless:
       - `PCA_MAP_BBOX` (`"min_lat,min_lon,max_lat,max_lon"`) parses cleanly into valid finite WGS-84 bounds (`-85.0511 <= min_lat < max_lat <= 85.0511`, `-180.0 <= min_lon < max_lon <= 180.0`), with span **`<= MAP_BBOX_MAX_SPAN_DEGREES_E5` (`1.00000°` × `1.00000°`, ~`111 km × 111 km`)** per community (preventing accidental global tile mirroring!).
       - `PCA_TILE_UPSTREAM_BASE_URL` (default `https://tile.openstreetmap.org`) passes Tier-1 `core_protocol_engine::ssrf` validation (public lowercase FQDN, HTTPS port `443`, zero IP literals/private ranges/userinfo/redirects).
       - `PCA_TILE_CACHE_MAX_BYTES` is within `10 MiB..=256 MiB` (default **`50 MiB`**; typical town at `z = 10..17` consumes `~10–30 MB` on disk inside existing `relay_data:/var/lib/pca/tiles`, requiring zero extra Docker volumes or containers!) and tile file count is hard-capped at **`MAP_TILE_CACHE_MAX_FILES = 4_096`** (`SEC-ADR07-04`, preventing inode exhaustion).
   - **Defense-in-Depth Request Validation & Geographic Bounding Box Check:**
     - Re-validates `z ∈ 10..=17`, `0 <= x < 2^z`, `0 <= y < 2^z`, empty query string, and enforces a bounded RAM per-IP rate limiter (`MAP_TILE_CLIENT_IP_MAX_REQ_PER_MIN = 120 req/min`, max `4_096` IP entries, `24 h` TTL) **reusing `extract_public_discovery_ip_key`** (honoring `PCA_TRUSTED_PROXY_IP` rightmost hop ONLY — preventing spoofed `X-Forwarded-For` rate-limit bypass, `SEC-ADR07-04`!).
     - Pure Tier-1 Web Mercator converter (`crates/core-protocol-engine/src/map_bounds.rs`) computes inclusive `[x_min..=x_max]` and `[y_min..=y_max]` for `PCA_MAP_BBOX` at zoom `z` (plus a deterministic `1`-tile viewport edge buffer so markers near the community border render cleanly). Any `(z, x, y)` outside those bounds is rejected immediately with **`404` (`ErrorCode::MapTileOutOfBounds`)** — zero upstream fetch, zero disk write.
   - **Disk Cache (`ClockPort`-Driven LRU Index), Atomic Writes, PNG Verification & Bounded Single-Flight Coalescing (`QA-ADR07-01`, `SEC-ADR07-04`):**
     - Tile metadata (`cached_at_unix`, `last_accessed_at_unix`, `byte_len`) is tracked in an in-memory **`ClockPort`-driven LRU/TTL index** (hydrated cleanly from cache directory on boot; zero reliance on OS filesystem `mtime` granularity!) with deterministic **`(z, x, y)` ascending tie-breaker** whenever timestamps match.
     - Cache hits read directly from `{cache_dir}/{z}/{x}/{y}.png` when `clock.now_unix() - cached_at_unix < cache_ttl_secs` (`default 14 d`, `min 7 d`), updating `last_accessed_at_unix = clock.now_unix()`.
     - Cache misses coordinate via a **strictly bounded single-flight map** (`HashMap<(u8, u32, u32), ...>`, hard cap **`<= 64` concurrent in-flight keys**; exceeding `64` fails fast with **`503` / `429`**) so concurrent member requests for the same tile trigger **at most `1` upstream HTTP fetch** with bounded RAM.
     - Upstream fetch uses pure-Rust `hyper`/`tokio` behind `TileUpstreamPort` (**`0` `reqwest`** per `deny.toml`), enforcing:
       - Tier-1 `ssrf.rs` post-DNS dial-time global-unicast IP pinning (failing closed on mixed public+private RRsets),
       - **`max_redirects = 0`** (strictly zero HTTP `3xx` redirect following — defeating redirect-to-metadata SSRF!),
       - `<= 10 s` connect/read timeout,
       - **`<= 256 KiB` (`MAP_TILE_MAX_BYTES`)** streamed response size cap,
       - **Strict 8-byte PNG magic header validation (`\x89PNG\r\n\x1a\n`)** before caching or serving (rejecting spoofed HTML/SVG/XML/error-page responses!).
     - Atomic temp-file write + rename into `{cache_dir}/{z}/{x}/{y}.png`; deterministic `ClockPort`-driven LRU eviction (evicting lowest `last_accessed_at_unix`, breaking ties by ascending `(z, x, y)`) runs before total bytes exceed `PCA_TILE_CACHE_MAX_BYTES` OR file count exceeds **`MAP_TILE_CACHE_MAX_FILES = 4_096`**.
     - Response headers emitted strictly everywhere (community relay AND platform fallback — `SEC-ADR07-04`): `Content-Type: image/png`, `X-Content-Type-Options: nosniff`, `Cache-Control: public, max-age=604800, stale-while-revalidate=86400`, **`Cross-Origin-Resource-Policy: same-origin`** (zero `cross-origin` relaxation anywhere; native mobile/desktop clients ignore browser CORP while browsers stay strictly same-origin!).
   - **OpenStreetMap Tile Usage Policy Compliance (`QA-ADR07-02`):**
     - Sends explicit identifying `User-Agent`: `KijijiCommunityRelay/<semver> (+https://<DEFAULT_PLATFORM_LNURL_DOMAIN>/ops/osm-tiles; bounded-community-cache)`.
     - Strips ALL client headers (`Cookie`, `Authorization`, `Referer`, `X-Forwarded-For`, `User-Agent`) before contacting upstream OSM — **upstream OSM never sees any member IP or identity**.
     - **Never** sends `Cache-Control: no-cache` or `Pragma: no-cache`; honors upstream `ETag` / `If-None-Match` on conditional revalidation after TTL expiry; enforces minimum `7 d` (`604_800 s`) TTL floor.
     - Enforces a **`ClockPort`-backed outbound token-bucket throttle** (**`<= 2 req/s` sustained, burst `8`, max `2` concurrent upstream sockets**), fetches strictly on-demand (zero background bulk pre-scraping), enforces a **`ClockPort`-backed `Retry-After` cooldown** on HTTP `429`/`503`, and serves stale cached tiles on upstream outages so community maps stay resilient!
3. **Optional Platform Fallback Tile Proxy (`https://<DEFAULT_PLATFORM_LNURL_DOMAIN>/tiles/{z}/{x}/{y}.png`):**
   - Runs the identical hardened Caddy + Rust tile proxy code (including `Cross-Origin-Resource-Policy: same-origin`) on the Kijiji platform host (`DEFAULT_PLATFORM_LNURL_DOMAIN`: interim `rindingvijk.com` -> `<PENDING_FINAL_KIJIJI_DOMAIN>`).
   - **Anti-Open-Proxy Guard & Zero IP Retention (`SEC-ADR07-04`):** The platform fallback proxy MUST NEVER operate as an unrestricted global OSM proxy. It enforces an explicit allowlist of registered active community bounding boxes (loaded from signed community directory config), strict per-IP rate limits (in volatile RAM only via `extract_public_discovery_ip_key`), **zero client IP retention in edge/OTel access logs** (strip/omit client IP on all platform `/tiles/*` logs; emit strictly non-PII aggregate metrics), disk byte/file quota caps, and an operational trigger (§6.2) to point `PCA_TILE_UPSTREAM_BASE_URL` at a self-hosted FOSS OSM tile server once aggregate upstream volume exceeds OSM's modest-use fair-use guideline.

---

### 4.3 Clear Privacy Boundary: Public Verified Shops vs. Strictly Zero-GPS Members

| Data Surface / Actor | Geographic Coordinates Permitted? | Enforcement Mechanism | Wire / Storage Boundary |
|---|---|---|---|
| **All Community Members (Posts `kind:1`, Replies, DMs `kind:1059`, Reports `kind:1984`, Personal `kind:0`, `NIP-52` Events `kind:31922..=31925`, `member_p2p` Listings `kind:30402` & `pickup_area`)** | **NEVER (`0` Coordinates, `0` Geohashes)** | Unconditional `core_protocol_engine::directory_and_gps::enforce_zero_gps_on_event` + `validate_market_listing_30402` + `AndroidManifest.xml` zero-location perms -> **`ErrorCode::ZeroGpsViolation`** | Nostr events & `DirectoryCard7Fields` stay 100% Zero-GPS pure with **zero** carve-outs. |
| **Client Device GPS / Location Hardware** | **NEVER ACCESSED** | `0` Android `ACCESS_FINE_LOCATION` / `ACCESS_COARSE_LOCATION` / `BLUETOOTH_SCAN`; `0` iOS location entitlements; Caddy `Permissions-Policy: geolocation=()` | No blue dot, no "Locate Me", no proximity/distance sorting using device GPS. |
| **Opted-In `NIP-43` `VerifiedMerchant` Public Storefront ONLY** | **YES — Strictly Opt-In Public Storefront Only** (`public_shop_lat`, `public_shop_lon` rounded to 5 decimals `~1.1 m`) | Role gate (`VerifiedMerchant` owner-only OR `Owner`/`BoardAdmin` via `/admin/`), explicit `publish_public_pin = true` (default `false`) & separate `osm_sync_consent` (default `false`), **strict HTTP `400` rejection** for coordinates outside community `PCA_MAP_BBOX` (`SEC-ADR07-03`) | Dedicated relay SQL table **`verified_merchant_storefronts`** (`0004_*` / `0005_*` sequential migration) served strictly via authenticated **`GET /api/v1/map/merchants`** (NEVER embedded in `kind:0` or `kind:30402` Nostr events!). |

- **Why Separate Relay Storage (`verified_merchant_storefronts`) Instead of Nostr `kind:0`/`kind:30402` Tags?**
  1. Preserves `enforce_zero_gps_on_event` (`directory_and_gps.rs:404-447`) with **zero** conditional bypasses — eliminating the risk of a parser bug allowing non-merchants to smuggle coordinates into Nostr events.
  2. Guarantees merchant storefront coordinates stay scoped strictly inside the closed community relay until an Admin explicitly publishes them to public OpenStreetMap (zero accidental `NIP-65` public-relay leakage).
  3. Automatically hides a storefront pin the instant a merchant's `VerifiedMerchant` role is revoked or demoted (`live_revocation.rs` + SQL `JOIN` against active `community_members` where `role = 'verified_merchant'` and `membership_state = 'active'`).
  4. Stores coordinates strictly as fixed-point integers (`public_shop_lat_e5: i32`, `public_shop_lon_e5: i32`, scale `100_000` = 5 decimal places `~1.1 m`), preventing NaN/Inf/floating-point drift and excessive sub-meter precision.
- **Merchant Self-Service & Admin Mutation Endpoints (`SEC-ADR07-03`, `SEC-ADR07-05`):**
  - `PUT /api/v1/merchants/me/storefront` & `DELETE /api/v1/merchants/me/storefront`: Requires fresh single-use `NIP-98` (`auth_nip98.rs`) signed by an active **`CommunityRole::VerifiedMerchant`** (`ShopManager`, `CashierPos`, `Neighbor`, `ProbationMember`, `Tourist`, etc. are **DENIED `403` `ErrorCode::MapStorefrontRoleForbidden`**). Strictly **rejects (`400` `ErrorCode::MapTileOutOfBounds`)** any `lat_e5`/`lon_e5` outside `PCA_MAP_BBOX` (never clamping!), validates plain-text `public_landmark_label` (`1..=96` chars, zero HTML/BiDi/control chars), allowlisted `shop_category`, optional `opening_hours`, and explicit separate booleans `publish_public_pin` (default `false`) and `osm_sync_consent` (default `false`, with mandatory UI disclosure that OSM `ODbL` data persists publicly even if later hidden/revoked in Kijiji).
  - `PUT /api/v1/admin/map/merchants/{shop_pubkey}` & `DELETE /api/v1/admin/map/merchants/{shop_pubkey}`: `Owner` / `BoardAdmin` only (fresh `NIP-98` + CSRF check + hash-chained `moderation_audit_log`), strictly requiring target `shop_pubkey` to hold active `VerifiedMerchant` standing and strictly **rejecting (`400`)** out-of-bbox coordinates.

---

### 4.4 Community-Host OSM / BTCMap Integration (`/admin/` Dashboard & `GET /api/v1/map/merchants`)

1. **Single Community OSM OAuth2 PKCE Account in `/admin/` (Zero OSM Accounts for Local Merchants — `SEC-ADR07-02`, `SEC-ADR07-05`):**
   - Gated strictly by **`FF_MAP_OSM_PUBLISH_ENABLED`** (default **`false`**) and **`Owner` / `BoardAdmin` RBAC** (`Moderator`, `Educator`, and all lower roles **DENIED `403`**).
   - **Fail-Closed Boot Validation (`startup_preflight.rs`):** When `FF_MAP_OSM_PUBLISH_ENABLED=true`, boot **FAILS CLOSED** (`ErrorCode::RelayFailClosedMisconfigured`) unless `PCA_MAP_BBOX` is valid, **`PCA_OSM_CLIENT_ID`** is non-empty printable ASCII, AND **`PCA_OSM_TOKEN_ENCRYPTION_KEY_HEX`** is strictly **64 canonical hex chars and non-zero** (rejecting all-zero keys!).
   - **OAuth 2.0 Authorization Code + PKCE (`S256`) Flow:**
     - Admin clicks *"Connect Community OpenStreetMap Account"* inside Tier-1 `/admin/` (`apps/admin_web/**`).
     - Relay generates 128-bit `state` + 256-bit PKCE `code_verifier` via `EntropyPort`, stores `(state_sha256, code_verifier, admin_pubkey, expires_at_unix = now + 300)` in a **strictly bounded volatile RAM map (`<= 16` pending entries**, `ClockPort`, single-use; exceeding `16` fails closed with `429`), and returns the pinned `https://www.openstreetmap.org/oauth2/authorize` redirect URL requesting strictly minimal scope **`write_api read_prefs`** (`0` broad account-admin scopes).
     - Callback flow (`ADR-0006` §4.3 #2 zero-query-param API parity & `SEC-ADR07-02` log hygiene): OpenStreetMap redirects the Admin's browser to the static same-origin landing path `/admin/osm-callback` (inside `apps/admin_web/**`, with Caddy access logs omitting/redacting query strings on `/admin/osm-callback` AND both Stage-1 `crates/core-redaction` and Stage-2 `otel-collector.yaml` scrubbing `/admin/osm-callback\?[^\s"'<>]+`), which extracts `code` + `state` in volatile RAM, immediately scrubs the browser URL via `history.replaceState`, and posts `{ code, state }` in the JSON body of a fresh **`NIP-98`-authenticated `POST /api/v1/admin/map/osm/exchange`** (`Origin` + `Sec-Fetch-Site: same-origin` CSRF check; verifies `state` in constant time AND verifies the `NIP-98` signer matches the initiating `admin_pubkey`!). Relay exchanges `code` + `code_verifier` server-to-server against hard-pinned `https://www.openstreetmap.org/oauth2/token` (Tier-1 `ssrf.rs`, port `443`, `max_redirects = 0`, `0` `reqwest`), encrypts the OAuth2 token payload using AEAD (`XChaCha20-Poly1305` / `AES-256-GCM`) with a **fresh `EntropyPort` nonce on every write** and **AEAD AAD cryptographically bound to `community_slug`** (zeroizing plaintext tokens in RAM immediately via `Zeroize`), and persists ciphertext in `osm_oauth_credentials` (`id = 1`).
     - **Zero Browser Token Exposure & Upstream Revocation:** The raw OSM OAuth2 access token is **NEVER** returned to `/admin/` JS, **NEVER** stored in `localStorage`/`IndexedDB`, **NEVER** logged (Stage-1 & Stage-2 R3.3 scrubbed), and **NEVER** included in Sovereign Exit Export bundles. Disconnecting (`DELETE /api/v1/admin/map/osm/connection`) atomically deletes `osm_oauth_credentials` locally AND issues a best-effort server-to-server **`POST https://www.openstreetmap.org/oauth2/revoke`** (`ssrf.rs`, `max_redirects = 0`, `<= 5 s` timeout).
2. **Idempotent OSM v0.6 Publishing With Canonical BTCMap Tags (Pure XML Builder & Zero-XXE Reader — `SEC-ADR07-05`):**
   - Admin selects an opted-in Verified Merchant (`publish_public_pin = true` AND explicit **`osm_sync_consent = true`**, which defaults strictly to **`false`**) and triggers `POST /api/v1/admin/map/merchants/{shop_pubkey}/publish-osm` (`NIP-98` + CSRF + `moderation_audit_log`). Both Merchant opt-in and `/admin/` publish confirmation UIs MUST clearly disclose that **OpenStreetMap (`ODbL`) entries remain public on OSM/BTCMap even if the merchant's Kijiji storefront pin is later hidden or revoked**.
   - Pure Tier-1 builder (`crates/core-protocol-engine/src/osm_xml.rs`) enforces OpenStreetMap's **`<= 255`-character cap per tag key and value**, runs **`crates/core-redaction` PII/secret scan across every outbound tag value** (failing closed on emails, phones, `npub1`, `nsec1`, `lud16`, etc.), and constructs strictly XML-escaped OSM v0.6 changeset & node payloads (`&`, `<`, `>`, `"`, `'` escaped; zero raw format interpolation; control/BiDi chars rejected) with canonical tags automatically indexed by **BTCMap**:
     - `name=<verified shop display name>`
     - `currency:XBT=yes`
     - `payment:lightning=yes`
     - `payment:onchain=yes` *(only when merchant opts in)*
     - `<osm_category_key>=<osm_category_val>` *(from closed allowlist, e.g. `shop=convenience`, `shop=bakery`, `amenity=cafe`)*
     - `check_date:currency:XBT=<YYYY-MM-DD>` *(derived strictly from `ClockPort`)*
     - `source=Kijiji Community Verification`
     - Optional validated `opening_hours`
     - **Zero Member PII:** Never publishes personal phone numbers, emails, legal names, or `npub`s to public OSM.
   - Creates/updates strictly against hard-pinned `https://api.openstreetmap.org/api/0.6/` behind mockable `OsmPublisherPort` (`max_redirects = 0`, `ssrf.rs`, `<= 15 s` timeout, `0` `reqwest`). For idempotent updates (`osm_node_id IS SOME`), fetches existing node `version` via a **zero-DTD / zero-XXE pure-Rust XML reader strictly capped at `<= 64 KiB`** (rejecting `<!DOCTYPE`, `<!ENTITY`, or oversized bodies fail-closed!), persisting returned `osm_node_id` and `osm_last_synced_at_unix` in `verified_merchant_storefronts`.
3. **Optional Read-Only Daily Regional BTCMap Cache & Unified `GET /api/v1/map/merchants` (`SEC-ADR07-01`, `SEC-ADR07-03`):**
   - Gated by **`FF_MAP_BTCMAP_SYNC_ENABLED`** (default **`false`**; requires valid `PCA_MAP_BBOX`).
   - Relay runs an optional low-frequency background task every **`86_400 s` (24 hours, via `ClockPort`)** pulling public BTCMap merchant records strictly within `PCA_MAP_BBOX` from hard-pinned `https://api.btcmap.org/...` behind mockable `BtcMapSyncPort` (`ssrf.rs` post-DNS IP pinning, port `443`, `max_redirects = 0`, `<= 2 MiB` response cap, `<= 15 s` timeout, `0` `reqwest`).
   - Sanitizes every incoming record (plain-text strip, rejects HTML/control/BiDi, **strictly drops/discards** any record whose coordinates fall outside `PCA_MAP_BBOX` — NEVER clamping out-of-bbox merchants onto the box border!, rounds valid in-bbox coordinates to 5-decimal `lat_e5`/`lon_e5`, caps at **`MAX_BTCMAP_CACHED_MERCHANTS = 500`** rows) and atomically refreshes `btcmap_cached_merchants`. On upstream failure, preserves last-good cache cleanly (degraded-safe, zero crash!).
   - **`GET /api/v1/map/merchants` (Authenticated Active Members + `CommunityRole::Tourist`):**
     - Requires valid `NIP-98` auth (`auth_nip98.rs`) from an active non-banned, non-dormant community member OR active `CommunityRole::Tourist` (explicitly extending `ADR-0006` §4.2 `Tourist` read-only positive allowlist — unauthenticated callers receive `401` so merchant rosters cannot be scraped per `NEG-02`!).
     - Returns strictly typed `#[serde(deny_unknown_fields)]` JSON (**ZERO `tile_url_template` field** — `SEC-ADR07-01`!):
       - `community_map_bounds`: `{ min_lat, min_lon, max_lat, max_lon, center_lat, center_lon, min_zoom: 10, max_zoom: 17, tile_proxy_enabled }` *(clients build tile URLs strictly locally from `tile_proxy_enabled` + pinned `active_relay_host` or native-only `platformLnurlDomain` + literal `/tiles/{z}/{x}/{y}.png`)*
       - `verified_community_merchants[]`: active `VerifiedMerchant` storefronts (`publish_public_pin = true`, joined live with `community_members`)
       - `regional_btcmap_merchants[]`: cached regional BTCMap entries deduplicated against `verified_community_merchants[].osm_node_id`, explicitly tagged `source: "btcmap_regional"` and `verified_by_community: false`
       - `btcmap_cache_synced_at_unix`: `Option<i64>`

---

### 4.5 Offline Deterministic Testability Contract (`R3.2` — Zero Network, Zero Sleeps, Zero Flakes)

1. **Flutter Unit & Widget Tests (`flutter test --no-pub`, `QA-ADR07-03`):**
   - `LocalMerchantMapSheet` accepts an optional injected **`TileProvider? tileProvider`** (wired through `MapTileService`) and exposes all **6 canonical UI states (`default`, `loading`, `empty`, `error`, `permission-denied`, `rate-limited`) plus the Web `kIsWeb` tile-disabled directory fallback notice**.
   - `MapTileService` injects **`nowUnix` clock**, **`byteFetcher`**, and **`cacheDir`/storage** seams so native `25 MiB` LRU eviction, `7 d` TTL expiry, PNG magic rejection, `> 256 KiB` rejection, and local-only URL construction (`tile_proxy_enabled` + pinned origin + `/tiles/{z}/{x}/{y}.png`) are deterministically unit-tested offline.
   - All Flutter widget tests inject **`OfflineTransparentTileProvider`** returning a static **67-byte 1×1 transparent PNG (`Uint8List`)** synchronously via `MemoryImage`:
     - Makes **`0` real HTTP, DNS, or socket calls**.
     - Renders real `FlutterMap`, `TileLayer`, `MarkerLayer`, pan/zoom controllers, `CameraConstraint.contain`, pin selection, attribution pill, *"Center on Community"* controls, and all 6 states + Web fallback notice deterministically with **`0` flakes across 3× consecutive runs (`just verify-r3-gate`)**.
2. **Rust Unit, Relay Policy & `NEG-24` Tests (`cargo test --workspace --offline`, `QA-ADR07-01`, `QA-ADR07-02`):**
   - All network edges hide behind traits in `crates/core-ports` with deterministic offline doubles in `crates/test-doubles`:
     - **`TileUpstreamPort`** -> **`MockTileUpstreamClient`** equipped with an injectable **`tokio::sync::Notify` / `oneshot` barrier** so `NEG-24C` deterministically proves single-flight coalescing (`20` concurrent requests -> `1` upstream fetch) and `> 64` in-flight rejection (`503`/`429`) with **`0` wall-clock sleeps** — alongside valid PNG, `> 256 KiB` overflow, spoofed HTML/SVG, HTTP `302` redirect rejection, HTTP `429` + `Retry-After`, and stale-cache fallback.
     - **`OsmPublisherPort`** -> **`MockOsmPublisherAdapter`** (asserts exact XML escaping, `<= 255`-char tag cap, pre-publish PII rejection, `currency:XBT=yes`, `payment:lightning=yes`, `check_date:currency:XBT` via `VirtualClock`, zero-DTD/zero-XXE `<= 64 KiB` node `version` parsing, idempotent create vs. update, and best-effort `/oauth2/revoke` on disconnect).
     - **`BtcMapSyncPort`** -> **`MockBtcMapSyncAdapter`** (simulates valid regional merchants, out-of-bbox strict drop, HTML/XSS name injection, `> 2 MiB` truncation abort, and `> 500` row cap).
   - All timers, caches, rate-limiters, and TTLs (`ClockPort`-driven LRU/TTL index with `(z, x, y)` tie-breaker, `ClockPort`-backed outbound token bucket & `Retry-After` cooldown, `24 h` BTCMap sync interval, `300 s` OSM OAuth2 PKCE state TTL, `check_date:currency:XBT`) inject `ClockPort` (`VirtualClock`) and `EntropyPort` (`SeededDeterministicRng`) — strictly **`0` real sleeps**.

---

## 5. Consequences

- **Positive:**
  - Delivers a genuine, smooth, interactive OpenStreetMap Merchant Map **inside** Kijiji with **zero external redirects**, **zero Google/Mapbox proprietary SDKs**, and **zero device GPS permissions**.
  - Protects member IP privacy end-to-end (members talk only to their community relay or native platform fallback) while keeping Web Companion's strict **`img-src 'self' data:`** CSP completely unchanged.
  - Preserves an airtight, zero-exception Zero-GPS wall across all Nostr events (`kind:0`, `kind:1`, `kind:30402`, `kind:31922..=31925`, `kind:1059`) while giving opted-in `VerifiedMerchant` storefronts clean public discoverability.
  - Eliminates friction for grassroots merchants: **0 per-merchant OSM accounts** needed, yet every community-verified shop automatically propagates to global **BTCMap** via the Community Admin's single OSM connection.
  - Gives visiting travelers/`tourist` members regional Bitcoin merchant discovery (`GET /api/v1/map/merchants`) with **zero** third-party API calls from the phone.
  - Preserves 100% offline deterministic `R3.2` CI (`flutter test --no-pub`, `cargo test --offline`) with **0 new C-ABI exports** and `$5/mo` BYOR / Start9 / Umbrel resource parity.
- **Negative / Trade-Offs:**
  - Introduces `flutter_map` (`BSD-3-Clause`) and `latlong2` (`Apache-2.0`) plus their pure-Dart transitive graph into `apps/client_flutter/pubspec.yaml` / `pubspec.lock`, increasing Flutter APK/Web bundle size modestly (`~150–300 KiB`) and requiring an offline `PUB_CACHE` refresh.
  - Requires Community Operators who enable local map tiles to configure a valid `PCA_MAP_BBOX` (up to `1° × 1°` per community) and allocate `10–50 MiB` (`<= 4_096` files) of SSD space on the existing `relay_data` volume.
  - **BBox-Probe Visibility Trade-Off (`SEC-ADR07-04`):** Enabling `FF_MAP_TILE_PROXY_ENABLED=true` reveals a community's approximate `PCA_MAP_BBOX` via unauthenticated `200`/`404` tile probes; location-sensitive communities MUST keep `FF_MAP_TILE_PROXY_ENABLED=false`.
  - **OSM `ODbL` Persistence Trade-Off (`SEC-ADR07-05`):** Storefront data published to OpenStreetMap under `ODbL` remains publicly visible on OSM/BTCMap even if the merchant later hides their Kijiji pin or loses `VerifiedMerchant` status (mitigated via separate opt-in `osm_sync_consent = false` default + explicit UI disclosure).
  - Because Web Companion strictly forbids cross-origin image fetches (`img-src 'self' data:`), Web users on communities that have NOT enabled local `/tiles/*` see the merchant directory list instead of using the cross-origin platform fallback tile proxy (deliberate CSP security trade-off).
  - No "blue dot" / "distance from me" sorting (deliberate Zero-GPS privacy trade-off).
- **Follow-Up Actions:**
  1. **[Completed 2026-12-20]** Round 2 independent verification clearance (`3/3 PASS`: `security-auditor`, `code-reviewer`, `qa-strategist`) and formal acceptance by Human Operator **Ramon Korpel** moving `ADR-0007` to `Accepted` (see §8).
  2. **[Tier Map Synced 2026-12-20; Hook Guard Pending Tier-1 PR]** Synchronize `docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md` (completed `2026-12-20`) and `.agents/hooks/guard.mjs` via Human-approved Tier-1 PR.
  3. Execute implementation in bounded slices: (a) Tier-1 `core-types`/`core-ports`/`core-protocol-engine` (bbox math, storefront validation, OSM XML builder + zero-XXE reader, error codes, redaction keys/URI pattern) + sequential `0004_*` / `0005_*` dual migrations + Caddyfile & `startup_preflight.rs`; (b) Tier-2 `map_tiles.rs` & `map_merchants.rs` + Tier-1 `/admin/` OSM OAuth2 PKCE & publish endpoints; (c) Tier-1 `pubspec.yaml` (`flutter_map` + `latlong2` license/offline-cache audit) + Tier-2 `MapTileService` + Tier-3 `LocalMerchantMapSheet` + `NEG-24A..E` 3× zero-flake gate.

---

## 6. Security, Privacy, Operational & Blast-Radius Tier Impact

### 6.1 Security & Privacy Impact (`security-auditor` Check)
- **Zero-GPS Boundary Integrity (`INV-MAP-01` / `INV-MAP-02`, `SEC-ADR07-03`):** `AndroidManifest.xml` retains strictly `INTERNET` only (`0` location/Bluetooth-scan permissions); `enforce_zero_gps_on_event` and `validate_market_listing_30402` remain 100% unmodified with zero bypass paths. Only `NIP-43`-active `VerifiedMerchant` owners (or `Owner`/`BoardAdmin`) can write opted-in storefront coordinates to `verified_merchant_storefronts` (`publish_public_pin` default `false`, `osm_sync_consent` default `false`), rounded to 5 decimal places and **strictly rejected with HTTP `400`** if outside `PCA_MAP_BBOX` (never silently clamped!). Revoking a merchant immediately removes their pin from `GET /api/v1/map/merchants`.
- **Client-Pinned Tile URLs (`SEC-ADR07-01`):** `GET /api/v1/map/merchants` omits any server-supplied `tile_url_template`; clients construct tile URLs strictly locally from `tile_proxy_enabled: bool` + pinned `active_relay_host` (or native-only `platformLnurlDomain` fallback) + hardcoded `/tiles/{z}/{x}/{y}.png`.
- **Caddy & Relay SSRF / Cache-Exhaustion / BBox-Probe Hardening (`SEC-ADR07-02`, `SEC-ADR07-04`):**
  - Caddy enforces `GET`/`HEAD` only, strict integer regex `^/tiles/(1[0-7])/(0|[1-9][0-9]{0,5})/(0|[1-9][0-9]{0,5})\.png$`, rejects non-empty query strings (`400`, defeating cache-busting DoS), strips `Cookie`/`Authorization`, omits/redacts query strings on `/admin/osm-callback` access logs, strips client IPs on platform fallback `/tiles/*` access logs (zero IP retention), and hard-blocks `/tiles/*` (`404`) on isolated `{$PCA_MEDIA_HOST}`.
  - Relay enforces `Cross-Origin-Resource-Policy: same-origin` everywhere (community AND platform fallback), Mercator `PCA_MAP_BBOX` bounds (`404` out-of-bbox), hard-pinned HTTPS port-443 public-FQDN upstreams via Tier-1 `ssrf.rs` post-DNS IP pinning (rejecting mixed RRsets), **`max_redirects = 0`**, `<= 256 KiB` tile cap, 8-byte PNG magic verification, bounded single-flight coalescing (**`<= 64`** -> `503`/`429`), `ClockPort`-driven disk LRU quota (`50 MiB` default AND **`MAP_TILE_CACHE_MAX_FILES = 4_096`**), and bounded RAM per-IP rate limiting (`120 req/min`) strictly via **`extract_public_discovery_ip_key`** (honoring `PCA_TRUSTED_PROXY_IP` only, preventing `X-Forwarded-For` bypass). Location-sensitive communities MUST keep `FF_MAP_TILE_PROXY_ENABLED=false` because `200`/`404` tile probes disclose `PCA_MAP_BBOX`.
- **OSM OAuth2, AEAD Crypto, Zero-XXE XML & ODbL Consent Protection (`SEC-ADR07-05`):**
  - Single community OSM OAuth2 PKCE (`S256`) flow strictly limited to `Owner`/`BoardAdmin` (`FF_MAP_OSM_PUBLISH_ENABLED`, default `false`; boot validates `PCA_OSM_CLIENT_ID` + non-zero 64-hex `PCA_OSM_TOKEN_ENCRYPTION_KEY_HEX`), minimal `write_api read_prefs` scopes, bounded pending PKCE RAM map (**`<= 16`**, single-use `300 s` `state`), fresh `EntropyPort` nonce per write with AEAD **AAD bound to `community_slug`**, zero browser exposure, zero Sovereign Exit export, best-effort **`POST /oauth2/revoke`** on disconnect, pure Tier-1 XML-escaped changeset/node builder (`<= 255`-char tag limit + `core-redaction` pre-publish PII scan), zero-DTD/zero-XXE pure-Rust XML reader (`<= 64 KiB` cap) for idempotent node `version` reads, and explicit `osm_sync_consent` (`default false`) + `ODbL` persistence disclosure.
- **Anti-Scraping & Trust-Badge Spoofing Prevention (`SEC-ADR07-03`):**
  - `GET /api/v1/map/merchants` requires `NIP-98` auth (active members + `CommunityRole::Tourist`; unauthenticated -> `401`, preserving `NEG-02`).
  - Cached regional BTCMap merchants (`<= 500`, sanitized plain text, `<= 2 MiB` upstream cap, out-of-bbox records **strictly dropped**) are explicitly tagged `verified_by_community: false` and rendered visually distinct from Kijiji Verified Shops.
- **Two-Stage R3.3 Redaction Parity (`crates/core-redaction` + `infra/compose/otel-collector.yaml` — `SEC-ADR07-02`):**
  - Synchronize ALL **15 exact sensitive keys** AND the value-level URI scrubber **`/admin/osm-callback\?[^\s"'<>]+`** across BOTH Stage-1 Rust (`crates/core-redaction`) and Stage-2 OTTL (`infra/compose/otel-collector.yaml`):
    - Keys (15): `osm_access_token`, `osm_refresh_token`, `osm_oauth_code`, `osm_oauth_state`, `osm_code_verifier`, `osm_client_secret`, `pca_osm_token_encryption_key_hex`, `token_ciphertext_b64`, `token_nonce_b64`, `public_shop_lat`, `public_shop_lon`, `public_shop_lat_e5`, `public_shop_lon_e5`, `lat_e5`, `lon_e5`.
    - URI Pattern: `/admin/osm-callback\?[^\s"'<>]+` -> `<REDACTED_R3_3>`.

### 6.2 Operational, Migration & Observability Impact (`deploy-ops` Check)
- **Zero Extra Containers & BYOR `$5/mo` Envelope Preserved:** Tile caching reuses `services/relay-server` + existing `relay_data:/var/lib/pca/tiles` volume (`10–30 MB` typical per community, hard-capped at `50 MiB` default & `4_096` files via `ClockPort` LRU index) and existing `caddy:2.9.1-alpine` (`0` xcaddy plugins, `~0 MB` extra daemon RAM). Compatible identically with BYOR Compose, Start9 (`.s9pk`), Umbrel, and Managed deployments; atomic `< 60 s` rollback preserved via digest-pinned `PCA_RELAY_IMAGE` + `pca-edge-caddy@sha256:`.
- **Dual-Storage Expand-Only Migration & Monotonic Sequencing (`QA-ADR07-04`):**
  - Paired embedded `include_str!` migrations in `migrations/relay_sqlite/` and `migrations/relay_postgres/` (preserving `N-1` compatibility and `cr_p4s5_09` SQLite/PostgreSQL parity). **Explicit Ordering Rule:** Live `services/relay-server/src/db.rs:25-37` currently embeds `0001_initial_schema.sql`, `0002_handles_profiles_and_zaps.sql`, and `0003_admission_invites.sql`; this map migration MUST take the next monotonic sequence number (**`0004_merchant_map_and_osm_btcmap.sql`** if merged ahead of pending `ADR-0006` migrations, or **`0005_merchant_map_and_osm_btcmap.sql`** if `ADR-0006` claims `0004_*`, with paired drill-only `.down.sql`) so `just test-storage-parity` never collides. Tables created:
    1. `verified_merchant_storefronts` (`shop_pubkey PK`, `publish_public_pin`, `osm_sync_consent`, `public_shop_lat_e5`, `public_shop_lon_e5`, `public_landmark_label`, `shop_category`, `opening_hours`, `osm_node_id`, `osm_last_synced_at_unix`, `updated_by_pubkey`, `updated_at_unix`)
    2. `btcmap_cached_merchants` (`btcmap_element_id PK`, `osm_node_id`, `display_name`, `shop_category`, `lat_e5`, `lon_e5`, `accepts_lightning`, `accepts_onchain`, `verified_at_unix`, `cached_at_unix`)
    3. `osm_oauth_credentials` (`id = 1 PK CHECK (id = 1)`, `osm_username`, `token_ciphertext_b64`, `token_nonce_b64`, `connected_by_pubkey`, `connected_at_unix`)
  - **Sovereign Exit (`sovereign_export.rs`):** Exports non-secret `verified_merchant_storefronts` so a community migrating hosts keeps all merchant map pins and `osm_node_id` links intact; explicitly **EXCLUDES** `osm_oauth_credentials` (secrets) and `btcmap_cached_merchants` (re-fetchable cache).
- **3 New Fail-Closed Server Kill Switches (`RelayFeatureFlagsConfig`: `9` live in `startup_preflight.rs` + `4` Accepted `ADR-0006` + `3` `ADR-0007` = `16` total):**
  - `FF_MAP_TILE_PROXY_ENABLED` (default `false`), `FF_MAP_BTCMAP_SYNC_ENABLED` (default `false`), `FF_MAP_OSM_PUBLISH_ENABLED` (default `false`). Any invalid boolean or enabling without required `PCA_MAP_BBOX` (or `PCA_OSM_CLIENT_ID` + non-zero 64-hex `PCA_OSM_TOKEN_ENCRYPTION_KEY_HEX` for OSM publish) fails closed at boot (`RELAY_FAIL_CLOSED_MISCONFIGURED`).
- **Metrics, Alerts & Platform Tile Scaling Trigger:**
  - Static-label Prometheus `/metrics`: `pca_map_tile_cache_bytes`, `pca_map_tile_cache_files`, `pca_map_tile_hits_total`, `pca_map_tile_misses_total`, `pca_map_tile_inflight_rejected_total`, `pca_map_tile_upstream_429_total`, `pca_map_btcmap_cached_merchants`, `pca_map_osm_sync_failures_total`.
  - `slo_rules.yml` alert on sustained upstream `429` rate or disk cache eviction thrashing.
  - **Platform Fallback Scaling Trigger:** On the shared Kijiji platform fallback tile proxy (`DEFAULT_PLATFORM_LNURL_DOMAIN`), if rolling 24h upstream tile misses exceed `50_000 req/day` or upstream returns sustained `429`s, operator switches `PCA_TILE_UPSTREAM_BASE_URL` to a self-hosted FOSS OSM tile server (zero client update required!).

### 6.3 Blast-Radius Tier Impact (`BOUNDED_CONTEXTS_AND_TIER_MAP.md` & `QA-P3-03` Default-Deny Preserved)

> **Fail-Closed Default-Deny Rule (`QA-P3-03`):** Every newly introduced path below defaults automatically to **Tier 1 (`HITL_REQUIRED`)** in `.agents/hooks/guard.mjs` until both `BOUNDED_CONTEXTS_AND_TIER_MAP.md` (synced `2026-12-20`) and `.agents/hooks/guard.mjs` (pending Human-approved Tier-1 PR) are explicitly synchronized.

| Blast-Radius Tier | Exact Path Globs (`ADR-0007`) | Diff Cap & Approval Gate | Rationale |
|---|---|---|---|
| **Tier 1: Critical / Immutable (`HITL_REQUIRED` Always)** | • **Mobile Manifests, Dependencies & Web CSP:** `apps/client_flutter/android/app/src/main/AndroidManifest.xml`, `apps/client_flutter/ios/**`, `apps/client_flutter/pubspec.yaml`, `apps/client_flutter/pubspec.lock`, `apps/client_flutter/web/**`<br>• **Caddy Security / SSRF / CSP Edge & Verifiers:** `infra/caddy/Caddyfile`, `infra/caddy/Caddyfile.local`, `scripts/verify_web_sri_and_csp.mjs`<br>• **Zero-GPS Boundary, Pure Mercator BBox, SSRF, OSM XML Builder/Reader & R3.3 Redaction:** `crates/core-types/**`, `crates/core-ports/**`, `crates/core-protocol-engine/**` *(incl. `directory_and_gps.rs`, `map_bounds.rs`, `osm_xml.rs`, `ssrf.rs`)*, `crates/core-redaction/**`, `infra/compose/otel-collector.yaml`<br>• **Migrations, Boot Preflight, Admin OSM OAuth2 & Sovereign Export:** `migrations/relay_{sqlite,postgres}/000{4,5}_*`, `services/relay-server/src/startup_preflight.rs`, `services/relay-server/src/admin_api/**`, `services/relay-server/src/sovereign_export.rs`, `apps/admin_web/**`, `tests/neg_suites/**` | `0` autonomous LOC; **Human-directed HITL** + `security-auditor` + `qa-strategist` + `code-reviewer` + **Human** merge | Zero-GPS OS permissions, FOSS dependency lockfiles, Caddy SSRF/CSP/log-redaction regexes, `ssrf.rs` redirect/IP pinning, OSM OAuth2 AEAD+AAD token encryption, zero-XXE XML parsing, RBAC, and R3.3 redaction are security-critical. |
| **Tier 2: Core Domain & Infrastructure Adapters** | • **Relay Map Endpoints & Tile Cache Wiring:** `services/relay-server/src/ws_transport/map_merchants.rs` (`GET /api/v1/map/merchants`, `PUT/DELETE /api/v1/merchants/me/storefront`, daily BTCMap cache sync), `services/relay-server/src/ws_transport/map_tiles.rs` (`/tiles/{z}/{x}/{y}.png` `ClockPort` LRU & bounded single-flight proxy calling Tier-1 guards)<br>• **Flutter Map Tile & Merchant Map Service:** `apps/client_flutter/lib/application/map_tile_service.dart` (local-only URL builder, injectable clock/fetcher/cache seams, bounded LRU disk cache, injectable `KijijiMapTileProvider`), `apps/client_flutter/lib/application/map_merchants_client.dart`, `apps/client_flutter/lib/application/community_models.dart`<br>• **Deterministic Offline Test Doubles:** `crates/test-doubles/**` (`MockTileUpstreamClient` w/ `Notify`/`oneshot` barrier, `MockOsmPublisherAdapter`, `MockBtcMapSyncAdapter`) | Max **`8` files / `300` LOC** per scoped PR; CI green + `qa-strategist` + `code-reviewer` + `security-auditor` + **Human** merge | Stateful caching, HTTP client adapters, and bounded map-data wiring strictly isolated behind Tier-1 validation, SSRF, and auth seams. |
| **Tier 3: Isolated Leaf, UI Presentation & L10n** | • **Embedded Map UI Widget:** `apps/client_flutter/lib/presentation/screens/local_merchant_map_sheet.dart` (`LocalMerchantMapSheet` using `flutter_map` + `latlong2`, 6-state + Web fallback UI, injectable `TileProvider`, `© OpenStreetMap contributors` pill, zero GPS button, zero external redirects), `apps/client_flutter/lib/presentation/tabs/market_tab.dart` (`BTCMap` card & `StiftIconId.location` pin trigger), `apps/client_flutter/lib/presentation/screens/market_product_detail_sheet.dart` (stub removal)<br>• **L10n & Synthetic Fixtures:** `apps/client_flutter/l10n/**`, `tests/fixtures/**` | Max **`5` files / `150` LOC** per PR; CI green + 3× zero-flake + `qa-strategist` + `code-reviewer` | Zero direct crypto/keystore/FFI/security imports (`DAG-03`); strictly UI presentation, translations, and synthetic fixtures. |

---

## 7. Verification Criteria

`qa-strategist`, `security-auditor`, `deploy-ops`, `code-reviewer`, and `design` verify `ADR-0007` compliance across **Stage 3 (Zero-Network Offline CI)** and **Stage 6 (Live Containerized Parity)** over **3 consecutive zero-flake runs (`just verify-r3-gate`)**:

1. **Zero-GPS, Zero External Redirects & FOSS License Gate (`NEG-24A`):**
   - `AndroidManifest.xml`, iOS manifests, and `verify_reproducible_apk.mjs` assert **`0` `ACCESS_FINE_LOCATION`, `0` `ACCESS_COARSE_LOCATION`, `0` `ACCESS_BACKGROUND_LOCATION`, and `0` `BLUETOOTH_SCAN`** permissions, and **`0` proprietary Google Maps / Mapbox binaries**.
   - License audit confirms `flutter_map` (`BSD-3-Clause`), `latlong2` (`Apache-2.0`), and 100% of transitive `pubspec.lock` packages use permissive OSI licenses; `just check-prod-ffi-exports` confirms **exact 17 production C-ABI exports / `0` new exports**; `cargo deny check` confirms **`0` `reqwest`** in owned crates.
   - Static & widget tests confirm **`0` `url_launcher` / `window.open` / external redirects** in `LocalMerchantMapSheet` and `market_tab.dart`, confirm `StiftIconId.location` (`market_tab.dart:769`) and `Key('market_btcmap_card')` open the embedded interactive `FlutterMap` sheet, confirm **zero** "Locate Me" / GPS button exists, and confirm **`© OpenStreetMap contributors`** attribution is rendered.
2. **Zero-GPS vs. Verified-Merchant Storefront Boundary (`NEG-24B`, `SEC-ADR07-03`, `SEC-ADR07-05`):**
   - Negative Rust tests prove `enforce_zero_gps_on_event` and `validate_market_listing_30402` STILL reject `lat,lon`, `geo:`, `openstreetmap.org/#map=`, and `["g", ...]` with **`ErrorCode::ZeroGpsViolation`** across ALL Nostr events (`kind:0`, `kind:1`, `kind:30402` incl. `pickup_area`, `kind:31922..=31925`, `kind:1059`).
   - Relay RBAC tests prove `PUT /api/v1/merchants/me/storefront` succeeds ONLY for active `VerifiedMerchant` with `lat_e5`/`lon_e5` inside `PCA_MAP_BBOX` (rounded strictly to 5 decimals), rejects `Neighbor`, `ProbationMember`, `ShopManager`, `CashierPos`, `Educator`, and `Tourist` with **`403` (`ErrorCode::MapStorefrontRoleForbidden`)**, **strictly rejects out-of-bbox coordinates with HTTP `400`** (never clamping!), defaults both `publish_public_pin` and `osm_sync_consent` to `false`, and proves revoking a merchant's `VerifiedMerchant` role immediately excludes them from `GET /api/v1/map/merchants`.
3. **Caddy Edge, Tile Proxy SSRF, Bounding Box, Quota & Zero-Sleep Determinism (`NEG-24C`, `SEC-ADR07-01`, `SEC-ADR07-02`, `SEC-ADR07-04`, `QA-ADR07-01`, `QA-ADR07-02`):**
   - `node scripts/verify_web_sri_and_csp.mjs` passes with **`/app/*` `img-src 'self' data:` 100% UNCHANGED**, confirms `{$PCA_MEDIA_HOST}` returns **`404`** on `/tiles/*`, confirms Caddy omits/redacts query strings on `/admin/osm-callback` logs and omits client IPs on platform `/tiles/*` logs, and verifies Caddy rejects `z = 9`, `z = 18`, leading-zero `/tiles/15/001/2.png`, traversal `..`, `POST /tiles/...`, and query-string cache-busting `/tiles/15/1/2.png?cb=1` (`400`/`404`).
   - Offline Rust tests (`MockTileUpstreamClient` with `tokio::sync::Notify`/`oneshot` barrier + `VirtualClock`, **`0` wall-clock sleeps**) prove: `Cross-Origin-Resource-Policy: same-origin` is emitted on all tile responses; per-IP rate limiting reuses `extract_public_discovery_ip_key` (untrusted spoofed `X-Forwarded-For` cannot bypass `120 req/min`); out-of-bbox tiles return `404` (`MAP_TILE_OUT_OF_BOUNDS`) with `0` upstream calls; `302` redirect to `169.254.169.254` or mixed DNS RRset fails closed (`MAP_TILE_UPSTREAM_SSRF_BLOCKED`, `max_redirects = 0`); non-PNG HTML/SVG response and `> 256 KiB` body are rejected; `Cookie`/`Authorization`/`X-Forwarded-For` are stripped upstream; identifying `User-Agent` and `>= 7 d` cache TTL are enforced; `Notify` barrier proves single-flight collapses `20` concurrent requests into `1` upstream fetch AND `> 64` distinct in-flight keys fail fast (`503`/`429`); `ClockPort`-driven LRU index (with `(z, x, y)` ascending tie-breaker) evicts deterministically under `PCA_TILE_CACHE_MAX_BYTES` and `MAP_TILE_CACHE_MAX_FILES = 4_096`; and `VirtualClock` advances `ClockPort`-backed token bucket & `429` `Retry-After` cooldown cleanly while serving stale cache.
4. **Admin OSM OAuth2 PKCE, AEAD+AAD, Zero-XXE XML & Daily BTCMap Cache (`NEG-24D`, `SEC-ADR07-01`, `SEC-ADR07-03`, `SEC-ADR07-05`):**
   - Offline tests (`MockOsmPublisherAdapter`, `MockBtcMapSyncAdapter`, `VirtualClock`, `SeededDeterministicRng`) prove `FF_MAP_OSM_PUBLISH_ENABLED=false` and `FF_MAP_BTCMAP_SYNC_ENABLED=false` defaults; fail-closed boot on missing/empty `PCA_OSM_CLIENT_ID`, missing/all-zero/malformed `PCA_OSM_TOKEN_ENCRYPTION_KEY_HEX`, or missing `PCA_MAP_BBOX`; `Owner`/`BoardAdmin`-only RBAC (`Moderator`/`Educator`/`VerifiedMerchant` -> `403`); pending PKCE state cap (`<= 16`, `429` overflow) & single-use `300 s` `state` verification; fresh `EntropyPort` nonce per write + AEAD AAD bound to `community_slug` (cross-slug decrypt fails closed); best-effort `POST /oauth2/revoke` on disconnect; `0` plaintext tokens in DB/browser/Sovereign Exit; strict XML escaping + `<= 255`-char tag cap + pre-publish `core-redaction` PII rejection; zero-DTD/zero-XXE `<= 64 KiB` XML reader rejecting `<!DOCTYPE`/`<!ENTITY`/oversized node responses; canonical `currency:XBT=yes` + `payment:lightning=yes` + `check_date:currency:XBT` tags; and `osm_sync_consent = false` blocking publish until explicitly opted in.
   - Proves `GET /api/v1/map/merchants` requires `NIP-98` auth (allows active members & `CommunityRole::Tourist`; rejects unauthenticated `401`, dormant `403`, banned `403`), **omits `tile_url_template`** (`#[serde(deny_unknown_fields)]`), **strictly drops** out-of-bbox BTCMap records (never clamping!), deduplicates against `osm_node_id`, enforces `<= 500` row cap & `<= 2 MiB` response cap, and tags external entries `verified_by_community: false`.
5. **Offline Deterministic Flutter Unit/Widget Gate & Stage-6 Dual-Storage / OTel Parity (`NEG-24E`, `SEC-ADR07-02`, `QA-ADR07-03`, `QA-ADR07-04`):**
   - `flutter test --no-pub` unit-tests `MapTileService` with injected `nowUnix` clock, `byteFetcher`, and `cacheDir` (proving local-only URL construction from `tile_proxy_enabled` + pinned origin + `/tiles/{z}/{x}/{y}.png`, `25 MiB` LRU eviction, `7 d` TTL expiry, PNG magic & `> 256 KiB` rejection), and widget-tests `LocalMerchantMapSheet` with `OfflineTransparentTileProvider` (67-byte 1×1 PNG in RAM) across all **6 canonical states (`default`, `loading`, `empty`, `error`, `permission-denied`, `rate-limited`) + Web `kIsWeb` tile-disabled fallback notice**, asserting **`0` network calls**, `0` Web `IndexedDB` writes, WCAG-AA contrast & `>= 44×44 px` pin touch targets, Urdu RTL safety, and **3/3 consecutive zero-flake passes**.
   - Stage 6 (`just test-storage-parity`) verifies sequential `0004_*` / `0005_*` (+ drill-only `.down.sql`, monotonic after `0003_admission_invites.sql` & `ADR-0006` migrations) parity identically across **SQLite WAL** and **PostgreSQL 16+**, Sovereign Exit round-trip (including `verified_merchant_storefronts`, excluding `osm_oauth_credentials`), and Two-Stage R3.3 telemetry redaction (`0` leaked bytes across BOTH `crates/core-redaction` and `infra/compose/otel-collector.yaml` -> `VictoriaLogs` for ALL **15 keys** `osm_access_token`, `osm_refresh_token`, `osm_oauth_code`, `osm_oauth_state`, `osm_code_verifier`, `osm_client_secret`, `pca_osm_token_encryption_key_hex`, `token_ciphertext_b64`, `token_nonce_b64`, `public_shop_lat`, `public_shop_lon`, `public_shop_lat_e5`, `public_shop_lon_e5`, `lat_e5`, `lon_e5` AND the URI pattern `/admin/osm-callback?code=<synthetic>&state=<synthetic>`).

---

## 8. Independent Verification & Governance Sign-Off (`author != verifier`)

- **Author:** `architect` (`Round 2 Hardened` addressing `SEC-ADR07-01`–`SEC-ADR07-05` & `QA-ADR07-01`–`QA-ADR07-04`).
- **Round 2 Independent Verification Verdicts (`3/3 PASS`, `2026-12-20`, `author != verifier`):**
  - **`security-auditor`:** **`PASS`** *(Verified Round 2 closures across `SEC-ADR07-01`–`SEC-ADR07-05`: client-pinned tile URL construction with zero `tile_url_template`, Caddy `/tiles/*` regex/query/CORP/media-origin isolation & `/admin/osm-callback` log hygiene, two-stage R3.3 redaction across 15 keys + callback URI scrubber, strict HTTP `400` out-of-bbox rejection & BTCMap drop-not-clamp sanitization, bounded single-flight/PKCE/file-count caps, `extract_public_discovery_ip_key`, AEAD+AAD bound to `community_slug`, zero-XXE `<= 64 KiB` XML reader, and explicit `osm_sync_consent = false` default with ODbL disclosure).*
  - **`code-reviewer`:** **`PASS`** *(Verified accepted-ADR stack compliance, `0` `reqwest`, `17` locked C-ABI exports, zero `/app/` CSP relaxation, bounded-context separation, and fail-closed Blast-Radius Tier 1–3 boundaries).*
  - **`qa-strategist`:** **`PASS`** *(Verified Round 2 closures across `QA-ADR07-01`–`QA-ADR07-04`: `ClockPort`-driven LRU/TTL index with `(z, x, y)` tie-breaker, `Notify`/`oneshot` single-flight barrier with `0` wall-clock sleeps, `ClockPort`-backed token bucket & `Retry-After` cooldown, injectable `MapTileService` clock/fetcher/cache seams + 67-byte 1×1 PNG `OfflineTransparentTileProvider` across all 6 canonical states + Web fallback, and monotonic `0004_*`/`0005_*` SQLite/PostgreSQL migration parity).*
- **Human Operator Formal Acceptance:** **Ramon Korpel — `Accepted` (`2026-12-20`)**.
- **Governance Synchronization:** [`docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md`](../architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md) updated on `2026-12-20` to reference `Accepted` `ADR-0007` and synchronize its §6.3 Blast-Radius Tier 1–3 paths while preserving `BC-01`–`BC-09` and `QA-P3-03` default-deny.

---

## 9. Amendment 1 — Pure OpenStreetMap Overpass Sync, Dynamic Radius Pan/Zoom Lock & Always-Visible Hybrid Map (Approved 2026-12-25)

- **Approval:** Explicitly approved by Founder / Human Operator **Ramon Korpel** (`2026-12-25`, Sprint E HITL).
- **Scope:** Narrowly supersedes the `api.btcmap.org` upstream sync source and `"BTCMap"` UI/Admin branding in `§§4.1, 4.2, 4.4, 6.2, 7`, extends map bounds to dynamic DB-backed radius presets with pan/zoom locking, and formalizes the hybrid `Verified · On Kijiji` + `OpenStreetMap · External` directory & always-visible map UX. All Zero-GPS invariants (`NEG-24A`/`NEG-24B`), client-pinned tile URL construction (`SEC-ADR07-01`), Tier-1 `ssrf.rs` pinning (`0` `reqwest`, `max_redirects = 0`), and Blast-Radius Tier 1–3 boundaries ([`BOUNDED_CONTEXTS_AND_TIER_MAP.md`](../architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md)) remain unconditionally preserved.

### 9.1 Pure OpenStreetMap Overpass API ONLY (BTCMap API Dropped & Rebranded)
1. **Strictly Pinned Overpass Upstream (`0` BTCMap API, `0` Client IP Leakage):**
   - Drops `api.btcmap.org` completely. Server-side regional Bitcoin merchant sync executes strictly against the hard-pinned HTTPS OpenStreetMap Overpass API endpoint **`https://overpass-api.de/api/interpreter`** (port `443`, Tier-1 `core_protocol_engine::ssrf` post-DNS global-unicast IP pinning rejecting mixed RRsets, **`max_redirects = 0`**, **`<= 2 MiB`** streamed response cap, **`<= 15 s`** connect/read timeout, explicit identifying `User-Agent`, **`0` `reqwest`** per `deny.toml`, and **`0` client IP leakage**).
   - Queries OSM elements inside the community's active derived bounding box matching **`currency:XBT=yes`**, **`payment:lightning=yes`**, **`payment:bitcoin=yes`**, or **`payment:onchain=yes`**. Incoming records are sanitized (HTML/control/BiDi stripped/rejected, out-of-bbox records strictly dropped without clamping, valid coordinates rounded to 5-decimal `lat_e5`/`lon_e5`, hard-capped at `MAX_BTCMAP_CACHED_MERCHANTS = 500` rows, preserving last-good cache cleanly on upstream outage).
2. **Zero `"BTCMap"` User-Facing Branding & Backwards-Compatible Wire `source`:**
   - Removes all user-facing `"BTCMap"` copy/labels across Flutter UI (`apps/client_flutter/lib/presentation/**`, `l10n/**`) and Admin Dashboard (`apps/admin_web/**`), replacing them with **`"OpenStreetMap"`** / **`"Local Bitcoin Map"`**.
   - Canonical wire `MapMerchantSource` serializes external OSM entries as **`"osm_external"`** (explicitly preserving **`#[serde(alias = "btcmap_regional")]`** for backwards-compatible deserialization and keeping `verified_by_community: false`).

### 9.2 Dynamic Community Map Center, Strict Radius Presets (`500m`, `1km`, `5km`, `10km`) & Pan/Zoom Lock
1. **Expand-Only Dual Migration `0005_admin_map_config_and_osm_fields.sql` (+ Drill-Only `.down.sql`):**
   - Embedded monotonically via `include_str!` in `services/relay-server/src/db.rs` across BOTH **`migrations/relay_sqlite/0005_admin_map_config_and_osm_fields.sql`** and **`migrations/relay_postgres/0005_admin_map_config_and_osm_fields.sql`** (immediately after live `0004_merchant_storefronts.sql`; exact `INTEGER`/`BIGINT` & `CHECK` parity; `0` `.sqlx/` macro caches; Tier 1 per `BOUNDED_CONTEXTS_AND_TIER_MAP.md`):
     - **`community_map_config` (`id = 1` singleton, `CHECK (id = 1)`):** `center_lat_e5` (`-8505110..=8505110`), `center_lon_e5` (`-18000000..=18000000`), **`radius_meters CHECK (radius_meters IN (500, 1000, 5000, 10000))`**, `tile_proxy_enabled CHECK (tile_proxy_enabled IN (0, 1))`, `osm_sync_enabled CHECK (osm_sync_enabled IN (0, 1))`, `last_osm_sync_unix`, `updated_at_unix`, `updated_by_pubkey`.
     - **Expand `regional_btcmap_merchants`** *(table name retained expand-only for `N-1` zero-downtime compatibility)* with:
       - `neighborhood TEXT NOT NULL DEFAULT ''`
       - `opening_hours TEXT NOT NULL DEFAULT ''`
       - `accepts_lightning INTEGER NOT NULL DEFAULT 0 CHECK (accepts_lightning IN (0, 1))`
       - `accepts_onchain INTEGER NOT NULL DEFAULT 0 CHECK (accepts_onchain IN (0, 1))`
   - `sovereign_export.rs` exports non-secret `community_map_config` alongside `verified_merchant_storefronts` while continuing to exclude `osm_oauth_credentials` and cached `regional_btcmap_merchants`.
2. **Deterministic Radius-to-Zoom & Bounding-Box Lock Formula:**

| Radius Preset (`radius_meters`) | `min_zoom` | `default_zoom` | `max_zoom` |
|---|---|---|---|
| **`500`** (`500 m`) | **`15`** | **`16`** | **`17`** |
| **`1000`** (`1 km`) | **`14`** | **`15`** | **`17`** |
| **`5000`** (`5 km`) | **`12`** | **`13`** | **`17`** |
| **`10000`** (`10 km`) | **`11`** | **`13`** | **`17`** |

   - **Derived `MapBoundingBox`:** From `center_lat = center_lat_e5 / 100_000.0` and `center_lon = center_lon_e5 / 100_000.0`, computes:
     - `lat_delta = radius_m / 111_320.0`
     - `lon_delta = radius_m / (111_320.0 * cos(center_lat).max(0.1))` *(with `center_lat` in radians)*
     - Clamps `[center_lat - lat_delta, center_lon - lon_delta, center_lat + lat_delta, center_lon + lon_delta]` strictly within Web-Mercator WGS-84 bounds (`-85.0511..=85.0511`, `-180.0..=180.0`) AND within the `<= 1° × 1°` per-community span cap (`MAP_BBOX_MAX_SPAN_DEGREES_E5`).
3. **Dynamic Server Tile Gate (`/tiles/{z}/{x}/{y}.png`):**
   - Dynamically resolves the active `community_map_config` row (falling back cleanly to `.env` `PCA_MAP_BBOX` / `FF_MAP_TILE_PROXY_ENABLED` when no DB row exists yet) and rejects **`z < effective_min_zoom`** (`z` outside `effective_min_zoom..=17`) OR any tile outside the derived radius bounding box with **`404` (`ErrorCode::MapTileOutOfBounds`)** — triggering **`0` upstream calls** and **`0` disk writes**.
4. **Always-Visible Interactive Flutter Map & Pan/Zoom Lock (`LocalMerchantMapSheet`):**
   - Whenever tiles are enabled, `LocalMerchantMapSheet` **ALWAYS** renders the live interactive `FlutterMap` canvas — **even at `0` merchants**, displaying a subtle non-blocking bottom pill instead of replacing the map canvas with a static empty sticker!
   - Locks map panning strictly inside the community radius bounding box via **`CameraConstraint.contain(bounds: bounds)`** and locks zoom-out strictly at **`minZoom = effective_min_zoom`** (`initialZoom = default_zoom`, `maxZoom = 17`). *(On Web `kIsWeb` when `tile_proxy_enabled == false`, retains the calm same-origin directory notice without weakening `/app/*` CSP.)*

### 9.3 Hybrid Merchants Directory (`Market → Merchants` + Map)
1. **Two Visually Distinct Merchant Tiers:** Both `Market → Merchants` (`market_tab.dart`) and `LocalMerchantMapSheet` render a unified hybrid roster:
   - **`Verified · On Kijiji`** (`merchant_pubkey != null`, `source = "community_verified"`, `verified_by_community = true`): Displays Kijiji verified styling alongside **Nostr Shop Profile**, **Pay / Zap**, **Message** (`NIP-17`), and **Map Pin** actions.
   - **`OpenStreetMap · External`** (`merchant_pubkey == null`, `source = "osm_external"`, `verified_by_community = false`): Explicitly **hides Nostr Profile & DM** actions; displays shop **name**, **category**, **neighborhood / address**, **Lightning & On-chain payment badges**, **opening hours**, and **Map Pin**.
2. **Automatic `osm_node_id` Deduplication:** Once a Steward links an external OSM shop's `osm_node_id` to an active `VerifiedMerchant` storefront in `/admin/` (`PUT /api/v1/admin/map/merchants/{shop_pubkey}`), `GET /api/v1/map/merchants` automatically deduplicates the matching `regional_btcmap_merchants` row so the shop appears once as **`Verified · On Kijiji`**.

### 9.4 Governance, R3.3 Redaction & Verification Delta
1. **Hard Platform & Tier-Map Invariants:** Adds **`0` new C-ABI exports** (`17 prod / 0 test` locked), **`0` `reqwest`**, **`0` new Cargo/Dart dependencies**, and **`0` GPS permissions**. Every touched file remains strictly within existing Blast-Radius Tiers in [`BOUNDED_CONTEXTS_AND_TIER_MAP.md`](../architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md) (Tier 1: `migrations/relay_{sqlite,postgres}/0005_admin_map_config_and_osm_fields.sql`, `services/relay-server/src/{db.rs,admin_api/**,sovereign_export.rs}`, `crates/core-redaction/**`, `infra/compose/otel-collector.yaml`, `tests/neg_suites/**`; Tier 2: `services/relay-server/src/{map_tiles.rs,map_merchants.rs}`, `apps/client_flutter/lib/application/map/**`, `crates/test-doubles/**`; Tier 3: `apps/client_flutter/lib/presentation/**`, `apps/client_flutter/l10n/**`). Synchronizes `center_lat_e5` and `center_lon_e5` across both Stage-1 `crates/core-redaction` and Stage-2 `infra/compose/otel-collector.yaml`.
2. **Verification Delta (`NEG-24` + Stage-6 Parity):** Extends offline Rust/Flutter tests (`OfflineTransparentTileProvider`, `VirtualClock`, Overpass mock double, `just test-storage-parity`) to verify: pinned `https://overpass-api.de/api/interpreter` (`ssrf.rs`, `max_redirects = 0`, `<= 2 MiB`, `<= 15 s`, `0` `api.btcmap.org` calls, `0` user-facing `"BTCMap"` copy); wire `source: "osm_external"` with `#[serde(alias = "btcmap_regional")]`; `0005_*` dual SQLite/PostgreSQL parity & `radius_meters IN (500, 1000, 5000, 10000)` `CHECK` enforcement; exact `500 m`/`1 km`/`5 km`/`10 km` zoom-lock table, `lat_delta`/`lon_delta` WGS-84 & `<= 1° × 1°` clamping, and `/tiles/*` `404` on `z < effective_min_zoom` or out-of-radius (`0` upstream calls); always-visible `FlutterMap` at `0` merchants with non-blocking bottom pill, `CameraConstraint.contain(bounds: bounds)`, and `minZoom = effective_min_zoom`; and hybrid `Verified · On Kijiji` vs. `OpenStreetMap · External` actions plus `osm_node_id` auto-deduplication.

---

## 10. Amendment 2 — Anti-Hijack Merchant Verification Queue & Steward Shop-Linked Invites (Approved 2026-12-25)

- **Approval:** Explicitly approved by Founder / Human Operator **Ramon Korpel** (`2026-12-25`, Sprint F Tier-1 HITL).
- **Scope:** Locks the exact database schema, anti-hijack invariants, and byte-for-byte JSON wire contracts for Steward Shop-Linked Invites and the Member Merchant Verification Claim Queue, preserving all Zero-GPS (`NEG-24A`/`NEG-24B`), single-authority `NIP-43` verification (`§4.3`), and Blast-Radius Tier 1–3 boundaries ([`BOUNDED_CONTEXTS_AND_TIER_MAP.md`](../architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md)).

### 10.1 Expand-Only Dual Migration `0006_merchant_claims_shop_invites_and_sign_queue.sql` (+ Drill-Only `.down.sql`)
Embedded monotonically via `include_str!` in `services/relay-server/src/db.rs` immediately after `0005_admin_map_config_and_osm_fields.sql` across BOTH `migrations/relay_sqlite/` and `migrations/relay_postgres/` (`INTEGER` timestamps/IDs in SQLite vs. `BIGINT` timestamps/`osm_node_id` in PostgreSQL; `INTEGER` for `*_lat_e5`/`*_lon_e5`; `0` `.sqlx/` macro caches; Tier 1). *(Paired with `admin_sign_requests` in [`ADR-0006` §13.3](ADR-0006-kijiji-neutral-platform-presence-admin-and-classroom.md) inside the same atomic `0006` migration.)*

1. **`admission_invite_shop_links` (PK `code_sha256` FK -> `admission_invites(code_sha256)`):**
   - `code_sha256 TEXT PRIMARY KEY NOT NULL CHECK (length(code_sha256) = 64)` *(FK `REFERENCES admission_invites(code_sha256)`)*
   - `osm_node_id INTEGER` *(SQLite)* / `BIGINT` *(PG)* *(nullable for new non-OSM shops; unique-at-approval via `verified_merchant_storefronts`)*
   - `shop_name TEXT NOT NULL CHECK (length(shop_name) >= 1 AND length(shop_name) <= 64)`
   - `shop_category TEXT NOT NULL DEFAULT 'merchant' CHECK (length(shop_category) >= 1 AND length(shop_category) <= 32)`
   - `public_shop_lat_e5 INTEGER NOT NULL CHECK (public_shop_lat_e5 >= -8505110 AND public_shop_lat_e5 <= 8505110)`
   - `public_shop_lon_e5 INTEGER NOT NULL CHECK (public_shop_lon_e5 >= -18000000 AND public_shop_lon_e5 <= 18000000)`
   - `landmark_label TEXT NOT NULL CHECK (length(landmark_label) >= 1 AND length(landmark_label) <= 96)`
   - `created_at_unix INTEGER` *(SQLite)* / `BIGINT` *(PG)* `NOT NULL`
2. **`merchant_verification_claims`:**
   - `claim_id TEXT PRIMARY KEY NOT NULL CHECK (length(claim_id) >= 8 AND length(claim_id) <= 64)` *(prefix `mcl_<24lowerhex>`)*
   - `claimant_pubkey TEXT NOT NULL CHECK (length(claimant_pubkey) = 64)`
   - `osm_node_id INTEGER` *(SQLite)* / `BIGINT` *(PG)* *(nullable for new non-OSM shop verification requests)*
   - `requested_shop_name TEXT NOT NULL CHECK (length(requested_shop_name) >= 1 AND length(requested_shop_name) <= 64)`
   - `requested_category TEXT NOT NULL DEFAULT 'merchant' CHECK (length(requested_category) >= 1 AND length(requested_category) <= 32)`
   - `requested_landmark TEXT NOT NULL CHECK (length(requested_landmark) >= 1 AND length(requested_landmark) <= 96)`
   - `requested_lat_e5 INTEGER CHECK (requested_lat_e5 IS NULL OR (requested_lat_e5 >= -8505110 AND requested_lat_e5 <= 8505110))` *(nullable for new shops; Steward sets pin on approve)*
   - `requested_lon_e5 INTEGER CHECK (requested_lon_e5 IS NULL OR (requested_lon_e5 >= -18000000 AND requested_lon_e5 <= 18000000))`
   - `steward_note TEXT NOT NULL DEFAULT '' CHECK (length(steward_note) <= 280)` *(strictly private to Stewards + claimant; NEVER public; plain-text sanitized; scrubbed via `core-redaction` before any log)*
   - `status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'withdrawn'))`
   - `reviewed_by_pubkey TEXT CHECK (reviewed_by_pubkey IS NULL OR length(reviewed_by_pubkey) = 64)`
   - `review_reason TEXT NOT NULL DEFAULT '' CHECK (length(review_reason) <= 280)`
   - `created_at_unix INTEGER` *(SQLite)* / `BIGINT` *(PG)* `NOT NULL`
   - `updated_at_unix INTEGER` *(SQLite)* / `BIGINT` *(PG)* `NOT NULL`
3. **Storage-Engine Anti-Hijack Indexes (SQLite & PostgreSQL Parity):**
   - `CREATE UNIQUE INDEX IF NOT EXISTS idx_verified_merchant_storefronts_osm_node_unique ON verified_merchant_storefronts (osm_node_id) WHERE osm_node_id IS NOT NULL;`
   - `CREATE UNIQUE INDEX IF NOT EXISTS idx_merchant_claims_one_pending_per_claimant ON merchant_verification_claims (claimant_pubkey) WHERE status = 'pending';`
   - `CREATE INDEX IF NOT EXISTS idx_merchant_claims_claimant_created ON merchant_verification_claims (claimant_pubkey, created_at_unix DESC);`
   - `CREATE INDEX IF NOT EXISTS idx_merchant_claims_osm_status ON merchant_verification_claims (osm_node_id, status);`
   - `sovereign_export.rs` explicitly **excludes** transient `admission_invite_shop_links` and `merchant_verification_claims` while continuing to export approved `verified_merchant_storefronts` and `community_map_config`.

### 10.2 Steward Shop-Linked Invite Issuance & Atomic Redemption
1. **`POST /api/v1/admin/merchants/shop-invite` (`Owner` / `BoardAdmin` ONLY; `Moderator`/`Educator` DENIED `403`; `FF_ADMIN_API_WRITES_ENABLED`; `Cache-Control: no-store`):**
   - **Request JSON (`#[serde(deny_unknown_fields)]`):**
     `{ "osm_node_id"?: i64 | null, "shop_name": string, "shop_category"?: string, "public_shop_lat_e5": i32, "public_shop_lon_e5": i32, "landmark_label": string, "ttl_seconds"?: u64 }` *(defaults: `shop_category = "merchant"`, `ttl_seconds = 3600` clamped `300..=604800`)*.
   - **Invariants:** Strictly creates **`admission_invites.target_role = 'verified_merchant'`** AND **`max_uses = 1`** (single-use ONLY so a shop link can NEVER be redeemed by two different people!). Validates coordinates strictly inside active community `MapBoundingBox` (`400` out-of-bbox, zero clamping), sanitizes plain-text fields (zero HTML/control/BiDi), and when `osm_node_id` is supplied verifies it is NOT already claimed in `verified_merchant_storefronts` (`409` `MERCHANT_SHOP_ALREADY_CLAIMED`). Inserts both `admission_invites` and `admission_invite_shop_links` inside ONE `audit_log_write_lock` transaction and appends **`ADMIN_SHOP_INVITE_ISSUED`** to hash-chained `moderation_audit_log`.
   - **Response JSON (`201 Created`):**
     `{ "invite_code": string, "invite_uri": string, "code_sha256": string, "osm_node_id": i64 | null, "shop_name": string, "expires_at_unix": i64 }`.
2. **Atomic Shop-Linked Redemption (`POST /api/v1/admission/redeem`):**
   - Inside the **SAME `audit_log_write_lock` DB transaction** whenever the redeemed `code_sha256` has a row in `admission_invite_shop_links`:
     1. Re-verifies `target_role == 'verified_merchant'` AND `max_uses == 1`.
     2. Checks `osm_node_id` (if non-null) is NOT already claimed by another active `VerifiedMerchant` AND **`claimant_pubkey` does NOT already hold `VerifiedMerchant` or own a row in `verified_merchant_storefronts`** — if either check fails, aborts transaction and returns **`409` (`MERCHANT_SHOP_ALREADY_CLAIMED`, `SEC-SF-02`)**, guaranteeing zero silent overwrite or detachment of existing verified storefronts.
     3. Admits/merges claimant into `community_members` with `verified_merchant` (`merge_admitted_roles`, preserving existing non-probation/non-tourist roles).
     4. Atomically inserts `verified_merchant_storefronts` (`merchant_pubkey = claimant_pubkey`, `publish_public_pin = 1`, `osm_node_id`, `public_shop_lat_e5`, `public_shop_lon_e5`, `landmark_label`, `shop_name`, `shop_category`, `updated_at_unix = now`; never overwriting an existing storefront), instantly deduplicating the OSM listing on `GET /api/v1/map/merchants`.
     5. Appends **`INVITE_REDEEMED_SHOP_LINKED`** to hash-chained `moderation_audit_log`.

### 10.3 Anti-Hijack Merchant Verification Claims Wire Contract (`Member` + `Admin`)
1. **Canonical Claim Object (`MerchantVerificationClaimDto`):**
   `{ "claim_id": "mcl_<24hex>", "claimant_pubkey": "<64hex>", "osm_node_id": i64 | null, "requested_shop_name": string, "requested_category": string, "requested_landmark": string, "requested_lat_e5": i32 | null, "requested_lon_e5": i32 | null, "steward_note": string, "status": "pending" | "approved" | "rejected" | "withdrawn", "reviewed_by_pubkey": "<64hex>" | null, "review_reason": string, "created_at_unix": i64, "updated_at_unix": i64 }`
2. **Member Claim Endpoints (Fresh Single-Use `NIP-98` via Tier-1 `auth_nip98.rs`, `<= 4 KiB` body, `Cache-Control: no-store`):**
   - **`POST /api/v1/merchants/claims`** — Allowed strictly for active non-banned **`Neighbor | ProbationMember | ProgramMember | Educator`** *(plus `Owner`/`BoardAdmin`/`Moderator` without an existing verified storefront)*; **`CommunityRole::Tourist`, `CommunityRole::ShopManager`, and `CommunityRole::CashierPos` DENIED `403` (`RELAY_CHANNEL_ACL_DENIED`)**; **`CommunityRole::VerifiedMerchant` OR any caller already owning a row in `verified_merchant_storefronts` explicitly rejected fail-closed with `409` (`MERCHANT_SHOP_ALREADY_CLAIMED`, `SEC-SF-02`)** so existing verified storefronts can never be silently overwritten or detached:
     - **Request JSON (`#[serde(deny_unknown_fields)]`):**
       `{ "osm_node_id"?: i64 | null, "requested_shop_name"?: string, "requested_category"?: string, "requested_landmark"?: string, "requested_lat_e5"?: i32 | null, "requested_lon_e5"?: i32 | null, "steward_note"?: string }`.
     - **Anti-Hijack & Anti-Spam Rules:**
       - Enforces max **`1` active `pending` claim per `claimant_pubkey`** -> rejects **`409` (`MERCHANT_CLAIM_ALREADY_PENDING`)**.
       - Enforces max **`3` claims per rolling `30 d` (`30 * 86_400 s`, `ClockPort`) per `claimant_pubkey`** -> rejects **`429` (`MERCHANT_CLAIM_RATE_LIMITED`)**.
       - **OSM Claim Authority:** When `osm_node_id` is provided, verifies `osm_node_id` exists in `regional_btcmap_merchants` (`404` if missing) AND is NOT already linked in `verified_merchant_storefronts` (**`409` `MERCHANT_SHOP_ALREADY_CLAIMED`**), and **authoritatively pre-populates `requested_lat_e5`, `requested_lon_e5`, `requested_shop_name`, `requested_category`, and `requested_landmark` from the verified OSM row (NEVER trusting user-supplied coordinates for an OSM claim!)**.
       - **New Non-OSM Shop Claim:** Validates `requested_shop_name` (`1..=64`), `requested_category` (default `"merchant"`), `requested_landmark` (`1..=96`, Zero-GPS plain text), and optional `requested_lat_e5`/`requested_lon_e5` inside active `MapBoundingBox` (`400` out-of-bbox, zero clamping).
       - Sanitizes `steward_note` (`<= 280` chars, plain text, zero HTML/control/BiDi). **Zero public visibility while `pending`:** the shop remains `OpenStreetMap · No Kijiji account` with zero merchant badge until Steward approval!
     - **Response JSON (`201 Created`):** `{ "claim": MerchantVerificationClaimDto }`.
   - **`GET /api/v1/merchants/claims/me`:** Returns `200 OK` `{ "claim": MerchantVerificationClaimDto | null }` *(active `pending` claim or most recent claim for `caller_pubkey`)*.
   - **`DELETE /api/v1/merchants/claims/me`:** Withdraws `caller_pubkey`'s active `pending` claim (`status = 'withdrawn'`), returning `200 OK` `{ "claim": MerchantVerificationClaimDto }` (`404` if none pending).
3. **Admin Review Endpoints (`Owner` / `BoardAdmin` ONLY; `Moderator`/`Educator` DENIED `403`; dual `NIP-98` or QR `Bearer + X-Kijiji-Csrf`; `Origin` + `Sec-Fetch-Site: same-origin`; zero query params on writes; `FF_ADMIN_API_WRITES_ENABLED`; `Cache-Control: no-store`):**
   - **`GET /api/v1/admin/merchants/claims`:** Returns `200 OK` `{ "claims": [MerchantVerificationClaimDto, ...] }` ordered `pending` first (`created_at_unix ASC`), then recently reviewed (`updated_at_unix DESC`).
   - **`POST /api/v1/admin/merchants/claims/{claim_id}/approve`:**
     - **Request JSON (`#[serde(deny_unknown_fields)]`):**
       `{ "public_shop_lat_e5"?: i32 | null, "public_shop_lon_e5"?: i32 | null, "shop_name"?: string | null, "shop_category"?: string | null, "landmark_label"?: string | null, "review_reason"?: string | null }`.
     - **Atomic Transaction (`audit_log_write_lock`):** (1) verifies `claim_id` is `pending` (`404`/`409`), (2) re-verifies `claimant_pubkey` is active & non-banned in `community_members` (`409` if banned/missing), (3) re-verifies **`claimant_pubkey` does NOT already hold `VerifiedMerchant` or own a row in `verified_merchant_storefronts`** AND `osm_node_id` (if set) is still unclaimed in `verified_merchant_storefronts` (**`409` `MERCHANT_SHOP_ALREADY_CLAIMED`, `SEC-SF-02`** on concurrent race or existing storefront ownership — zero silent overwrite or detachment!), (4) resolves and validates final coordinates inside active `MapBoundingBox` (`400` if missing/out-of-bbox, zero clamping) and final plain-text fields, (5) merges `verified_merchant` into `community_members.roles_json` via `merge_admitted_roles` (preserving all existing roles!), (6) inserts `verified_merchant_storefronts` (`publish_public_pin = 1`, `osm_node_id`; never overwriting an existing storefront), (7) marks claim `status = 'approved'` (`reviewed_by_pubkey`, `review_reason`, `updated_at_unix`), (8) auto-rejects all competing `pending` claims for the same `osm_node_id` with `review_reason = "Already verified to another owner"`, and (9) appends **`MERCHANT_CLAIM_APPROVED`** (recording `auth_method`) to hash-chained `moderation_audit_log`.
     - **Response JSON (`200 OK`):** `{ "claim": MerchantVerificationClaimDto, "competing_rejected_count": u64 }`.
   - **`POST /api/v1/admin/merchants/claims/{claim_id}/reject`:**
     - **Request JSON (`#[serde(deny_unknown_fields)]`):** `{ "review_reason": string }` (`1..=280` chars, plain-text sanitized).
     - Marks `pending` claim `status = 'rejected'`, sets `reviewed_by_pubkey`/`review_reason`/`updated_at_unix`, and appends **`MERCHANT_CLAIM_REJECTED`** to hash-chained `moderation_audit_log`.
     - **Response JSON (`200 OK`):** `{ "claim": MerchantVerificationClaimDto }`.

### 10.4 Error Codes, Two-Stage R3.3 Redaction & Verification Delta
1. **Stable Wire Error Codes:** `MERCHANT_SHOP_ALREADY_CLAIMED` (`409`), `MERCHANT_CLAIM_ALREADY_PENDING` (`409`), `MERCHANT_CLAIM_RATE_LIMITED` (`429`).
2. **Two-Stage R3.3 Redaction Parity (`crates/core-redaction` + `infra/compose/otel-collector.yaml`):** Synchronize **`steward_note`** (private claimant verification note) and **`mcl_`** prefix (alongside `srq_` from `ADR-0006 §13`) across BOTH Stage-1 Rust and Stage-2 OTTL scrubbers so private notes never leak to logs or telemetry.
3. **Invariants & Verification Delta (`NEG-24F` + Stage-6 Parity):** Preserves `0` new C-ABI exports (`17` locked), `0` `reqwest`, `0` new Cargo/Dart dependencies, `0` GPS permissions, and Tier-1 classification for `migrations/relay_{sqlite,postgres}/0006_*`, `services/relay-server/src/{admission.rs,admin_api/**,db.rs}`, `apps/admin_web/**`, `crates/core-redaction/**`, `infra/compose/otel-collector.yaml`, and `tests/neg_suites/**`. Offline & Stage-6 dual-storage tests prove `0006_*` SQLite/PG parity, single-use shop-linked invite issuance/redemption + `409` race & anti-overwrite protection (`SEC-SF-02`) + instant OSM deduplication, `Tourist`/`ShopManager`/`CashierPos` `403` / existing `VerifiedMerchant` or storefront owner `409 MERCHANT_SHOP_ALREADY_CLAIMED` (`SEC-SF-02`) / `1`-pending `409` / `3`-per-`30 d` `429` claim gates, authoritative OSM coordinate override, zero public visibility while `pending`, atomic `approve` role-merge + anti-overwrite `409` + competing-claim auto-rejection + `MERCHANT_CLAIM_APPROVED`/`MERCHANT_CLAIM_REJECTED` audit chain, and zero-leak `steward_note`/`mcl_` two-stage R3.3 redaction.
