---
artifact_id: ARCH-P5S3-001
title: "Phase 5 Slice 5.3 Architecture Contract — Opt-In Pure-Rust Live TLS (PR 5.3a) & Bitcoin-Only Spark SDK Blueprint (PR 5.3b)"
phase: "Phase 5 (Deployment & Operations Readiness — Slice 5.3)"
status: "PR 5.3a Committed (92e6c7a, 3/3 PASS) | PR 5.3b Option B-1 Approved by Human Operator Ramon Korpel (2026-12-15)"
author_role: architect
reviewers:
  - security-auditor
  - qa-strategist
  - code-reviewer
  - deploy-ops
governing_adrs:
  - docs/adr/ADR-0002-client-platform-and-shared-core.md
  - docs/adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md
  - docs/adr/ADR-0004-community-relay-and-blossom-stack.md
  - docs/adr/ADR-0005-hosting-observability-and-ops-stack.md
parent_plans:
  - docs/ops/PHASE_5_EXECUTION_PLAN.md
  - docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md
  - docs/AUTOMATED_BUGFIX_PREREQUISITES.md
hitl_approval: "Human Operator (Ramon Korpel) explicit Tier-1 HITL approvals granted 2026-12-15: PR 5.3a committed (92e6c7a, 3/3 PASS); PR 5.3b Option B-1 + Tier-1 Manifest + isolated Linux Docker protoc/cargo-deny verification approved (A1+A2, pinned breez/spark-sdk 0.29.0 / 9deac1b8ec7bfd338d59b66618ff0be1d26ae16c)"
last_updated: "2026-12-15"
---

# Phase 5 Slice 5.3 Architecture Contract: Opt-In Live TLS (PR 5.3a) & Bitcoin-Only `breez-sdk-spark` Cutover Blueprint (PR 5.3b)

## 0. Scope, Sequencing & Non-Negotiable Invariants

This contract governs the two-stage Phase 5 Slice 5.3 cutover (`docs/ops/PHASE_5_EXECUTION_PLAN.md` §4):
- **Part A — PR 5.3a (`live-tls` + `live-relay-tls` — Committed `92e6c7a`, `3/3` `PASS`):** Wired pure-Rust TLS 1.3/1.2 (`rustls` + `ring` + `tokio-rustls` + `webpki-roots`) strictly behind the two existing opt-in Cargo features (`adapter-wallet-spark/live-tls` and `adapter-relay-sync/live-relay-tls`), adding **only ONE new crate (`tokio-rustls 0.26`, `MIT OR Apache-2.0`)** to `Cargo.lock`, with **`0` new licenses in `deny.toml`**, **`0` `aws-lc-rs`/`aws-lc-sys`**, **`0` `openssl-sys`**, **`0` `reqwest`**, and **`0` `lopdf`**.
- **Part B — PR 5.3b (`live-spark-sdk` Bitcoin-Only `breez-sdk-spark` `0.29.0` — Option B-1 + Tier-1 Manifest Approved `2026-12-15` by Human Operator Ramon Korpel):** Locks exact upstream tag **`0.29.0`** (immutable commit SHA **`9deac1b8ec7bfd338d59b66618ff0be1d26ae16c`**), locks the non-mainnet Staging network (**`Network::Regtest`**, satisfying A2 with `0` real Mainnet sats), records the **`ADR-0003` §4.1 #2 Addendum**, defines the `SEC-P3-05` automated gate (`scripts/check_spark_bitcoin_only.mjs`) and `CR-P3-07` zero-committed-`apiKey` runtime boundary, and specifies isolated Linux Docker verification for `protoc` + `cargo-deny`.

### Non-Negotiable Invariants Across Both Sub-PRs
1. **100% Offline-Hermetic Default R3 CI (`default = []` Unchanged):** `crates/adapter-wallet-spark` (`default = []`) and `crates/adapter-relay-sync` (`default = []`) MUST compile zero live-TLS and zero Spark SDK crates under default workspace features. `just verify-r3-gate` and `SQLX_OFFLINE=true cargo test --workspace --offline` remain `100%` offline, `3/3` zero-flake, and untouched.
2. **Zero OpenSSL & Zero `aws-lc-rs` in PR 5.3a:** Both Windows MSVC and Alpine static MUSL builds MUST compile cleanly without OpenSSL, CMake, NASM, Go, or Perl toolchains.
3. **Zero Process-Global `CryptoProvider::install_default()` Race:** Every `rustls::ClientConfig` MUST pass `Arc::new(rustls::crypto::ring::default_provider())` explicitly via `ClientConfig::builder_with_provider(...)`.
4. **Zero Secret / PEM Header Literals in Git (`.agents/hooks/guard.mjs:196-202`):** No test fixture, script, or source file may contain PEM private key header banners or API keys (`check_governance_ci.mjs` enforces zero blanket `tests/**` exemptions). Offline TLS tests MUST generate ephemeral DER keys/certs in RAM using already-locked `ring 0.17.14` + `rustls-pki-types 1.16.0`.
5. **Strict Blast-Radius Ownership (`BOUNDED_CONTEXTS_AND_TIER_MAP.md` §4):**
   - **PR 5.3a Tier-1 Files (Covered by 2026-12-15 HITL A1):** `crates/adapter-wallet-spark/Cargo.toml`, `crates/adapter-wallet-spark/src/lnurl_http.rs`, `crates/adapter-relay-sync/Cargo.toml`, `Cargo.lock`, `justfile`, `.github/workflows/ci.yml`.
   - **PR 5.3a Tier-2 Files:** `crates/adapter-relay-sync/src/lib.rs`, `crates/adapter-relay-sync/tests/**`.
   - **PR 5.3b Tier-1 Files (Approved under 2026-12-15 HITL Option B-1):** `crates/adapter-wallet-spark/Cargo.toml`, `crates/adapter-wallet-spark/src/{lib.rs,live_spark.rs}`, `Cargo.lock`, `deny.toml`, `scripts/check_spark_bitcoin_only.mjs`, `justfile`, `.github/workflows/ci.yml`, and `docs/adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md` (§4.1 #2 Addendum).

---

# Part A — PR 5.3a Specification: Opt-In Pure-Rust Live TLS (`live-tls` & `live-relay-tls`)

## 1. Direct Dependency, Feature-Flag & Supply-Chain Verification

### 1.1 Already-Locked Workspace TLS Stack (`Cargo.lock` Direct Observation)
Direct inspection of root `Cargo.lock` confirms our workspace **already locks** the exact patched pure-Rust TLS primitives (closing `RUSTSEC-2026-0381`, `RUSTSEC-2026-0382`, `RUSTSEC-2026-0285`, and `RUSTSEC-2025-0009`):
- `rustls = "0.23.49"` (`Cargo.lock:1661-1673`)
- `ring = "0.17.14"` (`Cargo.lock:1647-1659`)
- `rustls-webpki = "0.103.17"` (`Cargo.lock:1684-1693`)
- `rustls-pki-types = "1.16.0"` (`Cargo.lock:1675-1682`)
- `webpki-roots = "0.26.11"` -> re-exporting `webpki-roots = "1.0.12"` (`Cargo.lock:2404-2420`)
- `tokio-tungstenite = "0.29.0"` + `tungstenite = "0.29.0"` (`Cargo.lock:2201-2211, 2279-2293`)

### 1.2 Critical Direct Verification of `tokio-tungstenite 0.29.0` & `tokio-rustls 0.26`
Direct inspection of local Cargo registry manifests (`tokio-tungstenite-0.29.0/Cargo.toml:55-93, 157-190`, `tungstenite-0.29.0/Cargo.toml:54-78, 162-190`, `rustls-0.23.49/Cargo.toml:56-97`) and `tokio-rustls 0.26` upstream manifests revealed **three critical traps** avoided by this design:

1. **`tokio-tungstenite 0.29.0` has NO `"rustls"` feature; `rustls-tls-webpki-roots` is `aws-lc-rs`-free!**
   - `tokio-tungstenite-0.29.0/Cargo.toml:90-93` defines `rustls-tls-webpki-roots = ["__rustls-tls", "webpki-roots"]`.
   - Crucially, `tokio-tungstenite-0.29.0/Cargo.toml:157-182` pins **BOTH** `rustls` (`default-features = false`) AND `tokio-rustls` (`default-features = false`), and `tungstenite-0.29.0/Cargo.toml:162-166` pins `rustls` (`default-features = false, features = ["std"]`).
   - Therefore enabling `tokio-tungstenite/rustls-tls-webpki-roots` pulls **ZERO `aws-lc-rs`**, **ZERO `aws-lc-sys`**, and **ZERO `openssl-sys`**!
2. **`tokio-rustls 0.26` DEFAULT features DO enable `aws_lc_rs` (`default = ["aws_lc_rs", "logging", "tls12"]`)!**
   - Therefore, wherever our workspace declares `tokio-rustls` directly (`adapter-wallet-spark` and `adapter-relay-sync`), it **MUST** specify:
     `tokio-rustls = { version = "0.26", default-features = false, features = ["ring", "tls12"], optional = true }`
   - Never omit `default-features = false` on `tokio-rustls` or `rustls`!
3. **`tokio-tungstenite` Default Connector Panic Trap (`tokio-tungstenite-0.29.0/src/tls.rs:125-130`):**
   - Passing `connector = None` to `connect_async_tls_with_config` makes `tokio-tungstenite` call `rustls::ClientConfig::builder()`, which **panics** if no process-global default `CryptoProvider` was installed when `aws_lc_rs` is disabled!
   - Passing explicit **`Some(tokio_tungstenite::Connector::Rustls(Arc::new(cfg)))`** built via `ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))` completely eliminates this panic and enforces TLS 1.3/1.2 + ALPN `http/1.1` explicitly.

### 1.3 Exact Cargo Manifest Wiring (Zero New `deny.toml` Licenses!)
Only **one** new crate enters `Cargo.lock` in PR 5.3a: **`tokio-rustls 0.26.x`** (dual-licensed **`MIT OR Apache-2.0`**, already allowed in `deny.toml:10-11`). Root `deny.toml` requires **ZERO edits** in PR 5.3a!

#### A. `crates/adapter-wallet-spark/Cargo.toml` (Tier 1)
```toml
[features]
default = []
test-fault-injection = []
# Opt-in Phase 5 pure-Rust live TLS 1.3/1.2 pinned connector (off by default to keep R3 CI 100% offline-hermetic).
live-tls = [
    "dep:rustls",
    "dep:rustls-pki-types",
    "dep:tokio-rustls",
    "dep:webpki-roots",
]
live-spark-sdk = []

[dependencies]
# ... existing dependencies unchanged ...
rustls = { version = "0.23", default-features = false, features = ["std", "tls12", "ring"], optional = true }
rustls-pki-types = { version = "1", optional = true }
tokio-rustls = { version = "0.26", default-features = false, features = ["ring", "tls12"], optional = true }
webpki-roots = { version = "1", optional = true }

[dev-dependencies]
# ... existing dev-dependencies unchanged ...
# Already locked in Cargo.lock (0.17.14); used strictly to synthesize ephemeral in-RAM DER Ed25519
# X.509v3 test CA/leaf certs for offline loopback TLS 1.3 tests (0 PEM headers, 0 new crates, 0 aws-lc-rs).
ring = "0.17"
```

#### B. `crates/adapter-relay-sync/Cargo.toml` (Tier 1)
```toml
[features]
default = []
# Opt-in Phase 5 pure-Rust live TLS 1.3/1.2 for wss:// community/public relays (off by default in R3 CI).
live-relay-tls = [
    "tokio-tungstenite/rustls-tls-webpki-roots",
    "dep:rustls",
    "dep:rustls-pki-types",
    "dep:tokio-rustls",
    "dep:webpki-roots",
]

[dependencies]
# ... existing dependencies unchanged ...
tokio-tungstenite = "0.29"
rustls = { version = "0.23", default-features = false, features = ["std", "tls12", "ring"], optional = true }
rustls-pki-types = { version = "1", optional = true }
tokio-rustls = { version = "0.26", default-features = false, features = ["ring", "tls12"], optional = true }
webpki-roots = { version = "1", optional = true }

[dev-dependencies]
# ... existing dev-dependencies unchanged ...
ring = "0.17"
```

> **Note on `crates/app-runtime/Cargo.toml`:** `app-runtime` does NOT need to turn on `live-tls` by default (`default = []` stays 100% offline-hermetic for `just build-ffi-test-dylib` & `just check-prod-ffi-exports`). If downstream production Flutter binaries later activate live LNURL TLS, `app-runtime` can expose an explicit opt-in forwarding feature (`live-tls = ["adapter-wallet-spark/live-tls"]`) without affecting default builds or `17 prod / 0 test` FFI exports.

---

## 2. `RustlsPinnedTlsConnector` Specification (`crates/adapter-wallet-spark/src/lnurl_http.rs`, Tier 1)

### 2.1 Production Architecture (`#[cfg(feature = "live-tls")]`)
Implement `RustlsPinnedTlsConnector` directly inside `crates/adapter-wallet-spark/src/lnurl_http.rs` behind `#[cfg(feature = "live-tls")]`, keeping `DisabledLiveTlsConnector` and `PinnedLnurlHttpsClient::new_fail_closed_default()` unconditionally intact so default builds never downgrade to plaintext HTTP:

```rust
#[cfg(feature = "live-tls")]
#[derive(Clone)]
pub struct RustlsPinnedTlsConnector {
    connector: tokio_rustls::TlsConnector,
}

#[cfg(feature = "live-tls")]
impl RustlsPinnedTlsConnector {
    /// Production pinned TLS connector backed by embedded Mozilla CAs (`webpki-roots`),
    /// explicit `ring` provider (no process-global install_default race), TLS 1.3 + TLS 1.2
    /// minimum protocol version, and strict HTTP/1.1 ALPN.
    pub fn new() -> Result<Self, DomainError> {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        Self::from_root_store(roots)
    }

    /// Private hardened `rustls::ClientConfig` builder shared by production (`webpki-roots`)
    /// and `#[cfg(test)]` loopback TLS 1.3 tests (`SEC-P5S3-SPEC-01`).
    fn from_root_store(roots: rustls::RootCertStore) -> Result<Self, DomainError> {
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::WalletSspUnreachable,
                    MODULE_BOUNDARY,
                    "rustls-config",
                )
                .with_detail("failed configuring TLS 1.3/1.2 rustls provider")
            })?
            .with_root_certificates(roots)
            .with_no_client_auth();
        // Force HTTP/1.1 ALPN so servers never negotiate h2 over our RFC 9112 HTTP/1.1 parser!
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            connector: tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg)),
        })
    }

    /// Test-only RootCertStore constructor gated strictly behind `#[cfg(test)]`
    /// (`SEC-P5S3-SPEC-01` — NEVER `pub` in production builds!).
    #[cfg(test)]
    fn with_root_store(roots: rustls::RootCertStore) -> Result<Self, DomainError> {
        Self::from_root_store(roots)
    }
}
```

### 2.2 Strict Socket-Pinning & SNI / X.509 Invariants (`PinnedTlsConnector` Impl)
```rust
#[cfg(feature = "live-tls")]
impl PinnedTlsConnector for RustlsPinnedTlsConnector {
    type Stream = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

    fn connect_pinned<'a>(
        &'a self,
        pinned_addr: SocketAddr,
        verified_fqdn: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Self::Stream, String>> + Send + 'a>> {
        let connector = self.connector.clone();
        Box::pin(async move {
            // 1. Strict DNS-name-only ServerName binding — reject IP literals fail-closed BEFORE TCP dial!
            let server_name = match rustls_pki_types::ServerName::try_from(verified_fqdn) {
                Ok(rustls_pki_types::ServerName::DnsName(dns)) => {
                    rustls_pki_types::ServerName::DnsName(dns.to_owned())
                }
                _ => return Err("invalid DNS ServerName for pinned TLS".to_string()),
            };

            // 2. Dial ONLY the pre-validated SocketAddr — ZERO DNS re-resolution!
            let tcp = tokio::net::TcpStream::connect(pinned_addr)
                .await
                .map_err(|_| "pinned TCP connect failed".to_string())?;
            let _ = tcp.set_nodelay(true);

            // 3. Complete TLS 1.3/1.2 handshake with SNI + X.509 hostname verification bound to `verified_fqdn`.
            // NEVER echo raw rustls error details or peer certificate metadata into callers!
            connector
                .connect(server_name, tcp)
                .await
                .map_err(|_| "pinned TLS handshake failed".to_string())
        })
    }
}
```
- **Convenience Production Constructor:**
  ```rust
  #[cfg(feature = "live-tls")]
  impl PinnedLnurlHttpsClient<TokioDnsResolver, RustlsPinnedTlsConnector> {
      pub fn new_live_tls() -> Result<Self, DomainError> {
          Ok(Self::new(
              TokioDnsResolver,
              RustlsPinnedTlsConnector::new()?,
          ))
      }
  }
  ```
- **Feature Introspection Helper:** Export `pub const fn is_live_tls_enabled() -> bool { cfg!(feature = "live-tls") }` (mirroring `adapter-relay-sync::is_live_relay_tls_enabled()`).
- **Security Guarantees Verified:**
  - `verified_fqdn` is **NEVER** passed to `TcpStream::connect`; only `pinned_addr` is dialed (defeats DNS rebinding TOCTOU).
  - `ServerName::DnsName` match rejects IPv4/IPv6 literals even if `RustlsPinnedTlsConnector` is called directly outside `PinnedLnurlHttpsClient`.
  - `alpn_protocols = vec![b"http/1.1".to_vec()]` prevents `h2` ALPN negotiation from breaking our hardened RFC 9112 `httparse` HTTP/1.1 parser (`lnurl_http.rs:189-396`).
  - Zero raw TLS error / peer cert subject leakage into `DomainError.safe_detail`.
  - Enclosing `tokio::time::timeout(self.timeout, fut)` in `PinnedLnurlHttpsClient::get_https_json_async` (`lnurl_http.rs:399`) bounds DNS + TCP + TLS handshake + HTTP/1.1 headers + streaming body under a single `<= 5 s` deadline.

---

## 3. `adapter-relay-sync` `live-relay-tls` Specification (`crates/adapter-relay-sync/src/lib.rs`, Tier 2)

### 3.1 Hardened `rustls::ClientConfig` Builder (`#[cfg(feature = "live-relay-tls")]`)
Add a private hardened builder **`fn build_relay_rustls_config_with_roots(roots: rustls::RootCertStore, trace_id: &str) -> Result<Arc<rustls::ClientConfig>, DomainError>`** (`SEC-P5S3-SPEC-01` — never `pub`, and never accepting an arbitrary caller-constructed `Arc<rustls::ClientConfig>`!) plus private production wrapper `fn build_default_relay_tls_config(trace_id: &str)` that populates `roots` strictly from `webpki_roots::TLS_SERVER_ROOTS.iter().cloned()`:
- Explicit `Arc::new(rustls::crypto::ring::default_provider())` (zero global `CryptoProvider::install_default()`).
- Protocol versions explicitly pinned to `[&rustls::version::TLS13, &rustls::version::TLS12]`.
- Production roots populated strictly from `webpki_roots::TLS_SERVER_ROOTS.iter().cloned()`.
- `with_no_client_auth()`.
- `cfg.alpn_protocols = vec![b"http/1.1".to_vec()]` (RFC 6455 WebSocket HTTP/1.1 Upgrade).

### 3.2 Fail-Closed `wss://` Dial Path & Pre-Validation (`CommunityRelayClient`)
1. **Strict Raw Pre-Dial `wss://` Authority Validation (`connect_and_authenticate` & `connect_and_authenticate_with_signer`, `SEC-P5S3-SPEC-02`):**
   - Call **`extract_canonical_wss_host_port(canonical_relay_url, trace_id)?` on the RAW input FIRST, BEFORE calling `canonicalize_wss_relay_url(canonical_relay_url, trace_id)?`** (preventing silent `.trim()` or trailing-slash normalization from masking malformed inputs!).
   - Tighten `extract_canonical_wss_host_port` (`crates/adapter-relay-sync/src/lib.rs:70-129`) to reject fail-closed:
     - Leading/trailing whitespace (`url != url.trim()` — zero silent `.trim()`) and any byte `<= 0x20 || == 0x7f || == b'\\'`.
     - Forbidden smuggling / traversal / query / fragment characters: `%`, `..`, `#`, `?`, `@`.
     - Port `0` (and empty/non-numeric/out-of-range ports).
     - Raw IPv4 / IPv6 literals (`host.parse::<std::net::IpAddr>().is_ok()` or `[`/`]`), guaranteeing strict X.509 DNS `ServerName` verification.
2. **Feature-Gated Transport Dispatch & Single End-to-End Deadline inside `connect_internal_with_signer` (`SEC-P5S3-SPEC-02`):**
   - Compute a single **`deadline = tokio::time::Instant::now() + io_timeout`** and wrap the **entire TCP connect + TLS 1.3/1.2 handshake + HTTP/1.1 WebSocket Upgrade + `NIP-42` `AUTH` challenge-response** flow under **`tokio::time::timeout_at(deadline, ...)`** (eliminating split-timeout amplification across connection phases!).
   - Non-`101` HTTP responses on WebSocket upgrade (including `301`/`302`/`307`/`308` redirects over TLS) MUST fail closed immediately (`0` redirects followed, `0` `NIP-42` `AUTH` frames sent).
   - **When `dial_url` starts with `wss://`:**
     - Under `#[cfg(feature = "live-relay-tls")]`: build `tls_cfg = build_default_relay_tls_config(trace_id)?` and dial via:
       ```rust
       tokio_tungstenite::connect_async_tls_with_config(
           dial_url,
           Some(bounded_ws_config()),
           false,
           Some(tokio_tungstenite::Connector::Rustls(tls_cfg)),
       )
       ```
       (enforcing `512 KiB` max message, `64 KiB` max frame, explicit `ring` TLS 1.3/1.2 + `webpki-roots`, strict X.509 hostname match, and `NIP-42` `AUTH` URL binding to `canonical_relay_url`!).
     - Under `#[cfg(not(feature = "live-relay-tls"))]`: fail closed immediately (`ErrorCode::RelayUnreachable`, static detail `"live-relay-tls feature not enabled"` — zero plaintext fallback!).
   - **When `dial_url` starts with `ws://` (strictly reachable ONLY via `connect_and_authenticate_loopback*`, already restricted to `127.0.0.1:` / `[::1]:`):**
     - Pass `Some(tokio_tungstenite::Connector::Plain)` (or `connect_async_with_config` under `not(live-relay-tls)`) so offline loopback `ws://` tests continue working identically whether `live-relay-tls` is ON or OFF!
3. **Test-Only Offline Loopback `wss://` Pinned-TLS Seam (`#[cfg(all(test, feature = "live-relay-tls"))]`, `SEC-P5S3-SPEC-01`):**
   - Gate **`connect_and_authenticate_tls_with_connector`** strictly behind **`#[cfg(test)]`** (NEVER `pub` in production builds!).
   - Accept **`roots: rustls::RootCertStore`** (NEVER an arbitrary caller-supplied `Arc<rustls::ClientConfig>`!) and route it exclusively through the hardened **`build_relay_rustls_config_with_roots(roots, trace_id)?`** builder so even tests exercise the exact production `ring` + `[&TLS13, &TLS12]` + `ALPN http/1.1` + `with_no_client_auth()` configuration!
   - Validate raw `canonical_relay_url` via `extract_canonical_wss_host_port` FIRST, then `canonicalize_wss_relay_url`.
   - Wrap TCP connect to `pinned_addr` (`127.0.0.1:<ephemeral_port>`) + **`tokio_tungstenite::client_async_tls_with_config(&canonical, tcp_stream, Some(bounded_ws_config()), Some(Connector::Rustls(tls_cfg)))`** (`tokio-tungstenite-0.29.0/src/tls.rs:189-237`: SNI + X.509 hostname verification bound strictly to `&canonical`'s FQDN, HTTP/1.1 `Upgrade: websocket` with `Host: <fqdn>`) + full `NIP-42` `AUTH` inside the same single **`tokio::time::timeout_at(deadline, ...)`**!
4. **Public vs. Community Relay SSRF Boundary Note:**
   - **Community BYOR Relays (`CommunityRelayClient`):** Self-hosted home BYOR relays (e.g., Start9/Umbrel behind split-horizon LAN DNS with valid ACME/internal TLS certificates) legitimately resolve to LAN IPs, so `CommunityRelayClient::connect_and_authenticate` enforces `wss://` + valid FQDN + strict X.509 TLS verification + `NIP-42` binding without banning LAN BYOR resolution.
   - **Public International Relays (`PublicRelayGuard`):** Any future live outbound `PublicInternational` relay dialer MUST additionally enforce `core_protocol_engine::ssrf::validate_resolved_dial_ips_with_code` (blocking all RFC1918/loopback/link-local/metadata IPs) alongside `PublicRelayGuard::validate_before_public_publish` (`NEG-01`), and dial via `client_async_tls_with_config` with the validated public `SocketAddr` (zero DNS re-resolution!).

---

## 4. Zero-PEM, Zero-New-Crate Offline Loopback TLS 1.3 Test Architecture (PR 5.3a)

### 4.1 Ephemeral In-Memory DER Ed25519 X.509v3 Test PKI Helper (Zero PEM Headers!)
Because `.agents/hooks/guard.mjs:201` & `scripts/check_governance_ci.mjs:139-176` forbid PEM private key banners across **ALL** tracked files (zero `tests/**` exemption!) and we must keep **`0` `aws-lc-rs`** and **`0` unnecessary dev-dependencies**, both test suites use a clean ~110-line pure-Rust DER ASN.1 X.509v3 test PKI helper built strictly on already-locked **`ring 0.17.14`** + **`rustls-pki-types 1.16.0`**:
- Generates an ephemeral Ed25519 CA keypair (`ring::signature::Ed25519KeyPair`) + self-signed X.509v3 CA `CertificateDer` (`BasicConstraints: CA=TRUE`, `KeyUsage: keyCertSign`, `notBefore: 2020-01-01T00:00:00Z`, `notAfter: 2049-12-31T23:59:59Z`).
- Signs ephemeral Ed25519 server leaf `CertificateDer` certificates with explicit `SubjectAlternativeName` (`dNSName = "<fqdn>"`), `BasicConstraints: CA=FALSE`, `ExtendedKeyUsage: id-kp-serverAuth`, and RFC 8410 PKCS#8 v1 `PrivateKeyDer::Pkcs8(...)` (`OID 1.3.101.112`).
- **Zero** PEM strings, **zero** checked-in test keys/certs, **zero** disk temp files, **zero** internet calls, **100% deterministic**, works identically on Windows, macOS, and Linux!

### 4.2 Mandatory Offline Loopback TLS 1.3 Verification Matrix (PR 5.3a)

#### Suite 1 — `crates/adapter-wallet-spark` (`cargo test -p adapter-wallet-spark --features live-tls --offline`)
1. **Direct `RustlsPinnedTlsConnector::connect_pinned` TLS 1.3 + ALPN Proof:** Spawns a `tokio_rustls::TlsAcceptor` on `127.0.0.1:0` with a test CA-signed cert for `pay.example.org` (and `alpn_protocols = [b"http/1.1"]`), connects via `RustlsPinnedTlsConnector::with_root_store(ca_roots)`, and asserts:
   - Handshake succeeds strictly over **TLS 1.3** (`stream.get_ref().1.protocol_version() == Some(ProtocolVersion::TLSv1_3)`).
   - Negotiated ALPN equals `Some(b"http/1.1".as_slice())`.
   - Server observed SNI == `Some("pay.example.org")`.
2. **Wrong-Hostname Rejection (SNI / X.509 SAN Mismatch):** Calling `connect_pinned(loopback_addr, "other.example.org")` against the `pay.example.org` cert fails closed!
3. **Untrusted-CA Rejection:** Connecting with a `RustlsPinnedTlsConnector` trusting CA-A against a leaf cert signed by CA-B fails closed!
4. **IP-Literal `verified_fqdn` Rejection:** Calling `connect_pinned(loopback_addr, "127.0.0.1")` or `connect_pinned(loopback_addr, "::1")` fails closed BEFORE touching TCP!
5. **Full SSRF-Pinned -> Real TLS 1.3 -> HTTP/1.1 LNURL End-to-End Flow (`0` Production SSRF Relaxation):**
   - Uses `StaticDnsResolver([93.184.216.34])` + a test-only `LoopbackRemapConnector` that asserts `pinned_addr == SocketAddr(93.184.216.34:443)` (proving `PinnedLnurlHttpsClient` validated the public IP and passed it pinned!) and delegates to `RustlsPinnedTlsConnector::connect_pinned(loopback_tls_addr, verified_fqdn)` talking to a `tokio_rustls::TlsAcceptor` + `hyper` HTTP/1.1 mock LNURL server!
   - Proves `fetch_lnurl_pay_metadata` + `fetch_lnurl_pay_callback_invoice` succeed over real TLS 1.3, while redirects (`302`), private-IP DNS answers (`127.0.0.1`, `169.254.169.254`), non-`application/json`, and `> 32 KiB` bodies still fail closed!
6. **Default Build Regression Check:** Under `default = []`, `is_live_tls_enabled() == false` and `PinnedLnurlHttpsClient::new_fail_closed_default()` still fails closed (`WalletSspUnreachable`).

#### Suite 2 — `crates/adapter-relay-sync` (`cargo test -p adapter-relay-sync --features live-relay-tls --offline`)
1. **Real `wss://` TLS 1.3 + `NIP-42` + `EVENT` + `REQ` + `CLOSED` End-to-End Proof:**
   - Starts real `relay-server` (`RelayAppState` over `sqlite::memory:`, `canonical_wss_url = "wss://relay.community.example"`) on loopback `127.0.0.1:0`.
   - Fronts it with a lightweight `tokio_rustls::TlsAcceptor` reverse-proxy task on `127.0.0.1:0` (`tokio::io::copy_bidirectional` to `relay-server`, presenting an ephemeral test-CA-signed leaf cert for `DNS:relay.community.example`).
   - Connects via `#[cfg(test)]` `CommunityRelayClient::connect_and_authenticate_tls_with_connector(tls_addr, "wss://relay.community.example", ca_roots, ...)` (routing `ca_roots: rustls::RootCertStore` through hardened `build_relay_rustls_config_with_roots`, `SEC-P5S3-SPEC-01`).
   - Proves: real TLS 1.3 handshake, `NIP-42` `AUTH` bound strictly to `wss://relay.community.example`, `publish_local_event` -> `OK true`, `fetch_events_until_eose` returns BIP-340-verified event, and live member revocation emits `CLOSED`!
2. **Wrong-Hostname Rejection on `wss://`:** Connecting with `canonical_relay_url = "wss://spoof.community.example"` against the `relay.community.example` TLS cert fails closed during TLS handshake (`0` `AUTH` frames sent!).
3. **Untrusted-CA Rejection on `wss://`:** Connecting with a `RootCertStore` trusting CA-A against a `relay.community.example` cert signed by CA-B fails closed (`0` `AUTH` frames sent!).
4. **Non-`101` HTTP `302` Redirect-over-TLS Fail-Closed Assertion (`SEC-P5S3-SPEC-02`):** Fronting loopback TLS 1.3 with a server returning `HTTP/1.1 302 Found\r\nLocation: wss://evil.community.example/\r\nContent-Length: 0\r\n\r\n` causes `connect_and_authenticate_tls_with_connector` to fail closed without following the redirect or emitting any `NIP-42` `AUTH` frame.
5. **Raw `wss://` Pre-Validation & Single-Deadline Timeout Enforcement (`SEC-P5S3-SPEC-02`):** Verifies raw inputs containing leading/trailing whitespace (`url != url.trim()`), `%`, `..`, `#`, `?`, port `0`, or raw IPv4/IPv6 literals fail closed before any socket dial, and verifies a single end-to-end `timeout_at(deadline, ...)` bounds stalled TLS/WS/`AUTH` handshakes cleanly.
6. **Plaintext `ws://` Loopback Regression Check:** All existing loopback `ws://127.0.0.1:...` tests continue passing cleanly under BOTH `default = []` AND `--features live-relay-tls`.

### 4.3 Portable Verification Recipe (`just check-live-tls-offline` & CI Job 2)
Add recipe `check-live-tls-offline` to Tier-1 `justfile` (NOT merged into default `verify-r3-gate` so default R3 remains strictly `default = []`, while invoked as a dedicated offline step inside `.github/workflows/ci.yml` Job 2!):
```just
# Verify opt-in PR 5.3a live-tls & live-relay-tls offline (Clippy, 0 aws-lc/aws_lc_rs/openssl/reqwest/lopdf, default-feature isolation, loopback TLS 1.3 tests)
check-live-tls-offline:
    cargo clippy -p adapter-wallet-spark --features live-tls --all-targets --offline -- -D warnings
    cargo clippy -p adapter-relay-sync --features live-relay-tls --all-targets --offline -- -D warnings
    node -e "const cp=require('child_process');const banned=/\b(openssl-sys|aws-lc-rs|aws-lc-sys|aws_lc_rs|reqwest|lopdf)\b/i;for(const args of [['tree','--offline','-e','features','-p','adapter-wallet-spark','--features','live-tls'],['tree','--offline','-e','features','-p','adapter-relay-sync','--features','live-relay-tls']]){const out=cp.execFileSync('cargo',args,{encoding:'utf8'});const m=out.match(banned);if(m){console.error('FATAL: forbidden crate/feature '+m[0]+' in cargo '+args.join(' '));process.exit(1);}}const tlsLeak=/\b(tokio-rustls|rustls|webpki-roots)\b/i;for(const args of [['tree','--offline','-e','features','-p','adapter-wallet-spark'],['tree','--offline','-e','features','-p','adapter-relay-sync']]){const out=cp.execFileSync('cargo',args,{encoding:'utf8'});const m=out.match(tlsLeak);if(m){console.error('FATAL: default-feature TLS leak '+m[0]+' in cargo '+args.join(' '));process.exit(1);}}console.log('PASS: 0 openssl-sys/aws-lc-rs/aws-lc-sys/aws_lc_rs/reqwest/lopdf under live-tls & live-relay-tls AND 0 tokio-rustls/rustls/webpki-roots under default features');"
    cargo test -p adapter-wallet-spark --features live-tls --offline
    cargo test -p adapter-relay-sync --features live-relay-tls --offline
```
And add ONE step inside `.github/workflows/ci.yml` Job 2 (`rust-lint-security-and-3x-test`, right after `cargo-deny`):
```yaml
      - name: Verify opt-in live-tls & live-relay-tls offline (Clippy, zero banned crates, loopback TLS 1.3 tests)
        run: just check-live-tls-offline
```
Also confirm `cargo deny check advisories licenses bans sources --locked` continues passing with `0` edits to `deny.toml`!

---

# Part B — PR 5.3b Contract: Bitcoin-Only `breez-sdk-spark` `0.29.0` (`live-spark-sdk`) & `SEC-P3-05` Gate

> **Governance Gate Status (`APPROVED — 2026-12-15`):** Human Operator **Ramon Korpel** explicitly approved **Option B-1 + Tier-1 Manifest + isolated Linux Docker `protoc` / `cargo-deny` verification** (`2026-12-15`, A1 + A2), accompanied by the accepted **`ADR-0003` §4.1 #2 Addendum**.

## 5. Direct Upstream Verification of `breez/spark-sdk` `0.29.0` (Zero Guessing!)

Direct source-code inspection of the shallow checkout of `https://github.com/breez/spark-sdk` release tag **`0.29.0`** (immutable 40-char commit SHA **`9deac1b8ec7bfd338d59b66618ff0be1d26ae16c`**, verified `2026-12-15`) established the exact ground truth below:

| Attribute | Verified Ground Truth (Direct Tag `0.29.0` Source Observation) |
|---|---|
| **Crate Name & Path** | `breez-sdk-spark` (`lib.name = "breez_sdk_spark"`, `crates/breez-sdk/core/Cargo.toml:1-5,52-53`) |
| **Pinned Git Release & Immutable SHA** | **Tag `0.29.0` -> rev `9deac1b8ec7bfd338d59b66618ff0be1d26ae16c`**: `breez-sdk-spark = { git = "https://github.com/breez/spark-sdk", rev = "9deac1b8ec7bfd338d59b66618ff0be1d26ae16c", default-features = false, features = ["sqlite"], optional = true }` (immutable SHA pin prevents tag-repointing supply-chain attacks; transitive `frost-core` & `frost-secp256k1-tr` pinned to `https://github.com/lightsparkdev/frost` rev **`0248c4be09f878cac5c284244da36ef3a185b001`** in `Cargo.toml:190-191`) |
| **License** | **MIT License** (`breez/spark-sdk/LICENSE`, Copyright 2025 Breez, SHA-256 `77ee09edf920f0ab748c044daa2c41ba989110a865c3ff29aac3a270e2a28774`); verified under `cargo-deny 0.22.3` (`licenses ok, sources ok`) via `version = "=0.1.0"`-pinned `[[licenses.clarify]]` (`MIT`) on the 10 `breez/spark-sdk` workspace member crates, crate-scoped `{ allow = ["MITNFA"], crate = "hex_lit" }` (transitive from `bitcoin v0.32.103`), and removal of unused `{ allow = ["OpenSSL"], crate = "ring" }` (`SEC-P5S2-CODE-02` closed) |
| **Edition & MSRV** | `edition = "2024"`, `rust-version = "1.88"` (`Cargo.toml:149`, `crates/breez-sdk/core/Cargo.toml:3-4` — compatible with CI Rust `1.100.1`) |
| **TLS & SQLite Stack** | Pure-Rust `rustls 0.23.46+` (`ring`), `rustls-webpki 0.103.16+`, `webpki-roots 1.0.11+` (`Cargo.toml:231-232,288`) — **`0` OpenSSL, `0` `aws-lc-rs`**, closes `RUSTSEC-2026-0381/0382/0285`; `rusqlite 0.32.1` (`bundled`, `Cargo.toml:229`) uses `libsqlite3-sys 0.30.x`, matching `sqlx 0.8.6` with `0` native-link conflicts! |
| **Build Toolchain** | `crates/spark/build.rs:8-21` runs `tonic_build::compile_protos(...)` -> requires **`protoc`** + standard proto includes (**`protobuf-compiler`** + **`libprotobuf-dev`** on Debian/Ubuntu Linux) ONLY when compiling `--features live-spark-sdk` (`0` `protoc` needed for default offline `just verify-r3-gate` or CI `Job 2`; isolated into parallel CI **`Job 2b`** + local Linux Docker container per Human approval). |
| **Optional Cargo Features (`crates/breez-sdk/core/Cargo.toml:7-50`)** | `sqlite` (`rusqlite` bundled — **ONLY enabled feature**), plus **FORBIDDEN** features: **`boltz`** (`dep:boltz-client`, `L40`), `passkey`, `turnkey`, `turnkey-p256`, `postgres`, `mysql`, `db-storage-api`, `uniffi`, `test-utils`, `browser-tests` (plus diagnostic-only `secp-lowmemory`, `span-trace`, `release-max-level-debug`). Keeping `boltz` and `uniffi` OFF guarantees neither `https://github.com/breez/boltz-client` nor `https://github.com/breez/uniffi-rs` enters `Cargo.lock`! |
| **Transitive `reqwest` (`Cargo.lock`, `platform-utils`, `breez-sdk-common`)** | Live `cargo tree --offline -i reqwest` confirms `breez/spark-sdk` `0.29.0` resolves **`reqwest 0.12.28`** (`default-features = false`, `rustls-tls` + `ring`, `0` OpenSSL) directly from **two** internal Spark SDK crates: `platform-utils` AND `breez-sdk-common`. `deny.toml` narrows `reqwest` strictly to **`{ name = "reqwest", wrappers = ["platform-utils", "breez-sdk-common"] }`** so ONLY those two internal Spark SDK crates may pull `reqwest`, while `core-protocol-engine`, `relay-server`, and all workspace crates we own remain hard-banned! |
| **Transitive Token / Stablecoin / Cross-Chain Reality** | `Cargo.toml:246` + `crates/breez-sdk/core/Cargo.toml:69,81` **unconditionally link `spark-wallet` (`features = ["tokens"]`) AND `flashnet`**, compiling `stable_balance` & `cross_chain` modules guarded at runtime by `Config::stable_balance_config: Option<StableBalanceConfig>` (`None` = OFF) and `Config::cross_chain_config: Option<CrossChainConfig>` (`None` = `CrossChainDisabled`). |

### 5.1 Exact Verified `breez_sdk_spark::Config` Field Matrix (`0.29.0`)
Verified verbatim from `breez/spark-sdk` `0.29.0` (`crates/breez-sdk/core/src/models/mod.rs:735-882` & `default_config` in `crates/breez-sdk/core/src/sdk/mod.rs:269-309` — **all 20 fields accounted for**):

| # | `Config` Field (`0.29.0`) | Type | Upstream `default_config` Value | PR 5.3b `live_spark.rs` Mandatory Policy |
|---|---|---|---|---|
| 1 | `api_key` | `Option<String>` | `None` | Loaded strictly from runtime `PCA_BREEZ_API_KEY` (`Zeroizing<String>`, `0` committed secrets, `CR-P3-07`); `None` allowed on `Regtest`, fail-closed on `Mainnet` if unset |
| 2 | `network` | `Network` | caller arg | Hard-locked `Network::Regtest` under `--features live-spark-sdk`; `Network::Mainnet` ONLY behind opt-in `live-spark-mainnet` |
| 3 | `sync_interval_secs` | `u32` | `60` | `60` (upstream default) |
| 4 | `max_deposit_claim_fee` | `Option<MaxFee>` | `Some(Rate { sat_per_vbyte: 1 }, proportional_ppm: Some(1_000))` | Upstream default (bounded fee cap) |
| 5 | `lnurl_domain` | `Option<String>` | `Some("breez.tips")` (Mainnet) / `None` (Regtest/Signet) | **Hard-locked `None`** (prevents silent `breez.tips` registration; community Mode A LNURL owns `<community-domain>`) |
| 6 | `prefer_spark_over_lightning` | `bool` | `false` | `false` (preserves payment privacy default) |
| 7 | `exit_chain_auto_fetch_enabled` | `bool` | `true` | `true` (mandatory unilateral L1 exit protection) |
| 8 | `watchtower_fee_ladder_enabled` | `Option<bool>` | `None` (enabled for local seed signer) | `None` (unilateral L1 exit fee ladder active) |
| 9 | `external_input_parsers` | `Option<Vec<ExternalInputParser>>` | `None` | **Hard-locked `None`** (`SEC-P3-05`) |
| 10 | `use_default_external_input_parsers` | `bool` | `true` (`cryptoqr.net` parsers!) | **Hard-locked `false`** (`SEC-P3-05` — blocks third-party `cryptoqr.net` egress) |
| 11 | `real_time_sync_server_url` | `Option<String>` | `Some(BREEZ_SYNC_SERVICE_URL)` | **Hard-locked `None`** (`SEC-P3-05` — zero third-party Breez RTSync metadata egress) |
| 12 | `private_enabled_default` | `bool` | `true` | `true` (Spark private mode on) |
| 13 | `leaf_optimization_config` | `LeafOptimizationConfig` | `{ auto_enabled: true, multiplicity: 1 }` | Upstream default (`multiplicity: 1` minimizes unilateral exit fees) |
| 14 | `token_optimization_config` | `TokenOptimizationConfig` | `{ auto_enabled: true, target_output_count: 5, min_outputs_threshold: 50 }` | **Hard-locked `auto_enabled = false`** (`SEC-P3-05`) |
| 15 | `stable_balance_config` | `Option<StableBalanceConfig>` | `None` | **Hard-locked `None`** (`SEC-P3-05` — zero auto BTC->USDB conversion) |
| 16 | `max_concurrent_claims` | `u32` | `4` | `4` (upstream default; must be `> 0`) |
| 17 | `spark_config` | `Option<SparkConfig>` | `Some(default_spark_config(network))` (`Mainnet`/`Regtest`) | Upstream default for `Regtest`/`Mainnet` |
| 18 | `background_tasks_enabled` | `bool` | `true` | `true` (client wallet mode) |
| 19 | `proxy` | `Option<ProxyConfig>` | `None` | `None` (or explicit user SOCKS5 config if added later) |
| 20 | `cross_chain_config` | `Option<CrossChainConfig>` | `None` | **Hard-locked `None`** (`SEC-P3-05` — forces `CrossChainDisabled` on any USDC/USDT call) |

---

## 6. Decision Lock for Human Operator A2: Exact Staging Non-Mainnet Network

Direct inspection of `crates/breez-sdk/core/src/models/mod.rs`, `crates/breez-sdk/core/src/sdk_builder.rs`, `crates/spark-wallet/src/config.rs`, and `docs/breez-sdk/src/guide/testing.md` establishes the exact supported `Network` enum:

```rust
// Verbatim from breez/spark-sdk crates/breez-sdk/core/src/models/mod.rs
pub enum Network {
    Mainnet,
    Regtest,
    Signet,
}
```

### Network Comparison & Binding A2 Lock

| `breez_sdk_spark::Network` Variant | Hosted Spark Operators & Mempool | Free Faucet | Address Prefixes | Verdict for Staging (A2) |
|---|---|---|---|---|
| **`Network::Regtest`** | **YES (Out of the Box)** — Lightspark hosted Regtest operators (`graphql/spark/rc`) + `https://regtest-mempool.us-west-2.sparkinfra.net/api` | **YES** — `https://app.lightspark.com/regtest-faucet` (zero real value!) | `bcrt1...` (L1), `sparkrt1...` (Spark), `lnbcrt...` (BOLT11) | **LOCKED FOR STAGING (A2)** — Zero real Mainnet sats; zero custom infrastructure required; works with `default_config(Network::Regtest)` with or without API key! |
| `Network::Signet` | **NO default chain service** — `sdk_builder.rs` hard-fails with `SdkError::InvalidInput("Signet requires an explicit chain service via with_chain_service or with_rest_chain_service")` | None hosted by Breez/Lightspark | `tb1...`, `sparks1...`, `lntbs...` | Rejected for MVP Staging (requires self-hosted Signet chain service + custom Spark operator deployment). |
| `Testnet` (`Testnet3`/`Testnet4`) | **Does not exist** in `breez_sdk_spark::Network`! | N/A | N/A | Not supported upstream. |
| `Network::Mainnet` | Production Lightspark/Breez operators | None (real BTC!) | `bc1`/`1`/`3`, `spark1`, `lnbc` | **FORBIDDEN IN STAGING** — Compile-time gated behind a separate future opt-in feature `live-spark-mainnet` (OFF until Slice 5.4 Human Production Go-Live Gate!). |

### Important Regtest Capability Boundary (Zero Surprise in Staging)
Per Breez's official `docs/breez-sdk/src/guide/testing.md`:
- **Verified Live on Staging `Network::Regtest` (`0` real sats):**
  - Non-custodial BIP-39 seed init + Decision A2 backup gate (`LOCKED_UNBACKED -> ACTIVE`)
  - Regtest L1 Deposit address generation (`bcrt1...`) + claiming test coins from the Lightspark Regtest Faucet
  - Instant Spark-to-Spark transfers (`sparkrt1...`) + `PENDING_VERIFICATION` disconnect/restart reconciliation (`NEG-07`)
  - Regtest L1 cooperative withdrawal (`bcrt1...`, dust floor `>= 546 sats`, `> 20%` fee-ratio warning)
  - Strict cross-network rejection: Staging Regtest build **hard-rejects** Mainnet targets (`bc1`/`1`/`3`, `spark1`, `lnbc`) with `WalletOnchainAddressInvalid` / `WalletInvoiceMalformed`!
- **Regtest Public Lightning Caveat:** Lightspark's Regtest environment does **not** operate a public Lightning routing mesh. Live HTTPS LNURL-pay + `NIP-57` Zap Receipt + 2nd-screen POS settlement flows are verified end-to-end against our Staging Community Relay (`Mode A` LNURL over real TLS 1.3 from PR 5.3a), while public Lightning Mainnet micro-sat smoke testing occurs strictly as a bounded post-Go-Live canary in Slice 5.4 after explicit Human Operator Go-Live sign-off.

---

## 7. `SEC-P3-05` Bitcoin-Only Enforcement & `CR-P3-07` API Key Isolation Blueprint (PR 5.3b)

### 7.1 Approved `SEC-P3-05` Architecture (Option B-1 Approved `2026-12-15` + `ADR-0003` §4.1 #2 Addendum)
Because upstream `breez-sdk-spark` `0.29.0` unconditionally includes `spark-wallet/tokens` and `flashnet` in its internal Cargo graph (unlike the Phase 3 assumption that a `tokens` Cargo feature could be toggled off on `breez-sdk-spark`), Human Operator **Ramon Korpel** explicitly approved **Option B-1** (`2026-12-15`), formalized in [`docs/adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md`](../adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md) §4.1 #2:

- **Option B-1 (`APPROVED` — Full `breez-sdk-spark` `0.29.0` (`9deac1b8ec7bfd338d59b66618ff0be1d26ae16c`) with `default-features = false, features = ["sqlite"]` + Hard-Disabled Runtime Config + Static CI AST Gate + `ADR-0003` §4.1 #2 Addendum):**
  - Keeps full `ADR-0003` Option A alignment (instant L1 claim, unilateral exit chain auto-fetch, SQLite payment persistence, recovery bundles, Spark operator/SSP orchestration) without re-implementing wallet plumbing.
  - Strictly disables ALL forbidden optional features on `breez-sdk-spark` (**`boltz`**, `passkey`, `turnkey`, `turnkey-p256`, `postgres`, `mysql`, `uniffi`, `db-storage-api`, `test-utils`, `browser-tests` remain OFF).
  - Inside `crates/adapter-wallet-spark/src/live_spark.rs` (sole module permitted to import `breez_sdk_spark`!), **hard-locks** `Config`:
    - `config.stable_balance_config = None;`
    - `config.cross_chain_config = None;` *(causes upstream SDK to return `CrossChainDisabled` for any USDC/USDT call)*
    - `config.token_optimization_config.auto_enabled = false;`
    - `config.use_default_external_input_parsers = false;`
    - `config.external_input_parsers = None;`
    - `config.real_time_sync_server_url = None;` *(zero third-party Breez RTSync metadata egress unless explicitly opted into in a future ADR!)*
    - `config.lnurl_domain = None;` *(zero automatic `breez.tips` registration; community Mode A LNURL owns `<community-domain>`!)*
    - Rejects any `PaymentMethod::Token` / `PaymentDetails::Token` / `ConversionDetails` event/payment at the `WalletPaymentPort` boundary!
  - Enforces a dedicated CI script **`scripts/check_spark_bitcoin_only.mjs`** (`just check-spark-bitcoin-only`) checking **4 hard gates**:
    1. **Workspace Boundary Isolation:** `cargo tree -e features -p adapter-wallet-spark --features live-spark-sdk` confirms `breez-sdk-spark`, `spark`, `spark-wallet`, and `flashnet` appear **ONLY** when `live-spark-sdk` is enabled and **NEVER** appear in `core-protocol-engine`, `relay-server`, `core-custody`, or default `cargo tree --workspace`.
    2. **Forbidden Optional Features & Crates:** Hard-fails if `breez-sdk-spark` enables any of **`boltz`**, `passkey`, `turnkey`, `turnkey-p256`, `postgres`, `mysql`, `uniffi`, `db-storage-api`, `test-utils`, or `browser-tests`, if `boltz-client` appears anywhere, if ANY crate pulls `openssl-sys` or `aws-lc-rs`/`aws-lc-sys`/`aws_lc_rs`, or if `reqwest` appears anywhere outside `platform-utils` / `breez-sdk-common`!
    3. **Static Zero-Token / Zero-Stablecoin / Zero-Fiat-Onramp Source Audit:** Scans `crates/adapter-wallet-spark/src/**` and hard-fails if any file references token/stablecoin/cross-chain/fiat-onramp APIs (`StableBalanceConfig`, `CrossChainConfig`, `buy_bitcoin`, `MoonpayProvider`, `get_token_issuer`, `mint_token`, `burn_token`, `new_bridging_client`, `TokenConversion`, `PaymentMethod::Token` send paths), AND asserts `stable_balance_config = None`, `cross_chain_config = None`, `token_optimization_config.auto_enabled = false`, `use_default_external_input_parsers = false`, `external_input_parsers = None`, `real_time_sync_server_url = None`, and `lnurl_domain = None` are explicitly set!
    4. **Zero Mainnet-in-Staging Leak Audit:** Asserts `Network::Mainnet` appears strictly behind `#[cfg(feature = "live-spark-mainnet")]` and NEVER under bare `--features live-spark-sdk`!
  - Formalized via the accepted **`ADR-0003` §4.1 #2 Addendum** (`2026-12-15`).
- **Option B-2 (`REJECTED` — Direct Low-Level `spark-wallet` with `default-features = false`):**
  - Physically compiles out `spark/tokens`, `spark-primitives`, `flashnet`, `MoonpayProvider`, and `cross_chain` (`0` token code in binary), **but** sacrifices `BreezSdk`'s SQLite payment store, LNURL/Lightning claim orchestration, and unilateral-exit fee ladder plumbing — effectively shifting toward rejected `ADR-0003` Option B and adding multi-week custom wallet engineering risk.

### 7.2 `CR-P3-07` Zero-Committed-`apiKey` & `WalletPaymentPort` Boundary Architecture
- **Runtime Configuration Struct (`LiveSparkConfig` inside `crates/adapter-wallet-spark/src/live_spark.rs`):**
  - `network: BitcoinNetwork` (strictly `BitcoinNetwork::Regtest` under `--features live-spark-sdk`; `BitcoinNetwork::Mainnet` requires explicit `live-spark-mainnet` feature!).
  - `api_key: Option<Zeroizing<String>>` — loaded strictly from runtime environment **`PCA_BREEZ_API_KEY`** (or explicit runtime user/community override via Flutter/FFI settings); custom `fmt::Debug` ALWAYS prints `<REDACTED_SECRET>`; `Drop` zeroizes memory.
  - `storage_dir: PathBuf` — strictly app-private directory (never `/tmp` or shared external storage).
- **Zero-Key Reproducible FOSS / F-Droid Behavior:**
  - Zero API keys in Git, `Cargo.toml`, `.github/workflows/ci.yml`, or docs (`<REDACTED_SECRET>` only).
  - On `Network::Regtest` (Staging), `api_key: None` connects cleanly to Lightspark Regtest.
  - On `Network::Mainnet` without `PCA_BREEZ_API_KEY` or user-supplied key, `LiveSparkWalletAdapter::connect(...)` fails closed with `ErrorCode::WalletSspUnreachable` (static detail `"Breez runtime API key not configured; use NWC or supply API key"`), preserving `100%` reproducible FOSS builds + `NIP-47` NWC (`NIP-44`-only) + `WalletPaymentPort` exit parity (`ADR-0003` §4.1 #3).
- **`WalletPaymentPort` Strict Trait Isolation:**
  - `LiveSparkWalletAdapter` implements `core_ports::WalletPaymentPort` (`create_receive_invoice`, `execute_payment`, `reconcile_pending_payment`) strictly inside `crates/adapter-wallet-spark/src/live_spark.rs`, wrapping async `breez_sdk_spark::BreezSdk` calls cleanly on an owned Tokio runtime handle (never panicking inside nested runtimes, matching `lnurl_http.rs:649-682`), enforcing Decision A2 backup state, Spend PIN token presence, `120s` duplicate guard (`NEG-07`), and `546`-sat L1 dust floor BEFORE any SDK call!

### 7.3 Signed-Off PR 5.3b Tier-1 HITL Manifest Lock (`2026-12-15`, Ramon Korpel A1 + A2)
Approved by Human Operator Ramon Korpel (`2026-12-15`), governing PR 5.3b implementation and independent gate verification:
1. **Approved Strategy:** **Option B-1** (`breez-sdk-spark` + `ADR-0003` §4.1 #2 Addendum + 4-gate `scripts/check_spark_bitcoin_only.mjs`).
2. **Exact Immutable Git Pins (`deny.toml` `[sources].allow-git`):**
   - `https://github.com/breez/spark-sdk` pinned to tag **`0.29.0`** / immutable commit SHA **`9deac1b8ec7bfd338d59b66618ff0be1d26ae16c`**
   - Transitive `https://github.com/lightsparkdev/frost` pinned to rev **`0248c4be09f878cac5c284244da36ef3a185b001`**
   - Zero other Git sources allowed (`boltz` & `uniffi` stay OFF, excluding `breez/boltz-client` and `breez/uniffi-rs`).
3. **Scoped `deny.toml` Policy, `publish = false` & Human-Signed Time-Boxed Advisory Ledger (`ADR-0003` §4.1 #2(e)/(g)):**
   - All internal workspace member `Cargo.toml` manifests set `publish = false` (preserving strict `wildcards = "deny"` on external crates).
   - `[bans].deny`: `{ name = "reqwest", wrappers = ["platform-utils", "breez-sdk-common"] }` (keeping `reqwest` banned in every workspace crate we own while permitting `breez-sdk-spark`'s internal `platform-utils` and `breez-sdk-common` crates), plus `openssl-sys`, `aws-lc-rs`, and `aws-lc-sys` hard-banned.
   - `[licenses]`: `{ allow = ["MITNFA"], crate = "hex_lit" }`, **`version = "=0.1.0"`-pinned** `[[licenses.clarify]]` (`MIT`) for the 10 `breez/spark-sdk` `0.29.0` workspace member crates (repo-root MIT `LICENSE` SHA-256 `77ee09edf920f0ab748c044daa2c41ba989110a865c3ff29aac3a270e2a28774`), and removal of the unused `ring` `OpenSSL` exception (`SEC-P5S2-CODE-02` closed).
   - **Time-Boxed `[advisories].ignore` Waiver Ledger (Human Operator Ramon Korpel HITL A1, `2026-12-15`):**
     - `RUSTSEC-2026-0387` (`crypto-bigint v0.5.5` via `k256 0.13` / `frost`): client keys gated by Spend PIN / OS keystore, `relay-server` holds zero member private keys; **removal trigger:** `k256 0.14` / `crypto-bigint >= 0.7.9` once `breez/spark-sdk` + `core-custody` adopt it.
     - `RUSTSEC-2026-0459` (`CVE-2026-119375`, `libsqlite3-sys v0.30.1`): requires local crafted `.sqlite` + `-wal` (not remotely exploitable), SQLite dirs strictly app-private/operator-owned, Managed prod uses PostgreSQL 16.8; **removal trigger:** `libsqlite3-sys >= 0.39.0` in `sqlx` + `breez/spark-sdk`.
4. **CI Split (`Job 2` vs Parallel `Job 2b`) & Isolated Linux Docker Verification:**
   - **CI `Job 2` (`rust-lint-security-and-3x-test`):** Runs `cargo-deny check advisories licenses bans sources --all-features --locked` with **`0` `protoc`**, `just check-live-tls-offline`, and default `3x` offline `just test-rust` (`default = []`, `100% --offline`, `0` `protoc`).
   - **Parallel CI `Job 2b` (opt-in Spark SDK gate) + Local Isolated Linux Docker:** Installs **`protobuf-compiler` + `libprotobuf-dev`** and executes **`just check-spark-bitcoin-only`** (`cargo clippy -p adapter-wallet-spark --features live-spark-sdk --all-targets -- -D warnings`, `cargo test -p adapter-wallet-spark --features live-spark-sdk`, and all 4 gates of `scripts/check_spark_bitcoin_only.mjs`, proving `0` unapproved licenses, `0` unwaived CVEs, `0` `openssl-sys`, `0` `aws-lc-rs`/`aws_lc_rs`, `0` `lopdf`, and `0` `boltz-client`).

---

## 8. PR 5.3a Execution & Gate Verification Checklist (`COMPLETED — Commit 92e6c7a, 3/3 PASS`)

All **PR 5.3a** acceptance items passed independent `security-auditor`, `qa-strategist`, `code-reviewer`, and `deploy-ops` gate reviews and landed in commit **`92e6c7a`** (`3/3 PASS`):
- [x] `crates/adapter-wallet-spark/Cargo.toml` wires `live-tls` with `rustls` (`default-features = false, features = ["std", "tls12", "ring"]`), `rustls-pki-types`, `tokio-rustls` (`default-features = false, features = ["ring", "tls12"]`), and `webpki-roots = "1"`; `default = []` unchanged.
- [x] `crates/adapter-relay-sync/Cargo.toml` wires `live-relay-tls` with `tokio-tungstenite/rustls-tls-webpki-roots` + the same `default-features = false` `rustls`/`tokio-rustls`/`rustls-pki-types`/`webpki-roots` deps; `default = []` unchanged.
- [x] `Cargo.lock` adds ONLY `tokio-rustls 0.26.x` (`MIT OR Apache-2.0`); **`deny.toml` required ZERO edits for PR 5.3a** and `cargo deny check advisories licenses bans sources --locked` exited `0`.
- [x] `RustlsPinnedTlsConnector::new()` & `PinnedLnurlHttpsClient::new_live_tls()` in `crates/adapter-wallet-spark/src/lnurl_http.rs` enforce: explicit `ring` provider (no `install_default`), `[&TLS13, &TLS12]`, `alpn_protocols = [b"http/1.1"]`, DNS-name-only `ServerName` (IP literals rejected pre-dial), direct `TcpStream::connect(pinned_addr)` (`0` DNS re-resolution), sanitized static error strings, and `with_root_store` gated strictly behind `#[cfg(test)]` (`SEC-P5S3-SPEC-01`).
- [x] `CommunityRelayClient` in `crates/adapter-relay-sync/src/lib.rs` enforces raw `extract_canonical_wss_host_port` BEFORE `canonicalize_wss_relay_url` (rejecting `url != url.trim()`, `%`, `..`, `#`, `?`, port `0`, raw IPs), single end-to-end `tokio::time::timeout_at(deadline, ...)` across TCP+TLS+WS+`NIP-42` `AUTH`, non-`101` HTTP `302` redirect fail-closed (`SEC-P5S3-SPEC-02`), explicit `Connector::Rustls(Arc<ClientConfig>)` via private `build_relay_rustls_config_with_roots` (`ring`, `[&TLS13, &TLS12]`, `alpn_protocols = [b"http/1.1"]`, `webpki-roots`), bounded `WebSocketConfig`, fail-closed when `live-relay-tls` is disabled, and `connect_and_authenticate_tls_with_connector` gated strictly behind `#[cfg(test)]` taking `RootCertStore` (`SEC-P5S3-SPEC-01`).
- [x] Ephemeral in-RAM DER Ed25519 X.509v3 test PKI helper uses already-locked `ring 0.17.14` + `rustls-pki-types` (**0 PEM private key headers** in Git, `just check-governance` exits `0`).
- [x] Offline loopback TLS 1.3 tests pass for BOTH `adapter-wallet-spark --features live-tls` (TLS 1.3 + ALPN + SNI + wrong-host reject + untrusted-CA reject + IP-literal reject + full SSRF-pinned LNURL JSON flow) AND `adapter-relay-sync --features live-relay-tls` (real `wss://` TLS 1.3 + `NIP-42` + `EVENT` + `REQ` + `CLOSED` + wrong-host reject + untrusted-CA reject + non-`101` HTTP `302` redirect-over-TLS reject + raw authority validation + single-deadline timeout).
- [x] `just check-live-tls-offline` passes locally and is wired into `.github/workflows/ci.yml` Job 2 (proving via `cargo tree --offline -e features` `0` `openssl-sys`, `0` `aws-lc-rs`, `0` `aws-lc-sys`, `0` `aws_lc_rs`, `0` `reqwest`, `0` `lopdf`, `0` `tokio-rustls`/`rustls`/`webpki-roots` under default features, and `0` Clippy warnings, `SEC-P5S3-SPEC-03`).
- [x] Default `just verify-r3-gate` remains **100% offline-green (`3/3` zero-flake)** with `default = []`.
