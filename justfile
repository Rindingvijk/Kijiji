# Project_Communty_App — Portable Deterministic Verification Entrypoint (ADR-0005 & R3.5)
set shell := ["sh", "-cu"]
set windows-shell := ["powershell.exe", "-NoLogo", "-Command"]

export SQLX_OFFLINE := "true"

# Build the Rust `app-runtime` cdylib with deterministic FFI test harness before Flutter host parity tests
build-ffi-test-dylib:
    cargo build -p app-runtime --features test-ffi-harness --offline

# Run all Stage 3 Rust tests offline (default features + test-ffi-harness parity suite)
test-rust:
    cargo test --workspace --offline
    cargo test -p app-runtime --features test-ffi-harness --offline

# Run Clippy offline with zero warnings allowed (enforces DAG-01 disallowed-methods, DAG-05 no prints & FFI harness lint parity)
lint-rust:
    cargo clippy --workspace --all-targets --offline -- -D warnings
    cargo clippy -p app-runtime --features test-ffi-harness --all-targets --offline -- -D warnings

# Assert SEC-P3-03 zero lopdf dependency inside services/relay-server (cross-platform Linux/macOS/Windows)
check-zero-lopdf:
    node -e "const cp=require('child_process');const out=cp.execFileSync('cargo',['tree','--offline','-p','relay-server'],{encoding:'utf8'});if(/\blopdf\b/i.test(out)){console.error('FATAL: lopdf found in relay-server');process.exit(1);}console.log('PASS: 0 lopdf deps in services/relay-server (SEC-P3-03)');"

# Verify opt-in PR 5.3a + Slice M2.2 live-tls, live-relay-tls & app-runtime live-network offline (Clippy, 0 banned crates, default isolation, loopback TLS 1.3 tests)
check-live-tls-offline:
    cargo clippy -p adapter-wallet-spark --features live-tls --all-targets --offline -- -D warnings
    cargo clippy -p adapter-relay-sync --features live-relay-tls --all-targets --offline -- -D warnings
    cargo clippy -p app-runtime --features live-network --all-targets --offline -- -D warnings
    node -e "const cp=require('child_process');const banned=/\b(aws_lc_rs|aws-lc-rs|aws-lc-sys|openssl-sys|reqwest|lopdf)\b/i;for(const args of [['tree','--offline','-e','features','-p','adapter-wallet-spark','--features','live-tls'],['tree','--offline','-e','features','-p','adapter-relay-sync','--features','live-relay-tls'],['tree','--offline','-e','features','-p','app-runtime','--features','live-network']]){const out=cp.execFileSync('cargo',args,{encoding:'utf8'});const m=out.match(banned);if(m){console.error('FATAL: forbidden crate/feature '+m[0]+' in cargo '+args.join(' '));process.exit(1);}}const defTls=/\b(tokio-rustls|rustls|webpki-roots)\b/i;for(const pkg of ['adapter-wallet-spark','adapter-relay-sync','app-runtime']){const args=['tree','--offline','-e','no-dev','-p',pkg];const out=cp.execFileSync('cargo',args,{encoding:'utf8'});const m=out.match(defTls);if(m){console.error('FATAL: live-TLS crate '+m[0]+' leaked into default R3 build (normal/build deps): cargo '+args.join(' '));process.exit(1);}}console.log('PASS: 0 aws-lc/openssl/reqwest/lopdf under live-tls/live-relay-tls/live-network & 0 TLS leak into default R3 builds (normal/build deps)');"
    cargo test -p adapter-wallet-spark --features live-tls --offline
    cargo test -p adapter-relay-sync --features live-relay-tls --offline
    cargo test -p app-runtime --features live-network --offline

# Verify opt-in PR 5.3b live-spark-sdk Bitcoin-only 4-gate audit, Clippy, offline unit tests, and Mainnet gate tests (requires protoc)
check-spark-bitcoin-only:
    node --test scripts/check_spark_bitcoin_only.test.mjs
    node scripts/check_spark_bitcoin_only.mjs
    cargo clippy -p adapter-wallet-spark --features live-spark-sdk --all-targets --offline -- -D warnings
    cargo test -p adapter-wallet-spark --features live-spark-sdk --offline
    cargo test -p adapter-wallet-spark --features live-spark-mainnet --offline -- live_spark::tests

# Assert SEC-P4S3-01/SEC-P4S3-10 + QA-FT2-06 + OPS-M22-02 genuine PE/ELF/Mach-O export-table hygiene (17 prod / 0 test on BOTH default & live-network)
check-prod-ffi-exports:
    node --test scripts/check_prod_ffi_exports.test.mjs
    cargo build -p app-runtime --offline --target-dir target/prod-verify
    node scripts/check_prod_ffi_exports.mjs --dir target/prod-verify/debug
    cargo build -p app-runtime --features live-network --offline --target-dir target/prod-verify-live-net
    node scripts/check_prod_ffi_exports.mjs --dir target/prod-verify-live-net/debug

# Run Antigravity lifecycle hook guard self-tests
test-hooks:
    node --test .agents/hooks/guard.test.mjs

# Verify Admin Web SHA-384 SRI integrity & run deterministic smoke test suite
test-admin-web:
    node scripts/build_admin_web_sri.mjs --verify-only
    node --test tests/admin_web_smoke.test.mjs

# Run portable governance, hook tests, export-table, CSP/Caddy, storage-parity, Spark & APK self-tests, secret, DAG-03 & CI SHA-pin checks
check-governance: test-hooks
    node --test scripts/check_prod_ffi_exports.test.mjs
    node --test scripts/verify_web_sri_and_csp.test.mjs
    node --test scripts/test_storage_parity.test.mjs
    node --test scripts/check_spark_bitcoin_only.test.mjs
    node --test scripts/verify_reproducible_apk.test.mjs
    node scripts/verify_reproducible_apk.mjs --audit-static-only
    node --test scripts/check_governance_ci.test.mjs
    node scripts/check_governance_ci.mjs

# Run Stage 6 dual-storage parity & rollback drill (SQLite WAL + live PostgreSQL 16+; NOT part of offline verify-r3-gate)
test-storage-parity:
    node scripts/test_storage_parity.mjs

# Run Stage 6 GC5-09 hermetic --network=none dual-container reproducible FOSS Android APK verification (NOT part of offline verify-r3-gate)
verify-reproducible-apk:
    node scripts/verify_reproducible_apk.mjs

# Build offline Web Companion (--no-web-resources-cdn) without external CDN dependencies
[working-directory: 'apps/client_flutter']
build-web-offline:
    flutter build web --no-pub --no-web-resources-cdn

# Build offline Web Companion (--no-web-resources-cdn) & verify SHA-384 SRI + strict CSP
verify-web-build-sri: build-web-offline
    node scripts/verify_web_sri_and_csp.mjs

# Run Flutter tests only (assumes `build-ffi-test-dylib` is already up to date)
[working-directory: 'apps/client_flutter']
test-flutter-only:
    flutter test --no-pub --concurrency=4

# Standalone ergonomic Flutter test command (builds fresh FFI cdylib first so fresh checkouts pass immediately)
test-flutter: build-ffi-test-dylib test-flutter-only

# Run Dart static analyzer with fatal infos
[working-directory: 'apps/client_flutter']
lint-flutter:
    dart analyze --fatal-infos

# Verify docs-site code-sync drift & ADR-0006 anti-poisoning lint (zero-dep, offline)
check-docs-drift:
    node docs-site/scripts/sync-from-code.mjs --check
    node docs-site/scripts/lint-docs.mjs --source-only

# Sync reference docs from Rust sources, verify types, build Starlight + llms mirrors, and verify Caddy CSP hashes
docs-update:
    node docs-site/scripts/sync-from-code.mjs
    npm --prefix docs-site run check
    npm --prefix docs-site run build
    node docs-site/scripts/check-csp-hashes.mjs

# Atomically deploy verified docs-site to docs.getkijiji.com (requires local gitignored docs-site/.env.deploy)
docs-deploy:
    powershell -ExecutionPolicy Bypass -File docs-site/scripts/deploy-docs.ps1

# Full 3x repeated zero-flake R3 verification gate (Pillar R3.5 — explicit 3x execution in body!)
verify-r3-gate: check-governance lint-rust check-zero-lopdf check-prod-ffi-exports build-ffi-test-dylib lint-flutter
    just test-rust
    just test-rust
    just test-rust
    just test-flutter-only
    just test-flutter-only
    just test-flutter-only
