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

# Assert SEC-P4S3-01/SEC-P4S3-10 zero test-harness FFI symbols exported in production default-feature cdylib (+ QA-P4S4-03/SEC-P4S5-CODE-03 positive symbol assertions)
check-prod-ffi-exports:
    cargo build -p app-runtime --offline --target-dir target/prod-verify
    node -e "const fs=require('fs'),path=require('path');const dir=path.join('target','prod-verify','debug');const candidates=['app_runtime.dll','libapp_runtime.so','libapp_runtime.dylib'].map(f=>path.join(dir,f)).filter(p=>fs.existsSync(p));if(candidates.length===0){console.error('FATAL: production app-runtime cdylib not found in '+dir);process.exit(1);}const required=['pca_runtime_new','pca_runtime_provision_shop','pca_runtime_get_shop_backup_words_json','pca_runtime_complete_shop_backup_quiz','pca_runtime_query_townsquare_feed_json','pca_runtime_query_wallet_snapshot_json','pca_runtime_query_profile_state_json','pca_runtime_query_private_dms_json','pca_runtime_query_market_listings_json'];const forbidden=['pca_runtime_new_with_virtual_clock','pca_runtime_advance_virtual_clock','pca_runtime_credit_settled_receive_for_test','pca_runtime_set_settlement_mode_for_test'];for(const bin of candidates){const buf=fs.readFileSync(bin);const missing=required.filter(s=>!buf.includes(Buffer.from(s)));if(missing.length>0){console.error('FATAL: expected production FFI symbols missing in '+bin+': '+missing.join(', '));process.exit(1);}const leaked=forbidden.filter(s=>buf.includes(Buffer.from(s)));if(leaked.length>0){console.error('FATAL: test-harness FFI symbols leaked into production cdylib '+bin+': '+leaked.join(', '));process.exit(1);}console.log('PASS: all '+required.length+' required production FFI symbols present and 0 test-harness symbols in '+bin);}"

# Run Antigravity lifecycle hook guard self-tests
test-hooks:
    node --test .agents/hooks/guard.test.mjs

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

# Full 3x repeated zero-flake R3 verification gate (Pillar R3.5 — explicit 3x execution in body!)
verify-r3-gate: test-hooks lint-rust check-zero-lopdf check-prod-ffi-exports build-ffi-test-dylib lint-flutter
    just test-rust
    just test-rust
    just test-rust
    just test-flutter-only
    just test-flutter-only
    just test-flutter-only
