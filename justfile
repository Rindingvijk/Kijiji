# Project_Communty_App — Portable Deterministic Verification Entrypoint (ADR-0005 & R3.5)
set shell := ["sh", "-cu"]
set windows-shell := ["powershell.exe", "-NoLogo", "-Command"]

# Run all Stage 3 Rust tests offline (CoreProtocolEngine, Redaction, Push SSRF, NEG-01..NEG-14)
test-rust:
    cargo test --workspace --offline

# Run Clippy with zero warnings allowed (enforces DAG-01 disallowed-methods & DAG-05 no prints)
lint-rust:
    cargo clippy --workspace --all-targets -- -D warnings

# Run Antigravity lifecycle hook guard self-tests
test-hooks:
    node --test .agents/hooks/guard.test.mjs

# Run Flutter widget, 6-state, Urdu RTL, and OQ-EXP-04 Web guard tests offline
[working-directory: 'apps/client_flutter']
test-flutter:
    flutter test --no-pub --concurrency=4

# Run Dart static analyzer with fatal infos
[working-directory: 'apps/client_flutter']
lint-flutter:
    dart analyze --fatal-infos

# Full 3x repeated zero-flake R3 verification gate (Pillar R3.5 — explicit 3x execution in body!)
verify-r3-gate: test-hooks lint-rust lint-flutter
    just test-rust
    just test-rust
    just test-rust
    just test-flutter
    just test-flutter
    just test-flutter
