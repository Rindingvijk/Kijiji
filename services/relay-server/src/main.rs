//! Thin production entrypoint for `services/relay-server` (`ADR-0004` Option B, `CR-P4S1-09`, `SEC-P4S1-12`).
//!
//! Fails closed on missing/ephemeral `PCA_DATABASE_URL`, malformed `PCA_BIND_ADDR`, or any
//! weakened 7-point fail-closed `startup_preflight` invariant. Uses real OS CSPRNG (`getrandom`).

use core_ports::{ClockPort, EntropyPort};
use core_protocol_engine::nip42::RelayBootConfig;
use core_types::{DirectoryCard7Fields, ErrorCode};
use relay_server::{
    startup_preflight::{parse_lnurl_env_config, RelayServerConfig},
    ws_transport::{build_router, init_sqlite_pool, RelayAppState},
};
use std::env;
use std::io::Write;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

struct SystemClock;
impl ClockPort for SystemClock {
    fn now_unix(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
}

struct OsCsprngEntropy;
impl EntropyPort for OsCsprngEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) {
        if getrandom::getrandom(dest).is_err() {
            std::process::abort();
        }
    }
}

fn emit_boot_error(code: ErrorCode, detail: &'static str) {
    let payload = serde_json::json!({
        "level": "ERROR",
        "module_boundary": "relay-server::main",
        "trace_id": "boot",
        "error_code": code.as_str(),
        "detail": detail,
    });
    let _ = writeln!(std::io::stderr(), "{payload}");
}

#[tokio::main]
async fn main() -> ExitCode {
    let raw_bind = env::var("PCA_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let Ok(bind_addr) = raw_bind.parse::<SocketAddr>() else {
        emit_boot_error(
            ErrorCode::RelayFailClosedMisconfigured,
            "invalid PCA_BIND_ADDR socket address",
        );
        return ExitCode::FAILURE;
    };

    // SEC-P4S1-12 & CR-P4S1-09: Refuse to boot with unset or ephemeral `:memory:` DB in production!
    let Ok(db_url) = env::var("PCA_DATABASE_URL") else {
        emit_boot_error(
            ErrorCode::RelayFailClosedMisconfigured,
            "PCA_DATABASE_URL is required (ephemeral in-memory DB forbidden in production)",
        );
        return ExitCode::FAILURE;
    };
    let db_url_lower = db_url.to_ascii_lowercase();
    if db_url.trim().is_empty()
        || db_url_lower.contains(":memory:")
        || db_url_lower.contains("mode=memory")
    {
        emit_boot_error(
            ErrorCode::RelayFailClosedMisconfigured,
            "ephemeral SQLite :memory: / mode=memory URL forbidden in production binary",
        );
        return ExitCode::FAILURE;
    }

    // SEC-P4S5-CODE-06 (d) & SEC-P4S6-SPEC-06: Fail closed on any partial/malformed PCA_LNURL_*
    // BEFORE DB init or TcpListener::bind; NEVER echo raw environment values to stderr!
    let parsed_lnurl = match parse_lnurl_env_config(|k| env::var(k).ok(), "boot") {
        Ok(parsed) => parsed,
        Err(e) => {
            emit_boot_error(
                e.code,
                "invalid PCA_LNURL_* environment configuration (fail-closed pre-bind exit)",
            );
            return ExitCode::FAILURE;
        }
    };

    let cfg = RelayServerConfig {
        community_slug: env::var("PCA_COMMUNITY_SLUG").unwrap_or_default(),
        boot: RelayBootConfig {
            require_relay_membership: env::var("REQUIRE_RELAY_MEMBERSHIP").as_deref() == Ok("true"),
            nip42_enforce_read: env::var("NIP42_ENFORCE_READ").as_deref() == Ok("true"),
            nip42_enforce_write: env::var("NIP42_ENFORCE_WRITE").as_deref() == Ok("true"),
            reject_legacy_nip04: env::var("REJECT_LEGACY_NIP04").as_deref() == Ok("true"),
            canonical_wss_url: env::var("PCA_CANONICAL_WSS_URL").unwrap_or_default(),
            rate_limiter_enabled: env::var("PCA_RATE_LIMITER_ENABLED").as_deref() == Ok("true"),
            owner_pubkey_hex64: env::var("OWNER_PUBKEY").unwrap_or_default(),
        },
        blossom_url: env::var("PCA_BLOSSOM_URL").unwrap_or_default(),
        max_connections_per_pubkey: 5,
        events_per_minute_per_pubkey: 60,
        pre_auth_timeout_secs: 15,
        enforce_blossom_host_header: true,
        allow_shop_manager_in_merchants: true,
        directory_card: DirectoryCard7Fields {
            name: env::var("PCA_COMMUNITY_NAME").unwrap_or_else(|_| "Community".to_string()),
            welcome_summary: env::var("PCA_WELCOME_SUMMARY")
                .unwrap_or_else(|_| "Closed Bitcoin circular economy community.".to_string()),
            approx_member_count: 1,
            verified_merchant_count: 0,
            supported_languages: vec!["en".to_string()],
            local_currency: env::var("PCA_LOCAL_CURRENCY").unwrap_or_else(|_| "KES".to_string()),
            public_classroom_preview_refs: vec![],
        },
        lnurl_profile: parsed_lnurl.profile,
        lnurl_min_sendable_msats: parsed_lnurl.min_sendable_msats,
        lnurl_max_sendable_msats: parsed_lnurl.max_sendable_msats,
    };

    let pool = match init_sqlite_pool(&db_url).await {
        Ok(p) => p,
        Err(e) => {
            emit_boot_error(e.code, "failed initializing SQLite WAL pool");
            return ExitCode::FAILURE;
        }
    };
    let state = match RelayAppState::try_new(
        pool,
        cfg,
        Arc::new(SystemClock),
        Arc::new(OsCsprngEntropy),
        "boot",
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            emit_boot_error(e.code, "startup preflight failed closed");
            return ExitCode::FAILURE;
        }
    };

    let app = build_router(state);
    let Ok(listener) = tokio::net::TcpListener::bind(bind_addr).await else {
        emit_boot_error(ErrorCode::RelayUnreachable, "failed binding TCP listener");
        return ExitCode::FAILURE;
    };
    if axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .is_err()
    {
        emit_boot_error(ErrorCode::RelayUnreachable, "Axum server exited with error");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
