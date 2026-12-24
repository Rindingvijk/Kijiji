//! Phase 5 Slice 5.2 Dual-Storage Parity, Fail-Closed PostgreSQL TLS Boot Gate,
//! Reversible Expand-and-Contract Rollback Drill & Cross-Engine Sovereign Exit Suite
//! (`ARCH-P5S2-001` §5.3–§5.4, `SEC-P5S2-SPEC-01`..`06`).
//!
//! Stage 3 (Default Offline CI — `PCA_TEST_POSTGRES_URL` & `PCA_REQUIRE_LIVE_POSTGRES` unset):
//! - Runs 100% of fail-closed URL/TLS tests, static `.down.sql` isolation guard, SQLite WAL file
//!   reopen idempotency, SQLite `0001 -> 0002 -> N-1 -> down -> up` rollback drill, `SEC-P5S2-SPEC-04`
//!   intra-bundle collision/range rejection, and the full shared wire/security/Blossom/handles/zaps/POS/
//!   Tombstone/Sovereign-Exit parity harness against file-backed SQLite WAL completely offline!
//!
//! Stage 6 (Containerized Live PostgreSQL 16+ Parity — `PCA_REQUIRE_LIVE_POSTGRES=1`):
//! - Fails closed if `PCA_TEST_POSTGRES_URL` is missing or unreachable (zero silent skips!).
//! - Isolates every live Postgres test in a unique schema validated strictly against
//!   `^test_[a-z0-9_]{1,48}$`, runs the EXACT same shared parity harness against live Postgres 16+,
//!   executes the full Postgres reversible rollback drill, and verifies bidirectional cross-engine
//!   Sovereign Exit round-trip (`PostgreSQL 16+ -> fresh BYOR SQLite WAL` and reverse)!

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use core_custody::SeparatedKeyVault;
use core_ports::ClockPort;
use core_protocol_engine::{
    moderation_and_blossom::{compute_delete_token_hash, sha256_hex, verify_audit_chain, AuditLogEntry},
    nip42::RelayBootConfig,
    nip57::encode_deterministic_bolt11_for_nip57,
};
use core_types::{
    CommunityLnurlMode, CommunityLnurlProfileV1, CommunityRole, DirectoryCard7Fields, ErrorCode,
    MediaClass, HOMEWORK_CLASS_B2_HARD_TTL_SECONDS,
};
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use relay_server::{
    db::{
        init_postgres_pool, init_relay_db_pool, init_sqlite_pool, validate_database_url_policy,
        BindParam, DatabaseBackendKind, RelayDbPool,
    },
    sovereign_export::{
        export_community_bundle, import_community_bundle_into_fresh_db,
        ExportedCommunityHandleRecord, ExportedZapReceiptPaymentRecord, SovereignExportBundle,
        SovereignExportPayload,
    },
    startup_preflight::RelayServerConfig,
    tombstone_ledger::{is_tombstoned, record_tombstone, TombstoneArtifactType},
    ws_transport::{
        build_metrics_router, build_router, BlossomUploadResponse, RelayAppState,
    },
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{
    postgres::{PgConnectOptions, PgPool, PgPoolOptions},
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
    ConnectOptions, Row,
};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use test_doubles::{SeededDeterministicRng, VirtualClock};
use tokio::net::TcpListener;
use tokio_tungstenite::{connect_async, tungstenite::Message as WsMessage};
use tower::ServiceExt;

static UNIQUE_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_unique_seq() -> u64 {
    UNIQUE_SEQ.fetch_add(1, Ordering::SeqCst)
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

/// Strictly validates a PostgreSQL test schema identifier against `^test_[a-z0-9_]{1,48}$`
/// (`SEC-P5S2-SPEC-05`, parity with `scripts/test_storage_parity.mjs`).
fn validate_pg_test_schema_name(name: &str) -> Result<&str, &'static str> {
    let Some(suffix) = name.strip_prefix("test_") else {
        return Err("schema name must begin with test_");
    };
    if suffix.is_empty() || suffix.len() > 48 {
        return Err("schema suffix length must be in 1..=48");
    }
    if !suffix
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err("schema suffix permits only [a-z0-9_]");
    }
    Ok(name)
}

/// Fail-closed Stage 3 / Stage 6 PostgreSQL gate (`ARCH-P5S2-001` §5.1):
/// - If `PCA_REQUIRE_LIVE_POSTGRES == "1"`, panics if `PCA_TEST_POSTGRES_URL` is missing/empty.
/// - Otherwise returns `None` when `PCA_TEST_POSTGRES_URL` is unset so Stage 3 stays 100% offline.
fn acquire_live_postgres_url() -> Option<String> {
    let required = std::env::var("PCA_REQUIRE_LIVE_POSTGRES")
        .ok()
        .is_some_and(|v| v.trim() == "1");
    let raw = std::env::var("PCA_TEST_POSTGRES_URL")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());

    match (required, raw) {
        (_, Some(url)) => {
            validate_database_url_policy(&url, "stage6-pg-url")
                .expect("PCA_TEST_POSTGRES_URL must satisfy validate_database_url_policy");
            Some(url)
        }
        (true, None) => {
            panic!(
                "FAIL-CLOSED [Stage 6]: PCA_REQUIRE_LIVE_POSTGRES=1 requires PCA_TEST_POSTGRES_URL"
            );
        }
        (false, None) => None,
    }
}

fn append_pg_search_path_option(base_url: &str, schema_name: &str) -> String {
    validate_pg_test_schema_name(schema_name).expect("invalid schema name");
    if base_url.contains('?') {
        format!("{base_url}&options[search_path]={schema_name}")
    } else {
        format!("{base_url}?options[search_path]={schema_name}")
    }
}

/// RAII temporary on-disk SQLite WAL file cleaned up automatically on drop.
struct TempSqliteFile {
    path: PathBuf,
}

impl TempSqliteFile {
    fn new(tag: &str) -> Self {
        let pid = std::process::id();
        let seq = next_unique_seq();
        let path = std::env::temp_dir().join(format!("pca_s52_{tag}_{pid}_{seq}.db"));
        Self { path }
    }

    fn sqlite_url(&self) -> String {
        let normalized = self.path.to_string_lossy().replace('\\', "/");
        format!("sqlite://{normalized}")
    }
}

impl Drop for TempSqliteFile {
    fn drop(&mut self) {
        let base = self.path.to_string_lossy().into_owned();
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(format!("{base}-wal"));
        let _ = std::fs::remove_file(format!("{base}-shm"));
    }
}

/// Ephemeral isolated PostgreSQL schema for parallel-safe Stage 6 parity execution (`SEC-P5S2-SPEC-05`).
struct IsolatedPgSchema {
    admin_pool: PgPool,
    schema_name: String,
    scoped_url: String,
}

impl IsolatedPgSchema {
    async fn create(base_url: &str, tag: &str) -> Self {
        let clean_tag: String = tag
            .chars()
            .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_')
            .take(16)
            .collect();
        let pid = std::process::id();
        let seq = next_unique_seq();
        let schema_name = format!("test_{clean_tag}_{pid}_{seq}");
        validate_pg_test_schema_name(&schema_name).expect("generated schema name invalid");

        let admin_opts = PgConnectOptions::from_str(base_url)
            .expect("invalid PCA_TEST_POSTGRES_URL")
            .disable_statement_logging();
        let admin_pool = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_secs(5))
            .connect_with(admin_opts)
            .await
            .expect("failed connecting to live PostgreSQL for Stage 6 parity");

        let create_sql = format!("CREATE SCHEMA {schema_name}");
        sqlx::raw_sql(&create_sql)
            .execute(&admin_pool)
            .await
            .expect("failed creating isolated PostgreSQL test schema");

        let scoped_url = append_pg_search_path_option(base_url, &schema_name);
        Self {
            admin_pool,
            schema_name,
            scoped_url,
        }
    }

    async fn connect_raw_pool(&self) -> PgPool {
        let opts = PgConnectOptions::from_str(&self.scoped_url)
            .expect("invalid scoped PostgreSQL URL")
            .disable_statement_logging();
        PgPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(Duration::from_secs(5))
            .connect_with(opts)
            .await
            .expect("failed connecting raw schema-scoped PgPool")
    }

    async fn cleanup(self) {
        let drop_sql = format!("DROP SCHEMA IF EXISTS {} CASCADE", self.schema_name);
        let _ = sqlx::raw_sql(&drop_sql).execute(&self.admin_pool).await;
        self.admin_pool.close().await;
    }
}

fn strip_leading_comments(mut raw_stmt: &str) -> &str {
    loop {
        let trimmed = raw_stmt.trim_start();
        if let Some(after) = trimmed.strip_prefix("--") {
            match after.find('\n') {
                Some(nl) => raw_stmt = &after[nl + 1..],
                None => return "",
            }
        } else {
            return trimmed.trim_end();
        }
    }
}

fn make_parity_config(owner_pk: &str, lnurl_signer_pk: &str) -> RelayServerConfig {
    RelayServerConfig {
        community_slug: "kimbo-parity".to_string(),
        boot: RelayBootConfig {
            require_relay_membership: true,
            nip42_enforce_read: true,
            nip42_enforce_write: true,
            reject_legacy_nip04: true,
            canonical_wss_url: "wss://kimbo.parity.example".to_string(),
            rate_limiter_enabled: true,
            owner_pubkey_hex64: owner_pk.to_string(),
        },
        blossom_url: "https://media.kimbo.parity.example".to_string(),
        max_connections_per_pubkey: 5,
        events_per_minute_per_pubkey: 60,
        pre_auth_timeout_secs: 15,
        enforce_blossom_host_header: false,
        allow_shop_manager_in_merchants: true,
        directory_card: DirectoryCard7Fields {
            name: "Kimbo Dual Storage Parity".to_string(),
            welcome_summary: "Closed Bitcoin circular economy parity community.".to_string(),
            approx_member_count: 150,
            verified_merchant_count: 18,
            supported_languages: vec!["en".to_string(), "sw".to_string()],
            local_currency: "KES".to_string(),
            public_classroom_preview_refs: vec!["btc-101".to_string()],
        },
        lnurl_profile: Some(CommunityLnurlProfileV1 {
            mode: CommunityLnurlMode::SelfHostedCommunityLnurl,
            lnurl_domain: "kimbo.parity.example".to_string(),
            nip05_domain: Some("kimbo.parity.example".to_string()),
            authoritative_lnurl_nostr_pubkey: lnurl_signer_pk.to_string(),
            zap_receipt_publisher_pubkey: Some(lnurl_signer_pk.to_string()),
            expose_public_nip05: true,
            allow_custom_byo_lud16: true,
        }),
        lnurl_min_sendable_msats: 1_000,
        lnurl_max_sendable_msats: 10_000_000_000,
        platform_lnurl_nostr_pubkey: None,
    }
}

fn build_valid_test_jpeg(pixel_seed: u8) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0xFF, 0xD8]);
    out.extend_from_slice(&[
        0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00,
    ]);
    out.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
    ]);
    out.extend_from_slice(&[
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, pixel_seed,
    ]);
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

fn sign_origin_nip98(
    vault: &SeparatedKeyVault,
    origin: &str,
    method: &str,
    path: &str,
    body_sha: Option<&str>,
    nonce: &str,
    now_unix: i64,
) -> String {
    let mut tags = vec![
        vec!["method".to_string(), method.to_string()],
        vec!["u".to_string(), format!("{origin}{path}")],
        vec!["nonce".to_string(), nonce.to_string()],
    ];
    if let Some(sha) = body_sha {
        tags.push(vec!["payload".to_string(), sha.to_string()]);
    }
    let ev = vault
        .sign_nostr_event(now_unix, 27235, tags, String::new(), "t-nip98")
        .unwrap();
    serde_json::to_string(&ev).unwrap()
}

async fn put_handle_req(
    app: &axum::Router,
    vault: &SeparatedKeyVault,
    slot: &str,
    handle: &str,
    status: &str,
    nonce: &str,
    now_unix: i64,
) -> (StatusCode, Value) {
    let path = format!("/api/v1/handles/{slot}");
    let body = serde_json::json!({ "handle": handle, "status": status }).to_string();
    let sha = sha256_hex(body.as_bytes());
    let auth = sign_origin_nip98(
        vault,
        "https://kimbo.parity.example",
        "PUT",
        &path,
        Some(&sha),
        nonce,
        now_unix,
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(&path)
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-nostr-auth", auth)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let code = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (code, json)
}

async fn connect_authed_ws(
    ws_url: &str,
    canonical_wss: &str,
    vault: &SeparatedKeyVault,
    now_unix: i64,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let (mut ws, _) = connect_async(ws_url).await.unwrap();
    let auth_frame = ws.next().await.unwrap().unwrap().into_text().unwrap();
    let parsed: Vec<Value> = serde_json::from_str(&auth_frame).unwrap();
    assert_eq!(parsed[0], "AUTH");
    let challenge = parsed[1].as_str().unwrap();
    let auth_ev = vault
        .sign_nip42_auth_with_trace(canonical_wss, canonical_wss, challenge, now_unix, "t-auth")
        .unwrap();
    ws.send(WsMessage::Text(
        serde_json::json!(["AUTH", auth_ev]).to_string().into(),
    ))
    .await
    .unwrap();
    let ok_frame = ws.next().await.unwrap().unwrap().into_text().unwrap();
    let ok_parsed: Vec<Value> = serde_json::from_str(&ok_frame).unwrap();
    assert_eq!(ok_parsed[2], true, "NIP-42 AUTH failed: {ok_frame}");
    ws
}

fn resign_bundle(
    payload: SovereignExportPayload,
    owner: &SeparatedKeyVault,
) -> SovereignExportBundle {
    let bytes = serde_json::to_vec(&payload).unwrap();
    let manifest_sha256 = sha256_hex(&bytes);
    let manifest_event = owner
        .sign_nostr_event(
            payload.exported_at_unix,
            30078,
            vec![
                vec![
                    "d".to_string(),
                    format!("sovereign-export:{}", payload.community_slug),
                ],
                vec!["manifest_sha256".to_string(), manifest_sha256.clone()],
            ],
            "sovereign-exit-manifest-v1".to_string(),
            "t-resign",
        )
        .unwrap();
    SovereignExportBundle {
        payload,
        manifest_sha256,
        manifest_event,
    }
}

/// Verifies every `SEC-P5S2-SPEC-04` pre-transaction Sovereign Import validation gate on BOTH
/// SQLite WAL and live PostgreSQL 16+.
async fn assert_sec_p5s2_spec_04_bundle_rejections(
    target_pool: &RelayDbPool,
    base_bundle: &SovereignExportBundle,
    owner: &SeparatedKeyVault,
) {
    let owner_pk = owner.nostr_pubkey_hex64();
    let pk_a = "1".repeat(64);
    let pk_b = "2".repeat(64);
    let make_handle = |norm: &str, skel: &str, pk: &str, slot: &str, rename_cnt: i64, lnurl_pk: Option<String>| {
        ExportedCommunityHandleRecord {
            handle_normalized: norm.to_string(),
            handle_skeleton: skel.to_string(),
            confusable_skeleton: skel.to_string(),
            pubkey_hex64: pk.to_string(),
            profile_slot: slot.to_string(),
            status: "active".to_string(),
            lnurl_domain: "kimbo.parity.example".to_string(),
            lnurl_nostr_pubkey: lnurl_pk,
            reserved_until_unix: None,
            rename_count_30d: rename_cnt,
            last_renamed_at_unix: None,
            created_at_unix: 1_700_700_000,
            updated_at_unix: 1_700_700_000,
        }
    };

    // 1. Intra-bundle duplicate handle_normalized
    let mut p1 = base_bundle.payload.clone();
    p1.community_handles = vec![
        make_handle("alpha", "alpha", &pk_a, "personal", 0, None),
        make_handle("alpha", "alphab", &pk_b, "personal", 0, None),
    ];
    let b1 = resign_bundle(p1, owner);
    assert_eq!(
        import_community_bundle_into_fresh_db(target_pool, &b1, owner_pk, "t-s04-dup-norm")
            .await
            .unwrap_err()
            .code,
        ErrorCode::ExportBundleIntegrityFailed
    );

    // 2. Intra-bundle duplicate handle_skeleton
    let mut p2 = base_bundle.payload.clone();
    p2.community_handles = vec![
        make_handle("alpha_one", "alphaone", &pk_a, "personal", 0, None),
        make_handle("alpha-one", "alphaone", &pk_b, "personal", 0, None),
    ];
    let b2 = resign_bundle(p2, owner);
    assert_eq!(
        import_community_bundle_into_fresh_db(target_pool, &b2, owner_pk, "t-s04-dup-skel")
            .await
            .unwrap_err()
            .code,
        ErrorCode::ExportBundleIntegrityFailed
    );

    // 3. Intra-bundle duplicate (pubkey_hex64, profile_slot)
    let mut p3 = base_bundle.payload.clone();
    p3.community_handles = vec![
        make_handle("alpha", "alpha", &pk_a, "personal", 0, None),
        make_handle("beta", "beta", &pk_a, "personal", 0, None),
    ];
    let b3 = resign_bundle(p3, owner);
    assert_eq!(
        import_community_bundle_into_fresh_db(target_pool, &b3, owner_pk, "t-s04-dup-slot")
            .await
            .unwrap_err()
            .code,
        ErrorCode::ExportBundleIntegrityFailed
    );

    // 4. Negative rename_count_30d
    let mut p4 = base_bundle.payload.clone();
    p4.community_handles = vec![make_handle("alpha", "alpha", &pk_a, "personal", -1, None)];
    let b4 = resign_bundle(p4, owner);
    assert_eq!(
        import_community_bundle_into_fresh_db(target_pool, &b4, owner_pk, "t-s04-neg-ren")
            .await
            .unwrap_err()
            .code,
        ErrorCode::ExportBundleIntegrityFailed
    );

    // 5. rename_count_30d > i32::MAX overflow
    let mut p5 = base_bundle.payload.clone();
    p5.community_handles = vec![make_handle(
        "alpha",
        "alpha",
        &pk_a,
        "personal",
        i64::from(i32::MAX) + 1,
        None,
    )];
    let b5 = resign_bundle(p5, owner);
    assert_eq!(
        import_community_bundle_into_fresh_db(target_pool, &b5, owner_pk, "t-s04-ovf-ren")
            .await
            .unwrap_err()
            .code,
        ErrorCode::ExportBundleIntegrityFailed
    );

    // 6. Non-canonical Some(lnurl_nostr_pubkey)
    let mut p6 = base_bundle.payload.clone();
    p6.community_handles = vec![make_handle(
        "alpha",
        "alpha",
        &pk_a,
        "personal",
        0,
        Some("NOT-VALID-HEX64".to_string()),
    )];
    let b6 = resign_bundle(p6, owner);
    assert_eq!(
        import_community_bundle_into_fresh_db(target_pool, &b6, owner_pk, "t-s04-bad-lnurl-pk")
            .await
            .unwrap_err()
            .code,
        ErrorCode::ExportBundleIntegrityFailed
    );

    // 7. Intra-bundle duplicate receipt_event_id in zap_receipt_payments
    let mut p7 = base_bundle.payload.clone();
    let dup_receipt = "e".repeat(64);
    p7.zap_receipt_payments = vec![
        ExportedZapReceiptPaymentRecord {
            payment_hash: "a".repeat(64),
            receipt_event_id: dup_receipt.clone(),
            target_event_id: None,
            recipient_pubkey: pk_a.clone(),
            amount_msat: 21_000,
            created_at_unix: 1_700_700_000,
        },
        ExportedZapReceiptPaymentRecord {
            payment_hash: "b".repeat(64),
            receipt_event_id: dup_receipt,
            target_event_id: None,
            recipient_pubkey: pk_a.clone(),
            amount_msat: 21_000,
            created_at_unix: 1_700_700_001,
        },
    ];
    let b7 = resign_bundle(p7, owner);
    assert_eq!(
        import_community_bundle_into_fresh_db(target_pool, &b7, owner_pk, "t-s04-dup-receipt")
            .await
            .unwrap_err()
            .code,
        ErrorCode::ExportBundleIntegrityFailed
    );

    // 8. Intra-bundle duplicate payment_hash in zap_receipt_payments
    let mut p8 = base_bundle.payload.clone();
    let dup_hash = "c".repeat(64);
    p8.zap_receipt_payments = vec![
        ExportedZapReceiptPaymentRecord {
            payment_hash: dup_hash.clone(),
            receipt_event_id: "d".repeat(64),
            target_event_id: None,
            recipient_pubkey: pk_a.clone(),
            amount_msat: 21_000,
            created_at_unix: 1_700_700_000,
        },
        ExportedZapReceiptPaymentRecord {
            payment_hash: dup_hash,
            receipt_event_id: "f".repeat(64),
            target_event_id: None,
            recipient_pubkey: pk_a,
            amount_msat: 21_000,
            created_at_unix: 1_700_700_001,
        },
    ];
    let b8 = resign_bundle(p8, owner);
    assert_eq!(
        import_community_bundle_into_fresh_db(target_pool, &b8, owner_pk, "t-s04-dup-phash")
            .await
            .unwrap_err()
            .code,
        ErrorCode::ExportBundleIntegrityFailed
    );
}

/// Shared end-to-end Dual-Storage Parity Harness (`ARCH-P5S2-001` §5.4 Pillars 1 & 3).
/// Executes IDENTICAL wire, security, DB-constraint, Blossom, handles, zaps, POS, Tombstone,
/// and Sovereign Exit assertions against BOTH SQLite WAL and live PostgreSQL 16+!
async fn run_full_parity_suite(
    primary_pool: RelayDbPool,
    fresh_target_pool: RelayDbPool,
    expected_backend: &'static str,
) {
    assert_eq!(primary_pool.backend_name(), expected_backend);
    assert_eq!(fresh_target_pool.backend_name(), expected_backend);

    let clock = Arc::new(VirtualClock::new(1_700_750_000));
    let rng = Arc::new(SeededDeterministicRng::new(5201));

    let owner =
        SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let lnurl_signer =
        SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-lnurl").unwrap();
    let merchant =
        SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-merch").unwrap();
    let neighbor =
        SeparatedKeyVault::generate_new(rng.as_ref(), "444444", "t-neigh").unwrap();
    let steward =
        SeparatedKeyVault::generate_new(rng.as_ref(), "555555", "t-stew").unwrap();

    // -----------------------------------------------------------------
    // A. Direct Live DB-Level CHECK Constraint Enforcement Proofs
    // -----------------------------------------------------------------
    let bad_b2_res = primary_pool
        .execute(
            "INSERT INTO blossom_blobs \
             (sha256, storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, scan_status, created_at_unix, payload) \
             VALUES (?1, 'B-2', 'application/octet-stream', 4, ?2, ?3, 'CLEAN', ?4, ?5)",
            &[
                BindParam::Text(&"a".repeat(64)),
                BindParam::Text(neighbor.nostr_pubkey_hex64()),
                BindParam::Text(&"b".repeat(64)),
                BindParam::I64(clock.now_unix()),
                BindParam::Bytes(b"data"),
            ],
        )
        .await;
    assert!(
        bad_b2_res.is_err(),
        "[{expected_backend}] DB MUST reject Class B-2 row with non-null uploader_pubkey"
    );

    for bad_kind in [22242_i32, 27235_i32] {
        let bad_ev_res = primary_pool
            .execute(
                "INSERT INTO nostr_events \
                 (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
                 VALUES (?1, ?2, ?3, ?4, '[]', '', ?5, NULL, NULL)",
                &[
                    BindParam::Text(&"c".repeat(64)),
                    BindParam::Text(neighbor.nostr_pubkey_hex64()),
                    BindParam::I64(clock.now_unix()),
                    BindParam::I32(bad_kind),
                    BindParam::Text(&"d".repeat(128)),
                ],
            )
            .await;
        assert!(
            bad_ev_res.is_err(),
            "[{expected_backend}] DB MUST reject ephemeral auth kind {bad_kind}"
        );
    }

    let bad_zap_res = primary_pool
        .execute(
            "INSERT INTO zap_receipt_payments \
             (payment_hash, receipt_event_id, target_event_id, recipient_pubkey, amount_msat, created_at_unix) \
             VALUES (?1, ?2, NULL, ?3, 0, ?4)",
            &[
                BindParam::Text(&"e".repeat(64)),
                BindParam::Text(&"f".repeat(64)),
                BindParam::Text(neighbor.nostr_pubkey_hex64()),
                BindParam::I64(clock.now_unix()),
            ],
        )
        .await;
    assert!(
        bad_zap_res.is_err(),
        "[{expected_backend}] DB MUST reject zap_receipt_payments with amount_msat == 0"
    );

    // -----------------------------------------------------------------
    // B. Boot RelayAppState, Admit Members, Verify /readyz & /metrics
    // -----------------------------------------------------------------
    let cfg = make_parity_config(owner.nostr_pubkey_hex64(), lnurl_signer.nostr_pubkey_hex64());
    let canonical_wss = cfg.boot.canonical_wss_url.clone();
    let state = RelayAppState::try_new(
        primary_pool.clone(),
        cfg.clone(),
        clock.clone(),
        rng.clone(),
        "t-parity-boot",
    )
    .await
    .unwrap();

    state
        .upsert_member_full(
            merchant.nostr_pubkey_hex64(),
            &[CommunityRole::VerifiedMerchant],
            &[],
            Some("https://kimbo.parity.example/.well-known/lnurlp/mamashop"),
            None,
            false,
            "t-admit-m",
        )
        .await
        .unwrap();
    state
        .upsert_member(
            neighbor.nostr_pubkey_hex64(),
            &[CommunityRole::Neighbor],
            &[],
            false,
            "t-admit-n",
        )
        .await
        .unwrap();
    state
        .upsert_member(
            steward.nostr_pubkey_hex64(),
            &[CommunityRole::BoardAdmin, CommunityRole::Educator],
            &[],
            false,
            "t-admit-s",
        )
        .await
        .unwrap();

    let app = build_router(state.clone());
    let metrics_app = build_metrics_router(state.clone());

    let ready_resp = app
        .clone()
        .oneshot(Request::builder().uri("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ready_resp.status(), StatusCode::OK);
    let ready_json: Value = serde_json::from_slice(
        &ready_resp.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert_eq!(ready_json["status"], "ready");
    assert_eq!(ready_json["db_backend"], expected_backend);

    let metrics_resp = metrics_app
        .oneshot(Request::builder().uri("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let metrics_text = String::from_utf8(
        metrics_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    let expected_metric_line = format!("pca_build_info{{db_backend=\"{expected_backend}\"}} 1");
    assert!(
        metrics_text.contains(&expected_metric_line),
        "[{expected_backend}] missing `{expected_metric_line}` in /metrics"
    );

    // -----------------------------------------------------------------
    // C. Live WS NIP-42, NIP-29 ACL, Live CLOSED Revocation, NIP-04/NIP-40/NIP-70,
    //    NIP-99 kind:30402, kind:0, Dynamic QueryBuilder REQ Filters, & NIP-57 kind:9735
    // -----------------------------------------------------------------
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ws_url = format!("ws://{addr}/ws");
    let ws_router = app.clone();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, ws_router).await;
    });

    // Unauthenticated REQ MUST be rejected fail-closed (`CLOSED auth-required`)
    {
        let (mut unauth_ws, _) = connect_async(&ws_url).await.unwrap();
        let _auth_challenge = unauth_ws.next().await.unwrap().unwrap();
        unauth_ws
            .send(WsMessage::Text(
                serde_json::json!(["REQ", "s-unauth", {}]).to_string().into(),
            ))
            .await
            .unwrap();
        let resp: Vec<Value> = serde_json::from_str(
            &unauth_ws.next().await.unwrap().unwrap().into_text().unwrap(),
        )
        .unwrap();
        assert_eq!(resp[0], "CLOSED");
        assert!(resp[2]
            .as_str()
            .unwrap()
            .contains(ErrorCode::RelayAuthChallengeFailed.as_str()));
    }

    let mut ws_neighbor = connect_authed_ws(&ws_url, &canonical_wss, &neighbor, clock.now_unix()).await;
    let mut ws_merchant = connect_authed_ws(&ws_url, &canonical_wss, &merchant, clock.now_unix()).await;
    let mut ws_steward = connect_authed_ws(&ws_url, &canonical_wss, &steward, clock.now_unix()).await;
    let mut ws_owner = connect_authed_ws(&ws_url, &canonical_wss, &owner, clock.now_unix()).await;
    let mut ws_pub = connect_authed_ws(&ws_url, &canonical_wss, &lnurl_signer, clock.now_unix()).await;

    // NIP-04 (kind:4) ban
    let nip04_ev = neighbor
        .sign_nostr_event(
            clock.now_unix(),
            4,
            vec![
                vec!["-".to_string()],
                vec!["p".to_string(), merchant.nostr_pubkey_hex64().to_string()],
            ],
            "legacy dm".to_string(),
            "t-nip04",
        )
        .unwrap();
    ws_neighbor
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", nip04_ev]).to_string().into(),
        ))
        .await
        .unwrap();
    let r04: Value =
        serde_json::from_str(&ws_neighbor.next().await.unwrap().unwrap().into_text().unwrap())
            .unwrap();
    assert_eq!(r04[2], false);

    // NIP-29 h+d-tag ACL: neighbor denied #board-private
    ws_neighbor
        .send(WsMessage::Text(
            serde_json::json!(["REQ", "s-priv", { "#d": ["board-private"] }])
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let r_priv: Value =
        serde_json::from_str(&ws_neighbor.next().await.unwrap().unwrap().into_text().unwrap())
            .unwrap();
    assert_eq!(r_priv[0], "CLOSED");
    assert!(r_priv[2]
        .as_str()
        .unwrap()
        .contains(ErrorCode::RelayChannelAclDenied.as_str()));

    // Steward subscribes to #board-private, then live revocation emits CLOSED BEFORE subsequent EVENT (`NEG-13`)
    ws_steward
        .send(WsMessage::Text(
            serde_json::json!(["REQ", "s-board", { "#h": ["board-private"] }])
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let eose_board: Value =
        serde_json::from_str(&ws_steward.next().await.unwrap().unwrap().into_text().unwrap())
            .unwrap();
    assert_eq!(eose_board[0], "EOSE");

    let closed_cnt = state
        .revoke_member_access_live(
            steward.nostr_pubkey_hex64(),
            &[CommunityRole::Neighbor],
            &[],
            false,
            Some("board-private"),
            "t-rev-stew",
        )
        .await
        .unwrap();
    assert_eq!(closed_cnt, 1);

    let board_post = owner
        .sign_nostr_event(
            clock.now_unix(),
            1,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "board-private".to_string()],
            ],
            "Post-revocation board message".to_string(),
            "t-bpost",
        )
        .unwrap();
    ws_owner
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", board_post]).to_string().into(),
        ))
        .await
        .unwrap();
    let ok_board: Value =
        serde_json::from_str(&ws_owner.next().await.unwrap().unwrap().into_text().unwrap())
            .unwrap();
    assert_eq!(ok_board[2], true);

    let rev_frame: Value =
        serde_json::from_str(&ws_steward.next().await.unwrap().unwrap().into_text().unwrap())
            .unwrap();
    assert_eq!(rev_frame[0], "CLOSED");
    assert_eq!(rev_frame[1], "s-board");

    // Re-admit steward as Educator for Blossom Class A upload below
    state
        .upsert_member(
            steward.nostr_pubkey_hex64(),
            &[CommunityRole::BoardAdmin, CommunityRole::Educator],
            &[],
            false,
            "t-readmit-s",
        )
        .await
        .unwrap();

    // Publish general note (with NIP-70 `-` tag) + replaceable NIP-99 kind:30402 discount listing
    let general_note = neighbor
        .sign_nostr_event(
            clock.now_unix(),
            1,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "general".to_string()],
            ],
            "Fresh tomatoes at Kimbo market".to_string(),
            "t-gen-note",
        )
        .unwrap();
    ws_neighbor
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", general_note]).to_string().into(),
        ))
        .await
        .unwrap();
    let ok_gen: Value =
        serde_json::from_str(&ws_neighbor.next().await.unwrap().unwrap().into_text().unwrap())
            .unwrap();
    assert_eq!(ok_gen[2], true);

    // NIP-99 Decision A1 anti-swap + valid replaceable kind:30402 listing
    let bad_swap_30402 = merchant
        .sign_nostr_event(
            clock.now_unix(),
            30402,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "deal-1".to_string()],
                vec!["h".to_string(), "discounts".to_string()],
                vec![
                    "listing_type".to_string(),
                    "verified_merchant_discount".to_string(),
                ],
                vec!["title".to_string(), "10% off bananas".to_string()],
                vec!["price".to_string(), "1000".to_string(), "SATS".to_string()],
                vec![
                    "expiration".to_string(),
                    (clock.now_unix() + 3600).to_string(),
                ],
                vec![
                    "payout_target".to_string(),
                    "https://attacker.example/.well-known/lnurlp/steal".to_string(),
                ],
            ],
            "Hijacked discount".to_string(),
            "t-swap",
        )
        .unwrap();
    ws_merchant
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", bad_swap_30402])
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let ok_swap: Value =
        serde_json::from_str(&ws_merchant.next().await.unwrap().unwrap().into_text().unwrap())
            .unwrap();
    assert_eq!(ok_swap[2], false);

    let good_30402 = merchant
        .sign_nostr_event(
            clock.now_unix(),
            30402,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "deal-1".to_string()],
                vec!["h".to_string(), "discounts".to_string()],
                vec![
                    "listing_type".to_string(),
                    "verified_merchant_discount".to_string(),
                ],
                vec!["title".to_string(), "10% off bananas".to_string()],
                vec!["price".to_string(), "1000".to_string(), "SATS".to_string()],
                vec![
                    "expiration".to_string(),
                    (clock.now_unix() + 3600).to_string(),
                ],
                vec![
                    "payout_target".to_string(),
                    "https://kimbo.parity.example/.well-known/lnurlp/mamashop".to_string(),
                ],
            ],
            "Fresh bananas discount".to_string(),
            "t-good-30402",
        )
        .unwrap();
    ws_merchant
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", good_30402]).to_string().into(),
        ))
        .await
        .unwrap();
    let ok_30402: Value =
        serde_json::from_str(&ws_merchant.next().await.unwrap().unwrap().into_text().unwrap())
            .unwrap();
    assert_eq!(ok_30402[2], true, "kind:30402 rejected: {ok_30402:?}");

    // Exercise ALL dynamic QueryBuilder REQ pushdown clauses (`kinds`, `authors`, `ids`, `since`, `until`, `limit`)!
    ws_neighbor
        .send(WsMessage::Text(
            serde_json::json!([
                "REQ",
                "s-qb-all",
                {
                    "kinds": [1, 30402],
                    "authors": [neighbor.nostr_pubkey_hex64(), merchant.nostr_pubkey_hex64()],
                    "ids": [general_note.id, good_30402.id],
                    "since": clock.now_unix() - 10,
                    "until": clock.now_unix() + 10,
                    "limit": 10
                }
            ])
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let mut qb_ids = Vec::new();
    loop {
        let f: Value = serde_json::from_str(
            &ws_neighbor.next().await.unwrap().unwrap().into_text().unwrap(),
        )
        .unwrap();
        if f[0] == "EOSE" {
            break;
        }
        assert_eq!(f[0], "EVENT");
        qb_ids.push(f[2]["id"].as_str().unwrap().to_string());
    }
    assert!(qb_ids.contains(&general_note.id));
    assert!(qb_ids.contains(&good_30402.id));

    // -----------------------------------------------------------------
    // D. Mode A Handles, Reserved Anti-Downgrade, rename_count_30d (`INT4`),
    //    Cooldown Upsert, /.well-known/{nostr.json,lnurlp}, kind:0, & kind:9735 Zaps
    // -----------------------------------------------------------------
    let (res_code, _) = put_handle_req(
        &app,
        &merchant,
        "shop",
        "mamashop",
        "reserved_pending_backup",
        "h-n1",
        clock.now_unix(),
    )
    .await;
    assert_eq!(res_code, StatusCode::OK);

    // Reserved handle MUST be hidden (404 on lnurlp, empty names on nostr.json)
    let lnurl_404 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/lnurlp/mamashop")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lnurl_404.status(), StatusCode::NOT_FOUND);

    // kind:0 with reserved lud16 rejected (`WALLET_BACKUP_REQUIRED` — exercises SELECT 1 i32!)
    let reserved_k0 = merchant
        .sign_nostr_event(
            clock.now_unix(),
            0,
            vec![vec!["-".to_string()]],
            serde_json::json!({
                "name": "mamashop",
                "display_name": "Mama Shop",
                "lud16": "mamashop@kimbo.parity.example"
            })
            .to_string(),
            "t-k0-res",
        )
        .unwrap();
    ws_merchant
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", reserved_k0]).to_string().into(),
        ))
        .await
        .unwrap();
    let r_k0_res: Value =
        serde_json::from_str(&ws_merchant.next().await.unwrap().unwrap().into_text().unwrap())
            .unwrap();
    assert_eq!(r_k0_res[2], false);
    assert!(r_k0_res[3]
        .as_str()
        .unwrap()
        .contains(ErrorCode::WalletBackupRequired.as_str()));

    // Activate shop handle -> resolves on both /.well-known/lnurlp & /.well-known/nostr.json!
    let (act_code, act_body) = put_handle_req(
        &app,
        &merchant,
        "shop",
        "mamashop",
        "active",
        "h-n2",
        clock.now_unix(),
    )
    .await;
    assert_eq!(act_code, StatusCode::OK);
    assert_eq!(act_body["lud16"], "mamashop@kimbo.parity.example");

    let lnurl_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/lnurlp/mamashop")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lnurl_ok.status(), StatusCode::OK);
    let lnurl_json: Value =
        serde_json::from_slice(&lnurl_ok.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(lnurl_json["allowsNostr"], true);
    assert_eq!(lnurl_json["nostrPubkey"], lnurl_signer.nostr_pubkey_hex64());

    let nip05_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/nostr.json?name=mamashop")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(nip05_ok.status(), StatusCode::OK);
    let nip05_json: Value =
        serde_json::from_slice(&nip05_ok.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(nip05_json["names"]["mamashop"], merchant.nostr_pubkey_hex64());

    // Active -> reserved downgrade rejected
    let (down_code, _) = put_handle_req(
        &app,
        &merchant,
        "shop",
        "mamashop",
        "reserved_pending_backup",
        "h-n3",
        clock.now_unix(),
    )
    .await;
    assert_eq!(down_code, StatusCode::CONFLICT);

    // Rename twice (`rename_count_30d`: 0 -> 1 -> 2 + privileged cooldown upsert), 3rd rejected (429)!
    let (ren1, _) = put_handle_req(
        &app,
        &merchant,
        "shop",
        "mamashop_two",
        "active",
        "h-n4",
        clock.now_unix(),
    )
    .await;
    assert_eq!(ren1, StatusCode::OK);
    let (ren2, _) = put_handle_req(
        &app,
        &merchant,
        "shop",
        "mamashop_three",
        "active",
        "h-n5",
        clock.now_unix(),
    )
    .await;
    assert_eq!(ren2, StatusCode::OK);
    let (ren3, _) = put_handle_req(
        &app,
        &merchant,
        "shop",
        "mamashop_four",
        "active",
        "h-n6",
        clock.now_unix(),
    )
    .await;
    assert_eq!(ren3, StatusCode::TOO_MANY_REQUESTS);

    // Active kind:0 succeeds and updates pinned_payout_target!
    let active_k0 = merchant
        .sign_nostr_event(
            clock.now_unix() + 1,
            0,
            vec![vec!["-".to_string()]],
            serde_json::json!({
                "name": "mamashop_three",
                "display_name": "Mama Shop",
                "lud16": "mamashop_three@kimbo.parity.example"
            })
            .to_string(),
            "t-k0-ok",
        )
        .unwrap();
    ws_merchant
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", active_k0]).to_string().into(),
        ))
        .await
        .unwrap();
    let r_k0_ok: Value =
        serde_json::from_str(&ws_merchant.next().await.unwrap().unwrap().into_text().unwrap())
            .unwrap();
    assert_eq!(r_k0_ok[2], true);

    // Mode A NIP-57 kind:9735 Zap Receipt + payment_hash anti-inflation dedup
    let zap_9734 = owner
        .sign_nostr_event(
            clock.now_unix(),
            9734,
            vec![
                vec!["-".to_string()],
                vec!["relays".to_string(), canonical_wss.clone()],
                vec!["p".to_string(), neighbor.nostr_pubkey_hex64().to_string()],
                vec!["e".to_string(), general_note.id.clone()],
                vec!["amount".to_string(), "21000".to_string()],
            ],
            "Great tomatoes!".to_string(),
            "t-z9734",
        )
        .unwrap();
    let desc_raw = serde_json::to_string(&zap_9734).unwrap();
    let desc_hash: [u8; 32] = Sha256::digest(desc_raw.as_bytes()).into();
    let preimage = [0x77u8; 32];
    let payment_hash: [u8; 32] = Sha256::digest(preimage).into();
    let bolt11 = encode_deterministic_bolt11_for_nip57(
        Some(21_000),
        clock.now_unix() as u64,
        3600,
        &payment_hash,
        &desc_hash,
        &[0x44u8; 65],
    );
    let real_9735 = lnurl_signer
        .sign_nostr_event(
            clock.now_unix(),
            9735,
            vec![
                vec!["p".to_string(), neighbor.nostr_pubkey_hex64().to_string()],
                vec!["e".to_string(), general_note.id.clone()],
                vec!["P".to_string(), owner.nostr_pubkey_hex64().to_string()],
                vec!["bolt11".to_string(), bolt11.clone()],
                vec!["description".to_string(), desc_raw.clone()],
                vec!["preimage".to_string(), hex::encode(preimage)],
            ],
            String::new(),
            "t-9735-ok",
        )
        .unwrap();
    ws_pub
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", real_9735]).to_string().into(),
        ))
        .await
        .unwrap();
    let r_zap_ok: Value =
        serde_json::from_str(&ws_pub.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(r_zap_ok[2], true, "kind:9735 rejected: {r_zap_ok:?}");

    // Duplicate event with SAME payment_hash -> REJECTED (anti-inflation!)
    let dup_9735 = lnurl_signer
        .sign_nostr_event(
            clock.now_unix() + 2,
            9735,
            vec![
                vec!["p".to_string(), neighbor.nostr_pubkey_hex64().to_string()],
                vec!["e".to_string(), general_note.id.clone()],
                vec!["P".to_string(), owner.nostr_pubkey_hex64().to_string()],
                vec!["bolt11".to_string(), bolt11],
                vec!["description".to_string(), desc_raw],
                vec!["preimage".to_string(), hex::encode(preimage)],
            ],
            String::new(),
            "t-9735-dup",
        )
        .unwrap();
    ws_pub
        .send(WsMessage::Text(
            serde_json::json!(["EVENT", dup_9735]).to_string().into(),
        ))
        .await
        .unwrap();
    let r_zap_dup: Value =
        serde_json::from_str(&ws_pub.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(r_zap_dup[2], false);
    assert!(r_zap_dup[3]
        .as_str()
        .unwrap()
        .contains(ErrorCode::WalletZapReceiptInvalid.as_str()));

    // -----------------------------------------------------------------
    // E. 2nd-Screen POS Display Session Lifecycle
    // -----------------------------------------------------------------
    let pos_create_body = serde_json::json!({
        "amount_sats": 500,
        "invoice": "spark1qpzry9x8gf2tvdw0s3jn54khce6mua7l",
        "ttl_seconds": 120,
        "shop_name": "Mama Shop"
    })
    .to_string();
    let pos_create_auth = sign_origin_nip98(
        &merchant,
        "https://kimbo.parity.example",
        "POST",
        "/api/v1/pos-display/sessions",
        Some(&sha256_hex(pos_create_body.as_bytes())),
        "pos-c1",
        clock.now_unix(),
    );
    let pos_create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/pos-display/sessions")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-nostr-auth", pos_create_auth)
                .body(Body::from(pos_create_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pos_create_resp.status(), StatusCode::CREATED);
    let pos_json: Value = serde_json::from_slice(
        &pos_create_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    let pos_token = pos_json["token"].as_str().unwrap().to_string();

    let pos_get = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/pos-display/sessions/{pos_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pos_get.status(), StatusCode::OK);

    let settle_path = format!("/api/v1/pos-display/sessions/{pos_token}/settle");
    let settle_auth = sign_origin_nip98(
        &merchant,
        "https://kimbo.parity.example",
        "POST",
        &settle_path,
        Some(&sha256_hex(b"")),
        "pos-s1",
        clock.now_unix(),
    );
    let settle_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(&settle_path)
                .header("x-nostr-auth", settle_auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(settle_resp.status(), StatusCode::OK);

    // -----------------------------------------------------------------
    // F. Embedded Blossom Class A / B-1 / B-2 (`409`), PDF Quarantine + Promotion,
    //    Capability DELETE, Denylist Purge, 90d GC, Tombstone Non-Resurrection (`NEG-11`)
    // -----------------------------------------------------------------
    let jpeg_a = build_valid_test_jpeg(0x11);
    let sha_a = sha256_hex(&jpeg_a);
    let up_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "image/jpeg")
                .header("x-blossom-class", "A")
                .header(
                    "x-nostr-auth",
                    sign_origin_nip98(
                        &steward,
                        "https://media.kimbo.parity.example",
                        "PUT",
                        "/blossom/upload",
                        Some(&sha_a),
                        "bl-a1",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(jpeg_a.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_a.status(), StatusCode::CREATED);

    // Same-class duplicate SHA -> idempotent `200 OK` (C3 #1) while cross-class re-tag remains `409 Conflict`!
    let up_a_dup = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "image/jpeg")
                .header("x-blossom-class", "A")
                .header(
                    "x-nostr-auth",
                    sign_origin_nip98(
                        &steward,
                        "https://media.kimbo.parity.example",
                        "PUT",
                        "/blossom/upload",
                        Some(&sha_a),
                        "bl-a2",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(jpeg_a.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_a_dup.status(), StatusCode::OK);
    let up_a_dup_meta: BlossomUploadResponse =
        serde_json::from_slice(&up_a_dup.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(up_a_dup_meta.sha256, sha_a);
    assert_eq!(up_a_dup_meta.storage_class, MediaClass::ClassA);
    assert_eq!(up_a_dup_meta.scan_status, "CLEAN");

    // Cross-class collision (`A` -> `B-1` by steward) MUST still fail closed with `409 Conflict`!
    let up_a_retag = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "image/jpeg")
                .header("x-blossom-class", "B-1")
                .header(
                    "x-nostr-auth",
                    sign_origin_nip98(
                        &steward,
                        "https://media.kimbo.parity.example",
                        "PUT",
                        "/blossom/upload",
                        Some(&sha_a),
                        "bl-a3-retag",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(jpeg_a))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_a_retag.status(), StatusCode::CONFLICT);

    // Class B-1 upload + denylist_and_purge_blob
    let jpeg_b1 = build_valid_test_jpeg(0x22);
    let sha_b1 = sha256_hex(&jpeg_b1);
    let up_b1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "image/jpeg")
                .header("x-blossom-class", "B-1")
                .header(
                    "x-nostr-auth",
                    sign_origin_nip98(
                        &neighbor,
                        "https://media.kimbo.parity.example",
                        "PUT",
                        "/blossom/upload",
                        Some(&sha_b1),
                        "bl-b1",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(jpeg_b1))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_b1.status(), StatusCode::CREATED);

    // Class B-2 ciphertext upload (`uploader_pubkey == None`) + capability DELETE
    let b2_cipher = vec![0x5Au8; 64];
    let sha_b2 = sha256_hex(&b2_cipher);
    let raw_tok = [0x33u8; 32];
    let tok_hash = compute_delete_token_hash(&raw_tok);
    let up_b2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header("x-blossom-class", "B-2")
                .header("x-delete-token-hash", &tok_hash)
                .header(
                    "x-nostr-auth",
                    sign_origin_nip98(
                        &neighbor,
                        "https://media.kimbo.parity.example",
                        "PUT",
                        "/blossom/upload",
                        Some(&sha_b2),
                        "bl-b2",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(b2_cipher.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_b2.status(), StatusCode::CREATED);
    let b2_meta: BlossomUploadResponse = serde_json::from_slice(
        &up_b2.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert_eq!(b2_meta.storage_class, MediaClass::ClassB2);
    assert_eq!(b2_meta.uploader_pubkey, None);

    // Raw PDF upload -> QUARANTINED, then promote_sanitized_pdf_to_clean -> CLEAN!
    let raw_pdf = b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF".to_vec();
    let sha_pdf = sha256_hex(&raw_pdf);
    let up_pdf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "application/pdf")
                .header("x-blossom-class", "A")
                .header("x-blossom-surface", "classroom")
                .header(
                    "x-nostr-auth",
                    sign_origin_nip98(
                        &steward,
                        "https://media.kimbo.parity.example",
                        "PUT",
                        "/blossom/upload",
                        Some(&sha_pdf),
                        "bl-pdf",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(raw_pdf))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_pdf.status(), StatusCode::CREATED);
    let clean_pdf = b"%PDF-1.4\n%flattened-raster\n1 0 obj << /Type /Page >> endobj\n%%EOF";
    let promoted_sha = state
        .promote_sanitized_pdf_to_clean(&sha_pdf, clean_pdf, "t-pdf-prom")
        .await
        .unwrap();
    assert_eq!(promoted_sha, sha256_hex(clean_pdf));

    // Seed valid hash-chained audit entry
    let audit0 = AuditLogEntry::create(
        0,
        "GENESIS",
        owner.nostr_pubkey_hex64(),
        "ADMIT_MEMBER",
        neighbor.nostr_pubkey_hex64(),
        "INVITE_QR",
        clock.now_unix(),
    );
    primary_pool
        .execute(
            "INSERT INTO moderation_audit_log \
             (seq, prev_hash, steward_pubkey, action, target_ref, reason_code, timestamp_unix, entry_hash) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            &[
                BindParam::I64(audit0.seq as i64),
                BindParam::Text(&audit0.prev_hash),
                BindParam::Text(&audit0.steward_pubkey),
                BindParam::Text(&audit0.action),
                BindParam::Text(&audit0.target_ref),
                BindParam::Text(&audit0.reason_code),
                BindParam::I64(audit0.timestamp_unix),
                BindParam::Text(&audit0.entry_hash),
            ],
        )
        .await
        .unwrap();

    // Capture STALE pre-purge Sovereign Export bundle containing `general_note` + `b2_meta`!
    let stale_bundle = export_community_bundle(
        &primary_pool,
        &cfg.community_slug,
        &cfg.boot.canonical_wss_url,
        &owner,
        clock.now_unix() + 5,
        "t-stale-exp",
    )
    .await
    .unwrap();
    assert!(stale_bundle.payload.events.iter().any(|e| e.id == general_note.id));
    assert!(stale_bundle.payload.blossom_index.iter().any(|b| b.sha256 == sha_b2));

    // Delete Class B-2 blob via zero-correlation capability token -> 200 OK + tombstoned!
    let del_b2_path = format!("/blossom/{sha_b2}");
    let del_b2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(&del_b2_path)
                .header("x-delete-token", hex::encode(raw_tok))
                .header(
                    "x-nostr-auth",
                    sign_origin_nip98(
                        &merchant,
                        "https://media.kimbo.parity.example",
                        "DELETE",
                        &del_b2_path,
                        None,
                        "bl-del-b2",
                        clock.now_unix(),
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_b2.status(), StatusCode::OK);
    assert!(is_tombstoned(&primary_pool, TombstoneArtifactType::Blob, &sha_b2, "t-chk-tb")
        .await
        .unwrap());

    // Re-uploading tombstoned Class B-2 blob MUST fail closed (403)!
    let reup_b2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header("x-blossom-class", "B-2")
                .header("x-delete-token-hash", &tok_hash)
                .header(
                    "x-nostr-auth",
                    sign_origin_nip98(
                        &neighbor,
                        "https://media.kimbo.parity.example",
                        "PUT",
                        "/blossom/upload",
                        Some(&sha_b2),
                        "bl-reup-b2",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(b2_cipher))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reup_b2.status(), StatusCode::FORBIDDEN);

    // Denylist & purge Class B-1 -> 410 GONE on authenticated GET!
    state
        .denylist_and_purge_blob(&sha_b1, "INT06_EMERGENCY_PURGE", "t-deny-b1")
        .await
        .unwrap();
    let get_b1_path = format!("/blossom/{sha_b1}");
    let get_b1_gone = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&get_b1_path)
                .header(
                    "x-nostr-auth",
                    sign_origin_nip98(
                        &neighbor,
                        "https://media.kimbo.parity.example",
                        "GET",
                        &get_b1_path,
                        None,
                        "bl-get-b1",
                        clock.now_unix(),
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_b1_gone.status(), StatusCode::GONE);

    // 90d Class B-2 Hard-TTL GC test
    let gc_cipher = vec![0x99u8; 48];
    let sha_gc = sha256_hex(&gc_cipher);
    let gc_tok_hash = compute_delete_token_hash(&[0x44u8; 32]);
    let up_gc = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header("x-blossom-class", "B-2")
                .header("x-delete-token-hash", &gc_tok_hash)
                .header(
                    "x-nostr-auth",
                    sign_origin_nip98(
                        &neighbor,
                        "https://media.kimbo.parity.example",
                        "PUT",
                        "/blossom/upload",
                        Some(&sha_gc),
                        "bl-gc",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(gc_cipher))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_gc.status(), StatusCode::CREATED);
    clock.advance_seconds(HOMEWORK_CLASS_B2_HARD_TTL_SECONDS as i64 + 1);
    let purged_gc = state.run_class_b2_hard_ttl_gc("t-gc").await.unwrap();
    assert_eq!(purged_gc, 1);
    assert!(is_tombstoned(&primary_pool, TombstoneArtifactType::Blob, &sha_gc, "t-gc-tb")
        .await
        .unwrap());

    // Tombstone Non-Resurrection Drill (`NEG-11`) on `fresh_target_pool`:
    // Seed Tombstone Ledger for `general_note` + `sha_b2`, import STALE pre-purge bundle -> 0 resurrections!
    record_tombstone(
        &fresh_target_pool,
        TombstoneArtifactType::Event,
        &general_note.id,
        clock.now_unix(),
        "MOD_PURGE",
        "t-tb-ev",
    )
    .await
    .unwrap();
    record_tombstone(
        &fresh_target_pool,
        TombstoneArtifactType::Blob,
        &sha_b2,
        clock.now_unix(),
        "BLOSSOM_DELETE",
        "t-tb-bl",
    )
    .await
    .unwrap();

    // Verify all 8 `SEC-P5S2-SPEC-04` intra-bundle collision & range rejections BEFORE clean import!
    assert_sec_p5s2_spec_04_bundle_rejections(&fresh_target_pool, &stale_bundle, &owner).await;

    let import_summary = import_community_bundle_into_fresh_db(
        &fresh_target_pool,
        &stale_bundle,
        owner.nostr_pubkey_hex64(),
        "t-imp-stale",
    )
    .await
    .unwrap();
    assert_eq!(import_summary.skipped_tombstoned_events, 1);
    assert_eq!(import_summary.skipped_tombstoned_blobs, 1);

    let res_ev = fresh_target_pool
        .fetch_scalar_i64(
            "SELECT COUNT(*) FROM nostr_events WHERE id = ?1",
            &[BindParam::Text(&general_note.id)],
        )
        .await
        .unwrap();
    let res_bl = fresh_target_pool
        .fetch_scalar_i64(
            "SELECT COUNT(*) FROM blossom_blobs WHERE sha256 = ?1",
            &[BindParam::Text(&sha_b2)],
        )
        .await
        .unwrap();
    assert_eq!(res_ev, 0, "[{expected_backend}] Tombstoned event resurrected!");
    assert_eq!(res_bl, 0, "[{expected_backend}] Tombstoned blob resurrected!");

    // -----------------------------------------------------------------
    // G. Slice M2.2b Dual-Storage Admission Invite Parity (`QA-M22B-04`):
    //    Issue -> Redeem -> Revoke -> Duplicate DELETE 404 -> Audit Chain & Export Parity
    // -----------------------------------------------------------------
    let admitted_new =
        SeparatedKeyVault::generate_new(rng.as_ref(), "666666", "t-adm-new").unwrap();
    let issue_body_1 = serde_json::json!({
        "target_role": "program_member",
        "max_uses": 1,
        "ttl_seconds": 3600
    })
    .to_string();
    let issue_resp_1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admission/invites")
                .header(header::CONTENT_TYPE, "application/json")
                .header(
                    "x-nostr-auth",
                    sign_origin_nip98(
                        &steward,
                        "https://kimbo.parity.example",
                        "POST",
                        "/api/v1/admission/invites",
                        Some(&sha256_hex(issue_body_1.as_bytes())),
                        "adm-issue-1",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(issue_body_1))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(issue_resp_1.status(), StatusCode::CREATED);
    assert_eq!(
        issue_resp_1
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let issue_json_1: Value = serde_json::from_slice(
        &issue_resp_1.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    let minted_code_1 = issue_json_1["invite_code"].as_str().unwrap().to_string();
    assert!(minted_code_1.starts_with("inv_"));

    let redeem_body = serde_json::json!({ "invite_code": minted_code_1 }).to_string();
    let redeem_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admission/redeem")
                .header(header::CONTENT_TYPE, "application/json")
                .header(
                    "x-nostr-auth",
                    sign_origin_nip98(
                        &admitted_new,
                        "https://kimbo.parity.example",
                        "POST",
                        "/api/v1/admission/redeem",
                        Some(&sha256_hex(redeem_body.as_bytes())),
                        "adm-redeem-1",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(redeem_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(redeem_resp.status(), StatusCode::OK);
    let redeem_json: Value = serde_json::from_slice(
        &redeem_resp.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert_eq!(redeem_json["admitted"], true);
    assert_eq!(redeem_json["role"], "program_member");

    // Issue second invite and revoke it; duplicate DELETE MUST return 404
    let issue_body_2 = serde_json::json!({
        "target_role": "neighbor",
        "max_uses": 2,
        "ttl_seconds": 3600
    })
    .to_string();
    let issue_resp_2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admission/invites")
                .header(header::CONTENT_TYPE, "application/json")
                .header(
                    "x-nostr-auth",
                    sign_origin_nip98(
                        &steward,
                        "https://kimbo.parity.example",
                        "POST",
                        "/api/v1/admission/invites",
                        Some(&sha256_hex(issue_body_2.as_bytes())),
                        "adm-issue-2",
                        clock.now_unix(),
                    ),
                )
                .body(Body::from(issue_body_2))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(issue_resp_2.status(), StatusCode::CREATED);
    let issue_json_2: Value = serde_json::from_slice(
        &issue_resp_2.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    let minted_code_2 = issue_json_2["invite_code"].as_str().unwrap().to_string();
    let minted_sha_2 = issue_json_2["code_sha256"].as_str().unwrap().to_string();

    let revoke_path = format!("/api/v1/admission/invites/{minted_sha_2}");
    let revoke_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(&revoke_path)
                .header(
                    "x-nostr-auth",
                    sign_origin_nip98(
                        &steward,
                        "https://kimbo.parity.example",
                        "DELETE",
                        &revoke_path,
                        None,
                        "adm-revoke-1",
                        clock.now_unix(),
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke_resp.status(), StatusCode::OK);

    let revoke_dup_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(&revoke_path)
                .header(
                    "x-nostr-auth",
                    sign_origin_nip98(
                        &steward,
                        "https://kimbo.parity.example",
                        "DELETE",
                        &revoke_path,
                        None,
                        "adm-revoke-2",
                        clock.now_unix(),
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke_dup_resp.status(), StatusCode::NOT_FOUND);

    // Export post-admission bundle: admitted member & verified audit chain present, ZERO plaintext invite codes!
    let post_adm_bundle = export_community_bundle(
        &primary_pool,
        &cfg.community_slug,
        &cfg.boot.canonical_wss_url,
        &owner,
        clock.now_unix() + 20,
        "t-adm-exp",
    )
    .await
    .unwrap();
    verify_audit_chain(&post_adm_bundle.payload.audit_log_chain, "t-adm-chain")
        .expect("post-admission moderation_audit_log chain must verify");
    assert!(
        post_adm_bundle
            .payload
            .governance_state
            .iter()
            .any(|m| m.pubkey_hex64 == admitted_new.nostr_pubkey_hex64()
                && m.roles.contains(&CommunityRole::ProgramMember)),
        "[{expected_backend}] admitted member must appear in sovereign export"
    );
    assert!(post_adm_bundle
        .payload
        .audit_log_chain
        .iter()
        .any(|e| e.action == "INVITE_ISSUED"));
    assert!(post_adm_bundle
        .payload
        .audit_log_chain
        .iter()
        .any(|e| e.action == "INVITE_REDEEMED"));
    assert!(post_adm_bundle
        .payload
        .audit_log_chain
        .iter()
        .any(|e| e.action == "INVITE_REVOKED"));
    let exported_json = serde_json::to_string(&post_adm_bundle).unwrap();
    assert!(
        !exported_json.contains(&minted_code_1) && !exported_json.contains(&minted_code_2),
        "[{expected_backend}] plaintext invite codes MUST NEVER appear in sovereign export"
    );

    server_handle.abort();
}

// =========================================================================
// STAGE 3 OFFLINE TESTS (Always Execute Under `cargo test --workspace --offline`)
// =========================================================================

#[tokio::test]
async fn sec_p5s2_spec_01_database_url_policy_rejects_all_bypass_vectors_with_zero_password_echo() {
    let sentinel = "PARITY_SENTINEL_SECRET_99118822";

    let rejected = [
        "".to_string(),
        "   ".to_string(),
        " sqlite:///var/lib/pca/relay.db".to_string(),
        "sqlite:///var/lib/pca/relay.db ".to_string(),
        format!(" postgres://pca:{sentinel}@127.0.0.1:5432/pca?sslmode=disable"),
        format!("postgres://pca:{sentinel}@127.0.0.1:5432/pca?sslmode=disable "),
        format!("postgres://pca:{sentinel}@127.0.0.1/pca\u{FFFD}"),
        format!("postgres://pca:{sentinel}@127.0.0.1/pca\\path"),
        format!("postgres://pca:{sentinel}@127.0.0.1/pca\r\n"),
        format!("postgres://pca:{sentinel}@127.0.0.1/pca\0"),
        format!("postgres://pca:{sentinel}@127.0.0.1/pca\x1f"),
        format!("postgres://pca:{sentinel}@127.0.0.1/pca\x7f"),
        format!("mysql://pca:{sentinel}@127.0.0.1:3306/pca"),
        format!("http://pca:{sentinel}@127.0.0.1/pca"),
        "/var/lib/pca/relay.db".to_string(),
        "sqlite::memory:".to_string(),
        "sqlite://".to_string(),
        "sqlite://?mode=ro".to_string(),
        "sqlite://:memory:".to_string(),
        "sqlite:///tmp/a.db?mode=memory".to_string(),
        "sqlite://%3Amemory%3A".to_string(),
        "sqlite:///tmp/a.db?mode=%6demory".to_string(),
        "sqlite:///tmp/a.db?mode%3Dmemory".to_string(),
        "sqlite:///tmp/a.db?vfs=memdb".to_string(),
        "sqlite://sqlite::memory:".to_string(),
        "postgres:///pca_relay".to_string(),
        format!("postgres://pca:{sentinel}@/pca_relay"),
        "postgres://:5432/pca_relay".to_string(),
        format!("postgres://pca:{sentinel}@127.0.0.1,db.evil.example:5432/pca_relay?sslmode=disable"),
        format!("postgres://pca:{sentinel}@[::1%25eth0]:5432/db?sslmode=disable"),
        format!("postgres://pca:{sentinel}@127.0.0.%31:5432/db?sslmode=disable"),
        format!("postgres://pca:{sentinel}@127.0.0.1:5432/db?host=evil.example&sslmode=disable"),
        format!("postgres://pca:{sentinel}@127.0.0.1:5432/db?HOST=/tmp&sslmode=disable"),
        format!("postgres://pca:{sentinel}@127.0.0.1:5432/db?hostaddr=198.51.100.1&sslmode=disable"),
        format!("postgres://pca:{sentinel}@127.0.0.1:5432/db?%68ost=evil.example&sslmode=disable"),
        format!("postgres://pca:{sentinel}@postgres:5432/db?sslmode=disable&sslmode=require"),
        format!("postgres://pca:{sentinel}@postgres:5432/db?sslmode=require&sslmode=disable"),
        format!("postgres://pca:{sentinel}@postgres:5432/db?sslmode=require&ssl-mode=disable"),
        format!("postgres://pca:{sentinel}@postgres:5432/pca_relay"),
        format!("postgres://pca:{sentinel}@postgres:5432/pca_relay?sslmode=disable"),
        format!("postgres://pca:{sentinel}@postgres:5432/pca_relay?sslmode=allow"),
        format!("postgres://pca:{sentinel}@postgres:5432/pca_relay?sslmode=prefer"),
        format!("postgres://pca:{sentinel}@[::ffff:127.0.0.1]:5432/db?sslmode=disable"),
        format!("postgres://pca:{sentinel}@0.0.0.0:5432/db?sslmode=disable"),
        format!("postgres://pca:{sentinel}@[::]:5432/db?sslmode=disable"),
        format!("postgres://pca:{sentinel}@127.0.0.1.evil.example:5432/db?sslmode=disable"),
        format!("postgres://pca:{sentinel}@localhost.evil.example:5432/db?sslmode=disable"),
        format!("postgres://pca:{sentinel}@LOCALHOST:5432/db?sslmode=disable"),
    ];

    for bad in &rejected {
        let err = validate_database_url_policy(bad, "t-s01")
            .expect_err(&format!("expected fail-closed rejection for: {bad:?}"));
        assert_eq!(err.code, ErrorCode::RelayFailClosedMisconfigured);
        let detail = err.safe_detail.as_deref().unwrap_or("");
        assert!(
            !detail.contains(sentinel) && !err.to_string().contains(sentinel),
            "sentinel password MUST NEVER echo in DomainError!"
        );
    }

    // Also prove init_relay_db_pool & init_postgres_pool enforce policy fail-closed pre-connect!
    let bad_pg_url = format!("postgres://pca:{sentinel}@postgres:5432/pca_relay?sslmode=disable");
    let pool_err = init_relay_db_pool(&bad_pg_url, "t-init-pg-deny")
        .await
        .unwrap_err();
    assert_eq!(pool_err.code, ErrorCode::RelayFailClosedMisconfigured);
    assert!(!pool_err.to_string().contains(sentinel));

    let mem_err = init_relay_db_pool("sqlite://:memory:", "t-init-mem-deny")
        .await
        .unwrap_err();
    assert_eq!(mem_err.code, ErrorCode::RelayFailClosedMisconfigured);

    // Positive allowlist
    let sq = validate_database_url_policy("sqlite:///var/lib/pca/relay.db", "t-ok-1").unwrap();
    assert_eq!(sq.backend, DatabaseBackendKind::Sqlite);
    for ok_tls in [
        format!("postgres://pca:{sentinel}@postgres:5432/pca_relay?sslmode=require"),
        format!("postgresql://pca:{sentinel}@postgres:5432/pca_relay?sslmode=verify-ca&sslrootcert=/etc/pca/certs/pg-ca.crt"),
        format!("postgres://pca:{sentinel}@postgres:5432/pca_relay?sslmode=verify-full&sslrootcert=/etc/pca/certs/pg-ca.crt"),
    ] {
        let v = validate_database_url_policy(&ok_tls, "t-ok-tls").unwrap();
        assert_eq!(v.backend, DatabaseBackendKind::Postgres);
        assert!(!v.is_loopback);
    }
    for ok_lo in [
        format!("postgres://pca:{sentinel}@127.0.0.1:5432/pca_parity?sslmode=disable"),
        format!("postgres://pca:{sentinel}@[::1]:5432/pca_parity?sslmode=disable"),
        format!("postgres://pca:{sentinel}@localhost:5432/pca_parity?sslmode=disable"),
    ] {
        let v = validate_database_url_policy(&ok_lo, "t-ok-lo").unwrap();
        assert_eq!(v.backend, DatabaseBackendKind::Postgres);
        assert!(v.is_loopback);
    }

    // Schema name validator strictly enforces ^test_[a-z0-9_]{1,48}$ (`SEC-P5S2-SPEC-05`)
    assert!(validate_pg_test_schema_name("test_parity_123_4").is_ok());
    for bad_schema in [
        "",
        "public",
        "test_",
        "TEST_UPPER",
        "test_a; DROP TABLE community_members",
        "test_a-b",
        "test_a.b",
    ] {
        assert!(
            validate_pg_test_schema_name(bad_schema).is_err(),
            "expected bad schema `{bad_schema}` to fail closed"
        );
    }
}

#[test]
fn sec_p5s2_spec_05_zero_down_sql_references_under_relay_server_src() {
    fn walk_rs(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk_rs(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk_rs(&src_dir, &mut files);
    assert!(!files.is_empty());

    let mut offenders = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        if text.to_ascii_lowercase().contains(".down.sql") {
            offenders.push(file);
        }
    }
    assert!(
        offenders.is_empty(),
        "Production relay-server/src/** MUST contain 0 `.down.sql` references; found: {offenders:?}"
    );
}

#[tokio::test]
async fn sqlite_wal_file_reopen_is_100_percent_idempotent() {
    let temp = TempSqliteFile::new("reopen");
    let url = temp.sqlite_url();

    // First open via init_relay_db_pool creates file & runs 0001 + 0002
    let pool1 = init_relay_db_pool(&url, "t-open-1").await.unwrap();
    assert_eq!(pool1.backend_name(), "sqlite");
    pool1
        .execute(
            "INSERT INTO community_members \
             (pubkey_hex64, roles_json, enrolled_cohorts_json, admitted_at_unix, updated_at_unix, is_banned) \
             VALUES (?1, '[\"Owner\"]', '[]', 1700000000, 1700000000, 0)",
            &[BindParam::Text(&"a".repeat(64))],
        )
        .await
        .unwrap();
    pool1.close().await;

    // Second open on the EXACT same file MUST succeed idempotently (fixes latent `--` comment reopen bug!)
    let pool2 = init_relay_db_pool(&url, "t-open-2").await.unwrap();
    let cnt = pool2
        .fetch_scalar_i64("SELECT COUNT(*) FROM community_members", &[])
        .await
        .unwrap();
    assert_eq!(cnt, 1);
    pool2.close().await;

    // Third open via direct init_sqlite_pool also succeeds idempotently
    let pool3 = init_sqlite_pool(&url).await.unwrap();
    let cnt3: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM community_members")
        .fetch_one(&pool3)
        .await
        .unwrap();
    assert_eq!(cnt3, 1);
    pool3.close().await;
}

#[tokio::test]
async fn sqlite_wal_migration_0001_0002_n_minus_1_down_up_rollback_drill() {
    let root = repo_root();
    let up_0001 = std::fs::read_to_string(root.join("migrations/relay_sqlite/0001_initial_schema.sql")).unwrap();
    let up_0002 = std::fs::read_to_string(root.join("migrations/relay_sqlite/0002_handles_profiles_and_zaps.sql")).unwrap();
    let up_0003 = std::fs::read_to_string(root.join("migrations/relay_sqlite/0003_admission_invites.sql")).unwrap();
    let down_0003 = std::fs::read_to_string(root.join("migrations/relay_sqlite/0003_admission_invites.down.sql")).unwrap();
    let down_0002 = std::fs::read_to_string(root.join("migrations/relay_sqlite/0002_handles_profiles_and_zaps.down.sql")).unwrap();
    let down_0001 = std::fs::read_to_string(root.join("migrations/relay_sqlite/0001_initial_schema.down.sql")).unwrap();

    let temp = TempSqliteFile::new("drill");
    let opts = SqliteConnectOptions::from_str(&temp.sqlite_url())
        .unwrap()
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .disable_statement_logging();
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .unwrap();

    async fn exec_sqlite_script(pool: &sqlx::SqlitePool, script: &str) {
        for raw in script.split(';') {
            let stmt = strip_leading_comments(raw);
            if stmt.is_empty() || stmt.to_ascii_uppercase().starts_with("PRAGMA ") {
                continue;
            }
            sqlx::query(stmt).execute(pool).await.unwrap();
        }
    }

    // 1. Apply 0001 & seed 0001 member row
    exec_sqlite_script(&pool, &up_0001).await;
    let pk1 = "1".repeat(64);
    sqlx::query(
        "INSERT INTO community_members \
         (pubkey_hex64, roles_json, enrolled_cohorts_json, admitted_at_unix, updated_at_unix, is_banned) \
         VALUES (?1, '[\"Owner\"]', '[]', 1700000000, 1700000000, 0)",
    )
    .bind(&pk1)
    .execute(&pool)
    .await
    .unwrap();

    // 2. Apply 0002 & prove N-1 expand-and-contract compatibility (0001-era INSERT & SELECT omitting new column)
    exec_sqlite_script(&pool, &up_0002).await;
    let pk2 = "2".repeat(64);
    sqlx::query(
        "INSERT INTO community_members \
         (pubkey_hex64, roles_json, enrolled_cohorts_json, pinned_payout_target, delegated_shop_pubkey, admitted_at_unix, updated_at_unix, is_banned) \
         VALUES (?1, '[\"Neighbor\"]', '[]', NULL, NULL, 1700000001, 1700000001, 0)",
    )
    .bind(&pk2)
    .execute(&pool)
    .await
    .unwrap();

    let n1_rows = sqlx::query(
        "SELECT pubkey_hex64, roles_json, enrolled_cohorts_json, pinned_payout_target, delegated_shop_pubkey, admitted_at_unix, updated_at_unix, is_banned \
         FROM community_members ORDER BY pubkey_hex64 ASC",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(n1_rows.len(), 2);

    let payout_updated: Option<i64> = sqlx::query_scalar(
        "SELECT payout_target_updated_at_unix FROM community_members WHERE pubkey_hex64 = ?1",
    )
    .bind(&pk2)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(payout_updated, None);

    // Seed 0002 table row
    sqlx::query(
        "INSERT INTO community_handles \
         (handle_normalized, handle_skeleton, confusable_skeleton, pubkey_hex64, profile_slot, status, lnurl_domain, rename_count_30d, created_at_unix, updated_at_unix) \
         VALUES ('grace', 'grace', 'grace', ?1, 'personal', 'active', 'kimbo.example', 1, 1700000002, 1700000002)",
    )
    .bind(&pk2)
    .execute(&pool)
    .await
    .unwrap();

    // 2b. Apply 0003 (admission invites), seed invite + claim, prove N-1 compatibility, then execute 0003.down!
    exec_sqlite_script(&pool, &up_0003).await;
    let invite_sha = "3".repeat(64);
    sqlx::query(
        "INSERT INTO admission_invites \
         (code_sha256, target_role, issued_by_pubkey, issued_at_unix, expires_at_unix, max_uses, uses, revoked) \
         VALUES (?1, 'neighbor', ?2, 1700000000, 1700003600, 1, 1, 0)",
    )
    .bind(&invite_sha)
    .bind(&pk1)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO admission_invite_claims (code_sha256, claimant_pubkey, claimed_at_unix) \
         VALUES (?1, ?2, 1700000010)",
    )
    .bind(&invite_sha)
    .bind(&pk2)
    .execute(&pool)
    .await
    .unwrap();

    exec_sqlite_script(&pool, &down_0003).await;
    let post_0003_down_tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(!post_0003_down_tables.contains(&"admission_invites".to_string()));
    assert!(!post_0003_down_tables.contains(&"admission_invite_claims".to_string()));
    assert!(post_0003_down_tables.contains(&"community_handles".to_string()));

    // 3. Execute 0002.down -> 0002 tables/indexes & column gone, 0001 rows intact!
    exec_sqlite_script(&pool, &down_0002).await;
    let remaining_tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        remaining_tables,
        vec![
            "backup_tombstone_ledger",
            "blossom_blobs",
            "blossom_denylist",
            "community_members",
            "moderation_audit_log",
            "nostr_events",
        ]
    );
    let cols: Vec<String> = sqlx::query("PRAGMA table_info(community_members)")
        .fetch_all(&pool)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.try_get::<String, _>("name").unwrap())
        .collect();
    assert!(!cols.contains(&"payout_target_updated_at_unix".to_string()));
    let survived_members: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM community_members")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(survived_members, 2);

    // 4. Re-apply 0002 + 0003 -> then roll all the way down (0003.down + 0002.down + 0001.down) -> 0 tables & 0 custom indexes!
    exec_sqlite_script(&pool, &up_0002).await;
    exec_sqlite_script(&pool, &up_0003).await;
    exec_sqlite_script(&pool, &down_0003).await;
    exec_sqlite_script(&pool, &down_0002).await;
    exec_sqlite_script(&pool, &down_0001).await;

    let zero_tables: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let zero_indexes: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name NOT LIKE 'sqlite_%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(zero_tables, 0);
    assert_eq!(zero_indexes, 0);

    // 5. Re-apply 0001 + 0002 + 0003 -> verify live Class B-2 & admission_invites CHECK constraints survived down -> up with 0 drift!
    exec_sqlite_script(&pool, &up_0001).await;
    exec_sqlite_script(&pool, &up_0002).await;
    exec_sqlite_script(&pool, &up_0003).await;
    let check_reject = sqlx::query(
        "INSERT INTO blossom_blobs \
         (sha256, storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, scan_status, created_at_unix, payload) \
         VALUES (?1, 'B-2', 'application/octet-stream', 3, ?2, ?3, 'CLEAN', 1700000005, ?4)",
    )
    .bind("a".repeat(64))
    .bind(&pk1)
    .bind("b".repeat(64))
    .bind(b"xyz".as_slice())
    .execute(&pool)
    .await;
    assert!(
        check_reject.is_err(),
        "Class B-2 CHECK constraint MUST survive SQLite down -> up drill"
    );
    let bad_invite_role = sqlx::query(
        "INSERT INTO admission_invites \
         (code_sha256, target_role, issued_by_pubkey, issued_at_unix, expires_at_unix, max_uses, uses, revoked) \
         VALUES (?1, 'owner', ?2, 1700000000, 1700003600, 1, 0, 0)",
    )
    .bind("4".repeat(64))
    .bind(&pk1)
    .execute(&pool)
    .await;
    assert!(
        bad_invite_role.is_err(),
        "admission_invites forbidden target_role CHECK MUST survive SQLite down -> up drill"
    );

    pool.close().await;
}

#[tokio::test]
async fn sqlite_wal_full_wire_security_tombstone_and_sovereign_exit_parity() {
    let f1 = TempSqliteFile::new("parity_a");
    let f2 = TempSqliteFile::new("parity_b");
    let pool_a = init_relay_db_pool(&f1.sqlite_url(), "t-sq-a").await.unwrap();
    let pool_b = init_relay_db_pool(&f2.sqlite_url(), "t-sq-b").await.unwrap();

    run_full_parity_suite(pool_a.clone(), pool_b.clone(), "sqlite").await;

    pool_a.close().await;
    pool_b.close().await;
}

// =========================================================================
// STAGE 6 LIVE POSTGRESQL 16+ TESTS (Active when PCA_TEST_POSTGRES_URL is set,
// Fail-Closed when PCA_REQUIRE_LIVE_POSTGRES=1)
// =========================================================================

#[tokio::test]
async fn postgres_live_reopen_idempotency() {
    let Some(base_url) = acquire_live_postgres_url() else {
        return;
    };
    let iso = IsolatedPgSchema::create(&base_url, "reopen").await;

    let pool1 = init_relay_db_pool(&iso.scoped_url, "t-pg-open-1")
        .await
        .unwrap();
    assert_eq!(pool1.backend_name(), "postgres");
    pool1
        .execute(
            "INSERT INTO community_members \
             (pubkey_hex64, roles_json, enrolled_cohorts_json, admitted_at_unix, updated_at_unix, is_banned) \
             VALUES (?1, '[\"Owner\"]', '[]', 1700000000, 1700000000, 0)",
            &[BindParam::Text(&"a".repeat(64))],
        )
        .await
        .unwrap();
    pool1.close().await;

    // Reopen exact same PostgreSQL schema via BOTH init_relay_db_pool and init_postgres_pool
    let pool2 = init_relay_db_pool(&iso.scoped_url, "t-pg-open-2")
        .await
        .unwrap();
    let cnt = pool2
        .fetch_scalar_i64("SELECT COUNT(*) FROM community_members", &[])
        .await
        .unwrap();
    assert_eq!(cnt, 1);
    pool2.close().await;

    let pg_pool3 = init_postgres_pool(&iso.scoped_url).await.unwrap();
    let cnt3: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM community_members")
        .fetch_one(&pg_pool3)
        .await
        .unwrap();
    assert_eq!(cnt3, 1);
    pg_pool3.close().await;

    iso.cleanup().await;
}

#[tokio::test]
async fn postgres_live_migration_0001_0002_n_minus_1_down_up_rollback_drill() {
    let Some(base_url) = acquire_live_postgres_url() else {
        return;
    };
    let root = repo_root();
    let up_0001 = std::fs::read_to_string(root.join("migrations/relay_postgres/0001_initial_schema.sql")).unwrap();
    let up_0002 = std::fs::read_to_string(root.join("migrations/relay_postgres/0002_handles_profiles_and_zaps.sql")).unwrap();
    let up_0003 = std::fs::read_to_string(root.join("migrations/relay_postgres/0003_admission_invites.sql")).unwrap();
    let down_0003 = std::fs::read_to_string(root.join("migrations/relay_postgres/0003_admission_invites.down.sql")).unwrap();
    let down_0002 = std::fs::read_to_string(root.join("migrations/relay_postgres/0002_handles_profiles_and_zaps.down.sql")).unwrap();
    let down_0001 = std::fs::read_to_string(root.join("migrations/relay_postgres/0001_initial_schema.down.sql")).unwrap();

    let iso = IsolatedPgSchema::create(&base_url, "drill").await;
    let pool = iso.connect_raw_pool().await;

    // 1. Apply 0001 & seed 0001 member row
    sqlx::raw_sql(&up_0001).execute(&pool).await.unwrap();
    let pk1 = "1".repeat(64);
    sqlx::query(
        "INSERT INTO community_members \
         (pubkey_hex64, roles_json, enrolled_cohorts_json, admitted_at_unix, updated_at_unix, is_banned) \
         VALUES ($1, '[\"Owner\"]', '[]', 1700000000, 1700000000, 0)",
    )
    .bind(&pk1)
    .execute(&pool)
    .await
    .unwrap();

    // 2. Apply 0002 & prove N-1 expand-and-contract compatibility
    sqlx::raw_sql(&up_0002).execute(&pool).await.unwrap();
    let pk2 = "2".repeat(64);
    sqlx::query(
        "INSERT INTO community_members \
         (pubkey_hex64, roles_json, enrolled_cohorts_json, pinned_payout_target, delegated_shop_pubkey, admitted_at_unix, updated_at_unix, is_banned) \
         VALUES ($1, '[\"Neighbor\"]', '[]', NULL, NULL, 1700000001, 1700000001, 0)",
    )
    .bind(&pk2)
    .execute(&pool)
    .await
    .unwrap();

    let n1_rows = sqlx::query(
        "SELECT pubkey_hex64, roles_json, enrolled_cohorts_json, pinned_payout_target, delegated_shop_pubkey, admitted_at_unix, updated_at_unix, is_banned \
         FROM community_members ORDER BY pubkey_hex64 ASC",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(n1_rows.len(), 2);

    let payout_updated: Option<i64> = sqlx::query_scalar(
        "SELECT payout_target_updated_at_unix FROM community_members WHERE pubkey_hex64 = $1",
    )
    .bind(&pk2)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(payout_updated, None);

    // Seed 0002 row
    sqlx::query(
        "INSERT INTO community_handles \
         (handle_normalized, handle_skeleton, confusable_skeleton, pubkey_hex64, profile_slot, status, lnurl_domain, rename_count_30d, created_at_unix, updated_at_unix) \
         VALUES ('grace', 'grace', 'grace', $1, 'personal', 'active', 'kimbo.example', 1, 1700000002, 1700000002)",
    )
    .bind(&pk2)
    .execute(&pool)
    .await
    .unwrap();

    // 2b. Apply 0003, seed invite + claim, execute 0003.down -> 0003 tables/index gone while 0001+0002 intact!
    sqlx::raw_sql(&up_0003).execute(&pool).await.unwrap();
    let invite_sha = "3".repeat(64);
    sqlx::query(
        "INSERT INTO admission_invites \
         (code_sha256, target_role, issued_by_pubkey, issued_at_unix, expires_at_unix, max_uses, uses, revoked) \
         VALUES ($1, 'neighbor', $2, 1700000000, 1700003600, 1, 1, 0)",
    )
    .bind(&invite_sha)
    .bind(&pk1)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO admission_invite_claims (code_sha256, claimant_pubkey, claimed_at_unix) \
         VALUES ($1, $2, 1700000010)",
    )
    .bind(&invite_sha)
    .bind(&pk2)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::raw_sql(&down_0003).execute(&pool).await.unwrap();
    let post_0003_down_tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name FROM information_schema.tables \
         WHERE table_schema = $1 AND table_type = 'BASE TABLE' \
         ORDER BY table_name ASC",
    )
    .bind(&iso.schema_name)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(!post_0003_down_tables.contains(&"admission_invites".to_string()));
    assert!(!post_0003_down_tables.contains(&"admission_invite_claims".to_string()));
    assert!(post_0003_down_tables.contains(&"community_handles".to_string()));

    // 3. Execute 0002.down -> 0002 tables/indexes & column gone, 0001 rows intact!
    sqlx::raw_sql(&down_0002).execute(&pool).await.unwrap();
    let remaining_tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name FROM information_schema.tables \
         WHERE table_schema = $1 AND table_type = 'BASE TABLE' \
         ORDER BY table_name ASC",
    )
    .bind(&iso.schema_name)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        remaining_tables,
        vec![
            "backup_tombstone_ledger",
            "blossom_blobs",
            "blossom_denylist",
            "community_members",
            "moderation_audit_log",
            "nostr_events",
        ]
    );
    let col_exists: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM information_schema.columns \
         WHERE table_schema = $1 AND table_name = 'community_members' AND column_name = 'payout_target_updated_at_unix'",
    )
    .bind(&iso.schema_name)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(col_exists, 0);
    let survived_members: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM community_members")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(survived_members, 2);

    // 4. Re-apply 0002 + 0003 -> then roll all the way down (0003.down + 0002.down + 0001.down) -> 0 tables & 0 indexes!
    sqlx::raw_sql(&up_0002).execute(&pool).await.unwrap();
    sqlx::raw_sql(&up_0003).execute(&pool).await.unwrap();
    sqlx::raw_sql(&down_0003).execute(&pool).await.unwrap();
    sqlx::raw_sql(&down_0002).execute(&pool).await.unwrap();
    sqlx::raw_sql(&down_0001).execute(&pool).await.unwrap();

    let zero_tables: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = $1",
    )
    .bind(&iso.schema_name)
    .fetch_one(&pool)
    .await
    .unwrap();
    let zero_indexes: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM pg_indexes WHERE schemaname = $1")
            .bind(&iso.schema_name)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(zero_tables, 0);
    assert_eq!(zero_indexes, 0);

    // 5. Re-apply 0001 + 0002 + 0003 -> prove live Class B-2 & admission_invites CHECK constraints survived down -> up with 0 drift!
    sqlx::raw_sql(&up_0001).execute(&pool).await.unwrap();
    sqlx::raw_sql(&up_0002).execute(&pool).await.unwrap();
    sqlx::raw_sql(&up_0003).execute(&pool).await.unwrap();
    let check_reject = sqlx::query(
        "INSERT INTO blossom_blobs \
         (sha256, storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, scan_status, created_at_unix, payload) \
         VALUES ($1, 'B-2', 'application/octet-stream', 3, $2, $3, 'CLEAN', 1700000005, $4)",
    )
    .bind("a".repeat(64))
    .bind(&pk1)
    .bind("b".repeat(64))
    .bind(b"xyz".as_slice())
    .execute(&pool)
    .await;
    assert!(
        check_reject.is_err(),
        "Class B-2 CHECK constraint MUST survive live PostgreSQL down -> up drill"
    );
    let bad_invite_role = sqlx::query(
        "INSERT INTO admission_invites \
         (code_sha256, target_role, issued_by_pubkey, issued_at_unix, expires_at_unix, max_uses, uses, revoked) \
         VALUES ($1, 'owner', $2, 1700000000, 1700003600, 1, 0, 0)",
    )
    .bind("4".repeat(64))
    .bind(&pk1)
    .execute(&pool)
    .await;
    assert!(
        bad_invite_role.is_err(),
        "admission_invites forbidden target_role CHECK MUST survive live PostgreSQL down -> up drill"
    );

    pool.close().await;
    iso.cleanup().await;
}

#[tokio::test]
async fn postgres_live_full_wire_security_tombstone_and_sovereign_exit_parity() {
    let Some(base_url) = acquire_live_postgres_url() else {
        return;
    };
    let iso_a = IsolatedPgSchema::create(&base_url, "parity_a").await;
    let iso_b = IsolatedPgSchema::create(&base_url, "parity_b").await;

    let pool_a = init_relay_db_pool(&iso_a.scoped_url, "t-pg-a")
        .await
        .unwrap();
    let pool_b = init_relay_db_pool(&iso_b.scoped_url, "t-pg-b")
        .await
        .unwrap();

    run_full_parity_suite(pool_a.clone(), pool_b.clone(), "postgres").await;

    pool_a.close().await;
    pool_b.close().await;
    iso_a.cleanup().await;
    iso_b.cleanup().await;
}

#[tokio::test]
async fn postgres_to_sqlite_and_sqlite_to_postgres_cross_engine_sovereign_exit_round_trip() {
    let Some(base_url) = acquire_live_postgres_url() else {
        return;
    };

    let iso_pg_src = IsolatedPgSchema::create(&base_url, "xeng_src").await;
    let iso_pg_dst = IsolatedPgSchema::create(&base_url, "xeng_dst").await;
    let sqlite_file = TempSqliteFile::new("xeng_byor");

    let pg_src = init_relay_db_pool(&iso_pg_src.scoped_url, "t-xeng-pg-src")
        .await
        .unwrap();
    let sqlite_dst = init_relay_db_pool(&sqlite_file.sqlite_url(), "t-xeng-sq-dst")
        .await
        .unwrap();
    let pg_dst = init_relay_db_pool(&iso_pg_dst.scoped_url, "t-xeng-pg-dst")
        .await
        .unwrap();

    let clock = Arc::new(VirtualClock::new(1_700_800_000));
    let rng = Arc::new(SeededDeterministicRng::new(5209));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-o").unwrap();
    let lnurl = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-l").unwrap();
    let merchant = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-m").unwrap();
    let neighbor = SeparatedKeyVault::generate_new(rng.as_ref(), "444444", "t-n").unwrap();
    let banned = SeparatedKeyVault::generate_new(rng.as_ref(), "555555", "t-b").unwrap();

    let cfg = make_parity_config(owner.nostr_pubkey_hex64(), lnurl.nostr_pubkey_hex64());
    let state = RelayAppState::try_new(
        pg_src.clone(),
        cfg.clone(),
        clock.clone(),
        rng.clone(),
        "t-xeng-boot",
    )
    .await
    .unwrap();

    // 1. Populate ALL 9 tables on live PostgreSQL 16+!
    // Members (active + banned + payout_target_updated_at_unix)
    state
        .upsert_member_full(
            merchant.nostr_pubkey_hex64(),
            &[CommunityRole::VerifiedMerchant],
            &["cohort-1".to_string()],
            Some("https://kimbo.parity.example/.well-known/lnurlp/shopone"),
            None,
            false,
            "t-m",
        )
        .await
        .unwrap();
    state
        .upsert_member(
            neighbor.nostr_pubkey_hex64(),
            &[CommunityRole::Neighbor],
            &[],
            false,
            "t-n",
        )
        .await
        .unwrap();
    state
        .upsert_member(
            banned.nostr_pubkey_hex64(),
            &[CommunityRole::Neighbor],
            &[],
            true,
            "t-b",
        )
        .await
        .unwrap();

    // Handles (rename_count_30d > 0) + released_handle_cooldowns
    let app = build_router(state.clone());
    let (c1, _) = put_handle_req(
        &app,
        &merchant,
        "shop",
        "shopzero",
        "active",
        "x-h1",
        clock.now_unix(),
    )
    .await;
    assert_eq!(c1, StatusCode::OK);
    let (c2, _) = put_handle_req(
        &app,
        &merchant,
        "shop",
        "shopone",
        "active",
        "x-h2",
        clock.now_unix() + 1,
    )
    .await;
    assert_eq!(c2, StatusCode::OK);

    // Events: kind:0, kind:1, kind:30402, kind:9735 + zap_receipt_payments
    let note_ev = neighbor
        .sign_nostr_event(
            clock.now_unix(),
            1,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "general".to_string()],
            ],
            "Cross-engine Sovereign Exit note".to_string(),
            "t-x-note",
        )
        .unwrap();
    let k0_ev = merchant
        .sign_nostr_event(
            clock.now_unix(),
            0,
            vec![vec!["-".to_string()]],
            serde_json::json!({
                "name": "shopone",
                "display_name": "Shop One",
                "lud16": "shopone@kimbo.parity.example"
            })
            .to_string(),
            "t-x-k0",
        )
        .unwrap();
    let listing_ev = merchant
        .sign_nostr_event(
            clock.now_unix(),
            30402,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "xeng-item".to_string()],
                vec!["h".to_string(), "discounts".to_string()],
                vec![
                    "listing_type".to_string(),
                    "verified_merchant_discount".to_string(),
                ],
                vec!["title".to_string(), "Sovereign Coffee".to_string()],
                vec!["price".to_string(), "2100".to_string(), "SATS".to_string()],
                vec![
                    "expiration".to_string(),
                    (clock.now_unix() + 7200).to_string(),
                ],
                vec![
                    "payout_target".to_string(),
                    "https://kimbo.parity.example/.well-known/lnurlp/shopone".to_string(),
                ],
            ],
            "Fresh coffee".to_string(),
            "t-x-30402",
        )
        .unwrap();

    for (ev, scope, exp) in [
        (&note_ev, Some("general"), None),
        (&k0_ev, None, None),
        (&listing_ev, Some("discounts"), Some(clock.now_unix() + 7200)),
    ] {
        pg_src
            .execute(
                "INSERT INTO nostr_events \
                 (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                &[
                    BindParam::Text(&ev.id),
                    BindParam::Text(&ev.pubkey),
                    BindParam::I64(ev.created_at),
                    BindParam::I32(i32::from(ev.kind)),
                    BindParam::Text(&serde_json::to_string(&ev.tags).unwrap()),
                    BindParam::Text(&ev.content),
                    BindParam::Text(&ev.sig),
                    BindParam::OptText(scope),
                    BindParam::OptI64(exp),
                ],
            )
            .await
            .unwrap();
    }

    // Valid kind:9735 + zap_receipt_payments row
    let z9734 = owner
        .sign_nostr_event(
            clock.now_unix(),
            9734,
            vec![
                vec!["-".to_string()],
                vec!["relays".to_string(), cfg.boot.canonical_wss_url.clone()],
                vec!["p".to_string(), neighbor.nostr_pubkey_hex64().to_string()],
                vec!["e".to_string(), note_ev.id.clone()],
                vec!["amount".to_string(), "50000".to_string()],
            ],
            "Sovereign zap".to_string(),
            "t-x-9734",
        )
        .unwrap();
    let desc_raw = serde_json::to_string(&z9734).unwrap();
    let desc_hash: [u8; 32] = Sha256::digest(desc_raw.as_bytes()).into();
    let preimage = [0x88u8; 32];
    let payment_hash: [u8; 32] = Sha256::digest(preimage).into();
    let bolt11 = encode_deterministic_bolt11_for_nip57(
        Some(50_000),
        clock.now_unix() as u64,
        3600,
        &payment_hash,
        &desc_hash,
        &[0x44u8; 65],
    );
    let z9735 = lnurl
        .sign_nostr_event(
            clock.now_unix(),
            9735,
            vec![
                vec!["p".to_string(), neighbor.nostr_pubkey_hex64().to_string()],
                vec!["e".to_string(), note_ev.id.clone()],
                vec!["P".to_string(), owner.nostr_pubkey_hex64().to_string()],
                vec!["bolt11".to_string(), bolt11],
                vec!["description".to_string(), desc_raw],
                vec!["preimage".to_string(), hex::encode(preimage)],
            ],
            String::new(),
            "t-x-9735",
        )
        .unwrap();
    pg_src
        .execute(
            "INSERT INTO nostr_events \
             (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
             VALUES (?1, ?2, ?3, 9735, ?4, ?5, ?6, 'general', NULL)",
            &[
                BindParam::Text(&z9735.id),
                BindParam::Text(&z9735.pubkey),
                BindParam::I64(z9735.created_at),
                BindParam::Text(&serde_json::to_string(&z9735.tags).unwrap()),
                BindParam::Text(&z9735.content),
                BindParam::Text(&z9735.sig),
            ],
        )
        .await
        .unwrap();
    pg_src
        .execute(
            "INSERT INTO zap_receipt_payments \
             (payment_hash, receipt_event_id, target_event_id, recipient_pubkey, amount_msat, created_at_unix) \
             VALUES (?1, ?2, ?3, ?4, 50000, ?5)",
            &[
                BindParam::Text(&hex::encode(payment_hash)),
                BindParam::Text(&z9735.id),
                BindParam::Text(&note_ev.id),
                BindParam::Text(neighbor.nostr_pubkey_hex64()),
                BindParam::I64(clock.now_unix()),
            ],
        )
        .await
        .unwrap();

    // Blossom blobs: Class A, Class B-1, and Class B-2 (`uploader_pubkey == NULL`), plus denylist & tombstone
    let jpeg_a = build_valid_test_jpeg(0xA1);
    let sha_a = sha256_hex(&jpeg_a);
    let jpeg_b1 = build_valid_test_jpeg(0xB1);
    let sha_b1 = sha256_hex(&jpeg_b1);
    let cipher_b2 = vec![0xB2u8; 64];
    let sha_b2 = sha256_hex(&cipher_b2);
    let tok_hash = compute_delete_token_hash(&[0x55u8; 32]);

    for (sha, cls, mime, uploader, del_tok, bytes) in [
        (&sha_a, "A", "image/jpeg", Some(owner.nostr_pubkey_hex64()), None, jpeg_a.as_slice()),
        (&sha_b1, "B-1", "image/jpeg", Some(neighbor.nostr_pubkey_hex64()), None, jpeg_b1.as_slice()),
        (&sha_b2, "B-2", "application/octet-stream", None, Some(tok_hash.as_str()), cipher_b2.as_slice()),
    ] {
        pg_src
            .execute(
                "INSERT INTO blossom_blobs \
                 (sha256, storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, scan_status, created_at_unix, payload) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'CLEAN', ?7, ?8)",
                &[
                    BindParam::Text(sha),
                    BindParam::Text(cls),
                    BindParam::Text(mime),
                    BindParam::I64(bytes.len() as i64),
                    BindParam::OptText(uploader),
                    BindParam::OptText(del_tok),
                    BindParam::I64(clock.now_unix()),
                    BindParam::Bytes(bytes),
                ],
            )
            .await
            .unwrap();
    }

    let denied_sha = "d".repeat(64);
    pg_src
        .execute(
            "INSERT INTO blossom_denylist (sha256, reason_code, added_at_unix) VALUES (?1, 'PURGED_ABUSE', ?2)",
            &[BindParam::Text(&denied_sha), BindParam::I64(clock.now_unix())],
        )
        .await
        .unwrap();
    let tomb_ev_id = "9".repeat(64);
    record_tombstone(
        &pg_src,
        TombstoneArtifactType::Event,
        &tomb_ev_id,
        clock.now_unix(),
        "TOMBSTONE_PURGE",
        "t-x-tb",
    )
    .await
    .unwrap();

    // Hash-chained moderation_audit_log (2 entries)
    let a0 = AuditLogEntry::create(
        0,
        "GENESIS",
        owner.nostr_pubkey_hex64(),
        "ADMIT_MEMBER",
        merchant.nostr_pubkey_hex64(),
        "INVITE_QR",
        clock.now_unix(),
    );
    let a1 = AuditLogEntry::create(
        1,
        &a0.entry_hash,
        owner.nostr_pubkey_hex64(),
        "BAN_MEMBER",
        banned.nostr_pubkey_hex64(),
        "SPAM_ABUSE",
        clock.now_unix() + 1,
    );
    for a in [&a0, &a1] {
        pg_src
            .execute(
                "INSERT INTO moderation_audit_log \
                 (seq, prev_hash, steward_pubkey, action, target_ref, reason_code, timestamp_unix, entry_hash) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                &[
                    BindParam::I64(a.seq as i64),
                    BindParam::Text(&a.prev_hash),
                    BindParam::Text(&a.steward_pubkey),
                    BindParam::Text(&a.action),
                    BindParam::Text(&a.target_ref),
                    BindParam::Text(&a.reason_code),
                    BindParam::I64(a.timestamp_unix),
                    BindParam::Text(&a.entry_hash),
                ],
            )
            .await
            .unwrap();
    }

    // 2. Managed PostgreSQL 16+ Export -> Fresh BYOR SQLite WAL Import!
    let export_ts = clock.now_unix() + 10;
    let pg_bundle = export_community_bundle(
        &pg_src,
        &cfg.community_slug,
        &cfg.boot.canonical_wss_url,
        &owner,
        export_ts,
        "t-xeng-exp-pg",
    )
    .await
    .unwrap();
    assert_eq!(pg_bundle.payload.events.len(), 4);
    assert_eq!(pg_bundle.payload.blossom_index.len(), 3);
    assert_eq!(pg_bundle.payload.governance_state.len(), 4);
    assert_eq!(pg_bundle.payload.community_handles.len(), 1);
    assert_eq!(pg_bundle.payload.community_handles[0].rename_count_30d, 1);
    assert_eq!(pg_bundle.payload.released_handle_cooldowns.len(), 1);
    assert_eq!(pg_bundle.payload.zap_receipt_payments.len(), 1);
    assert_eq!(pg_bundle.payload.denylist_sha256.len(), 1);
    assert_eq!(pg_bundle.payload.tombstones.len(), 1);
    assert_eq!(pg_bundle.payload.audit_log_chain.len(), 2);

    let b2_exported = pg_bundle
        .payload
        .blossom_index
        .iter()
        .find(|b| b.sha256 == sha_b2)
        .unwrap();
    assert_eq!(b2_exported.storage_class, MediaClass::ClassB2);
    assert_eq!(b2_exported.uploader_pubkey, None);

    let sq_summary = import_community_bundle_into_fresh_db(
        &sqlite_dst,
        &pg_bundle,
        owner.nostr_pubkey_hex64(),
        "t-xeng-imp-sq",
    )
    .await
    .unwrap();
    assert_eq!(sq_summary.imported_events, 4);
    assert_eq!(sq_summary.imported_blobs, 3);
    assert_eq!(sq_summary.imported_members, 4);
    assert_eq!(sq_summary.imported_audit_entries, 2);
    assert_eq!(sq_summary.skipped_tombstoned_events, 0);
    assert_eq!(sq_summary.skipped_tombstoned_blobs, 0);

    // Re-export from SQLite WAL at the exact same timestamp -> canonical payload MUST be byte-for-byte identical!
    let sq_reexport = export_community_bundle(
        &sqlite_dst,
        &cfg.community_slug,
        &cfg.boot.canonical_wss_url,
        &owner,
        export_ts,
        "t-xeng-reexp-sq",
    )
    .await
    .unwrap();
    assert_eq!(
        sq_reexport.payload, pg_bundle.payload,
        "PostgreSQL 16+ -> SQLite WAL Sovereign Exit payload MUST be 100% identical!"
    );
    assert_eq!(sq_reexport.manifest_sha256, pg_bundle.manifest_sha256);

    // 3. Reverse direction sanity check: BYOR SQLite WAL Export -> Fresh Live PostgreSQL 16+ Import!
    let pg_summary = import_community_bundle_into_fresh_db(
        &pg_dst,
        &sq_reexport,
        owner.nostr_pubkey_hex64(),
        "t-xeng-imp-pg2",
    )
    .await
    .unwrap();
    assert_eq!(pg_summary, sq_summary);

    let pg_reexport = export_community_bundle(
        &pg_dst,
        &cfg.community_slug,
        &cfg.boot.canonical_wss_url,
        &owner,
        export_ts,
        "t-xeng-reexp-pg2",
    )
    .await
    .unwrap();
    assert_eq!(
        pg_reexport.payload, pg_bundle.payload,
        "SQLite WAL -> PostgreSQL 16+ reverse Sovereign Exit payload MUST be 100% identical!"
    );
    assert_eq!(pg_reexport.manifest_sha256, pg_bundle.manifest_sha256);

    pg_src.close().await;
    sqlite_dst.close().await;
    pg_dst.close().await;
    iso_pg_src.cleanup().await;
    iso_pg_dst.cleanup().await;
}
