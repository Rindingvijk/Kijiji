//! Slice M2.2b Fail-Closed Live Relay Admission Redemption, Steward Invite Issuance & CLI Suite
//! (`ARCH-M2S2B-001`, `NEG-M22B-01`..`NEG-M22B-05`).
//!
//! All tests are 100% offline, deterministic (`VirtualClock` + `SeededDeterministicRng`, zero sleeps),
//! and use repo-local RAII sandboxes under `<workspace>/target/m22b-test-sandboxes/<unique-id>` (zero `/tmp`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{header, Method, Request, StatusCode},
    Router,
};
use core_custody::SeparatedKeyVault;
use core_ports::ClockPort;
use core_protocol_engine::{
    moderation_and_blossom::{sha256_hex, verify_audit_chain, AuditLogEntry},
    nip42::RelayBootConfig,
};
use core_types::{
    CommunityLnurlMode, CommunityLnurlProfileV1, CommunityRole, DirectoryCard7Fields, ErrorCode,
};
use http_body_util::BodyExt;
use relay_server::{
    admission::{
        parse_issue_invite_cli, run_issue_invite, MAX_ACTIVE_ADMISSION_INVITES,
        MAX_ACTIVE_PHYSICAL_QR_INVITES,
    },
    db::{init_relay_db_pool, BindParam, RelayDbPool},
    startup_preflight::RelayServerConfig,
    ws_transport::{build_router, RelayAppState},
};
use serde_json::Value;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use test_doubles::{SeededDeterministicRng, VirtualClock};
use tokio::sync::Barrier;
use tower::ServiceExt;

const RELAY_ORIGIN: &str = "https://relay.m22b.example";
const MEDIA_ORIGIN: &str = "https://media.m22b.example";
const CANONICAL_WSS: &str = "wss://relay.m22b.example";

static SANDBOX_SEQ: AtomicU64 = AtomicU64::new(1);

struct RepoLocalSandbox {
    dir: PathBuf,
    db_path: PathBuf,
}

impl RepoLocalSandbox {
    fn new(tag: &str) -> Self {
        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let pid = std::process::id();
        let seq = SANDBOX_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = workspace_root
            .join("target")
            .join("m22b-test-sandboxes")
            .join(format!("{tag}_{pid}_{seq}"));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("relay.db");
        Self { dir, db_path }
    }

    fn sqlite_url(&self) -> String {
        let normalized = self.db_path.to_string_lossy().replace('\\', "/");
        format!("sqlite://{normalized}")
    }
}

impl Drop for RepoLocalSandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn make_config(owner_pk: &str, lnurl_signer_pk: &str) -> RelayServerConfig {
    RelayServerConfig {
        community_slug: "m22b-village".to_string(),
        boot: RelayBootConfig {
            require_relay_membership: true,
            nip42_enforce_read: true,
            nip42_enforce_write: true,
            reject_legacy_nip04: true,
            canonical_wss_url: CANONICAL_WSS.to_string(),
            rate_limiter_enabled: true,
            owner_pubkey_hex64: owner_pk.to_string(),
        },
        blossom_url: MEDIA_ORIGIN.to_string(),
        max_connections_per_pubkey: 5,
        events_per_minute_per_pubkey: 60,
        pre_auth_timeout_secs: 15,
        enforce_blossom_host_header: false,
        allow_shop_manager_in_merchants: true,
        directory_card: DirectoryCard7Fields {
            name: "M22b Admission Test Community".to_string(),
            welcome_summary: "Closed Bitcoin community for admission verification.".to_string(),
            approx_member_count: 42,
            verified_merchant_count: 6,
            supported_languages: vec!["en".to_string(), "sw".to_string()],
            local_currency: "KES".to_string(),
            public_classroom_preview_refs: vec!["btc-101".to_string()],
        },
        lnurl_profile: Some(CommunityLnurlProfileV1 {
            mode: CommunityLnurlMode::SelfHostedCommunityLnurl,
            lnurl_domain: "relay.m22b.example".to_string(),
            nip05_domain: Some("relay.m22b.example".to_string()),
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

#[allow(clippy::too_many_arguments)]
fn sign_nip98_for(
    vault: &SeparatedKeyVault,
    origin: &str,
    method: &str,
    path: &str,
    body_sha: Option<&str>,
    nonce: &str,
    created_at: i64,
    content: &str,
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
        .sign_nostr_event(created_at, 27235, tags, content.to_string(), "t-nip98")
        .unwrap();
    serde_json::to_string(&ev).unwrap()
}

fn assert_admission_security_headers(resp: &axum::response::Response) {
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "ALL /api/v1/admission/* responses (success AND error) MUST emit Cache-Control: no-store"
    );
    assert_eq!(
        resp.headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff"),
        "ALL /api/v1/admission/* responses (success AND error) MUST emit X-Content-Type-Options: nosniff"
    );
}

async fn send_admission_req(
    app: &Router,
    method: Method,
    path: &str,
    auth_header: Option<String>,
    body: String,
    peer_ip: IpAddr,
    xff: Option<&str>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .extension(ConnectInfo(SocketAddr::new(peer_ip, 41234)));
    if let Some(auth) = auth_header {
        builder = builder.header("x-nostr-auth", auth);
    }
    if let Some(forwarded) = xff {
        builder = builder.header("x-forwarded-for", forwarded);
    }
    let resp = app
        .clone()
        .oneshot(builder.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    assert_admission_security_headers(&resp);
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

async fn load_audit_chain(pool: &RelayDbPool) -> Vec<AuditLogEntry> {
    let rows = pool
        .fetch_all(
            "SELECT seq, prev_hash, steward_pubkey, action, target_ref, reason_code, timestamp_unix, entry_hash \
             FROM moderation_audit_log ORDER BY seq ASC",
            &[],
        )
        .await
        .unwrap();
    rows.into_iter()
        .map(|r| AuditLogEntry {
            seq: r.try_get_i64("seq").unwrap() as u64,
            prev_hash: r.try_get_string("prev_hash").unwrap(),
            steward_pubkey: r.try_get_string("steward_pubkey").unwrap(),
            action: r.try_get_string("action").unwrap(),
            target_ref: r.try_get_string("target_ref").unwrap(),
            reason_code: r.try_get_string("reason_code").unwrap(),
            timestamp_unix: r.try_get_i64("timestamp_unix").unwrap(),
            entry_hash: r.try_get_string("entry_hash").unwrap(),
        })
        .collect()
}

fn build_valid_jpeg() -> Vec<u8> {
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
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x55,
    ]);
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

/// `NEG-M22B-01`: Uniform `403 ADMISSION_INVITE_INVALID` anti-enumeration across every failure
/// condition, strict expiry boundary (`now == expires_at_unix` rejected vs `expires_at_unix - 1`
/// accepted), live issuer ban/demotion enforcement, `ProbationMember` stripping on promotion while
/// preserving cohorts/payout pins/delegated shop, and `Cache-Control: no-store` + `nosniff` on ALL responses.
#[tokio::test]
async fn neg_m22b_01_uniform_anti_enumeration_expiry_issuer_authority_and_role_promotion() {
    let sandbox = RepoLocalSandbox::new("neg_m22b_01");
    let pool = init_relay_db_pool(&sandbox.sqlite_url(), "t-01-db")
        .await
        .unwrap();
    let clock = Arc::new(VirtualClock::new(1_700_900_000));
    let rng = Arc::new(SeededDeterministicRng::new(2201));

    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let lnurl = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-lnurl").unwrap();
    let board_admin = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-ba").unwrap();
    let banned_member = SeparatedKeyVault::generate_new(rng.as_ref(), "444444", "t-ban").unwrap();
    let probation_member =
        SeparatedKeyVault::generate_new(rng.as_ref(), "555555", "t-prob").unwrap();
    let shop_delegate =
        SeparatedKeyVault::generate_new(rng.as_ref(), "666666", "t-shop").unwrap();

    let cfg = make_config(owner.nostr_pubkey_hex64(), lnurl.nostr_pubkey_hex64());
    let state = RelayAppState::try_new(
        pool.clone(),
        cfg,
        clock.clone(),
        rng.clone(),
        "t-01-boot",
    )
    .await
    .unwrap();

    state
        .upsert_member(
            board_admin.nostr_pubkey_hex64(),
            &[CommunityRole::BoardAdmin],
            &[],
            false,
            "t-ba",
        )
        .await
        .unwrap();
    state
        .upsert_member(
            banned_member.nostr_pubkey_hex64(),
            &[CommunityRole::Neighbor],
            &[],
            true,
            "t-ban",
        )
        .await
        .unwrap();
    state
        .upsert_member_full(
            probation_member.nostr_pubkey_hex64(),
            &[CommunityRole::ProbationMember],
            &["cohort-alpha".to_string()],
            Some("https://relay.m22b.example/.well-known/lnurlp/probshop"),
            Some(shop_delegate.nostr_pubkey_hex64()),
            false,
            "t-prob",
        )
        .await
        .unwrap();

    let app = build_router(state.clone());
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);

    let mut next_ip_octet = 10u8;
    let mut fresh_xff = || {
        let ip = format!("203.0.113.{next_ip_octet}");
        next_ip_octet = next_ip_octet.wrapping_add(1).max(1);
        ip
    };

    // 1. Unknown invite -> 403 ADMISSION_INVITE_INVALID
    let c1 = SeparatedKeyVault::generate_new(rng.as_ref(), "100001", "t-c1").unwrap();
    let body_unknown = serde_json::json!({"invite_code": "inv_00000000000000000000000000000000"}).to_string();
    let (st, js) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &c1,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(body_unknown.as_bytes())),
            "n-unk",
            clock.now_unix(),
            "",
        )),
        body_unknown,
        loopback,
        Some(&fresh_xff()),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(js, serde_json::json!({"error": "ADMISSION_INVITE_INVALID"}));

    // 2. Malformed JSON + unknown extra JSON field + control-char invite code -> uniform 403 ADMISSION_INVITE_INVALID
    for (idx, bad_body) in [
        "{not-json".to_string(),
        serde_json::json!({"invite_code": "inv_abcd", "extra": 1}).to_string(),
        serde_json::json!({"invite_code": "   "}).to_string(),
        serde_json::json!({"invite_code": "inv_bad\ncode"}).to_string(),
    ]
    .into_iter()
    .enumerate()
    {
        let actor = SeparatedKeyVault::generate_new(rng.as_ref(), "100002", "t-bad").unwrap();
        let (st, js) = send_admission_req(
            &app,
            Method::POST,
            "/api/v1/admission/redeem",
            Some(sign_nip98_for(
                &actor,
                RELAY_ORIGIN,
                "POST",
                "/api/v1/admission/redeem",
                Some(&sha256_hex(bad_body.as_bytes())),
                &format!("n-mal-{idx}"),
                clock.now_unix(),
                "",
            )),
            bad_body,
            loopback,
            Some(&fresh_xff()),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(js, serde_json::json!({"error": "ADMISSION_INVITE_INVALID"}));
    }

    // 3. Exact expiry boundary: `expires_at_unix - 1` accepted, `now == expires_at_unix` rejected!
    let inv_boundary = state
        .issue_admission_invite_for_steward(
            owner.nostr_pubkey_hex64(),
            CommunityRole::Neighbor,
            2,
            300,
            "t-exp",
        )
        .await
        .unwrap();
    let c_before = SeparatedKeyVault::generate_new(rng.as_ref(), "100003", "t-bef").unwrap();
    let c_at = SeparatedKeyVault::generate_new(rng.as_ref(), "100004", "t-at").unwrap();
    clock.set_now_unix(inv_boundary.expires_at_unix - 1);
    let body_b = serde_json::json!({"invite_code": inv_boundary.invite_code.as_str()}).to_string();
    let (st_ok, js_ok) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &c_before,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(body_b.as_bytes())),
            "n-bef",
            clock.now_unix(),
            "",
        )),
        body_b.clone(),
        loopback,
        Some(&fresh_xff()),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(js_ok, serde_json::json!({"admitted": true, "role": "neighbor"}));

    // Advance exactly 1 second -> `now == expires_at_unix` MUST fail closed!
    clock.set_now_unix(inv_boundary.expires_at_unix);
    let (st_exp, js_exp) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &c_at,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(body_b.as_bytes())),
            "n-at",
            clock.now_unix(),
            "",
        )),
        body_b,
        loopback,
        Some(&fresh_xff()),
    )
    .await;
    assert_eq!(st_exp, StatusCode::FORBIDDEN);
    assert_eq!(js_exp, serde_json::json!({"error": "ADMISSION_INVITE_INVALID"}));

    // 4. Duplicate self-claim on `max_uses = 2` -> 403 without consuming slot 2; 2nd user succeeds; 3rd user exhausted -> 403
    let inv_two = state
        .issue_admission_invite_for_steward(
            owner.nostr_pubkey_hex64(),
            CommunityRole::Neighbor,
            2,
            3600,
            "t-two",
        )
        .await
        .unwrap();
    let u_a = SeparatedKeyVault::generate_new(rng.as_ref(), "100005", "t-ua").unwrap();
    let u_b = SeparatedKeyVault::generate_new(rng.as_ref(), "100006", "t-ub").unwrap();
    let u_c = SeparatedKeyVault::generate_new(rng.as_ref(), "100007", "t-uc").unwrap();
    let body_two = serde_json::json!({"invite_code": inv_two.invite_code.as_str()}).to_string();

    let (st, _) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &u_a,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(body_two.as_bytes())),
            "n-ua-1",
            clock.now_unix(),
            "",
        )),
        body_two.clone(),
        loopback,
        Some(&fresh_xff()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Duplicate self-claim -> 403 ADMISSION_INVITE_INVALID
    let (st_dup, js_dup) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &u_a,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(body_two.as_bytes())),
            "n-ua-2",
            clock.now_unix(),
            "",
        )),
        body_two.clone(),
        loopback,
        Some(&fresh_xff()),
    )
    .await;
    assert_eq!(st_dup, StatusCode::FORBIDDEN);
    assert_eq!(js_dup, serde_json::json!({"error": "ADMISSION_INVITE_INVALID"}));

    // Slot 2 still available for distinct u_b -> 200 OK
    let (st_b, _) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &u_b,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(body_two.as_bytes())),
            "n-ub-1",
            clock.now_unix(),
            "",
        )),
        body_two.clone(),
        loopback,
        Some(&fresh_xff()),
    )
    .await;
    assert_eq!(st_b, StatusCode::OK);

    // Exhausted -> u_c gets 403 ADMISSION_INVITE_INVALID
    let (st_ex, js_ex) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &u_c,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(body_two.as_bytes())),
            "n-uc-1",
            clock.now_unix(),
            "",
        )),
        body_two,
        loopback,
        Some(&fresh_xff()),
    )
    .await;
    assert_eq!(st_ex, StatusCode::FORBIDDEN);
    assert_eq!(js_ex, serde_json::json!({"error": "ADMISSION_INVITE_INVALID"}));

    // 5. Revoked invite -> 403 ADMISSION_INVITE_INVALID
    let inv_rev = state
        .issue_admission_invite_for_steward(
            owner.nostr_pubkey_hex64(),
            CommunityRole::Neighbor,
            5,
            3600,
            "t-rev",
        )
        .await
        .unwrap();
    let rev_path = format!("/api/v1/admission/invites/{}", inv_rev.code_sha256);
    let (st_del, _) = send_admission_req(
        &app,
        Method::DELETE,
        &rev_path,
        Some(sign_nip98_for(
            &owner,
            RELAY_ORIGIN,
            "DELETE",
            &rev_path,
            None,
            "n-rev-del",
            clock.now_unix(),
            "",
        )),
        String::new(),
        loopback,
        Some(&fresh_xff()),
    )
    .await;
    assert_eq!(st_del, StatusCode::OK);
    let body_rev = serde_json::json!({"invite_code": inv_rev.invite_code.as_str()}).to_string();
    let (st_r, js_r) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &u_c,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(body_rev.as_bytes())),
            "n-rev-try",
            clock.now_unix(),
            "",
        )),
        body_rev,
        loopback,
        Some(&fresh_xff()),
    )
    .await;
    assert_eq!(st_r, StatusCode::FORBIDDEN);
    assert_eq!(js_r, serde_json::json!({"error": "ADMISSION_INVITE_INVALID"}));

    // 6. Banned member & LNURL signer pubkey collision -> uniform 403, NEVER unbanned or admitted!
    let inv_valid = state
        .issue_admission_invite_for_steward(
            owner.nostr_pubkey_hex64(),
            CommunityRole::Neighbor,
            5,
            3600,
            "t-val",
        )
        .await
        .unwrap();
    let body_val = serde_json::json!({"invite_code": inv_valid.invite_code.as_str()}).to_string();

    let (st_ban, js_ban) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &banned_member,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(body_val.as_bytes())),
            "n-ban-try",
            clock.now_unix(),
            "",
        )),
        body_val.clone(),
        loopback,
        Some(&fresh_xff()),
    )
    .await;
    assert_eq!(st_ban, StatusCode::FORBIDDEN);
    assert_eq!(js_ban, serde_json::json!({"error": "ADMISSION_INVITE_INVALID"}));
    let is_still_banned = pool
        .fetch_scalar_i64(
            "SELECT is_banned FROM community_members WHERE pubkey_hex64 = ?1",
            &[BindParam::Text(banned_member.nostr_pubkey_hex64())],
        )
        .await
        .unwrap();
    assert_eq!(is_still_banned, 1, "banned member MUST NEVER be unbanned via invite redeem");
    assert!(state
        .subscriptions
        .get_member_acl(banned_member.nostr_pubkey_hex64())
        .is_none());

    let (st_ln, js_ln) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &lnurl,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(body_val.as_bytes())),
            "n-ln-try",
            clock.now_unix(),
            "",
        )),
        body_val.clone(),
        loopback,
        Some(&fresh_xff()),
    )
    .await;
    assert_eq!(st_ln, StatusCode::FORBIDDEN);
    assert_eq!(js_ln, serde_json::json!({"error": "ADMISSION_INVITE_INVALID"}));
    assert!(state
        .subscriptions
        .get_member_acl(lnurl.nostr_pubkey_hex64())
        .is_none());

    // 7. Live issuer authority enforcement (`SEC-M22B-SPEC-02`):
    //    BoardAdmin issues `verified_merchant` invite -> BoardAdmin demoted to `Moderator` -> redeem fails & rolls back `uses = 0`!
    let inv_ba = state
        .issue_admission_invite_for_steward(
            board_admin.nostr_pubkey_hex64(),
            CommunityRole::VerifiedMerchant,
            2,
            3600,
            "t-ba-iss",
        )
        .await
        .unwrap();
    state
        .upsert_member(
            board_admin.nostr_pubkey_hex64(),
            &[CommunityRole::Moderator],
            &[],
            false,
            "t-ba-demote",
        )
        .await
        .unwrap();
    let body_ba = serde_json::json!({"invite_code": inv_ba.invite_code.as_str()}).to_string();
    let (st_dem, js_dem) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &u_c,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(body_ba.as_bytes())),
            "n-ba-dem",
            clock.now_unix(),
            "",
        )),
        body_ba.clone(),
        loopback,
        Some(&fresh_xff()),
    )
    .await;
    assert_eq!(st_dem, StatusCode::FORBIDDEN);
    assert_eq!(js_dem, serde_json::json!({"error": "ADMISSION_INVITE_INVALID"}));
    let uses_after_rollback = pool
        .fetch_scalar_i64(
            "SELECT uses FROM admission_invites WHERE code_sha256 = ?1",
            &[BindParam::Text(&inv_ba.code_sha256)],
        )
        .await
        .unwrap();
    assert_eq!(uses_after_rollback, 0, "failed live issuer authority check MUST roll back uses");

    // Demoted Moderator issues a valid Neighbor invite, then gets BANNED -> redeem MUST still fail!
    let inv_ba_ban = state
        .issue_admission_invite_for_steward(
            board_admin.nostr_pubkey_hex64(),
            CommunityRole::Neighbor,
            2,
            3600,
            "t-ba-iss-2",
        )
        .await
        .unwrap();
    state
        .revoke_member_access_live(
            board_admin.nostr_pubkey_hex64(),
            &[],
            &[],
            true,
            None,
            "t-ba-ban",
        )
        .await
        .unwrap();
    let body_ba2 = serde_json::json!({"invite_code": inv_ba_ban.invite_code.as_str()}).to_string();
    let (st_iban, js_iban) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &u_c,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(body_ba2.as_bytes())),
            "n-ba-ban",
            clock.now_unix(),
            "",
        )),
        body_ba2,
        loopback,
        Some(&fresh_xff()),
    )
    .await;
    assert_eq!(st_iban, StatusCode::FORBIDDEN);
    assert_eq!(js_iban, serde_json::json!({"error": "ADMISSION_INVITE_INVALID"}));

    // 8. `ProbationMember` promotion strips `ProbationMember` while preserving cohorts, payout pin & delegated shop!
    let (st_prom, js_prom) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &probation_member,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(body_val.as_bytes())),
            "n-prob-prom",
            clock.now_unix(),
            "",
        )),
        body_val,
        loopback,
        Some(&fresh_xff()),
    )
    .await;
    assert_eq!(st_prom, StatusCode::OK);
    assert_eq!(js_prom, serde_json::json!({"admitted": true, "role": "neighbor"}));

    let row = pool
        .fetch_optional(
            "SELECT roles_json, enrolled_cohorts_json, pinned_payout_target, delegated_shop_pubkey \
             FROM community_members WHERE pubkey_hex64 = ?1",
            &[BindParam::Text(probation_member.nostr_pubkey_hex64())],
        )
        .await
        .unwrap()
        .unwrap();
    let roles: Vec<CommunityRole> =
        serde_json::from_str(&row.try_get_string("roles_json").unwrap()).unwrap();
    assert!(roles.contains(&CommunityRole::Neighbor));
    assert!(
        !roles.contains(&CommunityRole::ProbationMember),
        "ProbationMember MUST be stripped upon promotion to Neighbor"
    );
    assert_eq!(
        row.try_get_string("enrolled_cohorts_json").unwrap(),
        "[\"cohort-alpha\"]"
    );
    assert_eq!(
        row.try_get_opt_string("pinned_payout_target").unwrap().as_deref(),
        Some("https://relay.m22b.example/.well-known/lnurlp/probshop")
    );
    assert_eq!(
        row.try_get_opt_string("delegated_shop_pubkey").unwrap().as_deref(),
        Some(shop_delegate.nostr_pubkey_hex64())
    );

    let chain = load_audit_chain(&pool).await;
    verify_audit_chain(&chain, "t-01-chain").unwrap();

    drop(app);
    drop(state);
    pool.close().await;
}

/// `NEG-M22B-02`: Concurrent TOCTOU race (`tokio::sync::Barrier::new(8)` with 8 distinct pubkeys
/// & 8 distinct client IPs against `max_uses = 1` -> strictly `1 × 200 OK` + `7 × 403`, `uses == 1`,
/// `1` claim row, verified audit chain) + concurrent ban vs redeem RAM ACL lock-safety (`SEC-M22B-SPEC-03`).
#[tokio::test]
async fn neg_m22b_02_concurrent_toctou_race_and_ban_vs_redeem_acl_lock_safety() {
    let sandbox = RepoLocalSandbox::new("neg_m22b_02");
    let pool = init_relay_db_pool(&sandbox.sqlite_url(), "t-02-db")
        .await
        .unwrap();
    let clock = Arc::new(VirtualClock::new(1_700_910_000));
    let rng = Arc::new(SeededDeterministicRng::new(2202));

    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let lnurl = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-lnurl").unwrap();
    let cfg = make_config(owner.nostr_pubkey_hex64(), lnurl.nostr_pubkey_hex64());
    let state = RelayAppState::try_new(
        pool.clone(),
        cfg,
        clock.clone(),
        rng.clone(),
        "t-02-boot",
    )
    .await
    .unwrap();
    let app = build_router(state.clone());

    let single_use = state
        .issue_admission_invite_for_steward(
            owner.nostr_pubkey_hex64(),
            CommunityRole::Neighbor,
            1,
            3600,
            "t-02-iss",
        )
        .await
        .unwrap();
    let body = serde_json::json!({"invite_code": single_use.invite_code.as_str()}).to_string();
    let body_sha = sha256_hex(body.as_bytes());
    let barrier = Arc::new(Barrier::new(8));

    let mut handles = Vec::with_capacity(8);
    for i in 0..8usize {
        let claimant =
            SeparatedKeyVault::generate_new(rng.as_ref(), "200001", &format!("t-race-{i}"))
                .unwrap();
        let auth = sign_nip98_for(
            &claimant,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&body_sha),
            &format!("race-nonce-{i}"),
            clock.now_unix(),
            "",
        );
        let app_c = app.clone();
        let body_c = body.clone();
        let barrier_c = barrier.clone();
        let xff = format!("198.51.100.{}", 10 + i);
        handles.push(tokio::spawn(async move {
            barrier_c.wait().await;
            send_admission_req(
                &app_c,
                Method::POST,
                "/api/v1/admission/redeem",
                Some(auth),
                body_c,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Some(&xff),
            )
            .await
        }));
    }

    let mut ok_count = 0usize;
    let mut forbidden_count = 0usize;
    for h in handles {
        let (st, js) = h.await.unwrap();
        match st {
            StatusCode::OK => {
                assert_eq!(js, serde_json::json!({"admitted": true, "role": "neighbor"}));
                ok_count += 1;
            }
            StatusCode::FORBIDDEN => {
                assert_eq!(js, serde_json::json!({"error": "ADMISSION_INVITE_INVALID"}));
                forbidden_count += 1;
            }
            other => panic!("unexpected race status {other} body={js}"),
        }
    }
    assert_eq!(ok_count, 1, "strictly 1 claimant MUST win a max_uses=1 invite");
    assert_eq!(forbidden_count, 7, "all 7 losing claimants MUST get uniform 403");

    let db_uses = pool
        .fetch_scalar_i64(
            "SELECT uses FROM admission_invites WHERE code_sha256 = ?1",
            &[BindParam::Text(&single_use.code_sha256)],
        )
        .await
        .unwrap();
    let db_claims = pool
        .fetch_scalar_i64(
            "SELECT COUNT(*) FROM admission_invite_claims WHERE code_sha256 = ?1",
            &[BindParam::Text(&single_use.code_sha256)],
        )
        .await
        .unwrap();
    assert_eq!(db_uses, 1);
    assert_eq!(db_claims, 1);

    let chain = load_audit_chain(&pool).await;
    verify_audit_chain(&chain, "t-02-chain").unwrap();

    // Concurrent ban vs redeem lock-safety (`SEC-M22B-SPEC-03`):
    // Repeat across 6 deterministic rounds -> RAM ACL MUST match DB `is_banned` with ZERO resurrection!
    for round in 0..6usize {
        let target = SeparatedKeyVault::generate_new(
            rng.as_ref(),
            "200009",
            &format!("t-banrace-{round}"),
        )
        .unwrap();
        let target_pk = target.nostr_pubkey_hex64().to_string();
        state
            .upsert_member(&target_pk, &[CommunityRole::ProbationMember], &[], false, "t-pre")
            .await
            .unwrap();
        let inv = state
            .issue_admission_invite_for_steward(
                owner.nostr_pubkey_hex64(),
                CommunityRole::Neighbor,
                1,
                3600,
                &format!("t-banrace-inv-{round}"),
            )
            .await
            .unwrap();
        let r_body = serde_json::json!({"invite_code": inv.invite_code.as_str()}).to_string();
        let r_auth = sign_nip98_for(
            &target,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(r_body.as_bytes())),
            &format!("banrace-n-{round}"),
            clock.now_unix(),
            "",
        );

        let b2 = Arc::new(Barrier::new(2));
        let b2_a = b2.clone();
        let b2_b = b2.clone();
        let app_c = app.clone();
        let state_c = state.clone();
        let target_pk_c = target_pk.clone();
        let xff = format!("203.0.113.{}", 100 + round);

        let t_redeem = tokio::spawn(async move {
            b2_a.wait().await;
            send_admission_req(
                &app_c,
                Method::POST,
                "/api/v1/admission/redeem",
                Some(r_auth),
                r_body,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Some(&xff),
            )
            .await
        });
        let t_ban = tokio::spawn(async move {
            b2_b.wait().await;
            state_c
                .revoke_member_access_live(&target_pk_c, &[], &[], true, None, "t-race-ban")
                .await
                .unwrap();
        });

        let (redeem_res, ban_res) = tokio::join!(t_redeem, t_ban);
        let (_st, _js) = redeem_res.unwrap();
        ban_res.unwrap();

        let is_banned = pool
            .fetch_scalar_i64(
                "SELECT is_banned FROM community_members WHERE pubkey_hex64 = ?1",
                &[BindParam::Text(&target_pk)],
            )
            .await
            .unwrap();
        assert_eq!(is_banned, 1, "DB must preserve ban across concurrent ban/redeem");
        assert!(
            state.subscriptions.get_member_acl(&target_pk).is_none(),
            "RAM ACL MUST NEVER resurrect a banned member (round {round})"
        );
    }

    drop(app);
    drop(state);
    pool.close().await;
}

/// `NEG-M22B-03`: Dual bounded rate limiter (5 fails in 900s -> 6th `429 ADMISSION_RATE_LIMITED`
/// independently by `actor_pubkey` across distinct IPs AND by `client_ip` across distinct pubkeys),
/// `VirtualClock` backward-drift safety + `+901 s` recovery, untrusted-peer `X-Forwarded-For`
/// spoofing ignored, and isolated non-member `admission_auth_replay` leaving `blossom_auth_replay == 0`.
#[tokio::test]
async fn neg_m22b_03_dual_rate_limiter_drift_spoofing_and_isolated_replay_cache() {
    let sandbox = RepoLocalSandbox::new("neg_m22b_03");
    let pool = init_relay_db_pool(&sandbox.sqlite_url(), "t-03-db")
        .await
        .unwrap();
    let clock = Arc::new(VirtualClock::new(1_700_920_000));
    let rng = Arc::new(SeededDeterministicRng::new(2203));

    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let lnurl = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-lnurl").unwrap();
    let cfg = make_config(owner.nostr_pubkey_hex64(), lnurl.nostr_pubkey_hex64());
    let state = RelayAppState::try_new(
        pool.clone(),
        cfg,
        clock.clone(),
        rng.clone(),
        "t-03-boot",
    )
    .await
    .unwrap();
    let app = build_router(state.clone());
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);

    let good_invite = state
        .issue_admission_invite_for_steward(
            owner.nostr_pubkey_hex64(),
            CommunityRole::Neighbor,
            20,
            7200,
            "t-03-good",
        )
        .await
        .unwrap();
    let good_body = serde_json::json!({"invite_code": good_invite.invite_code.as_str()}).to_string();

    // A. Per-`actor_pubkey` rate limit across 6 DISTINCT IPs (including unknown code, malformed JSON, AND replay hit!)
    let actor_a = SeparatedKeyVault::generate_new(rng.as_ref(), "300001", "t-act-a").unwrap();
    let bad_code_body =
        serde_json::json!({"invite_code": "inv_11111111111111111111111111111111"}).to_string();
    let replay_auth = sign_nip98_for(
        &actor_a,
        RELAY_ORIGIN,
        "POST",
        "/api/v1/admission/redeem",
        Some(&sha256_hex(bad_code_body.as_bytes())),
        "a-replay-1",
        clock.now_unix(),
        "",
    );
    // Fail #1: unknown code
    let (s1, _) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(replay_auth.clone()),
        bad_code_body.clone(),
        loopback,
        Some("198.51.100.1"),
    )
    .await;
    assert_eq!(s1, StatusCode::FORBIDDEN);
    // Fail #2: NIP-98 replay hit -> 401 AND counts toward dual rate limiter!
    let (s2, j2) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(replay_auth),
        bad_code_body.clone(),
        loopback,
        Some("198.51.100.2"),
    )
    .await;
    assert_eq!(s2, StatusCode::UNAUTHORIZED);
    assert_eq!(j2, serde_json::json!({"error": "RELAY_AUTH_CHALLENGE_FAILED"}));
    // Fail #3: malformed JSON -> 403 AND counts toward dual rate limiter!
    let mal_body = "{malformed".to_string();
    let (s3, _) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &actor_a,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(mal_body.as_bytes())),
            "a-mal-3",
            clock.now_unix(),
            "",
        )),
        mal_body,
        loopback,
        Some("198.51.100.3"),
    )
    .await;
    assert_eq!(s3, StatusCode::FORBIDDEN);
    // Fails #4 and #5: unknown codes on fresh IPs
    for (idx, ip) in [(4usize, "198.51.100.4"), (5usize, "198.51.100.5")] {
        let (st, _) = send_admission_req(
            &app,
            Method::POST,
            "/api/v1/admission/redeem",
            Some(sign_nip98_for(
                &actor_a,
                RELAY_ORIGIN,
                "POST",
                "/api/v1/admission/redeem",
                Some(&sha256_hex(bad_code_body.as_bytes())),
                &format!("a-bad-{idx}"),
                clock.now_unix(),
                "",
            )),
            bad_code_body.clone(),
            loopback,
            Some(ip),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    // Proof of replay-cache isolation: non-member redeem traffic NEVER touches `blossom_auth_replay`!
    assert!(state.admission_auth_replay_len() >= 4);
    assert_eq!(
        state.blossom_auth_replay_len(),
        0,
        "non-member /admission/redeem traffic MUST NEVER pollute blossom_auth_replay"
    );

    // 6th attempt by actor_a from a 6th distinct IP EVEN WITH VALID INVITE -> 429 ADMISSION_RATE_LIMITED!
    let (s6, j6) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &actor_a,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(good_body.as_bytes())),
            "a-6th-blocked",
            clock.now_unix(),
            "",
        )),
        good_body.clone(),
        loopback,
        Some("198.51.100.6"),
    )
    .await;
    assert_eq!(s6, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(j6, serde_json::json!({"error": "ADMISSION_RATE_LIMITED"}));

    // Backward clock drift (-15 s) MUST remain rate-limited safely (no panic, no premature reset!)
    let base_now = clock.now_unix();
    clock.set_now_unix(base_now - 15);
    let (s_drift, j_drift) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &actor_a,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(good_body.as_bytes())),
            "a-drift-blocked",
            clock.now_unix(),
            "",
        )),
        good_body.clone(),
        loopback,
        Some("198.51.100.7"),
    )
    .await;
    assert_eq!(s_drift, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(j_drift, serde_json::json!({"error": "ADMISSION_RATE_LIMITED"}));

    // B. Per-`client_ip` rate limit across 5 distinct pubkeys on IP 198.51.100.44 -> 6th distinct pubkey gets 429!
    clock.set_now_unix(base_now);
    for i in 0..5usize {
        let distinct_pk =
            SeparatedKeyVault::generate_new(rng.as_ref(), "300010", &format!("t-ip-{i}")).unwrap();
        let (st, _) = send_admission_req(
            &app,
            Method::POST,
            "/api/v1/admission/redeem",
            Some(sign_nip98_for(
                &distinct_pk,
                RELAY_ORIGIN,
                "POST",
                "/api/v1/admission/redeem",
                Some(&sha256_hex(bad_code_body.as_bytes())),
                &format!("ip-bad-{i}"),
                clock.now_unix(),
                "",
            )),
            bad_code_body.clone(),
            loopback,
            Some("198.51.100.44"),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
    let pk_6th = SeparatedKeyVault::generate_new(rng.as_ref(), "300016", "t-ip-6").unwrap();
    let (s_ip6, j_ip6) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &pk_6th,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(good_body.as_bytes())),
            "ip-6-blocked",
            clock.now_unix(),
            "",
        )),
        good_body.clone(),
        loopback,
        Some("198.51.100.44"),
    )
    .await;
    assert_eq!(s_ip6, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(j_ip6, serde_json::json!({"error": "ADMISSION_RATE_LIMITED"}));

    // Same pubkey on a clean IP succeeds immediately!
    let (s_clean_ip, _) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &pk_6th,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(good_body.as_bytes())),
            "ip-6-clean",
            clock.now_unix(),
            "",
        )),
        good_body.clone(),
        loopback,
        Some("198.51.100.45"),
    )
    .await;
    assert_eq!(s_clean_ip, StatusCode::OK);

    // C. Untrusted-peer `X-Forwarded-For` spoofing ignored:
    //    Non-loopback peer `198.51.100.99` sends rotating `X-Forwarded-For` -> all 5 bucket under `198.51.100.99` -> 6th gets 429!
    let untrusted_peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
    for i in 0..5usize {
        let pk = SeparatedKeyVault::generate_new(rng.as_ref(), "300020", &format!("t-sp-{i}"))
            .unwrap();
        let spoof_xff = format!("203.0.113.{}", 200 + i);
        let (st, _) = send_admission_req(
            &app,
            Method::POST,
            "/api/v1/admission/redeem",
            Some(sign_nip98_for(
                &pk,
                RELAY_ORIGIN,
                "POST",
                "/api/v1/admission/redeem",
                Some(&sha256_hex(bad_code_body.as_bytes())),
                &format!("sp-bad-{i}"),
                clock.now_unix(),
                "",
            )),
            bad_code_body.clone(),
            untrusted_peer,
            Some(&spoof_xff),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
    let pk_sp6 = SeparatedKeyVault::generate_new(rng.as_ref(), "300026", "t-sp-6").unwrap();
    let (s_sp6, j_sp6) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &pk_sp6,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(good_body.as_bytes())),
            "sp-6-blocked",
            clock.now_unix(),
            "",
        )),
        good_body.clone(),
        untrusted_peer,
        Some("203.0.113.250"),
    )
    .await;
    assert_eq!(s_sp6, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(j_sp6, serde_json::json!({"error": "ADMISSION_RATE_LIMITED"}));

    // D. After `+901 s` on `VirtualClock`, actor_a recovers cleanly and redeems valid invite!
    clock.set_now_unix(base_now + 901);
    let (s_rec, j_rec) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &actor_a,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(good_body.as_bytes())),
            "a-recovered",
            clock.now_unix(),
            "",
        )),
        good_body,
        loopback,
        Some("198.51.100.8"),
    )
    .await;
    assert_eq!(s_rec, StatusCode::OK);
    assert_eq!(j_rec, serde_json::json!({"admitted": true, "role": "neighbor"}));

    let (actors, ips) = state.admission_claim_limiter_counts();
    assert!(actors <= 4096 && ips <= 4096);

    drop(app);
    drop(state);
    pool.close().await;
}

/// `NEG-M22B-04`: NIP-98 binding & replay defense (`raw_hdr > 4_096 B` rejected pre-parse,
/// non-empty `content` rejected, wrong method/origin/path/body SHA-256 returning
/// `RelayAuthChallengeFailed` on admission while preserving `BlossomHashMismatch` on Blossom,
/// `±60 s` accepted vs `±61 s` rejected, forged Schnorr sig, and replay eviction after `+121 s`).
#[tokio::test]
async fn neg_m22b_04_nip98_binding_limits_skew_and_replay_eviction() {
    let sandbox = RepoLocalSandbox::new("neg_m22b_04");
    let pool = init_relay_db_pool(&sandbox.sqlite_url(), "t-04-db")
        .await
        .unwrap();
    let clock = Arc::new(VirtualClock::new(1_700_930_000));
    let rng = Arc::new(SeededDeterministicRng::new(2204));

    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let lnurl = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-lnurl").unwrap();
    let cfg = make_config(owner.nostr_pubkey_hex64(), lnurl.nostr_pubkey_hex64());
    let state = RelayAppState::try_new(
        pool.clone(),
        cfg,
        clock.clone(),
        rng.clone(),
        "t-04-boot",
    )
    .await
    .unwrap();
    let app = build_router(state.clone());
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);

    let inv = state
        .issue_admission_invite_for_steward(
            owner.nostr_pubkey_hex64(),
            CommunityRole::Neighbor,
            10,
            7200,
            "t-04-inv",
        )
        .await
        .unwrap();
    let body = serde_json::json!({"invite_code": inv.invite_code.as_str()}).to_string();
    let body_sha = sha256_hex(body.as_bytes());
    let mut ip_seq = 1u8;
    let mut next_ip = || {
        ip_seq += 1;
        format!("198.51.100.{ip_seq}")
    };

    // 1. `raw_hdr > 4_096 B` rejected pre-parse with 401 RELAY_AUTH_CHALLENGE_FAILED
    let oversized_hdr = "x".repeat(4_097);
    let (st, js) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(oversized_hdr),
        body.clone(),
        loopback,
        Some(&next_ip()),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(js, serde_json::json!({"error": "RELAY_AUTH_CHALLENGE_FAILED"}));

    // 2. Non-empty `content` rejected -> 401
    let c_content = SeparatedKeyVault::generate_new(rng.as_ref(), "400001", "t-c1").unwrap();
    let (st, js) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &c_content,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&body_sha),
            "n-nonempty",
            clock.now_unix(),
            "unexpected-body",
        )),
        body.clone(),
        loopback,
        Some(&next_ip()),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(js, serde_json::json!({"error": "RELAY_AUTH_CHALLENGE_FAILED"}));

    // 3. Wrong method, wrong origin, wrong path, wrong body SHA-256 -> ALL 401 RELAY_AUTH_CHALLENGE_FAILED
    let wrong_cases = [
        ("GET", RELAY_ORIGIN, "/api/v1/admission/redeem", body_sha.clone()),
        ("POST", "https://evil.example", "/api/v1/admission/redeem", body_sha.clone()),
        ("POST", RELAY_ORIGIN, "/api/v1/admission/invites", body_sha.clone()),
        ("POST", RELAY_ORIGIN, "/api/v1/admission/redeem", "f".repeat(64)),
    ];
    for (idx, (m, orig, p, sha)) in wrong_cases.into_iter().enumerate() {
        let actor =
            SeparatedKeyVault::generate_new(rng.as_ref(), "400002", &format!("t-w-{idx}"))
                .unwrap();
        let (st, js) = send_admission_req(
            &app,
            Method::POST,
            "/api/v1/admission/redeem",
            Some(sign_nip98_for(
                &actor,
                orig,
                m,
                p,
                Some(&sha),
                &format!("n-w-{idx}"),
                clock.now_unix(),
                "",
            )),
            body.clone(),
            loopback,
            Some(&next_ip()),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert_eq!(js, serde_json::json!({"error": "RELAY_AUTH_CHALLENGE_FAILED"}));
    }

    // 4. Blossom body SHA-256 mismatch MUST still return `401 BLOSSOM_HASH_MISMATCH` (`QA-M22B-03`)!
    let jpeg = build_valid_jpeg();
    let bad_blossom_auth = sign_nip98_for(
        &owner,
        MEDIA_ORIGIN,
        "PUT",
        "/blossom/upload",
        Some(&"a".repeat(64)),
        "n-blossom-mismatch",
        clock.now_unix(),
        "",
    );
    let bl_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blossom/upload")
                .header(header::CONTENT_TYPE, "image/jpeg")
                .header("x-blossom-class", "B-1")
                .header("x-nostr-auth", bad_blossom_auth)
                .body(Body::from(jpeg))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bl_resp.status(), StatusCode::UNAUTHORIZED);
    let bl_json: Value = serde_json::from_slice(
        &bl_resp.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert_eq!(bl_json, serde_json::json!({"error": "BLOSSOM_HASH_MISMATCH"}));

    // 5. Skew boundaries: +61s and -61s rejected (401); +60s and -60s accepted (200)!
    let now = clock.now_unix();
    for (idx, delta) in [(0usize, 61i64), (1usize, -61i64)] {
        let actor =
            SeparatedKeyVault::generate_new(rng.as_ref(), "400010", &format!("t-sk-bad-{idx}"))
                .unwrap();
        let (st, _) = send_admission_req(
            &app,
            Method::POST,
            "/api/v1/admission/redeem",
            Some(sign_nip98_for(
                &actor,
                RELAY_ORIGIN,
                "POST",
                "/api/v1/admission/redeem",
                Some(&body_sha),
                &format!("n-sk-bad-{idx}"),
                now + delta,
                "",
            )),
            body.clone(),
            loopback,
            Some(&next_ip()),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
    for (idx, delta) in [(0usize, 60i64), (1usize, -60i64)] {
        let actor =
            SeparatedKeyVault::generate_new(rng.as_ref(), "400012", &format!("t-sk-ok-{idx}"))
                .unwrap();
        let (st, _) = send_admission_req(
            &app,
            Method::POST,
            "/api/v1/admission/redeem",
            Some(sign_nip98_for(
                &actor,
                RELAY_ORIGIN,
                "POST",
                "/api/v1/admission/redeem",
                Some(&body_sha),
                &format!("n-sk-ok-{idx}"),
                now + delta,
                "",
            )),
            body.clone(),
            loopback,
            Some(&next_ip()),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    // 6. Forged Schnorr signature rejected -> 401
    let c_forge = SeparatedKeyVault::generate_new(rng.as_ref(), "400020", "t-forge").unwrap();
    let valid_hdr = sign_nip98_for(
        &c_forge,
        RELAY_ORIGIN,
        "POST",
        "/api/v1/admission/redeem",
        Some(&body_sha),
        "n-forge",
        clock.now_unix(),
        "",
    );
    let mut forged_val: Value = serde_json::from_str(&valid_hdr).unwrap();
    forged_val["sig"] = Value::String("0".repeat(128));
    let (st_f, _) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(forged_val.to_string()),
        body.clone(),
        loopback,
        Some(&next_ip()),
    )
    .await;
    assert_eq!(st_f, StatusCode::UNAUTHORIZED);

    // 7. Replay rejected immediately, AND old entries evicted cleanly after `+121 s`!
    let c_rep = SeparatedKeyVault::generate_new(rng.as_ref(), "400021", "t-rep").unwrap();
    let rep_hdr = sign_nip98_for(
        &c_rep,
        RELAY_ORIGIN,
        "POST",
        "/api/v1/admission/redeem",
        Some(&body_sha),
        "n-rep-1",
        clock.now_unix(),
        "",
    );
    let (st_1, _) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(rep_hdr.clone()),
        body.clone(),
        loopback,
        Some(&next_ip()),
    )
    .await;
    assert_eq!(st_1, StatusCode::OK);
    let (st_2, _) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(rep_hdr),
        body.clone(),
        loopback,
        Some(&next_ip()),
    )
    .await;
    assert_eq!(st_2, StatusCode::UNAUTHORIZED);
    assert!(state.admission_auth_replay_len() >= 3);

    // Advance +121 s and submit one fresh auth -> expired entries are pruned so len drops to 1!
    clock.advance_seconds(121);
    let c_fresh = SeparatedKeyVault::generate_new(rng.as_ref(), "400022", "t-fresh").unwrap();
    let (st_fresh, _) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &c_fresh,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&body_sha),
            "n-fresh-after-121",
            clock.now_unix(),
            "",
        )),
        body,
        loopback,
        Some(&next_ip()),
    )
    .await;
    assert_eq!(st_fresh, StatusCode::OK);
    assert_eq!(
        state.admission_auth_replay_len(),
        1,
        "expired replay cache entries MUST evict cleanly after +121 s"
    );

    drop(app);
    drop(state);
    pool.close().await;
}

/// `NEG-M22B-05`: Steward AuthZ hierarchy, duplicate `DELETE` 404 / 0 duplicate audit rows,
/// forbidden roles `400`, `MAX_ACTIVE_ADMISSION_INVITES = 1_000` cap, zero plaintext `inv_` on disk,
/// verified audit chain, injectable CLI parser/runner, AND black-box `CARGO_BIN_EXE_relay-server`
/// subprocess tests in repo-local RAII `target/m22b-test-sandboxes/<id>`.
#[tokio::test]
async fn neg_m22b_05_steward_rbac_active_cap_zero_plaintext_and_cli_subprocess() {
    let sandbox = RepoLocalSandbox::new("neg_m22b_05");
    let pool = init_relay_db_pool(&sandbox.sqlite_url(), "t-05-db")
        .await
        .unwrap();
    let clock = Arc::new(VirtualClock::new(1_700_940_000));
    let rng = Arc::new(SeededDeterministicRng::new(2205));

    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let lnurl = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-lnurl").unwrap();
    let board_admin = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-ba").unwrap();
    let mod_a = SeparatedKeyVault::generate_new(rng.as_ref(), "444444", "t-moda").unwrap();
    let mod_b = SeparatedKeyVault::generate_new(rng.as_ref(), "555555", "t-modb").unwrap();
    let neighbor = SeparatedKeyVault::generate_new(rng.as_ref(), "666666", "t-neigh").unwrap();

    let cfg = make_config(owner.nostr_pubkey_hex64(), lnurl.nostr_pubkey_hex64());
    let state = RelayAppState::try_new(
        pool.clone(),
        cfg.clone(),
        clock.clone(),
        rng.clone(),
        "t-05-boot",
    )
    .await
    .unwrap();
    for (vault, role) in [
        (&board_admin, CommunityRole::BoardAdmin),
        (&mod_a, CommunityRole::Moderator),
        (&mod_b, CommunityRole::Moderator),
        (&neighbor, CommunityRole::Neighbor),
    ] {
        state
            .upsert_member(vault.nostr_pubkey_hex64(), &[role], &[], false, "t-seed")
            .await
            .unwrap();
    }

    let app = build_router(state.clone());
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut issued_codes: Vec<String> = Vec::new();

    // 1. Non-steward (`Neighbor`) blocked (403 RELAY_CHANNEL_ACL_DENIED) on issue & revoke
    let req_body = serde_json::json!({"target_role": "neighbor", "max_uses": 1, "ttl_seconds": 3600}).to_string();
    let (st, js) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/invites",
        Some(sign_nip98_for(
            &neighbor,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/invites",
            Some(&sha256_hex(req_body.as_bytes())),
            "n-neigh-iss",
            clock.now_unix(),
            "",
        )),
        req_body,
        loopback,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(js, serde_json::json!({"error": "RELAY_CHANNEL_ACL_DENIED"}));

    // 2. Forbidden roles & out-of-range params -> 400 ADMISSION_INVITE_MALFORMED
    for (idx, bad_payload) in [
        serde_json::json!({"target_role": "owner"}),
        serde_json::json!({"target_role": "board_admin"}),
        serde_json::json!({"target_role": "moderator"}),
        serde_json::json!({"target_role": "shop_manager"}),
        serde_json::json!({"target_role": "cashier_pos"}),
        serde_json::json!({"target_role": "neighbor", "max_uses": 0}),
        serde_json::json!({"target_role": "neighbor", "max_uses": 101}),
        serde_json::json!({"target_role": "neighbor", "ttl_seconds": 299}),
        serde_json::json!({"target_role": "neighbor", "ttl_seconds": 604801}),
        serde_json::json!({"target_role": "neighbor", "unexpected": true}),
    ]
    .into_iter()
    .enumerate()
    {
        let body = bad_payload.to_string();
        let (st, js) = send_admission_req(
            &app,
            Method::POST,
            "/api/v1/admission/invites",
            Some(sign_nip98_for(
                &owner,
                RELAY_ORIGIN,
                "POST",
                "/api/v1/admission/invites",
                Some(&sha256_hex(body.as_bytes())),
                &format!("n-bad-iss-{idx}"),
                clock.now_unix(),
                "",
            )),
            body,
            loopback,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for payload {bad_payload}");
        assert_eq!(js, serde_json::json!({"error": "ADMISSION_INVITE_MALFORMED"}));
    }

    // 3. Moderator RBAC: allowed `probation_member` & `neighbor`; blocked (403) for `program_member`/`verified_merchant`/`educator`
    let mut mod_a_sha = String::new();
    for (idx, ok_role) in ["probation_member", "neighbor"].into_iter().enumerate() {
        let body = serde_json::json!({"target_role": ok_role}).to_string();
        let (st, js) = send_admission_req(
            &app,
            Method::POST,
            "/api/v1/admission/invites",
            Some(sign_nip98_for(
                &mod_a,
                RELAY_ORIGIN,
                "POST",
                "/api/v1/admission/invites",
                Some(&sha256_hex(body.as_bytes())),
                &format!("n-mod-ok-{idx}"),
                clock.now_unix(),
                "",
            )),
            body,
            loopback,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        issued_codes.push(js["invite_code"].as_str().unwrap().to_string());
        mod_a_sha = js["code_sha256"].as_str().unwrap().to_string();
    }
    for (idx, blocked_role) in ["program_member", "verified_merchant", "educator"]
        .into_iter()
        .enumerate()
    {
        let body = serde_json::json!({"target_role": blocked_role}).to_string();
        let (st, js) = send_admission_req(
            &app,
            Method::POST,
            "/api/v1/admission/invites",
            Some(sign_nip98_for(
                &mod_a,
                RELAY_ORIGIN,
                "POST",
                "/api/v1/admission/invites",
                Some(&sha256_hex(body.as_bytes())),
                &format!("n-mod-blk-{idx}"),
                clock.now_unix(),
                "",
            )),
            body,
            loopback,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(js, serde_json::json!({"error": "RELAY_CHANNEL_ACL_DENIED"}));
    }

    // 4. Revocation hierarchy:
    //    Owner & BoardAdmin issue invites -> Moderator CANNOT revoke them (403);
    //    Moderator B CAN revoke Moderator A's invite (200); duplicate DELETE -> 404 with 0 dup audit rows!
    let owner_inv_body = serde_json::json!({"target_role": "educator"}).to_string();
    let (st_oi, js_oi) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/invites",
        Some(sign_nip98_for(
            &owner,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/invites",
            Some(&sha256_hex(owner_inv_body.as_bytes())),
            "n-own-ed",
            clock.now_unix(),
            "",
        )),
        owner_inv_body,
        loopback,
        None,
    )
    .await;
    assert_eq!(st_oi, StatusCode::CREATED);
    issued_codes.push(js_oi["invite_code"].as_str().unwrap().to_string());
    let owner_inv_sha = js_oi["code_sha256"].as_str().unwrap().to_string();

    let ba_inv_body = serde_json::json!({"target_role": "verified_merchant"}).to_string();
    let (st_bi, js_bi) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/invites",
        Some(sign_nip98_for(
            &board_admin,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/invites",
            Some(&sha256_hex(ba_inv_body.as_bytes())),
            "n-ba-vm",
            clock.now_unix(),
            "",
        )),
        ba_inv_body,
        loopback,
        None,
    )
    .await;
    assert_eq!(st_bi, StatusCode::CREATED);
    issued_codes.push(js_bi["invite_code"].as_str().unwrap().to_string());
    let ba_inv_sha = js_bi["code_sha256"].as_str().unwrap().to_string();

    for (idx, protected_sha) in [&owner_inv_sha, &ba_inv_sha].into_iter().enumerate() {
        let p = format!("/api/v1/admission/invites/{protected_sha}");
        let (st, js) = send_admission_req(
            &app,
            Method::DELETE,
            &p,
            Some(sign_nip98_for(
                &mod_a,
                RELAY_ORIGIN,
                "DELETE",
                &p,
                None,
                &format!("n-mod-del-hi-{idx}"),
                clock.now_unix(),
                "",
            )),
            String::new(),
            loopback,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(js, serde_json::json!({"error": "RELAY_CHANNEL_ACL_DENIED"}));
    }

    // Peer Moderator B revokes Moderator A's invite -> 200 OK
    let mod_a_del_path = format!("/api/v1/admission/invites/{mod_a_sha}");
    let (st_peer, js_peer) = send_admission_req(
        &app,
        Method::DELETE,
        &mod_a_del_path,
        Some(sign_nip98_for(
            &mod_b,
            RELAY_ORIGIN,
            "DELETE",
            &mod_a_del_path,
            None,
            "n-modb-del-moda",
            clock.now_unix(),
            "",
        )),
        String::new(),
        loopback,
        None,
    )
    .await;
    assert_eq!(st_peer, StatusCode::OK);
    assert_eq!(
        js_peer,
        serde_json::json!({"revoked": true, "code_sha256": mod_a_sha})
    );

    let rev_audit_before = pool
        .fetch_scalar_i64(
            "SELECT COUNT(*) FROM moderation_audit_log WHERE action = 'INVITE_REVOKED'",
            &[],
        )
        .await
        .unwrap();
    // Duplicate DELETE -> 404 ADMISSION_INVITE_INVALID and ZERO duplicate audit rows!
    let (st_dup, js_dup) = send_admission_req(
        &app,
        Method::DELETE,
        &mod_a_del_path,
        Some(sign_nip98_for(
            &owner,
            RELAY_ORIGIN,
            "DELETE",
            &mod_a_del_path,
            None,
            "n-own-del-dup",
            clock.now_unix(),
            "",
        )),
        String::new(),
        loopback,
        None,
    )
    .await;
    assert_eq!(st_dup, StatusCode::NOT_FOUND);
    assert_eq!(js_dup, serde_json::json!({"error": "ADMISSION_INVITE_INVALID"}));
    let rev_audit_after = pool
        .fetch_scalar_i64(
            "SELECT COUNT(*) FROM moderation_audit_log WHERE action = 'INVITE_REVOKED'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rev_audit_before, rev_audit_after);

    // 5. Zero plaintext `inv_<32hex>` in DB rows (`admission_invites` & `moderation_audit_log`) + verified chain!
    let all_shas = pool
        .fetch_all("SELECT code_sha256 FROM admission_invites", &[])
        .await
        .unwrap();
    let chain = load_audit_chain(&pool).await;
    verify_audit_chain(&chain, "t-05-chain").unwrap();
    let chain_serialized = serde_json::to_string(&chain).unwrap();
    for code in &issued_codes {
        assert!(!chain_serialized.contains(code));
        for row in &all_shas {
            let sha = row.try_get_string("code_sha256").unwrap();
            assert!(!sha.contains("inv_") && sha != *code);
        }
    }

    // 6. `MAX_ACTIVE_ADMISSION_INVITES = 1_000` active cap (`SEC-M22B-SPEC-04`):
    let active_now = pool
        .fetch_scalar_i64(
            "SELECT COUNT(*) FROM admission_invites WHERE revoked = 0 AND expires_at_unix > ?1",
            &[BindParam::I64(clock.now_unix())],
        )
        .await
        .unwrap();
    let needed = MAX_ACTIVE_ADMISSION_INVITES - active_now;
    let mut tx = pool.begin_write_tx().await.unwrap();
    for idx in 0..needed {
        let synthetic_sha = sha256_hex(format!("cap-seed-{idx}").as_bytes());
        tx.execute(
            "INSERT INTO admission_invites \
             (code_sha256, target_role, issued_by_pubkey, issued_at_unix, expires_at_unix, max_uses, uses, revoked) \
             VALUES (?1, 'neighbor', ?2, ?3, ?4, 1, 0, 0)",
            &[
                BindParam::Text(&synthetic_sha),
                BindParam::Text(owner.nostr_pubkey_hex64()),
                BindParam::I64(clock.now_unix()),
                BindParam::I64(clock.now_unix() + 3600),
            ],
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    let cap_body = serde_json::json!({"target_role": "neighbor"}).to_string();
    let (st_cap, js_cap) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/invites",
        Some(sign_nip98_for(
            &owner,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/invites",
            Some(&sha256_hex(cap_body.as_bytes())),
            "n-cap-1001",
            clock.now_unix(),
            "",
        )),
        cap_body,
        loopback,
        None,
    )
    .await;
    assert_eq!(st_cap, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(js_cap, serde_json::json!({"error": "RELAY_RATE_LIMITED"}));

    // 7. Injectable CLI parser/runner tests (`parse_issue_invite_cli` / `run_issue_invite`)
    let cli_sandbox = RepoLocalSandbox::new("neg_m22b_05_cli_injectable");
    let cli_url = cli_sandbox.sqlite_url();
    let env_map: HashMap<&str, String> = HashMap::from([
        ("PCA_DATABASE_URL", cli_url.clone()),
        ("PCA_OWNER_PUBKEY", owner.nostr_pubkey_hex64().to_string()),
        ("PCA_CANONICAL_WSS_URL", CANONICAL_WSS.to_string()),
    ]);
    assert_eq!(
        parse_issue_invite_cli(
            &["--issue-invite".to_string(), "--role".to_string(), "owner".to_string()],
            |k| env_map.get(k).cloned(),
        )
        .unwrap_err()
        .code,
        ErrorCode::AdmissionInviteMalformed
    );
    assert_eq!(
        parse_issue_invite_cli(
            &["--issue-invite".to_string(), "--healthcheck".to_string()],
            |k| env_map.get(k).cloned(),
        )
        .unwrap_err()
        .code,
        ErrorCode::RelayFailClosedMisconfigured
    );
    let mut lnurl_collision_env = env_map.clone();
    lnurl_collision_env.insert("PCA_LNURL_MODE", "self_hosted_community_lnurl".to_string());
    lnurl_collision_env.insert("PCA_LNURL_DOMAIN", "relay.m22b.example".to_string());
    lnurl_collision_env.insert(
        "PCA_LNURL_AUTHORITATIVE_PUBKEY",
        owner.nostr_pubkey_hex64().to_string(),
    );
    assert_eq!(
        parse_issue_invite_cli(&["--issue-invite".to_string()], |k| {
            lnurl_collision_env.get(k).cloned()
        })
        .unwrap_err()
        .code,
        ErrorCode::RelayFailClosedMisconfigured
    );
    let cli_cfg = parse_issue_invite_cli(
        &[
            "--issue-invite".to_string(),
            "--role".to_string(),
            "program_member".to_string(),
            "--max-uses".to_string(),
            "3".to_string(),
            "--ttl-seconds".to_string(),
            "1800".to_string(),
        ],
        |k| env_map.get(k).cloned(),
    )
    .unwrap()
    .unwrap();
    let cli_pool = init_relay_db_pool(&cli_url, "t-cli-inj").await.unwrap();
    let cli_out = run_issue_invite(
        &cli_pool,
        &cli_cfg,
        clock.as_ref(),
        rng.as_ref(),
        "t-cli-run",
    )
    .await
    .unwrap();
    assert_eq!(cli_out.target_role, CommunityRole::ProgramMember);
    assert_eq!(cli_out.max_uses, 3);
    assert_eq!(cli_out.expires_at_unix, clock.now_unix() + 1800);
    assert_eq!(
        cli_out.invite_uri.as_str(),
        format!("nostr+community://relay.m22b.example?invite={}", cli_out.invite_code.as_str())
    );
    cli_pool.close().await;

    // 8. Black-box `CARGO_BIN_EXE_relay-server` subprocess tests in repo-local RAII sandbox!
    let bin_path = env!("CARGO_BIN_EXE_relay-server");
    let sub_sandbox = RepoLocalSandbox::new("neg_m22b_05_subprocess");
    let sub_url = sub_sandbox.sqlite_url();
    let secret_sentinel = "SUBPROC_SECRET_DSN_PASSWORD_774411";

    // 8a. Conflicting `--healthcheck` + `--issue-invite` -> non-zero exit, zero sentinel echo
    let conflict_out = Command::new(bin_path)
        .args(["--healthcheck", "--issue-invite"])
        .env("PCA_DATABASE_URL", &sub_url)
        .env("OWNER_PUBKEY", owner.nostr_pubkey_hex64())
        .env("PCA_CANONICAL_WSS_URL", CANONICAL_WSS)
        .output()
        .unwrap();
    assert!(!conflict_out.status.success());

    // 8b. Bad Postgres DSN with password sentinel -> non-zero exit, ZERO password echo on stderr/stdout!
    let bad_dsn_out = Command::new(bin_path)
        .args(["--issue-invite"])
        .env(
            "PCA_DATABASE_URL",
            format!("postgres://pca:{secret_sentinel}@postgres:5432/pca?sslmode=disable"),
        )
        .env("OWNER_PUBKEY", owner.nostr_pubkey_hex64())
        .env("PCA_CANONICAL_WSS_URL", CANONICAL_WSS)
        .output()
        .unwrap();
    assert!(!bad_dsn_out.status.success());
    let stderr_str = String::from_utf8_lossy(&bad_dsn_out.stderr);
    let stdout_str = String::from_utf8_lossy(&bad_dsn_out.stdout);
    assert!(!stderr_str.contains(secret_sentinel) && !stdout_str.contains(secret_sentinel));

    // 8c. Conflicting OWNER_PUBKEY vs PCA_OWNER_PUBKEY -> non-zero exit
    let conflict_owner = Command::new(bin_path)
        .args(["--issue-invite"])
        .env("PCA_DATABASE_URL", &sub_url)
        .env("OWNER_PUBKEY", owner.nostr_pubkey_hex64())
        .env("PCA_OWNER_PUBKEY", board_admin.nostr_pubkey_hex64())
        .env("PCA_CANONICAL_WSS_URL", CANONICAL_WSS)
        .output()
        .unwrap();
    assert!(!conflict_owner.status.success());

    // 8d. Valid empty-DB bootstrap + invite issuance via subprocess -> exit 0 + single JSON line!
    let ok_out = Command::new(bin_path)
        .args([
            "--issue-invite",
            "--role",
            "verified_merchant",
            "--max-uses",
            "2",
            "--ttl-seconds",
            "7200",
        ])
        .env("PCA_DATABASE_URL", &sub_url)
        .env("PCA_OWNER_PUBKEY", owner.nostr_pubkey_hex64())
        .env("PCA_RELAY_URL", CANONICAL_WSS)
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "subprocess --issue-invite failed: stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let stdout_line = String::from_utf8(ok_out.stdout).unwrap();
    let lines: Vec<&str> = stdout_line.lines().collect();
    assert_eq!(lines.len(), 1, "CLI must emit strictly ONE JSON line on stdout");
    let sub_json: Value = serde_json::from_str(lines[0]).unwrap();
    let sub_code = sub_json["invite_code"].as_str().unwrap().to_string();
    let sub_sha = sub_json["code_sha256"].as_str().unwrap().to_string();
    assert!(sub_code.starts_with("inv_") && sub_code.len() == 36);
    assert_eq!(sha256_hex(sub_code.as_bytes()), sub_sha);
    assert_eq!(sub_json["target_role"], "verified_merchant");
    assert_eq!(sub_json["max_uses"], 2);
    let sub_expires = sub_json["expires_at_unix"].as_i64().unwrap();

    // 8e. Wrong OWNER_PUBKEY against that now-non-empty DB MUST fail closed!
    let wrong_owner = Command::new(bin_path)
        .args(["--issue-invite"])
        .env("PCA_DATABASE_URL", &sub_url)
        .env("OWNER_PUBKEY", board_admin.nostr_pubkey_hex64())
        .env("PCA_CANONICAL_WSS_URL", CANONICAL_WSS)
        .output()
        .unwrap();
    assert!(
        !wrong_owner.status.success(),
        "CLI --issue-invite MUST fail closed when OWNER_PUBKEY disagrees with existing DB Owner"
    );

    // 8f. Reopen the exact subprocess SQLite DB in live `RelayAppState` & redeem CLI-minted invite!
    let sub_pool = init_relay_db_pool(&sub_url, "t-sub-reopen").await.unwrap();
    let sub_clock = Arc::new(VirtualClock::new(sub_expires - 100));
    let sub_state = RelayAppState::try_new(
        sub_pool.clone(),
        cfg,
        sub_clock.clone(),
        rng.clone(),
        "t-sub-state",
    )
    .await
    .unwrap();
    let sub_app = build_router(sub_state);
    let merchant_new =
        SeparatedKeyVault::generate_new(rng.as_ref(), "777777", "t-sub-merch").unwrap();
    let sub_redeem_body = serde_json::json!({"invite_code": sub_code}).to_string();
    let (st_sub, js_sub) = send_admission_req(
        &sub_app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &merchant_new,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(sub_redeem_body.as_bytes())),
            "n-sub-redeem",
            sub_clock.now_unix(),
            "",
        )),
        sub_redeem_body,
        loopback,
        Some("198.51.100.77"),
    )
    .await;
    assert_eq!(st_sub, StatusCode::OK);
    assert_eq!(
        js_sub,
        serde_json::json!({"admitted": true, "role": "verified_merchant"})
    );

    let sub_chain = load_audit_chain(&sub_pool).await;
    verify_audit_chain(&sub_chain, "t-sub-chain").unwrap();
    assert!(sub_chain.iter().any(|e| e.reason_code == "CLI_INVITE_ISSUED"));
    assert!(sub_chain.iter().any(|e| e.action == "INVITE_REDEEMED"));

    drop(sub_app);
    sub_pool.close().await;
    drop(app);
    drop(state);
    pool.close().await;
}

/// Verifies `GET /` NIP-11 dynamically reflects live active member & verified merchant counts
/// across invite redemptions and bans while emitting `application/nostr+json`, `Cache-Control: no-store`,
/// `X-Content-Type-Options: nosniff`, and zero member pubkeys/PII.
#[tokio::test]
async fn nip11_root_dynamically_reflects_live_member_and_verified_merchant_counts_excluding_banned()
{
    let sandbox = RepoLocalSandbox::new("nip11_live_counts");
    let pool = init_relay_db_pool(&sandbox.sqlite_url(), "t-nip11-db")
        .await
        .unwrap();
    let clock = Arc::new(VirtualClock::new(1_700_950_000));
    let rng = Arc::new(SeededDeterministicRng::new(2209));

    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let lnurl = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-lnurl").unwrap();
    let neighbor = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-neigh").unwrap();
    let merchant = SeparatedKeyVault::generate_new(rng.as_ref(), "444444", "t-merch").unwrap();

    // Config advertises static startup placeholders (42 / 6); live NIP-11 MUST serve real DB counts!
    let cfg = make_config(owner.nostr_pubkey_hex64(), lnurl.nostr_pubkey_hex64());
    let state = RelayAppState::try_new(
        pool.clone(),
        cfg,
        clock.clone(),
        rng.clone(),
        "t-nip11-boot",
    )
    .await
    .unwrap();
    let app = build_router(state.clone());
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);

    let fetch_nip11 = |router: Router| async move {
        let resp = router
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/")
                    .header(header::ACCEPT, "application/nostr+json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/nostr+json")
        );
        assert_admission_security_headers(&resp);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        let json: Value = serde_json::from_str(&text).unwrap();
        (text, json)
    };

    // 1. Freshly booted relay has strictly 1 active member (Owner) and 0 VerifiedMerchants!
    let (body0, doc0) = fetch_nip11(app.clone()).await;
    assert_eq!(
        doc0["circular_economy_profile"]["directory_card"]["approx_member_count"],
        1
    );
    assert_eq!(
        doc0["circular_economy_profile"]["directory_card"]["verified_merchant_count"],
        0
    );
    assert!(
        !body0.contains(owner.nostr_pubkey_hex64()),
        "NIP-11 MUST NOT expose member roster pubkeys"
    );

    // 2. Admit a Neighbor via live invite redemption -> (2, 0)
    let inv_neigh = state
        .issue_admission_invite_for_steward(
            owner.nostr_pubkey_hex64(),
            CommunityRole::Neighbor,
            1,
            3600,
            "t-nip11-inv-n",
        )
        .await
        .unwrap();
    let body_n = serde_json::json!({"invite_code": inv_neigh.invite_code.as_str()}).to_string();
    let (st_n, _) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &neighbor,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(body_n.as_bytes())),
            "n-nip11-neigh",
            clock.now_unix(),
            "",
        )),
        body_n,
        loopback,
        Some("198.51.100.11"),
    )
    .await;
    assert_eq!(st_n, StatusCode::OK);

    let (body1, doc1) = fetch_nip11(app.clone()).await;
    assert_eq!(
        doc1["circular_economy_profile"]["directory_card"]["approx_member_count"],
        2
    );
    assert_eq!(
        doc1["circular_economy_profile"]["directory_card"]["verified_merchant_count"],
        0
    );
    assert!(!body1.contains(neighbor.nostr_pubkey_hex64()));

    // 3. Admit a VerifiedMerchant via live invite redemption -> (3, 1)
    let inv_merch = state
        .issue_admission_invite_for_steward(
            owner.nostr_pubkey_hex64(),
            CommunityRole::VerifiedMerchant,
            1,
            3600,
            "t-nip11-inv-m",
        )
        .await
        .unwrap();
    let body_m = serde_json::json!({"invite_code": inv_merch.invite_code.as_str()}).to_string();
    let (st_m, _) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &merchant,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(body_m.as_bytes())),
            "n-nip11-merch",
            clock.now_unix(),
            "",
        )),
        body_m,
        loopback,
        Some("198.51.100.12"),
    )
    .await;
    assert_eq!(st_m, StatusCode::OK);

    let (body2, doc2) = fetch_nip11(app.clone()).await;
    assert_eq!(
        doc2["circular_economy_profile"]["directory_card"]["approx_member_count"],
        3
    );
    assert_eq!(
        doc2["circular_economy_profile"]["directory_card"]["verified_merchant_count"],
        1
    );
    assert!(!body2.contains(merchant.nostr_pubkey_hex64()));

    // 4. Ban the VerifiedMerchant -> BOTH approx_member_count and verified_merchant_count drop cleanly -> (2, 0)
    state
        .revoke_member_access_live(
            merchant.nostr_pubkey_hex64(),
            &[],
            &[],
            true,
            None,
            "t-nip11-ban-m",
        )
        .await
        .unwrap();
    let (_, doc3) = fetch_nip11(app.clone()).await;
    assert_eq!(
        doc3["circular_economy_profile"]["directory_card"]["approx_member_count"],
        2
    );
    assert_eq!(
        doc3["circular_economy_profile"]["directory_card"]["verified_merchant_count"],
        0
    );

    // 5. Ban the Neighbor -> approx_member_count drops to 1 (Owner only), verified_merchant_count stays 0
    state
        .revoke_member_access_live(
            neighbor.nostr_pubkey_hex64(),
            &[],
            &[],
            true,
            None,
            "t-nip11-ban-n",
        )
        .await
        .unwrap();
    let (_, doc4) = fetch_nip11(app.clone()).await;
    assert_eq!(
        doc4["circular_economy_profile"]["directory_card"]["approx_member_count"],
        1
    );
    assert_eq!(
        doc4["circular_economy_profile"]["directory_card"]["verified_merchant_count"],
        0
    );

    drop(app);
    drop(state);
    pool.close().await;
}

/// Sprint J `SEC-SJ-04`: `POST /api/v1/admission/physical-qr-invite` enforces NIP-98 auth + replay,
/// tightened `can_role_issue_physical_qr` denying `Tourist`/`ProbationMember`/`ShopManager`/`CashierPos`/banned,
/// hardcoded `90 s`/`max_uses=1`/`neighbor`, `5/hr` per-member rate limit, partitioned `500` vs Steward `1_000`
/// active ceilings, atomic `0`-migration auto-revocation, `PHYSICAL_QR_INVITE_ISSUED` audit chain,
/// `Cache-Control: no-store`, and real end-to-end redemption via `POST /api/v1/admission/redeem`.
#[tokio::test]
async fn sprint_j_sec_sj_04_physical_qr_invite_rbac_rate_limit_partition_autorevoke_and_redeem() {
    let sandbox = RepoLocalSandbox::new("sprint_j_sec_sj_04");
    let pool = init_relay_db_pool(&sandbox.sqlite_url(), "t-sj04-db")
        .await
        .unwrap();
    let clock = Arc::new(VirtualClock::new(1_766_966_400));
    let rng = Arc::new(SeededDeterministicRng::new(9040));

    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let lnurl = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-lnurl").unwrap();
    let cfg = make_config(owner.nostr_pubkey_hex64(), lnurl.nostr_pubkey_hex64());
    let state = RelayAppState::try_new(
        pool.clone(),
        cfg,
        clock.clone(),
        rng.clone(),
        "t-sj04-boot",
    )
    .await
    .unwrap();
    let app = build_router(state.clone());
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);

    let neighbor = SeparatedKeyVault::generate_new(rng.as_ref(), "310001", "t-nb").unwrap();
    let probation = SeparatedKeyVault::generate_new(rng.as_ref(), "310002", "t-pr").unwrap();
    let tourist = SeparatedKeyVault::generate_new(rng.as_ref(), "310003", "t-tr").unwrap();
    let shop_mgr = SeparatedKeyVault::generate_new(rng.as_ref(), "310004", "t-sm").unwrap();
    let cashier = SeparatedKeyVault::generate_new(rng.as_ref(), "310005", "t-ca").unwrap();
    let banned_nb = SeparatedKeyVault::generate_new(rng.as_ref(), "310006", "t-bn").unwrap();
    let newcomer1 = SeparatedKeyVault::generate_new(rng.as_ref(), "310007", "t-nc1").unwrap();
    let newcomer2 = SeparatedKeyVault::generate_new(rng.as_ref(), "310008", "t-nc2").unwrap();

    state
        .upsert_member(neighbor.nostr_pubkey_hex64(), &[CommunityRole::Neighbor], &[], false, "t-m1")
        .await
        .unwrap();
    state
        .upsert_member(probation.nostr_pubkey_hex64(), &[CommunityRole::ProbationMember], &[], false, "t-m2")
        .await
        .unwrap();
    state
        .upsert_member(tourist.nostr_pubkey_hex64(), &[CommunityRole::Tourist], &[], false, "t-m3")
        .await
        .unwrap();
    state
        .upsert_member(shop_mgr.nostr_pubkey_hex64(), &[CommunityRole::ShopManager], &[], false, "t-m4")
        .await
        .unwrap();
    state
        .upsert_member(cashier.nostr_pubkey_hex64(), &[CommunityRole::CashierPos], &[], false, "t-m5")
        .await
        .unwrap();
    state
        .upsert_member(banned_nb.nostr_pubkey_hex64(), &[CommunityRole::Neighbor], &[], true, "t-m6")
        .await
        .unwrap();

    let empty_body = "{}".to_string();
    let empty_sha = sha256_hex(empty_body.as_bytes());

    // 1. Tightened RBAC denies Tourist, ProbationMember, ShopManager, CashierPos, banned Neighbor, and non-member
    for (idx, (actor, label)) in [
        (&tourist, "tourist"),
        (&probation, "probation"),
        (&shop_mgr, "shop_manager"),
        (&cashier, "cashier_pos"),
        (&banned_nb, "banned_neighbor"),
        (&newcomer1, "non_member"),
    ]
    .into_iter()
    .enumerate()
    {
        let auth = sign_nip98_for(
            actor,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/physical-qr-invite",
            Some(&empty_sha),
            &format!("pqr-deny-{idx}"),
            clock.now_unix(),
            "",
        );
        let (st, _js) = send_admission_req(
            &app,
            Method::POST,
            "/api/v1/admission/physical-qr-invite",
            Some(auth),
            empty_body.clone(),
            loopback,
            Some("198.51.100.20"),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "expected 403 for {label}");
    }

    // 2. Client override attempt (`ttl_seconds`) fails closed `400 ADMISSION_INVITE_MALFORMED`
    let override_body = serde_json::json!({"ttl_seconds": 3600}).to_string();
    let override_auth = sign_nip98_for(
        &neighbor,
        RELAY_ORIGIN,
        "POST",
        "/api/v1/admission/physical-qr-invite",
        Some(&sha256_hex(override_body.as_bytes())),
        "pqr-override",
        clock.now_unix(),
        "",
    );
    let (st_ov, js_ov) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/physical-qr-invite",
        Some(override_auth),
        override_body,
        loopback,
        Some("198.51.100.21"),
    )
    .await;
    assert_eq!(st_ov, StatusCode::BAD_REQUEST);
    assert_eq!(js_ov["error"], "ADMISSION_INVITE_MALFORMED");

    // 3. Valid Neighbor issuance #1 -> 201 + Cache-Control: no-store + exact 90s schema + no plaintext in DB
    let auth1 = sign_nip98_for(
        &neighbor,
        RELAY_ORIGIN,
        "POST",
        "/api/v1/admission/physical-qr-invite",
        Some(&empty_sha),
        "pqr-ok-1",
        clock.now_unix(),
        "",
    );
    let req1 = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/admission/physical-qr-invite")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-nostr-auth", auth1.clone())
        .body(Body::from(empty_body.clone()))
        .unwrap();
    let resp1 = app.clone().oneshot(req1).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::CREATED);
    assert_eq!(
        resp1
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let body1_bytes = resp1.into_body().collect().await.unwrap().to_bytes();
    let js1: Value = serde_json::from_slice(&body1_bytes).unwrap();
    assert_eq!(js1["ttl_seconds"], 90);
    assert_eq!(js1["issued_at_unix"], clock.now_unix());
    assert_eq!(js1["expires_at_unix"], clock.now_unix() + 90);
    let qr_uri_1 = js1["qr_uri"].as_str().unwrap().to_string();
    assert!(qr_uri_1.starts_with("nostr+community://relay.m22b.example?invite=inv_"));
    let code_1 = qr_uri_1.split("?invite=").nth(1).unwrap().to_string();
    assert_eq!(code_1.len(), 36);
    assert_eq!(
        js1["token_preview"].as_str().unwrap(),
        format!("{}…", &code_1[..12])
    );

    // Replay of auth1 -> 401
    let (st_rep, _) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/physical-qr-invite",
        Some(auth1),
        empty_body.clone(),
        loopback,
        Some("198.51.100.22"),
    )
    .await;
    assert_eq!(st_rep, StatusCode::UNAUTHORIZED);

    // 4. Issuance #2 atomically revokes QR #1; QR #1 fails redeem, QR #2 succeeds redeem (once only!)
    let auth2 = sign_nip98_for(
        &neighbor,
        RELAY_ORIGIN,
        "POST",
        "/api/v1/admission/physical-qr-invite",
        Some(&empty_sha),
        "pqr-ok-2",
        clock.now_unix(),
        "",
    );
    let (st2, js2) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/physical-qr-invite",
        Some(auth2),
        empty_body.clone(),
        loopback,
        Some("198.51.100.23"),
    )
    .await;
    assert_eq!(st2, StatusCode::CREATED);
    let code_2 = js2["qr_uri"]
        .as_str()
        .unwrap()
        .split("?invite=")
        .nth(1)
        .unwrap()
        .to_string();
    assert_ne!(code_1, code_2);

    // QR #1 must be revoked in DB and rejected on /redeem
    let revoked_1 = pool
        .fetch_scalar_i64(
            "SELECT revoked FROM admission_invites WHERE code_sha256 = ?1",
            &[BindParam::Text(&sha256_hex(code_1.as_bytes()))],
        )
        .await
        .unwrap();
    assert_eq!(revoked_1, 1, "issuing fresh physical QR MUST atomically revoke prior QR");

    let redeem1_body = serde_json::json!({"invite_code": code_1}).to_string();
    let (st_r1, _) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &newcomer1,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(redeem1_body.as_bytes())),
            "pqr-red-1",
            clock.now_unix(),
            "",
        )),
        redeem1_body,
        loopback,
        Some("198.51.100.24"),
    )
    .await;
    assert_eq!(st_r1, StatusCode::FORBIDDEN);

    // QR #2 redeems cleanly -> Neighbor admitted!
    let redeem2_body = serde_json::json!({"invite_code": code_2.clone()}).to_string();
    let (st_r2, js_r2) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &newcomer1,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(redeem2_body.as_bytes())),
            "pqr-red-2",
            clock.now_unix(),
            "",
        )),
        redeem2_body.clone(),
        loopback,
        Some("198.51.100.25"),
    )
    .await;
    assert_eq!(st_r2, StatusCode::OK);
    assert_eq!(js_r2, serde_json::json!({"admitted": true, "role": "neighbor"}));

    // Second claimant on QR #2 fails (max_uses = 1)
    let (st_r2_dup, _) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/redeem",
        Some(sign_nip98_for(
            &newcomer2,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(&sha256_hex(redeem2_body.as_bytes())),
            "pqr-red-2-dup",
            clock.now_unix(),
            "",
        )),
        redeem2_body,
        loopback,
        Some("198.51.100.26"),
    )
    .await;
    assert_eq!(st_r2_dup, StatusCode::FORBIDDEN);

    // 5. Rate limit: issuances #3, #4, #5 succeed; #6 within 3_600 s returns 429 RELAY_RATE_LIMITED
    for n in 3..=5 {
        let (st, _) = send_admission_req(
            &app,
            Method::POST,
            "/api/v1/admission/physical-qr-invite",
            Some(sign_nip98_for(
                &neighbor,
                RELAY_ORIGIN,
                "POST",
                "/api/v1/admission/physical-qr-invite",
                Some(&empty_sha),
                &format!("pqr-ok-{n}"),
                clock.now_unix(),
                "",
            )),
            empty_body.clone(),
            loopback,
            Some("198.51.100.27"),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "expected 201 for issuance #{n}");
    }
    let (st6, js6) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/physical-qr-invite",
        Some(sign_nip98_for(
            &neighbor,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/physical-qr-invite",
            Some(&empty_sha),
            "pqr-rl-6",
            clock.now_unix(),
            "",
        )),
        empty_body.clone(),
        loopback,
        Some("198.51.100.28"),
    )
    .await;
    assert_eq!(st6, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(js6["error"], "RELAY_RATE_LIMITED");

    // Verify hash-chained audit log includes `PHYSICAL_QR_INVITE_ISSUED` with 0 raw codes
    let chain = load_audit_chain(&pool).await;
    verify_audit_chain(&chain, "t-sj04-chain").unwrap();
    assert!(chain.iter().any(|e| e.action == "PHYSICAL_QR_INVITE_ISSUED"));

    // 6. Partitioned ceiling: fill 500 active 90s physical QRs -> physical QR hits 429 while Steward invite STILL succeeds!
    clock.advance_seconds(3_601);
    let now = clock.now_unix();
    for i in 0..MAX_ACTIVE_PHYSICAL_QR_INVITES {
        let fake_sha = sha256_hex(format!("phys-cap-{i}").as_bytes());
        let fake_issuer = format!("{:064x}", i + 100);
        pool.execute(
            "INSERT INTO admission_invites \
             (code_sha256, target_role, issued_by_pubkey, issued_at_unix, expires_at_unix, max_uses, uses, revoked) \
             VALUES (?1, 'neighbor', ?2, ?3, ?4, 1, 0, 0)",
            &[
                BindParam::Text(&fake_sha),
                BindParam::Text(&fake_issuer),
                BindParam::I64(now),
                BindParam::I64(now + 90),
            ],
        )
        .await
        .unwrap();
    }

    let (st_cap, js_cap) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/physical-qr-invite",
        Some(sign_nip98_for(
            &neighbor,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/physical-qr-invite",
            Some(&empty_sha),
            "pqr-cap-hit",
            clock.now_unix(),
            "",
        )),
        empty_body,
        loopback,
        Some("198.51.100.29"),
    )
    .await;
    assert_eq!(st_cap, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(js_cap["error"], "RELAY_RATE_LIMITED");

    // Steward invite MUST NOT be starved by 500 physical QR invites!
    let steward_body = serde_json::json!({
        "target_role": "neighbor",
        "ttl_seconds": 3600,
        "max_uses": 1
    })
    .to_string();
    let (st_stw, _) = send_admission_req(
        &app,
        Method::POST,
        "/api/v1/admission/invites",
        Some(sign_nip98_for(
            &owner,
            RELAY_ORIGIN,
            "POST",
            "/api/v1/admission/invites",
            Some(&sha256_hex(steward_body.as_bytes())),
            "pqr-steward-unstarved",
            clock.now_unix(),
            "",
        )),
        steward_body,
        loopback,
        Some("198.51.100.30"),
    )
    .await;
    assert_eq!(st_stw, StatusCode::CREATED);

    drop(app);
    drop(state);
    pool.close().await;
}
