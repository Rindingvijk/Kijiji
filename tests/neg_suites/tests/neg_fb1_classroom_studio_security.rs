//! Fase B / Sprint I-2 (`ADR-0006` §17, Lane `FB1`) End-to-End Negative Security & Protocol Proofs:
//! - `SEC-FB-01`: Streaming pre-body AuthN/RBAC/`Content-Length`/NIP-98 `payload` check, `Semaphore(2)`
//!   concurrency `429`, per-pubkey `20/60s` cap `429`, and `>= 95%` headroom circuit breaker `507`.
//! - `SEC-FB-02`: Pure-Rust `O(n)` Classroom audio validation (`audio/mpeg`, `audio/ogg`, `audio/mp4`)
//!   blocking `GEOB`, UTF-16/ISO-6709 GPS, `©xyz`/`loci`/`vide`, and polyglots while allowing `MZ` inside
//!   compressed audio frames.
//! - `SEC-FB-03`: Dynamic read-time `draft`/`scheduled`/`archived` hard hiding across ALL 3
//!   `ClassroomLessonAclIndex` maps + unconditional first status gate on ALL `kind:30023` (both WS `REQ`
//!   backfill and live broadcast), instant `ClockPort >= publish_at_unix` activation, raw WS `kind:5`
//!   denial, volatile RAM `kind:5` queue `evict_sessions_for_pubkey` purge, and `community-news` tag isolation.
//! - `SEC-FB-04`: Centralized §17.1 tag/content validation, strict 3-key `kind:5` allowlist, RBAC,
//!   causality, `409 ADMIN_CLASSROOM_LESSON_IN_USE`, `409 ADMIN_CLASSROOM_EVENT_TOMBSTONED` replay guard,
//!   exact `tags_json` `["d", slug]` matching, and zero `kind:5` persistence/broadcast.
//! - `SEC-FB-06`: Class `A`/`CLEAN` collision gate & `GET /api/v1/admin/classroom/media/{sha256}` uniform
//!   `404` + exact 6 security headers + magic-MIME re-verification.
//!
//! 100% offline & deterministic (`VirtualClock` + `SeededDeterministicRng`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use core_custody::SeparatedKeyVault;
use core_ports::ClockPort;
use core_protocol_engine::{
    moderation_and_blossom::sha256_hex,
    nip42::RelayBootConfig,
};
use core_types::{CommunityRole, DirectoryCard7Fields, ErrorCode, NostrEventEnvelope};
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use relay_server::{
    db::BindParam,
    startup_preflight::{
        RelayServerConfig, DEFAULT_LNURL_MAX_SENDABLE_MSATS, DEFAULT_LNURL_MIN_SENDABLE_MSATS,
    },
    tombstone_ledger::{record_tombstone, TombstoneArtifactType},
    ws_transport::{
        build_router, init_sqlite_pool, BlossomStorageCircuitBreakerConfig, RelayAppState,
    },
};
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use test_doubles::{SeededDeterministicRng, VirtualClock};
use tokio::net::TcpListener;
use tokio_tungstenite::{connect_async, tungstenite::Message as TungsteniteMsg};
use tower::ServiceExt;

const TEST_RELAY_WSS: &str = "wss://relay.fb1.example";
const TEST_RELAY_HTTPS: &str = "https://relay.fb1.example";
const TEST_BLOSSOM_HTTPS: &str = "https://media.fb1.example";

type TestWs =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

fn make_cfg(owner_pk: &str) -> RelayServerConfig {
    RelayServerConfig {
        community_slug: "fb1-test".to_string(),
        boot: RelayBootConfig {
            require_relay_membership: true,
            nip42_enforce_read: true,
            nip42_enforce_write: true,
            reject_legacy_nip04: true,
            canonical_wss_url: TEST_RELAY_WSS.to_string(),
            rate_limiter_enabled: true,
            owner_pubkey_hex64: owner_pk.to_string(),
        },
        blossom_url: TEST_BLOSSOM_HTTPS.to_string(),
        max_connections_per_pubkey: 5,
        events_per_minute_per_pubkey: 60,
        pre_auth_timeout_secs: 10,
        enforce_blossom_host_header: false,
        allow_shop_manager_in_merchants: true,
        directory_card: DirectoryCard7Fields {
            name: "FB1 Test Community".to_string(),
            welcome_summary: "Deterministic classroom security test community".to_string(),
            approx_member_count: 10,
            verified_merchant_count: 1,
            supported_languages: vec!["en".to_string()],
            local_currency: "USD".to_string(),
            public_classroom_preview_refs: vec![],
        },
        lnurl_profile: None,
        lnurl_min_sendable_msats: DEFAULT_LNURL_MIN_SENDABLE_MSATS,
        lnurl_max_sendable_msats: DEFAULT_LNURL_MAX_SENDABLE_MSATS,
        platform_lnurl_nostr_pubkey: None,
    }
}

fn sign_nip98(
    vault: &SeparatedKeyVault,
    now: i64,
    method: &str,
    path: &str,
    payload_sha: Option<&str>,
) -> String {
    let mut tags = vec![
        vec!["u".to_string(), format!("{TEST_RELAY_HTTPS}{path}")],
        vec!["method".to_string(), method.to_string()],
    ];
    if let Some(sha) = payload_sha {
        tags.push(vec!["payload".to_string(), sha.to_string()]);
    }
    let ev = vault
        .sign_nostr_event(now, 27235, tags, String::new(), "t-fb1-nip98")
        .unwrap();
    serde_json::to_string(&ev).unwrap()
}

async fn send_admin_json(
    app: &axum::Router,
    method: Method,
    path: &str,
    nip98_hdr: &str,
    body_bytes: Vec<u8>,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, TEST_RELAY_HTTPS)
        .header("sec-fetch-site", "same-origin")
        .header("x-nostr-auth", nip98_hdr)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body_bytes))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

async fn next_json_frame(ws: &mut TestWs) -> Value {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .expect("WS frame timed out")
            .expect("WS closed")
            .expect("WS error");
        if let TungsteniteMsg::Text(txt) = msg {
            return serde_json::from_str(&txt).unwrap();
        }
    }
}

async fn open_authed_ws(port: u16, vault: &SeparatedKeyVault, clock: &VirtualClock) -> TestWs {
    let url = format!("ws://127.0.0.1:{port}/ws");
    let (mut ws, _) = connect_async(&url).await.unwrap();
    let auth_frame = next_json_frame(&mut ws).await;
    assert_eq!(auth_frame[0], "AUTH");
    let challenge = auth_frame[1].as_str().unwrap().to_string();
    let auth_ev = vault
        .sign_nostr_event(
            clock.now_unix(),
            22242,
            vec![
                vec!["relay".to_string(), TEST_RELAY_WSS.to_string()],
                vec!["challenge".to_string(), challenge],
            ],
            String::new(),
            "t-ws-auth",
        )
        .unwrap();
    ws.send(TungsteniteMsg::Text(
        serde_json::json!(["AUTH", auth_ev]).to_string().into(),
    ))
    .await
    .unwrap();
    let ok = next_json_frame(&mut ws).await;
    assert_eq!(ok[0], "OK");
    assert_eq!(ok[2], true, "WS AUTH failed: {ok:?}");
    ws
}

async fn collect_req_ids(ws: &mut TestWs, sub_id: &str, filter: Value) -> Vec<String> {
    ws.send(TungsteniteMsg::Text(
        serde_json::json!(["REQ", sub_id, filter]).to_string().into(),
    ))
    .await
    .unwrap();
    let mut ids = Vec::new();
    loop {
        let frame = next_json_frame(ws).await;
        if frame[0] == "EVENT" && frame[1] == sub_id {
            ids.push(frame[2]["id"].as_str().unwrap().to_string());
        } else if frame[0] == "EOSE" && frame[1] == sub_id {
            break;
        }
    }
    ids
}

fn minimal_valid_png() -> Vec<u8> {
    vec![
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D',
        b'R', 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
        0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, b'I', b'D', b'A', b'T', 0x08, 0xD7, 0x63, 0xF8,
        0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00,
        0x00, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82,
    ]
}

fn minimal_clean_mp3() -> Vec<u8> {
    vec![0xFF, 0xFB, 0x90, 0x64, 0x00, 0x11, b'M', b'Z', 0x22, 0x33, 0x44, 0x55]
}

fn mk_mp4_box(box_type: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
    out.extend_from_slice(box_type);
    out.extend_from_slice(payload);
    out
}

fn minimal_clean_mp4() -> Vec<u8> {
    let ftyp = mk_mp4_box(b"ftyp", b"M4A \x00\x00\x00\x00M4A isom");
    let mut hdlr_payload = vec![0u8; 16];
    hdlr_payload[8..12].copy_from_slice(b"soun");
    let moov = mk_mp4_box(
        b"moov",
        &mk_mp4_box(b"trak", &mk_mp4_box(b"mdia", &mk_mp4_box(b"hdlr", &hdlr_payload))),
    );
    let mdat = mk_mp4_box(b"mdat", b"\x01\x02MZ\x03\x04");
    let mut out = Vec::new();
    out.extend_from_slice(&ftyp);
    out.extend_from_slice(&moov);
    out.extend_from_slice(&mdat);
    out
}

#[tokio::test]
async fn neg_fb1_sec_fb_03_dynamic_visibility_3map_acl_and_live_broadcast() {
    let clock = Arc::new(VirtualClock::new(1_800_000_000));
    let rng = Arc::new(SeededDeterministicRng::new(90_001));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let educator = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-ed").unwrap();
    let pm = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-pm").unwrap();
    let tourist = SeparatedKeyVault::generate_new(rng.as_ref(), "444444", "t-tr").unwrap();
    let own_pk = owner.nostr_pubkey_hex64().to_string();
    let ed_pk = educator.nostr_pubkey_hex64().to_string();
    let pm_pk = pm.nostr_pubkey_hex64().to_string();
    let tr_pk = tourist.nostr_pubkey_hex64().to_string();

    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state = RelayAppState::try_new(pool, make_cfg(&own_pk), clock.clone(), rng, "t-boot")
        .await
        .unwrap();
    state
        .upsert_member(&ed_pk, &[CommunityRole::Educator], &[], false, "t-m1")
        .await
        .unwrap();
    state
        .upsert_member(&pm_pk, &[CommunityRole::ProgramMember], &[], false, "t-m2")
        .await
        .unwrap();
    state
        .upsert_member(&tr_pk, &[CommunityRole::Tourist], &[], false, "t-m3")
        .await
        .unwrap();

    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let mut ws_ed = open_authed_ws(port, &educator, &clock).await;
    let mut ws_pm = open_authed_ws(port, &pm, &clock).await;
    let mut ws_tr = open_authed_ws(port, &tourist, &clock).await;

    // Open persistent live subscriptions on Tourist & ProgramMember
    for ws in [&mut ws_pm, &mut ws_tr] {
        ws.send(TungsteniteMsg::Text(
            serde_json::json!(["REQ", "live-all", { "kinds": [30004, 30023] }])
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        assert_eq!(next_json_frame(ws).await[0], "EOSE");
    }

    let now = clock.now_unix();
    let publish_at = now + 3_600;

    // 1. Draft Tourist course + Published ProgramMember course BOTH referencing `shared-l1`
    let draft_tour_course = educator
        .sign_nostr_event(
            now,
            30004,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "draft-tour".to_string()],
                vec!["role".to_string(), "tourist".to_string()],
                vec!["status".to_string(), "draft".to_string()],
                vec!["a".to_string(), format!("30023:{ed_pk}:shared-l1")],
            ],
            "Draft Tourist Course".to_string(),
            "t-c-draft",
        )
        .unwrap();
    let pub_pm_course = educator
        .sign_nostr_event(
            now + 1,
            30004,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "pub-pm".to_string()],
                vec!["role".to_string(), "program_member".to_string()],
                vec!["a".to_string(), format!("30023:{ed_pk}:shared-l1")],
            ],
            "Published PM Course".to_string(),
            "t-c-pm",
        )
        .unwrap();
    // 2. Scheduled Tourist course (`publish_at = now + 3600`) with zero `a`-tags (educator slug map!)
    //    AND another scheduled Tourist course with explicit `a`-tag (`coord` map!)
    let sched_course_coord = educator
        .sign_nostr_event(
            now + 2,
            30004,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "sched-tour".to_string()],
                vec!["role".to_string(), "tourist".to_string()],
                vec!["status".to_string(), "scheduled".to_string()],
                vec!["publish_at_unix".to_string(), publish_at.to_string()],
                vec!["a".to_string(), format!("30023:{ed_pk}:sched-l1")],
            ],
            "Scheduled Tour Course".to_string(),
            "t-c-sched",
        )
        .unwrap();
    let sched_course_slug = educator
        .sign_nostr_event(
            now + 3,
            30004,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "sched-slug-course".to_string()],
                vec!["role".to_string(), "tourist".to_string()],
                vec!["status".to_string(), "scheduled".to_string()],
                vec!["publish_at_unix".to_string(), publish_at.to_string()],
            ],
            "Scheduled Zero-A-Tag Educator Course".to_string(),
            "t-c-sched-slug",
        )
        .unwrap();

    for ev in [&draft_tour_course, &pub_pm_course, &sched_course_coord, &sched_course_slug] {
        ws_ed
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", ev]).to_string().into(),
            ))
            .await
            .unwrap();
        let ok = next_json_frame(&mut ws_ed).await;
        assert_eq!(ok[2], true, "course publish failed: {ok:?}");
    }

    // ProgramMember receives ONLY `pub_pm_course` live (NEVER draft or scheduled courses!)
    let pm_live_course = next_json_frame(&mut ws_pm).await;
    assert_eq!(pm_live_course[2]["id"], pub_pm_course.id);

    // 3. Publish `shared-l1`, `sched-l1`, `sched-slug-l1`, `draft-lesson`, AND `draft-news`!
    let shared_lesson = educator
        .sign_nostr_event(
            now + 4,
            30023,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "shared-l1".to_string()],
            ],
            "Shared lesson content".to_string(),
            "t-l-shared",
        )
        .unwrap();
    let sched_lesson = educator
        .sign_nostr_event(
            now + 5,
            30023,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "sched-l1".to_string()],
            ],
            "Scheduled coord lesson".to_string(),
            "t-l-sched",
        )
        .unwrap();
    let sched_slug_lesson = educator
        .sign_nostr_event(
            now + 6,
            30023,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "sched-slug-l1".to_string()],
                vec!["course".to_string(), "sched-slug-course".to_string()],
            ],
            "Scheduled slug lesson".to_string(),
            "t-l-sched-slug",
        )
        .unwrap();
    let draft_news = educator
        .sign_nostr_event(
            now + 7,
            30023,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "draft-news-1".to_string()],
                vec!["t".to_string(), "community-news".to_string()],
                vec!["status".to_string(), "draft".to_string()],
            ],
            "Draft news MUST be hidden from learners!".to_string(),
            "t-l-draft-news",
        )
        .unwrap();

    for ev in [&shared_lesson, &sched_lesson, &sched_slug_lesson, &draft_news] {
        ws_ed
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", ev]).to_string().into(),
            ))
            .await
            .unwrap();
        let ok = next_json_frame(&mut ws_ed).await;
        assert_eq!(ok[2], true, "lesson publish failed: {ok:?}");
    }

    // ProgramMember receives `shared_lesson` live; Tourist MUST receive ZERO live events!
    let pm_live_lesson = next_json_frame(&mut ws_pm).await;
    assert_eq!(pm_live_lesson[2]["id"], shared_lesson.id);
    assert!(
        tokio::time::timeout(Duration::from_millis(120), ws_tr.next())
            .await
            .is_err(),
        "Tourist MUST receive ZERO live broadcast frames for draft/scheduled courses, shared lessons, or draft news!"
    );

    // Backfill before `publish_at`: Tourist sees 0 courses/lessons; ProgramMember sees ONLY pub_pm_course + shared_lesson; Educator sees ALL 8!
    assert!(
        collect_req_ids(&mut ws_tr, "bf-tr-before", serde_json::json!({"kinds":[30004,30023]}))
            .await
            .is_empty(),
        "Tourist must see 0 events before scheduled publish_at_unix"
    );
    let pm_bf = collect_req_ids(&mut ws_pm, "bf-pm-before", serde_json::json!({"kinds":[30004,30023]})).await;
    assert_eq!(pm_bf.len(), 2);
    assert!(pm_bf.contains(&pub_pm_course.id));
    assert!(pm_bf.contains(&shared_lesson.id));
    let ed_bf = collect_req_ids(&mut ws_ed, "bf-ed-all", serde_json::json!({"kinds":[30004,30023]})).await;
    assert_eq!(ed_bf.len(), 8);

    // 4. Advance ClockPort to exact `publish_at` -> scheduled courses & lessons activate INSTANTLY
    //    with ZERO DB mutation across BOTH `by_lesson_coord` AND `by_educator_course_slug`!
    clock.advance_seconds(3_600);
    let tr_after = collect_req_ids(&mut ws_tr, "bf-tr-after", serde_json::json!({"kinds":[30004,30023]})).await;
    assert!(tr_after.contains(&sched_course_coord.id));
    assert!(tr_after.contains(&sched_course_slug.id));
    assert!(tr_after.contains(&sched_lesson.id));
    assert!(tr_after.contains(&sched_slug_lesson.id));
    assert!(!tr_after.contains(&draft_tour_course.id));
    assert!(!tr_after.contains(&shared_lesson.id));
    assert!(!tr_after.contains(&draft_news.id));

    // 5. Malformed duplicate `status` injected directly in SQLite fails closed (hidden from learners)!
    let malformed_ev = educator
        .sign_nostr_event(
            clock.now_unix(),
            30004,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "malformed-dup".to_string()],
                vec!["role".to_string(), "tourist".to_string()],
                vec!["status".to_string(), "published".to_string()],
                vec!["status".to_string(), "draft".to_string()],
            ],
            "Malformed".to_string(),
            "t-mal-dup",
        )
        .unwrap();
    let mal_tags_json = serde_json::to_string(&malformed_ev.tags).unwrap();
    state
        .pool
        .execute(
            "INSERT INTO nostr_events (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
             VALUES (?1, ?2, ?3, 30004, ?4, ?5, ?6, NULL, NULL)",
            &[
                BindParam::Text(&malformed_ev.id),
                BindParam::Text(&malformed_ev.pubkey),
                BindParam::I64(malformed_ev.created_at),
                BindParam::Text(&mal_tags_json),
                BindParam::Text(&malformed_ev.content),
                BindParam::Text(&malformed_ev.sig),
            ],
        )
        .await
        .unwrap();
    let tr_mal = collect_req_ids(&mut ws_tr, "bf-tr-mal", serde_json::json!({"kinds":[30004]})).await;
    assert!(!tr_mal.contains(&malformed_ev.id), "duplicate status MUST fail closed hidden!");

    srv.abort();
}

#[tokio::test]
async fn neg_fb1_sec_fb_03_04_raw_ws_kind5_blocked_and_direct_nip07_delete_hardening() {
    let clock = Arc::new(VirtualClock::new(1_800_000_000));
    let rng = Arc::new(SeededDeterministicRng::new(90_002));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let educator = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-ed").unwrap();
    let tourist = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-tr").unwrap();
    let own_pk = owner.nostr_pubkey_hex64().to_string();
    let ed_pk = educator.nostr_pubkey_hex64().to_string();
    let tr_pk = tourist.nostr_pubkey_hex64().to_string();

    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state = RelayAppState::try_new(pool, make_cfg(&own_pk), clock.clone(), rng, "t-boot")
        .await
        .unwrap();
    state
        .upsert_member(&ed_pk, &[CommunityRole::Educator], &[], false, "t-m1")
        .await
        .unwrap();
    state
        .upsert_member(&tr_pk, &[CommunityRole::Tourist], &[], false, "t-m2")
        .await
        .unwrap();

    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app_srv = app.clone();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app_srv.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let mut ws_ed = open_authed_ws(port, &educator, &clock).await;
    let mut ws_tr = open_authed_ws(port, &tourist, &clock).await;
    let now = clock.now_unix();

    // 1. Raw WS `kind:5` targeting 30004/30023 MUST be blocked (`RELAY_CHANNEL_ACL_DENIED`)
    let ws_del_a = educator
        .sign_nostr_event(
            now,
            5,
            vec![
                vec!["-".to_string()],
                vec!["a".to_string(), format!("30023:{ed_pk}:intro")],
            ],
            String::new(),
            "t-ws-k5-a",
        )
        .unwrap();
    ws_ed
        .send(TungsteniteMsg::Text(
            serde_json::json!(["EVENT", ws_del_a]).to_string().into(),
        ))
        .await
        .unwrap();
    let res_a = next_json_frame(&mut ws_ed).await;
    assert_eq!(res_a[2], false);
    assert!(res_a[3].as_str().unwrap().contains(ErrorCode::RelayChannelAclDenied.as_str()));

    // Tourist raw WS `kind:5` denied even without classroom tags
    let ws_tr_del = tourist
        .sign_nostr_event(
            now,
            5,
            vec![vec!["-".to_string()], vec!["e".to_string(), "a".repeat(64)]],
            String::new(),
            "t-ws-k5-tr",
        )
        .unwrap();
    ws_tr
        .send(TungsteniteMsg::Text(
            serde_json::json!(["EVENT", ws_tr_del]).to_string().into(),
        ))
        .await
        .unwrap();
    let res_tr = next_json_frame(&mut ws_tr).await;
    assert_eq!(res_tr[2], false);

    // 2. Seed Owner's course + Educator's course (`c1`) referencing `intro` + sibling lesson `intro-2`
    let publish = |vault: &SeparatedKeyVault, ev: &NostrEventEnvelope| {
        let app_c = app.clone();
        let now_ts = clock.now_unix();
        let body = serde_json::to_vec(&serde_json::json!({ "event": ev })).unwrap();
        let hdr = sign_nip98(vault, now_ts, "POST", "/api/v1/admin/classroom/publish", Some(&sha256_hex(&body)));
        async move { send_admin_json(&app_c, Method::POST, "/api/v1/admin/classroom/publish", &hdr, body).await }
    };

    let own_course = owner
        .sign_nostr_event(
            now,
            30004,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "owner-course".to_string()],
                vec!["role".to_string(), "neighbor".to_string()],
            ],
            "Owner course".to_string(),
            "t-oc",
        )
        .unwrap();
    assert_eq!(publish(&owner, &own_course).await.0, StatusCode::OK);

    let ed_lesson_intro = educator
        .sign_nostr_event(
            now,
            30023,
            vec![vec!["-".to_string()], vec!["d".to_string(), "intro".to_string()]],
            "Lesson intro".to_string(),
            "t-l-intro",
        )
        .unwrap();
    let ed_lesson_intro2 = educator
        .sign_nostr_event(
            now,
            30023,
            vec![vec!["-".to_string()], vec!["d".to_string(), "intro-2".to_string()]],
            "Lesson intro-2 (MUST survive deleting intro!)".to_string(),
            "t-l-intro2",
        )
        .unwrap();
    let ed_course = educator
        .sign_nostr_event(
            now,
            30004,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "ed-course".to_string()],
                vec!["role".to_string(), "neighbor".to_string()],
                vec!["a".to_string(), format!("30023:{ed_pk}:intro")],
            ],
            "Educator course".to_string(),
            "t-ec",
        )
        .unwrap();
    assert_eq!(publish(&educator, &ed_lesson_intro).await.0, StatusCode::OK);
    assert_eq!(publish(&educator, &ed_lesson_intro2).await.0, StatusCode::OK);
    assert_eq!(publish(&educator, &ed_course).await.0, StatusCode::OK);

    let send_delete = |vault: &SeparatedKeyVault, ev: &NostrEventEnvelope| {
        let app_c = app.clone();
        let now_ts = clock.now_unix();
        let body = serde_json::to_vec(&serde_json::json!({ "event": ev })).unwrap();
        let hdr = sign_nip98(vault, now_ts, "POST", "/api/v1/admin/classroom/delete", Some(&sha256_hex(&body)));
        async move { send_admin_json(&app_c, Method::POST, "/api/v1/admin/classroom/delete", &hdr, body).await }
    };

    // 3. Non-Steward Educator targeting Owner's course -> 403 ADMIN_CLASSROOM_DELETE_FORBIDDEN
    let cross_del = educator
        .sign_nostr_event(
            now + 5,
            5,
            vec![
                vec!["-".to_string()],
                vec!["a".to_string(), format!("30004:{own_pk}:owner-course")],
                vec!["k".to_string(), "30004".to_string()],
            ],
            String::new(),
            "t-del-cross",
        )
        .unwrap();
    let (st, j) = send_delete(&educator, &cross_del).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(j["error"], "ADMIN_CLASSROOM_DELETE_FORBIDDEN");

    // 4. Orphan guard: deleting `intro` while active `ed-course` still references it -> 409 ADMIN_CLASSROOM_LESSON_IN_USE
    let orphan_del = educator
        .sign_nostr_event(
            now + 5,
            5,
            vec![
                vec!["-".to_string()],
                vec!["a".to_string(), format!("30023:{ed_pk}:intro")],
                vec!["k".to_string(), "30023".to_string()],
            ],
            String::new(),
            "t-del-orphan",
        )
        .unwrap();
    let (st, j) = send_delete(&educator, &orphan_del).await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(j["error"], "ADMIN_CLASSROOM_LESSON_IN_USE");

    // 5. Causality violation (`delete.created_at < target.created_at`) -> 409 ADMIN_CLASSROOM_STALE_EVENT
    let stale_del = educator
        .sign_nostr_event(
            now - 1,
            5,
            vec![
                vec!["-".to_string()],
                vec!["a".to_string(), format!("30004:{ed_pk}:ed-course")],
                vec!["a".to_string(), format!("30023:{ed_pk}:intro")],
                vec!["k".to_string(), "30004".to_string()],
                vec!["k".to_string(), "30023".to_string()],
            ],
            String::new(),
            "t-del-stale",
        )
        .unwrap();
    let (st, j) = send_delete(&educator, &stale_del).await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(j["error"], "ADMIN_CLASSROOM_STALE_EVENT");

    // 6. Freshness violation (`> 300 s` skew) -> 400 ADMIN_INVALID_PAYLOAD
    let expired_del = educator
        .sign_nostr_event(
            now - 301,
            5,
            vec![
                vec!["-".to_string()],
                vec!["a".to_string(), format!("30004:{ed_pk}:ed-course")],
                vec!["k".to_string(), "30004".to_string()],
            ],
            String::new(),
            "t-del-fresh",
        )
        .unwrap();
    let (st, _) = send_delete(&educator, &expired_del).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 7. Batch delete `ed-course` + `intro` together -> 200 OK; `intro-2` MUST survive untouched!
    let valid_del = educator
        .sign_nostr_event(
            now + 10,
            5,
            vec![
                vec!["-".to_string()],
                vec!["a".to_string(), format!("30004:{ed_pk}:ed-course")],
                vec!["a".to_string(), format!("30023:{ed_pk}:intro")],
                vec!["k".to_string(), "30004".to_string()],
                vec!["k".to_string(), "30023".to_string()],
            ],
            "Removing retired course and intro lesson".to_string(),
            "t-del-ok",
        )
        .unwrap();
    let (st, j) = send_delete(&educator, &valid_del).await;
    assert_eq!(st, StatusCode::OK, "batch delete failed: {j:?}");
    assert_eq!(j["deleted_count"], 2);

    // Replaying exact same signed `kind:5` with a fresh NIP-98 header -> 409 ADMIN_CLASSROOM_EVENT_TOMBSTONED!
    clock.advance_seconds(1);
    let (st_rep, j_rep) = send_delete(&educator, &valid_del).await;
    assert_eq!(st_rep, StatusCode::CONFLICT);
    assert_eq!(j_rep["error"], "ADMIN_CLASSROOM_EVENT_TOMBSTONED");

    // Verify zero `kind:5` rows persisted in `nostr_events`, `intro-2` survived, and audit log recorded!
    let k5_count = state
        .pool
        .fetch_scalar_i64("SELECT COUNT(*) FROM nostr_events WHERE kind = 5", &[])
        .await
        .unwrap();
    assert_eq!(k5_count, 0, "kind:5 delete MUST NEVER be persisted into nostr_events");

    let intro2_still_exists = state
        .pool
        .fetch_scalar_i64(
            "SELECT COUNT(*) FROM nostr_events WHERE id = ?1",
            &[BindParam::Text(&ed_lesson_intro2.id)],
        )
        .await
        .unwrap();
    assert_eq!(intro2_still_exists, 1, "deleting 'intro' MUST NOT delete 'intro-2'");

    let audit_count = state
        .pool
        .fetch_scalar_i64(
            "SELECT COUNT(*) FROM moderation_audit_log WHERE action = 'ADMIN_CLASSROOM_EVENT_DELETED'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(audit_count, 1);

    srv.abort();
}

#[tokio::test]
async fn neg_fb1_sec_fb_03_04_volatile_ram_kind5_phone_sign_delete_and_eviction() {
    let clock = Arc::new(VirtualClock::new(1_800_000_000));
    let rng = Arc::new(SeededDeterministicRng::new(90_003));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let educator = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-ed").unwrap();
    let own_pk = owner.nostr_pubkey_hex64().to_string();
    let ed_pk = educator.nostr_pubkey_hex64().to_string();

    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state = RelayAppState::try_new(pool, make_cfg(&own_pk), clock.clone(), rng, "t-boot")
        .await
        .unwrap();
    state
        .upsert_member(&ed_pk, &[CommunityRole::Educator], &[], false, "t-m1")
        .await
        .unwrap();
    let app = build_router(state.clone());
    let now = clock.now_unix();

    // Seed Educator course referencing `l1`, plus standalone `l2`
    for ev in [
        educator
            .sign_nostr_event(
                now,
                30023,
                vec![vec!["-".to_string()], vec!["d".to_string(), "l1".to_string()]],
                "L1".to_string(),
                "t-l1",
            )
            .unwrap(),
        educator
            .sign_nostr_event(
                now,
                30023,
                vec![vec!["-".to_string()], vec!["d".to_string(), "l2".to_string()]],
                "L2".to_string(),
                "t-l2",
            )
            .unwrap(),
        educator
            .sign_nostr_event(
                now,
                30004,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "c1".to_string()],
                    vec!["role".to_string(), "neighbor".to_string()],
                    vec!["a".to_string(), format!("30023:{ed_pk}:l1")],
                ],
                "C1".to_string(),
                "t-c1",
            )
            .unwrap(),
    ] {
        let body = serde_json::to_vec(&serde_json::json!({ "event": ev })).unwrap();
        let hdr = sign_nip98(
            &educator,
            now,
            "POST",
            "/api/v1/admin/classroom/publish",
            Some(&sha256_hex(&body)),
        );
        assert_eq!(
            send_admin_json(&app, Method::POST, "/api/v1/admin/classroom/publish", &hdr, body)
                .await
                .0,
            StatusCode::OK
        );
    }

    // 1. Pre-queue orphan guard rejects queuing `kind:5` for `l1` while `c1` references it!
    let bad_q_body = serde_json::to_vec(&serde_json::json!({
        "kind": 5,
        "summary_label": "Delete in-use lesson",
        "tags": [["-"], ["a", format!("30023:{ed_pk}:l1")], ["k", "30023"]],
        "content": "Orphan attempt"
    }))
    .unwrap();
    let hdr = sign_nip98(
        &educator,
        now,
        "POST",
        "/api/v1/admin/classroom/sign-requests",
        Some(&sha256_hex(&bad_q_body)),
    );
    let (st, j) = send_admin_json(
        &app,
        Method::POST,
        "/api/v1/admin/classroom/sign-requests",
        &hdr,
        bad_q_body,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(j["error"], "ADMIN_CLASSROOM_LESSON_IN_USE");
    assert_eq!(state.admin_api.pending_classroom_delete_sign_request_count(), 0);

    // 2. Queue valid `kind:5` for unattached `l2` -> 201 Created in RAM (`d_slug == "l2"`)
    let del_tags = vec![
        vec!["-".to_string()],
        vec!["a".to_string(), format!("30023:{ed_pk}:l2")],
        vec!["k".to_string(), "30023".to_string()],
    ];
    let ok_q_body = serde_json::to_vec(&serde_json::json!({
        "kind": 5,
        "summary_label": "Delete L2 permanently",
        "tags": del_tags,
        "content": "Cleanup"
    }))
    .unwrap();
    let hdr2 = sign_nip98(
        &educator,
        now + 1,
        "POST",
        "/api/v1/admin/classroom/sign-requests",
        Some(&sha256_hex(&ok_q_body)),
    );
    let (st2, j2) = send_admin_json(
        &app,
        Method::POST,
        "/api/v1/admin/classroom/sign-requests",
        &hdr2,
        ok_q_body,
    )
    .await;
    assert_eq!(st2, StatusCode::CREATED);
    assert_eq!(j2["kind"], 5);
    assert_eq!(j2["d_slug"], "l2");
    let req_id = j2["req_id"].as_str().unwrap().to_string();
    assert_eq!(state.admin_api.pending_classroom_delete_sign_request_count(), 1);

    // 3. `GET /sign-requests/pending` surfaces `kind: 5` with `d_slug == "l2"`
    let hdr_p = sign_nip98(
        &educator,
        now + 2,
        "GET",
        "/api/v1/admin/classroom/sign-requests/pending",
        None,
    );
    let (st_p, j_p) = send_admin_json(
        &app,
        Method::GET,
        "/api/v1/admin/classroom/sign-requests/pending",
        &hdr_p,
        Vec::new(),
    )
    .await;
    assert_eq!(st_p, StatusCode::OK);
    let pending = j_p["requests"].as_array().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["req_id"], req_id);
    assert_eq!(pending[0]["kind"], 5);
    assert_eq!(pending[0]["d_slug"], "l2");

    // 4. Complete `kind:5` phone sign request -> returns additive `deleted_count`/`deleted_coords`/`deleted_event_ids`!
    let signed_del = educator
        .sign_nostr_event(now + 3, 5, del_tags.clone(), "Cleanup".to_string(), "t-srq-del")
        .unwrap();
    let comp_path = format!("/api/v1/admin/classroom/sign-requests/{req_id}/complete");
    let comp_body = serde_json::to_vec(&serde_json::json!({ "signed_event": signed_del })).unwrap();
    let hdr_c = sign_nip98(&educator, now + 3, "POST", &comp_path, Some(&sha256_hex(&comp_body)));
    let (st_c, j_c) = send_admin_json(&app, Method::POST, &comp_path, &hdr_c, comp_body).await;
    assert_eq!(st_c, StatusCode::OK, "phone delete complete failed: {j_c:?}");
    assert_eq!(j_c["status"], "completed");
    assert_eq!(j_c["kind"], 5);
    assert_eq!(j_c["d_slug"], "l2");
    assert_eq!(j_c["deleted_count"], 1);
    assert_eq!(state.admin_api.pending_classroom_delete_sign_request_count(), 0);

    // 5. Cancel pending RAM `kind:5` delete request via `DELETE /sign-requests/{req_id}`!
    let cancel_q_body = serde_json::to_vec(&serde_json::json!({
        "kind": 5,
        "summary_label": "Cancelable delete C1",
        "tags": [["-"], ["a", format!("30004:{ed_pk}:c1")], ["k", "30004"]],
        "content": ""
    }))
    .unwrap();
    let hdr_can_q = sign_nip98(
        &educator,
        now + 4,
        "POST",
        "/api/v1/admin/classroom/sign-requests",
        Some(&sha256_hex(&cancel_q_body)),
    );
    let (st_cq, j_cq) = send_admin_json(
        &app,
        Method::POST,
        "/api/v1/admin/classroom/sign-requests",
        &hdr_can_q,
        cancel_q_body,
    )
    .await;
    assert_eq!(st_cq, StatusCode::CREATED);
    let cancel_req_id = j_cq["req_id"].as_str().unwrap().to_string();
    let cancel_path = format!("/api/v1/admin/classroom/sign-requests/{cancel_req_id}");
    let hdr_can = sign_nip98(&educator, now + 5, "DELETE", &cancel_path, None);
    let (st_can, j_can) = send_admin_json(&app, Method::DELETE, &cancel_path, &hdr_can, Vec::new()).await;
    assert_eq!(st_can, StatusCode::OK);
    assert_eq!(j_can["status"], "cancelled");
    assert_eq!(state.admin_api.pending_classroom_delete_sign_request_count(), 0);

    // 6. `evict_sessions_for_pubkey` MUST unconditionally purge pending RAM `kind:5` delete entries!
    let evict_q_body = serde_json::to_vec(&serde_json::json!({
        "kind": 5,
        "summary_label": "Delete C1",
        "tags": [["-"], ["a", format!("30004:{ed_pk}:c1")], ["k", "30004"]],
        "content": ""
    }))
    .unwrap();
    let hdr_ev = sign_nip98(
        &educator,
        now + 6,
        "POST",
        "/api/v1/admin/classroom/sign-requests",
        Some(&sha256_hex(&evict_q_body)),
    );
    assert_eq!(
        send_admin_json(
            &app,
            Method::POST,
            "/api/v1/admin/classroom/sign-requests",
            &hdr_ev,
            evict_q_body,
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(state.admin_api.pending_classroom_delete_sign_request_count(), 1);
    state.admin_api.evict_sessions_for_pubkey(&ed_pk);
    assert_eq!(
        state.admin_api.pending_classroom_delete_sign_request_count(),
        0,
        "SEC-FB-03: evict_sessions_for_pubkey MUST purge pending RAM kind:5 entries!"
    );
}

#[tokio::test]
async fn neg_fb1_sec_fb_01_02_06_streaming_media_upload_audio_validation_and_preview() {
    let clock = Arc::new(VirtualClock::new(1_800_000_000));
    let rng = Arc::new(SeededDeterministicRng::new(90_004));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let educator = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-ed").unwrap();
    let moderator = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-mod").unwrap();
    let own_pk = owner.nostr_pubkey_hex64().to_string();
    let ed_pk = educator.nostr_pubkey_hex64().to_string();
    let mod_pk = moderator.nostr_pubkey_hex64().to_string();

    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state = RelayAppState::try_new(pool, make_cfg(&own_pk), clock.clone(), rng, "t-boot")
        .await
        .unwrap();
    state
        .upsert_member(&ed_pk, &[CommunityRole::Educator], &[], false, "t-m1")
        .await
        .unwrap();
    state
        .upsert_member(&mod_pk, &[CommunityRole::Moderator], &[], false, "t-m2")
        .await
        .unwrap();
    let app = build_router(state.clone());
    let now = clock.now_unix();
    let upload_path = "/api/v1/admin/classroom/media-upload";

    let png = minimal_valid_png();
    let mp3 = minimal_clean_mp3();
    let mp4 = minimal_clean_mp4();

    // 1. Pre-body gates BEFORE streaming:
    // (a) Missing Content-Length -> 400
    let req_no_cl = Request::builder()
        .method(Method::POST)
        .uri(upload_path)
        .header(header::ORIGIN, TEST_RELAY_HTTPS)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "image/png")
        .header(
            "x-nostr-auth",
            sign_nip98(&educator, now, "POST", upload_path, Some(&sha256_hex(&png))),
        )
        .body(Body::from(png.clone()))
        .unwrap();
    assert_eq!(app.clone().oneshot(req_no_cl).await.unwrap().status(), StatusCode::BAD_REQUEST);

    // (b) Content-Length > 5 MiB for image -> 413 BEFORE buffering!
    let req_big_cl = Request::builder()
        .method(Method::POST)
        .uri(upload_path)
        .header(header::ORIGIN, TEST_RELAY_HTTPS)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "image/png")
        .header(header::CONTENT_LENGTH, (5 * 1024 * 1024 + 1).to_string())
        .header(
            "x-nostr-auth",
            sign_nip98(&educator, now, "POST", upload_path, Some(&sha256_hex(&png))),
        )
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(req_big_cl).await.unwrap().status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );

    // (c) Moderator RBAC denied BEFORE streaming -> 403
    let req_mod = Request::builder()
        .method(Method::POST)
        .uri(upload_path)
        .header(header::ORIGIN, TEST_RELAY_HTTPS)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "image/png")
        .header(header::CONTENT_LENGTH, png.len().to_string())
        .header(
            "x-nostr-auth",
            sign_nip98(&moderator, now, "POST", upload_path, Some(&sha256_hex(&png))),
        )
        .body(Body::from(png.clone()))
        .unwrap();
    assert_eq!(app.clone().oneshot(req_mod).await.unwrap().status(), StatusCode::FORBIDDEN);

    // (d) NIP-98 missing `payload` tag denied BEFORE streaming -> 401
    let req_no_payload_tag = Request::builder()
        .method(Method::POST)
        .uri(upload_path)
        .header(header::ORIGIN, TEST_RELAY_HTTPS)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "image/png")
        .header(header::CONTENT_LENGTH, png.len().to_string())
        .header("x-nostr-auth", sign_nip98(&educator, now, "POST", upload_path, None))
        .body(Body::from(png.clone()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(req_no_payload_tag).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // 2. `Semaphore(2)` saturation test using 2 real paused streaming bodies!
    let (tx1, rx1) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(1);
    let (tx2, rx2) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(1);
    let stream1 = futures_util::stream::unfold(rx1, |mut r| async move {
        r.recv().await.map(|item| (item, r))
    });
    let stream2 = futures_util::stream::unfold(rx2, |mut r| async move {
        r.recv().await.map(|item| (item, r))
    });

    let app1 = app.clone();
    let hdr1 = sign_nip98(&educator, now + 1, "POST", upload_path, Some(&sha256_hex(&png)));
    let len_str = png.len().to_string();
    let len_str2 = len_str.clone();
    let t1 = tokio::spawn(async move {
        let req = Request::builder()
            .method(Method::POST)
            .uri(upload_path)
            .header(header::ORIGIN, TEST_RELAY_HTTPS)
            .header("sec-fetch-site", "same-origin")
            .header(header::CONTENT_TYPE, "image/png")
            .header(header::CONTENT_LENGTH, len_str)
            .header("x-nostr-auth", hdr1)
            .body(Body::from_stream(stream1))
            .unwrap();
        app1.oneshot(req).await.unwrap().status()
    });
    let app2 = app.clone();
    let hdr2 = sign_nip98(&educator, now + 2, "POST", upload_path, Some(&sha256_hex(&png)));
    let t2 = tokio::spawn(async move {
        let req = Request::builder()
            .method(Method::POST)
            .uri(upload_path)
            .header(header::ORIGIN, TEST_RELAY_HTTPS)
            .header("sec-fetch-site", "same-origin")
            .header(header::CONTENT_TYPE, "image/png")
            .header(header::CONTENT_LENGTH, len_str2)
            .header("x-nostr-auth", hdr2)
            .body(Body::from_stream(stream2))
            .unwrap();
        app2.oneshot(req).await.unwrap().status()
    });

    // Give both streaming tasks a moment to acquire BOTH Semaphore(2) permits and park on `to_bytes`
    tokio::time::sleep(Duration::from_millis(60)).await;

    // 3rd concurrent upload MUST immediately fail with 429 RELAY_RATE_LIMITED!
    let req3 = Request::builder()
        .method(Method::POST)
        .uri(upload_path)
        .header(header::ORIGIN, TEST_RELAY_HTTPS)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "image/png")
        .header(header::CONTENT_LENGTH, png.len().to_string())
        .header(
            "x-nostr-auth",
            sign_nip98(&educator, now + 3, "POST", upload_path, Some(&sha256_hex(&png))),
        )
        .body(Body::from(png.clone()))
        .unwrap();
    let resp3 = app.clone().oneshot(req3).await.unwrap();
    assert_eq!(resp3.status(), StatusCode::TOO_MANY_REQUESTS);

    // Complete streams 1 & 2 -> both succeed (`201 Created`) and release permits!
    tx1.send(Ok(axum::body::Bytes::from(png.clone()))).await.unwrap();
    drop(tx1);
    tx2.send(Ok(axum::body::Bytes::from(png.clone()))).await.unwrap();
    drop(tx2);
    assert_eq!(t1.await.unwrap(), StatusCode::CREATED);
    assert_eq!(t2.await.unwrap(), StatusCode::CREATED);

    // 3. Valid MP3 & MP4 audio uploads -> 201 Created (`media_kind = "audio"`); poisoned MP4 (`©xyz`) -> 400!
    let mp3_req = Request::builder()
        .method(Method::POST)
        .uri(upload_path)
        .header(header::ORIGIN, TEST_RELAY_HTTPS)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "audio/mpeg")
        .header(header::CONTENT_LENGTH, mp3.len().to_string())
        .header(
            "x-nostr-auth",
            sign_nip98(&educator, now + 4, "POST", upload_path, Some(&sha256_hex(&mp3))),
        )
        .body(Body::from(mp3.clone()))
        .unwrap();
    let mp3_resp = app.clone().oneshot(mp3_req).await.unwrap();
    assert_eq!(mp3_resp.status(), StatusCode::CREATED);
    let mp3_json: Value =
        serde_json::from_slice(&mp3_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(mp3_json["media_kind"], "audio");
    assert_eq!(mp3_json["mime"], "audio/mpeg");
    let mp3_sha = mp3_json["sha256"].as_str().unwrap().to_string();

    let mp4_req = Request::builder()
        .method(Method::POST)
        .uri(upload_path)
        .header(header::ORIGIN, TEST_RELAY_HTTPS)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "audio/mp4")
        .header(header::CONTENT_LENGTH, mp4.len().to_string())
        .header(
            "x-nostr-auth",
            sign_nip98(&educator, now + 5, "POST", upload_path, Some(&sha256_hex(&mp4))),
        )
        .body(Body::from(mp4.clone()))
        .unwrap();
    assert_eq!(app.clone().oneshot(mp4_req).await.unwrap().status(), StatusCode::CREATED);

    // Poisoned MP4 carrying `©xyz` GPS atom -> 400 ZERO_GPS_VIOLATION
    let ftyp = mk_mp4_box(b"ftyp", b"M4A \x00\x00\x00\x00M4A isom");
    let moov_gps = mk_mp4_box(b"moov", &mk_mp4_box(b"udta", &mk_mp4_box(b"\xA9xyz", b"+37.33-122.03/")));
    let mdat = mk_mp4_box(b"mdat", b"\x01\x02");
    let mut bad_mp4 = Vec::new();
    bad_mp4.extend_from_slice(&ftyp);
    bad_mp4.extend_from_slice(&moov_gps);
    bad_mp4.extend_from_slice(&mdat);
    let bad_mp4_req = Request::builder()
        .method(Method::POST)
        .uri(upload_path)
        .header(header::ORIGIN, TEST_RELAY_HTTPS)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "audio/mp4")
        .header(header::CONTENT_LENGTH, bad_mp4.len().to_string())
        .header(
            "x-nostr-auth",
            sign_nip98(&educator, now + 6, "POST", upload_path, Some(&sha256_hex(&bad_mp4))),
        )
        .body(Body::from(bad_mp4))
        .unwrap();
    assert_eq!(app.clone().oneshot(bad_mp4_req).await.unwrap().status(), StatusCode::BAD_REQUEST);

    // POST-SEC-01/02/03 end-to-end HTTP proofs on `/media-upload`:
    let mk_ogg_laced = |header_type: u8, lacing: &[u8], payload: &[u8]| -> Vec<u8> {
        let mut out = Vec::with_capacity(27 + lacing.len() + payload.len());
        out.extend_from_slice(b"OggS");
        out.push(0x00);
        out.push(header_type);
        out.extend_from_slice(&[0u8; 20]);
        out.push(lacing.len() as u8);
        out.extend_from_slice(lacing);
        out.extend_from_slice(payload);
        out
    };
    // (i) Ogg Page 0 multi-packet GPS packing -> 400
    let p0_a = b"OpusHead\x01\x01\x38\x01\x80\xBB\x00\x00";
    let p0_b = b"OpusTagsLOCATION=+37.3318-122.0312/";
    let mut ogg_p0_multi_payload = Vec::new();
    ogg_p0_multi_payload.extend_from_slice(p0_a);
    ogg_p0_multi_payload.extend_from_slice(p0_b);
    let ogg_p0_multi = mk_ogg_laced(0x02, &[p0_a.len() as u8, p0_b.len() as u8], &ogg_p0_multi_payload);

    // (ii) Ogg Page 2 offset-laced `OpusTags` GPS packing -> 400
    let mut ogg_p2_offset = mk_ogg_laced(0x02, &[p0_a.len() as u8], p0_a);
    let ok_tags = b"OpusTags\x06\x00\x00\x00kijiji";
    ogg_p2_offset.extend_from_slice(&mk_ogg_laced(0x00, &[ok_tags.len() as u8], ok_tags));
    let mut p2_buf = b"\x01\x02\x03".to_vec();
    p2_buf.extend_from_slice(p0_b);
    ogg_p2_offset.extend_from_slice(&mk_ogg_laced(0x00, &[3, p0_b.len() as u8], &p2_buf));

    // (iii) Ogg cross-page split `METADATA_BLOCK_PICTURE=` containing `Exif\0` (`RXhpZgA=`) -> 400
    let mut split_p1 = b"OpusTags".to_vec();
    let split_prefix = b"METADATA_BLOCK_PICTURE=RXh";
    split_p1.extend(std::iter::repeat_n(b'A', 255 - split_p1.len() - split_prefix.len()));
    split_p1.extend_from_slice(split_prefix);
    let split_p2 = b"pZgA=";
    let mut ogg_split_exif = mk_ogg_laced(0x02, &[p0_a.len() as u8], p0_a);
    ogg_split_exif.extend_from_slice(&mk_ogg_laced(0x00, &[255], &split_p1));
    ogg_split_exif.extend_from_slice(&mk_ogg_laced(0x01, &[split_p2.len() as u8], split_p2));

    // (iv) Top-level MP4 `meta` containing binary fixed-point `loci` GPS atom -> 400
    let mut top_meta_body = vec![0u8; 4];
    top_meta_body.extend_from_slice(&mk_mp4_box(b"loci", &[0, 0, 0, 0, 0x12, 0x34, 0x56, 0x78]));
    let mut mp4_top_loci = minimal_clean_mp4();
    mp4_top_loci.extend_from_slice(&mk_mp4_box(b"meta", &top_meta_body));

    // (v) MP3 ID3v2 non-zero padding tail containing `GEOB`/`MZ` -> 400
    let mut bad_id3_body = b"TIT2\x00\x00\x00\x04\x00\x00\x03Hi!\x00\x00GEOB\x00\x00\x00\x02\x00\x00MZ".to_vec();
    let id3_sz = bad_id3_body.len() as u32;
    let mut mp3_bad_pad = vec![
        b'I', b'D', b'3', 3, 0, 0,
        ((id3_sz >> 21) & 0x7F) as u8,
        ((id3_sz >> 14) & 0x7F) as u8,
        ((id3_sz >> 7) & 0x7F) as u8,
        (id3_sz & 0x7F) as u8,
    ];
    mp3_bad_pad.append(&mut bad_id3_body);
    mp3_bad_pad.extend_from_slice(&minimal_clean_mp3());

    for (idx, (mime, payload, label)) in [
        ("audio/ogg", ogg_p0_multi, "POST-SEC-01 p0 multi-packet"),
        ("audio/ogg", ogg_p2_offset, "POST-SEC-01 p2 offset-laced OpusTags"),
        ("audio/ogg", ogg_split_exif, "POST-SEC-01 cross-page split METADATA_BLOCK_PICTURE"),
        ("audio/mp4", mp4_top_loci, "POST-SEC-02 top-level meta loci"),
        ("audio/mpeg", mp3_bad_pad, "POST-SEC-03 ID3v2 non-zero padding tail"),
    ]
    .into_iter()
    .enumerate()
    {
        let r = Request::builder()
            .method(Method::POST)
            .uri(upload_path)
            .header(header::ORIGIN, TEST_RELAY_HTTPS)
            .header("sec-fetch-site", "same-origin")
            .header(header::CONTENT_TYPE, mime)
            .header(header::CONTENT_LENGTH, payload.len().to_string())
            .header(
                "x-nostr-auth",
                sign_nip98(
                    &educator,
                    now + 40 + idx as i64,
                    "POST",
                    upload_path,
                    Some(&sha256_hex(&payload)),
                ),
            )
            .body(Body::from(payload))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(r).await.unwrap().status(),
            StatusCode::BAD_REQUEST,
            "{label} MUST be rejected 400"
        );
    }

    // 4. `GET /api/v1/admin/classroom/media/{sha256}` returns 200 + exact 6 security headers!
    let get_path = format!("/api/v1/admin/classroom/media/{mp3_sha}");
    let get_req = Request::builder()
        .method(Method::GET)
        .uri(&get_path)
        .header("x-nostr-auth", sign_nip98(&educator, now + 7, "GET", &get_path, None))
        .body(Body::empty())
        .unwrap();
    let get_resp = app.clone().oneshot(get_req).await.unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let h = get_resp.headers();
    assert_eq!(h.get(header::CONTENT_TYPE).unwrap(), "audio/mpeg");
    assert_eq!(
        h.get(header::CONTENT_SECURITY_POLICY).unwrap(),
        "default-src 'none'; sandbox"
    );
    assert_eq!(h.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
    assert_eq!(h.get("cross-origin-resource-policy").unwrap(), "same-origin");
    assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "private, no-store");
    assert_eq!(h.get(header::CONTENT_DISPOSITION).unwrap(), "inline");

    // Uniform 404 when tombstoned, Class B-1, or magic-MIME mismatch!
    record_tombstone(
        &state.pool,
        TombstoneArtifactType::Blob,
        &mp3_sha,
        now + 8,
        "TEST_PURGE",
        "t-tomb-media",
    )
    .await
    .unwrap();
    let get_tomb = Request::builder()
        .method(Method::GET)
        .uri(&get_path)
        .header("x-nostr-auth", sign_nip98(&educator, now + 8, "GET", &get_path, None))
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.clone().oneshot(get_tomb).await.unwrap().status(), StatusCode::NOT_FOUND);

    // ON CONFLICT collision gate + GET uniform 404 on Class B-1, QUARANTINED, and magic-MIME mismatch (`SEC-FB-06`)
    let mut b1_mp3 = vec![0xFF, 0xFB, 0x90, 0x64, 0x77, 0x88, 0x99];
    let b1_sha = sha256_hex(&b1_mp3);
    state
        .pool
        .execute(
            "INSERT INTO blossom_blobs \
             (sha256, storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, scan_status, created_at_unix, payload) \
             VALUES (?1, 'B-1', 'audio/mpeg', ?2, ?3, NULL, 'CLEAN', ?4, ?5)",
            &[
                BindParam::Text(&b1_sha),
                BindParam::I64(b1_mp3.len() as i64),
                BindParam::Text(&ed_pk),
                BindParam::I64(now),
                BindParam::Bytes(&b1_mp3),
            ],
        )
        .await
        .unwrap();
    let req_b1_collide = Request::builder()
        .method(Method::POST)
        .uri(upload_path)
        .header(header::ORIGIN, TEST_RELAY_HTTPS)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "audio/mpeg")
        .header(header::CONTENT_LENGTH, b1_mp3.len().to_string())
        .header(
            "x-nostr-auth",
            sign_nip98(&educator, now + 8, "POST", upload_path, Some(&b1_sha)),
        )
        .body(Body::from(b1_mp3.clone()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(req_b1_collide).await.unwrap().status(),
        StatusCode::CONFLICT,
        "Class B-1 hash collision MUST fail closed 409"
    );
    let get_b1_path = format!("/api/v1/admin/classroom/media/{b1_sha}");
    let get_b1 = Request::builder()
        .method(Method::GET)
        .uri(&get_b1_path)
        .header("x-nostr-auth", sign_nip98(&educator, now + 8, "GET", &get_b1_path, None))
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.clone().oneshot(get_b1).await.unwrap().status(), StatusCode::NOT_FOUND);

    // Magic-MIME mismatch stored row (stored mime `image/png` but MP3 payload) -> uniform 404!
    b1_mp3.push(0xAA);
    let mm_sha = sha256_hex(&b1_mp3);
    state
        .pool
        .execute(
            "INSERT INTO blossom_blobs \
             (sha256, storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, scan_status, created_at_unix, payload) \
             VALUES (?1, 'A', 'image/png', ?2, ?3, NULL, 'CLEAN', ?4, ?5)",
            &[
                BindParam::Text(&mm_sha),
                BindParam::I64(b1_mp3.len() as i64),
                BindParam::Text(&ed_pk),
                BindParam::I64(now),
                BindParam::Bytes(&b1_mp3),
            ],
        )
        .await
        .unwrap();
    let get_mm_path = format!("/api/v1/admin/classroom/media/{mm_sha}");
    let get_mm = Request::builder()
        .method(Method::GET)
        .uri(&get_mm_path)
        .header("x-nostr-auth", sign_nip98(&educator, now + 8, "GET", &get_mm_path, None))
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.clone().oneshot(get_mm).await.unwrap().status(), StatusCode::NOT_FOUND);

    // 5. `>= 95%` disk headroom circuit breaker -> 507 INSUFFICIENT_STORAGE!
    state.set_blossom_storage_circuit_breaker(BlossomStorageCircuitBreakerConfig {
        max_blossom_bytes: 1_024,
        circuit_breaker_pct: 50,
        data_dir_max_bytes: None,
        sqlite_file_path: None,
    });
    let big_mp3 = vec![0xFF, 0xFB, 0x90, 0x64].into_iter().chain(vec![0u8; 600]).collect::<Vec<u8>>();
    let req_507 = Request::builder()
        .method(Method::POST)
        .uri(upload_path)
        .header(header::ORIGIN, TEST_RELAY_HTTPS)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "audio/mpeg")
        .header(header::CONTENT_LENGTH, big_mp3.len().to_string())
        .header(
            "x-nostr-auth",
            sign_nip98(&owner, now + 9, "POST", upload_path, Some(&sha256_hex(&big_mp3))),
        )
        .body(Body::from(big_mp3))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(req_507).await.unwrap().status(),
        StatusCode::INSUFFICIENT_STORAGE
    );

    // 6. Per-pubkey `<= 20` uploads / `60 s` rate limit (`Owner` fresh bucket: 20 succeed, 21st -> 429!)
    state.set_blossom_storage_circuit_breaker(BlossomStorageCircuitBreakerConfig::default());
    for i in 0..20i64 {
        let r = Request::builder()
            .method(Method::POST)
            .uri(upload_path)
            .header(header::ORIGIN, TEST_RELAY_HTTPS)
            .header("sec-fetch-site", "same-origin")
            .header(header::CONTENT_TYPE, "image/png")
            .header(header::CONTENT_LENGTH, png.len().to_string())
            .header(
                "x-nostr-auth",
                sign_nip98(&owner, now + 10 + i, "POST", upload_path, Some(&sha256_hex(&png))),
            )
            .body(Body::from(png.clone()))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(r).await.unwrap().status(),
            StatusCode::CREATED,
            "upload #{i} should succeed within 20/60s window"
        );
    }
    let req_21 = Request::builder()
        .method(Method::POST)
        .uri(upload_path)
        .header(header::ORIGIN, TEST_RELAY_HTTPS)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "image/png")
        .header(header::CONTENT_LENGTH, png.len().to_string())
        .header(
            "x-nostr-auth",
            sign_nip98(&owner, now + 35, "POST", upload_path, Some(&sha256_hex(&png))),
        )
        .body(Body::from(png.clone()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(req_21).await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS,
        "21st upload within 60s MUST fail with 429 RELAY_RATE_LIMITED"
    );
}

#[tokio::test]
async fn neg_fb1_additive_admin_classroom_get_dto_projection() {
    let clock = Arc::new(VirtualClock::new(1_800_000_000));
    let rng = Arc::new(SeededDeterministicRng::new(90_005));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let own_pk = owner.nostr_pubkey_hex64().to_string();

    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state = RelayAppState::try_new(pool, make_cfg(&own_pk), clock.clone(), rng, "t-boot")
        .await
        .unwrap();
    let app = build_router(state);
    let now = clock.now_unix();
    let hash = "b".repeat(64);
    let media_url = format!("{TEST_BLOSSOM_HTTPS}/blossom/{hash}");

    let course_ev = owner
        .sign_nostr_event(
            now,
            30004,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "studio-course".to_string()],
                vec!["title".to_string(), "Studio Course".to_string()],
                vec!["role".to_string(), "neighbor".to_string()],
                vec!["status".to_string(), "scheduled".to_string()],
                vec!["publish_at_unix".to_string(), (now + 7_200).to_string()],
                vec!["pacing_mode".to_string(), "relative_days".to_string()],
                vec!["require_sequential_order".to_string(), "true".to_string()],
                vec!["require_quiz_pass".to_string(), "true".to_string()],
                vec!["cohort_start_unix".to_string(), (now + 86_400).to_string()],
                vec!["unlocked_lesson".to_string(), format!("30023:{own_pk}:l1")],
                vec!["module".to_string(), "m-2".to_string(), "Module Two".to_string(), "2".to_string()],
                vec!["module".to_string(), "m-1".to_string(), "Module One".to_string(), "1".to_string()],
                vec!["a".to_string(), format!("30023:{own_pk}:l1")],
            ],
            "Course description".to_string(),
            "t-dto-c",
        )
        .unwrap();

    let lesson_ev = owner
        .sign_nostr_event(
            now + 1,
            30023,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "l1".to_string()],
                vec!["title".to_string(), "Lesson 1".to_string()],
                vec!["status".to_string(), "draft".to_string()],
                vec!["unlock_at_unix".to_string(), (now + 10_000).to_string()],
                vec!["unlock_after_days".to_string(), "5".to_string()],
                vec!["drip_anchor".to_string(), "cohort_start".to_string()],
                vec!["prerequisite".to_string(), format!("30023:{own_pk}:l0")],
                vec!["require_quiz_pass".to_string(), "false".to_string()],
                vec!["module".to_string(), "m-1".to_string()],
                vec!["has_assignment".to_string(), "true".to_string()],
                vec!["audio_url".to_string(), media_url.clone()],
                vec!["audio_duration".to_string(), "420".to_string()],
                vec!["video_url".to_string(), "https://youtu.be/dQw4w9WgXcQ".to_string()],
            ],
            format!("![diagram]({media_url})"),
            "t-dto-l",
        )
        .unwrap();

    for (idx, ev) in [&course_ev, &lesson_ev].iter().enumerate() {
        let body = serde_json::to_vec(&serde_json::json!({ "event": ev })).unwrap();
        let hdr = sign_nip98(
            &owner,
            now + idx as i64,
            "POST",
            "/api/v1/admin/classroom/publish",
            Some(&sha256_hex(&body)),
        );
        let (st, j) = send_admin_json(
            &app,
            Method::POST,
            "/api/v1/admin/classroom/publish",
            &hdr,
            body,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "publish #{idx} failed: {j:?}");
    }

    let get_hdr = sign_nip98(&owner, now + 5, "GET", "/api/v1/admin/classroom", None);
    let (st, j) = send_admin_json(&app, Method::GET, "/api/v1/admin/classroom", &get_hdr, Vec::new()).await;
    assert_eq!(st, StatusCode::OK);

    let c = &j["courses"][0];
    assert_eq!(c["status"], "scheduled");
    assert_eq!(c["publish_at_unix"], now + 7_200);
    assert_eq!(c["pacing_mode"], "relative_days");
    assert_eq!(c["require_sequential_order"], true);
    assert_eq!(c["require_quiz_pass"], true);
    assert_eq!(c["cohort_start_unix"], now + 86_400);
    assert_eq!(c["unlocked_lessons"][0], format!("30023:{own_pk}:l1"));
    assert_eq!(c["modules"][0]["id"], "m-1");
    assert_eq!(c["modules"][1]["id"], "m-2");

    let l = &j["lessons"][0];
    assert_eq!(l["status"], "draft");
    assert!(l["publish_at_unix"].is_null());
    assert_eq!(l["unlock_at_unix"], now + 10_000);
    assert_eq!(l["unlock_after_days"], 5);
    assert_eq!(l["drip_anchor"], "cohort_start");
    assert_eq!(l["prerequisite"], format!("30023:{own_pk}:l0"));
    assert_eq!(l["require_quiz_pass"], false);
    assert_eq!(l["module_id"], "m-1");
    assert_eq!(l["has_assignment"], true);
    assert_eq!(l["audio_url"], media_url);
    assert_eq!(l["audio_duration_secs"], 420);
    assert_eq!(l["video_url"], "https://youtu.be/dQw4w9WgXcQ");
}
