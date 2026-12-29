//! Milestone 2 · Slice M2.2 Offline Deterministic Negative Verification Suite
//! (`NEG-M22-01`..`NEG-M22-05`, `NEG-M22-08`) & Opt-In Env-Driven Live Smoke Drill (`ARCH-M2S2-001` §5.2–§5.3).
//!
//! Strict hermetic hygiene:
//! - All filesystem sandboxes live strictly under repo-local gitignored
//!   `<workspace>/target/m22-test-sandboxes/<unique-id>` with RAII `Drop` cleanup (`0` `/tmp`, `0` sleeps).
//! - Zero hardcoded pilot URLs, fallbacks, or pilot brand strings/comments (`NEG-19`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use adapter_blossom_security::strip_image_metadata_strict;
use adapter_relay_sync::{
    http_client::{
        map_admission_redeem_http_response, parse_and_validate_nip11_response,
        parse_blossom_upload_http_response, sha256_hex, validate_blossom_origin_for_https,
        validate_relay_origin_for_https, verify_blossom_fetch_http_response,
        AdmissionRedeemWireResult, BlossomFetchWireResult, BlossomUploadWireResult,
        Nip11FetchedDocument, PinnedRelayHttpsClient, NIP11_MAX_BODY_BYTES,
    },
    CommunityRelayClient, PublicInternationalRelayClient, MAX_EVENTS_PER_SYNC,
};
use app_runtime::{
    network::{
        fetch_public_relay_two_stage, Nip42SignerFn, RelayPublishResult, RelaySyncBatchResult,
        TransportFuture, COMMUNITY_SYNC_KINDS, MEDIA_CACHE_A_SUBDIR, MEDIA_CACHE_B1_SUBDIR,
        MEDIA_CACHE_DIR_NAME, MEDIA_CACHE_MAX_FILES, MEDIA_STAGING_DIR_NAME,
    },
    outbox::{
        compute_clamped_next_cursor, OutboxEntry, OutboxStore, PersistedPublicRelays,
        MAX_OUTBOX_EVENTS, MAX_SYNC_WATERMARK_FUTURE_SKEW_SECS,
    },
    AppRuntime, FetchBlossomImageResponseDto, FlushOutboxResponseDto,
    ImportSovereignAccountResponseDto, JoinCommunityLiveResponseDto, LiveNetworkTransport,
    Nip11PreviewResponseDto, PublicRelaysResponseDto, QueryProfileByPubkeyResponseDto,
    QueryTownsquareFeedResponseDto, RedactedInviteCode, RedactedMskHex, RuntimeCommand,
    RuntimeCommandResponse, SyncActiveCommunityResponseDto, SyncConnectivity, SyncStatusDto,
    UploadBlossomImageResponseDto,
};
use axum::{http::StatusCode, routing::get, Router};
use core_custody::SeparatedKeyVault;
use core_ports::ClockPort;
use core_protocol_engine::nip42::RelayBootConfig;
use core_redaction::{classify_forbidden_key, scrub_text_value, RedactionClass, REDACTED_TOKEN};
use core_types::{
    CommunityRole, DirectoryCard7Fields, DomainError, ErrorCode, MediaClass, NostrEventEnvelope,
    ProfileSlot, RelayScope, WalletBackupState,
};
use futures_util::{SinkExt, StreamExt};
use relay_server::{
    startup_preflight::RelayServerConfig,
    ws_transport::{build_router, init_sqlite_pool, RelayAppState},
};
use serde_json::Value;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use test_doubles::{SeededDeterministicRng, VirtualClock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message as WsMessage;

const IO_TIMEOUT: Duration = Duration::from_secs(5);

// =========================================================================
// Repo-Local RAII Sandbox Helper (`0` `/tmp`, `0` literal `..` segments)
// =========================================================================

static SANDBOX_SEQ: AtomicU64 = AtomicU64::new(1);

struct M22TestSandbox {
    root: PathBuf,
}

impl M22TestSandbox {
    fn new(label: &str) -> Self {
        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let seq = SANDBOX_SEQ.fetch_add(1, Ordering::SeqCst);
        let pid = std::process::id();
        let root = workspace_root
            .join("target")
            .join("m22-test-sandboxes")
            .join(format!("{label}-{pid}-{seq}"));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(MEDIA_STAGING_DIR_NAME)).unwrap();
        Self { root }
    }

    fn root_str(&self) -> String {
        self.root.to_string_lossy().to_string()
    }

    fn db_path_str(&self) -> String {
        self.root
            .join("client_m22.db")
            .to_string_lossy()
            .to_string()
    }

    fn write_staging_file(&self, filename: &str, bytes: &[u8]) -> PathBuf {
        let staging = self.root.join(MEDIA_STAGING_DIR_NAME);
        std::fs::create_dir_all(&staging).unwrap();
        let p = staging.join(filename);
        std::fs::write(&p, bytes).unwrap();
        p
    }
}

impl Drop for M22TestSandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn minimal_jpeg_with_gps_exif() -> Vec<u8> {
    let mut jpeg = Vec::new();
    jpeg.extend_from_slice(&[0xFF, 0xD8]); // SOI
    let exif_payload = b"Exif\0\0GPSLatitude=-1.2921,36.8219";
    let app1_len = (exif_payload.len() + 2) as u16;
    jpeg.extend_from_slice(&[0xFF, 0xE1]);
    jpeg.extend_from_slice(&app1_len.to_be_bytes());
    jpeg.extend_from_slice(exif_payload);
    // Valid 1x1 SOF0 frame header (required by MED-04 100 MP pixel cap)
    jpeg.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
    ]);
    jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x00, 0x00, 0x01, 0x02, 0xFF, 0xD9]);
    jpeg
}

fn minimal_clean_jpeg(salt_byte: u8) -> Vec<u8> {
    vec![
        0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
        0xFF, 0xDA, 0x00, 0x04, 0x00, 0x00, salt_byte, 0x02, 0xFF, 0xD9,
    ]
}

fn run_outside_tokio<F, R>(f: F) -> R
where
    F: FnOnce() -> R + Send,
    R: Send,
{
    std::thread::scope(|s| s.spawn(f).join().unwrap())
}

fn build_test_relay_cfg(
    slug: &str,
    canonical_wss: &str,
    blossom_url: &str,
    owner_pk: &str,
    name: &str,
) -> RelayServerConfig {
    RelayServerConfig {
        community_slug: slug.to_string(),
        boot: RelayBootConfig {
            require_relay_membership: true,
            nip42_enforce_read: true,
            nip42_enforce_write: true,
            reject_legacy_nip04: true,
            canonical_wss_url: canonical_wss.to_string(),
            rate_limiter_enabled: true,
            owner_pubkey_hex64: owner_pk.to_string(),
        },
        blossom_url: blossom_url.to_string(),
        max_connections_per_pubkey: 5,
        events_per_minute_per_pubkey: 500,
        pre_auth_timeout_secs: 15,
        enforce_blossom_host_header: true,
        allow_shop_manager_in_merchants: true,
        directory_card: DirectoryCard7Fields {
            name: name.to_string(),
            welcome_summary: "Deterministic offline circular economy test hub.".to_string(),
            approx_member_count: 85,
            verified_merchant_count: 9,
            supported_languages: vec!["en".to_string(), "sw".to_string()],
            local_currency: "KES".to_string(),
            public_classroom_preview_refs: vec!["30023:abc:basics".to_string()],
        },
        lnurl_profile: None,
        lnurl_min_sendable_msats: 1_000,
        lnurl_max_sendable_msats: 10_000_000_000,
        platform_lnurl_nostr_pubkey: None,
    }
}

// =========================================================================
// Loopback HTTP/1.1 + Live NIP-42 WS Transport backed by real `relay-server`
// =========================================================================

#[derive(Default)]
struct LoopbackTransportState {
    host_to_addr: HashMap<String, SocketAddr>,
    ws_host_to_addr: HashMap<String, SocketAddr>,
    public_ws_host_to_addr: HashMap<String, SocketAddr>,
    use_two_stage_public_sync: bool,
    blossom_request_count: AtomicUsize,
    public_publish_count: AtomicUsize,
    observed_comm_since: Vec<(String, Option<i64>)>,
    observed_pub_since: Vec<(String, Option<i64>)>,
    sync_barrier_gate: Option<(
        tokio::sync::watch::Sender<bool>,
        tokio::sync::watch::Receiver<bool>,
        tokio::sync::watch::Sender<bool>,
    )>,
}

struct LoopbackLiveTransport {
    state: Arc<Mutex<LoopbackTransportState>>,
}

impl LoopbackLiveTransport {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(LoopbackTransportState::default())),
        }
    }

    fn bind_http_host(&self, host: &str, addr: SocketAddr) {
        self.state
            .lock()
            .unwrap()
            .host_to_addr
            .insert(host.to_ascii_lowercase(), addr);
    }

    fn bind_ws_host(&self, host: &str, addr: SocketAddr) {
        self.state
            .lock()
            .unwrap()
            .ws_host_to_addr
            .insert(host.to_ascii_lowercase(), addr);
    }

    fn unbind_ws_host(&self, host: &str) {
        self.state
            .lock()
            .unwrap()
            .ws_host_to_addr
            .remove(&host.to_ascii_lowercase());
    }

    fn bind_public_ws_host(&self, host: &str, addr: SocketAddr) {
        self.state
            .lock()
            .unwrap()
            .public_ws_host_to_addr
            .insert(host.to_ascii_lowercase(), addr);
    }

    fn enable_two_stage_public_sync(&self) {
        self.state.lock().unwrap().use_two_stage_public_sync = true;
    }

    fn blossom_requests(&self) -> usize {
        self.state
            .lock()
            .unwrap()
            .blossom_request_count
            .load(Ordering::SeqCst)
    }

    fn public_publishes(&self) -> usize {
        self.state
            .lock()
            .unwrap()
            .public_publish_count
            .load(Ordering::SeqCst)
    }

    fn take_observed_comm_since(&self) -> Vec<(String, Option<i64>)> {
        std::mem::take(&mut self.state.lock().unwrap().observed_comm_since)
    }

    fn take_observed_pub_since(&self) -> Vec<(String, Option<i64>)> {
        std::mem::take(&mut self.state.lock().unwrap().observed_pub_since)
    }

    fn install_sync_gate(
        &self,
    ) -> (
        tokio::sync::watch::Sender<bool>,
        tokio::sync::watch::Receiver<bool>,
    ) {
        let (tx, rx) = tokio::sync::watch::channel(false);
        let (entered_tx, entered_rx) = tokio::sync::watch::channel(false);
        self.state.lock().unwrap().sync_barrier_gate = Some((tx.clone(), rx, entered_tx));
        (tx, entered_rx)
    }

    fn lookup_http(&self, host: &str, trace_id: &str) -> Result<SocketAddr, DomainError> {
        self.state
            .lock()
            .unwrap()
            .host_to_addr
            .get(&host.to_ascii_lowercase())
            .copied()
            .ok_or_else(|| {
                DomainError::new(ErrorCode::RelayUnreachable, "test::loopback", trace_id)
            })
    }

    fn lookup_ws(&self, host: &str, trace_id: &str) -> Result<SocketAddr, DomainError> {
        self.state
            .lock()
            .unwrap()
            .ws_host_to_addr
            .get(&host.to_ascii_lowercase())
            .copied()
            .ok_or_else(|| {
                DomainError::new(ErrorCode::RelayUnreachable, "test::loopback", trace_id)
            })
    }

    fn lookup_public_ws(&self, host: &str, trace_id: &str) -> Result<SocketAddr, DomainError> {
        self.state
            .lock()
            .unwrap()
            .public_ws_host_to_addr
            .get(&host.to_ascii_lowercase())
            .copied()
            .ok_or_else(|| {
                DomainError::new(ErrorCode::RelayUnreachable, "test::loopback", trace_id)
            })
    }
}

async fn loopback_http11_call(
    addr: SocketAddr,
    method: &str,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    trace_id: &str,
) -> Result<(u16, Vec<u8>), DomainError> {
    let mut tcp = TcpStream::connect(addr)
        .await
        .map_err(|_| DomainError::new(ErrorCode::RelayUnreachable, "test::http", trace_id))?;
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || method == "POST" || method == "PUT" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    tcp.write_all(req.as_bytes())
        .await
        .map_err(|_| DomainError::new(ErrorCode::RelayUnreachable, "test::http", trace_id))?;
    if !body.is_empty() {
        tcp.write_all(body)
            .await
            .map_err(|_| DomainError::new(ErrorCode::RelayUnreachable, "test::http", trace_id))?;
    }
    tcp.flush()
        .await
        .map_err(|_| DomainError::new(ErrorCode::RelayUnreachable, "test::http", trace_id))?;

    let mut raw = Vec::new();
    tcp.read_to_end(&mut raw)
        .await
        .map_err(|_| DomainError::new(ErrorCode::RelayUnreachable, "test::http", trace_id))?;
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| DomainError::new(ErrorCode::RelayUnreachable, "test::http", trace_id))?;
    let head = std::str::from_utf8(&raw[..sep])
        .map_err(|_| DomainError::new(ErrorCode::RelayUnreachable, "test::http", trace_id))?;
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| DomainError::new(ErrorCode::RelayUnreachable, "test::http", trace_id))?;
    let is_chunked = head.lines().any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let raw_body = &raw[sep + 4..];
    let decoded = if is_chunked {
        decode_chunked_for_test(raw_body)
    } else {
        raw_body.to_vec()
    };
    Ok((status, decoded))
}

fn decode_chunked_for_test(mut slice: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = slice.windows(2).position(|w| w == b"\r\n") {
        let line = std::str::from_utf8(&slice[..pos]).unwrap_or("0");
        let len_hex = line.split(';').next().unwrap_or("0").trim();
        let len = usize::from_str_radix(len_hex, 16).unwrap_or(0);
        slice = &slice[pos + 2..];
        if len == 0 || slice.len() < len + 2 {
            break;
        }
        out.extend_from_slice(&slice[..len]);
        slice = &slice[len + 2..];
    }
    out
}

impl LiveNetworkTransport for LoopbackLiveTransport {
    fn is_live_enabled(&self) -> bool {
        true
    }

    fn fetch_nip11<'a>(
        &'a self,
        relay_url: &'a str,
        _cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Nip11FetchedDocument> {
        Box::pin(async move {
            let (_wss, host) = validate_relay_origin_for_https(relay_url, trace_id)?;
            let addr = self.lookup_http(&host, trace_id)?;
            let (status, body) = loopback_http11_call(
                addr,
                "GET",
                &host,
                "/",
                &[("Accept", "application/nostr+json")],
                &[],
                trace_id,
            )
            .await?;
            if (300..400).contains(&status) {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "test::loopback",
                    trace_id,
                )
                .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
            }
            if status != 200 {
                return Err(DomainError::new(
                    ErrorCode::RelayNip11NonCompliant,
                    "test::loopback",
                    trace_id,
                ));
            }
            parse_and_validate_nip11_response(&host, &body, trace_id)
        })
    }

    fn redeem_admission_invite<'a>(
        &'a self,
        relay_url: &'a str,
        invite_code: &'a str,
        x_nostr_auth_json: &'a str,
        _cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, AdmissionRedeemWireResult> {
        Box::pin(async move {
            let (_wss, host) = validate_relay_origin_for_https(relay_url, trace_id)?;
            let addr = self.lookup_http(&host, trace_id)?;
            let body = serde_json::json!({ "invite_code": invite_code.trim() }).to_string();
            let (status, resp_body) = loopback_http11_call(
                addr,
                "POST",
                &host,
                "/api/v1/admission/redeem",
                &[
                    ("Content-Type", "application/json"),
                    ("Accept", "application/json"),
                    ("X-Nostr-Auth", x_nostr_auth_json),
                ],
                body.as_bytes(),
                trace_id,
            )
            .await?;
            map_admission_redeem_http_response(status, &resp_body, trace_id)
        })
    }

    fn sync_community_relay<'a>(
        &'a self,
        canonical_relay_url: &'a str,
        since_unix: Option<i64>,
        sign_nip42: Nip42SignerFn,
        mut cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, RelaySyncBatchResult> {
        Box::pin(async move {
            let (wss, host) = validate_relay_origin_for_https(canonical_relay_url, trace_id)?;
            self.state
                .lock()
                .unwrap()
                .observed_comm_since
                .push((wss.clone(), since_unix));
            // Optional barrier gate to test mid-flight LockAndWipeSession epoch cancellation!
            let gate = self
                .state
                .lock()
                .unwrap()
                .sync_barrier_gate
                .as_ref()
                .map(|(_, rx, entered_tx)| (rx.clone(), entered_tx.clone()));
            if let Some((mut rx, entered_tx)) = gate {
                let initial_epoch = *cancel_rx.borrow();
                let _ = entered_tx.send(true);
                let mut wait_gate = std::pin::pin!(async {
                    while !*rx.borrow() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                });
                let mut wait_cancel = std::pin::pin!(async {
                    if *cancel_rx.borrow() != initial_epoch {
                        return;
                    }
                    let _ = cancel_rx.changed().await;
                });
                let cancelled = std::future::poll_fn(|cx| {
                    if wait_cancel.as_mut().poll(cx).is_ready() {
                        return std::task::Poll::Ready(true);
                    }
                    if wait_gate.as_mut().poll(cx).is_ready() {
                        return std::task::Poll::Ready(false);
                    }
                    std::task::Poll::Pending
                })
                .await;
                if cancelled {
                    return Err(DomainError::new(
                        ErrorCode::KeystoreUnavailable,
                        "test::loopback",
                        trace_id,
                    ));
                }
            }

            let addr = self.lookup_ws(&host, trace_id)?;
            let ws_url = format!("ws://{addr}/ws");
            let authed_pk_slot: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
            let authed_pk_cap = Arc::clone(&authed_pk_slot);
            let mut client = CommunityRelayClient::connect_and_authenticate_loopback_with_signer(
                &ws_url,
                &wss,
                move |c, d, ch| {
                    let ev = sign_nip42(c, d, ch)?;
                    if let Ok(mut g) = authed_pk_cap.lock() {
                        *g = Some(ev.pubkey.clone());
                    }
                    Ok(ev)
                },
                IO_TIMEOUT,
                trace_id,
            )
            .await?;
            let authed_pk = authed_pk_slot.lock().ok().and_then(|g| g.clone());
            let res = app_runtime::network::fetch_community_relay_two_stage(
                &mut client,
                since_unix,
                authed_pk.as_deref(),
                IO_TIMEOUT,
                trace_id,
            )
            .await;
            client.close().await;
            match res {
                Ok(events) => Ok(RelaySyncBatchResult {
                    events,
                    revoked_or_closed: false,
                }),
                Err(err)
                    if matches!(
                        err.code,
                        ErrorCode::RelayChannelAclDenied | ErrorCode::RelayMembershipDenied
                    ) =>
                {
                    Ok(RelaySyncBatchResult {
                        events: Vec::new(),
                        revoked_or_closed: true,
                    })
                }
                Err(err) => Err(err),
            }
        })
    }

    fn publish_community_event<'a>(
        &'a self,
        canonical_relay_url: &'a str,
        event: &'a NostrEventEnvelope,
        sign_nip42: Nip42SignerFn,
        _cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, RelayPublishResult> {
        Box::pin(async move {
            let (wss, host) = validate_relay_origin_for_https(canonical_relay_url, trace_id)?;
            let addr = self.lookup_ws(&host, trace_id)?;
            let ws_url = format!("ws://{addr}/ws");
            let mut client = CommunityRelayClient::connect_and_authenticate_loopback_with_signer(
                &ws_url,
                &wss,
                move |c, d, ch| sign_nip42(c, d, ch),
                IO_TIMEOUT,
                trace_id,
            )
            .await?;
            let (accepted, message) = client
                .publish_local_event(event, IO_TIMEOUT, trace_id)
                .await?;
            client.close().await;
            let revoked = !accepted
                && (message.contains(ErrorCode::RelayMembershipDenied.as_str())
                    || message.contains(ErrorCode::RelayChannelAclDenied.as_str()));
            Ok(RelayPublishResult {
                accepted,
                message,
                revoked_or_closed: revoked,
            })
        })
    }

    fn sync_public_relay<'a>(
        &'a self,
        public_relay_url: &'a str,
        since_unix: Option<i64>,
        _cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Vec<NostrEventEnvelope>> {
        Box::pin(async move {
            let (canonical, host, _) =
                adapter_relay_sync::validate_public_wss_url(public_relay_url, trace_id)?;
            self.state
                .lock()
                .unwrap()
                .observed_pub_since
                .push((canonical.clone(), since_unix));
            let addr = self.lookup_public_ws(&host, trace_id)?;
            let ws_url = format!("ws://{addr}/ws");
            let mut client = PublicInternationalRelayClient::connect_loopback(
                &ws_url,
                &canonical,
                IO_TIMEOUT,
                trace_id,
            )
            .await?;
            let two_stage = self.state.lock().unwrap().use_two_stage_public_sync;
            let events = if two_stage {
                fetch_public_relay_two_stage(
                    &mut client,
                    since_unix,
                    IO_TIMEOUT,
                    Duration::from_secs(2),
                    trace_id,
                )
                .await?
            } else {
                let mut filter = serde_json::Map::new();
                filter.insert("kinds".to_string(), serde_json::json!([0, 1, 7, 9735]));
                filter.insert("limit".to_string(), serde_json::json!(200));
                if let Some(since) = since_unix {
                    filter.insert("since".to_string(), serde_json::json!(since));
                }
                client
                    .fetch_events_until_eose("sub-pub", Value::Object(filter), IO_TIMEOUT, trace_id)
                    .await?
            };
            client.close().await;
            Ok(events)
        })
    }

    fn publish_public_event<'a>(
        &'a self,
        public_relay_url: &'a str,
        event: &'a NostrEventEnvelope,
        known_private_origins: &'a [String],
        _cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, (bool, String)> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .public_publish_count
                .fetch_add(1, Ordering::SeqCst);
            let (canonical, host, _) =
                adapter_relay_sync::validate_public_wss_url(public_relay_url, trace_id)?;
            let addr = self.lookup_public_ws(&host, trace_id)?;
            let ws_url = format!("ws://{addr}/ws");
            let refs: Vec<&str> = known_private_origins.iter().map(String::as_str).collect();
            let mut client = PublicInternationalRelayClient::connect_loopback(
                &ws_url,
                &canonical,
                IO_TIMEOUT,
                trace_id,
            )
            .await?;
            let res = client
                .publish_public_event(
                    event,
                    RelayScope::PublicInternational,
                    &refs,
                    IO_TIMEOUT,
                    trace_id,
                )
                .await;
            client.close().await;
            res
        })
    }

    fn upload_blossom<'a>(
        &'a self,
        blossom_origin: &'a str,
        storage_class: MediaClass,
        mime: &'a str,
        stripped_bytes: &'a [u8],
        expected_sha256: &'a str,
        x_nostr_auth_json: &'a str,
        _cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, BlossomUploadWireResult> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .blossom_request_count
                .fetch_add(1, Ordering::SeqCst);
            let host = validate_blossom_origin_for_https(
                blossom_origin,
                ErrorCode::BlossomSsrfBlocked,
                trace_id,
            )?;
            let addr = self.lookup_http(&host, trace_id)?;
            let class_hdr = match storage_class {
                MediaClass::ClassA => "A",
                MediaClass::ClassB1 => "B-1",
                MediaClass::ClassB2 => "B-2",
            };
            let (status, resp_body) = loopback_http11_call(
                addr,
                "PUT",
                &host,
                "/blossom/upload",
                &[
                    ("Content-Type", mime),
                    ("Accept", "application/json"),
                    ("X-Blossom-Class", class_hdr),
                    ("X-Nostr-Auth", x_nostr_auth_json),
                ],
                stripped_bytes,
                trace_id,
            )
            .await?;
            parse_blossom_upload_http_response(status, &resp_body, expected_sha256, trace_id)
        })
    }

    fn fetch_blossom<'a>(
        &'a self,
        blossom_origin: &'a str,
        sha256: &'a str,
        _storage_class: MediaClass,
        x_nostr_auth_json: Option<&'a str>,
        _cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, BlossomFetchWireResult> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .blossom_request_count
                .fetch_add(1, Ordering::SeqCst);
            let host = validate_blossom_origin_for_https(
                blossom_origin,
                ErrorCode::BlossomSsrfBlocked,
                trace_id,
            )?;
            let addr = self.lookup_http(&host, trace_id)?;
            let path = format!("/blossom/{sha256}");
            let mut hdrs = Vec::new();
            if let Some(auth) = x_nostr_auth_json {
                hdrs.push(("X-Nostr-Auth", auth));
            }
            let (status, body) =
                loopback_http11_call(addr, "GET", &host, &path, &hdrs, &[], trace_id).await?;
            verify_blossom_fetch_http_response(status, body, sha256, trace_id)
        })
    }
}

// =========================================================================
// NEG-M22-01: SSRF, Port-443, DNS-Rebind IP-Pinning & 0-Redirect Tests
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn neg_m22_01_ssrf_port443_dns_rebind_and_302_redirects_fail_closed() {
    let https_client = PinnedRelayHttpsClient::new().unwrap();

    // 1. Pre-dial URL hygiene & port-443 enforcement
    for bad in [
        "http://relay.alpha.example",
        "wss://relay.alpha.example:8443",
        "https://relay.alpha.example:8443",
        "https://127.0.0.1",
        "https://169.254.169.254",
        "https://10.0.0.1",
        "https://[fc00::1]",
        "https://user@relay.alpha.example",
    ] {
        assert_eq!(
            https_client
                .fetch_nip11_preview_with_resolved_ips(
                    bad,
                    &["93.184.216.34".parse().unwrap()],
                    "t-neg01-url"
                )
                .await
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured,
            "expected fail-closed for {bad}"
        );
    }
    assert_eq!(
        https_client
            .fetch_nip11_preview_with_resolved_ips(
                "ws://relay.alpha.example",
                &["93.184.216.34".parse().unwrap()],
                "t-neg01-ws"
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::SignerRelayUrlMismatch
    );

    // 2. Post-DNS DNS-rebinding seam across Community WSS, International WSS, NIP-11 HTTPS & Blossom HTTPS
    let blocked_rrsets: Vec<Vec<IpAddr>> = vec![
        vec!["127.0.0.1".parse().unwrap()],
        vec!["169.254.169.254".parse().unwrap()],
        vec!["10.0.0.1".parse().unwrap()],
        vec!["fc00::1".parse().unwrap()],
        vec!["93.184.216.34".parse().unwrap(), "10.0.0.1".parse().unwrap()],
    ];
    for ips in &blocked_rrsets {
        assert_eq!(
            CommunityRelayClient::dial_with_resolved_ips(
                "wss://relay.alpha.example",
                ips,
                |_, _, _| unreachable!(),
                IO_TIMEOUT,
                "t-rebind-comm"
            )
            .await
            .err()
            .unwrap()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );
        assert_eq!(
            PublicInternationalRelayClient::dial_with_resolved_ips(
                "wss://pub.alpha.example",
                ips,
                IO_TIMEOUT,
                "t-rebind-pub"
            )
            .await
            .err()
            .unwrap()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );
        assert_eq!(
            https_client
                .fetch_nip11_preview_with_resolved_ips("wss://relay.alpha.example", ips, "t-rb-11")
                .await
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured
        );
        assert_eq!(
            https_client
                .fetch_blossom_bytes_with_resolved_ips(
                    "https://media.alpha.example",
                    ips,
                    &"a".repeat(64),
                    MediaClass::ClassA,
                    None,
                    "t-rb-blossom"
                )
                .await
                .unwrap_err()
                .code,
            ErrorCode::BlossomSsrfBlocked
        );
    }

    // 3. 302 Redirect on NIP-11 & Blossom fails closed (0 redirects!)
    let redir_app = Router::new()
        .route(
            "/",
            get(|| async { (StatusCode::FOUND, [("location", "https://127.0.0.1/secret")]) }),
        )
        .route(
            "/blossom/{sha}",
            get(|| async { (StatusCode::FOUND, [("location", "https://127.0.0.1/secret")]) }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, redir_app).await;
    });

    let transport = Arc::new(LoopbackLiveTransport::new());
    transport.bind_http_host("redir.alpha.example", addr);
    transport.bind_http_host("media.kijiji.example", addr);
    let clock = Arc::new(VirtualClock::new(1_700_900_000));
    let rng = Arc::new(SeededDeterministicRng::new(2201));
    let sandbox = M22TestSandbox::new("neg01-redir");
    run_outside_tokio(|| {
        let rt = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(transport);
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: sandbox.root_str(),
                    db_path: sandbox.db_path_str(),
                    master_storage_key_hex: RedactedMskHex::from("11".repeat(32)),
                },
                "t-cfg"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let _ = rt
            .provision_native_account(rng.as_ref(), "123456", "t-prov")
            .unwrap();

        match rt.execute_command(
            RuntimeCommand::FetchCommunityNip11Preview {
                relay_url: "wss://redir.alpha.example".to_string(),
            },
            "t-302-nip11",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::RelayFailClosedMisconfigured)
            }
            other => panic!("expected 302 NIP-11 rejection, got {other:?}"),
        }

        match rt.execute_command(
            RuntimeCommand::FetchBlossomImageFile {
                sha256: "a".repeat(64),
                storage_class: MediaClass::ClassA,
                blossom_url: None,
            },
            "t-302-blossom",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::BlossomSsrfBlocked)
            }
            other => panic!("expected 302 Blossom rejection, got {other:?}"),
        }
    });

    srv.abort();
}

// =========================================================================
// NEG-M22-02: NIP-11 >64 KiB, Auth, Same-Host, Non-Bare, Collision, Pin & 7-Field
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn neg_m22_02_nip11_validation_collision_blossom_pin_and_7field_injection() {
    let clock = Arc::new(VirtualClock::new(1_700_910_000));
    let rng = Arc::new(SeededDeterministicRng::new(2202));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();

    // Serve valid Community A + adversarial NIP-11 payloads on distinct hosts
    let cfg_a = build_test_relay_cfg(
        "comm-a",
        "wss://relay-a.m22.example",
        "https://media-a.m22.example",
        owner.nostr_pubkey_hex64(),
        "Community A",
    );
    let pool_a = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state_a = RelayAppState::try_new(pool_a, cfg_a, clock.clone(), rng.clone(), "t-boot-a")
        .await
        .unwrap();

    // Community B collides with Community A's blossom_url (`https://media-a.m22.example`)!
    let cfg_b_collide = build_test_relay_cfg(
        "comm-b",
        "wss://relay-b.m22.example",
        "https://media-a.m22.example",
        owner.nostr_pubkey_hex64(),
        "Community B Collide",
    );
    let pool_b = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let state_b = RelayAppState::try_new(pool_b, cfg_b_collide, clock.clone(), rng.clone(), "t-boot-b")
        .await
        .unwrap();

    let rt_app_a = build_router(state_a.clone());
    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let srv_a = tokio::spawn(async move {
        let _ = axum::serve(listener_a, rt_app_a).await;
    });

    let rt_app_b = build_router(state_b.clone());
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener_b.local_addr().unwrap();
    let srv_b = tokio::spawn(async move {
        let _ = axum::serve(listener_b, rt_app_b).await;
    });

    // Oversized > 64 KiB NIP-11 endpoint
    let big_body = " ".repeat(NIP11_MAX_BODY_BYTES + 16);
    let big_app = Router::new().route("/", get(move || async move { big_body.clone() }));
    let listener_big = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_big = listener_big.local_addr().unwrap();
    let srv_big = tokio::spawn(async move {
        let _ = axum::serve(listener_big, big_app).await;
    });

    let transport = Arc::new(LoopbackLiveTransport::new());
    transport.bind_http_host("relay-a.m22.example", addr_a);
    transport.bind_ws_host("relay-a.m22.example", addr_a);
    transport.bind_http_host("relay-b.m22.example", addr_b);
    transport.bind_ws_host("relay-b.m22.example", addr_b);
    transport.bind_http_host("big.m22.example", addr_big);

    let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
        .with_network_transport(transport);
    let member_pk = rt
        .provision_native_account(rng.as_ref(), "123456", "t-mem")
        .unwrap();
    state_a
        .upsert_member(&member_pk, &[CommunityRole::Neighbor], &[], false, "t-adm-a")
        .await
        .unwrap();
    state_b
        .upsert_member(&member_pk, &[CommunityRole::Neighbor], &[], false, "t-adm-b")
        .await
        .unwrap();

    // 1. Oversized NIP-11 (> 64 KiB) rejected
    match rt.execute_command(
        RuntimeCommand::FetchCommunityNip11Preview {
            relay_url: "wss://big.m22.example".to_string(),
        },
        "t-big",
    ) {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::RelayNip11NonCompliant)
        }
        other => panic!("expected oversized NIP-11 rejection, got {other:?}"),
    }

    // 2. Unit parser checks: missing auth_required, same host, non-bare path/query, GPS/HTML/BiDi in 7 fields
    let valid_val: Value = serde_json::to_value(&state_a.nip11).unwrap();
    let mut no_auth = valid_val.clone();
    no_auth["limitation"]["auth_required"] = Value::Bool(false);
    assert_eq!(
        parse_and_validate_nip11_response(
            "relay-a.m22.example",
            &serde_json::to_vec(&no_auth).unwrap(),
            "t-noauth"
        )
        .unwrap_err()
        .code,
        ErrorCode::RelayNip11NonCompliant
    );

    let mut same_host = valid_val.clone();
    same_host["circular_economy_profile"]["blossom_url"] =
        Value::String("https://relay-a.m22.example".to_string());
    assert_eq!(
        parse_and_validate_nip11_response(
            "relay-a.m22.example",
            &serde_json::to_vec(&same_host).unwrap(),
            "t-same"
        )
        .unwrap_err()
        .code,
        ErrorCode::BlossomOriginInsecure
    );

    let mut non_bare = valid_val.clone();
    non_bare["circular_economy_profile"]["blossom_url"] =
        Value::String("https://media-a.m22.example/path?a=1".to_string());
    assert_eq!(
        parse_and_validate_nip11_response(
            "relay-a.m22.example",
            &serde_json::to_vec(&non_bare).unwrap(),
            "t-nonbare"
        )
        .unwrap_err()
        .code,
        ErrorCode::BlossomOriginInsecure
    );

    let mut gps_card = valid_val.clone();
    gps_card["circular_economy_profile"]["directory_card"]["welcome_summary"] =
        Value::String("Meet at -1.2921, 36.8219".to_string());
    assert_eq!(
        parse_and_validate_nip11_response(
            "relay-a.m22.example",
            &serde_json::to_vec(&gps_card).unwrap(),
            "t-gps"
        )
        .unwrap_err()
        .code,
        ErrorCode::ZeroGpsViolation
    );

    let mut html_card = valid_val.clone();
    html_card["circular_economy_profile"]["directory_card"]["name"] =
        Value::String("<b>Injected</b>".to_string());
    assert_eq!(
        parse_and_validate_nip11_response(
            "relay-a.m22.example",
            &serde_json::to_vec(&html_card).unwrap(),
            "t-html"
        )
        .unwrap_err()
        .code,
        ErrorCode::DirectoryPiiSchemaViolation
    );

    let mut bidi_card = valid_val;
    bidi_card["circular_economy_profile"]["directory_card"]["supported_languages"] =
        serde_json::json!(["en\u{202E}"]);
    assert_eq!(
        parse_and_validate_nip11_response(
            "relay-a.m22.example",
            &serde_json::to_vec(&bidi_card).unwrap(),
            "t-bidi"
        )
        .unwrap_err()
        .code,
        ErrorCode::DirectoryPiiSchemaViolation
    );

    // 3. Valid preview -> expected_blossom_url mismatch fails closed -> exact pin succeeds -> Community B collision blocked!
    let preview: Nip11PreviewResponseDto = match rt.execute_command(
        RuntimeCommand::FetchCommunityNip11Preview {
            relay_url: "wss://relay-a.m22.example".to_string(),
        },
        "t-prev-a",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected NIP-11 preview Ok, got {other:?}"),
    };
    assert_eq!(preview.blossom_url, "https://media-a.m22.example");
    assert_eq!(preview.directory_card.name, "Community A");

    match rt.execute_command(
        RuntimeCommand::JoinCommunityLive {
            relay_url: "wss://relay-a.m22.example".to_string(),
            invite_code: None,
            expected_blossom_url: Some("https://wrong-media.m22.example".to_string()),
        },
        "t-pin-mismatch",
    ) {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::BlossomOriginInsecure)
        }
        other => panic!("expected BlossomOriginInsecure on pin mismatch, got {other:?}"),
    }

    let joined_a: JoinCommunityLiveResponseDto = match rt.execute_command(
        RuntimeCommand::JoinCommunityLive {
            relay_url: "wss://relay-a.m22.example".to_string(),
            invite_code: None,
            expected_blossom_url: Some(preview.blossom_url.clone()),
        },
        "t-join-a",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected JoinCommunityLive Ok, got {other:?}"),
    };
    assert!(joined_a.admitted_live);
    assert_eq!(joined_a.blossom_url, "https://media-a.m22.example");

    // Joining Community B advertising the SAME blossom_url as Community A MUST fail closed!
    match rt.execute_command(
        RuntimeCommand::JoinCommunityLive {
            relay_url: "wss://relay-b.m22.example".to_string(),
            invite_code: None,
            expected_blossom_url: Some("https://media-a.m22.example".to_string()),
        },
        "t-join-b-collide",
    ) {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::BlossomOriginInsecure)
        }
        other => panic!("expected cross-community blossom_url collision block, got {other:?}"),
    }

    srv_a.abort();
    srv_b.abort();
    srv_big.abort();
}

// =========================================================================
// NEG-M22-03 & NEG-M22B-06: Real Relay Admission Redeem, NIP-42 Skew, CLOSED Purge, Inbound DoS & Epoch Cancel
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn neg_m22_03_admission_redeem_closed_purge_inbound_dos_and_epoch_cancel() {
    let clock = Arc::new(VirtualClock::new(1_700_920_000));
    let rng = Arc::new(SeededDeterministicRng::new(2203));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let canonical_wss = "wss://relay.m22-03.example";
    let blossom_url = "https://media.m22-03.example";

    let cfg = build_test_relay_cfg(
        "m22-03",
        canonical_wss,
        blossom_url,
        owner.nostr_pubkey_hex64(),
        "M22 Admission Hub",
    );
    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let relay_state = RelayAppState::try_new(pool, cfg, clock.clone(), rng.clone(), "t-boot")
        .await
        .unwrap();

    // Issue real single-use Neighbor invite through `services/relay-server` (ZERO mock routes!)
    let issued_invite = relay_state
        .issue_admission_invite_for_steward(
            owner.nostr_pubkey_hex64(),
            CommunityRole::Neighbor,
            1,
            3_600,
            "t-issue",
        )
        .await
        .unwrap();
    let single_use_code = issued_invite.invite_code.clone();

    let app = build_router(relay_state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let transport = Arc::new(LoopbackLiveTransport::new());
    transport.bind_http_host("relay.m22-03.example", addr);
    transport.bind_ws_host("relay.m22-03.example", addr);

    let sandbox = M22TestSandbox::new("neg03");
    let rt1 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
        .with_network_transport(transport.clone());
    assert!(matches!(
        rt1.execute_command(
            RuntimeCommand::ConfigureNativeStorage {
                storage_root_dir: sandbox.root_str(),
                db_path: sandbox.db_path_str(),
                master_storage_key_hex: RedactedMskHex::from("22".repeat(32)),
            },
            "t-cfg1"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    let _member1_pk = rt1
        .provision_native_account(rng.as_ref(), "123456", "t-mem1")
        .unwrap();

    // 1. Valid single-use invite redeems against REAL `POST /api/v1/admission/redeem` & immediately syncs over NIP-42 WS!
    let join_ok: JoinCommunityLiveResponseDto = match rt1.execute_command(
        RuntimeCommand::JoinCommunityLive {
            relay_url: canonical_wss.to_string(),
            invite_code: Some(RedactedInviteCode::from(single_use_code.as_str())),
            expected_blossom_url: Some(blossom_url.to_string()),
        },
        "t-join-ok",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected live invite join Ok, got {other:?}"),
    };
    assert!(join_ok.admitted_live);
    assert_eq!(join_ok.role, CommunityRole::Neighbor);

    // 1b. Newly admitted member publishes a Townsquare note & syncs live via NIP-42 AUTH + EVENT/REQ!
    let live_post: NostrEventEnvelope = match rt1.execute_command(
        RuntimeCommand::PublishTownsquarePost {
            scope: RelayScope::LocalCommunity,
            channel_h: "general".to_string(),
            content: "Hello community after real admission redeem!".to_string(),
            discount_percent: None,
            origin_scope: None,
            post_kind: None,
            author_slot: None,
            image_refs: Vec::new(),
            linked_listing_id: None,
            discount_expires_at_unix: None,
            event_title: None,
            event_start_unix: None,
            event_location_label: None,
            pin_announcement: false,
            reply_to_post_id: None,
            reply_to_author_pubkey: None,
        },
        "t-live-post-after-adm",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected post sign Ok after admission, got {other:?}"),
    };
    let live_sync: SyncActiveCommunityResponseDto = match rt1.execute_command(
        RuntimeCommand::SyncActiveCommunity {
            include_public_international: false,
            flush_outbox_first: true,
        },
        "t-live-sync-after-adm",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected live flush+sync Ok after admission, got {other:?}"),
    };
    assert_eq!(live_sync.flushed_outbox_count, 1);
    assert!(rt1
        .query_townsquare_feed(RelayScope::LocalCommunity)
        .iter()
        .any(|e| e.id == live_post.id));

    // 2. Second member replaying same single-use invite -> uniform ADMISSION_INVITE_INVALID, 6th fail -> ADMISSION_RATE_LIMITED!
    //    Advance VirtualClock by 1s per retry (`QA-M22B-02`) so every retry carries a fresh `kind:27235` event ID!
    let rt2 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
        .with_network_transport(transport.clone());
    let _member2_pk = rt2
        .provision_native_account(rng.as_ref(), "123456", "t-mem2")
        .unwrap();
    for attempt in 1..=5 {
        clock.advance_seconds(1);
        match rt2.execute_command(
            RuntimeCommand::JoinCommunityLive {
                relay_url: canonical_wss.to_string(),
                invite_code: Some(RedactedInviteCode::from(single_use_code.as_str())),
                expected_blossom_url: Some(blossom_url.to_string()),
            },
            &format!("t-replay-{attempt}"),
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::AdmissionInviteInvalid);
            }
            other => panic!("attempt {attempt}: expected ADMISSION_INVITE_INVALID, got {other:?}"),
        }
    }
    clock.advance_seconds(1);
    match rt2.execute_command(
        RuntimeCommand::JoinCommunityLive {
            relay_url: canonical_wss.to_string(),
            invite_code: Some(RedactedInviteCode::from(single_use_code.as_str())),
            expected_blossom_url: Some(blossom_url.to_string()),
        },
        "t-replay-6",
    ) {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::AdmissionRateLimited);
        }
        other => panic!("6th fail: expected ADMISSION_RATE_LIMITED, got {other:?}"),
    }

    // 3. NIP-42 skew > 300s rejected fail-closed against live relay-server!
    let skewed_err = CommunityRelayClient::connect_and_authenticate_loopback(
        &format!("ws://{addr}/ws"),
        canonical_wss,
        &owner,
        clock.now_unix() + 305,
        IO_TIMEOUT,
        "t-skew",
    )
    .await
    .err()
    .unwrap();
    assert_eq!(skewed_err.code, ErrorCode::RelayAuthChallengeFailed);

    // 4. Mid-stream CLOSED revocation -> purges `<root>/media_cache/b1/`, pauses local outbox (`NEG-13`), NEVER reroutes (`NEG-01`)!
    let b1_dir = sandbox.root.join(MEDIA_CACHE_DIR_NAME).join(MEDIA_CACHE_B1_SUBDIR);
    std::fs::create_dir_all(&b1_dir).unwrap();
    let b1_file = b1_dir.join("a".repeat(64));
    std::fs::write(&b1_file, b"private-b1-blob").unwrap();
    assert!(b1_file.exists());

    // Queue a local post BEFORE revocation
    assert!(matches!(
        rt1.execute_command(
            RuntimeCommand::PublishTownsquarePost {
                scope: RelayScope::LocalCommunity,
                channel_h: "general".to_string(),
                content: "Queued local post prior to revocation".to_string(),
                discount_percent: None,
                origin_scope: None,
                post_kind: None,
                author_slot: None,
                image_refs: Vec::new(),
                linked_listing_id: None,
                discount_expires_at_unix: None,
                event_title: None,
                event_start_unix: None,
                event_location_label: None,
                pin_announcement: false,
                reply_to_post_id: None,
                reply_to_author_pubkey: None,
            },
            "t-pre-rev-post"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    // Ban member1 on relay-server -> next sync fails with RelayMembershipDenied, purges b1/, sets revoked_or_closed!
    let member1_pk = rt1.security().loaded_vault_pubkey("t-pk1").unwrap();
    relay_state
        .upsert_member(&member1_pk, &[CommunityRole::Neighbor], &[], true, "t-ban")
        .await
        .unwrap();

    match rt1.execute_command(
        RuntimeCommand::SyncActiveCommunity {
            include_public_international: false,
            flush_outbox_first: false,
        },
        "t-sync-banned",
    ) {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::RelayMembershipDenied);
        }
        other => panic!("expected RelayMembershipDenied after ban, got {other:?}"),
    }
    assert!(!b1_file.exists(), "SEC-M22-SPEC-03: b1/ MUST be purged on revocation!");

    let status: SyncStatusDto = match rt1.execute_command(RuntimeCommand::QuerySyncStatus, "t-st") {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected SyncStatusDto, got {other:?}"),
    };
    assert!(status.revoked_or_closed);
    assert_eq!(status.connectivity, SyncConnectivity::Disconnected);

    // FlushOutbox paused fail-closed & 0 frames rerouted to International relays!
    match rt1.execute_command(RuntimeCommand::FlushOutbox, "t-flush-revoked") {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::RelayMembershipDenied);
        }
        other => panic!("expected paused outbox after revocation, got {other:?}"),
    }
    assert_eq!(transport.public_publishes(), 0);

    // 5. Inbound DoS & protocol hygiene against adversarial WS server:
    //    sends kind:4, unprotected local note, future created_at (+700s), AND 230 valid notes (> 200 flood)!
    let adv_author = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-adv").unwrap();
    let now = clock.now_unix();
    let mut flood_events: Vec<NostrEventEnvelope> = Vec::new();
    // Bad #1: legacy NIP-04 kind:4
    flood_events.push(
        adv_author
            .sign_nostr_event(now, 4, vec![vec!["-".to_string()]], "nip04".to_string(), "t-k4")
            .unwrap(),
    );
    // Bad #2: missing NIP-70 tag on LocalCommunity
    flood_events.push(
        adv_author
            .sign_nostr_event(now, 1, vec![], "unprotected".to_string(), "t-no70")
            .unwrap(),
    );
    // Bad #3: future timestamp > now + 600s (cursor poisoning attempt!)
    flood_events.push(
        adv_author
            .sign_nostr_event(
                now + MAX_SYNC_WATERMARK_FUTURE_SKEW_SECS + 120,
                1,
                vec![vec!["-".to_string()], vec!["h".to_string(), "general".to_string()]],
                "future-poison".to_string(),
                "t-fut",
            )
            .unwrap(),
    );
    // 230 valid notes (exceeding MAX_EVENTS_PER_SYNC = 200!)
    for i in 0..230 {
        flood_events.push(
            adv_author
                .sign_nostr_event(
                    now - 100 + (i as i64 % 50),
                    1,
                    vec![vec!["-".to_string()], vec!["h".to_string(), "general".to_string()]],
                    format!("flood-note-{i}"),
                    &format!("t-fl-{i}"),
                )
                .unwrap(),
        );
    }

    let flood_events_arc = Arc::new(flood_events);
    let adv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let adv_addr = adv_listener.local_addr().unwrap();
    let adv_srv = tokio::spawn(async move {
        if let Ok((tcp, _)) = adv_listener.accept().await {
            if let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await {
                let _ = ws
                    .send(WsMessage::Text(
                        serde_json::json!(["AUTH", "0123456789abcdef0123456789abcdef"])
                            .to_string()
                            .into(),
                    ))
                    .await;
                if let Some(Ok(WsMessage::Text(auth_txt))) = ws.next().await {
                    let v: Vec<Value> = serde_json::from_str(&auth_txt).unwrap();
                    let auth_id = v[1]["id"].as_str().unwrap();
                    let _ = ws
                        .send(WsMessage::Text(
                            serde_json::json!(["OK", auth_id, true, ""]).to_string().into(),
                        ))
                        .await;
                }
                if let Some(Ok(WsMessage::Text(req_txt))) = ws.next().await {
                    let v: Vec<Value> = serde_json::from_str(&req_txt).unwrap();
                    let sub_id = v[1].as_str().unwrap().to_string();
                    assert!(v[2]["limit"].as_u64().unwrap() <= 200);
                    for ev in flood_events_arc.iter() {
                        if ws
                            .send(WsMessage::Text(
                                serde_json::json!(["EVENT", sub_id, ev]).to_string().into(),
                            ))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    let _ = ws
                        .send(WsMessage::Text(
                            serde_json::json!(["EOSE", sub_id]).to_string().into(),
                        ))
                        .await;
                }
            }
        }
    });

    let adv_transport = Arc::new(LoopbackLiveTransport::new());
    adv_transport.bind_ws_host("kilifi.circular.example", adv_addr);
    let rt_adv = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
        .with_network_transport(adv_transport);
    let _ = rt_adv
        .provision_native_account(rng.as_ref(), "123456", "t-adv-p")
        .unwrap();
    assert!(matches!(
        rt_adv.execute_command(
            RuntimeCommand::JoinCommunityWithInvite {
                relay_url: "wss://kilifi.circular.example".to_string(),
                invite_code: app_runtime::DEFAULT_KILIFI_INVITE_CODE.to_string(),
            },
            "t-adv-join"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    let sync_res: SyncActiveCommunityResponseDto = match rt_adv.execute_command(
        RuntimeCommand::SyncActiveCommunity {
            include_public_international: false,
            flush_outbox_first: false,
        },
        "t-adv-sync",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected bounded Ok sync on flood, got {other:?}"),
    };
    // Client capped raw pull to 200, then dropped 3 invalid (kind:4, no NIP-70, future > now+600s) -> 197 valid!
    assert!(sync_res.pulled_community_events <= MAX_EVENTS_PER_SYNC as u32);
    assert_eq!(sync_res.pulled_community_events, 197);
    let feed = rt_adv.query_townsquare_feed(RelayScope::LocalCommunity);
    assert!(feed.iter().all(|e| e.kind != 4 && e.has_nip70_protected_tag() && e.created_at <= now + 600));
    let cursor = rt_adv
        .query_sync_cursors()
        .get("wss://kilifi.circular.example")
        .copied()
        .unwrap();
    assert!(cursor <= now, "watermark MUST be clamped <= now_unix");

    // 6. Session Epoch mid-flight lock cancellation (`SEC-M22-SPEC-04`)
    let slow_transport = Arc::new(LoopbackLiveTransport::new());
    slow_transport.bind_ws_host("kilifi.circular.example", addr);
    let (_gate_tx, mut entered_rx) = slow_transport.install_sync_gate();
    let rt_cancel = Arc::new(
        AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(slow_transport),
    );
    let _ = rt_cancel
        .provision_native_account(rng.as_ref(), "123456", "t-can-p")
        .unwrap();
    assert!(matches!(
        rt_cancel.execute_command(
            RuntimeCommand::JoinCommunityWithInvite {
                relay_url: "wss://kilifi.circular.example".to_string(),
                invite_code: app_runtime::DEFAULT_KILIFI_INVITE_CODE.to_string(),
            },
            "t-can-join"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    let epoch_before = rt_cancel.session_epoch();

    let rt_bg = Arc::clone(&rt_cancel);
    let sync_task = tokio::task::spawn_blocking(move || {
        rt_bg.execute_command(
            RuntimeCommand::SyncActiveCommunity {
                include_public_international: false,
                flush_outbox_first: false,
            },
            "t-can-sync",
        )
    });
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        entered_rx.wait_for(|&entered| entered),
    )
    .await
    .expect("timed out waiting for sync_community_relay_extended to enter barrier gate")
    .expect("sync barrier entered watch channel closed unexpectedly");
    // LockAndWipeSession cancels the in-flight sync immediately and advances session_epoch!
    assert!(matches!(
        rt_cancel.execute_command(RuntimeCommand::LockAndWipeSession, "t-can-lock"),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(rt_cancel.session_epoch() > epoch_before);
    match tokio::time::timeout(std::time::Duration::from_secs(5), sync_task)
        .await
        .expect("in-flight sync task MUST cancel within 5s after LockAndWipeSession")
        .unwrap()
    {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
        }
        other => panic!("expected cancelled sync error after lock, got {other:?}"),
    }
    assert!(rt_cancel.query_townsquare_feed(RelayScope::LocalCommunity).is_empty());

    srv.abort();
    adv_srv.abort();
}

// =========================================================================
// NEG-M22-04: Blossom EXIF Strip, RAII Staging Unlink, ACL, Pinning, Tamper & Cache LRU
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn neg_m22_04_blossom_exif_staging_pinning_tamper_and_partitioned_cache_lifecycle() {
    let clock = Arc::new(VirtualClock::new(1_700_930_000));
    let rng = Arc::new(SeededDeterministicRng::new(2204));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();

    let canonical_wss = "wss://relay.kijiji.example";
    let blossom_url = "https://media.kijiji.example";
    let cfg = build_test_relay_cfg(
        "kijiji-local",
        canonical_wss,
        blossom_url,
        owner.nostr_pubkey_hex64(),
        "Blossom Test Community",
    );
    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let relay_state = RelayAppState::try_new(pool, cfg, clock.clone(), rng.clone(), "t-boot")
        .await
        .unwrap();
    let app = build_router(relay_state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let transport = Arc::new(LoopbackLiveTransport::new());
    transport.bind_http_host("media.kijiji.example", addr);
    transport.bind_http_host("relay.kijiji.example", addr);
    transport.bind_ws_host("relay.kijiji.example", addr);

    let sandbox = M22TestSandbox::new("neg04-blossom");
    let msk = "44".repeat(32);

    // Pre-populate stale files in media_staging/ & media_cache/b1/ BEFORE cold boot -> MUST be purged on startup!
    let stale_staging = sandbox.write_staging_file("stale_crash.jpg", b"leftover");
    let pre_b1 = sandbox
        .root
        .join(MEDIA_CACHE_DIR_NAME)
        .join(MEDIA_CACHE_B1_SUBDIR);
    std::fs::create_dir_all(&pre_b1).unwrap();
    let stale_b1 = pre_b1.join("b".repeat(64));
    std::fs::write(&stale_b1, b"stale-b1").unwrap();

    let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
        .with_network_transport(transport.clone());
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ConfigureNativeStorage {
                storage_root_dir: sandbox.root_str(),
                db_path: sandbox.db_path_str(),
                master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
            },
            "t-cfg"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(!stale_staging.exists(), "cold startup must sweep media_staging/");
    assert!(!stale_b1.exists(), "cold startup must purge media_cache/b1/");

    let member_pk = rt
        .provision_native_account(rng.as_ref(), "123456", "t-mem")
        .unwrap();
    relay_state
        .upsert_member(&member_pk, &[CommunityRole::Neighbor], &[], false, "t-adm")
        .await
        .unwrap();
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::JoinCommunityLive {
                relay_url: canonical_wss.to_string(),
                invite_code: None,
                expected_blossom_url: Some(blossom_url.to_string()),
            },
            "t-join-blossom-live"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    // 1. Path traversal `../` staging rejected BEFORE touching filesystem
    match rt.execute_command(
        RuntimeCommand::UploadBlossomImageFile {
            staged_file_path: format!("{}/media_staging/../client_m22.db", sandbox.root_str()),
            mime: "image/jpeg".to_string(),
            storage_class: Some(MediaClass::ClassB1),
        },
        "t-trav",
    ) {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::BlossomSsrfBlocked);
            assert!(!error.safe_detail.unwrap_or_default().contains("client_m22.db"));
        }
        other => panic!("expected BlossomSsrfBlocked on ../ traversal, got {other:?}"),
    }

    // 2. Non-Educator Class A upload fails with 403 -> RelayChannelAclDenied AND raw staging file is STILL unlinked!
    let gps_jpeg = minimal_jpeg_with_gps_exif();
    let staged_err = sandbox.write_staging_file("non_edu_a.jpg", &gps_jpeg);
    assert!(staged_err.exists());
    match rt.execute_command(
        RuntimeCommand::UploadBlossomImageFile {
            staged_file_path: staged_err.to_string_lossy().to_string(),
            mime: "image/jpeg".to_string(),
            storage_class: Some(MediaClass::ClassA),
        },
        "t-non-edu-a",
    ) {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::RelayChannelAclDenied);
        }
        other => panic!("expected RelayChannelAclDenied for Neighbor Class A, got {other:?}"),
    }
    assert!(!staged_err.exists(), "StagingFileCleanupGuard MUST unlink file on Err!");

    // 3. Valid Class B-1 JPEG with GPS EXIF -> stripped pre-hash (`0` EXIF hits server), 201 Created, staging unlinked!
    clock.advance_seconds(1);
    let staged_ok = sandbox.write_staging_file("photo_gps.jpg", &gps_jpeg);
    let uploaded_b1: UploadBlossomImageResponseDto = match rt.execute_command(
        RuntimeCommand::UploadBlossomImageFile {
            staged_file_path: staged_ok.to_string_lossy().to_string(),
            mime: "image/jpeg".to_string(),
            storage_class: None, // defaults to B-1
        },
        "t-up-b1",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected 201 Blossom B-1 upload Ok, got {other:?}"),
    };
    assert!(!staged_ok.exists(), "StagingFileCleanupGuard MUST unlink file on Ok!");
    assert_eq!(uploaded_b1.storage_class, MediaClass::ClassB1);
    assert_eq!(uploaded_b1.scan_status, "CLEAN");
    let expected_stripped = strip_image_metadata_strict(&gps_jpeg, "image/jpeg", "t-exp").unwrap();
    assert_eq!(uploaded_b1.sha256, sha256_hex(&expected_stripped.bytes));

    // 4. Same-class duplicate SHA-256 upload -> idempotent `200 OK` (C3 #1), staging file unlinked;
    //    cross-class re-tag (`B-1` -> `A` by owner) -> still fails closed with `409 Conflict` (`BlossomHashMismatch`)!
    clock.advance_seconds(1);
    let staged_dup = sandbox.write_staging_file("dup.jpg", &gps_jpeg);
    let dup_b1: UploadBlossomImageResponseDto = match rt.execute_command(
        RuntimeCommand::UploadBlossomImageFile {
            staged_file_path: staged_dup.to_string_lossy().to_string(),
            mime: "image/jpeg".to_string(),
            storage_class: Some(MediaClass::ClassB1),
        },
        "t-up-200-idem",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected idempotent 200 OK on same-class B-1 duplicate, got {other:?}"),
    };
    assert_eq!(dup_b1.sha256, uploaded_b1.sha256);
    assert_eq!(dup_b1.storage_class, MediaClass::ClassB1);
    assert_eq!(dup_b1.scan_status, "CLEAN");
    assert!(!staged_dup.exists());

    clock.advance_seconds(1);
    let staged_retag = sandbox.write_staging_file("retag.jpg", &gps_jpeg);
    match rt.execute_command(
        RuntimeCommand::UploadBlossomImageFile {
            staged_file_path: staged_retag.to_string_lossy().to_string(),
            mime: "image/jpeg".to_string(),
            storage_class: Some(MediaClass::ClassA),
        },
        "t-up-409",
    ) {
        RuntimeCommandResponse::Err { error } => {
            assert!(
                matches!(
                    error.code,
                    ErrorCode::BlossomHashMismatch | ErrorCode::RelayChannelAclDenied
                ),
                "expected fail-closed on cross-class collision, got {:?}",
                error.code
            );
        }
        other => panic!("expected fail-closed on cross-class collision, got {other:?}"),
    }
    assert!(!staged_retag.exists());

    // 5. Arbitrary Class B-1 `blossom_url` override MUST fail closed with 0 network requests!
    let reqs_before = transport.blossom_requests();
    match rt.execute_command(
        RuntimeCommand::FetchBlossomImageFile {
            sha256: uploaded_b1.sha256.clone(),
            storage_class: MediaClass::ClassB1,
            blossom_url: Some("https://attacker.evil.example".to_string()),
        },
        "t-b1-override",
    ) {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::BlossomSsrfBlocked);
        }
        other => panic!("expected BlossomSsrfBlocked on B-1 override, got {other:?}"),
    }
    assert_eq!(transport.blossom_requests(), reqs_before);

    // 6. Arbitrary 3rd-party Class A `blossom_url` blocked fail-closed!
    match rt.execute_command(
        RuntimeCommand::FetchBlossomImageFile {
            sha256: uploaded_b1.sha256.clone(),
            storage_class: MediaClass::ClassA,
            blossom_url: Some("https://unjoined.thirdparty.example".to_string()),
        },
        "t-a-unjoined",
    ) {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::BlossomSsrfBlocked);
        }
        other => panic!("expected BlossomSsrfBlocked on unjoined Class A host, got {other:?}"),
    }

    // 7. Authenticated Class B-1 fetch succeeds -> writes `<root>/media_cache/b1/<sha256>`!
    clock.advance_seconds(1);
    let fetched_b1: FetchBlossomImageResponseDto = match rt.execute_command(
        RuntimeCommand::FetchBlossomImageFile {
            sha256: uploaded_b1.sha256.clone(),
            storage_class: MediaClass::ClassB1,
            blossom_url: None,
        },
        "t-get-b1",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected Class B-1 fetch Ok, got {other:?}"),
    };
    let b1_cached_path = PathBuf::from(&fetched_b1.cached_file_path);
    assert!(b1_cached_path.exists());
    assert!(fetched_b1.cached_file_path.contains(MEDIA_CACHE_B1_SUBDIR));
    let cached_bytes = std::fs::read(&b1_cached_path).unwrap();
    assert!(!cached_bytes.windows(11).any(|w| w == b"GPSLatitude"));

    // 8. Promote member to Educator -> upload Class A -> fetch unauth Class A -> writes `<root>/media_cache/a/<sha256>`!
    relay_state
        .upsert_member(&member_pk, &[CommunityRole::Educator], &[], false, "t-edu")
        .await
        .unwrap();
    clock.advance_seconds(1);
    let clean_a_bytes = minimal_clean_jpeg(0x5A);
    let staged_a = sandbox.write_staging_file("class_a.jpg", &clean_a_bytes);
    let uploaded_a: UploadBlossomImageResponseDto = match rt.execute_command(
        RuntimeCommand::UploadBlossomImageFile {
            staged_file_path: staged_a.to_string_lossy().to_string(),
            mime: "image/jpeg".to_string(),
            storage_class: Some(MediaClass::ClassA),
        },
        "t-up-a-ok",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected Educator Class A upload Ok, got {other:?}"),
    };
    let fetched_a: FetchBlossomImageResponseDto = match rt.execute_command(
        RuntimeCommand::FetchBlossomImageFile {
            sha256: uploaded_a.sha256.clone(),
            storage_class: MediaClass::ClassA,
            blossom_url: None,
        },
        "t-get-a-ok",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected unauth Class A fetch Ok, got {other:?}"),
    };
    let a_cached_path = PathBuf::from(&fetched_a.cached_file_path);
    assert!(a_cached_path.exists());
    assert!(fetched_a.cached_file_path.contains(MEDIA_CACHE_A_SUBDIR));

    // 9. Denylist blob (`410 GONE`) -> maps cleanly to BlossomHashDenylisted!
    relay_state
        .denylist_and_purge_blob(&uploaded_b1.sha256, "NEG_M22_04_DENY", "t-deny")
        .await
        .unwrap();
    clock.advance_seconds(1);
    match rt.execute_command(
        RuntimeCommand::FetchBlossomImageFile {
            sha256: uploaded_b1.sha256.clone(),
            storage_class: MediaClass::ClassB1,
            blossom_url: None,
        },
        "t-get-410",
    ) {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::BlossomHashDenylisted);
        }
        other => panic!("expected 410 BlossomHashDenylisted, got {other:?}"),
    }

    // 10. Status mapping checks: 403 -> ModerationScanQuarantined, bad magic -> BlossomMimeRejected, tampered byte -> BlossomHashMismatch!
    assert_eq!(
        verify_blossom_fetch_http_response(403, Vec::new(), &uploaded_a.sha256, "t-403")
            .unwrap_err()
            .code,
        ErrorCode::ModerationScanQuarantined
    );
    let html_blob = b"<html><script>evil()</script></html>".to_vec();
    let html_sha = sha256_hex(&html_blob);
    assert_eq!(
        verify_blossom_fetch_http_response(200, html_blob, &html_sha, "t-magic")
            .unwrap_err()
            .code,
        ErrorCode::BlossomMimeRejected
    );
    let mut tampered = clean_a_bytes.clone();
    tampered[8] ^= 0xFF;
    assert_eq!(
        verify_blossom_fetch_http_response(200, tampered, &uploaded_a.sha256, "t-tamper")
            .unwrap_err()
            .code,
        ErrorCode::BlossomHashMismatch
    );

    // 11. Global LRU cap (`<= 64` files across `b1/` + `a/`): writing 66 cached items keeps total <= 64!
    for i in 0u8..66 {
        let img = minimal_clean_jpeg(i.wrapping_add(10));
        let sha = sha256_hex(&img);
        app_runtime::network::write_cached_media_atomic(
            &sandbox.root,
            MediaClass::ClassA,
            &sha,
            &img,
            "t-lru",
        )
        .unwrap();
    }
    let count_a = std::fs::read_dir(sandbox.root.join(MEDIA_CACHE_DIR_NAME).join(MEDIA_CACHE_A_SUBDIR))
        .unwrap()
        .count();
    let count_b1 = std::fs::read_dir(sandbox.root.join(MEDIA_CACHE_DIR_NAME).join(MEDIA_CACHE_B1_SUBDIR))
        .unwrap()
        .count();
    assert!(
        count_a + count_b1 <= MEDIA_CACHE_MAX_FILES,
        "LRU cache exceeded 64 files: {}",
        count_a + count_b1
    );

    // 11b. > 60 s auth clock skew rejected fail-closed by live relay-server (`401` -> `RelayAuthChallengeFailed`) & staging STILL unlinked!
    {
        let skewed_clock = Arc::new(VirtualClock::new(clock.now_unix()));
        let skewed_sandbox = M22TestSandbox::new("neg04-skew");
        let rt_skew = AppRuntime::new_with_entropy(false, skewed_clock.clone(), rng.clone())
            .with_network_transport(transport.clone());
        assert!(matches!(
            rt_skew.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: skewed_sandbox.root_str(),
                    db_path: skewed_sandbox.db_path_str(),
                    master_storage_key_hex: RedactedMskHex::from("45".repeat(32)),
                },
                "t-skew-cfg"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let skew_pk = rt_skew
            .provision_native_account(rng.as_ref(), "123456", "t-skew-prov")
            .unwrap();
        relay_state
            .upsert_member(&skew_pk, &[CommunityRole::Neighbor], &[], false, "t-skew-adm")
            .await
            .unwrap();
        assert!(matches!(
            rt_skew.execute_command(
                RuntimeCommand::JoinCommunityLive {
                    relay_url: canonical_wss.to_string(),
                    invite_code: None,
                    expected_blossom_url: Some(blossom_url.to_string()),
                },
                "t-skew-join"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        skewed_clock.advance_seconds(65);
        let staged_skew = skewed_sandbox.write_staging_file("skewed.jpg", &minimal_clean_jpeg(0x7E));
        match rt_skew.execute_command(
            RuntimeCommand::UploadBlossomImageFile {
                staged_file_path: staged_skew.to_string_lossy().to_string(),
                mime: "image/jpeg".to_string(),
                storage_class: Some(MediaClass::ClassB1),
            },
            "t-skew-up",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::RelayAuthChallengeFailed);
            }
            other => panic!("expected 401 RelayAuthChallengeFailed on +65s skew, got {other:?}"),
        }
        assert!(
            !staged_skew.exists(),
            "StagingFileCleanupGuard MUST unlink raw file even on 401 auth skew!"
        );
    }

    // 11c. SwitchActiveCommunity purges `<root>/media_cache/b1/` while keeping `<root>/media_cache/a/` intact!
    let b1_switch_sentinel = sandbox
        .root
        .join(MEDIA_CACHE_DIR_NAME)
        .join(MEDIA_CACHE_B1_SUBDIR)
        .join("d".repeat(64));
    std::fs::write(&b1_switch_sentinel, b"private-b1-before-switch").unwrap();
    assert!(b1_switch_sentinel.exists());
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::JoinCommunityWithInvite {
                relay_url: "wss://kilifi.circular.example".to_string(),
                invite_code: app_runtime::DEFAULT_KILIFI_INVITE_CODE.to_string(),
            },
            "t-join-kilifi-b1"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(
        !b1_switch_sentinel.exists(),
        "b1/ MUST be purged on joining/switching community!"
    );
    std::fs::write(&b1_switch_sentinel, b"private-b1-before-switch-back").unwrap();
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::SwitchActiveCommunity {
                community_id: "relay-kijiji-example".to_string(),
            },
            "t-switch-back-b1"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(
        !b1_switch_sentinel.exists(),
        "b1/ MUST be purged on SwitchActiveCommunity!"
    );
    assert!(
        std::fs::read_dir(sandbox.root.join(MEDIA_CACHE_DIR_NAME).join(MEDIA_CACHE_A_SUBDIR))
            .unwrap()
            .count()
            > 0,
        "Class A public cache remains intact across community switch"
    );

    // 12. LockAndWipeSession purges `<root>/media_cache/b1/` completely while preserving `<root>/media_cache/a/`!
    let b1_reseed = sandbox
        .root
        .join(MEDIA_CACHE_DIR_NAME)
        .join(MEDIA_CACHE_B1_SUBDIR)
        .join("c".repeat(64));
    std::fs::write(&b1_reseed, b"private-b1-before-lock").unwrap();
    assert!(b1_reseed.exists());
    assert!(matches!(
        rt.execute_command(RuntimeCommand::LockAndWipeSession, "t-lock-b1"),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(!b1_reseed.exists(), "b1/ MUST be purged on LockAndWipeSession!");
    assert!(
        std::fs::read_dir(sandbox.root.join(MEDIA_CACHE_DIR_NAME).join(MEDIA_CACHE_A_SUBDIR))
            .unwrap()
            .count()
            > 0,
        "Class A public cache remains intact across lock"
    );

    srv.abort();
}

// =========================================================================
// NEG-M22-05: Encrypted SQLite Outbox, Cursors, Public Relays, Cap 128 & NEG-01
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn neg_m22_05_encrypted_outbox_cursors_public_relays_cap_128_and_neg01_firewall() {
    let clock = Arc::new(VirtualClock::new(1_700_940_000));
    let rng = Arc::new(SeededDeterministicRng::new(2205));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let sandbox = M22TestSandbox::new("neg05-outbox");
    let msk = "55".repeat(32);

    let secret_post_sentinel = "OFFLINE_UNIQUE_SENTINEL_MARKET_STALL_778899";
    let public_relay_url = "wss://global.public.example";

    // Session 1: Configure encrypted SQLite -> provision -> configure public_relays_v1 -> publish offline -> lock & drop!
    let member_pk = run_outside_tokio(|| {
        let rt1 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(Arc::new(app_runtime::network::DisabledLiveNetworkTransport));
        assert!(matches!(
            rt1.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: sandbox.root_str(),
                    db_path: sandbox.db_path_str(),
                    master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                },
                "t-cfg-1"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let pk = rt1
            .provision_native_account(rng.as_ref(), "123456", "t-prov-1")
            .unwrap();
        let pub_relays = rt1
            .configure_public_relays(vec![public_relay_url.to_string()], "t-pub-cfg")
            .unwrap();
        assert_eq!(pub_relays, vec![public_relay_url.to_string()]);

        // Offline Townsquare post automatically enqueues into encrypted `outbox_queue_v1`
        assert!(matches!(
            rt1.execute_command(
                RuntimeCommand::PublishTownsquarePost {
                    scope: RelayScope::LocalCommunity,
                    channel_h: "general".to_string(),
                    content: secret_post_sentinel.to_string(),
                    discount_percent: None,
                    origin_scope: None,
                    post_kind: None,
                    author_slot: None,
                    image_refs: Vec::new(),
                    linked_listing_id: None,
                    discount_expires_at_unix: None,
                    event_title: None,
                    event_start_unix: None,
                    event_location_label: None,
                    pin_announcement: false,
                    reply_to_post_id: None,
                    reply_to_author_pubkey: None,
                },
                "t-off-post"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert_eq!(rt1.query_outbox_snapshot().entries.len(), 1);

        // LockAndWipeSession wipes RAM outbox while preserving encrypted SQLite rows!
        assert!(matches!(
            rt1.execute_command(RuntimeCommand::LockAndWipeSession, "t-lock-1"),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(rt1.query_outbox_snapshot().entries.is_empty());
        rt1.wal_checkpoint_full_if_configured("t-ckpt").unwrap();
        pk
    });

    // Raw `.db`, `.db-wal`, `.db-shm` byte scan -> ZERO plaintext leaks!
    for suffix in ["", "-wal", "-shm"] {
        let p = PathBuf::from(format!("{}{}", sandbox.db_path_str(), suffix));
        if let Ok(bytes) = std::fs::read(&p) {
            for forbidden in [
                secret_post_sentinel.as_bytes(),
                public_relay_url.as_bytes(),
                msk.as_bytes(),
            ] {
                assert!(
                    !bytes.windows(forbidden.len()).any(|w| w == forbidden),
                    "plaintext leak in {p:?}!"
                );
            }
        }
    }

    // Boot live `relay-server` for `wss://relay.kijiji.example` so Session 2 can flush hydrated outbox & persist cursor!
    let cfg = build_test_relay_cfg(
        "kijiji-local",
        "wss://relay.kijiji.example",
        "https://media.kijiji.example",
        owner.nostr_pubkey_hex64(),
        "Outbox Live Relay",
    );
    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let relay_state = RelayAppState::try_new(pool, cfg, clock.clone(), rng.clone(), "t-boot")
        .await
        .unwrap();
    relay_state
        .upsert_member(&member_pk, &[CommunityRole::Neighbor], &[], false, "t-adm")
        .await
        .unwrap();
    let app = build_router(relay_state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Also spin up a mock Public International (`NIP-65`) relay serving 1 valid public note + 1 leaked NIP-70 note (dropped!)
    let pub_author = SeparatedKeyVault::generate_new(rng.as_ref(), "444444", "t-pub-auth").unwrap();
    let pub_valid_note = pub_author
        .sign_nostr_event(
            clock.now_unix(),
            1,
            vec![],
            "International Bitcoin education update".to_string(),
            "t-pub-ok",
        )
        .unwrap();
    let pub_leaked_nip70 = pub_author
        .sign_nostr_event(
            clock.now_unix(),
            1,
            vec![vec!["-".to_string()]],
            "Private community leak must be dropped".to_string(),
            "t-pub-leak",
        )
        .unwrap();
    let pub_events_arc = Arc::new(vec![pub_valid_note.clone(), pub_leaked_nip70]);
    let pub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pub_addr = pub_listener.local_addr().unwrap();
    let pub_srv = tokio::spawn(async move {
        if let Ok((tcp, _)) = pub_listener.accept().await {
            if let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await {
                if let Some(Ok(WsMessage::Text(req_txt))) = ws.next().await {
                    let v: Vec<Value> = serde_json::from_str(&req_txt).unwrap();
                    let sub_id = v[1].as_str().unwrap().to_string();
                    for ev in pub_events_arc.iter() {
                        let _ = ws
                            .send(WsMessage::Text(
                                serde_json::json!(["EVENT", sub_id, ev]).to_string().into(),
                            ))
                            .await;
                    }
                    let _ = ws
                        .send(WsMessage::Text(
                            serde_json::json!(["EOSE", sub_id]).to_string().into(),
                        ))
                        .await;
                }
            }
        }
    });

    let transport = Arc::new(LoopbackLiveTransport::new());
    transport.bind_ws_host("relay.kijiji.example", addr);
    transport.bind_http_host("relay.kijiji.example", addr);
    transport.bind_public_ws_host("global.public.example", pub_addr);

    // Session 2: Cold restart hydrates `outbox_queue_v1` & `public_relays_v1`, flushes live to relay-server, updates `sync_cursors_v1`!
    run_outside_tokio(|| {
        let rt2 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(transport.clone());
        assert!(matches!(
            rt2.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: sandbox.root_str(),
                    db_path: sandbox.db_path_str(),
                    master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                },
                "t-cfg-2"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert_eq!(rt2.query_outbox_snapshot().entries.len(), 1);
        assert_eq!(rt2.query_public_relays(), vec![public_relay_url.to_string()]);
        assert!(matches!(
            rt2.execute_command(
                RuntimeCommand::JoinCommunityLive {
                    relay_url: "wss://relay.kijiji.example".to_string(),
                    invite_code: None,
                    expected_blossom_url: None,
                },
                "t-join-2"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));

        // Flush hydrated outbox live to `relay-server`!
        let flushed: FlushOutboxResponseDto =
            match rt2.execute_command(RuntimeCommand::FlushOutbox, "t-flush-2") {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected FlushOutbox Ok, got {other:?}"),
            };
        assert_eq!(flushed.flushed_count, 1);
        assert_eq!(flushed.remaining_count, 0);
        assert_eq!(flushed.dropped_rejected_count, 0);

        // Sync pulls back the published community event AND isolated International public event (dropping NIP-70 leak) & persists cursors!
        let synced: SyncActiveCommunityResponseDto = match rt2.execute_command(
            RuntimeCommand::SyncActiveCommunity {
                include_public_international: true,
                flush_outbox_first: false,
            },
            "t-sync-2",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected SyncActiveCommunity Ok, got {other:?}"),
        };
        assert_eq!(synced.pulled_community_events, 1);
        assert_eq!(synced.pulled_public_events, 1);
        let pub_feed = rt2.query_townsquare_feed(RelayScope::PublicInternational);
        assert_eq!(pub_feed.len(), 1);
        assert_eq!(pub_feed[0].id, pub_valid_note.id);
        assert_eq!(
            rt2.query_sync_cursors().get("wss://relay.kijiji.example").copied(),
            Some(clock.now_unix())
        );
        assert_eq!(
            rt2.query_sync_cursors().get(public_relay_url).copied(),
            Some(clock.now_unix())
        );
    });

    // Session 3: Verify `sync_cursors_v1` (community + public) & `public_relays_v1` survive cold restart!
    run_outside_tokio(|| {
        let rt3 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone());
        assert!(matches!(
            rt3.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: sandbox.root_str(),
                    db_path: sandbox.db_path_str(),
                    master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                },
                "t-cfg-3"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert_eq!(
            rt3.query_sync_cursors().get("wss://relay.kijiji.example").copied(),
            Some(clock.now_unix())
        );
        assert_eq!(
            rt3.query_sync_cursors().get(public_relay_url).copied(),
            Some(clock.now_unix())
        );
        assert_eq!(rt3.query_public_relays(), vec![public_relay_url.to_string()]);
    });

    // Direct OutboxStore unit invariants: dedup, 129th -> RelayRateLimited, banned kinds (22242/27235/24242/4),
    // tampered signature, cross-scope origin_relay_url mismatch (NEG-01), and future watermark clamp!
    let mut store = OutboxStore::new();
    let now = clock.now_unix();
    let first_ev = owner
        .sign_nostr_event(
            now,
            1,
            vec![vec!["-".to_string()], vec!["h".to_string(), "general".to_string()]],
            "item-0".to_string(),
            "t-ob-0",
        )
        .unwrap();
    let first_entry = OutboxEntry {
        origin_scope: RelayScope::LocalCommunity,
        origin_relay_url: "wss://relay.kijiji.example".to_string(),
        event: first_ev.clone(),
        enqueued_at_unix: now,
    };
    assert!(store.enqueue(first_entry.clone(), &[], "t-enq-0").unwrap());
    // Dedup by event.id
    assert!(!store.enqueue(first_entry.clone(), &[], "t-enq-dup").unwrap());
    assert_eq!(store.len(), 1);

    // Fill to MAX_OUTBOX_EVENTS (128), then 129th -> RelayRateLimited!
    for i in 1..MAX_OUTBOX_EVENTS {
        let ev = owner
            .sign_nostr_event(
                now,
                1,
                vec![vec!["-".to_string()], vec!["h".to_string(), "general".to_string()]],
                format!("item-{i}"),
                &format!("t-ob-{i}"),
            )
            .unwrap();
        assert!(store
            .enqueue(
                OutboxEntry {
                    origin_scope: RelayScope::LocalCommunity,
                    origin_relay_url: "wss://relay.kijiji.example".to_string(),
                    event: ev,
                    enqueued_at_unix: now,
                },
                &[],
                "t-enq"
            )
            .unwrap());
    }
    let overflow_ev = owner
        .sign_nostr_event(
            now,
            1,
            vec![vec!["-".to_string()], vec!["h".to_string(), "general".to_string()]],
            "item-129".to_string(),
            "t-ob-129",
        )
        .unwrap();
    assert_eq!(
        store
            .enqueue(
                OutboxEntry {
                    origin_scope: RelayScope::LocalCommunity,
                    origin_relay_url: "wss://relay.kijiji.example".to_string(),
                    event: overflow_ev,
                    enqueued_at_unix: now,
                },
                &[],
                "t-enq-129"
            )
            .unwrap_err()
            .code,
        ErrorCode::RelayRateLimited
    );

    // Forbidden kinds (22242, 27235, 24242, 4) rejected fail-closed!
    let mut fresh_store = OutboxStore::new();
    for (bad_kind, expected_code) in [
        (4u16, ErrorCode::RelayNip04Forbidden),
        (22242u16, ErrorCode::RelayKindUnsupported),
        (27235u16, ErrorCode::RelayKindUnsupported),
        (24242u16, ErrorCode::RelayKindUnsupported),
    ] {
        let bad_ev = owner
            .sign_nostr_event(
                now,
                bad_kind,
                vec![vec!["-".to_string()]],
                String::new(),
                "t-bad-k",
            )
            .unwrap();
        assert_eq!(
            fresh_store
                .enqueue(
                    OutboxEntry {
                        origin_scope: RelayScope::LocalCommunity,
                        origin_relay_url: "wss://relay.kijiji.example".to_string(),
                        event: bad_ev,
                        enqueued_at_unix: now,
                    },
                    &[],
                    "t-bad-enq"
                )
                .unwrap_err()
                .code,
            expected_code
        );
    }

    // Tampered signature rejected before flush!
    let mut tampered = first_entry.clone();
    tampered.event.content.push_str(" TAMPERED");
    assert_eq!(
        OutboxStore::verify_entry_before_flush(
            &tampered,
            RelayScope::LocalCommunity,
            "wss://relay.kijiji.example",
            &[],
            "t-tamp"
        )
        .unwrap_err()
        .code,
        ErrorCode::RelayAuthChallengeFailed
    );

    // Cross-scope & cross-relay flush blocked (`NEG-01`)!
    assert_eq!(
        OutboxStore::verify_entry_before_flush(
            &first_entry,
            RelayScope::PublicInternational,
            "wss://global.public.example",
            &["wss://relay.kijiji.example"],
            "t-cross-scope"
        )
        .unwrap_err()
        .code,
        ErrorCode::RelayScopeLeakBlocked
    );
    assert_eq!(
        OutboxStore::verify_entry_before_flush(
            &first_entry,
            RelayScope::LocalCommunity,
            "wss://other.community.example",
            &[],
            "t-cross-relay"
        )
        .unwrap_err()
        .code,
        ErrorCode::RelayScopeLeakBlocked
    );

    // Future watermark clamping (`> now + 600` dropped, `now + 100` clamped to `now`)
    assert_eq!(
        compute_clamped_next_cursor(Some(now - 50), &[now + 100, now + 9999], now),
        Some(now)
    );

    srv.abort();
    pub_srv.abort();
}

// =========================================================================
// NEG-M22-08: Dual-Stage R3.3 Redaction Decoys (Stage-1 Rust + Stage-2 OTel YAML)
// =========================================================================

#[test]
fn neg_m22_08_dual_stage_redaction_scrubs_auth_json_invite_json_kind24242_and_challenge() {
    // 1. Stage-1 `core-redaction` decoys
    let raw_auth_json = r#"X-Nostr-Auth: {"id":"0123456789abcdef","pubkey":"deadbeef","kind":27235,"tags":[["method","PUT"]],"content":"","sig":"cafe0123456789"}"#;
    let invite_json = r#"{"invite_code": "inv_0123456789abcdef0123456789abcdef"}"#;
    let blossom_auth = r#"blossom_auth={"kind":24242,"sig":"deadbeef"}"#;
    let nostr_bearer = "Authorization: Nostr eyJpZCI6IjEyMzQifQ==";
    let nip42_chal = "nip42_challenge=abcdef0123456789abcdef0123456789";

    for decoy in [
        raw_auth_json,
        invite_json,
        blossom_auth,
        nostr_bearer,
        nip42_chal,
        r#"{"kind":24242,"tags":[]}"#,
        r#"{"kind":27235,"tags":[]}"#,
        r#"{"kind":22242,"tags":[]}"#,
        "challenge=abcdef0123456789",
    ] {
        let out = scrub_text_value(decoy);
        assert!(out.had_leak(), "Stage-1 missed decoy: {decoy}");
        assert_eq!(out.scrubbed, REDACTED_TOKEN);
    }

    assert_eq!(
        classify_forbidden_key("x-nostr-auth"),
        Some(RedactionClass::Nip42OrNip98Auth)
    );
    assert_eq!(
        classify_forbidden_key("blossom_auth"),
        Some(RedactionClass::Nip42OrNip98Auth)
    );
    assert_eq!(
        classify_forbidden_key("kind_24242"),
        Some(RedactionClass::Nip42OrNip98Auth)
    );
    assert_eq!(
        classify_forbidden_key("challenge"),
        Some(RedactionClass::Nip42OrNip98Auth)
    );

    // 2. Stage-2 `infra/compose/otel-collector.yaml` structural audit proving L84/L139 fixes are present!
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let otel_yaml =
        std::fs::read_to_string(workspace_root.join("infra/compose/otel-collector.yaml")).unwrap();
    assert!(
        otel_yaml.contains(r#"(?:x[-_]nostr[-_]auth|blossom_auth)\\s*\"?\\s*[:=]\\s*(?:\\{[^{}]*\\}|"#),
        "Stage-2 otel-collector.yaml must scrub full JSON X-Nostr-Auth / blossom_auth objects without stopping at first quote!"
    );
    assert!(
        otel_yaml.contains(r#"(?:invite_code|invite_uri|qr_uri|pos_pair|pairing_code|delegation_token|poll_secret|qr_poll_secret|admin_session_token|admin_bearer_token)\\s*\"?\\s*[:=]\\s*\"?"#),
        "Stage-2 otel-collector.yaml must scrub JSON-quoted invite_code/invite_uri/qr_uri and Admin QR/session secret payloads!"
    );
    assert!(
        otel_yaml.contains("wallet_mnemonic|recovery_mnemonic")
            && otel_yaml.contains("spend_pin|biometric_pin"),
        "Stage-2 otel-collector.yaml must scrub Sprint J wallet_mnemonic, recovery_mnemonic, and biometric_pin (SEC-SJ-09)!"
    );
    assert!(
        otel_yaml.contains(r#"csrf_token|x[-_]kijiji[-_]csrf"#),
        "Stage-2 otel-collector.yaml must scrub CSRF token headers and fields!"
    );
    assert!(
        otel_yaml.contains(r#"adm_[0-9a-f]{32}"#),
        "Stage-2 otel-collector.yaml must scrub adm_<32-hex> Admin QR tokens!"
    );
    assert!(
        otel_yaml.contains("center_lat_e5"),
        "Stage-2 otel-collector.yaml must scrub center_lat_e5 map coordinate fields!"
    );
    assert!(
        otel_yaml.contains("22242|27235|24242"),
        "Stage-2 otel-collector.yaml must include kind:24242 in Nostr auth envelope redaction!"
    );
    assert!(
        otel_yaml.contains(r#"(?:\\bnip42_challenge|\\bchallenge)\\s*\"?\\s*[:=]"#),
        "Stage-2 otel-collector.yaml must scrub challenge=/nip42_challenge= payloads!"
    );
    assert!(
        otel_yaml.contains("|blossom_auth|kind_22242|kind_27235|kind_24242|"),
        "Stage-2 delete_matching_keys must drop blossom_auth & kind_24242 keys!"
    );
}

// =========================================================================
// Decoupled Best-Effort Public International Sync & Fail-Closed Revocation Regression Suite
// =========================================================================

async fn spawn_mock_public_international_relay(
    events: Vec<NostrEventEnvelope>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let events_arc = Arc::new(events);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let evs = Arc::clone(&events_arc);
            tokio::spawn(async move {
                if let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await {
                    if let Some(Ok(WsMessage::Text(req_txt))) = ws.next().await {
                        if let Ok(v) = serde_json::from_str::<Vec<Value>>(&req_txt) {
                            if let Some(sub_id) = v.get(1).and_then(Value::as_str) {
                                for ev in evs.iter() {
                                    let _ = ws
                                        .send(WsMessage::Text(
                                            serde_json::json!(["EVENT", sub_id, ev])
                                                .to_string()
                                                .into(),
                                        ))
                                        .await;
                                }
                                let _ = ws
                                    .send(WsMessage::Text(
                                        serde_json::json!(["EOSE", sub_id]).to_string().into(),
                                    ))
                                    .await;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn decoupled_public_international_sync_succeeds_when_private_community_relay_offline() {
    let clock = Arc::new(VirtualClock::new(1_700_950_000));
    let rng = Arc::new(SeededDeterministicRng::new(2211));
    let sandbox = M22TestSandbox::new("decoupled-offline-pub");

    let pub_author = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-pub-auth").unwrap();
    let pub_valid_note = pub_author
        .sign_nostr_event(
            clock.now_unix(),
            1,
            vec![],
            "International note while private relay is offline".to_string(),
            "t-pub-note",
        )
        .unwrap();
    let pub_leaked_nip70 = pub_author
        .sign_nostr_event(
            clock.now_unix(),
            1,
            vec![vec!["-".to_string()]],
            "Leaked protected note must still be dropped".to_string(),
            "t-pub-nip70",
        )
        .unwrap();

    let (pub_addr, pub_srv) =
        spawn_mock_public_international_relay(vec![pub_valid_note.clone(), pub_leaked_nip70]).await;

    let transport = Arc::new(LoopbackLiveTransport::new());
    // Intentionally leave private `kilifi.circular.example` UNBOUND so it fails with `RelayUnreachable`!
    transport.bind_public_ws_host("global.offline-test.example", pub_addr);

    run_outside_tokio(|| {
        let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(transport.clone());
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: sandbox.root_str(),
                    db_path: sandbox.db_path_str(),
                    master_storage_key_hex: RedactedMskHex::from("61".repeat(32)),
                },
                "t-cfg"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let _ = rt
            .provision_native_account(rng.as_ref(), "123456", "t-prov")
            .unwrap();
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::JoinCommunityWithInvite {
                    relay_url: "wss://kilifi.circular.example".to_string(),
                    invite_code: app_runtime::DEFAULT_KILIFI_INVITE_CODE.to_string(),
                },
                "t-join"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        rt.configure_public_relays(
            vec!["wss://global.offline-test.example".to_string()],
            "t-pub-cfg",
        )
        .unwrap();

        // Queue a private LocalCommunity post in outbox to prove `flush_outbox_first: true` neither
        // aborts public International pull nor leaks private frames to public relays!
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::PublishTownsquarePost {
                    scope: RelayScope::LocalCommunity,
                    channel_h: "general".to_string(),
                    content: "Private note queued while community relay is unreachable".to_string(),
                    discount_percent: None,
                    origin_scope: None,
                    post_kind: None,
                    author_slot: None,
                    image_refs: Vec::new(),
                    linked_listing_id: None,
                    discount_expires_at_unix: None,
                    event_title: None,
                    event_start_unix: None,
                    event_location_label: None,
                    pin_announcement: false,
                    reply_to_post_id: None,
                    reply_to_author_pubkey: None,
                },
                "t-local-outbox"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert_eq!(rt.query_outbox_snapshot().entries.len(), 1);

        let synced: SyncActiveCommunityResponseDto = match rt.execute_command(
            RuntimeCommand::SyncActiveCommunity {
                include_public_international: true,
                flush_outbox_first: true,
            },
            "t-sync-decoupled",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected decoupled Ok sync when public relay online, got {other:?}"),
        };

        assert_eq!(synced.pulled_community_events, 0);
        assert_eq!(synced.pulled_public_events, 1);
        assert_eq!(synced.flushed_outbox_count, 0);
        assert_eq!(synced.status.connectivity, SyncConnectivity::Offline);
        assert_eq!(
            synced.status.last_error_code.as_deref(),
            Some(ErrorCode::RelayUnreachable.as_str())
        );
        assert!(!synced.status.revoked_or_closed);
        assert_eq!(synced.status.pending_outbox_count, 1);

        let pub_feed = rt.query_townsquare_feed(RelayScope::PublicInternational);
        assert_eq!(pub_feed.len(), 1);
        assert_eq!(pub_feed[0].id, pub_valid_note.id);
        assert_eq!(
            rt.query_sync_cursors()
                .get("wss://global.offline-test.example")
                .copied(),
            Some(clock.now_unix())
        );
        assert!(
            !rt.query_sync_cursors()
                .contains_key("wss://kilifi.circular.example"),
            "offline community relay cursor must not advance"
        );
        assert_eq!(
            transport.public_publishes(),
            0,
            "ZERO private outbox frames may leak to public International relays"
        );

        let status: SyncStatusDto = match rt.execute_command(RuntimeCommand::QuerySyncStatus, "t-st")
        {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected QuerySyncStatus Ok, got {other:?}"),
        };
        assert_eq!(status.connectivity, SyncConnectivity::Offline);
        assert_eq!(
            status.last_error_code.as_deref(),
            Some(ErrorCode::RelayUnreachable.as_str())
        );
    });

    pub_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_community_relay_offline_still_errors_when_public_international_disabled() {
    let clock = Arc::new(VirtualClock::new(1_700_951_000));
    let rng = Arc::new(SeededDeterministicRng::new(2212));

    let pub_author = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-pub-auth").unwrap();
    let pub_note = pub_author
        .sign_nostr_event(
            clock.now_unix(),
            1,
            vec![],
            "Should not be pulled when include_public_international=false".to_string(),
            "t-pub-note",
        )
        .unwrap();
    let (pub_addr, pub_srv) = spawn_mock_public_international_relay(vec![pub_note]).await;

    let transport = Arc::new(LoopbackLiveTransport::new());
    // Private community relay intentionally unbound (`RelayUnreachable`); public relay IS online.
    transport.bind_public_ws_host("global.disabled-test.example", pub_addr);

    run_outside_tokio(|| {
        let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(transport.clone());
        let _ = rt
            .provision_native_account(rng.as_ref(), "123456", "t-prov")
            .unwrap();
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::JoinCommunityWithInvite {
                    relay_url: "wss://kilifi.circular.example".to_string(),
                    invite_code: app_runtime::DEFAULT_KILIFI_INVITE_CODE.to_string(),
                },
                "t-join"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        rt.configure_public_relays(
            vec!["wss://global.disabled-test.example".to_string()],
            "t-pub-cfg",
        )
        .unwrap();

        match rt.execute_command(
            RuntimeCommand::SyncActiveCommunity {
                include_public_international: false,
                flush_outbox_first: false,
            },
            "t-sync-off-no-pub",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::RelayUnreachable);
            }
            other => panic!("expected RelayUnreachable Err when public disabled, got {other:?}"),
        }

        assert!(rt
            .query_townsquare_feed(RelayScope::PublicInternational)
            .is_empty());
        let status: SyncStatusDto = match rt.execute_command(RuntimeCommand::QuerySyncStatus, "t-st")
        {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected QuerySyncStatus Ok, got {other:?}"),
        };
        assert_eq!(status.connectivity, SyncConnectivity::Offline);
        assert_eq!(
            status.last_error_code.as_deref(),
            Some(ErrorCode::RelayUnreachable.as_str())
        );
    });

    pub_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoked_community_membership_still_fails_closed_even_with_public_international_enabled() {
    let clock = Arc::new(VirtualClock::new(1_700_952_000));
    let rng = Arc::new(SeededDeterministicRng::new(2213));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let canonical_wss = "wss://relay.rev-pub.example";
    let blossom_url = "https://media.rev-pub.example";

    let cfg = build_test_relay_cfg(
        "rev-pub",
        canonical_wss,
        blossom_url,
        owner.nostr_pubkey_hex64(),
        "Revocation Priority Hub",
    );
    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let relay_state = RelayAppState::try_new(pool, cfg, clock.clone(), rng.clone(), "t-boot")
        .await
        .unwrap();
    let app = build_router(relay_state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let pub_author = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-pub-auth").unwrap();
    let pub_note = pub_author
        .sign_nostr_event(
            clock.now_unix(),
            1,
            vec![],
            "Must never mask community revocation".to_string(),
            "t-pub-note",
        )
        .unwrap();
    let (pub_addr, pub_srv) = spawn_mock_public_international_relay(vec![pub_note]).await;

    let transport = Arc::new(LoopbackLiveTransport::new());
    transport.bind_http_host("relay.rev-pub.example", addr);
    transport.bind_ws_host("relay.rev-pub.example", addr);
    transport.bind_public_ws_host("global.rev-pub.example", pub_addr);

    let sandbox = M22TestSandbox::new("rev-pub-fail-closed");
    let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
        .with_network_transport(transport.clone());
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ConfigureNativeStorage {
                storage_root_dir: sandbox.root_str(),
                db_path: sandbox.db_path_str(),
                master_storage_key_hex: RedactedMskHex::from("63".repeat(32)),
            },
            "t-cfg"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    let member_pk = rt
        .provision_native_account(rng.as_ref(), "123456", "t-prov")
        .unwrap();
    relay_state
        .upsert_member(&member_pk, &[CommunityRole::Neighbor], &[], false, "t-adm")
        .await
        .unwrap();
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::JoinCommunityLive {
                relay_url: canonical_wss.to_string(),
                invite_code: None,
                expected_blossom_url: Some(blossom_url.to_string()),
            },
            "t-join"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    rt.configure_public_relays(
        vec!["wss://global.rev-pub.example".to_string()],
        "t-pub-cfg",
    )
    .unwrap();

    // Seed private Class B-1 cache file & queue a local outbox post BEFORE banning member.
    let b1_dir = sandbox
        .root
        .join(MEDIA_CACHE_DIR_NAME)
        .join(MEDIA_CACHE_B1_SUBDIR);
    std::fs::create_dir_all(&b1_dir).unwrap();
    let b1_file = b1_dir.join("e".repeat(64));
    std::fs::write(&b1_file, b"private-b1-must-purge-on-ban").unwrap();
    assert!(b1_file.exists());

    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::PublishTownsquarePost {
                scope: RelayScope::LocalCommunity,
                channel_h: "general".to_string(),
                content: "Private note queued before revocation".to_string(),
                discount_percent: None,
                origin_scope: None,
                post_kind: None,
                author_slot: None,
                image_refs: Vec::new(),
                linked_listing_id: None,
                discount_expires_at_unix: None,
                event_title: None,
                event_start_unix: None,
                event_location_label: None,
                pin_announcement: false,
                reply_to_post_id: None,
                reply_to_author_pubkey: None,
            },
            "t-pre-ban-post"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    // Ban member on live relay-server!
    relay_state
        .upsert_member(&member_pk, &[CommunityRole::Neighbor], &[], true, "t-ban")
        .await
        .unwrap();

    // 1. Even with `include_public_international: true`, revocation on `sync_community_relay`
    //    MUST fail closed immediately, purge `b1/`, set `revoked_or_closed = true`, and NOT swallow!
    match rt.execute_command(
        RuntimeCommand::SyncActiveCommunity {
            include_public_international: true,
            flush_outbox_first: false,
        },
        "t-sync-revoked-pub",
    ) {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::RelayMembershipDenied);
        }
        other => panic!("expected immediate RelayMembershipDenied on ban, got {other:?}"),
    }
    assert!(
        !b1_file.exists(),
        "SEC-M22-SPEC-03: b1/ MUST be purged immediately on revocation even with include_public_international=true!"
    );

    let status: SyncStatusDto = match rt.execute_command(RuntimeCommand::QuerySyncStatus, "t-st") {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected QuerySyncStatus Ok, got {other:?}"),
    };
    assert!(status.revoked_or_closed);
    assert_eq!(status.connectivity, SyncConnectivity::Disconnected);
    assert_eq!(
        status.last_error_code.as_deref(),
        Some(ErrorCode::RelayMembershipDenied.as_str())
    );
    assert!(rt
        .query_townsquare_feed(RelayScope::PublicInternational)
        .is_empty());

    // 2. With `flush_outbox_first: true` AND `include_public_international: true`, revocation MUST
    //    also fail closed immediately with 0 frames leaked to public relays!
    match rt.execute_command(
        RuntimeCommand::SyncActiveCommunity {
            include_public_international: true,
            flush_outbox_first: true,
        },
        "t-sync-revoked-flush-pub",
    ) {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::RelayMembershipDenied);
        }
        other => panic!("expected immediate RelayMembershipDenied on flush+pub, got {other:?}"),
    }
    assert_eq!(transport.public_publishes(), 0);
    assert!(rt
        .query_townsquare_feed(RelayScope::PublicInternational)
        .is_empty());

    srv.abort();
    pub_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unjoined_device_empty_relay_url_syncs_public_international_cleanly() {
    let clock = Arc::new(VirtualClock::new(1_700_953_000));
    let rng = Arc::new(SeededDeterministicRng::new(2214));
    let sandbox = M22TestSandbox::new("unjoined-pub-sync");

    let pub_author = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-pub-auth").unwrap();
    let pub_note = pub_author
        .sign_nostr_event(
            clock.now_unix(),
            1,
            vec![],
            "International post visible before joining any private community".to_string(),
            "t-pub-note",
        )
        .unwrap();
    let (pub_addr, pub_srv) = spawn_mock_public_international_relay(vec![pub_note.clone()]).await;

    let transport = Arc::new(LoopbackLiveTransport::new());
    transport.bind_public_ws_host("global.unjoined-test.example", pub_addr);

    run_outside_tokio(|| {
        // Live-enabled transport initializes `CommunityRegistryState::empty()` -> empty `relay_url`.
        let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(transport.clone());
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: sandbox.root_str(),
                    db_path: sandbox.db_path_str(),
                    master_storage_key_hex: RedactedMskHex::from("64".repeat(32)),
                },
                "t-cfg"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let _ = rt
            .provision_native_account(rng.as_ref(), "123456", "t-prov")
            .unwrap();

        let pre_status: SyncStatusDto =
            match rt.execute_command(RuntimeCommand::QuerySyncStatus, "t-pre-st") {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected QuerySyncStatus Ok, got {other:?}"),
            };
        assert!(
            pre_status.active_relay_url.is_empty(),
            "unjoined device must start with empty active_relay_url"
        );

        // 0. With `include_public_international: true` but 0 configured/reachable public relays,
        //    `public_relay_succeeded` is false -> still returns `Err(RelayMembershipDenied)`.
        match rt.execute_command(
            RuntimeCommand::SyncActiveCommunity {
                include_public_international: true,
                flush_outbox_first: false,
            },
            "t-unjoined-no-pub-relays",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::RelayMembershipDenied);
            }
            other => panic!(
                "expected RelayMembershipDenied when unjoined and 0 public relays succeeded, got {other:?}"
            ),
        }

        // 0b. CR-S24-02: Unjoined device with configured but UNREACHABLE public relay +
        //     `include_public_international: true` MUST return `Err(RelayUnreachable)` (NOT
        //     `RelayMembershipDenied`!), with `connectivity == Offline` and `revoked_or_closed == false`.
        let cfg_unreachable: PublicRelaysResponseDto = match rt.execute_command(
            RuntimeCommand::ConfigurePublicRelays {
                public_relays: vec!["wss://offline.public-test.example".to_string()],
            },
            "t-pub-cfg-unreachable",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected ConfigurePublicRelays Ok, got {other:?}"),
        };
        assert!(cfg_unreachable.configured);
        assert_eq!(
            cfg_unreachable.public_relays,
            vec!["wss://offline.public-test.example".to_string()]
        );
        match rt.execute_command(
            RuntimeCommand::SyncActiveCommunity {
                include_public_international: true,
                flush_outbox_first: false,
            },
            "t-unjoined-unreachable-pub",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::RelayUnreachable);
            }
            other => panic!(
                "CR-S24-02: expected RelayUnreachable when unjoined and configured public relays fail, got {other:?}"
            ),
        }
        let offline_pub_status: SyncStatusDto =
            match rt.execute_command(RuntimeCommand::QuerySyncStatus, "t-st-unjoined-off") {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected QuerySyncStatus Ok, got {other:?}"),
            };
        assert_eq!(offline_pub_status.connectivity, SyncConnectivity::Offline);
        assert_eq!(
            offline_pub_status.last_error_code.as_deref(),
            Some(ErrorCode::RelayUnreachable.as_str())
        );
        assert!(!offline_pub_status.revoked_or_closed);

        // Configure reachable mock public relay strictly via `RuntimeCommand::ConfigurePublicRelays`.
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ConfigurePublicRelays {
                    public_relays: vec!["wss://global.unjoined-test.example".to_string()],
                },
                "t-pub-cfg-online"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));

        // 1. With `include_public_international: false`, preserve exact existing Err(RelayMembershipDenied) + Offline!
        match rt.execute_command(
            RuntimeCommand::SyncActiveCommunity {
                include_public_international: false,
                flush_outbox_first: false,
            },
            "t-unjoined-no-pub",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::RelayMembershipDenied);
            }
            other => panic!("expected RelayMembershipDenied when unjoined & public=false, got {other:?}"),
        }

        // 2. With `include_public_international: true`, public International relays STILL sync cleanly!
        let synced: SyncActiveCommunityResponseDto = match rt.execute_command(
            RuntimeCommand::SyncActiveCommunity {
                include_public_international: true,
                flush_outbox_first: true,
            },
            "t-unjoined-with-pub",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok public sync on unjoined device, got {other:?}"),
        };

        assert_eq!(synced.pulled_community_events, 0);
        assert_eq!(synced.pulled_public_events, 1);
        assert_eq!(synced.status.connectivity, SyncConnectivity::Offline);
        assert_eq!(
            synced.status.last_error_code.as_deref(),
            Some(ErrorCode::RelayMembershipDenied.as_str())
        );
        assert!(!synced.status.revoked_or_closed);
        assert!(synced.status.active_relay_url.is_empty());

        let pub_feed = rt.query_townsquare_feed(RelayScope::PublicInternational);
        assert_eq!(pub_feed.len(), 1);
        assert_eq!(pub_feed[0].id, pub_note.id);
        assert_eq!(
            rt.query_sync_cursors()
                .get("wss://global.unjoined-test.example")
                .copied(),
            Some(clock.now_unix())
        );
        assert!(
            !rt.query_sync_cursors().contains_key(""),
            "empty relay_url must never be inserted into sync_cursors"
        );
    });

    pub_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_command_public_relays_json_dispatch_neg01_persistence_and_cold_restart() {
    // Verify backwards-compatible deserialization of legacy `public_relays_v1` JSON lacking `configured`.
    let legacy: PersistedPublicRelays =
        serde_json::from_str(r#"{"relay_urls":["wss://legacy.public.example"]}"#).unwrap();
    assert_eq!(
        legacy.relay_urls,
        vec!["wss://legacy.public.example".to_string()]
    );
    assert!(!legacy.configured);

    let clock = Arc::new(VirtualClock::new(1_700_954_000));
    let rng = Arc::new(SeededDeterministicRng::new(2215));
    let sandbox = M22TestSandbox::new("cmd-public-relays");
    let msk = "65".repeat(32);

    let pub_author = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-pub-auth").unwrap();
    let pub_note = pub_author
        .sign_nostr_event(
            clock.now_unix(),
            1,
            vec![],
            "International post pulled via RuntimeCommand JSON configured public relay".to_string(),
            "t-pub-note",
        )
        .unwrap();
    let (pub_addr, pub_srv) = spawn_mock_public_international_relay(vec![pub_note.clone()]).await;

    let transport = Arc::new(LoopbackLiveTransport::new());
    transport.bind_public_ws_host("global.cmd-test.example", pub_addr);

    // Session 1: Query/Configure strictly via JSON-deserialized `RuntimeCommand` (matching `pca_runtime_dispatch_json`)!
    run_outside_tokio(|| {
        let rt1 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(transport.clone());
        assert!(matches!(
            rt1.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: sandbox.root_str(),
                    db_path: sandbox.db_path_str(),
                    master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                },
                "t-cfg-1"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));

        // 0. SEC-S24-DELTA-01: Before provisioning (no loaded vault), BOTH QueryPublicRelays and
        //    ConfigurePublicRelays (and Rust `configure_public_relays`) MUST fail closed!
        match rt1.execute_command(RuntimeCommand::QueryPublicRelays, "t-q-unauth") {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
            }
            other => panic!("expected KeystoreUnavailable before provisioning, got {other:?}"),
        }
        match rt1.execute_command(
            RuntimeCommand::ConfigurePublicRelays {
                public_relays: vec!["wss://global.cmd-test.example".to_string()],
            },
            "t-cfg-unauth",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
            }
            other => panic!("expected KeystoreUnavailable before provisioning, got {other:?}"),
        }
        assert_eq!(
            rt1.configure_public_relays(
                vec!["wss://global.cmd-test.example".to_string()],
                "t-cfg-rust-unauth",
            )
            .unwrap_err()
            .code,
            ErrorCode::KeystoreUnavailable
        );

        // Web Companion unauthenticated gate MUST also fail closed (`SEC-S24-DELTA-01`)!
        let web_rt = AppRuntime::new_with_entropy(true, clock.clone(), rng.clone());
        match web_rt.execute_command(RuntimeCommand::QueryPublicRelays, "t-web-q-unauth") {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
            }
            other => panic!("expected KeystoreUnavailable on unauth Web query, got {other:?}"),
        }
        match web_rt.execute_command(
            RuntimeCommand::ConfigurePublicRelays {
                public_relays: vec!["wss://global.cmd-test.example".to_string()],
            },
            "t-web-cfg-unauth",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
            }
            other => panic!("expected KeystoreUnavailable on unauth Web configure, got {other:?}"),
        }

        let _ = rt1
            .provision_native_account(rng.as_ref(), "123456", "t-prov-1")
            .unwrap();

        // 1. Fresh runtime starts `{ public_relays: [], configured: false }`.
        let q_cmd: RuntimeCommand =
            serde_json::from_str(r#"{"command":"query_public_relays"}"#).unwrap();
        let initial: PublicRelaysResponseDto = match rt1.execute_command(q_cmd, "t-q-init") {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected QueryPublicRelays Ok, got {other:?}"),
        };
        assert!(initial.public_relays.is_empty());
        assert!(!initial.configured);

        // Join an offline private community so `known_private_origins` contains `kilifi.circular.example`.
        assert!(matches!(
            rt1.execute_command(
                RuntimeCommand::JoinCommunityWithInvite {
                    relay_url: "wss://kilifi.circular.example".to_string(),
                    invite_code: app_runtime::DEFAULT_KILIFI_INVITE_CODE.to_string(),
                },
                "t-join-1"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));

        // 2. NEG-01 firewall: configuring private community relay inside `public_relays` MUST fail closed!
        let bad_cfg_cmd: RuntimeCommand = serde_json::from_str(
            r#"{"command":"configure_public_relays","public_relays":["wss://kilifi.circular.example"]}"#,
        )
        .unwrap();
        match rt1.execute_command(bad_cfg_cmd, "t-cfg-neg01") {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::RelayScopeLeakBlocked);
            }
            other => panic!("expected RelayScopeLeakBlocked on private relay, got {other:?}"),
        }
        let after_bad: PublicRelaysResponseDto =
            match rt1.execute_command(RuntimeCommand::QueryPublicRelays, "t-q-after-bad") {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected QueryPublicRelays Ok, got {other:?}"),
            };
        assert!(after_bad.public_relays.is_empty());
        assert!(!after_bad.configured);

        // 3. Configure valid public relay via JSON command -> returns `configured: true`, persists encrypted,
        //    and drives `SyncActiveCommunity` WITHOUT ever calling Rust-only `rt.configure_public_relays(...)`!
        let ok_cfg_cmd: RuntimeCommand = serde_json::from_str(
            r#"{"command":"configure_public_relays","public_relays":["wss://global.cmd-test.example"]}"#,
        )
        .unwrap();
        let configured_dto: PublicRelaysResponseDto =
            match rt1.execute_command(ok_cfg_cmd, "t-cfg-ok") {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected ConfigurePublicRelays Ok, got {other:?}"),
            };
        assert!(configured_dto.configured);
        assert_eq!(
            configured_dto.public_relays,
            vec!["wss://global.cmd-test.example".to_string()]
        );

        let synced: SyncActiveCommunityResponseDto = match rt1.execute_command(
            RuntimeCommand::SyncActiveCommunity {
                include_public_international: true,
                flush_outbox_first: false,
            },
            "t-sync-via-cmd",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok public sync after JSON configure, got {other:?}"),
        };
        assert_eq!(synced.pulled_community_events, 0);
        assert_eq!(synced.pulled_public_events, 1);
        assert_eq!(synced.status.connectivity, SyncConnectivity::Offline);
        let pub_feed = rt1.query_townsquare_feed(RelayScope::PublicInternational);
        assert_eq!(pub_feed.len(), 1);
        assert_eq!(pub_feed[0].id, pub_note.id);

        // LockAndWipeSession wipes RAM `public_relays` + `configured` & locks vault while keeping
        // encrypted SQLite row intact! Post-wipe Query/Configure MUST fail closed (`SEC-S24-DELTA-01`)
        // and CANNOT bypass `NEG-01` or poison `"public_relays_v1"` on disk!
        assert!(matches!(
            rt1.execute_command(RuntimeCommand::LockAndWipeSession, "t-lock-1"),
            RuntimeCommandResponse::Ok { .. }
        ));
        match rt1.execute_command(RuntimeCommand::QueryPublicRelays, "t-q-wiped") {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
            }
            other => panic!("SEC-S24-DELTA-01: expected KeystoreUnavailable after lock, got {other:?}"),
        }
        match rt1.execute_command(
            RuntimeCommand::ConfigurePublicRelays {
                public_relays: vec!["wss://kilifi.circular.example".to_string()],
            },
            "t-cfg-post-wipe-neg01-bypass",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
            }
            other => panic!(
                "SEC-S24-DELTA-01: post-wipe private relay injection MUST fail closed, got {other:?}"
            ),
        }
        match rt1.execute_command(
            RuntimeCommand::ConfigurePublicRelays {
                public_relays: vec!["wss://poison.attacker.example".to_string()],
            },
            "t-cfg-post-wipe-poison",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
            }
            other => panic!(
                "SEC-S24-DELTA-01: post-wipe ConfigurePublicRelays MUST fail closed, got {other:?}"
            ),
        }
        assert!(rt1.query_public_relays().is_empty());
        rt1.wal_checkpoint_full_if_configured("t-ckpt").unwrap();
    });

    // Raw SQLite byte scan -> ZERO plaintext leak of configured public relay URL!
    for suffix in ["", "-wal", "-shm"] {
        let p = PathBuf::from(format!("{}{}", sandbox.db_path_str(), suffix));
        if let Ok(bytes) = std::fs::read(&p) {
            assert!(
                !bytes
                    .windows(b"global.cmd-test.example".len())
                    .any(|w| w == b"global.cmd-test.example"),
                "plaintext public relay URL leaked in {p:?}!"
            );
        }
    }

    // Session 2: Cold restart hydrates `{ public_relays: ["wss://global.cmd-test.example"], configured: true }`!
    run_outside_tokio(|| {
        let rt2 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(transport.clone());
        assert!(matches!(
            rt2.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: sandbox.root_str(),
                    db_path: sandbox.db_path_str(),
                    master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                },
                "t-cfg-2"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let hydrated: PublicRelaysResponseDto =
            match rt2.execute_command(RuntimeCommand::QueryPublicRelays, "t-q-2") {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected QueryPublicRelays Ok after cold restart, got {other:?}"),
            };
        assert!(hydrated.configured);
        assert_eq!(
            hydrated.public_relays,
            vec!["wss://global.cmd-test.example".to_string()]
        );

        // Explicitly clearing public relays (`[]`) persists `configured: true` so user choice sticks across restarts!
        let cleared: PublicRelaysResponseDto = match rt2.execute_command(
            RuntimeCommand::ConfigurePublicRelays {
                public_relays: Vec::new(),
            },
            "t-clear-2",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected ConfigurePublicRelays [] Ok, got {other:?}"),
        };
        assert!(cleared.configured);
        assert!(cleared.public_relays.is_empty());
        // Lock & attempt post-wipe overwrite after intentional empty `[]` -> MUST fail closed and
        // preserve intentional `[]` + `configured: true` on disk!
        assert!(matches!(
            rt2.execute_command(RuntimeCommand::LockAndWipeSession, "t-lock-2"),
            RuntimeCommandResponse::Ok { .. }
        ));
        match rt2.execute_command(
            RuntimeCommand::ConfigurePublicRelays {
                public_relays: vec!["wss://post-wipe-empty.attacker.example".to_string()],
            },
            "t-cfg-post-wipe-2",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
            }
            other => panic!("expected KeystoreUnavailable after lock 2, got {other:?}"),
        }
        rt2.wal_checkpoint_full_if_configured("t-ckpt-2").unwrap();
    });

    // Session 3: Cold restart confirms explicit empty list retains `configured: true`!
    run_outside_tokio(|| {
        let rt3 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(transport.clone());
        assert!(matches!(
            rt3.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: sandbox.root_str(),
                    db_path: sandbox.db_path_str(),
                    master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                },
                "t-cfg-3"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let hydrated_empty: PublicRelaysResponseDto =
            match rt3.execute_command(RuntimeCommand::QueryPublicRelays, "t-q-3") {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected QueryPublicRelays Ok on session 3, got {other:?}"),
            };
        assert!(hydrated_empty.configured);
        assert!(hydrated_empty.public_relays.is_empty());
    });

    pub_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_connectivity_never_stuck_in_syncing_on_early_errors_and_preserves_disconnected_on_revocation()
{
    let clock = Arc::new(VirtualClock::new(1_700_955_000));
    let rng = Arc::new(SeededDeterministicRng::new(2216));
    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
    let canonical_wss = "wss://relay.tracker-hygiene.example";
    let blossom_url = "https://media.tracker-hygiene.example";

    let cfg = build_test_relay_cfg(
        "tracker-hygiene",
        canonical_wss,
        blossom_url,
        owner.nostr_pubkey_hex64(),
        "Tracker Hygiene Hub",
    );
    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let relay_state = RelayAppState::try_new(pool, cfg, clock.clone(), rng.clone(), "t-boot")
        .await
        .unwrap();
    let app = build_router(relay_state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let transport = Arc::new(LoopbackLiveTransport::new());
    transport.bind_http_host("relay.tracker-hygiene.example", addr);
    transport.bind_ws_host("relay.tracker-hygiene.example", addr);

    let sandbox = M22TestSandbox::new("tracker-hygiene-prune");
    let msk = "66".repeat(32);

    let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
        .with_network_transport(transport.clone());
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ConfigureNativeStorage {
                storage_root_dir: sandbox.root_str(),
                db_path: sandbox.db_path_str(),
                master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
            },
            "t-cfg-hyg"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    let member_pk = rt
        .provision_native_account(rng.as_ref(), "123456", "t-prov")
        .unwrap();
    relay_state
        .upsert_member(&member_pk, &[CommunityRole::Neighbor], &[], false, "t-adm")
        .await
        .unwrap();

    // Case A0 (`SEC-S24-DELTA-03`): Configure `relay.tracker-hygiene.example`,
    // `media.tracker-hygiene.example`, and `global.keep-me.example` as public relays BEFORE joining
    // `relay.tracker-hygiene.example`. Joining MUST auto-prune both colliding hosts (relay + blossom)
    // and persist the pruned list so cold-boot hydration never triggers `NEG-01` self-DoS!
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ConfigurePublicRelays {
                public_relays: vec![
                    canonical_wss.to_string(),
                    "wss://media.tracker-hygiene.example".to_string(),
                    "wss://global.keep-me.example".to_string(),
                ],
            },
            "t-pub-pre-join"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::JoinCommunityLive {
                relay_url: canonical_wss.to_string(),
                invite_code: None,
                expected_blossom_url: Some(blossom_url.to_string()),
            },
            "t-join-hygiene"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    let pruned: PublicRelaysResponseDto =
        match rt.execute_command(RuntimeCommand::QueryPublicRelays, "t-q-pruned") {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected QueryPublicRelays Ok after join auto-prune, got {other:?}"),
        };
    assert!(pruned.configured);
    assert_eq!(
        pruned.public_relays,
        vec!["wss://global.keep-me.example".to_string()],
        "SEC-S24-DELTA-03: join MUST auto-prune colliding relay_url and blossom_url hosts"
    );

    // Verify cold-boot reopen hydrates pruned `public_relays_v1` cleanly with zero self-DoS!
    rt.wal_checkpoint_full_if_configured("t-ckpt-hyg").unwrap();
    let rt_reopen = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
        .with_network_transport(transport.clone());
    assert!(matches!(
        rt_reopen.execute_command(
            RuntimeCommand::ConfigureNativeStorage {
                storage_root_dir: sandbox.root_str(),
                db_path: sandbox.db_path_str(),
                master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
            },
            "t-reopen-hyg"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    let reopened_pub: PublicRelaysResponseDto =
        match rt_reopen.execute_command(RuntimeCommand::QueryPublicRelays, "t-q-reopen") {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected QueryPublicRelays Ok on reopen, got {other:?}"),
        };
    assert_eq!(
        reopened_pub.public_relays,
        vec!["wss://global.keep-me.example".to_string()]
    );
    drop(rt_reopen);

    // Case A (`CR-S24-03`): Queue a `PublicInternational` outbox post targeting unbound
    // `wss://global.keep-me.example` (`RelayUnreachable`). `flush_outbox_with_epoch` returns early
    // `Err(RelayUnreachable)` on public publish without resetting `connectivity` itself -> outer
    // guard MUST reset `Syncing -> Offline` (NEVER stuck in `Syncing`!).
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::PublishTownsquarePost {
                scope: RelayScope::PublicInternational,
                channel_h: String::new(),
                content: "Queued public note triggering early flush error".to_string(),
                discount_percent: None,
                origin_scope: None,
                post_kind: None,
                author_slot: None,
                image_refs: Vec::new(),
                linked_listing_id: None,
                discount_expires_at_unix: None,
                event_title: None,
                event_start_unix: None,
                event_location_label: None,
                pin_announcement: false,
                reply_to_post_id: None,
                reply_to_author_pubkey: None,
            },
            "t-pub-outbox-early-err"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    match rt.execute_command(
        RuntimeCommand::SyncActiveCommunity {
            include_public_international: false,
            flush_outbox_first: true,
        },
        "t-sync-early-pub-flush-err",
    ) {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::RelayUnreachable);
        }
        other => panic!("expected RelayUnreachable from early public flush error, got {other:?}"),
    }
    let st_after_early: SyncStatusDto =
        match rt.execute_command(RuntimeCommand::QuerySyncStatus, "t-st-early") {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected QuerySyncStatus Ok, got {other:?}"),
        };
    assert_ne!(
        st_after_early.connectivity,
        SyncConnectivity::Syncing,
        "CR-S24-03: connectivity MUST NEVER stay stuck in Syncing after early Err!"
    );
    assert_eq!(st_after_early.connectivity, SyncConnectivity::Offline);
    assert_eq!(
        st_after_early.last_error_code.as_deref(),
        Some(ErrorCode::RelayUnreachable.as_str())
    );

    // Clear colliding public relay and queue a local outbox post prior to revocation.
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ConfigurePublicRelays {
                public_relays: Vec::new(),
            },
            "t-pub-clear"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::PublishTownsquarePost {
                scope: RelayScope::LocalCommunity,
                channel_h: "general".to_string(),
                content: "Post queued before ban for tracker check".to_string(),
                discount_percent: None,
                origin_scope: None,
                post_kind: None,
                author_slot: None,
                image_refs: Vec::new(),
                linked_listing_id: None,
                discount_expires_at_unix: None,
                event_title: None,
                event_start_unix: None,
                event_location_label: None,
                pin_announcement: false,
                reply_to_post_id: None,
                reply_to_author_pubkey: None,
            },
            "t-post-before-ban"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    // Case B (`SEC-S24-01`): Once revoked (`revoked_or_closed == true`, `Disconnected`), neither an
    // already-revoked early flush exit NOR a subsequent transient offline error may overwrite
    // `Disconnected` with `Syncing` or `Offline`!
    relay_state
        .upsert_member(&member_pk, &[CommunityRole::Neighbor], &[], true, "t-ban")
        .await
        .unwrap();
    match rt.execute_command(
        RuntimeCommand::SyncActiveCommunity {
            include_public_international: false,
            flush_outbox_first: false,
        },
        "t-sync-ban-trigger",
    ) {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::RelayMembershipDenied);
        }
        other => panic!("expected RelayMembershipDenied on ban, got {other:?}"),
    }

    // B1. Already-revoked flush early exit -> stays `Disconnected` (NOT `Syncing` or `Offline`)!
    match rt.execute_command(
        RuntimeCommand::SyncActiveCommunity {
            include_public_international: true,
            flush_outbox_first: true,
        },
        "t-sync-already-revoked-flush",
    ) {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::RelayMembershipDenied);
        }
        other => panic!("expected RelayMembershipDenied on revoked flush, got {other:?}"),
    }
    let st_after_rev_flush: SyncStatusDto =
        match rt.execute_command(RuntimeCommand::QuerySyncStatus, "t-st-rev-flush") {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected QuerySyncStatus Ok, got {other:?}"),
        };
    assert!(st_after_rev_flush.revoked_or_closed);
    assert_eq!(st_after_rev_flush.connectivity, SyncConnectivity::Disconnected);

    // B2. Unbind private WS host so sync hits transient `RelayUnreachable` while already revoked ->
    //     MUST preserve `Disconnected` (NEVER downgrade to `Offline` or `Syncing`!)
    transport.unbind_ws_host("relay.tracker-hygiene.example");
    match rt.execute_command(
        RuntimeCommand::SyncActiveCommunity {
            include_public_international: false,
            flush_outbox_first: false,
        },
        "t-sync-revoked-then-offline",
    ) {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::RelayUnreachable);
        }
        other => panic!("expected RelayUnreachable after unbind, got {other:?}"),
    }
    let st_after_rev_off: SyncStatusDto =
        match rt.execute_command(RuntimeCommand::QuerySyncStatus, "t-st-rev-off") {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected QuerySyncStatus Ok, got {other:?}"),
        };
    assert!(st_after_rev_off.revoked_or_closed);
    assert_eq!(
        st_after_rev_off.connectivity,
        SyncConnectivity::Disconnected,
        "SEC-S24-01: transient offline error MUST NOT overwrite Disconnected while revoked_or_closed=true"
    );

    srv.abort();
}

// =========================================================================
// Feature 1, 2 & 3 Deterministic Integration Tests (Live-Device Feedback Upgrades)
// =========================================================================

async fn spawn_two_stage_mock_public_relay(
    note_events: Vec<NostrEventEnvelope>,
    meta_events: Vec<NostrEventEnvelope>,
    recorded_reqs: Arc<Mutex<Vec<(String, Value)>>>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let notes_arc = Arc::new(note_events);
    let metas_arc = Arc::new(meta_events);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let notes = Arc::clone(&notes_arc);
            let metas = Arc::clone(&metas_arc);
            let reqs = Arc::clone(&recorded_reqs);
            tokio::spawn(async move {
                if let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await {
                    while let Some(Ok(msg)) = ws.next().await {
                        let WsMessage::Text(req_txt) = msg else {
                            if matches!(msg, WsMessage::Close(_)) {
                                break;
                            }
                            continue;
                        };
                        let Ok(v) = serde_json::from_str::<Vec<Value>>(&req_txt) else {
                            continue;
                        };
                        let Some(frame_type) = v.first().and_then(Value::as_str) else {
                            continue;
                        };
                        if frame_type != "REQ" {
                            continue;
                        }
                        let Some(sub_id) = v.get(1).and_then(Value::as_str) else {
                            continue;
                        };
                        let filter = v.get(2).cloned().unwrap_or(Value::Null);
                        reqs.lock().unwrap().push((sub_id.to_string(), filter.clone()));

                        let kinds: Vec<u64> = filter
                            .get("kinds")
                            .and_then(Value::as_array)
                            .map(|arr| arr.iter().filter_map(Value::as_u64).collect())
                            .unwrap_or_default();

                        if kinds.contains(&1) {
                            for ev in notes.iter() {
                                let _ = ws
                                    .send(WsMessage::Text(
                                        serde_json::json!(["EVENT", sub_id, ev])
                                            .to_string()
                                            .into(),
                                    ))
                                    .await;
                            }
                        }
                        if kinds.contains(&0) {
                            let authors: Vec<String> = filter
                                .get("authors")
                                .and_then(Value::as_array)
                                .map(|arr| {
                                    arr.iter()
                                        .filter_map(Value::as_str)
                                        .map(ToString::to_string)
                                        .collect()
                                })
                                .unwrap_or_default();
                            for ev in metas.iter() {
                                if authors.is_empty() || authors.iter().any(|a| a == &ev.pubkey) {
                                    let _ = ws
                                        .send(WsMessage::Text(
                                            serde_json::json!(["EVENT", sub_id, ev])
                                                .to_string()
                                                .into(),
                                        ))
                                        .await;
                                }
                            }
                        }
                        let _ = ws
                            .send(WsMessage::Text(
                                serde_json::json!(["EOSE", sub_id]).to_string().into(),
                            ))
                            .await;
                    }
                }
            });
        }
    });
    (addr, handle)
}

#[test]
fn import_sovereign_account_via_json_command_supports_nsec_ncryptsec_bip39_and_fails_closed() {
    // Official NIP-19 test vector:
    // nsec -> 67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa
    // pubkey -> 7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e
    // npub -> npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg
    const TEST_NSEC: &str = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5";
    const EXPECTED_PUBKEY: &str =
        "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e";
    const EXPECTED_NPUB: &str =
        "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg";

    let now = 1_700_980_000_i64;
    let clock = Arc::new(VirtualClock::new(now));
    let rng = Arc::new(SeededDeterministicRng::new(4101));
    let sandbox_a = M22TestSandbox::new("import-sov-a");
    let msk_a = "7a".repeat(32);

    // 1. Verify Debug redaction on RuntimeCommand::ImportSovereignAccount
    let cmd_for_dbg: RuntimeCommand = serde_json::from_value(serde_json::json!({
        "command": "import_sovereign_account",
        "spend_pin": "246810",
        "nostr_key": TEST_NSEC,
        "nostr_passphrase": "secret-passphrase-never-logged",
        "wallet_mnemonic": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    }))
    .unwrap();
    let dbg_str = format!("{cmd_for_dbg:?}");
    assert!(dbg_str.contains("ImportSovereignAccount"));
    assert!(dbg_str.contains("has_wallet_mnemonic: true"));
    assert!(!dbg_str.contains("246810"));
    assert!(!dbg_str.contains(TEST_NSEC));
    assert!(!dbg_str.contains("secret-passphrase-never-logged"));
    assert!(!dbg_str.contains("abandon"));

    // 2. Import via JSON command with nsec1 + NO wallet_mnemonic -> LOCKED_UNBACKED + persists to SQLite
    let rt1 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone());
    assert!(matches!(
        rt1.execute_command(
            RuntimeCommand::ConfigureNativeStorage {
                storage_root_dir: sandbox_a.root_str(),
                db_path: sandbox_a.db_path_str(),
                master_storage_key_hex: RedactedMskHex::from(msk_a.clone()),
            },
            "t-imp-cfg-a"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    // Rejects npub1 before importing valid key
    let cmd_npub: RuntimeCommand = serde_json::from_value(serde_json::json!({
        "command": "import_sovereign_account",
        "spend_pin": "246810",
        "nostr_key": EXPECTED_NPUB
    }))
    .unwrap();
    match rt1.execute_command(cmd_npub, "t-imp-npub") {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
            assert_eq!(
                error.safe_detail.as_deref(),
                Some("public npub cannot sign in; import ncryptsec1 or nsec1")
            );
        }
        other => panic!("expected npub1 rejection, got {other:?}"),
    }

    // Valid nsec1 import succeeds
    let cmd_nsec: RuntimeCommand = serde_json::from_value(serde_json::json!({
        "command": "import_sovereign_account",
        "spend_pin": "246810",
        "nostr_key": TEST_NSEC
    }))
    .unwrap();
    let imported: ImportSovereignAccountResponseDto = match rt1.execute_command(cmd_nsec, "t-imp-ok")
    {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("expected nsec1 import Ok, got {other:?}"),
    };
    assert_eq!(imported.pubkey_hex, EXPECTED_PUBKEY);
    assert_eq!(imported.npub, EXPECTED_NPUB);
    assert_eq!(imported.wallet_backup_state, WalletBackupState::LockedUnbacked);
    assert!(imported.has_personal_vault);
    assert!(rt1.security().nostr_backup_confirmed(ProfileSlot::Personal));

    // Fails closed if already provisioned (refuses overwrite!)
    let cmd_overwrite: RuntimeCommand = serde_json::from_value(serde_json::json!({
        "command": "import_sovereign_account",
        "spend_pin": "999999",
        "nostr_key": TEST_NSEC
    }))
    .unwrap();
    match rt1.execute_command(cmd_overwrite, "t-imp-overwrite") {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
            assert_eq!(
                error.safe_detail.as_deref(),
                Some("Personal vault is already provisioned; refusing overwrite")
            );
        }
        other => panic!("expected already-provisioned refusal, got {other:?}"),
    }

    // Export NIP-49 ncryptsec1 card + capture generated 12-word BIP-39 phrase for round-trip restore
    let words_vec = rt1
        .security()
        .wallet_words_for_backup("t-imp-words")
        .unwrap()
        .words()
        .to_vec();
    let mnemonic_str = words_vec.join(" ");
    let ncryptsec = match rt1.execute_command(
        RuntimeCommand::ExportNostrBackupCard {
            passphrase: "sovereign-import-pass-2026".into(),
        },
        "t-imp-export",
    ) {
        RuntimeCommandResponse::Ok { message } => message,
        other => panic!("expected NIP-49 export Ok, got {other:?}"),
    };
    assert!(ncryptsec.starts_with("ncryptsec1"));
    drop(rt1);

    // 3. Cold restart on sandbox_a hydrates persisted imported vault cleanly!
    let rt_reopen = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone());
    assert!(matches!(
        rt_reopen.execute_command(
            RuntimeCommand::ConfigureNativeStorage {
                storage_root_dir: sandbox_a.root_str(),
                db_path: sandbox_a.db_path_str(),
                master_storage_key_hex: RedactedMskHex::from(msk_a),
            },
            "t-imp-reopen"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert_eq!(
        rt_reopen.security().loaded_vault_pubkey("t-reopen-pk").unwrap(),
        EXPECTED_PUBKEY
    );
    // SEC-S24R2-04: Even after LockAndWipeSession clears RAM vaults, disk overwrite guard still refuses import!
    assert!(matches!(
        rt_reopen.execute_command(RuntimeCommand::LockAndWipeSession, "t-reopen-wipe"),
        RuntimeCommandResponse::Ok { .. }
    ));
    let cmd_disk_overwrite: RuntimeCommand = serde_json::from_value(serde_json::json!({
        "command": "import_sovereign_account",
        "spend_pin": "246810",
        "nostr_key": TEST_NSEC
    }))
    .unwrap();
    match rt_reopen.execute_command(cmd_disk_overwrite, "t-imp-disk-overwrite") {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
            assert_eq!(
                error.safe_detail.as_deref(),
                Some("existing vault already present on disk; refusing overwrite")
            );
        }
        other => panic!("expected disk overwrite refusal, got {other:?}"),
    }
    drop(rt_reopen);

    // 4. Fresh device sandbox_b: import via ncryptsec1 + passphrase + optional 12-word BIP-39 restore -> ACTIVE!
    let sandbox_b = M22TestSandbox::new("import-sov-b");
    let rt2 = AppRuntime::new_with_entropy(false, clock, rng);
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::ConfigureNativeStorage {
                storage_root_dir: sandbox_b.root_str(),
                db_path: sandbox_b.db_path_str(),
                master_storage_key_hex: RedactedMskHex::from("7b".repeat(32)),
            },
            "t-imp-cfg-b"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));

    // Wrong passphrase fails closed
    let cmd_bad_pass: RuntimeCommand = serde_json::from_value(serde_json::json!({
        "command": "import_sovereign_account",
        "spend_pin": "135790",
        "nostr_key": ncryptsec,
        "nostr_passphrase": "wrong-passphrase-2026",
        "wallet_mnemonic": mnemonic_str
    }))
    .unwrap();
    assert!(matches!(
        rt2.execute_command(cmd_bad_pass, "t-imp-bad-pass"),
        RuntimeCommandResponse::Err { .. }
    ));

    // Correct ncryptsec1 + passphrase + 12-word BIP-39 restores Active wallet & exact Nostr pubkey
    let cmd_restore: RuntimeCommand = serde_json::from_value(serde_json::json!({
        "command": "import_sovereign_account",
        "spend_pin": "135790",
        "nostr_key": ncryptsec,
        "nostr_passphrase": "sovereign-import-pass-2026",
        "wallet_mnemonic": mnemonic_str
    }))
    .unwrap();
    let restored: ImportSovereignAccountResponseDto =
        match rt2.execute_command(cmd_restore, "t-imp-restore") {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected ncryptsec1+BIP39 restore Ok, got {other:?}"),
        };
    assert_eq!(restored.pubkey_hex, EXPECTED_PUBKEY);
    assert_eq!(restored.npub, EXPECTED_NPUB);
    assert_eq!(restored.wallet_backup_state, WalletBackupState::Active);
    assert!(restored.has_personal_vault);

    // Unlock Spend PIN & confirm exact restored BIP-39 wallet mnemonic words
    assert!(matches!(
        rt2.execute_command(
            RuntimeCommand::UnlockSpendPin {
                pin: "135790".into()
            },
            "t-imp-unlock"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    let restored_words = rt2
        .security()
        .wallet_words_for_backup("t-imp-verify-words")
        .unwrap()
        .words()
        .to_vec();
    assert_eq!(restored_words, words_vec);

    // 5. SEC-S24R2-04: Shop-only vault on disk (with RAM wiped & zero Personal vault) also refuses import!
    let sandbox_shop = M22TestSandbox::new("import-sov-shop-disk");
    let rt_shop_disk = AppRuntime::new_with_entropy(false, Arc::new(VirtualClock::new(now)), Arc::new(SeededDeterministicRng::new(4199)));
    assert!(matches!(
        rt_shop_disk.execute_command(
            RuntimeCommand::ConfigureNativeStorage {
                storage_root_dir: sandbox_shop.root_str(),
                db_path: sandbox_shop.db_path_str(),
                master_storage_key_hex: RedactedMskHex::from("7c".repeat(32)),
            },
            "t-imp-shop-cfg"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    let shop_rng = SeededDeterministicRng::new(4200);
    let _ = rt_shop_disk
        .provision_shop_account(&shop_rng, "654321", "t-imp-shop-prov")
        .unwrap();
    assert!(matches!(
        rt_shop_disk.execute_command(RuntimeCommand::LockAndWipeSession, "t-imp-shop-wipe"),
        RuntimeCommandResponse::Ok { .. }
    ));
    let cmd_shop_disk_overwrite: RuntimeCommand = serde_json::from_value(serde_json::json!({
        "command": "import_sovereign_account",
        "spend_pin": "246810",
        "nostr_key": TEST_NSEC
    }))
    .unwrap();
    match rt_shop_disk.execute_command(cmd_shop_disk_overwrite, "t-imp-shop-disk-overwrite") {
        RuntimeCommandResponse::Err { error } => {
            assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
            assert_eq!(
                error.safe_detail.as_deref(),
                Some("existing vault already present on disk; refusing overwrite")
            );
        }
        other => panic!("expected Shop-on-disk overwrite refusal, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_international_kind0_isolated_cache_neg01_sec_b1_02_and_two_stage_sync() {
    let now = 1_700_990_000_i64;
    let clock = Arc::new(VirtualClock::new(now));
    let rng = Arc::new(SeededDeterministicRng::new(4202));
    let sandbox = M22TestSandbox::new("intl-kind0-2stage");

    let alice_global = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-alice").unwrap();
    let alice_pk = alice_global.nostr_pubkey_hex64().to_string();
    let bob_leaky = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-bob").unwrap();
    let bob_pk = bob_leaky.nostr_pubkey_hex64().to_string();
    let junk_bot = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-bot").unwrap();
    let junk_bot_pk = junk_bot.nostr_pubkey_hex64().to_string();

    // Stage 1 notes: Alice (Swahili), Bob (French), Junk bot (raw JSON object -> must be filtered & NOT queried in Stage 2!)
    let note_alice = alice_global
        .sign_nostr_event(
            now - 10,
            1,
            vec![],
            "Habari za asubuhi kutoka pwani! Sats kwa wote 🇰🇪".to_string(),
            "t-note-alice",
        )
        .unwrap();
    let note_bob = bob_leaky
        .sign_nostr_event(
            now - 5,
            1,
            vec![],
            "Bonjour depuis Marseille, café payé en sats !".to_string(),
            "t-note-bob",
        )
        .unwrap();
    let note_junk = junk_bot
        .sign_nostr_event(
            now - 3,
            1,
            vec![],
            r#"{"kind":1,"pubkey":"deadbeef","sig":"cafebabe"}"#.to_string(),
            "t-note-junk",
        )
        .unwrap();

    // Stage 2 kind:0 metadata:
    // - Alice: valid public https:// picture & banner with NEWER timestamp (now - 1) than Stage 1
    //   notes (now - 10, now - 5) to prove SEC-S24R2-08 (kind:0 NEVER advances sync_cursors past kind:1!)
    // - Bob: tries to inject private community Blossom/relay host & http:// / .onion (NEG-01 must strip!)
    let meta_alice = alice_global
        .sign_nostr_event(
            now - 1,
            0,
            vec![],
            serde_json::json!({
                "name": "alice_global",
                "display_name": "Alice Global",
                "about": "Building circular economies worldwide",
                "picture": "https://nostr.build/i/alice-avatar.jpg",
                "banner": "https://nostr.build/i/alice-banner.png",
                "lud16": "alice@getalby.com",
                "nip05": "alice@nostr.build",
                "website": "https://alice.nostr.build"
            })
            .to_string(),
            "t-meta-alice",
        )
        .unwrap();
    let meta_bob_leaky = bob_leaky
        .sign_nostr_event(
            now - 15,
            0,
            vec![],
            serde_json::json!({
                "name": "bob_leaky",
                "display_name": "Bob Leaky",
                "about": "Testing NEG-01 filters",
                "picture": "https://media.kilifi.circular.example/blossom/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "banner": "http://insecure.example/banner.jpg",
                "website": "https://kilifi.circular.example/private"
            })
            .to_string(),
            "t-meta-bob",
        )
        .unwrap();
    let meta_bot = junk_bot
        .sign_nostr_event(
            now - 15,
            0,
            vec![],
            serde_json::json!({
                "name": "bot_spam",
                "display_name": "Bot Spam",
                "picture": "https://nostr.build/i/bot.png"
            })
            .to_string(),
            "t-meta-bot",
        )
        .unwrap();

    let recorded_reqs = Arc::new(Mutex::new(Vec::new()));
    let (pub_addr, pub_srv) = spawn_two_stage_mock_public_relay(
        vec![note_alice.clone(), note_bob.clone(), note_junk.clone()],
        vec![meta_alice.clone(), meta_bob_leaky.clone(), meta_bot],
        Arc::clone(&recorded_reqs),
    )
    .await;

    let transport = Arc::new(LoopbackLiveTransport::new());
    transport.enable_two_stage_public_sync();
    transport.bind_public_ws_host("global.twostage.example", pub_addr);

    run_outside_tokio(|| {
        let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(transport.clone());
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: sandbox.root_str(),
                    db_path: sandbox.db_path_str(),
                    master_storage_key_hex: RedactedMskHex::from("8a".repeat(32)),
                },
                "t-cfg"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let own_pk = rt
            .provision_native_account(rng.as_ref(), "123456", "t-prov")
            .unwrap();
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::JoinCommunityWithInvite {
                    relay_url: "wss://kilifi.circular.example".to_string(),
                    invite_code: app_runtime::DEFAULT_KILIFI_INVITE_CODE.to_string(),
                },
                "t-join-kilifi"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));

        // Publish own LocalCommunity profile so we verify SEC-B1-02 (PublicInternational NEVER overwrites by_slot!)
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::PublishProfileMetadata {
                    slot: ProfileSlot::Personal,
                    display_name: "Local Steward".to_string(),
                    about: "Kilifi local bio".to_string(),
                    picture_url: None,
                    banner_url: None,
                    public_picture_url: None,
                    public_banner_url: None,
                    clear_picture: false,
                    clear_banner: false,
                    website: None,
                    neighborhood_label: Some("Kilifi Creek".to_string()),
                    linked_shop_pubkey: None,
                    linked_owner_pubkey: None,
                },
                "t-own-prof"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));

        rt.configure_public_relays(
            vec!["wss://global.twostage.example".to_string()],
            "t-cfg-pub",
        )
        .unwrap();

        let synced: SyncActiveCommunityResponseDto = match rt.execute_command(
            RuntimeCommand::SyncActiveCommunity {
                include_public_international: true,
                flush_outbox_first: false,
            },
            "t-sync-2stage",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected 2-stage public sync Ok, got {other:?}"),
        };
        // 2 kind:0 metadata events (Alice & Bob) + 2 readable kind:1 notes (Alice & Bob); junk note dropped!
        assert_eq!(synced.pulled_public_events, 4);

        // SEC-S24R2-08: Stage 2 kind:0 (now - 1) MUST NOT advance sync_cursors past Stage 1 kind:1 (now - 5)!
        assert_eq!(
            rt.query_sync_cursors()
                .get("wss://global.twostage.example")
                .copied(),
            Some(now - 5),
            "PublicInternational sync cursor must advance strictly from kind:1 notes, never kind:0 metadata"
        );

        // Verify exact 2-stage REQ wire protocol on same WebSocket!
        let reqs = recorded_reqs.lock().unwrap().clone();
        assert_eq!(reqs.len(), 2, "expected exact 2-stage REQ sequence");
        assert_eq!(reqs[0].0, "sub-m22-pub-notes");
        assert_eq!(reqs[0].1["kinds"], serde_json::json!([1]));
        assert_eq!(reqs[0].1["limit"], serde_json::json!(80));
        assert_eq!(reqs[1].0, "sub-m22-pub-meta");
        assert_eq!(reqs[1].1["kinds"], serde_json::json!([0]));
        let meta_authors: Vec<String> = reqs[1].1["authors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert!(meta_authors.contains(&alice_pk));
        assert!(meta_authors.contains(&bob_pk));
        assert!(
            !meta_authors.contains(&junk_bot_pk),
            "Stage 2 must only request metadata for readable kind:1 authors"
        );

        // Verify SEC-B1-02: LocalCommunity synced_profiles & own by_slot remain 100% untouched!
        let prof_state = rt.query_profile_state();
        assert_eq!(prof_state.personal_profile.display_name, "Local Steward");
        assert!(
            prof_state.synced_profiles.is_empty(),
            "PublicInternational kind:0 MUST NEVER write into LocalCommunity synced_by_pubkey"
        );

        // Verify enriched QueryTownsquareFeed JSON for PublicInternational resolves author_name/picture/banner!
        let feed_cmd: RuntimeCommand = serde_json::from_value(serde_json::json!({
            "command": "query_townsquare_feed",
            "scope": "public_international"
        }))
        .unwrap();
        let feed_dto: QueryTownsquareFeedResponseDto =
            match rt.execute_command(feed_cmd, "t-q-feed-intl") {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected QueryTownsquareFeed Ok, got {other:?}"),
            };
        assert_eq!(feed_dto.scope, RelayScope::PublicInternational);
        assert_eq!(feed_dto.events.len(), 2);

        let alice_entry = feed_dto
            .events
            .iter()
            .find(|e| e.event.id == note_alice.id)
            .expect("Alice note present");
        assert_eq!(alice_entry.author_name.as_deref(), Some("Alice Global"));
        assert_eq!(
            alice_entry.author_picture_url.as_deref(),
            Some("https://nostr.build/i/alice-avatar.jpg")
        );
        assert_eq!(
            alice_entry.author_banner_url.as_deref(),
            Some("https://nostr.build/i/alice-banner.png")
        );

        // NEG-01: Bob's private community Blossom picture & http:// banner MUST be stripped to None!
        let bob_entry = feed_dto
            .events
            .iter()
            .find(|e| e.event.id == note_bob.id)
            .expect("Bob note present");
        assert_eq!(bob_entry.author_name.as_deref(), Some("Bob Leaky"));
        assert!(
            bob_entry.author_picture_url.is_none(),
            "NEG-01: private community Blossom host MUST be blocked in International kind:0 picture"
        );
        assert!(
            bob_entry.author_banner_url.is_none(),
            "http:// banner MUST be blocked in International kind:0"
        );

        // Verify QueryProfileByPubkey resolves Alice with is_international = true, picture_url, banner_url!
        let q_alice_cmd: RuntimeCommand = serde_json::from_value(serde_json::json!({
            "command": "query_profile_by_pubkey",
            "pubkey": alice_pk
        }))
        .unwrap();
        let q_alice: QueryProfileByPubkeyResponseDto =
            match rt.execute_command(q_alice_cmd, "t-q-prof-alice") {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected QueryProfileByPubkey Ok, got {other:?}"),
            };
        assert!(q_alice.found);
        let ap = q_alice.profile.unwrap();
        assert!(ap.is_international);
        assert_eq!(ap.display_name, "Alice Global");
        assert_eq!(
            ap.picture_url.as_deref(),
            Some("https://nostr.build/i/alice-avatar.jpg")
        );
        assert_eq!(
            ap.banner_url.as_deref(),
            Some("https://nostr.build/i/alice-banner.png")
        );
        assert_eq!(ap.website.as_deref(), Some("https://alice.nostr.build"));

        // Verify Bob's private community website was ALSO stripped
        let q_bob_cmd: RuntimeCommand = serde_json::from_value(serde_json::json!({
            "command": "query_profile_by_pubkey",
            "pubkey": bob_pk
        }))
        .unwrap();
        let q_bob: QueryProfileByPubkeyResponseDto =
            match rt.execute_command(q_bob_cmd, "t-q-prof-bob") {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected QueryProfileByPubkey Ok, got {other:?}"),
            };
        let bp = q_bob.profile.unwrap();
        assert!(bp.is_international);
        assert!(bp.picture_url.is_none());
        assert!(bp.banner_url.is_none());
        assert!(bp.website.is_none());

        // Verify own LocalCommunity profile emits is_international = false
        let q_own_cmd: RuntimeCommand = serde_json::from_value(serde_json::json!({
            "command": "query_profile_by_pubkey",
            "pubkey": own_pk
        }))
        .unwrap();
        let q_own: QueryProfileByPubkeyResponseDto =
            match rt.execute_command(q_own_cmd, "t-q-prof-own") {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected QueryProfileByPubkey Ok, got {other:?}"),
            };
        let op = q_own.profile.unwrap();
        assert!(!op.is_international);
        assert_eq!(op.display_name, "Local Steward");

        // Verify LockAndWipeSession clears isolated international_profiles AND enforces SEC-S24R2-01 auth gate!
        assert!(matches!(
            rt.execute_command(RuntimeCommand::LockAndWipeSession, "t-wipe-intl"),
            RuntimeCommandResponse::Ok { .. }
        ));
        match rt.execute_command(
            RuntimeCommand::QueryProfileByPubkey {
                pubkey: alice_pk.clone(),
                scope: None,
            },
            "t-q-after-wipe",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
            }
            other => panic!("expected post-wipe QueryProfileByPubkey Err(KeystoreUnavailable), got {other:?}"),
        }
        match rt.execute_command(
            RuntimeCommand::QueryTownsquareFeed {
                scope: RelayScope::PublicInternational,
            },
            "t-q-feed-after-wipe",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
            }
            other => panic!("expected post-wipe QueryTownsquareFeed Err(KeystoreUnavailable), got {other:?}"),
        }
    });

    pub_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_international_clean_feed_filter_drops_junk_and_keeps_multilingual_notes() {
    let now = 1_700_995_000_i64;
    let clock = Arc::new(VirtualClock::new(now));
    let rng = Arc::new(SeededDeterministicRng::new(4303));
    let sandbox = M22TestSandbox::new("intl-clean-feed");

    let author = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-auth").unwrap();
    let junk_payloads = [
        r#"{"op":"mint","amount":100}"#,
        r#"["REQ","sub",{"kinds":[1]}]"#,
        r#"raw {"pubkey":"aaaa","created_at":1700000000,"sig":"bbbb"}"#,
        "U2FsdGVkX1+abcDEF123456==?iv=YWJjZGVmZ2hpamtsbW5vcA==",
        "cashuAeyJ0b2tlbiI6W3sicHJvb2ZzIjpbXX1dfQ==",
        "lnbc1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5",
        "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "nostr:nevent1qqsqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
    ];
    let human_payloads = [
        "Good morning Bitcoin circular economy builders!",
        "Habari za asubuhi Nairobi! Tunajenga uchumi wa mzunguko.",
        "Bonjour les amis ! Le café du matin est délicieux.",
        "السلام علیکم! بٹ کوائن کمیونٹی میں خوش آمدید",
        "https://nostr.build/i/community-market.jpg",
    ];

    let mut all_notes = Vec::new();
    for (idx, body) in junk_payloads.iter().enumerate() {
        all_notes.push(
            author
                .sign_nostr_event(
                    now - 100 + idx as i64,
                    1,
                    vec![],
                    (*body).to_string(),
                    &format!("t-junk-{idx}"),
                )
                .unwrap(),
        );
    }
    let mut expected_human_ids = Vec::new();
    for (idx, body) in human_payloads.iter().enumerate() {
        let ev = author
            .sign_nostr_event(
                now - 50 + idx as i64,
                1,
                vec![],
                (*body).to_string(),
                &format!("t-human-{idx}"),
            )
            .unwrap();
        expected_human_ids.push(ev.id.clone());
        all_notes.push(ev);
    }

    let (pub_addr, pub_srv) = spawn_mock_public_international_relay(all_notes).await;
    let transport = Arc::new(LoopbackLiveTransport::new());
    transport.bind_public_ws_host("global.cleanfeed.example", pub_addr);

    run_outside_tokio(|| {
        let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(transport.clone());
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: sandbox.root_str(),
                    db_path: sandbox.db_path_str(),
                    master_storage_key_hex: RedactedMskHex::from("8b".repeat(32)),
                },
                "t-cfg"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let _ = rt
            .provision_native_account(rng.as_ref(), "123456", "t-prov")
            .unwrap();
        rt.configure_public_relays(
            vec!["wss://global.cleanfeed.example".to_string()],
            "t-cfg-pub",
        )
        .unwrap();

        let synced: SyncActiveCommunityResponseDto = match rt.execute_command(
            RuntimeCommand::SyncActiveCommunity {
                include_public_international: true,
                flush_outbox_first: false,
            },
            "t-sync-clean",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected sync Ok, got {other:?}"),
        };
        assert_eq!(synced.pulled_public_events, human_payloads.len() as u32);

        let pub_feed = rt.query_townsquare_feed(RelayScope::PublicInternational);
        assert_eq!(pub_feed.len(), human_payloads.len());
        let actual_ids: Vec<String> = pub_feed.iter().map(|e| e.id.clone()).collect();
        assert_eq!(actual_ids, expected_human_ids);
    });

    pub_srv.abort();
}

// =========================================================================
// Opt-In Live Smoke Drill (Manual / Staging Only — Strictly Env-Injected, NEG-19 Neutral!)
// =========================================================================

#[cfg(feature = "live-network")]
#[ignore]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn opt_in_live_smoke_drill_env_driven() {
    let relay_url = std::env::var("PCA_LIVE_SMOKE_RELAY_URL")
        .expect("set PCA_LIVE_SMOKE_RELAY_URL to run opt-in live smoke drill");
    let expected_blossom = std::env::var("PCA_LIVE_SMOKE_BLOSSOM_URL")
        .expect("set PCA_LIVE_SMOKE_BLOSSOM_URL to run opt-in live smoke drill");
    let invite_code_opt = std::env::var("PCA_LIVE_SMOKE_INVITE_CODE")
        .ok()
        .filter(|s| !s.trim().is_empty());

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let clock = Arc::new(VirtualClock::new(now_unix));
    let rng = Arc::new(SeededDeterministicRng::new(99_001));
    let sandbox = M22TestSandbox::new("live-smoke");

    let rt = AppRuntime::new_with_entropy(false, clock, rng.clone());
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::ConfigureNativeStorage {
                storage_root_dir: sandbox.root_str(),
                db_path: sandbox.db_path_str(),
                master_storage_key_hex: RedactedMskHex::from("99".repeat(32)),
            },
            "t-smoke-cfg"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    let _ = rt
        .provision_native_account(rng.as_ref(), "123456", "t-smoke-prov")
        .unwrap();

    // 1. Live NIP-11 fetch & compliance check
    let preview: Nip11PreviewResponseDto = match rt.execute_command(
        RuntimeCommand::FetchCommunityNip11Preview {
            relay_url: relay_url.clone(),
        },
        "t-smoke-nip11",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("live NIP-11 preview failed: {other:?}"),
    };
    assert_eq!(preview.blossom_url, expected_blossom);

    // 2. Live Join + NIP-42 AUTH + tagged kind:1 publish + REQ backfill
    let join_res: JoinCommunityLiveResponseDto = match rt.execute_command(
        RuntimeCommand::JoinCommunityLive {
            relay_url,
            invite_code: invite_code_opt.map(RedactedInviteCode::from),
            expected_blossom_url: Some(expected_blossom),
        },
        "t-smoke-join",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("live join failed: {other:?}"),
    };
    assert!(join_res.admitted_live);

    let post_ev: NostrEventEnvelope = match rt.execute_command(
        RuntimeCommand::PublishTownsquarePost {
            scope: RelayScope::LocalCommunity,
            channel_h: "general".to_string(),
            content: "Automated M2.2 smoke round-trip check".to_string(),
            discount_percent: None,
            origin_scope: None,
            post_kind: None,
            author_slot: None,
            image_refs: Vec::new(),
            linked_listing_id: None,
            discount_expires_at_unix: None,
            event_title: None,
            event_start_unix: None,
            event_location_label: None,
            pin_announcement: false,
            reply_to_post_id: None,
            reply_to_author_pubkey: None,
        },
        "t-smoke-post",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("smoke post sign failed: {other:?}"),
    };
    assert!(matches!(
        rt.execute_command(
            RuntimeCommand::SyncActiveCommunity {
                include_public_international: false,
                flush_outbox_first: true,
            },
            "t-smoke-sync"
        ),
        RuntimeCommandResponse::Ok { .. }
    ));
    assert!(rt
        .query_townsquare_feed(RelayScope::LocalCommunity)
        .iter()
        .any(|e| e.id == post_ev.id));

    // 3. EXIF-stripped JPEG PUT /blossom/upload + GET verification (CLEAN vs strict QUARANTINED)
    let staged = sandbox.write_staging_file("smoke_exif.jpg", &minimal_jpeg_with_gps_exif());
    let up: UploadBlossomImageResponseDto = match rt.execute_command(
        RuntimeCommand::UploadBlossomImageFile {
            staged_file_path: staged.to_string_lossy().to_string(),
            mime: "image/jpeg".to_string(),
            storage_class: Some(MediaClass::ClassB1),
        },
        "t-smoke-blossom-put",
    ) {
        RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
        other => panic!("live Blossom upload failed: {other:?}"),
    };
    if up.scan_status == "CLEAN" {
        let fetched: FetchBlossomImageResponseDto = match rt.execute_command(
            RuntimeCommand::FetchBlossomImageFile {
                sha256: up.sha256.clone(),
                storage_class: MediaClass::ClassB1,
                blossom_url: None,
            },
            "t-smoke-blossom-get",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("live Blossom GET failed: {other:?}"),
        };
        assert_eq!(fetched.sha256, up.sha256);
    } else {
        assert_eq!(up.scan_status, "QUARANTINED");
        match rt.execute_command(
            RuntimeCommand::FetchBlossomImageFile {
                sha256: up.sha256,
                storage_class: MediaClass::ClassB1,
                blossom_url: None,
            },
            "t-smoke-blossom-quar",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::ModerationScanQuarantined);
            }
            other => panic!("expected 403 MODERATION_SCAN_QUARANTINED, got {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c1_and_c5_cold_restart_hydrates_historical_events_with_since_none_and_includes_all_community_kinds() {
    // C5: Verify canonical community sync kinds list contains all 16 required kinds (including kind:3 follows)!
    assert_eq!(
        COMMUNITY_SYNC_KINDS,
        &[0, 1, 3, 5, 6, 7, 9, 1059, 9735, 30004, 30023, 30078, 30402, 31922, 31923, 31925]
    );

    let clock = Arc::new(VirtualClock::new(1_701_200_000));
    let rng = Arc::new(SeededDeterministicRng::new(22_901));
    let sandbox = M22TestSandbox::new("c1-cold-restart-cursor");
    let msk = "e5".repeat(32);

    let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-c1-own").unwrap();
    let comm_wss = "wss://relay.c1hub.org";
    let cfg = build_test_relay_cfg(
        "kijiji-c1",
        comm_wss,
        "https://media.c1hub.org",
        owner.nostr_pubkey_hex64(),
        "C1 Cold Restart Hub",
    );
    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let relay_state = RelayAppState::try_new(pool, cfg, clock.clone(), rng.clone(), "t-c1-boot")
        .await
        .unwrap();

    // Provision member vault first so we know member_pk to admit on relay-server
    let member_pk = run_outside_tokio(|| {
        let rt0 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone());
        assert!(matches!(
            rt0.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: sandbox.root_str(),
                    db_path: sandbox.db_path_str(),
                    master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                },
                "t-c1-cfg0",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let pk = rt0
            .provision_native_account(rng.as_ref(), "246810", "t-c1-prov")
            .unwrap();
        rt0.wal_checkpoint_full_if_configured("t-c1-ckpt0").unwrap();
        pk
    });
    relay_state
        .upsert_member(&member_pk, &[CommunityRole::Neighbor], &[], false, "t-c1-adm")
        .await
        .unwrap();

    let app = build_router(relay_state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = listener.local_addr().unwrap();
    let relay_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let pub_author = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-c1-pubauth").unwrap();
    let pub_note = pub_author
        .sign_nostr_event(
            clock.now_unix() - 30,
            1,
            vec![],
            "Historical international Bitcoin note".to_string(),
            "t-c1-pubnote",
        )
        .unwrap();
    let (pub_addr, pub_srv) = spawn_mock_public_international_relay(vec![pub_note.clone()]).await;
    let public_relay_url = "wss://global.c1.example";

    let transport = Arc::new(LoopbackLiveTransport::new());
    transport.bind_http_host("relay.c1hub.org", relay_addr);
    transport.bind_ws_host("relay.c1hub.org", relay_addr);
    transport.bind_public_ws_host("global.c1.example", pub_addr);

    // Session 1: Join community, publish local post, Sync #1 (`since: None`), Sync #2 (`since: Some(cursor)`)
    let comm_post_id: String = run_outside_tokio(|| {
        let rt1 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(transport.clone());
        assert!(matches!(
            rt1.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: sandbox.root_str(),
                    db_path: sandbox.db_path_str(),
                    master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                },
                "t-c1-cfg1",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        rt1.configure_public_relays(vec![public_relay_url.to_string()], "t-c1-pubrel")
            .unwrap();
        assert!(matches!(
            rt1.execute_command(
                RuntimeCommand::JoinCommunityLive {
                    relay_url: comm_wss.to_string(),
                    invite_code: None,
                    expected_blossom_url: None,
                },
                "t-c1-join1",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let post_ev: NostrEventEnvelope = match rt1.execute_command(
            serde_json::from_value(serde_json::json!({
                "command": "publish_townsquare_post",
                "scope": "local_community",
                "channel_h": "general",
                "content": "Historical private community post"
            }))
            .unwrap(),
            "t-c1-post",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected post Ok, got {other:?}"),
        };
        let _ = transport.take_observed_comm_since();
        let _ = transport.take_observed_pub_since();

        // Sync #1 in Session 1 (flush outbox + pull) -> passes `since == None` for both relays!
        assert!(matches!(
            rt1.execute_command(
                RuntimeCommand::SyncActiveCommunity {
                    include_public_international: true,
                    flush_outbox_first: true,
                },
                "t-c1-sync1",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let comm_s1 = transport.take_observed_comm_since();
        let pub_s1 = transport.take_observed_pub_since();
        assert_eq!(comm_s1, vec![(comm_wss.to_string(), None)]);
        assert_eq!(pub_s1, vec![(public_relay_url.to_string(), None)]);
        assert!(rt1.query_sync_cursors().contains_key(comm_wss));
        assert!(rt1.query_sync_cursors().contains_key(public_relay_url));

        // Sync #2 in SAME session -> MUST pass incremental `since == Some(cursor)` for both relays!
        assert!(matches!(
            rt1.execute_command(
                RuntimeCommand::SyncActiveCommunity {
                    include_public_international: true,
                    flush_outbox_first: false,
                },
                "t-c1-sync2",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let comm_s2 = transport.take_observed_comm_since();
        let pub_s2 = transport.take_observed_pub_since();
        assert_eq!(
            comm_s2,
            vec![(
                comm_wss.to_string(),
                rt1.query_sync_cursors().get(comm_wss).copied()
            )]
        );
        assert!(comm_s2[0].1.is_some());
        assert_eq!(
            pub_s2,
            vec![(
                public_relay_url.to_string(),
                rt1.query_sync_cursors().get(public_relay_url).copied()
            )]
        );
        assert!(pub_s2[0].1.is_some());

        rt1.wal_checkpoint_full_if_configured("t-c1-ckpt1").unwrap();
        post_ev.id
    });

    // Session 2 (Cold Restart!): advance clock past persisted cursor so a naive `since = cursor`
    // would miss historical events! First sync after reboot MUST pass `since == None` and repopulate
    // volatile RAM feeds, then Sync #2 MUST resume incremental `since == Some(cursor)`!
    clock.advance_seconds(120);
    run_outside_tokio(|| {
        let rt2 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(transport.clone());
        assert!(matches!(
            rt2.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: sandbox.root_str(),
                    db_path: sandbox.db_path_str(),
                    master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                },
                "t-c1-cfg2",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        // Persisted cursors, joined community, AND offline synced_local_events_v1 survived cold restart,
        // while PublicInternational starts empty and `hydrated_relays_this_session` stays fresh so
        // the first online sync STILL passes `since == None`!
        assert_eq!(rt2.query_profile_state().active_community.relay_url, comm_wss);
        assert!(rt2.query_sync_cursors().contains_key(comm_wss));
        assert!(rt2.query_sync_cursors().contains_key(public_relay_url));
        assert!(
            rt2.query_townsquare_feed(RelayScope::LocalCommunity)
                .iter()
                .any(|e| e.id == comm_post_id),
            "offline encrypted synced_local_events_v1 MUST immediately hydrate LocalCommunity feed on cold restart!"
        );
        assert!(rt2.query_townsquare_feed(RelayScope::PublicInternational).is_empty());

        let _ = transport.take_observed_comm_since();
        let _ = transport.take_observed_pub_since();

        // First sync after reboot -> `since == None`, repopulates BOTH LocalCommunity & PublicInternational feeds!
        assert!(matches!(
            rt2.execute_command(
                RuntimeCommand::SyncActiveCommunity {
                    include_public_international: true,
                    flush_outbox_first: false,
                },
                "t-c1-restart-sync1",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let comm_r1 = transport.take_observed_comm_since();
        let pub_r1 = transport.take_observed_pub_since();
        assert_eq!(comm_r1, vec![(comm_wss.to_string(), None)]);
        assert_eq!(pub_r1, vec![(public_relay_url.to_string(), None)]);
        assert!(
            rt2.query_townsquare_feed(RelayScope::LocalCommunity)
                .iter()
                .any(|e| e.id == comm_post_id),
            "C1 regression: historical community post MUST hydrate on first sync after cold restart!"
        );
        assert!(
            rt2.query_townsquare_feed(RelayScope::PublicInternational)
                .iter()
                .any(|e| e.id == pub_note.id),
            "C1 regression: historical public note MUST hydrate on first sync after cold restart!"
        );

        // Second sync in same post-restart session -> uses incremental `since == Some(cursor)`!
        assert!(matches!(
            rt2.execute_command(
                RuntimeCommand::SyncActiveCommunity {
                    include_public_international: true,
                    flush_outbox_first: false,
                },
                "t-c1-restart-sync2",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let comm_r2 = transport.take_observed_comm_since();
        let pub_r2 = transport.take_observed_pub_since();
        assert!(comm_r2[0].1.is_some());
        assert!(pub_r2[0].1.is_some());
    });

    relay_srv.abort();
    pub_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sprint_b2_nip59_past_jitter_incremental_sync_delivers_dm_across_relay_server() {
    let clock = Arc::new(VirtualClock::new(1_701_500_000));
    let rng_alice = Arc::new(SeededDeterministicRng::new(22_951));
    let rng_bob = Arc::new(SeededDeterministicRng::new(22_952));
    let rng_relay = Arc::new(SeededDeterministicRng::new(22_953));

    let owner = SeparatedKeyVault::generate_new(rng_relay.as_ref(), "111111", "t-gw-own").unwrap();
    let comm_wss = "wss://relay.gwhub.org";
    let cfg = build_test_relay_cfg(
        "kijiji-gw",
        comm_wss,
        "https://media.gwhub.org",
        owner.nostr_pubkey_hex64(),
        "NIP-59 Past-Jitter Hub",
    );
    let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
    let relay_state = RelayAppState::try_new(pool, cfg, clock.clone(), rng_relay.clone(), "t-gw-boot")
        .await
        .unwrap();

    let app = build_router(relay_state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = listener.local_addr().unwrap();
    let relay_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let transport = Arc::new(LoopbackLiveTransport::new());
    transport.bind_http_host("relay.gwhub.org", relay_addr);
    transport.bind_ws_host("relay.gwhub.org", relay_addr);

    let (alice, alice_pk, bob, bob_pk) = run_outside_tokio({
        let clock = clock.clone();
        let rng_alice = rng_alice.clone();
        let rng_bob = rng_bob.clone();
        let transport = transport.clone();
        move || {
            let alice = AppRuntime::new_with_entropy(false, clock.clone(), rng_alice.clone())
                .with_network_transport(transport.clone());
            let alice_pk = alice
                .provision_native_account(rng_alice.as_ref(), "123456", "t-gw-a")
                .unwrap();
            let bob = AppRuntime::new_with_entropy(false, clock, rng_bob.clone())
                .with_network_transport(transport);
            let bob_pk = bob
                .provision_native_account(rng_bob.as_ref(), "654321", "t-gw-b")
                .unwrap();
            (alice, alice_pk, bob, bob_pk)
        }
    });

    relay_state
        .upsert_member(&alice_pk, &[CommunityRole::Neighbor], &[], false, "t-gw-adm-a")
        .await
        .unwrap();
    relay_state
        .upsert_member(&bob_pk, &[CommunityRole::Neighbor], &[], false, "t-gw-adm-b")
        .await
        .unwrap();

    run_outside_tokio(move || {
        for (rt, tag) in [(&alice, "a"), (&bob, "b")] {
            assert!(matches!(
                rt.execute_command(
                    RuntimeCommand::JoinCommunityLive {
                        relay_url: comm_wss.to_string(),
                        invite_code: None,
                        expected_blossom_url: None,
                    },
                    &format!("t-gw-join-{tag}")
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
        }

        // Alice publishes one baseline Townsquare note so Bob's first sync advances `sync_cursors_v1` to `now`!
        assert!(matches!(
            alice.execute_command(
                serde_json::from_value(serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "local_community",
                    "channel_h": "general",
                    "content": "Baseline community post before DM"
                }))
                .unwrap(),
                "t-gw-alice-note"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(matches!(
            alice.execute_command(
                RuntimeCommand::SyncActiveCommunity {
                    include_public_international: false,
                    flush_outbox_first: true,
                },
                "t-gw-alice-note-flush"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));

        // Bob runs an initial sync so his `sync_cursors_v1` advances to `now` (and `hydrated_relays_this_session` is marked)!
        assert!(matches!(
            bob.execute_command(
                RuntimeCommand::SyncActiveCommunity {
                    include_public_international: false,
                    flush_outbox_first: false,
                },
                "t-gw-bob-s1"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(bob.query_sync_cursors().get(comm_wss).copied().is_some());
        let _ = transport.take_observed_comm_since();

        // Alice sends a real NIP-44 v2 / NIP-59 DM to Bob (outer kind:1059 `created_at` is randomized up to 48h in the past!)
        assert!(matches!(
            alice.execute_command(
                RuntimeCommand::SendPrivateDm {
                    recipient_pubkey: bob_pk.clone(),
                    content: "Meet at Kilifi pier at 5pm!".to_string(),
                    protocol: "nip17".to_string(),
                },
                "t-gw-dm"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        // Flush Alice's outbox (2 wraps: Bob + self-copy) to real `relay-server`!
        assert!(matches!(
            alice.execute_command(
                RuntimeCommand::SyncActiveCommunity {
                    include_public_international: false,
                    flush_outbox_first: true,
                },
                "t-gw-alice-flush"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let _ = transport.take_observed_comm_since();

        // Bob runs an INCREMENTAL sync (`since == Some(cursor)`): the dedicated NIP-59 lookback filter
        // (`since - 173_400`, `#p: [bob_pk]`) MUST pull Alice's past-jittered kind:1059 wrap and decrypt it!
        assert!(matches!(
            bob.execute_command(
                RuntimeCommand::SyncActiveCommunity {
                    include_public_international: false,
                    flush_outbox_first: false,
                },
                "t-gw-bob-s2"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let bob_since = transport.take_observed_comm_since();
        assert_eq!(bob_since.len(), 1);
        assert!(
            bob_since[0].1.is_some(),
            "Bob's second sync MUST be incremental (since == Some(cursor))"
        );

        let bob_dms = bob.query_private_dms();
        assert_eq!(bob_dms.len(), 1);
        assert_eq!(bob_dms[0].sender_pubkey, alice_pk);
        assert_eq!(bob_dms[0].peer_pubkey, alice_pk);
        assert!(!bob_dms[0].is_outgoing);
        assert_eq!(bob_dms[0].content, "Meet at Kilifi pier at 5pm!");
    });

    relay_srv.abort();
}
