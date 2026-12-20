//! Tier-2 Deterministic Offline Test Doubles (`crates/test-doubles`, Pillar R3.2).
//!
//! Zero real network I/O, zero wall-clock sleeps, reproducible seeded entropy, and spy assertions
//! powering `NEG-01`–`NEG-14` in `cargo test --workspace --offline`.
//! Remediates `QA-S0-03` & `SEC-P4S0-01`: Blossom `fetch_blob` checks stored class (not caller arg),
//! binary-safe `assert_zero_secret_bytes`, virtual-hour rate-bucket resets, multi-scope channel ACLs,
//! and underflow-safe wallet reconciliation.

use adapter_push_allowlist::{
    serialize_blind_wake, validate_resolved_dial_ips, validate_unifiedpush_url,
};
use core_ports::{
    AiAssistantPort, AiAssistantRequest, AiAssistantResponse, BlindWakeFrame, BlobDescriptor,
    ClockPort, EntropyPort, LnurlHttpClientPort, LnurlHttpResponse, LocalPersistencePort,
    MediaBlobPort, MediaScanVerdict, ModerationSafetyPort, PaymentReceipt, PrinterFaultKind,
    PushNotificationPort, ReceiptPrinterPort, TileUpstreamPort, WalletPaymentPort,
};
use core_protocol_engine::{
    channel_acl::{
        can_read_channel, can_read_event, check_channel_read, check_event_channel_writes,
        check_news_and_calendar_write, extract_event_channel_scopes, filter_events_for_caller,
        ChannelAclPolicy,
    },
    commerce::{require_wallet_backup_active, validate_lnurl_endpoint_https},
    directory_and_gps::enforce_zero_gps_on_event,
    moderation_and_blossom::{
        assert_reporter_blind_wire_json, compute_blind_report_bucket,
        is_class_b2_hard_ttl_expired, sha256_hex, validate_ai_assistant_egress,
        validate_media_bytes_and_mime, verify_delete_capability_token,
    },
    nip57::encode_deterministic_bolt11_for_nip57,
    scope_firewall::validate_outbound_scope,
    ssrf::{validate_lnurl_https_url, validate_resolved_dial_ips_with_code},
};
use core_redaction::scrub_text_value;
use core_types::{
    CommunityRole, DomainError, ErrorCode, MediaClass, NostrEventEnvelope, PaymentStatus,
    RelayScope, ReportCategory, WalletBackupState, PAYMENT_DUPLICATE_WINDOW_SECONDS,
    PUSH_BURST_COALESCE_SECONDS, PUSH_RATE_LIMIT_MAX_PER_HOUR, PUSH_TOKEN_TTL_SECONDS,
    REPORT_MAX_PER_HOUR, SECONDS_PER_DAY,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// 1. Deterministic `VirtualClock` implementing `ClockPort` (zero real sleeps).
pub struct VirtualClock {
    now: AtomicI64,
}

impl VirtualClock {
    #[must_use]
    pub const fn new(initial_unix: i64) -> Self {
        Self {
            now: AtomicI64::new(initial_unix),
        }
    }

    pub fn set_now_unix(&self, unix: i64) {
        self.now.store(unix, Ordering::SeqCst);
    }

    pub fn advance_seconds(&self, delta: i64) -> i64 {
        self.now.fetch_add(delta, Ordering::SeqCst) + delta
    }
}

impl ClockPort for VirtualClock {
    fn now_unix(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }
}

/// 2. Reproducible `SeededDeterministicRng` (SplitMix64) implementing `EntropyPort`.
pub struct SeededDeterministicRng {
    state: AtomicU64,
}

impl SeededDeterministicRng {
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self {
            state: AtomicU64::new(seed),
        }
    }

    fn next_u64(&self) -> u64 {
        let prev = self
            .state
            .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::SeqCst);
        let mut z = prev.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl EntropyPort for SeededDeterministicRng {
    fn fill_bytes(&self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }
}

/// 3. `InMemoryLocalPersistence` with simulated app kill/restart (`reload_from_snapshot`)
///    and binary-safe Forbidden-Storage Secret Spy (`assert_zero_secret_bytes`).
#[derive(Default)]
pub struct InMemoryLocalPersistence {
    store: Mutex<BTreeMap<(String, String), Vec<u8>>>,
}

impl InMemoryLocalPersistence {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Simulates a hard OS kill and cold restart by deep-cloning persisted bytes into a fresh instance.
    #[must_use]
    pub fn reload_from_snapshot(&self) -> Self {
        let cloned = self
            .store
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        Self {
            store: Mutex::new(cloned),
        }
    }

    /// Proves `0 bytes` of `nsec`, `BIP-39` seeds, or `NIP-47` NWC secrets ever touched non-keystore storage
    /// (scans lossy UTF-8 so non-UTF-8 binary blobs containing embedded ASCII secrets cannot hide — `QA-S0-03`).
    pub fn assert_zero_secret_bytes(&self, trace_id: &str) -> Result<(), DomainError> {
        let guard = self.store.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "test-doubles::persistence",
                trace_id,
            )
        })?;
        for ((ns, key), bytes) in guard.iter() {
            let lossy = String::from_utf8_lossy(bytes);
            if scrub_text_value(&lossy).had_leak() {
                return Err(DomainError::new(
                    ErrorCode::TelemetryRedactionBreach,
                    "test-doubles::persistence",
                    trace_id,
                )
                .with_detail(format!(
                    "secret byte pattern persisted outside hardware keystore in {ns}/{key}"
                )));
            }
        }
        Ok(())
    }
}

impl LocalPersistencePort for InMemoryLocalPersistence {
    fn put(&self, namespace: &str, key: &str, value: Vec<u8>) -> Result<(), DomainError> {
        if let Ok(mut g) = self.store.lock() {
            g.insert((namespace.to_string(), key.to_string()), value);
        }
        Ok(())
    }

    fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>, DomainError> {
        Ok(self
            .store
            .lock()
            .ok()
            .and_then(|g| g.get(&(namespace.to_string(), key.to_string())).cloned()))
    }

    fn delete(&self, namespace: &str, key: &str) -> Result<(), DomainError> {
        if let Ok(mut g) = self.store.lock() {
            g.remove(&(namespace.to_string(), key.to_string()));
        }
        Ok(())
    }

    fn list_keys(&self, namespace: &str) -> Result<Vec<String>, DomainError> {
        Ok(self
            .store
            .lock()
            .ok()
            .map(|g| {
                g.keys()
                    .filter(|(ns, _)| ns == namespace)
                    .map(|(_, k)| k.clone())
                    .collect()
            })
            .unwrap_or_default())
    }

    fn wipe_namespace(&self, namespace: &str) -> Result<(), DomainError> {
        if let Ok(mut g) = self.store.lock() {
            g.retain(|(ns, _), _| ns != namespace);
        }
        Ok(())
    }
}

/// Active WebSocket subscription frame emitted by `InMemoryFakeRelay` (proves synchronous `CLOSED`-before-`EVENT`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayServerFrame {
    Event {
        sub_id: String,
        event_id: String,
    },
    Closed {
        sub_id: String,
        reason: String,
    },
}

#[derive(Debug, Clone)]
struct ActiveSubscription {
    sub_id: String,
    caller_pubkey: String,
    channel_scope: Option<String>,
    closed: bool,
}

/// 4. `InMemoryFakeRelay` — Multi-Pool Spy + Multi-Scope `NIP-29` `h`+`d` ACL + Synchronous `CLOSED` Revocation.
pub struct InMemoryFakeRelay {
    pub community_wss_url: String,
    community_events: Mutex<Vec<NostrEventEnvelope>>,
    public_egress_spy: Mutex<Vec<NostrEventEnvelope>>,
    member_roles: Mutex<BTreeMap<String, Vec<CommunityRole>>>,
    member_policies: Mutex<BTreeMap<String, ChannelAclPolicy>>,
    subscriptions: Mutex<Vec<ActiveSubscription>>,
    emitted_frames: Mutex<BTreeMap<String, Vec<RelayServerFrame>>>,
    tombstoned_event_ids: Mutex<BTreeSet<String>>,
    migrating_read_only: Mutex<bool>,
}

impl InMemoryFakeRelay {
    #[must_use]
    pub fn new(community_wss_url: impl Into<String>) -> Self {
        Self {
            community_wss_url: community_wss_url.into(),
            community_events: Mutex::new(Vec::new()),
            public_egress_spy: Mutex::new(Vec::new()),
            member_roles: Mutex::new(BTreeMap::new()),
            member_policies: Mutex::new(BTreeMap::new()),
            subscriptions: Mutex::new(Vec::new()),
            emitted_frames: Mutex::new(BTreeMap::new()),
            tombstoned_event_ids: Mutex::new(BTreeSet::new()),
            migrating_read_only: Mutex::new(false),
        }
    }

    pub fn set_member_roles(
        &self,
        pubkey: &str,
        roles: Vec<CommunityRole>,
        policy: ChannelAclPolicy,
    ) {
        if let Ok(mut g) = self.member_roles.lock() {
            g.insert(pubkey.to_string(), roles);
        }
        if let Ok(mut g) = self.member_policies.lock() {
            g.insert(pubkey.to_string(), policy);
        }
    }

    pub fn set_migrating_read_only(&self, migrating: bool) {
        if let Ok(mut g) = self.migrating_read_only.lock() {
            *g = migrating;
        }
    }

    /// Adds a purged event to the Immutable Backup Tombstone Ledger (`NEG-11`).
    pub fn purge_and_tombstone_event(&self, event_id: &str) {
        if let Ok(mut t) = self.tombstoned_event_ids.lock() {
            t.insert(event_id.to_string());
        }
        if let Ok(mut evs) = self.community_events.lock() {
            evs.retain(|e| e.id != event_id);
        }
    }

    /// Replays a historical backup while honoring the Immutable Backup Tombstone Ledger (`0` resurrections).
    pub fn restore_backup_events(&self, historical_events: Vec<NostrEventEnvelope>) {
        let tombstones = self
            .tombstoned_event_ids
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        if let Ok(mut evs) = self.community_events.lock() {
            for ev in historical_events {
                if !tombstones.contains(&ev.id) && !evs.iter().any(|existing| existing.id == ev.id) {
                    evs.push(ev);
                }
            }
        }
    }

    /// Opens a live WebSocket subscription (`REQ`) for `caller_pubkey`.
    pub fn subscribe(
        &self,
        caller_pubkey: &str,
        sub_id: &str,
        channel_scope: Option<&str>,
        trace_id: &str,
    ) -> Result<Vec<NostrEventEnvelope>, DomainError> {
        let roles = self.roles_for(caller_pubkey);
        let policy = self.policy_for(caller_pubkey);
        if roles.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "test-doubles::relay",
                trace_id,
            ));
        }

        if let Some(ch) = channel_scope {
            check_channel_read(ch, &roles, &policy, trace_id)?;
        }

        if let Ok(mut subs) = self.subscriptions.lock() {
            subs.push(ActiveSubscription {
                sub_id: sub_id.to_string(),
                caller_pubkey: caller_pubkey.to_string(),
                channel_scope: channel_scope.map(ToString::to_string),
                closed: false,
            });
        }

        let stored = self
            .community_events
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let filtered = filter_events_for_caller(&stored, &roles, &policy);
        Ok(match channel_scope {
            Some(ch) => {
                let target = ch.trim_start_matches('#');
                filtered
                    .into_iter()
                    .filter(|ev| extract_event_channel_scopes(ev).contains(&target))
                    .collect()
            }
            None => filtered,
        })
    }

    /// Synchronously revokes `target_pubkey`'s roles and immediately enqueues `CLOSED`
    /// strictly BEFORE any subsequent `EVENT` can be delivered (`SEC-EXP-01`, `NEG-13`, `0` sleeps).
    pub fn revoke_member_roles_live(
        &self,
        target_pubkey: &str,
        new_roles: Vec<CommunityRole>,
        new_policy: ChannelAclPolicy,
    ) {
        self.set_member_roles(target_pubkey, new_roles.clone(), new_policy.clone());
        if let Ok(mut subs) = self.subscriptions.lock() {
            if let Ok(mut frames) = self.emitted_frames.lock() {
                for sub in subs.iter_mut() {
                    if sub.caller_pubkey == target_pubkey && !sub.closed {
                        let still_allowed = match &sub.channel_scope {
                            Some(ch) => can_read_channel(ch, &new_roles, &new_policy),
                            None => !new_roles.is_empty(),
                        };
                        if !still_allowed {
                            sub.closed = true;
                            frames
                                .entry(target_pubkey.to_string())
                                .or_default()
                                .push(RelayServerFrame::Closed {
                                    sub_id: sub.sub_id.clone(),
                                    reason: format!(
                                        "restricted: {}",
                                        ErrorCode::RelayChannelAclDenied
                                    ),
                                });
                        }
                    }
                }
            }
        }
    }

    /// Publishes an event enforcing Scope Firewall, Zero-GPS, multi-scope `NIP-29` `h`+`d` ACL, and `NIP-23`/`52` gates.
    pub fn publish(
        &self,
        origin_scope: RelayScope,
        target_pool: RelayScope,
        event: NostrEventEnvelope,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let priv_relays = [self.community_wss_url.as_str()];
        validate_outbound_scope(&event, origin_scope, target_pool, &priv_relays, trace_id)?;
        enforce_zero_gps_on_event(&event, trace_id)?;

        if target_pool == RelayScope::PublicInternational {
            if let Ok(mut spy) = self.public_egress_spy.lock() {
                spy.push(event);
            }
            return Ok(());
        }

        if self.migrating_read_only.lock().is_ok_and(|g| *g) {
            return Err(DomainError::new(
                ErrorCode::RelayMigrating,
                "test-doubles::relay",
                trace_id,
            ));
        }

        let roles = self.roles_for(&event.pubkey);
        let policy = self.policy_for(&event.pubkey);
        if roles.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "test-doubles::relay",
                trace_id,
            ));
        }

        check_news_and_calendar_write(&event, &roles, trace_id)?;
        check_event_channel_writes(&event, &roles, &policy, trace_id)?;

        if let Ok(mut evs) = self.community_events.lock() {
            evs.push(event.clone());
        }

        // Fan out live EVENT frames ONLY to non-closed authorized active subscriptions
        if let Ok(subs) = self.subscriptions.lock() {
            if let Ok(mut frames) = self.emitted_frames.lock() {
                let ev_scopes = extract_event_channel_scopes(&event);
                for sub in subs.iter() {
                    if sub.closed {
                        continue;
                    }
                    let sub_matches = match &sub.channel_scope {
                        Some(s) => ev_scopes.contains(&s.trim_start_matches('#')),
                        None => true,
                    };
                    if !sub_matches {
                        continue;
                    }
                    let caller_roles = self.roles_for(&sub.caller_pubkey);
                    let caller_policy = self.policy_for(&sub.caller_pubkey);
                    if can_read_event(&event, &caller_roles, &caller_policy) {
                        frames
                            .entry(sub.caller_pubkey.clone())
                            .or_default()
                            .push(RelayServerFrame::Event {
                                sub_id: sub.sub_id.clone(),
                                event_id: event.id.clone(),
                            });
                    }
                }
            }
        }

        Ok(())
    }

    #[must_use]
    pub fn public_egress_frames(&self) -> Vec<NostrEventEnvelope> {
        self.public_egress_spy
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn frames_for_subscriber(&self, pubkey: &str) -> Vec<RelayServerFrame> {
        self.emitted_frames
            .lock()
            .ok()
            .and_then(|g| g.get(pubkey).cloned())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn stored_community_events(&self) -> Vec<NostrEventEnvelope> {
        self.community_events
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn roles_for(&self, pubkey: &str) -> Vec<CommunityRole> {
        self.member_roles
            .lock()
            .ok()
            .and_then(|g| g.get(pubkey).cloned())
            .unwrap_or_default()
    }

    fn policy_for(&self, pubkey: &str) -> ChannelAclPolicy {
        self.member_policies
            .lock()
            .ok()
            .and_then(|g| g.get(pubkey).cloned())
            .unwrap_or_default()
    }
}

/// 5. `DeterministicMockWalletRail` (`INT-04`, `NEG-03`, `NEG-07`, `NEG-09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletFaultMode {
    NormalSettle,
    MidFlightDropThenSettle,
    MidFlightDropThenFail,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct PendingTxRecord {
    idempotency_key: String,
    target: String,
    amount_sats: u64,
    status: PaymentStatus,
    created_at_unix: i64,
    settle_on_reconcile: bool,
}

pub struct DeterministicMockWalletRail<'a> {
    backup_state: Mutex<WalletBackupState>,
    balance_sats: AtomicU64,
    fault_mode: Mutex<WalletFaultMode>,
    persistence: &'a InMemoryLocalPersistence,
}

impl<'a> DeterministicMockWalletRail<'a> {
    #[must_use]
    pub fn new(
        initial_backup_state: WalletBackupState,
        initial_balance_sats: u64,
        persistence: &'a InMemoryLocalPersistence,
    ) -> Self {
        Self {
            backup_state: Mutex::new(initial_backup_state),
            balance_sats: AtomicU64::new(initial_balance_sats),
            fault_mode: Mutex::new(WalletFaultMode::NormalSettle),
            persistence,
        }
    }

    pub fn set_backup_state(&self, state: WalletBackupState) {
        if let Ok(mut g) = self.backup_state.lock() {
            *g = state;
        }
    }

    pub fn set_fault_mode(&self, mode: WalletFaultMode) {
        if let Ok(mut g) = self.fault_mode.lock() {
            *g = mode;
        }
    }

    #[must_use]
    pub fn balance_sats(&self) -> u64 {
        self.balance_sats.load(Ordering::SeqCst)
    }

    fn current_backup_state(&self) -> WalletBackupState {
        self.backup_state
            .lock()
            .map(|g| *g)
            .unwrap_or(WalletBackupState::LockedUnbacked)
    }
}

impl WalletPaymentPort for DeterministicMockWalletRail<'_> {
    fn create_receive_invoice(
        &self,
        amount_sats: u64,
        _now_unix: i64,
    ) -> Result<String, DomainError> {
        require_wallet_backup_active(self.current_backup_state(), "wallet-recv")?;
        Ok(format!("lnbc{amount_sats}0n1pmockinvoice"))
    }

    fn execute_payment(
        &self,
        idempotency_key: &str,
        target: &str,
        amount_sats: u64,
        _spend_auth_token: Option<&str>,
        now_unix: i64,
    ) -> Result<PaymentReceipt, DomainError> {
        require_wallet_backup_active(self.current_backup_state(), idempotency_key)?;

        if target.starts_with("http://") || target.starts_with("https://") {
            validate_lnurl_endpoint_https(target, idempotency_key)?;
        }

        // Check existing idempotency record (prevents double-spend across app restart!)
        if let Some(existing_bytes) = self.persistence.get("wallet_tx", idempotency_key)? {
            if let Ok(existing) = serde_json::from_slice::<PendingTxRecord>(&existing_bytes) {
                return Ok(PaymentReceipt {
                    idempotency_key: existing.idempotency_key,
                    status: existing.status,
                    amount_sats: existing.amount_sats,
                });
            }
        }

        // Duplicate-payment guard within 120s window on (target, amount_sats)
        for key in self.persistence.list_keys("wallet_tx")? {
            if let Some(bytes) = self.persistence.get("wallet_tx", &key)? {
                if let Ok(rec) = serde_json::from_slice::<PendingTxRecord>(&bytes) {
                    if rec.target == target
                        && rec.amount_sats == amount_sats
                        && rec.status != PaymentStatus::DefinitelyFailed
                        && now_unix.saturating_sub(rec.created_at_unix)
                            <= PAYMENT_DUPLICATE_WINDOW_SECONDS as i64
                    {
                        return Err(DomainError::new(
                            ErrorCode::WalletDuplicatePaymentGuard,
                            "test-doubles::wallet",
                            idempotency_key,
                        ));
                    }
                }
            }
        }

        let current_bal = self.balance_sats.load(Ordering::SeqCst);
        if amount_sats > current_bal {
            return Err(DomainError::new(
                ErrorCode::WalletInsufficientBalance,
                "test-doubles::wallet",
                idempotency_key,
            ));
        }

        let mode = self
            .fault_mode
            .lock()
            .map(|g| *g)
            .unwrap_or(WalletFaultMode::NormalSettle);

        let (status, settle_on_reconcile) = match mode {
            WalletFaultMode::NormalSettle => {
                self.balance_sats.fetch_sub(amount_sats, Ordering::SeqCst);
                (PaymentStatus::Settled, true)
            }
            WalletFaultMode::MidFlightDropThenSettle => (PaymentStatus::PendingVerification, true),
            WalletFaultMode::MidFlightDropThenFail => (PaymentStatus::PendingVerification, false),
        };

        let record = PendingTxRecord {
            idempotency_key: idempotency_key.to_string(),
            target: target.to_string(),
            amount_sats,
            status,
            created_at_unix: now_unix,
            settle_on_reconcile,
        };
        let encoded = serde_json::to_vec(&record).unwrap_or_default();
        self.persistence
            .put("wallet_tx", idempotency_key, encoded)?;

        Ok(PaymentReceipt {
            idempotency_key: idempotency_key.to_string(),
            status,
            amount_sats,
        })
    }

    fn reconcile_pending_payment(
        &self,
        idempotency_key: &str,
    ) -> Result<PaymentReceipt, DomainError> {
        let Some(bytes) = self.persistence.get("wallet_tx", idempotency_key)? else {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                "test-doubles::wallet",
                idempotency_key,
            ));
        };
        let mut record: PendingTxRecord = serde_json::from_slice(&bytes).map_err(|_| {
            DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                "test-doubles::wallet",
                idempotency_key,
            )
        })?;

        if record.status == PaymentStatus::PendingVerification {
            if record.settle_on_reconcile {
                // Underflow-safe atomic debit (`QA-S0-03`)
                let cur = self.balance_sats.load(Ordering::SeqCst);
                if cur < record.amount_sats {
                    return Err(DomainError::new(
                        ErrorCode::WalletInsufficientBalance,
                        "test-doubles::wallet",
                        idempotency_key,
                    ));
                }
                self.balance_sats
                    .fetch_sub(record.amount_sats, Ordering::SeqCst);
                record.status = PaymentStatus::Settled;
            } else {
                record.status = PaymentStatus::DefinitelyFailed;
            }
            let encoded = serde_json::to_vec(&record).unwrap_or_default();
            self.persistence
                .put("wallet_tx", idempotency_key, encoded)?;
        }

        Ok(PaymentReceipt {
            idempotency_key: record.idempotency_key,
            status: record.status,
            amount_sats: record.amount_sats,
        })
    }
}

/// 6. `InMemoryBlossomStore` (Class A/B-1/B-2, `uploader_pubkey: null`, `delete_token_hash`, `90d` TTL, `SHA-256` deny-list).
struct StoredBlob {
    descriptor: BlobDescriptor,
    bytes: Vec<u8>,
    delete_token_hash: Option<String>,
    quarantined: bool,
}

#[derive(Default)]
pub struct InMemoryBlossomStore {
    blobs: Mutex<BTreeMap<String, StoredBlob>>,
    denylist_sha256: Mutex<BTreeSet<String>>,
    admitted_members: Mutex<BTreeSet<String>>,
    strict_quarantine_on_scan_unavailable: Mutex<bool>,
}

impl InMemoryBlossomStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn admit_member(&self, pubkey: &str) {
        if let Ok(mut g) = self.admitted_members.lock() {
            g.insert(pubkey.to_string());
        }
    }

    pub fn set_strict_quarantine(&self, active: bool) {
        if let Ok(mut g) = self.strict_quarantine_on_scan_unavailable.lock() {
            *g = active;
        }
    }

    /// Blocks `BUD-04` auto-mirroring for Class B-1 and Class B-2 (`NEG-05`).
    pub fn request_bud04_mirror(&self, sha256: &str, trace_id: &str) -> Result<(), DomainError> {
        let guard = self.blobs.lock().map_err(|_| {
            DomainError::new(ErrorCode::BlossomHashMismatch, "test-doubles::blossom", trace_id)
        })?;
        let blob = guard.get(sha256).ok_or_else(|| {
            DomainError::new(ErrorCode::BlossomHashMismatch, "test-doubles::blossom", trace_id)
        })?;
        if blob.descriptor.storage_class != MediaClass::ClassA {
            return Err(DomainError::new(
                ErrorCode::BlossomPrivateMirrorBlocked,
                "test-doubles::blossom",
                trace_id,
            ));
        }
        Ok(())
    }

    /// Corrupts stored bytes to simulate offline/network tampering (`NEG-04B`).
    pub fn corrupt_stored_bytes_for_test(&self, sha256: &str) {
        if let Ok(mut g) = self.blobs.lock() {
            if let Some(blob) = g.get_mut(sha256) {
                if let Some(first) = blob.bytes.first_mut() {
                    *first ^= 0xff;
                }
            }
        }
    }

    /// Runs deterministic server-side `90d` Class B-2 Homework hard-TTL GC (`SEC-P3-01`).
    pub fn run_class_b2_hard_ttl_gc(&self, clock_now_unix: i64) -> usize {
        if let Ok(mut g) = self.blobs.lock() {
            let before = g.len();
            g.retain(|_, b| {
                !(b.descriptor.storage_class == MediaClass::ClassB2
                    && is_class_b2_hard_ttl_expired(b.descriptor.created_at_unix, clock_now_unix))
            });
            before - g.len()
        } else {
            0
        }
    }

    #[must_use]
    pub fn has_blob(&self, sha256: &str) -> bool {
        self.blobs
            .lock()
            .map(|g| g.contains_key(sha256))
            .unwrap_or(false)
    }
}

impl MediaBlobPort for InMemoryBlossomStore {
    fn upload_blob(
        &self,
        class: MediaClass,
        bytes: &[u8],
        declared_mime: &str,
        uploader_pubkey: &str,
        is_classroom_surface: bool,
        is_educator: bool,
        delete_token_hash_hex: Option<&str>,
        now_unix: i64,
    ) -> Result<BlobDescriptor, DomainError> {
        let trace_id = "blossom-upload";
        validate_media_bytes_and_mime(
            bytes,
            declared_mime,
            class,
            is_classroom_surface,
            is_educator,
            trace_id,
        )?;
        let hash = sha256_hex(bytes);
        if self
            .denylist_sha256
            .lock()
            .is_ok_and(|g| g.contains(&hash))
        {
            return Err(DomainError::new(
                ErrorCode::BlossomHashDenylisted,
                "test-doubles::blossom",
                trace_id,
            ));
        }

        // SEC-P2-002 Vector B: Class B-2 MUST omit uploader_pubkey (`None`)!
        let stored_uploader = match class {
            MediaClass::ClassB2 => None,
            MediaClass::ClassA | MediaClass::ClassB1 => Some(uploader_pubkey.to_string()),
        };

        let descriptor = BlobDescriptor {
            sha256: hash.clone(),
            size_bytes: bytes.len() as u64,
            mime: declared_mime.to_string(),
            storage_class: class,
            uploader_pubkey: stored_uploader,
            created_at_unix: now_unix,
        };

        let quarantined = class != MediaClass::ClassB2
            && self
                .strict_quarantine_on_scan_unavailable
                .lock()
                .is_ok_and(|g| *g);

        if let Ok(mut g) = self.blobs.lock() {
            g.insert(
                hash,
                StoredBlob {
                    descriptor: descriptor.clone(),
                    bytes: bytes.to_vec(),
                    delete_token_hash: delete_token_hash_hex.map(ToString::to_string),
                    quarantined,
                },
            );
        }

        Ok(descriptor)
    }

    fn fetch_blob(
        &self,
        sha256: &str,
        _requested_class: MediaClass,
        authenticated_member: Option<&str>,
    ) -> Result<Vec<u8>, DomainError> {
        let trace_id = "blossom-fetch";
        let guard = self.blobs.lock().map_err(|_| {
            DomainError::new(ErrorCode::BlossomHashMismatch, "test-doubles::blossom", trace_id)
        })?;
        let blob = guard.get(sha256).ok_or_else(|| {
            DomainError::new(ErrorCode::BlossomHashMismatch, "test-doubles::blossom", trace_id)
        })?;

        // QA-S0-03: Enforce auth strictly against the STORED storage_class (never caller-supplied arg!)
        if blob.descriptor.storage_class != MediaClass::ClassA {
            let member = authenticated_member.ok_or_else(|| {
                DomainError::new(
                    ErrorCode::RelayMembershipDenied,
                    "test-doubles::blossom",
                    trace_id,
                )
            })?;
            if !self
                .admitted_members
                .lock()
                .is_ok_and(|g| g.contains(member))
            {
                return Err(DomainError::new(
                    ErrorCode::RelayMembershipDenied,
                    "test-doubles::blossom",
                    trace_id,
                ));
            }
        }

        if blob.quarantined {
            return Err(DomainError::new(
                ErrorCode::ModerationScanQuarantined,
                "test-doubles::blossom",
                trace_id,
            ));
        }
        if sha256_hex(&blob.bytes) != sha256 {
            return Err(DomainError::new(
                ErrorCode::BlossomHashMismatch,
                "test-doubles::blossom",
                trace_id,
            ));
        }
        Ok(blob.bytes.clone())
    }

    fn delete_class_b2_with_token(
        &self,
        sha256: &str,
        raw_delete_token: &[u8; 32],
    ) -> Result<(), DomainError> {
        let trace_id = "blossom-b2-del";
        let mut guard = self.blobs.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::BlossomDeleteTokenInvalid,
                "test-doubles::blossom",
                trace_id,
            )
        })?;
        let stored_hash = guard
            .get(sha256)
            .and_then(|b| b.delete_token_hash.as_deref())
            .ok_or_else(|| {
                DomainError::new(
                    ErrorCode::BlossomDeleteTokenInvalid,
                    "test-doubles::blossom",
                    trace_id,
                )
            })?;
        verify_delete_capability_token(raw_delete_token, stored_hash, trace_id)?;
        guard.remove(sha256);
        Ok(())
    }

    fn purge_and_denylist(&self, sha256: &str) -> Result<(), DomainError> {
        if let Ok(mut g) = self.blobs.lock() {
            g.remove(sha256);
        }
        if let Ok(mut d) = self.denylist_sha256.lock() {
            d.insert(sha256.to_string());
        }
        Ok(())
    }
}

/// 7. `MockPushBridgeAdapter` (`INT-02`, `NEG-12` — 3-field allowlist, SSRF guard, `60s` coalescing, `30d` TTL, `410` purge).
struct PushBinding {
    endpoint_url: String,
    refreshed_at_unix: i64,
    last_wake_unix: Option<i64>,
    hourly_window_epoch: i64,
    hourly_count: u32,
}

pub struct MockPushBridgeAdapter<'a> {
    entropy: &'a dyn EntropyPort,
    bindings: Mutex<BTreeMap<String, PushBinding>>,
    captured_wire_frames: Mutex<Vec<String>>,
    dns_resolver: Mutex<BTreeMap<String, Vec<IpAddr>>>,
    dial_attempts: AtomicU64,
}

impl<'a> MockPushBridgeAdapter<'a> {
    #[must_use]
    pub fn new(entropy: &'a dyn EntropyPort) -> Self {
        Self {
            entropy,
            bindings: Mutex::new(BTreeMap::new()),
            captured_wire_frames: Mutex::new(Vec::new()),
            dns_resolver: Mutex::new(BTreeMap::new()),
            dial_attempts: AtomicU64::new(0),
        }
    }

    pub fn mock_dns(&self, host: &str, ips: Vec<IpAddr>) {
        if let Ok(mut g) = self.dns_resolver.lock() {
            g.insert(host.to_ascii_lowercase(), ips);
        }
    }

    /// Simulates upstream push server returning `410 Gone`: immediately hard-deletes binding (`0` retries).
    pub fn simulate_upstream_410_gone(&self, member_pubkey: &str) {
        if let Ok(mut g) = self.bindings.lock() {
            g.remove(member_pubkey);
        }
    }

    #[must_use]
    pub fn captured_wire_frames(&self) -> Vec<String> {
        self.captured_wire_frames
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn dial_attempt_count(&self) -> u64 {
        self.dial_attempts.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn has_binding(&self, member_pubkey: &str) -> bool {
        self.bindings
            .lock()
            .map(|g| g.contains_key(member_pubkey))
            .unwrap_or(false)
    }
}

impl PushNotificationPort for MockPushBridgeAdapter<'_> {
    fn register_endpoint(
        &self,
        member_pubkey: &str,
        endpoint_url: &str,
        now_unix: i64,
    ) -> Result<(), DomainError> {
        let trace_id = "push-register";
        let target = validate_unifiedpush_url(endpoint_url, trace_id)?;
        let resolved = self
            .dns_resolver
            .lock()
            .ok()
            .and_then(|g| g.get(&target.host.to_ascii_lowercase()).cloned())
            .unwrap_or_default();
        validate_resolved_dial_ips(&resolved, trace_id)?;

        if let Ok(mut g) = self.bindings.lock() {
            g.insert(
                member_pubkey.to_string(),
                PushBinding {
                    endpoint_url: endpoint_url.to_string(),
                    refreshed_at_unix: now_unix,
                    last_wake_unix: None,
                    hourly_window_epoch: now_unix.div_euclid(3600),
                    hourly_count: 0,
                },
            );
        }
        Ok(())
    }

    fn unregister_endpoint(&self, member_pubkey: &str) -> Result<(), DomainError> {
        if let Ok(mut g) = self.bindings.lock() {
            g.remove(member_pubkey);
        }
        Ok(())
    }

    fn enqueue_blind_wake(
        &self,
        member_pubkey: &str,
        _sender_pubkey: &str,
        now_unix: i64,
    ) -> Result<Option<BlindWakeFrame>, DomainError> {
        let trace_id = "push-wake";
        let mut guard = self.bindings.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::PushRegistrationUnavailable,
                "test-doubles::push",
                trace_id,
            )
        })?;

        let Some(binding) = guard.get_mut(member_pubkey) else {
            return Ok(None);
        };

        // 30d sliding TTL auto-purge
        if now_unix.saturating_sub(binding.refreshed_at_unix) > PUSH_TOKEN_TTL_SECONDS as i64 {
            guard.remove(member_pubkey);
            return Ok(None);
        }

        // Re-verify post-DNS SSRF at actual dial time (defeats DNS rebinding!)
        let target = validate_unifiedpush_url(&binding.endpoint_url, trace_id)?;
        let resolved = self
            .dns_resolver
            .lock()
            .ok()
            .and_then(|g| g.get(&target.host.to_ascii_lowercase()).cloned())
            .unwrap_or_default();
        validate_resolved_dial_ips(&resolved, trace_id)?;

        // 60s burst coalescing
        if let Some(last) = binding.last_wake_unix {
            if now_unix.saturating_sub(last) < PUSH_BURST_COALESCE_SECONDS as i64 {
                return Ok(None);
            }
        }

        // Virtual-hour window reset (`QA-S0-03`)
        let cur_hour = now_unix.div_euclid(3600);
        if cur_hour != binding.hourly_window_epoch {
            binding.hourly_window_epoch = cur_hour;
            binding.hourly_count = 0;
        }
        if binding.hourly_count >= PUSH_RATE_LIMIT_MAX_PER_HOUR {
            return Err(DomainError::new(
                ErrorCode::PushRateLimited,
                "test-doubles::push",
                trace_id,
            ));
        }

        let wake_id = self.entropy.next_opaque_id();
        let (frame, json) = serialize_blind_wake(&wake_id, now_unix, trace_id)?;
        self.dial_attempts.fetch_add(1, Ordering::SeqCst);
        binding.last_wake_unix = Some(now_unix);
        binding.hourly_count += 1;

        if let Ok(mut spy) = self.captured_wire_frames.lock() {
            spy.push(json);
        }
        Ok(Some(frame))
    }
}

/// 8. `MockModerationSafetyAdapter` (`INT-06`, `NEG-12` — Multi-Steward Fan-Out + Double-Ephemeral + Virtual-Hour Bucket).
pub struct MockModerationSafetyAdapter<'a> {
    entropy: &'a dyn EntropyPort,
    daily_hmac_secret: [u8; 32],
    hourly_buckets: Mutex<BTreeMap<(String, i64), u32>>,
    scan_verdict: Mutex<MediaScanVerdict>,
}

impl<'a> MockModerationSafetyAdapter<'a> {
    #[must_use]
    pub fn new(entropy: &'a dyn EntropyPort) -> Self {
        Self {
            entropy,
            daily_hmac_secret: entropy.random_32_bytes(),
            hourly_buckets: Mutex::new(BTreeMap::new()),
            scan_verdict: Mutex::new(MediaScanVerdict::Clean),
        }
    }

    pub fn set_scan_verdict(&self, verdict: MediaScanVerdict) {
        if let Ok(mut g) = self.scan_verdict.lock() {
            *g = verdict;
        }
    }
}

impl ModerationSafetyPort for MockModerationSafetyAdapter<'_> {
    fn submit_confidential_report(
        &self,
        reporter_pubkey: &str,
        steward_pubkeys: &[String],
        category: ReportCategory,
        target_ref: &str,
        now_unix: i64,
    ) -> Result<core_ports::ConfidentialReportEnvelope, DomainError> {
        let trace_id = "mod-report";
        let day_epoch = now_unix.div_euclid(SECONDS_PER_DAY as i64);
        let hour_epoch = now_unix.div_euclid(3600);
        let bucket = compute_blind_report_bucket(&self.daily_hmac_secret, reporter_pubkey, day_epoch);

        // QA-S0-03: Key hourly limit by `(blind_bucket, hour_epoch)` so virtual-clock hours reset cleanly!
        if let Ok(mut g) = self.hourly_buckets.lock() {
            let count = g.entry((bucket, hour_epoch)).or_insert(0);
            if *count >= REPORT_MAX_PER_HOUR {
                return Err(DomainError::new(
                    ErrorCode::RelayRateLimited,
                    "test-doubles::moderation",
                    trace_id,
                ));
            }
            *count += 1;
        }

        let report_nonce = self.entropy.next_opaque_id();
        let ephemeral_kind1984_pk = self.entropy.next_opaque_id();
        let ephemeral_kind13_seal_pk = self.entropy.next_opaque_id();

        let wraps: Vec<serde_json::Value> = steward_pubkeys
            .iter()
            .map(|steward_pk| {
                let outer_ephemeral_pk = self.entropy.next_opaque_id();
                serde_json::json!({
                    "kind": 1059,
                    "pubkey": outer_ephemeral_pk,
                    "tags": [["p", steward_pk]],
                    "seal": {
                        "kind": 13,
                        "pubkey": ephemeral_kind13_seal_pk,
                        "rumor": {
                            "kind": 1984,
                            "pubkey": ephemeral_kind1984_pk,
                            "tags": [
                                ["report", category],
                                ["report_nonce", report_nonce],
                                ["e", target_ref]
                            ]
                        }
                    }
                })
            })
            .collect();

        let raw_wire_json = serde_json::to_string(&wraps).unwrap_or_default();
        assert_reporter_blind_wire_json(&raw_wire_json, reporter_pubkey, trace_id)?;

        Ok(core_ports::ConfidentialReportEnvelope {
            report_nonce,
            category,
            target_ref: target_ref.to_string(),
            gift_wrap_recipient_pubkeys: steward_pubkeys.to_vec(),
            raw_wire_json,
        })
    }

    fn scan_blob(
        &self,
        _blob_sha256: &str,
        _storage_class: MediaClass,
    ) -> Result<MediaScanVerdict, DomainError> {
        Ok(self
            .scan_verdict
            .lock()
            .map(|g| *g)
            .unwrap_or(MediaScanVerdict::Unavailable))
    }
}

/// 9. `MockAiAssistantAdapter` with Wire-Egress Spy (`FE-05`, `NEG-14` — R1.1 Reserved).
#[derive(Default)]
pub struct MockAiAssistantAdapter {
    egress_spy: Mutex<Vec<AiAssistantRequest>>,
}

impl MockAiAssistantAdapter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn egress_count(&self) -> usize {
        self.egress_spy.lock().map(|g| g.len()).unwrap_or(0)
    }
}

impl AiAssistantPort for MockAiAssistantAdapter {
    fn query_community_assistant(
        &self,
        request: &AiAssistantRequest,
    ) -> Result<AiAssistantResponse, DomainError> {
        // Tier-1 Privacy Firewall executes synchronously BEFORE any byte touches egress spy!
        validate_ai_assistant_egress(request)?;
        if let Ok(mut spy) = self.egress_spy.lock() {
            spy.push(request.clone());
        }
        Ok(AiAssistantResponse {
            answer_plain_text: "Sanitized plain-text guidance only.".to_string(),
            cited_context_refs: vec!["public_classroom_lesson".to_string()],
        })
    }
}

const MOCK_LNURL_MAX_BODY_BYTES: usize = 32 * 1024;

/// Canned raw HTTP response injected into [`MockLnurlHttpClient`] for transport fault testing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockLnurlRawResponse {
    pub status_code: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

/// Deterministic `NIP-57` LNURL-pay endpoint configuration for [`MockLnurlHttpClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockNip57EndpointConfig {
    pub lnurlp_url: String,
    pub callback_url: String,
    pub nostr_pubkey: String,
    pub min_sendable_msat: u64,
    pub max_sendable_msat: u64,
    pub comment_allowed: Option<u32>,
    pub invoice_timestamp_unix: u64,
    pub invoice_expiry_seconds: u64,
    pub override_bolt11_amount_msat: Option<Option<u64>>,
    pub tamper_description_hash: bool,
}

/// 10. `MockLnurlHttpClient` (`BC-03` offline deterministic LNURL-pay & `NIP-57` transport double).
///
/// Always executes real `core_protocol_engine::ssrf::validate_lnurl_https_url`, optional simulated
/// DNS IP validation via `validate_resolved_dial_ips_with_code`, `0`-redirect check, HTTP `200`,
/// `Content-Type: application/json*`, and `<= 32 KiB` body cap before returning canned metadata or
/// `encode_deterministic_bolt11_for_nip57` invoices bound to the exact received `kind: 9734` event!
#[derive(Default)]
pub struct MockLnurlHttpClient {
    dns_records: Mutex<BTreeMap<String, Vec<IpAddr>>>,
    raw_routes: Mutex<BTreeMap<String, MockLnurlRawResponse>>,
    nip57_endpoints: Mutex<Vec<MockNip57EndpointConfig>>,
    captured_urls: Mutex<Vec<String>>,
    captured_nostr_requests: Mutex<Vec<String>>,
    invoice_seq: AtomicU64,
}

impl MockLnurlHttpClient {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mock_dns(&self, host: &str, ips: Vec<IpAddr>) {
        if let Ok(mut g) = self.dns_records.lock() {
            g.insert(host.to_ascii_lowercase(), ips);
        }
    }

    pub fn register_raw_response(&self, url: impl Into<String>, response: MockLnurlRawResponse) {
        if let Ok(mut g) = self.raw_routes.lock() {
            g.insert(url.into(), response);
        }
    }

    pub fn register_nip57_endpoint(&self, config: MockNip57EndpointConfig) {
        if let Ok(mut g) = self.nip57_endpoints.lock() {
            g.retain(|e| e.lnurlp_url != config.lnurlp_url);
            g.push(config);
        }
    }

    #[must_use]
    pub fn captured_urls(&self) -> Vec<String> {
        self.captured_urls
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn captured_nostr_requests(&self) -> Vec<String> {
        self.captured_nostr_requests
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn request_count(&self) -> usize {
        self.captured_urls.lock().map(|g| g.len()).unwrap_or(0)
    }

    fn enforce_transport_invariants(
        raw: MockLnurlRawResponse,
        trace_id: &str,
    ) -> Result<LnurlHttpResponse, DomainError> {
        if (300..400).contains(&raw.status_code) {
            return Err(DomainError::new(
                ErrorCode::WalletLnurlSsrfBlocked,
                "test-doubles::lnurl_http",
                trace_id,
            )
            .with_detail("HTTP redirects blocked on LNURL transport (max_redirects=0)"));
        }
        if raw.status_code != 200 {
            return Err(DomainError::new(
                ErrorCode::WalletSspUnreachable,
                "test-doubles::lnurl_http",
                trace_id,
            )
            .with_detail("LNURL server returned non-200 HTTP status"));
        }
        let media_type = raw
            .content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if !media_type.eq_ignore_ascii_case("application/json") {
            return Err(DomainError::new(
                ErrorCode::WalletLnurlSsrfBlocked,
                "test-doubles::lnurl_http",
                trace_id,
            )
            .with_detail("LNURL response Content-Type must be application/json"));
        }
        if raw.body.len() > MOCK_LNURL_MAX_BODY_BYTES {
            return Err(DomainError::new(
                ErrorCode::WalletLnurlSsrfBlocked,
                "test-doubles::lnurl_http",
                trace_id,
            )
            .with_detail("LNURL response body exceeded 32 KiB cap"));
        }
        Ok(LnurlHttpResponse {
            status_code: raw.status_code,
            body: raw.body,
        })
    }
}

impl LnurlHttpClientPort for MockLnurlHttpClient {
    fn get_https_json(&self, url: &str, trace_id: &str) -> Result<LnurlHttpResponse, DomainError> {
        // 1. Always enforce canonical zero-I/O SSRF URL validation first!
        let validated = validate_lnurl_https_url(url, trace_id)?;

        // 2. If mocked DNS records exist for this host, enforce post-DNS global-unicast validation!
        let mocked_ips = self
            .dns_records
            .lock()
            .ok()
            .and_then(|g| g.get(&validated.fqdn).cloned());
        if let Some(ips) = mocked_ips {
            let _ = validate_resolved_dial_ips_with_code(
                &ips,
                ErrorCode::WalletLnurlSsrfBlocked,
                "test-doubles::lnurl_http",
                trace_id,
            )?;
        }

        let canonical = validated.canonical_url();
        if let Ok(mut g) = self.captured_urls.lock() {
            g.push(canonical.clone());
        }

        // 3. Exact raw route match (supports testing redirects, 500s, text/html, >32 KiB, ERROR JSON)
        if let Some(raw) = self
            .raw_routes
            .lock()
            .ok()
            .and_then(|g| g.get(&canonical).or_else(|| g.get(url)).cloned())
        {
            return Self::enforce_transport_invariants(raw, trace_id);
        }

        // 4. Dynamic NIP-57 payRequest & callback handler
        let endpoints = self
            .nip57_endpoints
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();

        for ep in &endpoints {
            let ep_lnurlp_norm = validate_lnurl_https_url(&ep.lnurlp_url, trace_id)
                .map(|v| v.canonical_url())
                .unwrap_or_else(|_| ep.lnurlp_url.clone());
            if canonical == ep_lnurlp_norm {
                let mut payload = serde_json::json!({
                    "tag": "payRequest",
                    "callback": ep.callback_url,
                    "minSendable": ep.min_sendable_msat,
                    "maxSendable": ep.max_sendable_msat,
                    "allowsNostr": true,
                    "nostrPubkey": ep.nostr_pubkey,
                    "metadata": "[[\"text/plain\",\"Zap\"]]",
                });
                if let Some(ca) = ep.comment_allowed {
                    payload["commentAllowed"] = serde_json::json!(ca);
                }
                return Self::enforce_transport_invariants(
                    MockLnurlRawResponse {
                        status_code: 200,
                        content_type: "application/json".to_string(),
                        body: serde_json::to_vec(&payload).unwrap_or_default(),
                    },
                    trace_id,
                );
            }

            let ep_cb_norm = validate_lnurl_https_url(&ep.callback_url, trace_id)
                .map(|v| v.canonical_url())
                .unwrap_or_else(|_| ep.callback_url.clone());
            let (base_url, query_str) = match canonical.split_once('?') {
                Some((b, q)) => (b, q),
                None => (canonical.as_str(), ""),
            };
            let ep_cb_base = ep_cb_norm.split('?').next().unwrap_or(ep_cb_norm.as_str());
            if base_url == ep_cb_base {
                let mut amount_msat: Option<u64> = None;
                let mut nostr_raw: Option<String> = None;
                for pair in query_str.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        if k == "amount" {
                            amount_msat = v.parse::<u64>().ok();
                        } else if k == "nostr" {
                            nostr_raw = percent_decode_utf8(v);
                        }
                    }
                }
                let Some(req_amount_msat) = amount_msat else {
                    return Err(DomainError::new(
                        ErrorCode::WalletInvoiceMalformed,
                        "test-doubles::lnurl_http",
                        trace_id,
                    )
                    .with_detail("mock LNURL callback missing amount query param"));
                };
                let Some(nostr_json) = nostr_raw else {
                    return Err(DomainError::new(
                        ErrorCode::WalletZapReceiptInvalid,
                        "test-doubles::lnurl_http",
                        trace_id,
                    )
                    .with_detail("mock LNURL callback missing nostr query param"));
                };
                if let Ok(mut g) = self.captured_nostr_requests.lock() {
                    g.push(nostr_json.clone());
                }

                let seq = self.invoice_seq.fetch_add(1, Ordering::SeqCst) + 1;
                let ph_hex = sha256_hex(format!("mock-payment-hash:{seq}:{req_amount_msat}").as_bytes());
                let dh_hex = if ep.tamper_description_hash {
                    sha256_hex(b"tampered-description-hash")
                } else {
                    sha256_hex(nostr_json.as_bytes())
                };
                let ph_bytes = hex_to_32_bytes(&ph_hex);
                let dh_bytes = hex_to_32_bytes(&dh_hex);
                let sig_bytes = [0x5au8; 65];
                let invoice_amt = ep
                    .override_bolt11_amount_msat
                    .unwrap_or(Some(req_amount_msat));
                let bolt11 = encode_deterministic_bolt11_for_nip57(
                    invoice_amt,
                    ep.invoice_timestamp_unix,
                    ep.invoice_expiry_seconds,
                    &ph_bytes,
                    &dh_bytes,
                    &sig_bytes,
                );
                let body = serde_json::to_vec(&serde_json::json!({
                    "pr": bolt11,
                    "routes": [],
                }))
                .unwrap_or_default();
                return Self::enforce_transport_invariants(
                    MockLnurlRawResponse {
                        status_code: 200,
                        content_type: "application/json".to_string(),
                        body,
                    },
                    trace_id,
                );
            }
        }

        Err(DomainError::new(
            ErrorCode::WalletSspUnreachable,
            "test-doubles::lnurl_http",
            trace_id,
        )
        .with_detail("mock LNURL endpoint not registered"))
    }
}

fn percent_decode_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = hex_nibble(bytes[i + 1])?;
                let lo = hex_nibble(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_to_32_bytes(hex_str: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    let bytes = hex_str.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = bytes.get(i * 2).and_then(|&b| hex_nibble(b)).unwrap_or(0);
        let lo = bytes
            .get(i * 2 + 1)
            .and_then(|&b| hex_nibble(b))
            .unwrap_or(0);
        *slot = (hi << 4) | lo;
    }
    out
}

/// Deterministic offline `ReceiptPrinterPort` test double (`ARCH-M2S3-001` §4.3, `INV-M23-05`)
/// with injectable Classic BT SPP faults (`BluetoothDisabled`, `PrinterDisconnected`, `PaperOut`, `WriteTimeout`).
#[derive(Default)]
pub struct MockReceiptPrinterAdapter {
    paired: Mutex<bool>,
    injected_fault: Mutex<Option<PrinterFaultKind>>,
    printed_payloads: Mutex<Vec<Vec<u8>>>,
}

impl MockReceiptPrinterAdapter {
    #[must_use]
    pub fn new(paired: bool) -> Self {
        Self {
            paired: Mutex::new(paired),
            injected_fault: Mutex::new(None),
            printed_payloads: Mutex::new(Vec::new()),
        }
    }

    pub fn set_paired(&self, paired: bool) {
        if let Ok(mut g) = self.paired.lock() {
            *g = paired;
        }
    }

    pub fn set_fault(&self, fault: Option<PrinterFaultKind>) {
        if let Ok(mut g) = self.injected_fault.lock() {
            *g = fault;
        }
    }

    #[must_use]
    pub fn printed_payloads(&self) -> Vec<Vec<u8>> {
        self.printed_payloads
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl ReceiptPrinterPort for MockReceiptPrinterAdapter {
    fn is_printer_paired(&self) -> bool {
        self.paired.lock().map(|g| *g).unwrap_or(false)
    }

    fn print_escpos(&self, bytes: &[u8], trace_id: &str) -> Result<(), DomainError> {
        if let Some(fault) = self.injected_fault.lock().ok().and_then(|g| *g) {
            let detail = match fault {
                PrinterFaultKind::BluetoothDisabled => "printer fault: bluetooth_disabled",
                PrinterFaultKind::PrinterDisconnected => "printer fault: printer_disconnected",
                PrinterFaultKind::PaperOut => "printer fault: paper_out",
                PrinterFaultKind::WriteTimeout => "printer fault: write_timeout",
            };
            return Err(
                DomainError::new(ErrorCode::ToolsSandboxBridgeDenied, "test-doubles::printer", trace_id)
                    .with_detail(detail),
            );
        }
        if !self.is_printer_paired() {
            return Err(DomainError::new(
                ErrorCode::ToolsSandboxBridgeDenied,
                "test-doubles::printer",
                trace_id,
            )
            .with_detail("printer fault: printer_disconnected"));
        }
        if bytes.is_empty() {
            return Err(
                DomainError::new(ErrorCode::ReceiptPiiViolation, "test-doubles::printer", trace_id)
                    .with_detail("empty ESC/POS payload rejected"),
            );
        }
        if let Ok(mut g) = self.printed_payloads.lock() {
            g.push(bytes.to_vec());
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod receipt_printer_double_tests {
    use super::*;

    #[test]
    fn mock_receipt_printer_handles_all_four_faults_and_records_successful_prints() {
        let printer = MockReceiptPrinterAdapter::new(false);
        assert!(!printer.is_printer_paired());
        assert!(printer.print_escpos(b"\x1B@ok", "t-unpaired").is_err());

        printer.set_paired(true);
        assert!(printer.is_printer_paired());
        for fault in [
            PrinterFaultKind::BluetoothDisabled,
            PrinterFaultKind::PrinterDisconnected,
            PrinterFaultKind::PaperOut,
            PrinterFaultKind::WriteTimeout,
        ] {
            printer.set_fault(Some(fault));
            assert!(printer.print_escpos(b"\x1B@ok", "t-fault").is_err());
        }
        printer.set_fault(None);
        printer.print_escpos(b"\x1B@receipt", "t-ok").unwrap();
        assert_eq!(printer.printed_payloads(), vec![b"\x1B@receipt".to_vec()]);
    }
}

/// Canonical 67-byte 1x1 transparent PNG (genuine PNG signature + IHDR + IDAT + IEND)
/// for deterministic offline map tile tests (`ADR-0007` §4.5, `QA-ADR07-02`).
pub const VALID_1X1_TRANSPARENT_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, // PNG magic
    0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, // IHDR length + type
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, // 1x1
    0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89, // RGBA8 + CRC
    0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, // IDAT length + type
    0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, // zlib stream
    0x0D, 0x0A, 0x2D, 0xB4, // IDAT CRC
    0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, // IEND length + type
    0xAE, 0x42, 0x60, 0x82, // IEND CRC
];

type TileBeforeFetchHook = Arc<dyn Fn(u8, u32, u32) + Send + Sync>;
type TileOverridesMap = BTreeMap<(u8, u32, u32), Result<Vec<u8>, DomainError>>;

/// Deterministic offline double for [`TileUpstreamPort`] (`ADR-0007` §4.5, `QA-ADR07-02`).
/// Supports an injectable zero-sleep barrier hook (e.g., driven by `tokio::sync::Notify` in
/// async single-flight coalescing tests), per-tile overrides, invalid/oversized payload injection,
/// HTTP 429 `Retry-After` simulation, and atomic fetch/in-flight telemetry counters.
pub struct MockTileUpstreamClient {
    default_bytes: Mutex<Vec<u8>>,
    default_error: Mutex<Option<DomainError>>,
    per_tile_overrides: Mutex<TileOverridesMap>,
    before_fetch_hook: Mutex<Option<TileBeforeFetchHook>>,
    fetch_count: AtomicUsize,
    in_flight_count: AtomicUsize,
    fetched_coords: Mutex<Vec<(u8, u32, u32)>>,
}

struct InFlightGuard<'a>(&'a AtomicUsize);
impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Default for MockTileUpstreamClient {
    fn default() -> Self {
        Self::new_valid_1x1_png()
    }
}

impl MockTileUpstreamClient {
    #[must_use]
    pub fn new_valid_1x1_png() -> Self {
        Self::new_with_bytes(VALID_1X1_TRANSPARENT_PNG.to_vec())
    }

    #[must_use]
    pub fn new_with_bytes(bytes: Vec<u8>) -> Self {
        Self {
            default_bytes: Mutex::new(bytes),
            default_error: Mutex::new(None),
            per_tile_overrides: Mutex::new(BTreeMap::new()),
            before_fetch_hook: Mutex::new(None),
            fetch_count: AtomicUsize::new(0),
            in_flight_count: AtomicUsize::new(0),
            fetched_coords: Mutex::new(Vec::new()),
        }
    }

    /// Injects a deterministic barrier callback invoked on every upstream fetch (e.g., backed by
    /// `tokio::sync::Notify` in `relay-server` tests to prove 20->1 coalescing with 0 sleeps).
    #[must_use]
    pub fn with_before_fetch_hook(self, hook: TileBeforeFetchHook) -> Self {
        if let Ok(mut g) = self.before_fetch_hook.lock() {
            *g = Some(hook);
        }
        self
    }

    pub fn set_before_fetch_hook(&self, hook: Option<TileBeforeFetchHook>) {
        if let Ok(mut g) = self.before_fetch_hook.lock() {
            *g = hook;
        }
    }

    pub fn set_response_bytes(&self, bytes: Vec<u8>) {
        if let Ok(mut g) = self.default_bytes.lock() {
            *g = bytes;
        }
        if let Ok(mut e) = self.default_error.lock() {
            *e = None;
        }
    }

    pub fn set_error(&self, err: Option<DomainError>) {
        if let Ok(mut g) = self.default_error.lock() {
            *g = err;
        }
    }

    pub fn set_retry_after_429(&self, retry_after_secs: u64) {
        self.set_error(Some(
            DomainError::new(
                ErrorCode::RelayRateLimited,
                "test-doubles::tile_upstream",
                "mock-429",
            )
            .with_detail(format!("retry_after={retry_after_secs}")),
        ));
    }

    pub fn set_response_for_tile(
        &self,
        coord: (u8, u32, u32),
        response: Result<Vec<u8>, DomainError>,
    ) {
        if let Ok(mut g) = self.per_tile_overrides.lock() {
            g.insert(coord, response);
        }
    }

    #[must_use]
    pub fn fetch_count(&self) -> usize {
        self.fetch_count.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn in_flight_count(&self) -> usize {
        self.in_flight_count.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn fetched_coords(&self) -> Vec<(u8, u32, u32)> {
        self.fetched_coords
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl TileUpstreamPort for MockTileUpstreamClient {
    fn fetch_tile_png(
        &self,
        z: u8,
        x: u32,
        y: u32,
        trace_id: &str,
    ) -> Result<Vec<u8>, DomainError> {
        self.fetch_count.fetch_add(1, Ordering::SeqCst);
        self.in_flight_count.fetch_add(1, Ordering::SeqCst);
        let _guard = InFlightGuard(&self.in_flight_count);
        if let Ok(mut coords) = self.fetched_coords.lock() {
            coords.push((z, x, y));
        }

        let hook = self.before_fetch_hook.lock().ok().and_then(|g| g.clone());
        if let Some(cb) = hook {
            cb(z, x, y);
        }

        if let Some(override_res) = self
            .per_tile_overrides
            .lock()
            .ok()
            .and_then(|g| g.get(&(z, x, y)).cloned())
        {
            return override_res;
        }

        if let Some(err) = self.default_error.lock().ok().and_then(|g| g.clone()) {
            let mut mapped = DomainError::new(err.code, err.module_boundary, trace_id);
            if let Some(detail) = err.safe_detail {
                mapped = mapped.with_detail(detail);
            }
            return Err(mapped);
        }

        Ok(self
            .default_bytes
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| VALID_1X1_TRANSPARENT_PNG.to_vec()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tile_upstream_double_tests {
    use super::*;

    #[test]
    fn mock_tile_upstream_records_coords_supports_hook_and_429_retry_after() {
        let hook_hits = Arc::new(AtomicUsize::new(0));
        let hook_hits_c = hook_hits.clone();
        let mock = MockTileUpstreamClient::new_valid_1x1_png().with_before_fetch_hook(Arc::new(
            move |_z, _x, _y| {
                hook_hits_c.fetch_add(1, Ordering::SeqCst);
            },
        ));
        let png = mock.fetch_tile_png(15, 19732, 16503, "t-1").unwrap();
        assert_eq!(png.len(), 67);
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(mock.fetch_count(), 1);
        assert_eq!(mock.in_flight_count(), 0);
        assert_eq!(hook_hits.load(Ordering::SeqCst), 1);
        assert_eq!(mock.fetched_coords(), vec![(15, 19732, 16503)]);

        mock.set_retry_after_429(120);
        let err = mock.fetch_tile_png(15, 19732, 16503, "t-2").unwrap_err();
        assert_eq!(err.code, ErrorCode::RelayRateLimited);
        assert_eq!(err.safe_detail.as_deref(), Some("retry_after=120"));
    }
}
