//! Tier-1 Application Runtime Security Boundary (`crates/app-runtime/src/security/mod.rs`).
//!
//! Owns session-scoped RAM key vault lifecycle (with poisoned-lock-safe zeroization on lock/unload
//! enforcing `DAG-04` / `OQ-EXP-04`), Decision A2 wallet activation enforcement, injected `ClockPort`
//! Spend PIN gate (`SEC-P4S1-03`), PIN-gated seed/key reveal (`SEC-P4S1-08`), pre-sign Scope
//! Firewall validation (`CR-P4S1-10`), anti-swap validation, AI egress firewall, and R3.3 redaction.

pub mod sqlite_persistence;

pub use sqlite_persistence::{
    validate_client_db_path, SqlitePersistenceStore, NS_APP_STATE, NS_VAULT_PERSONAL,
    NS_VAULT_SHOP,
};

use core_custody::{
    PersistedVaultRecord, SeparatedKeyVault, UnwrappedNip59Rumor, WalletMnemonicWords,
};
use core_ports::{AiAssistantRequest, ClockPort, EntropyPort, SignerAndKeyCustodyPort};
use core_protocol_engine::{
    commerce::{
        check_merchant_payout_target_change, check_merchant_staff_operation, MerchantOperation,
    },
    directory_and_gps::{enforce_zero_gps_on_event, validate_directory_card},
    moderation_and_blossom::validate_ai_assistant_egress,
    scope_firewall::{validate_encrypted_transport_version, validate_outbound_scope},
};
use core_redaction::scrub_text_value;
use core_types::{
    CommunityRole, DirectoryCard7Fields, DomainError, ErrorCode, NostrEventEnvelope, ProfileSlot,
    RelayScope, WalletBackupState, SPEND_PIN_AUTOLOCK_SECONDS, WALLET_BACKUP_QUIZ_WORDS,
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Web Companion auth mode aligned 1-to-1 with `apps/client_flutter/lib/core/security/security_guards.dart` (`CR-P4S1-10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeWebAuthMode {
    UnauthenticatedGate,
    Nip46MobileCompanion,
    Nip07BrowserExtension,
}

/// Session-scoped volatile custody & security boundary backed by an injected `ClockPort`.
/// Holds independent Personal (`vault`) and Shop (`shop_vault`) custody slots (`SEC-P4S5-05`).
pub struct RuntimeSecurityBoundary {
    is_web_surface: bool,
    clock: Arc<dyn ClockPort>,
    web_auth_mode: Mutex<RuntimeWebAuthMode>,
    vault: Mutex<Option<SeparatedKeyVault>>,
    shop_vault: Mutex<Option<SeparatedKeyVault>>,
    auto_lock_seconds: AtomicU64,
}

impl RuntimeSecurityBoundary {
    #[must_use]
    pub fn new(is_web_surface: bool, clock: Arc<dyn ClockPort>) -> Self {
        Self {
            is_web_surface,
            clock,
            web_auth_mode: Mutex::new(RuntimeWebAuthMode::UnauthenticatedGate),
            vault: Mutex::new(None),
            shop_vault: Mutex::new(None),
            auto_lock_seconds: AtomicU64::new(SPEND_PIN_AUTOLOCK_SECONDS),
        }
    }

    #[must_use]
    pub const fn is_web_surface(&self) -> bool {
        self.is_web_surface
    }

    #[must_use]
    pub fn now_unix(&self) -> i64 {
        self.clock.now_unix()
    }

    #[must_use]
    pub fn clock(&self) -> Arc<dyn ClockPort> {
        Arc::clone(&self.clock)
    }

    #[must_use]
    pub fn nostr_backup_confirmed(&self, slot: ProfileSlot) -> bool {
        if self.is_web_surface {
            return false;
        }
        match slot {
            ProfileSlot::Personal => self
                .vault
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(SeparatedKeyVault::nostr_backup_confirmed))
                .unwrap_or(false),
            ProfileSlot::Shop => self
                .shop_vault
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(SeparatedKeyVault::nostr_backup_confirmed))
                .unwrap_or(false),
        }
    }

    #[must_use]
    pub fn failed_pin_attempts(&self, slot: ProfileSlot) -> u32 {
        if self.is_web_surface {
            return 0;
        }
        match slot {
            ProfileSlot::Personal => self
                .vault
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(SeparatedKeyVault::failed_pin_attempts))
                .unwrap_or(0),
            ProfileSlot::Shop => self
                .shop_vault
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(SeparatedKeyVault::failed_pin_attempts))
                .unwrap_or(0),
        }
    }

    #[must_use]
    pub fn pin_locked_until(&self, slot: ProfileSlot) -> Option<i64> {
        if self.is_web_surface {
            return None;
        }
        match slot {
            ProfileSlot::Personal => self
                .vault
                .lock()
                .ok()
                .and_then(|g| g.as_ref().and_then(SeparatedKeyVault::pin_locked_until)),
            ProfileSlot::Shop => self
                .shop_vault
                .lock()
                .ok()
                .and_then(|g| g.as_ref().and_then(SeparatedKeyVault::pin_locked_until)),
        }
    }

    /// Exports a zeroizing [`PersistedVaultRecord`] snapshot for encrypted local SQLite sealing.
    pub fn export_persisted_vault_record(
        &self,
        slot: ProfileSlot,
        trace_id: &str,
    ) -> Result<Option<PersistedVaultRecord>, DomainError> {
        if self.is_web_surface {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("Web Companion has zero local key custody"));
        }
        let mu = match slot {
            ProfileSlot::Personal => &self.vault,
            ProfileSlot::Shop => &self.shop_vault,
        };
        let guard = mu.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        match guard.as_ref() {
            Some(v) => v.to_persisted_record_with_trace(trace_id).map(Some),
            None => Ok(None),
        }
    }

    /// Hydrates validated persisted Personal and/or Shop vaults strictly while both RAM slots
    /// are empty (`ARCH-M2S1-001` §1.2), enforcing `shop_pubkey != personal_pubkey`.
    pub fn hydrate_persisted_vaults(
        &self,
        personal: Option<SeparatedKeyVault>,
        shop: Option<SeparatedKeyVault>,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        if self.is_web_surface {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("Web Companion forbids hydrating persisted vaults"));
        }
        if let (Some(ref pv), Some(ref sv)) = (&personal, &shop) {
            if pv.nostr_pubkey_hex64() == sv.nostr_pubkey_hex64() {
                return Err(DomainError::new(
                    ErrorCode::KeystoreUnavailable,
                    "app-runtime::security",
                    trace_id,
                )
                .with_detail("hydrated Shop vault pubkey must differ from Personal vault pubkey"));
            }
        }
        let mut p_slot = self.vault.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        let mut s_slot = self.shop_vault.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        if p_slot.is_some() || s_slot.is_some() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("cannot hydrate vaults after a vault is already loaded in session RAM"));
        }
        let auto_lock = self.auto_lock_seconds.load(Ordering::SeqCst);
        let mut personal = personal;
        let mut shop = shop;
        if let Some(ref mut pv) = personal {
            pv.set_auto_lock_seconds(auto_lock);
        }
        if let Some(ref mut sv) = shop {
            sv.set_auto_lock_seconds(auto_lock);
        }
        *p_slot = personal;
        *s_slot = shop;
        Ok(())
    }

    /// Rolls back a freshly provisioned RAM vault if atomic disk sealing fails (`SEC-M21-02`).
    pub fn rollback_unpersisted_vault(&self, slot: ProfileSlot) {
        let mu = match slot {
            ProfileSlot::Personal => &self.vault,
            ProfileSlot::Shop => &self.shop_vault,
        };
        let mut guard = mu
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = None;
    }

    #[must_use]
    pub fn web_auth_mode(&self) -> RuntimeWebAuthMode {
        self.web_auth_mode
            .lock()
            .map(|g| *g)
            .unwrap_or(RuntimeWebAuthMode::UnauthenticatedGate)
    }

    /// Generates and loads a brand-new separated identity vault into native session RAM.
    /// Strictly refused on Web (`OQ-008` / `DAG-04`: zero browser seed custody) and strictly
    /// refuses overwriting an already-loaded Personal vault (`SEC-M21-02`).
    pub fn provision_native_vault(
        &self,
        entropy: &dyn EntropyPort,
        initial_spend_pin: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        if self.is_web_surface {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("Web Companion cannot generate or store wallet seeds (zero IndexedDB custody)"));
        }
        {
            let slot = self.vault.lock().map_err(|_| {
                DomainError::new(
                    ErrorCode::KeystoreUnavailable,
                    "app-runtime::security",
                    trace_id,
                )
            })?;
            if slot.is_some() {
                return Err(DomainError::new(
                    ErrorCode::KeystoreUnavailable,
                    "app-runtime::security",
                    trace_id,
                )
                .with_detail("Personal vault is already provisioned; refusing overwrite"));
            }
        }
        let mut vault = SeparatedKeyVault::generate_new(entropy, initial_spend_pin, trace_id)?;
        vault.set_auto_lock_seconds(self.auto_lock_seconds.load(Ordering::SeqCst));
        let pubkey = vault.nostr_pubkey_hex64().to_string();
        let mut slot = self.vault.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        if slot.is_some() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("Personal vault is already provisioned; refusing overwrite"));
        }
        *slot = Some(vault);
        Ok(pubkey)
    }

    /// Generates and loads an independent Shop Treasury identity vault into native session RAM
    /// (`D5`, Decision A1, `SEC-P4S5-05`), enforcing `shop_pubkey != personal_pubkey`, zero Web
    /// custody, and strict overwrite refusal (`SEC-M21-02`).
    pub fn provision_shop_vault(
        &self,
        entropy: &dyn EntropyPort,
        initial_spend_pin: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        if self.is_web_surface {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("Web Companion cannot generate or store Shop wallet seeds"));
        }
        {
            let slot = self.shop_vault.lock().map_err(|_| {
                DomainError::new(
                    ErrorCode::KeystoreUnavailable,
                    "app-runtime::security",
                    trace_id,
                )
            })?;
            if slot.is_some() {
                return Err(DomainError::new(
                    ErrorCode::KeystoreUnavailable,
                    "app-runtime::security",
                    trace_id,
                )
                .with_detail("Shop vault is already provisioned; refusing overwrite"));
            }
        }
        let personal_pk = self
            .vault
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|v| v.nostr_pubkey_hex64().to_string()));
        let mut vault = SeparatedKeyVault::generate_new(entropy, initial_spend_pin, trace_id)?;
        vault.set_auto_lock_seconds(self.auto_lock_seconds.load(Ordering::SeqCst));
        let shop_pk = vault.nostr_pubkey_hex64().to_string();
        if personal_pk.as_deref() == Some(shop_pk.as_str()) {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("Shop vault pubkey must be strictly distinct from Personal vault pubkey"));
        }
        let mut slot = self.shop_vault.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        if slot.is_some() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("Shop vault is already provisioned; refusing overwrite"));
        }
        *slot = Some(vault);
        Ok(shop_pk)
    }

    #[must_use]
    pub fn has_loaded_shop_vault(&self) -> bool {
        !self.is_web_surface && self.shop_vault.lock().is_ok_and(|g| g.is_some())
    }

    #[must_use]
    pub fn loaded_shop_vault_pubkey(&self) -> Option<String> {
        if self.is_web_surface {
            return None;
        }
        self.shop_vault
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|v| v.nostr_pubkey_hex64().to_string()))
    }

    /// Returns the loaded native vault's canonical 64-char hex pubkey for `slot`, strictly failing
    /// closed with `ErrorCode::KeystoreUnavailable` when `slot == Shop` and `shop_vault` is `None`
    /// (`SEC-P4S5-CODE-03` — NEVER falls back to Personal vault!).
    pub fn loaded_slot_vault_pubkey(
        &self,
        slot: ProfileSlot,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        match slot {
            ProfileSlot::Personal => self.loaded_vault_pubkey(trace_id),
            ProfileSlot::Shop => {
                if self.is_web_surface {
                    return Err(DomainError::new(
                        ErrorCode::KeystoreUnavailable,
                        "app-runtime::security",
                        trace_id,
                    )
                    .with_detail("Web Companion has zero local key custody"));
                }
                let shop_guard = self.shop_vault.lock().map_err(|_| {
                    DomainError::new(
                        ErrorCode::KeystoreUnavailable,
                        "app-runtime::security",
                        trace_id,
                    )
                })?;
                let sv = shop_guard.as_ref().ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::KeystoreUnavailable,
                        "app-runtime::security",
                        trace_id,
                    )
                    .with_detail("Shop vault is not provisioned")
                })?;
                Ok(sv.nostr_pubkey_hex64().to_string())
            }
        }
    }

    #[must_use]
    pub fn slot_backup_state(&self, slot: ProfileSlot) -> WalletBackupState {
        match slot {
            ProfileSlot::Personal => self.wallet_backup_state(),
            ProfileSlot::Shop => {
                if self.is_web_surface {
                    return WalletBackupState::LockedUnbacked;
                }
                self.shop_vault
                    .lock()
                    .ok()
                    .and_then(|g| g.as_ref().map(SignerAndKeyCustodyPort::wallet_backup_state))
                    .unwrap_or(WalletBackupState::LockedUnbacked)
            }
        }
    }

    /// Reads zeroizing 12-word recovery phrase for the dedicated Shop vault (`SEC-P4S5-05`).
    pub fn shop_wallet_words_for_backup(
        &self,
        trace_id: &str,
    ) -> Result<WalletMnemonicWords, DomainError> {
        if self.is_web_surface {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("Web Companion has zero local key custody"));
        }
        let slot = self.shop_vault.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        let vault = slot.as_ref().ok_or_else(|| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("Shop vault is not provisioned")
        })?;
        vault.wallet_words_for_backup_display_guarded(self.clock.now_unix(), trace_id)
    }

    /// Completes the dedicated Shop vault's Decision A2 3-word backup verification quiz.
    pub fn verify_shop_backup_quiz(
        &self,
        word_indices: [usize; WALLET_BACKUP_QUIZ_WORDS],
        user_words: [&str; WALLET_BACKUP_QUIZ_WORDS],
        trace_id: &str,
    ) -> Result<WalletBackupState, DomainError> {
        if self.is_web_surface {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("Web Companion has zero local key custody"));
        }
        let slot = self.shop_vault.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        let vault = slot.as_ref().ok_or_else(|| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("Shop vault is not provisioned")
        })?;
        vault.verify_wallet_backup_quiz_with_trace(word_indices, user_words, trace_id)
    }

    /// Unlocks the dedicated Shop vault's independent Spend PIN session (`<= 300s`, `SEC-P4S5-05`).
    pub fn unlock_shop_spend_pin(&self, pin: &str, trace_id: &str) -> Result<String, DomainError> {
        if self.is_web_surface {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("Web Companion has zero local key custody"));
        }
        let slot = self.shop_vault.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        let vault = slot.as_ref().ok_or_else(|| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("Shop vault is not provisioned")
        })?;
        vault.verify_spend_pin_with_trace(pin, self.clock.now_unix(), trace_id)
    }

    /// Enforces dedicated vault availability + Decision A2 + active Spend PIN session for `slot`.
    /// CRITICAL (`SEC-P4S5-05`, `SEC-P4S5-CODE-03`): `ProfileSlot::Shop` strictly fails closed with
    /// `KeystoreUnavailable` when `shop_vault` is `None` and NEVER falls back to Personal Spend PIN!
    pub fn guard_slot_spend_pin(
        &self,
        slot: ProfileSlot,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        if self.is_web_surface {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("Web Companion has zero local key custody"));
        }
        let now = self.clock.now_unix();
        match slot {
            ProfileSlot::Shop => {
                let shop_guard = self.shop_vault.lock().map_err(|_| {
                    DomainError::new(
                        ErrorCode::KeystoreUnavailable,
                        "app-runtime::security",
                        trace_id,
                    )
                })?;
                let sv = shop_guard.as_ref().ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::KeystoreUnavailable,
                        "app-runtime::security",
                        trace_id,
                    )
                    .with_detail("Shop vault is not provisioned; refusing Personal Spend PIN fallback")
                })?;
                if sv.wallet_backup_state() != WalletBackupState::Active {
                    return Err(DomainError::new(
                        ErrorCode::WalletBackupRequired,
                        "app-runtime::security",
                        trace_id,
                    ));
                }
                if !sv.is_spend_pin_session_active(now) {
                    return Err(DomainError::new(
                        ErrorCode::PinLockedCooldown,
                        "app-runtime::security",
                        trace_id,
                    )
                    .with_detail("dedicated Shop Spend PIN session expired or locked"));
                }
                Ok(())
            }
            ProfileSlot::Personal => {
                let personal_guard = self.vault.lock().map_err(|_| {
                    DomainError::new(
                        ErrorCode::KeystoreUnavailable,
                        "app-runtime::security",
                        trace_id,
                    )
                })?;
                let pv = personal_guard.as_ref().ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::KeystoreUnavailable,
                        "app-runtime::security",
                        trace_id,
                    )
                })?;
                if pv.wallet_backup_state() != WalletBackupState::Active {
                    return Err(DomainError::new(
                        ErrorCode::WalletBackupRequired,
                        "app-runtime::security",
                        trace_id,
                    ));
                }
                if !pv.is_spend_pin_session_active(now) {
                    return Err(DomainError::new(
                        ErrorCode::PinLockedCooldown,
                        "app-runtime::security",
                        trace_id,
                    )
                    .with_detail("Spend PIN session expired or locked; re-authenticate"));
                }
                Ok(())
            }
        }
    }

    /// Signs a scope-validated Nostr event strictly using `shop_vault` for `ProfileSlot::Shop`
    /// (failing closed with `KeystoreUnavailable` when `shop_vault` is `None` — NEVER falling back
    /// to Personal `nsec`!) and `vault` for `ProfileSlot::Personal` (`SEC-P4S5-CODE-03`).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_and_validate_egress_event_for_slot(
        &self,
        slot: ProfileSlot,
        origin_scope: RelayScope,
        target_pool: RelayScope,
        known_private_community_relays: &[&str],
        kind: u16,
        tags: Vec<Vec<String>>,
        content: String,
        entropy: &dyn EntropyPort,
        trace_id: &str,
    ) -> Result<NostrEventEnvelope, DomainError> {
        match slot {
            ProfileSlot::Shop => {
                if self.is_web_surface {
                    return Err(DomainError::new(
                        ErrorCode::KeystoreUnavailable,
                        "app-runtime::security",
                        trace_id,
                    )
                    .with_detail("Web Companion has zero local key custody"));
                }
                let shop_guard = self.shop_vault.lock().map_err(|_| {
                    DomainError::new(
                        ErrorCode::KeystoreUnavailable,
                        "app-runtime::security",
                        trace_id,
                    )
                })?;
                let sv = shop_guard.as_ref().ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::KeystoreUnavailable,
                        "app-runtime::security",
                        trace_id,
                    )
                    .with_detail("Shop vault is not provisioned; refusing Personal nsec fallback")
                })?;
                let now = self.clock.now_unix();
                let unsigned_candidate = NostrEventEnvelope {
                    id: String::new(),
                    pubkey: sv.nostr_pubkey_hex64().to_string(),
                    created_at: now,
                    kind,
                    tags: tags.clone(),
                    content: content.clone(),
                    sig: String::new(),
                };
                validate_outbound_scope(
                    &unsigned_candidate,
                    origin_scope,
                    target_pool,
                    known_private_community_relays,
                    trace_id,
                )?;
                enforce_zero_gps_on_event(&unsigned_candidate, trace_id)?;
                sv.sign_nostr_event_with_aux(now, kind, tags, content, entropy, trace_id)
            }
            ProfileSlot::Personal => self.sign_and_validate_egress_event(
                origin_scope,
                target_pool,
                known_private_community_relays,
                kind,
                tags,
                content,
                entropy,
                trace_id,
            ),
        }
    }

    /// Pairs a Web Companion session via `NIP-46` bunker strictly requiring `NIP-44` encryption (`NEG-01`/`NEG-09`).
    pub fn pair_web_via_nip46(
        &self,
        encryption_scheme: &str,
        trace_id: &str,
    ) -> Result<RuntimeWebAuthMode, DomainError> {
        validate_encrypted_transport_version(encryption_scheme, trace_id)?;
        let mut mode = self.web_auth_mode.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        *mode = RuntimeWebAuthMode::Nip46MobileCompanion;
        Ok(*mode)
    }

    /// Connects a Web Companion `NIP-07` browser extension (falls back fail-closed to `UnauthenticatedGate` if absent).
    pub fn connect_web_nip07(
        &self,
        extension_present: bool,
        trace_id: &str,
    ) -> Result<RuntimeWebAuthMode, DomainError> {
        let mut mode = self.web_auth_mode.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        *mode = if extension_present {
            RuntimeWebAuthMode::Nip07BrowserExtension
        } else {
            RuntimeWebAuthMode::UnauthenticatedGate
        };
        Ok(*mode)
    }

    /// Immediately drops and zeroizes BOTH Personal and Shop in-memory vaults (even on poisoned mutex —
    /// `CR-P4S1-10`, `SEC-P4S5-05`) and resets Web Companion session to `UnauthenticatedGate`.
    pub fn lock_and_wipe_session(&self) {
        let mut slot = self
            .vault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = None;
        let mut shop_slot = self
            .shop_vault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *shop_slot = None;
        let mut mode = self
            .web_auth_mode
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *mode = RuntimeWebAuthMode::UnauthenticatedGate;
    }

    #[must_use]
    pub fn has_loaded_vault(&self) -> bool {
        self.vault.lock().is_ok_and(|g| g.is_some())
    }

    #[must_use]
    pub fn wallet_backup_state(&self) -> WalletBackupState {
        self.vault
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(SignerAndKeyCustodyPort::wallet_backup_state))
            .unwrap_or(WalletBackupState::LockedUnbacked)
    }

    /// Generates 3 distinct 0-based word indices in `0..12` via `SeparatedKeyVault` (`SEC-P4S1-13`).
    /// Requires a loaded native vault; strictly fails closed on Web (`KeystoreUnavailable`).
    pub fn generate_backup_quiz_indices(
        &self,
        entropy: &dyn EntropyPort,
        trace_id: &str,
    ) -> Result<[usize; WALLET_BACKUP_QUIZ_WORDS], DomainError> {
        self.guard_native_loaded_vault(trace_id)?;
        Ok(SeparatedKeyVault::generate_backup_quiz_indices(entropy))
    }

    /// Enforces native surface + loaded session vault (fails closed on Web or post-wipe).
    pub fn guard_native_loaded_vault(&self, trace_id: &str) -> Result<(), DomainError> {
        let _ = self.loaded_vault_pubkey(trace_id)?;
        Ok(())
    }

    /// Returns the loaded native vault's canonical 64-char hex pubkey, failing closed on Web or
    /// unloaded/wiped vaults with `ErrorCode::KeystoreUnavailable` (`SEC-P4S4-02`).
    pub fn loaded_vault_pubkey(&self, trace_id: &str) -> Result<String, DomainError> {
        if self.is_web_surface {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("Web Companion has zero local key custody"));
        }
        let slot = self.vault.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        let vault = slot.as_ref().ok_or_else(|| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("native key vault is not provisioned or session was wiped")
        })?;
        Ok(vault.nostr_pubkey_hex64().to_string())
    }

    /// Enforces that the currently loaded native vault pubkey matches `shop_pubkey` (`SEC-P4S4-02`).
    pub fn guard_vault_owner_pubkey(
        &self,
        shop_pubkey: &str,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let loaded = self.loaded_vault_pubkey(trace_id)?;
        if loaded != shop_pubkey {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("caller vault pubkey does not match target shop_pubkey"));
        }
        Ok(())
    }

    /// Reads the zeroizing 12-word recovery phrase (`WalletMnemonicWords` — `CR-P4S1-10` & `SEC-P4S1-08`).
    /// Allowed during initial `LockedUnbacked` onboarding; requires active Spend PIN once `Active`!
    pub fn wallet_words_for_backup(
        &self,
        trace_id: &str,
    ) -> Result<WalletMnemonicWords, DomainError> {
        let slot = self.vault.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        let vault = slot.as_ref().ok_or_else(|| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        vault.wallet_words_for_backup_display_guarded(self.clock.now_unix(), trace_id)
    }

    /// Decision A2 interactive 3-word backup quiz unlocking `LockedUnbacked -> Active`.
    pub fn verify_wallet_backup_quiz(
        &self,
        word_indices: [usize; WALLET_BACKUP_QUIZ_WORDS],
        user_words: [&str; WALLET_BACKUP_QUIZ_WORDS],
        trace_id: &str,
    ) -> Result<WalletBackupState, DomainError> {
        let slot = self.vault.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        let vault = slot.as_ref().ok_or_else(|| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        vault.verify_wallet_backup_quiz_with_trace(word_indices, user_words, trace_id)
    }

    /// Exports Part 2 canonical NIP-49 `ncryptsec1...` card (`0` wallet seed bytes; PIN-gated once `Active`).
    pub fn export_nostr_backup_card(
        &self,
        passphrase: &str,
        entropy: &dyn EntropyPort,
        log_n: u8,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let slot = self.vault.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        let vault = slot.as_ref().ok_or_else(|| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        vault.export_encrypted_nostr_card(
            passphrase,
            entropy,
            log_n,
            self.clock.now_unix(),
            trace_id,
        )
    }

    /// Unlocks Spend PIN for the configured auto-lock window using the runtime's injected `ClockPort` (`SEC-P4S1-03`).
    pub fn unlock_spend_pin(&self, pin: &str, trace_id: &str) -> Result<String, DomainError> {
        let slot = self.vault.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        let vault = slot.as_ref().ok_or_else(|| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        vault.verify_spend_pin_with_trace(pin, self.clock.now_unix(), trace_id)
    }

    /// Updates Spend PIN auto-lock timeout (`60..=900` s) across Personal & Shop vaults (`ADR-0006` §11.2 #1).
    pub fn set_auto_lock_seconds(&self, seconds: u64) {
        let clamped = seconds.clamp(60, 900);
        self.auto_lock_seconds.store(clamped, Ordering::SeqCst);
        if let Ok(mut guard) = self.vault.lock() {
            if let Some(ref mut v) = *guard {
                v.set_auto_lock_seconds(clamped);
            }
        }
        if let Ok(mut guard) = self.shop_vault.lock() {
            if let Some(ref mut v) = *guard {
                v.set_auto_lock_seconds(clamped);
            }
        }
    }

    /// Changes the Spend PIN for `slot` (`Personal` or `Shop`) after verifying `current_pin` through
    /// the 5-attempt exponential backoff lock (`ADR-0006` §11.2 #2). Strictly forbidden on Web!
    pub fn change_spend_pin(
        &self,
        slot: ProfileSlot,
        current_pin: &str,
        new_pin: &str,
        entropy: &dyn EntropyPort,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        if self.is_web_surface {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("Web Companion has zero local key custody"));
        }
        let mu = match slot {
            ProfileSlot::Personal => &self.vault,
            ProfileSlot::Shop => &self.shop_vault,
        };
        let mut guard = mu.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        let vault = guard.as_mut().ok_or_else(|| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("target vault is not provisioned")
        })?;
        vault.change_spend_pin_with_trace(
            current_pin,
            new_pin,
            self.clock.now_unix(),
            entropy,
            trace_id,
        )
    }

    /// Atomically restores a previously exported vault record into RAM if encrypted SQLite sealing
    /// fails during `change_spend_pin` (`ADR-0006` §11.2 #2).
    pub(crate) fn rollback_vault_slot(
        &self,
        slot: ProfileSlot,
        previous: PersistedVaultRecord,
        trace_id: &str,
    ) {
        if let Ok(mut restored) = SeparatedKeyVault::from_persisted_record(previous, trace_id) {
            restored.set_auto_lock_seconds(self.auto_lock_seconds.load(Ordering::SeqCst));
            let mu = match slot {
                ProfileSlot::Personal => &self.vault,
                ProfileSlot::Shop => &self.shop_vault,
            };
            let mut guard = mu
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some(restored);
        }
    }

    /// Enforces native-surface custody boundary and Decision A2 `Active` backup state
    /// without requiring a synthetic positive amount (e.g. `ReconcilePendingPayment`).
    pub fn guard_wallet_native_active(&self, trace_id: &str) -> Result<(), DomainError> {
        if self.is_web_surface {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail(
                "Web Companion has zero wallet seed custody; wallet operations disabled on web",
            ));
        }
        if self.wallet_backup_state() != WalletBackupState::Active {
            return Err(DomainError::new(
                ErrorCode::WalletBackupRequired,
                "app-runtime::security",
                trace_id,
            ));
        }
        Ok(())
    }

    /// Enforces Decision A2 + Web seed prohibition BEFORE any Receive invoice generation.
    pub fn guard_wallet_receive(&self, amount_sats: u64, trace_id: &str) -> Result<(), DomainError> {
        if self.is_web_surface {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("Web Companion has zero wallet seed custody; receive disabled on web"));
        }
        if amount_sats == 0 {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("receive amount must be > 0 sats"));
        }
        if self.wallet_backup_state() != WalletBackupState::Active {
            return Err(DomainError::new(
                ErrorCode::WalletBackupRequired,
                "app-runtime::security",
                trace_id,
            ));
        }
        Ok(())
    }

    /// Enforces Decision A2 + active Spend PIN session (`<= 300s` via injected `ClockPort`) BEFORE any outbound payment.
    pub fn guard_wallet_send(&self, amount_sats: u64, trace_id: &str) -> Result<(), DomainError> {
        self.guard_wallet_receive(amount_sats, trace_id)?;
        let slot = self.vault.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        let vault = slot.as_ref().ok_or_else(|| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        if !vault.is_spend_pin_session_active(self.clock.now_unix()) {
            return Err(DomainError::new(
                ErrorCode::PinLockedCooldown,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("Spend PIN session expired or locked; re-authenticate"));
        }
        Ok(())
    }

    /// Signs a `NIP-42` `AUTH` envelope with strict relay-match enforcement (`NEG-02`).
    pub fn sign_nip42_auth(
        &self,
        connected_relay_url: &str,
        declared_relay_url: &str,
        challenge: &str,
        trace_id: &str,
    ) -> Result<NostrEventEnvelope, DomainError> {
        let slot = self.vault.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        let vault = slot.as_ref().ok_or_else(|| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        vault.sign_nip42_auth_with_trace(
            connected_relay_url,
            declared_relay_url,
            challenge,
            self.clock.now_unix(),
            trace_id,
        )
    }

    /// Pre-validates Scope Firewall rules (`NIP-70`, `NIP-04` ban) BEFORE side-channel hardened
    /// BIP-340 Schnorr signing with fresh `aux_rand` (`CR-P4S1-10`, `SEC-P4S4-07`).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_and_validate_egress_event(
        &self,
        origin_scope: RelayScope,
        target_pool: RelayScope,
        known_private_community_relays: &[&str],
        kind: u16,
        tags: Vec<Vec<String>>,
        content: String,
        entropy: &dyn EntropyPort,
        trace_id: &str,
    ) -> Result<NostrEventEnvelope, DomainError> {
        let slot = self.vault.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        let vault = slot.as_ref().ok_or_else(|| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        let now = self.clock.now_unix();
        // Validate Scope Firewall BEFORE touching the Schnorr signing key!
        let unsigned_candidate = NostrEventEnvelope {
            id: String::new(),
            pubkey: vault.nostr_pubkey_hex64().to_string(),
            created_at: now,
            kind,
            tags: tags.clone(),
            content: content.clone(),
            sig: String::new(),
        };
        validate_outbound_scope(
            &unsigned_candidate,
            origin_scope,
            target_pool,
            known_private_community_relays,
            trace_id,
        )?;
        enforce_zero_gps_on_event(&unsigned_candidate, trace_id)?;
        vault.sign_nostr_event_with_aux(now, kind, tags, content, entropy, trace_id)
    }

    /// Creates a spec-compliant `NIP-59` Gift Wrap (`kind:1059` -> `kind:13` Seal -> unsigned `rumor`)
    /// encrypted under `NIP-44 v2`, strictly failing closed on Web or when the vault is locked/unloaded (`CRIT-02`).
    pub fn create_nip59_gift_wrap(
        &self,
        rumor: &NostrEventEnvelope,
        recipient_pubkey: &str,
        now_unix: i64,
        entropy: &dyn EntropyPort,
        trace_id: &str,
    ) -> Result<NostrEventEnvelope, DomainError> {
        if self.is_web_surface {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("Web Companion has zero local key custody for NIP-59 gift wrap"));
        }
        let slot = self.vault.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        let vault = slot.as_ref().ok_or_else(|| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("native key vault is locked or unloaded")
        })?;
        vault.create_nip59_gift_wrap_with_trace(rumor, recipient_pubkey, now_unix, entropy, trace_id)
    }

    /// Unwraps and cryptographically verifies an inbound `NIP-59` Gift Wrap (`kind:1059`) addressed
    /// to the loaded Personal vault, failing closed on Web, locked/unloaded vault, tampered HMAC/sig,
    /// or `rumor.pubkey != seal.pubkey` impersonation (`CRIT-02`).
    pub fn unwrap_nip59_gift_wrap(
        &self,
        gift_wrap: &NostrEventEnvelope,
        trace_id: &str,
    ) -> Result<UnwrappedNip59Rumor, DomainError> {
        if self.is_web_surface {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("Web Companion has zero local key custody for NIP-59 unwrap"));
        }
        let slot = self.vault.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
        })?;
        let vault = slot.as_ref().ok_or_else(|| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("native key vault is locked or unloaded")
        })?;
        vault.unwrap_nip59_gift_wrap_with_trace(gift_wrap, trace_id)
    }

    /// Delegates Merchant POS action guard (`NEG-06`/`NEG-08`).
    pub fn verify_pos_action(
        &self,
        actor_role: CommunityRole,
        delegation_active: bool,
        op: MerchantOperation,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        check_merchant_staff_operation(actor_role, delegation_active, op, trace_id)
    }

    /// Anti-swap merchant payout target + 72h freshness check (`NEG-03`).
    pub fn verify_merchant_payment_target(
        &self,
        pinned_owner_target: &str,
        presented_target: &str,
        target_updated_at_unix: i64,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        check_merchant_payout_target_change(
            pinned_owner_target,
            presented_target,
            target_updated_at_unix,
            self.clock.now_unix(),
            trace_id,
        )
    }

    /// Zero-GPS 7-field directory card gate (`NEG-05`).
    pub fn verify_directory_card(
        &self,
        card: &DirectoryCard7Fields,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        validate_directory_card(card, trace_id)
    }

    /// R1.1 AI Privacy Firewall pre-egress guard (`NEG-14`).
    pub fn verify_ai_request(&self, request: &AiAssistantRequest) -> Result<(), DomainError> {
        validate_ai_assistant_egress(request)
    }

    /// R3.3 16-class telemetry redactor returning `ErrorCode::TelemetryRedactionBreach` on any detected secret/PII.
    pub fn guard_telemetry_text(&self, raw: &str, trace_id: &str) -> Result<String, DomainError> {
        let outcome = scrub_text_value(raw);
        if outcome.had_leak() {
            return Err(DomainError::new(
                ErrorCode::TelemetryRedactionBreach,
                "app-runtime::security",
                trace_id,
            )
            .with_detail("R3.3 secret/PII class intercepted prior to telemetry egress"));
        }
        Ok(outcome.scrubbed)
    }
}
