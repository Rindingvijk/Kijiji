//! ADR-0006 §11 Tab 5 Workshop Toolbox & Tab 6 Samsung-Style Settings (`crates/app-runtime/src/workshop_settings.rs`).
//!
//! Enforces:
//! - Role-gated 2-column Workshop Toolbox (`LoadWorkshopTools`) with fail-closed `allowed_roles` intersection,
//!   hidden-by-default `Local AI Assistant` (`ai_enabled == false` in live communities), and Board-signed
//!   `kind:30078` (`d = "kijiji-workshop-tools"`, `NIP-70` `["-"]`) external tool links (`SEC-EXP-05`).
//! - `90 s` Physical QR Neighbor Invites (`IssuePhysicalQrInvite`): strictly `Neighbor+` (denies `Tourist`
//!   and `ProbationMember`), `pqr_<32hex>` CSPRNG nonce via `EntropyPort`, max `1` active nonce per inviter.
//! - `DAG-02` / `SEC-EXP-03` isolated `Local AI Assistant` (`AskLocalAiHelper`): zero vault/wallet/DM/private-channel
//!   access, prompt scrubbed with R3.3 redaction, plain non-clickable text output only.
//! - Encrypted `NS_APP_STATE` / `"settings_prefs_v1"` persistence (`0` new SQL migrations) for notifications,
//!   quiet hours, and Spend PIN `auto_lock_seconds` (`{60, 300, 900}`).
//! - Atomic Spend PIN rotation (`ChangeSpendPin`), wallet-preserving `LeaveActiveCommunity`,
//!   double-confirmed full device wipe (`ResetDeviceToOnboarding`), and R3.3 PII-free `BuildSafeDiagnostics`.

use super::{
    security::NS_APP_STATE, stamp_trace, AppRuntime, CommunityRegistryState, SyncRuntimeTracker,
    APP_STATE_KEY_SETTINGS_PREFS,
};
use core_protocol_engine::{
    classroom::reject_raw_html_or_script,
    handles_and_profiles::{has_forbidden_control_or_bidi, is_canonical_hex64},
    nip42::canonicalize_wss_relay_url,
    workshop::{
        can_role_access_workshop_tool, can_role_issue_physical_qr, check_workshop_manifest_write,
        sanitize_ai_plain_text_response, validate_auto_lock_seconds, validate_external_tool_url,
        KIND_WORKSHOP_MANIFEST, MAX_AI_PROMPT_BYTES, MAX_WORKSHOP_EXTERNAL_TOOLS,
        PHYSICAL_QR_TTL_SECONDS, WORKSHOP_MANIFEST_D_TAG,
    },
};
use core_redaction::{contains_gps_pattern, scrub_text_value};
use core_types::{
    BitcoinNetwork, CommunityRole, DomainError, ErrorCode, NostrEventEnvelope, ProfileSlot,
    SPEND_PIN_AUTOLOCK_SECONDS,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

const MAX_TOOL_TITLE_CHARS: usize = 64;
const MAX_TOOL_SUBTITLE_CHARS: usize = 120;
const MAX_HOUSE_RULES_CHARS: usize = 2_000;
const MAX_MARKET_SCHEDULE_CHARS: usize = 500;
const MAX_STEWARDS_IN_INFO: usize = 24;
const AI_HELPER_DISCLAIMER: &str =
    "Plain-text community helper · Zero wallet, key, or DM access.";

/// Canonical icon IDs allowed for Board-authored Workshop external tool tiles (`ADR-0006` §11.1 #1).
const ALLOWED_WORKSHOP_ICON_IDS: &[&str] = &[
    "qrCode",
    "sparkle",
    "info",
    "globe",
    "compass",
    "calendar",
    "storefront",
    "bookOpen",
    "shieldCheck",
    "megaphone",
    "users",
    "wrench",
    "link",
    "bitcoin",
];

// =========================================================================
// Wire DTOs (`ADR-0006` §11)
// =========================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkshopToolDto {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub icon_id: String,
    /// `"builtin_drawer"` | `"external_link"`
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drawer_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    pub allowed_roles: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkshopStewardDto {
    pub pubkey: String,
    pub display_name: String,
    pub role: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkshopCommunityInfoDto {
    pub community_id: String,
    pub community_name: String,
    pub house_rules: String,
    pub market_schedule: String,
    pub stewards: Vec<WorkshopStewardDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadWorkshopToolsResponseDto {
    pub ai_enabled: bool,
    pub tools: Vec<WorkshopToolDto>,
    pub community_info: WorkshopCommunityInfoDto,
    pub active_role: String,
    pub can_issue_physical_qr: bool,
}

/// Encrypted persisted & wire settings preferences (`NS_APP_STATE` / `"settings_prefs_v1"`, `0` new SQL migrations).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsPreferencesDto {
    #[serde(default = "default_true")]
    pub notifications_enabled: bool,
    #[serde(default = "default_true")]
    pub notify_chats: bool,
    #[serde(default = "default_true")]
    pub notify_payments: bool,
    #[serde(default = "default_true")]
    pub notify_announcements: bool,
    #[serde(default = "default_true")]
    pub notify_market: bool,
    #[serde(default = "default_true")]
    pub notify_classroom: bool,
    #[serde(default = "default_true")]
    pub hide_lockscreen_preview: bool,
    #[serde(default)]
    pub quiet_hours_enabled: bool,
    #[serde(default = "default_quiet_start_hour")]
    pub quiet_start_hour: u8,
    #[serde(default = "default_quiet_end_hour")]
    pub quiet_end_hour: u8,
    #[serde(default = "default_auto_lock_seconds")]
    pub auto_lock_seconds: u64,
    #[serde(default = "default_language_code")]
    pub language_code: String,
    #[serde(default = "default_show_dock_labels")]
    pub show_dock_labels: bool,
}

const fn default_true() -> bool {
    true
}

fn default_language_code() -> String {
    "en".to_string()
}

const fn default_show_dock_labels() -> bool {
    false
}

#[must_use]
fn is_allowed_language_code(code: &str) -> bool {
    matches!(code, "en" | "fr" | "sw" | "ur")
}

const fn default_quiet_start_hour() -> u8 {
    22
}

const fn default_quiet_end_hour() -> u8 {
    7
}

const fn default_auto_lock_seconds() -> u64 {
    SPEND_PIN_AUTOLOCK_SECONDS
}

impl Default for SettingsPreferencesDto {
    fn default() -> Self {
        Self {
            notifications_enabled: true,
            notify_chats: true,
            notify_payments: true,
            notify_announcements: true,
            notify_market: true,
            notify_classroom: true,
            hide_lockscreen_preview: true,
            quiet_hours_enabled: false,
            quiet_start_hour: default_quiet_start_hour(),
            quiet_end_hour: default_quiet_end_hour(),
            auto_lock_seconds: SPEND_PIN_AUTOLOCK_SECONDS,
            language_code: default_language_code(),
            show_dock_labels: default_show_dock_labels(),
        }
    }
}

/// Partial update bundle for `RuntimeCommand::UpdateSettingsPreferences`.
#[derive(Debug, Clone, Default)]
pub(crate) struct UpdateSettingsPreferencesParams {
    pub notifications_enabled: Option<bool>,
    pub notify_chats: Option<bool>,
    pub notify_payments: Option<bool>,
    pub notify_announcements: Option<bool>,
    pub notify_market: Option<bool>,
    pub notify_classroom: Option<bool>,
    pub hide_lockscreen_preview: Option<bool>,
    pub quiet_hours_enabled: Option<bool>,
    pub quiet_start_hour: Option<u8>,
    pub quiet_end_hour: Option<u8>,
    pub auto_lock_seconds: Option<u64>,
    pub language_code: Option<String>,
    pub show_dock_labels: Option<bool>,
}

// =========================================================================
// Volatile Community-Scoped Workshop State (`ADR-0006` §11.1)
// =========================================================================

#[derive(Clone)]
struct StoredExternalTool {
    id: String,
    title: String,
    subtitle: String,
    icon_id: String,
    url: String,
    allowed_roles: Vec<CommunityRole>,
}

impl StoredExternalTool {
    fn zeroize_fields(&mut self) {
        self.id.zeroize();
        self.title.zeroize();
        self.subtitle.zeroize();
        self.icon_id.zeroize();
        self.url.zeroize();
        self.allowed_roles.clear();
    }
}

struct ActivePhysicalQrNonce {
    token: String,
    issued_at_unix: i64,
    expires_at_unix: i64,
}

impl ActivePhysicalQrNonce {
    fn zeroize_fields(&mut self) {
        self.token.zeroize();
        self.issued_at_unix = 0;
        self.expires_at_unix = 0;
    }
}

impl Drop for ActivePhysicalQrNonce {
    fn drop(&mut self) {
        self.zeroize_fields();
    }
}

#[derive(Default)]
pub(crate) struct WorkshopRuntimeState {
    pub ai_enabled: bool,
    pub ai_allowed_roles: Vec<CommunityRole>,
    pub house_rules: String,
    pub market_schedule: String,
    pub stewards: Vec<WorkshopStewardDto>,
    external_tools: Vec<StoredExternalTool>,
    active_physical_qr: Option<ActivePhysicalQrNonce>,
    manifest_created_at_unix: i64,
    manifest_event_id: String,
    /// Authoritative Board/Owner pubkeys per `community_id` registered strictly from trusted runtime
    /// state (e.g., NIP-11 / verified roster — NEVER self-asserted event tags, `SEC-S11-01`).
    trusted_board_pubkeys: BTreeMap<String, BTreeSet<String>>,
}

impl WorkshopRuntimeState {
    pub(crate) fn clear_active_community_projection(&mut self) {
        self.ai_enabled = false;
        self.ai_allowed_roles.clear();
        self.house_rules.zeroize();
        self.market_schedule.zeroize();
        for s in &mut self.stewards {
            s.pubkey.zeroize();
            s.display_name.zeroize();
            s.role.zeroize();
        }
        self.stewards.clear();
        for t in &mut self.external_tools {
            t.zeroize_fields();
        }
        self.external_tools.clear();
        if let Some(ref mut qr) = self.active_physical_qr {
            qr.zeroize_fields();
        }
        self.active_physical_qr = None;
        self.manifest_created_at_unix = 0;
        self.manifest_event_id.zeroize();
    }

    pub(crate) fn zeroize_and_clear(&mut self) {
        self.clear_active_community_projection();
        self.trusted_board_pubkeys.clear();
    }
}

#[derive(Deserialize)]
struct WorkshopManifestJson {
    #[serde(default)]
    ai_enabled: bool,
    #[serde(default)]
    ai_allowed_roles: Vec<String>,
    #[serde(default)]
    house_rules: Option<String>,
    #[serde(default)]
    market_schedule: Option<String>,
    #[serde(default)]
    stewards: Vec<WorkshopManifestStewardJson>,
    #[serde(default)]
    tools: Vec<WorkshopManifestToolJson>,
}

#[derive(Deserialize)]
struct WorkshopManifestStewardJson {
    pubkey: String,
    display_name: String,
    role: String,
}

#[derive(Deserialize)]
struct WorkshopManifestToolJson {
    id: String,
    title: String,
    #[serde(default)]
    subtitle: String,
    #[serde(default)]
    icon_id: String,
    url: String,
    #[serde(default)]
    allowed_roles: Vec<String>,
}

fn sanitize_plain_field(raw: &str, max_chars: usize, allow_newlines: bool) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let norm = if allow_newlines {
        trimmed.replace(['\r', '\t'], " ")
    } else {
        trimmed.to_string()
    };
    if has_forbidden_control_or_bidi(&norm, allow_newlines)
        || reject_raw_html_or_script(&norm, "workshop-sanitize").is_err()
        || contains_gps_pattern(&norm.to_ascii_lowercase())
    {
        return None;
    }
    let out: String = if norm.chars().count() <= max_chars {
        norm
    } else {
        norm.chars().take(max_chars).collect()
    };
    Some(out)
}

fn parse_role_tags_strict(raw_roles: &[String]) -> Vec<CommunityRole> {
    let mut out = Vec::new();
    for raw in raw_roles {
        if let Some(role) = CommunityRole::from_tag_str(raw.trim()) {
            if !out.contains(&role) {
                out.push(role);
            }
        }
    }
    out
}

fn extract_domain_from_https_url(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.split_once(':').map(|(h, _)| h).unwrap_or(authority);
    (!host.is_empty()).then(|| host.to_string())
}

fn sanitize_diag_token(raw: Option<&str>, fallback: &str, max_chars: usize) -> String {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return fallback.to_string();
    };
    let clean: String = val
        .chars()
        .filter(|c| c.is_ascii_graphic() && !matches!(c, '<' | '>' | '"' | '\'' | '\\'))
        .take(max_chars)
        .collect();
    if clean.is_empty() {
        fallback.to_string()
    } else {
        clean
    }
}

/// RFC-3986 percent-encoding for URI query parameter values (`SEC-S11-04`).
fn percent_encode_rfc3986_query_value(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() + 16);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Extra defense-in-depth scrub stripping any accidental `npub1...`, 64-hex, or invite/pairing
/// token prefixes (`pqr_`, `pop_`, `adm_`, `pos_`) from diagnostics (`SEC-S11-03`).
fn scrub_pubkeys_from_diagnostics(text: &str) -> String {
    let mut lines = Vec::new();
    for line in text.lines() {
        let mut words = Vec::new();
        for tok in line.split_whitespace() {
            let lower = tok.to_ascii_lowercase();
            let has_npub = lower.contains("npub1");
            let has_token_prefix = ["pqr_", "pop_", "adm_", "pos_"]
                .iter()
                .any(|p| lower.contains(p));
            let has_hex64 = lower
                .split(|c: char| !c.is_ascii_hexdigit())
                .any(|seg| seg.len() >= 64);
            if has_npub || has_token_prefix || has_hex64 {
                words.push("<REDACTED_R3_3>");
            } else {
                words.push(tok);
            }
        }
        lines.push(words.join(" "));
    }
    lines.join("\n")
}

impl AppRuntime {
    pub(crate) fn reset_workshop_state(&self) {
        let mut guard = self
            .workshop
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clear_active_community_projection();
    }

    /// Registers authoritative Board/Owner pubkeys for `community_id` strictly from trusted
    /// runtime state (NIP-11 / verified roster) for `SEC-S11-01` `kind:30078` verification.
    pub fn register_trusted_workshop_board_pubkeys(
        &self,
        community_id: &str,
        pubkeys: &[String],
    ) {
        let cid = community_id.trim();
        if cid.is_empty() {
            return;
        }
        if let Ok(mut ws) = self.workshop.lock() {
            let entry = ws.trusted_board_pubkeys.entry(cid.to_string()).or_default();
            for pk in pubkeys {
                let clean = pk.trim();
                if is_canonical_hex64(clean) {
                    entry.insert(clean.to_string());
                }
            }
        }
    }

    pub(crate) fn wipe_workshop_and_settings_state(&self) {
        {
            let mut guard = self
                .workshop
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.zeroize_and_clear();
        }
        {
            let mut prefs = self
                .settings_prefs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *prefs = SettingsPreferencesDto::default();
        }
        self.security
            .set_auto_lock_seconds(SPEND_PIN_AUTOLOCK_SECONDS);
    }

    pub(crate) fn persist_settings_prefs_if_configured(
        &self,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        if !self.is_native_storage_configured() {
            return Ok(());
        }
        let snapshot = self
            .settings_prefs
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .clone();
        let bytes = serde_json::to_vec(&snapshot).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode settings_prefs_v1")
        })?;
        self.persistence_port()
            .put(NS_APP_STATE, APP_STATE_KEY_SETTINGS_PREFS, bytes)
            .map_err(|err| stamp_trace(err, trace_id))
    }

    pub(crate) fn hydrate_settings_prefs(
        &self,
        mut persisted: SettingsPreferencesDto,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        if persisted.quiet_start_hour > 23 {
            persisted.quiet_start_hour = default_quiet_start_hour();
        }
        if persisted.quiet_end_hour > 23 {
            persisted.quiet_end_hour = default_quiet_end_hour();
        }
        if validate_auto_lock_seconds(persisted.auto_lock_seconds, trace_id).is_err() {
            persisted.auto_lock_seconds = SPEND_PIN_AUTOLOCK_SECONDS;
        }
        let norm_lang = persisted.language_code.trim().to_ascii_lowercase();
        if is_allowed_language_code(&norm_lang) {
            persisted.language_code = norm_lang;
        } else {
            persisted.language_code = default_language_code();
        }
        let auto_lock = persisted.auto_lock_seconds;
        {
            let mut guard = self.settings_prefs.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            *guard = persisted;
        }
        self.security.set_auto_lock_seconds(auto_lock);
        Ok(())
    }

    // =========================================================================
    // Inbound Synced `kind:30078` Board Workshop Manifest (`ADR-0006` §11.1 #3)
    // =========================================================================

    pub(crate) fn ingest_synced_workshop_manifest_30078(
        &self,
        ev: &NostrEventEnvelope,
        trace_id: &str,
    ) -> bool {
        if ev.kind != KIND_WORKSHOP_MANIFEST
            || ev.first_tag_value("d") != Some(WORKSHOP_MANIFEST_D_TAG)
            || !ev.has_nip70_protected_tag()
            || !is_canonical_hex64(&ev.pubkey)
        {
            return false;
        }
        let (active_comm, known_private_origins) = match self.communities.lock() {
            Ok(g) => (g.active(), g.known_private_origins()),
            Err(_) => return false,
        };
        if active_comm.community_id.is_empty() {
            return false;
        }

        // SEC-S11-01 & CR Blocking #2: NEVER trust a caller-forged `author_role` tag or default
        // arbitrary pubkeys to `BoardAdmin`! Derive authoritative Board/Owner authority strictly
        // from trusted runtime state (own Personal key iff `active_comm.role` is Owner/BoardAdmin,
        // verified NIP-11 `authoritative_lnurl_nostr_pubkey`, or trusted `trusted_board_pubkeys`).
        if let Some(raw_role_tag) = ev.first_tag_value("author_role") {
            let parsed = CommunityRole::from_tag_str(raw_role_tag.trim());
            if !matches!(parsed, Some(CommunityRole::Owner | CommunityRole::BoardAdmin)) {
                return false;
            }
        }
        let own_pk = self.security.loaded_vault_pubkey(trace_id).ok();
        let is_registered_board_pk = self
            .workshop
            .lock()
            .ok()
            .and_then(|ws| {
                ws.trusted_board_pubkeys
                    .get(&active_comm.community_id)
                    .map(|set| set.contains(&ev.pubkey))
            })
            .unwrap_or(false);

        let authoritative_roles: Vec<CommunityRole> =
            if own_pk.as_deref() == Some(ev.pubkey.as_str()) {
                vec![active_comm.role]
            } else if active_comm.authoritative_lnurl_nostr_pubkey.as_deref()
                == Some(ev.pubkey.as_str())
            {
                vec![CommunityRole::Owner]
            } else if is_registered_board_pk {
                vec![CommunityRole::BoardAdmin]
            } else {
                return false;
            };

        if check_workshop_manifest_write(ev, &authoritative_roles, trace_id).is_err() {
            return false;
        }

        let Ok(manifest) = serde_json::from_str::<WorkshopManifestJson>(&ev.content) else {
            return false;
        };

        let mut blocked_hosts = known_private_origins;
        if !active_comm.blossom_url.is_empty() {
            blocked_hosts.push(active_comm.blossom_url.clone());
        }
        if !active_comm.relay_url.is_empty() {
            blocked_hosts.push(active_comm.relay_url.clone());
        }

        let mut parsed_tools: Vec<StoredExternalTool> = Vec::new();
        for raw_tool in manifest.tools.into_iter().take(MAX_WORKSHOP_EXTERNAL_TOOLS) {
            let clean_id = raw_tool.id.trim();
            if clean_id.is_empty()
                || clean_id.len() > 64
                || !clean_id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
                || parsed_tools.iter().any(|t| t.id == clean_id)
            {
                continue;
            }
            let Some(title) = sanitize_plain_field(&raw_tool.title, MAX_TOOL_TITLE_CHARS, false)
            else {
                continue;
            };
            let subtitle = if raw_tool.subtitle.trim().is_empty() {
                String::new()
            } else {
                match sanitize_plain_field(&raw_tool.subtitle, MAX_TOOL_SUBTITLE_CHARS, false) {
                    Some(s) => s,
                    None => continue,
                }
            };
            let allowed_roles = parse_role_tags_strict(&raw_tool.allowed_roles);
            if allowed_roles.is_empty() {
                continue;
            }
            let Ok(clean_url) = validate_external_tool_url(&raw_tool.url, &blocked_hosts, trace_id)
            else {
                continue;
            };
            let icon_id = if ALLOWED_WORKSHOP_ICON_IDS.contains(&raw_tool.icon_id.trim()) {
                raw_tool.icon_id.trim().to_string()
            } else {
                "globe".to_string()
            };
            parsed_tools.push(StoredExternalTool {
                id: clean_id.to_string(),
                title,
                subtitle,
                icon_id,
                url: clean_url,
                allowed_roles,
            });
        }

        let mut parsed_stewards: Vec<WorkshopStewardDto> = Vec::new();
        for stw in manifest.stewards.into_iter().take(MAX_STEWARDS_IN_INFO) {
            let pk = stw.pubkey.trim();
            if !is_canonical_hex64(pk) {
                continue;
            }
            let Some(role) = CommunityRole::from_tag_str(stw.role.trim()) else {
                continue;
            };
            if !role.is_steward() {
                continue;
            }
            let Some(name) = sanitize_plain_field(&stw.display_name, 64, false) else {
                continue;
            };
            parsed_stewards.push(WorkshopStewardDto {
                pubkey: pk.to_string(),
                display_name: name,
                role: role.as_tag_str().to_string(),
            });
        }

        let ai_allowed_roles = parse_role_tags_strict(&manifest.ai_allowed_roles);
        let house_rules = manifest
            .house_rules
            .as_deref()
            .and_then(|s| sanitize_plain_field(s, MAX_HOUSE_RULES_CHARS, true))
            .unwrap_or_default();
        let market_schedule = manifest
            .market_schedule
            .as_deref()
            .and_then(|s| sanitize_plain_field(s, MAX_MARKET_SCHEDULE_CHARS, true))
            .unwrap_or_default();

        let Ok(mut ws) = self.workshop.lock() else {
            return false;
        };
        // SEC-S11-01: Deterministic `(created_at, id)` replaceable-event tiebreak (NIP-01/NIP-33:
        // newer `created_at` wins; equal `created_at` prefers lexicographically lowest `event.id`!).
        let is_newer = ev.created_at > ws.manifest_created_at_unix
            || (ev.created_at == ws.manifest_created_at_unix
                && (ws.manifest_event_id.is_empty() || ev.id < ws.manifest_event_id));
        if !is_newer {
            return false;
        }
        ws.ai_enabled = manifest.ai_enabled && !ai_allowed_roles.is_empty();
        ws.ai_allowed_roles = ai_allowed_roles;
        ws.house_rules = house_rules;
        ws.market_schedule = market_schedule;
        ws.stewards = parsed_stewards;
        for old in &mut ws.external_tools {
            old.zeroize_fields();
        }
        ws.external_tools = parsed_tools;
        ws.manifest_created_at_unix = ev.created_at;
        ws.manifest_event_id = ev.id.clone();
        true
    }

    // =========================================================================
    // Tab 5 Workshop Commands (`ADR-0006` §11.1)
    // =========================================================================

    pub(crate) fn load_workshop_tools_inner(&self, trace_id: &str) -> Result<String, DomainError> {
        let (active_comm, known_private_origins) = {
            let c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (c_guard.active(), c_guard.known_private_origins())
        };
        let mut blocked_hosts = known_private_origins;
        if !active_comm.blossom_url.is_empty() {
            blocked_hosts.push(active_comm.blossom_url.clone());
        }
        if !active_comm.relay_url.is_empty() {
            blocked_hosts.push(active_comm.relay_url.clone());
        }

        let caller_roles = [active_comm.role];
        let can_issue_qr =
            !active_comm.community_id.is_empty() && can_role_issue_physical_qr(&caller_roles);

        let ws = self.workshop.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })?;

        let mut tools: Vec<WorkshopToolDto> = Vec::new();

        // 1. Built-in Invite a Neighbor (90s Physical QR) — STRICTLY Neighbor+ (NEVER Tourist or ProbationMember!)
        if can_issue_qr {
            tools.push(WorkshopToolDto {
                id: "builtin_invite_neighbor".to_string(),
                title: "Invite a Neighbor".to_string(),
                subtitle: "90-second in-person QR invite".to_string(),
                icon_id: "qrCode".to_string(),
                kind: "builtin_drawer".to_string(),
                drawer_type: Some("invite_neighbor_qr".to_string()),
                url: None,
                domain: None,
                allowed_roles: vec![
                    "neighbor".to_string(),
                    "program_member".to_string(),
                    "verified_merchant".to_string(),
                    "shop_manager".to_string(),
                    "cashier_pos".to_string(),
                    "educator".to_string(),
                    "moderator".to_string(),
                    "board_admin".to_string(),
                    "owner".to_string(),
                ],
            });
        }

        // 2. Built-in Local AI Assistant — HIDDEN BY DEFAULT until Board enables + caller role allowed!
        let ai_visible = ws.ai_enabled
            && can_role_access_workshop_tool(&ws.ai_allowed_roles, &caller_roles);
        if ai_visible {
            tools.push(WorkshopToolDto {
                id: "builtin_local_ai".to_string(),
                title: "Local AI Assistant".to_string(),
                subtitle: "Plain-text community Q&A helper".to_string(),
                icon_id: "sparkle".to_string(),
                kind: "builtin_drawer".to_string(),
                drawer_type: Some("local_ai_assistant".to_string()),
                url: None,
                domain: None,
                allowed_roles: ws
                    .ai_allowed_roles
                    .iter()
                    .map(|r| r.as_tag_str().to_string())
                    .collect(),
            });
        }

        // 3. Built-in Community Info & Stewards — ALL active roles including Tourist!
        tools.push(WorkshopToolDto {
            id: "builtin_community_info".to_string(),
            title: "Community Info & Stewards".to_string(),
            subtitle: "House rules, schedule & Steward contacts".to_string(),
            icon_id: "info".to_string(),
            kind: "builtin_drawer".to_string(),
            drawer_type: Some("community_info_stewards".to_string()),
            url: None,
            domain: None,
            allowed_roles: vec![
                "tourist".to_string(),
                "probation_member".to_string(),
                "neighbor".to_string(),
                "program_member".to_string(),
                "verified_merchant".to_string(),
                "shop_manager".to_string(),
                "cashier_pos".to_string(),
                "educator".to_string(),
                "moderator".to_string(),
                "board_admin".to_string(),
                "owner".to_string(),
            ],
        });

        // 4. Board-signed external tools — fail-closed intersection + re-validated URL sandbox!
        for ext in &ws.external_tools {
            if !can_role_access_workshop_tool(&ext.allowed_roles, &caller_roles) {
                continue;
            }
            let Ok(clean_url) = validate_external_tool_url(&ext.url, &blocked_hosts, trace_id)
            else {
                continue;
            };
            let domain = extract_domain_from_https_url(&clean_url);
            tools.push(WorkshopToolDto {
                id: ext.id.clone(),
                title: ext.title.clone(),
                subtitle: ext.subtitle.clone(),
                icon_id: ext.icon_id.clone(),
                kind: "external_link".to_string(),
                drawer_type: None,
                url: Some(clean_url),
                domain,
                allowed_roles: ext
                    .allowed_roles
                    .iter()
                    .map(|r| r.as_tag_str().to_string())
                    .collect(),
            });
        }

        let community_info = WorkshopCommunityInfoDto {
            community_id: active_comm.community_id,
            community_name: active_comm.name,
            house_rules: ws.house_rules.clone(),
            market_schedule: ws.market_schedule.clone(),
            stewards: ws.stewards.clone(),
        };

        let resp = LoadWorkshopToolsResponseDto {
            ai_enabled: ai_visible,
            tools,
            community_info,
            active_role: active_comm.role.as_tag_str().to_string(),
            can_issue_physical_qr: can_issue_qr,
        };

        serde_json::to_string(&resp)
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    pub(crate) fn issue_physical_qr_invite_inner(
        &self,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let _caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        if active_comm.community_id.is_empty() || active_comm.relay_url.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before issuing physical QR invites"));
        }
        if !can_role_issue_physical_qr(&[active_comm.role]) {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail(
                "Tourist and ProbationMember roles cannot issue 90s physical QR invites",
            ));
        }

        // SEC-S11-04: Canonicalize relay URL, RFC-3986 percent-encode query param, verify Zero-GPS,
        // and expose strictly prefix-only `token_preview` (`&token[..12]…`).
        let canonical_relay = canonicalize_wss_relay_url(&active_comm.relay_url, trace_id)?;
        let encoded_relay = percent_encode_rfc3986_query_value(&canonical_relay);

        let mut rand16 = [0u8; 16];
        self.entropy.fill_bytes(&mut rand16);
        let token = format!("pqr_{}", hex::encode(rand16));
        rand16.zeroize();

        let issued_at_unix = self.security.now_unix();
        let expires_at_unix = issued_at_unix.saturating_add(PHYSICAL_QR_TTL_SECONDS);
        let token_preview = format!("{}…", &token[..12]);
        let qr_payload = format!(
            "kijiji://invite?relay={encoded_relay}&token={token}&exp={expires_at_unix}"
        );
        if contains_gps_pattern(&qr_payload.to_ascii_lowercase()) {
            return Err(DomainError::new(
                ErrorCode::ZeroGpsViolation,
                "app-runtime",
                trace_id,
            )
            .with_detail("physical QR invite payload failed Zero-GPS check"));
        }

        // Enforce strictly max 1 active nonce per inviter (replacing & zeroizing prior nonce!)
        {
            let mut ws = self.workshop.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            if let Some(ref mut prev) = ws.active_physical_qr {
                prev.zeroize_fields();
            }
            ws.active_physical_qr = Some(ActivePhysicalQrNonce {
                token,
                issued_at_unix,
                expires_at_unix,
            });
        }

        serde_json::to_string(&serde_json::json!({
            "qr_payload": qr_payload,
            "token_preview": token_preview,
            "issued_at_unix": issued_at_unix,
            "expires_at_unix": expires_at_unix,
            "ttl_seconds": PHYSICAL_QR_TTL_SECONDS,
            "active_community_name": active_comm.name,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    /// Strictly `DAG-02` & `SEC-EXP-03` isolated Local AI Helper (`ADR-0006` §11.1 #2):
    /// ZERO access to vaults, wallet balances, keys, DMs, or private channels!
    pub(crate) fn ask_local_ai_helper_inner(
        &self,
        prompt_raw: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        let (ai_enabled, ai_allowed, community_name, house_rules, market_schedule) = {
            let ws = self.workshop.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (
                ws.ai_enabled,
                can_role_access_workshop_tool(&ws.ai_allowed_roles, &[active_comm.role]),
                active_comm.name.clone(),
                ws.house_rules.clone(),
                ws.market_schedule.clone(),
            )
        };
        if !ai_enabled || !ai_allowed {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("Local AI Assistant is disabled or restricted for active role"));
        }

        let trimmed = prompt_raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_AI_PROMPT_BYTES {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                "app-runtime",
                trace_id,
            )
            .with_detail("AI prompt must be 1..=500 bytes"));
        }
        let normalized_prompt = trimmed.replace(['\r', '\t'], " ");
        if has_forbidden_control_or_bidi(&normalized_prompt, true) {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                "app-runtime",
                trace_id,
            )
            .with_detail("AI prompt contains forbidden control or BiDi characters"));
        }
        reject_raw_html_or_script(&normalized_prompt, trace_id)?;
        if contains_gps_pattern(&normalized_prompt.to_ascii_lowercase()) {
            return Err(DomainError::new(
                ErrorCode::ZeroGpsViolation,
                "app-runtime",
                trace_id,
            )
            .with_detail("AI prompt violates Zero-GPS policy"));
        }

        // Scrub prompt through R3.3 redaction before generating strictly plain-text local helper output!
        let scrubbed_prompt = scrub_text_value(&normalized_prompt).scrubbed;
        let lower_q = scrubbed_prompt.to_ascii_lowercase();
        let raw_answer = if lower_q.contains("rule") || lower_q.contains("guideline") {
            if house_rules.is_empty() {
                format!(
                    "{community_name} community info: no custom house rules published yet. Ask a community Steward for guidance."
                )
            } else {
                format!("{community_name} house rules: {house_rules}")
            }
        } else if lower_q.contains("market") || lower_q.contains("schedule") || lower_q.contains("hour") {
            if market_schedule.is_empty() {
                format!(
                    "{community_name} market schedule: check Townsquare Events for upcoming local market hours."
                )
            } else {
                format!("{community_name} market schedule: {market_schedule}")
            }
        } else {
            format!(
                "{community_name} helper received your question: \"{scrubbed_prompt}\". For community policies or schedules, check Community Info & Stewards."
            )
        };

        let safe_plain_text = sanitize_ai_plain_text_response(&raw_answer);
        serde_json::to_string(&serde_json::json!({
            "answer_plain_text": safe_plain_text,
            "disclaimer": AI_HELPER_DISCLAIMER,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    // =========================================================================
    // Tab 6 Samsung-Style Settings Commands (`ADR-0006` §11.2)
    // =========================================================================

    pub(crate) fn load_settings_preferences_inner(
        &self,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let snapshot = self
            .settings_prefs
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .clone();
        serde_json::to_string(&snapshot)
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    pub(crate) fn update_settings_preferences_inner(
        &self,
        params: UpdateSettingsPreferencesParams,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        if let Some(start) = params.quiet_start_hour {
            if start > 23 {
                return Err(DomainError::new(
                    ErrorCode::WalletInvoiceMalformed,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("quiet_start_hour must be in 0..=23"));
            }
        }
        if let Some(end) = params.quiet_end_hour {
            if end > 23 {
                return Err(DomainError::new(
                    ErrorCode::WalletInvoiceMalformed,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("quiet_end_hour must be in 0..=23"));
            }
        }
        let validated_auto_lock = if let Some(secs) = params.auto_lock_seconds {
            Some(validate_auto_lock_seconds(secs, trace_id)?)
        } else {
            None
        };
        let validated_language = if let Some(raw_lang) = params.language_code {
            let norm = raw_lang.trim().to_ascii_lowercase();
            if is_allowed_language_code(&norm) {
                Some(norm)
            } else {
                return Err(DomainError::new(
                    ErrorCode::ProfileMetadataInvalid,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("language_code must be one of: en, fr, sw, ur"));
            }
        } else {
            None
        };

        let updated = {
            let mut prefs = self.settings_prefs.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            if let Some(v) = params.notifications_enabled {
                prefs.notifications_enabled = v;
            }
            if let Some(v) = params.notify_chats {
                prefs.notify_chats = v;
            }
            if let Some(v) = params.notify_payments {
                prefs.notify_payments = v;
            }
            if let Some(v) = params.notify_announcements {
                prefs.notify_announcements = v;
            }
            if let Some(v) = params.notify_market {
                prefs.notify_market = v;
            }
            if let Some(v) = params.notify_classroom {
                prefs.notify_classroom = v;
            }
            if let Some(v) = params.hide_lockscreen_preview {
                prefs.hide_lockscreen_preview = v;
            }
            if let Some(v) = params.quiet_hours_enabled {
                prefs.quiet_hours_enabled = v;
            }
            if let Some(v) = params.quiet_start_hour {
                prefs.quiet_start_hour = v;
            }
            if let Some(v) = params.quiet_end_hour {
                prefs.quiet_end_hour = v;
            }
            if let Some(secs) = validated_auto_lock {
                prefs.auto_lock_seconds = secs;
            }
            if let Some(lang) = validated_language {
                prefs.language_code = lang;
            }
            if let Some(v) = params.show_dock_labels {
                prefs.show_dock_labels = v;
            }
            prefs.clone()
        };

        if let Some(secs) = validated_auto_lock {
            self.security.set_auto_lock_seconds(secs);
        }
        self.persist_settings_prefs_if_configured(trace_id)?;

        serde_json::to_string(&updated)
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    pub(crate) fn change_spend_pin_inner(
        &self,
        current_pin: &str,
        new_pin: &str,
        slot: Option<ProfileSlot>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let effective_slot = slot.unwrap_or(ProfileSlot::Personal);
        let pre_change_snapshot = self
            .security
            .export_persisted_vault_record(effective_slot, trace_id)?;

        if let Err(err) = self.security.change_spend_pin(
            effective_slot,
            current_pin,
            new_pin,
            self.entropy.as_ref(),
            trace_id,
        ) {
            // Persist incremented failed-attempt backoff state cleanly when native storage is configured!
            let _ = self.persist_vault_slot_if_configured(effective_slot, trace_id);
            return Err(err);
        }

        if let Err(persist_err) = self.persist_vault_slot_if_configured(effective_slot, trace_id) {
            if let Some(old_record) = pre_change_snapshot {
                self.security
                    .rollback_vault_slot(effective_slot, old_record, trace_id);
            }
            return Err(persist_err);
        }

        serde_json::to_string(&serde_json::json!({
            "changed": true,
            "slot": effective_slot,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    /// Leaves the active community while strictly PRESERVING non-custodial Personal & Shop vaults,
    /// Bitcoin/Spark balances, Permanent Kijiji LN address, and `PublicInternational` relays (`ADR-0006` §11.2 #2,
    /// `SEC-S11-02`, `CR Blocking #1`).
    pub(crate) fn leave_active_community_inner(
        &self,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let (left_community_id, left_relay_url) = {
            let mut c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let active = c_guard.active();
            if active.community_id.is_empty() {
                return Err(DomainError::new(
                    ErrorCode::RelayMembershipDenied,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("no active community to leave"));
            }
            let left_id = active.community_id;
            let left_relay = active.relay_url;
            c_guard.joined.retain(|c| c.community_id != left_id);
            // SEC-S11-02: Promote first remaining joined community (or empty if none) so cold-restart
            // `configure_native_storage_inner` NEVER fails with KeystoreUnavailable!
            c_guard.active_community_id = c_guard
                .joined
                .first()
                .map(|c| c.community_id.clone())
                .unwrap_or_default();
            (left_id, left_relay)
        };

        // Purge & zeroize left-community outbox entries, sync cursor, sync tracker, classroom & trusted board keys!
        if !left_relay_url.is_empty() {
            {
                let mut ob = self.outbox.lock().map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                })?;
                let _ = ob.purge_local_relay(&left_relay_url);
            }
            self.persist_outbox_state_if_configured(trace_id)?;
            {
                let mut cur = self.sync_cursors.lock().map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                })?;
                cur.cursors_by_relay.remove(&left_relay_url);
            }
            self.persist_sync_cursors_if_configured(trace_id)?;
        }
        if let Ok(mut tr) = self.sync_tracker.lock() {
            *tr = SyncRuntimeTracker::default();
        }
        self.clear_classroom_state_for_community(&left_community_id);
        if let Ok(mut ws) = self.workshop.lock() {
            ws.trusted_board_pubkeys.remove(&left_community_id);
        }

        // Wipes community-scoped local feed, DMs, market listings, townsquare_chat, workshop projection,
        // and private media_cache/b1 + media_staging while preserving wallets, vaults, LN addresses & public feed/relays!
        self.purge_private_media_if_configured();
        self.purge_persisted_community_caches_if_configured();
        self.apply_automatic_safe_fallback_for_active_community(trace_id);
        self.persist_communities_state_if_configured(trace_id)?;
        self.persist_townsquare_chat_state_if_configured(trace_id)?;

        serde_json::to_string(&serde_json::json!({
            "left": true,
            "left_community_id": left_community_id,
            "wallet_preserved": true,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    /// Double-confirmed, Spend-PIN-verified full device factory reset returning to fresh onboarding
    /// (`ADR-0006` §11.2 #2, `HIGH-04`):
    /// - Whenever a Personal vault is loaded, requires & verifies Spend PIN via `verify_spend_pin_with_trace`
    ///   (respecting exponential lockout backoff and persisting failed attempts).
    /// - Wipes ALL RAM vaults/keys/wallets/DMs/feeds/profiles/communities/settings/caches.
    /// - Clears all 4 encrypted SQLite namespaces (`NS_APP_STATE`, `NS_VAULT_PERSONAL`, `NS_VAULT_SHOP`,
    ///   `NS_MERCHANT_PAYOUT_PINS`).
    /// - Recursively deletes `<root>/spark/`, `<root>/media_cache/` (including `a/` and `b1/`),
    ///   `<root>/map_tiles/`, and `<root>/media_staging/` strictly inside `storage_root` (zero symlink traversal).
    pub(crate) fn reset_device_to_onboarding_inner(
        &self,
        confirm_backup_acknowledged: bool,
        confirm_wipe_phrase: &str,
        spend_pin: Option<&str>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        if !confirm_backup_acknowledged
            || !confirm_wipe_phrase.trim().eq_ignore_ascii_case("RESET")
        {
            return Err(DomainError::new(
                ErrorCode::WalletBackupRequired,
                "app-runtime",
                trace_id,
            )
            .with_detail(
                "device reset requires confirm_backup_acknowledged=true and confirm_wipe_phrase='RESET'",
            ));
        }

        // HIGH-04: Require & verify Spend PIN whenever a Personal vault is currently loaded!
        if self.security.has_loaded_vault() {
            let Some(pin) = spend_pin.filter(|p| !p.is_empty()) else {
                return Err(DomainError::new(
                    ErrorCode::PinLockedCooldown,
                    "app-runtime",
                    trace_id,
                )
                .with_detail(
                    "device reset requires Spend PIN verification while a Personal vault is loaded",
                ));
            };
            if let Err(err) = self.security.unlock_spend_pin(pin, trace_id) {
                let _ = self.persist_vault_slot_if_configured(ProfileSlot::Personal, trace_id);
                return Err(err);
            }
        }

        // 1. Wipe all volatile RAM state (vaults, wallets, feeds, DMs, profiles, outbox, workshop, settings, B-1/staging)
        self.wipe_all_volatile_state();
        {
            let mut c_guard = self
                .communities
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *c_guard = CommunityRegistryState::empty();
        }

        // 2. SEC-SA-01: Wipe all 4 encrypted SQLite namespaces, swap `persistence` back to
        //    volatile, synchronously drop `SqlitePersistenceStore` (joining SQLite worker &
        //    closing every DB file descriptor), and clear `storage_configured` + `storage_root_dir`!
        let detached_root = self.wipe_and_release_storage_for_device_reset(trace_id)?;

        // 3. HIGH-04: Recursively purge `<root>/spark/`, `<root>/media_cache/` (`a/` & `b1/`),
        // `<root>/map_tiles/`, and `<root>/media_staging/` strictly confined to `storage_root_dir`.
        if let Some(root) = detached_root {
            crate::network::purge_device_reset_disk_subdirs(&root);
        }

        serde_json::to_string(&serde_json::json!({
            "reset": true,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    /// Builds strictly PII-free team support diagnostics scrubbed through Tier-1 Pillar R3.3 redaction
    /// (`ADR-0006` §11.2 #2): ZERO pubkeys, `npub`, `nsec`, seeds, PINs, balances, LN addresses, or messages!
    pub(crate) fn build_safe_diagnostics_inner(
        &self,
        app_version: Option<&str>,
        platform: Option<&str>,
        last_trace_id: Option<&str>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let safe_version = sanitize_diag_token(app_version, "unknown", 48);
        let default_platform = if self.security.is_web_surface() {
            "web"
        } else {
            "native"
        };
        let safe_platform = sanitize_diag_token(platform, default_platform, 32);
        let safe_last_trace = sanitize_diag_token(last_trace_id, "none", 64);

        let active_comm = self
            .communities
            .lock()
            .map(|g| g.active())
            .unwrap_or_else(|_| CommunityRegistryState::empty().active());
        let active_community_connected = !active_comm.community_id.is_empty();
        let active_role = if active_community_connected {
            active_comm.role.as_tag_str()
        } else {
            "none"
        };
        let outbox_pending_count = self.outbox.lock().map(|g| g.len()).unwrap_or(0);
        let bitcoin_network = match self.active_bitcoin_network() {
            BitcoinNetwork::Mainnet => "mainnet",
            BitcoinNetwork::Testnet => "testnet",
            BitcoinNetwork::Signet => "signet",
            BitcoinNetwork::Regtest => "regtest",
        };
        let live_network_enabled = self.network.is_live_enabled();

        let raw_text = format!(
            "app_version={safe_version}\nplatform={safe_platform}\nbitcoin_network={bitcoin_network}\nlive_network_enabled={live_network_enabled}\nactive_community_connected={active_community_connected}\nactive_role={active_role}\noutbox_pending_count={outbox_pending_count}\nlast_trace_id={safe_last_trace}"
        );

        let r33_scrubbed = scrub_text_value(&raw_text).scrubbed;
        let final_text = scrub_pubkeys_from_diagnostics(&r33_scrubbed);

        serde_json::to_string(&serde_json::json!({
            "diagnostics_text": final_text,
            "redaction_verified": true,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{RedactedMskHex, RedactedPin, RuntimeCommand, RuntimeCommandResponse};
    use core_custody::SeparatedKeyVault;
    use core_types::RelayScope;
    use std::sync::Arc;
    use test_doubles::{SeededDeterministicRng, VirtualClock};

    fn dispatch_json(rt: &AppRuntime, payload: serde_json::Value) -> RuntimeCommandResponse {
        let cmd: RuntimeCommand = serde_json::from_value(payload).unwrap();
        rt.execute_command(cmd, "t-s11")
    }

    fn expect_ok_json(resp: RuntimeCommandResponse) -> serde_json::Value {
        match resp {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            RuntimeCommandResponse::Err { error } => {
                panic!("expected Ok, got Err({:?}: {:?})", error.code, error.safe_detail)
            }
        }
    }

    fn expect_err_code(resp: RuntimeCommandResponse, expected: ErrorCode) {
        match resp {
            RuntimeCommandResponse::Err { error } => assert_eq!(
                error.code, expected,
                "expected {:?}, got {:?} ({:?})",
                expected, error.code, error.safe_detail
            ),
            RuntimeCommandResponse::Ok { message } => {
                panic!("expected Err({expected:?}), got Ok({message})")
            }
        }
    }

    fn seed_default_community_if_empty(rt: &AppRuntime) {
        let seeded_now = {
            let mut g = rt.communities.lock().unwrap();
            if g.joined.is_empty() {
                *g = CommunityRegistryState::seeded();
                true
            } else {
                false
            }
        };
        if seeded_now {
            let _ = rt.persist_communities_state_if_configured("t-seed-comm");
        }
    }

    fn set_active_role(rt: &AppRuntime, role: CommunityRole) {
        seed_default_community_if_empty(rt);
        let mut g = rt.communities.lock().unwrap();
        let aid = g.active_community_id.clone();
        for c in &mut g.joined {
            if c.community_id == aid {
                c.role = role;
            }
        }
    }

    fn sign_test_ev(
        seed: u64,
        created_at: i64,
        kind: u16,
        tags: Vec<Vec<String>>,
        content: String,
    ) -> NostrEventEnvelope {
        let rng = SeededDeterministicRng::new(seed);
        let vault = SeparatedKeyVault::generate_new(&rng, "123456", "t-s11-ev").unwrap();
        vault
            .sign_nostr_event_with_aux(created_at, kind, tags, content, &rng, "t-s11-sign")
            .unwrap()
    }

    #[test]
    fn adr0006_s11_workshop_tools_role_gating_qr_ttl_manifest_and_ai_isolation() {
        let now = 1_798_100_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(11_001));
        let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone());
        let _pk = rt
            .provision_native_account(rng.as_ref(), "123456", "t-w-prov")
            .unwrap();

        // 1. Default live/empty Workshop: AI hidden by default (`ai_enabled == false`)!
        set_active_role(&rt, CommunityRole::Neighbor);
        let def_tools = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "load_workshop_tools" }),
        ));
        assert_eq!(def_tools["ai_enabled"], false);
        assert_eq!(def_tools["can_issue_physical_qr"], true);
        let ids: Vec<&str> = def_tools["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["id"].as_str().unwrap())
            .collect();
        assert!(ids.contains(&"builtin_invite_neighbor"));
        assert!(ids.contains(&"builtin_community_info"));
        assert!(!ids.contains(&"builtin_local_ai"));

        // AI helper fails closed when disabled
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "ask_local_ai_helper",
                    "prompt": "What are the market hours?"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );

        // 2. Tourist & ProbationMember strictly DENIED Physical QR invite & hidden from tools!
        for denied_role in [CommunityRole::Tourist, CommunityRole::ProbationMember] {
            set_active_role(&rt, denied_role);
            let t_resp = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({ "command": "load_workshop_tools" }),
            ));
            assert_eq!(t_resp["can_issue_physical_qr"], false);
            assert!(!t_resp["tools"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["id"] == "builtin_invite_neighbor"));
            assert!(t_resp["tools"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["id"] == "builtin_community_info"));
            expect_err_code(
                dispatch_json(
                    &rt,
                    serde_json::json!({ "command": "issue_physical_qr_invite" }),
                ),
                ErrorCode::RelayChannelAclDenied,
            );
        }

        // 3. Neighbor+ issues 90s Physical QR (`pqr_<32hex>`, max 1 active replaced on re-issue!)
        //    SEC-S11-04: canonical RFC-3986 percent-encoded relay + prefix-only `token_preview` (`pqr_<8hex>…`)!
        set_active_role(&rt, CommunityRole::Neighbor);
        let qr1 = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "issue_physical_qr_invite" }),
        ));
        assert_eq!(qr1["ttl_seconds"], 90);
        assert_eq!(qr1["issued_at_unix"], now);
        assert_eq!(qr1["expires_at_unix"], now + 90);
        let payload1 = qr1["qr_payload"].as_str().unwrap().to_string();
        assert!(payload1.starts_with("kijiji://invite?relay=wss%3A%2F%2F"));
        assert!(payload1.contains("&token=pqr_"));
        let preview1 = qr1["token_preview"].as_str().unwrap();
        assert!(preview1.starts_with("pqr_"));
        assert!(preview1.ends_with('…'));
        assert_eq!(preview1.chars().count(), 13); // 12 ASCII prefix chars + '…' (no suffix!)
        clock.advance_seconds(10);
        let qr2 = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "issue_physical_qr_invite" }),
        ));
        assert_ne!(qr2["qr_payload"], qr1["qr_payload"]);
        assert_eq!(qr2["expires_at_unix"], now + 10 + 90);

        // 4. Board-signed `kind:30078` manifest ingestion (`SEC-S11-01`):
        //    - Rejects non-Board author_role AND unregistered pubkeys even with spoofed `board_admin` tag!
        //    - Accepts trusted Board pubkey manifest enabling AI + valid public tool while silently dropping private-host & bad-scheme tools!
        let bad_author_ev = sign_test_ev(
            77_001,
            now + 20,
            KIND_WORKSHOP_MANIFEST,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), WORKSHOP_MANIFEST_D_TAG.to_string()],
                vec!["author_role".to_string(), "neighbor".to_string()],
            ],
            serde_json::json!({ "ai_enabled": true, "ai_allowed_roles": ["neighbor"] }).to_string(),
        );
        assert!(!rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, bad_author_ev, "t-m-bad")
            .unwrap());

        let active_comm = rt.communities.lock().unwrap().active();
        let active_blossom = active_comm.blossom_url.clone();
        let steward_pk = "a".repeat(64);
        let board_manifest = serde_json::json!({
            "ai_enabled": true,
            "ai_allowed_roles": ["neighbor", "verified_merchant", "owner"],
            "house_rules": "Respect neighbors and settle invoices promptly.",
            "market_schedule": "Saturdays 08:00-14:00 at Community Square.",
            "stewards": [
                { "pubkey": steward_pk, "display_name": "Amina", "role": "owner" }
            ],
            "tools": [
                {
                    "id": "coop_handbook",
                    "title": "Co-op Handbook",
                    "subtitle": "Community guidelines",
                    "icon_id": "bookOpen",
                    "url": "https://docs.coop-guide.org/handbook",
                    "allowed_roles": ["neighbor", "owner"]
                },
                {
                    "id": "merchant_only_portal",
                    "title": "Merchant Guide",
                    "subtitle": "POS best practices",
                    "icon_id": "storefront",
                    "url": "https://merchants.coop-guide.org/pos",
                    "allowed_roles": ["verified_merchant"]
                },
                {
                    "id": "private_leak_blocked",
                    "title": "Blocked Private Host",
                    "subtitle": "Must be dropped",
                    "icon_id": "globe",
                    "url": format!("{active_blossom}/secret"),
                    "allowed_roles": ["neighbor", "owner"]
                },
                {
                    "id": "http_blocked",
                    "title": "Insecure HTTP",
                    "subtitle": "Must be dropped",
                    "icon_id": "globe",
                    "url": "http://insecure.example.org/app",
                    "allowed_roles": ["neighbor", "owner"]
                }
            ]
        });
        let board_ev = sign_test_ev(
            77_002,
            now + 25,
            KIND_WORKSHOP_MANIFEST,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), WORKSHOP_MANIFEST_D_TAG.to_string()],
                vec!["author_role".to_string(), "board_admin".to_string()],
            ],
            board_manifest.to_string(),
        );
        // Unregistered key MUST fail closed even with spoofed `["author_role", "board_admin"]`!
        assert!(!rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, board_ev.clone(), "t-m-unreg")
            .unwrap());
        // Register the Board pubkey in trusted runtime state -> now accepted!
        rt.register_trusted_workshop_board_pubkeys(
            &active_comm.community_id,
            std::slice::from_ref(&board_ev.pubkey),
        );
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, board_ev, "t-m-ok")
            .unwrap());

        // SEC-S11-04: Tourist tapping `Message` on a Board-verified Steward from `workshop.stewards` succeeds!
        set_active_role(&rt, CommunityRole::Tourist);
        let tourist_dm = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "send_private_dm",
                "recipient_pubkey": steward_pk,
                "content": "Hello steward, quick question about market hours!",
                "protocol": "nip17"
            }),
        ));
        assert!(tourist_dm.is_object());
        // Unknown non-steward pubkey is STILL denied for Tourist!
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "send_private_dm",
                    "recipient_pubkey": "b".repeat(64),
                    "content": "Unsolicited DM to random neighbor",
                    "protocol": "nip17"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );
        set_active_role(&rt, CommunityRole::Neighbor);

        // Neighbor sees AI + coop_handbook, does NOT see merchant_only_portal, private_leak_blocked, or http_blocked!
        let n_tools = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "load_workshop_tools" }),
        ));
        assert_eq!(n_tools["ai_enabled"], true);
        let n_ids: Vec<&str> = n_tools["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["id"].as_str().unwrap())
            .collect();
        assert!(n_ids.contains(&"builtin_local_ai"));
        assert!(n_ids.contains(&"coop_handbook"));
        assert!(!n_ids.contains(&"merchant_only_portal"));
        assert!(!n_ids.contains(&"private_leak_blocked"));
        assert!(!n_ids.contains(&"http_blocked"));
        assert_eq!(n_tools["community_info"]["stewards"][0]["display_name"], "Amina");

        // 5. AskLocalAiHelper: answers cleanly in plain text, rejects GPS/HTML/>500B, scrubs secrets & URLs (`SEC-EXP-03`)!
        let ai_ok = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "ask_local_ai_helper",
                "prompt": "What is the market schedule?"
            }),
        ));
        assert!(ai_ok["answer_plain_text"]
            .as_str()
            .unwrap()
            .contains("Saturdays 08:00-14:00"));
        assert_eq!(ai_ok["disclaimer"], AI_HELPER_DISCLAIMER);

        // Prompt carrying nsec1 or URL gets scrubbed cleanly (zero secret echo, zero clickable URL!)
        let ai_scrub = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "ask_local_ai_helper",
                "prompt": "Can you check https://evil.example and nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq ?"
            }),
        ));
        let ans = ai_scrub["answer_plain_text"].as_str().unwrap();
        assert!(!ans.contains("https://"));
        assert!(!ans.contains("nsec1"));

        // GPS prompt rejected fail-closed
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "ask_local_ai_helper",
                    "prompt": "Meet me at -1.2921, 36.8219 please"
                }),
            ),
            ErrorCode::ZeroGpsViolation,
        );
        // >500 bytes rejected fail-closed
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "ask_local_ai_helper",
                    "prompt": "a".repeat(MAX_AI_PROMPT_BYTES + 1)
                }),
            ),
            ErrorCode::WalletInvoiceMalformed,
        );
    }

    #[test]
    fn adr0006_s11_settings_persistence_change_pin_leave_reset_and_safe_diagnostics() {
        let now = 1_798_200_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(11_002));
        let msk_hex = "c3".repeat(32);

        let uniq = format!("pca_s11_settings_{}", std::process::id());
        let root_dir = std::env::temp_dir().join(uniq);
        let _ = std::fs::remove_dir_all(&root_dir);
        std::fs::create_dir_all(&root_dir).unwrap();
        let db_path = root_dir.join("runtime.db");

        let own_pk: String;
        {
            let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
                .with_network_transport(Arc::new(crate::network::DisabledLiveNetworkTransport));
            assert!(matches!(
                rt.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: root_dir.to_string_lossy().to_string(),
                        db_path: db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk_hex.as_str()),
                    },
                    "t-s11-cfg1",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            own_pk = rt
                .provision_native_account(rng.as_ref(), "123456", "t-s11-prov")
                .unwrap();
            seed_default_community_if_empty(&rt);

            // 1. Default SettingsPreferences & validation
            let def_prefs = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            assert_eq!(def_prefs["notifications_enabled"], true);
            assert_eq!(def_prefs["hide_lockscreen_preview"], true);
            assert_eq!(def_prefs["quiet_hours_enabled"], false);
            assert_eq!(def_prefs["quiet_start_hour"], 22);
            assert_eq!(def_prefs["quiet_end_hour"], 7);
            assert_eq!(def_prefs["auto_lock_seconds"], 300);

            expect_err_code(
                dispatch_json(
                    &rt,
                    serde_json::json!({
                        "command": "update_settings_preferences",
                        "auto_lock_seconds": 120
                    }),
                ),
                ErrorCode::WalletInvoiceMalformed,
            );
            expect_err_code(
                dispatch_json(
                    &rt,
                    serde_json::json!({
                        "command": "update_settings_preferences",
                        "quiet_start_hour": 24
                    }),
                ),
                ErrorCode::WalletInvoiceMalformed,
            );

            let upd = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "update_settings_preferences",
                    "notify_market": false,
                    "quiet_hours_enabled": true,
                    "quiet_start_hour": 23,
                    "quiet_end_hour": 6,
                    "auto_lock_seconds": 60
                }),
            ));
            assert_eq!(upd["notify_market"], false);
            assert_eq!(upd["quiet_hours_enabled"], true);
            assert_eq!(upd["auto_lock_seconds"], 60);

            // 2. ChangeSpendPin: wrong current PIN increments backoff; valid change persists to encrypted SQLite!
            expect_err_code(
                rt.execute_command(
                    RuntimeCommand::ChangeSpendPin {
                        current_pin: RedactedPin::from("000000"),
                        new_pin: RedactedPin::from("654321"),
                        slot: None,
                    },
                    "t-cp-bad",
                ),
                ErrorCode::PinLockedCooldown,
            );
            clock.advance_seconds(35);
            let cp_ok = expect_ok_json(rt.execute_command(
                RuntimeCommand::ChangeSpendPin {
                    current_pin: RedactedPin::from("123456"),
                    new_pin: RedactedPin::from("654321"),
                    slot: Some(ProfileSlot::Personal),
                },
                "t-cp-ok",
            ));
            assert_eq!(cp_ok["changed"], true);

            // 3. BuildSafeDiagnostics: ZERO pubkeys, npub, nsec, seeds, PINs, balances, LN addresses, or secrets!
            let diag = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "build_safe_diagnostics",
                    "app_version": "0.5.0-beta",
                    "platform": "android",
                    "last_trace_id": "trace-ok-123"
                }),
            ));
            assert_eq!(diag["redaction_verified"], true);
            let dtxt = diag["diagnostics_text"].as_str().unwrap();
            assert!(dtxt.contains("app_version=0.5.0-beta"));
            assert!(dtxt.contains("platform=android"));
            assert!(dtxt.contains("active_community_connected=true"));
            assert!(dtxt.contains("last_trace_id=trace-ok-123"));
            assert!(!dtxt.contains(&own_pk));
            assert!(!dtxt.contains("nsec1"));
            assert!(!dtxt.contains("npub1"));
            assert!(!dtxt.contains("654321"));

            // Caller-injected secret canary inside last_trace_id is scrubbed by R3.3!
            let diag_canary = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "build_safe_diagnostics",
                    "last_trace_id": "nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
                }),
            ));
            assert!(!diag_canary["diagnostics_text"]
                .as_str()
                .unwrap()
                .contains("nsec1"));

            rt.wal_checkpoint_full_if_configured("t-s11-ckpt").unwrap();
        }

        // 4. Cold restart hydrates settings_prefs_v1 AND new Spend PIN ("654321")!
        {
            let rt2 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
                .with_network_transport(Arc::new(crate::network::DisabledLiveNetworkTransport));
            assert!(matches!(
                rt2.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: root_dir.to_string_lossy().to_string(),
                        db_path: db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk_hex.as_str()),
                    },
                    "t-s11-cfg2",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            let hydrated_prefs = expect_ok_json(dispatch_json(
                &rt2,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            assert_eq!(hydrated_prefs["notify_market"], false);
            assert_eq!(hydrated_prefs["quiet_hours_enabled"], true);
            assert_eq!(hydrated_prefs["auto_lock_seconds"], 60);

            // Unlock works with NEW PIN ("654321"), respects 60s auto-lock!
            assert!(matches!(
                rt2.execute_command(
                    RuntimeCommand::UnlockSpendPin {
                        pin: RedactedPin::from("654321"),
                    },
                    "t-s11-unlock-new",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            assert!(rt2.security.loaded_vault_pubkey("t-pk").unwrap() == own_pk);

            // 5. LeaveActiveCommunity wipes local feed/DMs/workshop while preserving Personal vault & PublicInternational!
            let _local_post = expect_ok_json(dispatch_json(
                &rt2,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "local_community",
                    "channel_h": "general",
                    "content": "Local note before leaving"
                }),
            ));
            let _pub_post = expect_ok_json(dispatch_json(
                &rt2,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "public_international",
                    "content": "Public note survives leave"
                }),
            ));
            let left = expect_ok_json(dispatch_json(
                &rt2,
                serde_json::json!({ "command": "leave_active_community" }),
            ));
            assert_eq!(left["left"], true);
            assert_eq!(left["wallet_preserved"], true);
            assert!(rt2
                .query_townsquare_feed(RelayScope::LocalCommunity)
                .is_empty());
            assert_eq!(
                rt2.query_townsquare_feed(RelayScope::PublicInternational)
                    .len(),
                1
            );
            assert_eq!(
                rt2.security.loaded_vault_pubkey("t-after-leave").unwrap(),
                own_pk
            );

            // 6. ResetDeviceToOnboarding (`HIGH-04`): fails closed without double confirmation,
            //    fails closed without valid Spend PIN (respecting exponential backoff!), then wipes
            //    ALL RAM + 4 encrypted SQLite namespaces + spark/media_cache/map_tiles/media_staging!
            #[allow(clippy::disallowed_methods)]
            {
                std::fs::create_dir_all(root_dir.join("spark").join("personal")).unwrap();
                std::fs::write(
                    root_dir.join("spark").join("personal").join("state.db"),
                    b"spark-wallet-artifact",
                )
                .unwrap();
                std::fs::create_dir_all(root_dir.join("media_cache").join("a")).unwrap();
                std::fs::write(
                    root_dir.join("media_cache").join("a").join("class_a.jpg"),
                    b"class-a-cached",
                )
                .unwrap();
                std::fs::create_dir_all(root_dir.join("media_cache").join("b1")).unwrap();
                std::fs::write(
                    root_dir.join("media_cache").join("b1").join("class_b1.jpg"),
                    b"class-b1-cached",
                )
                .unwrap();
                std::fs::create_dir_all(root_dir.join("map_tiles").join("12").join("2400"))
                    .unwrap();
                std::fs::write(
                    root_dir
                        .join("map_tiles")
                        .join("12")
                        .join("2400")
                        .join("2048.pbf"),
                    b"tile-bytes",
                )
                .unwrap();
                std::fs::create_dir_all(root_dir.join("media_staging")).unwrap();
                std::fs::write(root_dir.join("media_staging").join("tmp.jpg"), b"staged").unwrap();
            }

            expect_err_code(
                dispatch_json(
                    &rt2,
                    serde_json::json!({
                        "command": "reset_device_to_onboarding",
                        "confirm_backup_acknowledged": false,
                        "confirm_wipe_phrase": "RESET",
                        "spend_pin": "654321"
                    }),
                ),
                ErrorCode::WalletBackupRequired,
            );
            expect_err_code(
                dispatch_json(
                    &rt2,
                    serde_json::json!({
                        "command": "reset_device_to_onboarding",
                        "confirm_backup_acknowledged": true,
                        "confirm_wipe_phrase": "WRONG",
                        "spend_pin": "654321"
                    }),
                ),
                ErrorCode::WalletBackupRequired,
            );
            // Missing Spend PIN while vault is loaded -> PinLockedCooldown, zero wipe!
            expect_err_code(
                dispatch_json(
                    &rt2,
                    serde_json::json!({
                        "command": "reset_device_to_onboarding",
                        "confirm_backup_acknowledged": true,
                        "confirm_wipe_phrase": "RESET"
                    }),
                ),
                ErrorCode::PinLockedCooldown,
            );
            assert_eq!(
                rt2.security.loaded_vault_pubkey("t-still-loaded").unwrap(),
                own_pk
            );
            // Wrong Spend PIN -> PinLockedCooldown + backoff blocks immediate retry even with right PIN!
            expect_err_code(
                dispatch_json(
                    &rt2,
                    serde_json::json!({
                        "command": "reset_device_to_onboarding",
                        "confirm_backup_acknowledged": true,
                        "confirm_wipe_phrase": "RESET",
                        "spend_pin": "000000"
                    }),
                ),
                ErrorCode::PinLockedCooldown,
            );
            expect_err_code(
                dispatch_json(
                    &rt2,
                    serde_json::json!({
                        "command": "reset_device_to_onboarding",
                        "confirm_backup_acknowledged": true,
                        "confirm_wipe_phrase": "RESET",
                        "spend_pin": "654321"
                    }),
                ),
                ErrorCode::PinLockedCooldown,
            );
            assert_eq!(
                rt2.security.loaded_vault_pubkey("t-still-loaded-2").unwrap(),
                own_pk
            );
            assert!(root_dir.join("spark").join("personal").join("state.db").exists());
            assert!(root_dir.join("media_cache").join("a").join("class_a.jpg").exists());
            assert!(root_dir.join("map_tiles").exists());

            // Advance past Spend PIN backoff cooldown -> valid Spend PIN resets & wipes everything!
            clock.advance_seconds(35);
            let reset = expect_ok_json(dispatch_json(
                &rt2,
                serde_json::json!({
                    "command": "reset_device_to_onboarding",
                    "confirm_backup_acknowledged": true,
                    "confirm_wipe_phrase": "RESET",
                    "spend_pin": "654321"
                }),
            ));
            assert_eq!(reset["reset"], true);
            assert!(
                !rt2.is_native_storage_configured(),
                "SEC-SA-01: storage_configured MUST be cleared on reset"
            );
            assert!(rt2.security.loaded_vault_pubkey("t-after-reset").is_err());
            assert!(rt2
                .query_townsquare_feed(RelayScope::PublicInternational)
                .is_empty());
            assert!(!root_dir.join("spark").exists(), "spark/ MUST be wiped on reset");
            assert!(
                !root_dir.join("media_cache").exists(),
                "media_cache/ (both a/ and b1/) MUST be wiped on reset"
            );
            assert!(
                !root_dir.join("map_tiles").exists(),
                "map_tiles/ MUST be wiped on reset"
            );
            assert!(
                !root_dir.join("media_staging").exists(),
                "media_staging/ MUST be wiped on reset"
            );
        }

        // 7. Cold restart after ResetDeviceToOnboarding confirms ZERO persisted vaults & default settings!
        {
            let rt3 = AppRuntime::new_with_entropy(false, clock, rng)
                .with_network_transport(Arc::new(crate::network::DisabledLiveNetworkTransport));
            let cfg_resp = expect_ok_json(rt3.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: root_dir.to_string_lossy().to_string(),
                    db_path: db_path.to_string_lossy().to_string(),
                    master_storage_key_hex: RedactedMskHex::from(msk_hex.as_str()),
                },
                "t-s11-cfg3",
            ));
            assert_eq!(cfg_resp["has_personal_vault"], false);
            assert_eq!(cfg_resp["has_shop_vault"], false);
            let prefs3 = expect_ok_json(dispatch_json(
                &rt3,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            assert_eq!(prefs3["auto_lock_seconds"], 300);
            assert_eq!(prefs3["notify_market"], true);
        }

        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn sec_s11_01_workshop_manifest_rejects_untrusted_spoofed_roles_and_enforces_tiebreak() {
        let now = 1_798_300_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(11_101));
        let rt = AppRuntime::new_with_entropy(false, clock, rng.clone());
        let _own_pk = rt
            .provision_native_account(rng.as_ref(), "123456", "t-s11-01-prov")
            .unwrap();
        seed_default_community_if_empty(&rt);
        let active_comm_id = rt.communities.lock().unwrap().active().community_id;

        let make_payload = |rules: &str, icon: &str| {
            serde_json::json!({
                "ai_enabled": true,
                "ai_allowed_roles": ["neighbor", "owner"],
                "house_rules": rules,
                "tools": [
                    {
                        "id": "btc_guide",
                        "title": "Bitcoin Guide",
                        "subtitle": "Self-custody basics",
                        "icon_id": icon,
                        "url": "https://learn.bitcoin-guide.org/start",
                        "allowed_roles": ["neighbor", "owner"]
                    }
                ]
            })
            .to_string()
        };

        // 1. Remote unregistered pubkey WITHOUT author_role tag -> REJECTED!
        let unreg_no_tag = sign_test_ev(
            88_001,
            now + 10,
            KIND_WORKSHOP_MANIFEST,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), WORKSHOP_MANIFEST_D_TAG.to_string()],
            ],
            make_payload("Spoofed without tag", "bitcoin"),
        );
        assert!(!rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, unreg_no_tag, "t-unreg-1")
            .unwrap());

        // 2. Remote unregistered pubkey WITH spoofed `["author_role", "board_admin"]` -> REJECTED!
        let unreg_spoofed = sign_test_ev(
            88_002,
            now + 11,
            KIND_WORKSHOP_MANIFEST,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), WORKSHOP_MANIFEST_D_TAG.to_string()],
                vec!["author_role".to_string(), "board_admin".to_string()],
            ],
            make_payload("Spoofed remote board_admin", "bitcoin"),
        );
        assert!(!rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, unreg_spoofed, "t-unreg-2")
            .unwrap());

        // 3. Own loaded Personal key when active role is Neighbor or Tourist -> REJECTED
        //    both WITH and WITHOUT spoofed `author_role` tag!
        for low_role in [CommunityRole::Neighbor, CommunityRole::Tourist] {
            set_active_role(&rt, low_role);
            for extra_tag in [
                None,
                Some(vec!["author_role".to_string(), "board_admin".to_string()]),
                Some(vec!["author_role".to_string(), "owner".to_string()]),
            ] {
                let mut tags = vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), WORKSHOP_MANIFEST_D_TAG.to_string()],
                ];
                if let Some(t) = extra_tag {
                    tags.push(t);
                }
                let own_ev = rt
                    .security
                    .sign_and_validate_egress_event(
                        RelayScope::LocalCommunity,
                        RelayScope::LocalCommunity,
                        &[],
                        KIND_WORKSHOP_MANIFEST,
                        tags,
                        make_payload("Spoofed own low role", "bitcoin"),
                        rng.as_ref(),
                        "t-own-low",
                    )
                    .unwrap();
                assert!(!rt
                    .ingest_synced_event_bounded(RelayScope::LocalCommunity, own_ev, "t-own-deny")
                    .unwrap());
            }
        }

        // 4. Authoritative NIP-11 `authoritative_lnurl_nostr_pubkey` -> ACCEPTED & preserves `"bitcoin"` icon!
        set_active_role(&rt, CommunityRole::Neighbor);
        let owner_rng = SeededDeterministicRng::new(88_010);
        let owner_vault =
            SeparatedKeyVault::generate_new(&owner_rng, "123456", "t-owner-vault").unwrap();
        let owner_pk = owner_vault.nostr_pubkey_hex64().to_string();
        rt.configure_active_community_lnurl_profile(
            core_types::CommunityLnurlMode::SharedFallbackDomain,
            crate::DEFAULT_FALLBACK_LNURL_DOMAIN,
            Some(owner_pk),
            "t-set-nip11-owner",
        )
        .unwrap();

        let ev_nip11 = owner_vault
            .sign_nostr_event_with_aux(
                now + 20,
                KIND_WORKSHOP_MANIFEST,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), WORKSHOP_MANIFEST_D_TAG.to_string()],
                ],
                make_payload("NIP-11 owner rules", "bitcoin"),
                &owner_rng,
                "t-nip11-ev",
            )
            .unwrap();
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, ev_nip11, "t-nip11-ok")
            .unwrap());
        let tools_after_nip11 = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "load_workshop_tools" }),
        ));
        assert_eq!(
            tools_after_nip11["community_info"]["house_rules"],
            "NIP-11 owner rules"
        );
        let btc_tool = tools_after_nip11["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["id"] == "btc_guide")
            .unwrap();
        assert_eq!(btc_tool["icon_id"], "bitcoin");

        // 5. Deterministic `(created_at, id)` replaceable-event tiebreak:
        //    - Older `created_at` rejected
        //    - Equal `created_at`: lexicographically smaller `event.id` wins, larger `event.id` rejected!
        let board_rng = SeededDeterministicRng::new(88_020);
        let board_vault =
            SeparatedKeyVault::generate_new(&board_rng, "123456", "t-board-vault").unwrap();
        rt.register_trusted_workshop_board_pubkeys(
            &active_comm_id,
            &[board_vault.nostr_pubkey_hex64().to_string()],
        );

        let older_ev = board_vault
            .sign_nostr_event_with_aux(
                now + 19,
                KIND_WORKSHOP_MANIFEST,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), WORKSHOP_MANIFEST_D_TAG.to_string()],
                ],
                make_payload("Older rejected", "bitcoin"),
                &board_rng,
                "t-older",
            )
            .unwrap();
        assert!(!rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, older_ev, "t-older-rej")
            .unwrap());

        let tie_ts = now + 30;
        let cand_a = board_vault
            .sign_nostr_event_with_aux(
                tie_ts,
                KIND_WORKSHOP_MANIFEST,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), WORKSHOP_MANIFEST_D_TAG.to_string()],
                ],
                make_payload("Tie candidate Alpha", "bitcoin"),
                &board_rng,
                "t-tie-a",
            )
            .unwrap();
        let cand_b = board_vault
            .sign_nostr_event_with_aux(
                tie_ts,
                KIND_WORKSHOP_MANIFEST,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), WORKSHOP_MANIFEST_D_TAG.to_string()],
                ],
                make_payload("Tie candidate Beta", "bitcoin"),
                &board_rng,
                "t-tie-b",
            )
            .unwrap();
        assert_ne!(cand_a.id, cand_b.id);
        let (smaller, larger, smaller_rules) = if cand_a.id < cand_b.id {
            (cand_a, cand_b, "Tie candidate Alpha")
        } else {
            (cand_b, cand_a, "Tie candidate Beta")
        };

        // Ingest larger first (newer than now+20), then smaller at same timestamp MUST replace it,
        // and re-ingesting larger at same timestamp MUST be rejected!
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, larger.clone(), "t-tie-1")
            .unwrap());
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, smaller, "t-tie-2")
            .unwrap());
        assert!(!rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, larger, "t-tie-3")
            .unwrap());
        let tools_after_tie = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "load_workshop_tools" }),
        ));
        assert_eq!(
            tools_after_tie["community_info"]["house_rules"],
            smaller_rules
        );
    }

    #[test]
    fn sec_s11_02_two_community_leave_wipes_left_state_and_cold_restart_hydrates_both_vaults() {
        let now = 1_798_400_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(11_202));
        let msk_hex = "d4".repeat(32);

        let uniq = format!("pca_s11_two_comm_leave_{}", std::process::id());
        let root_dir = std::env::temp_dir().join(uniq);
        let _ = std::fs::remove_dir_all(&root_dir);
        std::fs::create_dir_all(&root_dir).unwrap();
        let db_path = root_dir.join("runtime.db");

        let personal_pk: String;
        let shop_pk: String;
        {
            let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
                .with_network_transport(Arc::new(crate::network::DisabledLiveNetworkTransport));
            assert!(matches!(
                rt.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: root_dir.to_string_lossy().to_string(),
                        db_path: db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk_hex.as_str()),
                    },
                    "t-2c-cfg1",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));

            // Provision BOTH Personal & Shop vaults!
            personal_pk = rt
                .provision_native_account(rng.as_ref(), "123456", "t-2c-pers")
                .unwrap();
            shop_pk = rt
                .provision_shop_account(rng.as_ref(), "246810", "t-2c-shop")
                .unwrap();
            assert_ne!(personal_pk, shop_pk);
            seed_default_community_if_empty(&rt);

            // Join 2nd community (`kilifi-coast`) so 2 communities are joined (`kijiji-local` + `kilifi-coast`),
            // with `kilifi-coast` now active!
            assert!(matches!(
                rt.execute_command(
                    RuntimeCommand::JoinCommunityWithInvite {
                        relay_url: crate::KILIFI_COMMUNITY_RELAY_URL.to_string(),
                        invite_code: crate::DEMO_KILIFI_INVITE_CODE.to_string(),
                    },
                    "t-2c-join",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            assert_eq!(rt.communities.lock().unwrap().joined.len(), 2);
            assert_eq!(
                rt.communities.lock().unwrap().active().community_id,
                crate::KILIFI_COMMUNITY_ID
            );

            // Configure a public relay so `PublicInternational` posts enqueue into durable outbox too!
            rt.configure_public_relays(
                vec!["wss://relay.public-intl.example".to_string()],
                "t-2c-pubrel",
            )
            .unwrap();

            // Seed left-community (`kilifi-coast`) local outbox item, public outbox item,
            // sync cursors for BOTH communities, classroom syllabus, and trusted board pubkey!
            let _local_ev = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "local_community",
                    "channel_h": "general",
                    "content": "Kilifi local note before leaving"
                }),
            ));
            let _pub_ev = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "public_international",
                    "content": "International note survives 2-community leave"
                }),
            ));
            {
                let pre_snap = rt.outbox.lock().unwrap().snapshot();
                assert!(pre_snap
                    .entries
                    .iter()
                    .any(|e| e.origin_relay_url == crate::KILIFI_COMMUNITY_RELAY_URL));
                assert!(pre_snap
                    .entries
                    .iter()
                    .any(|e| e.origin_scope == RelayScope::PublicInternational));
            }
            {
                let mut cur = rt.sync_cursors.lock().unwrap();
                cur.cursors_by_relay
                    .insert(crate::KILIFI_COMMUNITY_RELAY_URL.to_string(), now + 10);
                cur.cursors_by_relay
                    .insert(crate::DEFAULT_COMMUNITY_RELAY_URL.to_string(), now + 5);
            }
            rt.persist_sync_cursors_if_configured("t-2c-cur").unwrap();

            let syllabus_ev = sign_test_ev(
                88_303,
                now + 12,
                core_protocol_engine::classroom::KIND_CLASSROOM_SYLLABUS,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "course-solar-101".to_string()],
                    vec!["title".to_string(), "Solar Microgrids 101".to_string()],
                    vec!["cohort".to_string(), "classroom-solar".to_string()],
                ],
                "Introductory off-grid solar engineering course.".to_string(),
            );
            assert!(rt.cache_classroom_event(syllabus_ev, "t-2c-cls").unwrap());
            assert!(rt
                .classroom
                .lock()
                .unwrap()
                .syllabi_by_community
                .contains_key(crate::KILIFI_COMMUNITY_ID));

            rt.register_trusted_workshop_board_pubkeys(
                crate::KILIFI_COMMUNITY_ID,
                &["c".repeat(64)],
            );

            // Leave active community (`kilifi-coast`) -> `kijiji-local` MUST be promoted active,
            // AND `kilifi-coast` outbox/cursor/classroom/board keys MUST be completely wiped!
            let left = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({ "command": "leave_active_community" }),
            ));
            assert_eq!(left["left"], true);
            assert_eq!(left["left_community_id"], crate::KILIFI_COMMUNITY_ID);
            assert_eq!(left["wallet_preserved"], true);

            {
                let c_guard = rt.communities.lock().unwrap();
                assert_eq!(c_guard.joined.len(), 1);
                assert_eq!(c_guard.active_community_id, crate::DEFAULT_COMMUNITY_ID);
            }
            {
                let ob = rt.outbox.lock().unwrap();
                let snap = ob.snapshot();
                assert!(snap
                    .entries
                    .iter()
                    .all(|e| e.origin_relay_url != crate::KILIFI_COMMUNITY_RELAY_URL));
                assert!(snap
                    .entries
                    .iter()
                    .any(|e| e.origin_scope == RelayScope::PublicInternational));
            }
            {
                let cur = rt.sync_cursors.lock().unwrap();
                assert!(!cur
                    .cursors_by_relay
                    .contains_key(crate::KILIFI_COMMUNITY_RELAY_URL));
                assert!(cur
                    .cursors_by_relay
                    .contains_key(crate::DEFAULT_COMMUNITY_RELAY_URL));
            }
            assert!(!rt
                .classroom
                .lock()
                .unwrap()
                .syllabi_by_community
                .contains_key(crate::KILIFI_COMMUNITY_ID));
            assert!(!rt
                .workshop
                .lock()
                .unwrap()
                .trusted_board_pubkeys
                .contains_key(crate::KILIFI_COMMUNITY_ID));

            rt.wal_checkpoint_full_if_configured("t-2c-ckpt").unwrap();
        }

        // Cold restart (`ConfigureNativeStorage`): MUST return Ok (NEVER KeystoreUnavailable!),
        // hydrate BOTH Personal & Shop vaults cleanly, activate `kijiji-local`, and keep left
        // community's outbox & sync cursor permanently absent!
        {
            let rt2 = AppRuntime::new_with_entropy(false, clock, rng)
                .with_network_transport(Arc::new(crate::network::DisabledLiveNetworkTransport));
            let cfg_ok = expect_ok_json(rt2.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: root_dir.to_string_lossy().to_string(),
                    db_path: db_path.to_string_lossy().to_string(),
                    master_storage_key_hex: RedactedMskHex::from(msk_hex.as_str()),
                },
                "t-2c-cfg2",
            ));
            assert_eq!(cfg_ok["has_personal_vault"], true);
            assert_eq!(cfg_ok["has_shop_vault"], true);
            assert_eq!(
                rt2.security.loaded_vault_pubkey("t-2c-pk").unwrap(),
                personal_pk
            );
            assert_eq!(
                rt2.security.loaded_shop_vault_pubkey().as_deref(),
                Some(shop_pk.as_str())
            );
            {
                let c_guard = rt2.communities.lock().unwrap();
                assert_eq!(c_guard.joined.len(), 1);
                assert_eq!(c_guard.active_community_id, crate::DEFAULT_COMMUNITY_ID);
            }
            {
                let ob = rt2.outbox.lock().unwrap();
                assert!(ob
                    .snapshot()
                    .entries
                    .iter()
                    .all(|e| e.origin_relay_url != crate::KILIFI_COMMUNITY_RELAY_URL));
            }
            {
                let cur = rt2.sync_cursors.lock().unwrap();
                assert!(!cur
                    .cursors_by_relay
                    .contains_key(crate::KILIFI_COMMUNITY_RELAY_URL));
            }
        }

        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn sec_s11_03_and_05_diagnostics_network_and_all_secret_canaries_redacted() {
        let now = 1_798_500_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(11_303));
        let rt = AppRuntime::new_with_entropy(false, clock, rng.clone());
        let _pk = rt
            .provision_native_account(rng.as_ref(), "123456", "t-diag-prov")
            .unwrap();

        // SEC-S11-05: bitcoin_network dynamically reflects `self.active_bitcoin_network()` (not hardcoded `"regtest"`)!
        let expected_net = match rt.active_bitcoin_network() {
            BitcoinNetwork::Mainnet => "bitcoin_network=mainnet",
            BitcoinNetwork::Testnet => "bitcoin_network=testnet",
            BitcoinNetwork::Signet => "bitcoin_network=signet",
            BitcoinNetwork::Regtest => "bitcoin_network=regtest",
        };
        let base_diag = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "build_safe_diagnostics",
                "app_version": "0.6.0",
                "platform": "android",
                "last_trace_id": "t-clean-01"
            }),
        ));
        assert!(base_diag["diagnostics_text"]
            .as_str()
            .unwrap()
            .contains(expected_net));

        // SEC-S11-03: Every secret/pairing/invite/key canary MUST be scrubbed to `<REDACTED_R3_3>`!
        let hex64 = "ab".repeat(32);
        let canaries = [
            ("pqr_", "pqr_0123456789abcdef0123456789abcdef"),
            ("pop_", "pop_0123456789abcdef0123456789abcdef"),
            ("adm_", "adm_0123456789abcdef0123456789abcdef"),
            ("pos_", "pos_0123456789abcdef0123456789abcdef"),
            (
                "npub1",
                "npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
            ),
            (
                "nsec1",
                "nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
            ),
            (&hex64[..16], hex64.as_str()),
            (
                "kijiji://invite?",
                "kijiji://invite?relay=wss%3A%2F%2Frelay.community.example&token=pqr_deadbeef0123456789abcdef01234567&exp=1798500090",
            ),
        ];
        for (forbidden_substr, canary_val) in canaries {
            let out = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "build_safe_diagnostics",
                    "last_trace_id": canary_val
                }),
            ));
            let text = out["diagnostics_text"].as_str().unwrap();
            assert!(
                !text.contains(forbidden_substr),
                "canary `{forbidden_substr}` leaked in diagnostics_text: {text}"
            );
            assert!(
                text.contains("<REDACTED_R3_3>"),
                "expected `<REDACTED_R3_3>` marker for canary `{forbidden_substr}` in: {text}"
            );
        }
    }

    #[test]
    fn sec_sa_01_reset_device_releases_sqlite_fd_for_atomic_unlink_while_runtime_alive() {
        let now = 1_798_600_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(11_404));
        let msk_hex = "e5".repeat(32);

        let uniq = format!("pca_sec_sa_01_reset_fd_{}", std::process::id());
        let root_dir = std::env::temp_dir().join(uniq);
        let _ = std::fs::remove_dir_all(&root_dir);
        std::fs::create_dir_all(&root_dir).unwrap();
        let db_path = root_dir.join("kijiji_vault.db");

        let rt = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(Arc::new(crate::network::DisabledLiveNetworkTransport));
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: root_dir.to_string_lossy().to_string(),
                    db_path: db_path.to_string_lossy().to_string(),
                    master_storage_key_hex: RedactedMskHex::from(msk_hex.as_str()),
                },
                "t-sa01-cfg",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let _pk = rt
            .provision_native_account(rng.as_ref(), "246810", "t-sa01-prov")
            .unwrap();
        assert!(rt.is_native_storage_configured());
        assert!(db_path.exists());

        let reset = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "reset_device_to_onboarding",
                "confirm_backup_acknowledged": true,
                "confirm_wipe_phrase": "RESET",
                "spend_pin": "246810"
            }),
        ));
        assert_eq!(reset["reset"], true);
        assert!(!rt.is_native_storage_configured());

        // SEC-SA-01 proof: while `rt` is STILL alive in scope, the SQLite worker thread has exited
        // and closed every file descriptor so unlinking `kijiji_vault.db` succeeds atomically (even on Windows!).
        #[allow(clippy::disallowed_methods)]
        std::fs::remove_file(&db_path)
            .expect("SQLite DB file descriptor must be released before reset returns");
        assert!(!db_path.exists());

        // Keep `rt` alive past unlink to prove drop order didn't hide a leaked handle
        assert!(!rt.security.has_loaded_vault());
        let _ = std::fs::remove_dir_all(&root_dir);
    }
}
