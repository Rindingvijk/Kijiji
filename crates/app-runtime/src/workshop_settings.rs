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
    APP_STATE_KEY_SETTINGS_PREFS, APP_STATE_KEY_WALLET_BALANCE_CACHE,
};
use adapter_relay_sync::http_client::{
    build_admin_qr_approve_request_body, build_admin_qr_resolve_request_body,
    build_complete_admin_sign_request_body, build_merchant_claim_request_body,
    is_valid_admin_qr_challenge_id, is_valid_admin_qr_sas_code, is_valid_admin_sign_request_id,
    is_valid_governance_sign_request_id, sha256_hex, validate_relay_origin_for_https,
    AdminQrResolveWireResponse,
};
use core_protocol_engine::{
    channel_acl::is_valid_member_group_slug,
    classroom::{
        reject_raw_html_or_script, validate_classroom_delete_kind5_tags_and_content,
        validate_classroom_event_tags_and_content, KIND_CLASSROOM_DELETE, KIND_CLASSROOM_LESSON,
        KIND_CLASSROOM_SYLLABUS,
    },
    directory_and_gps::parse_and_validate_bare_https_origin,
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
    RelayScope, SPEND_PIN_AUTOLOCK_SECONDS,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{atomic::Ordering, Arc};
use zeroize::{Zeroize, Zeroizing};

const MAX_TOOL_TITLE_CHARS: usize = 64;
const MAX_TOOL_SUBTITLE_CHARS: usize = 120;
const MAX_HOUSE_RULES_CHARS: usize = 2_000;
const MAX_MARKET_SCHEDULE_CHARS: usize = 500;
const MAX_STEWARDS_IN_INFO: usize = 24;
const MAX_ADMIN_QR_INPUT_BYTES: usize = 512;
const ADMIN_QR_DEFAULT_TTL_SECS: i64 = 90;
/// Maximum persisted read notification IDs retained in encrypted `settings_prefs_v1` (`P1-8`).
pub(crate) const MAX_READ_NOTIFICATION_IDS: usize = 256;
/// Maximum length of a single read notification ID (`1..=128` printable ASCII `0x21..=0x7E`, `P1-8`).
const MAX_READ_NOTIFICATION_ID_LEN: usize = 128;
const AI_HELPER_DISCLAIMER: &str =
    "Plain-text community helper · Zero wallet, key, or DM access.";

/// Strict RBAC check for Same-Relay Admin Dashboard Login (`ADR-0006` §12):
/// ONLY `Owner`, `BoardAdmin`, `Moderator`, and `Educator` are permitted.
#[must_use]
pub(crate) const fn is_admin_dashboard_eligible_role(role: CommunityRole) -> bool {
    matches!(
        role,
        CommunityRole::Owner
            | CommunityRole::BoardAdmin
            | CommunityRole::Moderator
            | CommunityRole::Educator
    )
}

/// Strict RBAC check for Module 3 Classroom Authoring & Phone Signing (`ADR-0006` §13.1):
/// ONLY `Owner`, `BoardAdmin`, and `Educator` are permitted (`Moderator` & lower roles DENIED).
#[must_use]
pub(crate) const fn is_classroom_author_eligible_role(role: CommunityRole) -> bool {
    matches!(
        role,
        CommunityRole::Owner | CommunityRole::BoardAdmin | CommunityRole::Educator
    )
}

/// Strict RBAC check for Governance Phone Signing (`ADR-0006` §15.4 #6):
/// ONLY `Owner` and `BoardAdmin` are permitted (`Moderator`, `Educator`, and lower roles DENIED).
#[must_use]
pub(crate) const fn is_governance_sign_eligible_role(role: CommunityRole) -> bool {
    matches!(role, CommunityRole::Owner | CommunityRole::BoardAdmin)
}

/// Roles strictly barred from claiming or managing member shop verification claims
/// (`ADR-0007` §10.3, `SEC-SF-02`): `Tourist` and delegated shop staff (`ShopManager`, `CashierPos`).
#[must_use]
/// Multi-role guard for merchant verification claim eligibility (`ADR-0007` §10.3, `CR-SG-B4`):
/// fails closed when caller has no non-Tourist role or holds delegated shop staff roles.
fn are_roles_denied_merchant_claim(roles: &[CommunityRole]) -> bool {
    roles.is_empty()
        || roles.iter().all(|r| *r == CommunityRole::Tourist)
        || roles
            .iter()
            .any(|r| matches!(r, CommunityRole::ShopManager | CommunityRole::CashierPos))
}

/// Strict RFC-3986 percent decoder rejecting malformed escapes, non-UTF-8 bytes, and control/BiDi chars.
fn percent_decode_strict_utf8(raw: &str, trace_id: &str) -> Result<String, DomainError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err(DomainError::new(
                    ErrorCode::AdmissionInviteMalformed,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("incomplete percent-encoding in admin login URI"));
            }
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            match (hi, lo) {
                (Some(h), Some(l)) => {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                }
                _ => {
                    return Err(DomainError::new(
                        ErrorCode::AdmissionInviteMalformed,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("invalid hex percent-encoding in admin login URI"));
                }
            }
        } else {
            out.push(b);
            i += 1;
        }
    }
    let decoded = String::from_utf8(out).map_err(|_| {
        DomainError::new(ErrorCode::AdmissionInviteMalformed, "app-runtime", trace_id)
            .with_detail("non-UTF-8 sequence in admin login URI")
    })?;
    if has_forbidden_control_or_bidi(&decoded, false) {
        return Err(DomainError::new(
            ErrorCode::AdmissionInviteMalformed,
            "app-runtime",
            trace_id,
        )
        .with_detail("forbidden control or BiDi character in admin login URI"));
    }
    Ok(decoded)
}

/// Strictly parses `kijiji-admin-login://v1?relay=<encoded_url>&challenge=<id>&code=<sas>`
/// and enforces fail-closed anti-phishing origin pinning against `active_relay_host` (`ADR-0006` §12).
fn parse_and_pin_admin_qr_login_uri(
    raw_uri: &str,
    active_relay_host: &str,
    now_unix: i64,
    trace_id: &str,
) -> Result<AdminQrResolveWireResponse, DomainError> {
    if raw_uri.len() > MAX_ADMIN_QR_INPUT_BYTES
        || raw_uri.bytes().any(|b| b <= 0x20 || b == 0x7F)
        || raw_uri.contains('#')
        || raw_uri.contains('\\')
        || has_forbidden_control_or_bidi(raw_uri, false)
    {
        return Err(DomainError::new(
            ErrorCode::AdmissionInviteMalformed,
            "app-runtime",
            trace_id,
        )
        .with_detail("admin login URI failed character hygiene checks"));
    }
    const PREFIX: &str = "kijiji-admin-login://v1?";
    if raw_uri.len() <= PREFIX.len() || !raw_uri[..PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
        return Err(DomainError::new(
            ErrorCode::AdmissionInviteMalformed,
            "app-runtime",
            trace_id,
        )
        .with_detail("admin login URI must use kijiji-admin-login://v1? format"));
    }
    let query = &raw_uri[PREFIX.len()..];
    let mut relay_opt: Option<String> = None;
    let mut challenge_opt: Option<String> = None;
    let mut code_opt: Option<String> = None;

    for pair in query.split('&') {
        let Some((key, val)) = pair.split_once('=') else {
            return Err(DomainError::new(
                ErrorCode::AdmissionInviteMalformed,
                "app-runtime",
                trace_id,
            )
            .with_detail("malformed query parameter in admin login URI"));
        };
        if val.is_empty() {
            return Err(DomainError::new(
                ErrorCode::AdmissionInviteMalformed,
                "app-runtime",
                trace_id,
            )
            .with_detail("empty query parameter in admin login URI"));
        }
        let decoded = percent_decode_strict_utf8(val, trace_id)?;
        match key {
            "relay" => {
                if relay_opt.replace(decoded).is_some() {
                    return Err(DomainError::new(
                        ErrorCode::AdmissionInviteMalformed,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("duplicate relay parameter in admin login URI"));
                }
            }
            "challenge" => {
                if challenge_opt.replace(decoded).is_some() {
                    return Err(DomainError::new(
                        ErrorCode::AdmissionInviteMalformed,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("duplicate challenge parameter in admin login URI"));
                }
            }
            "code" => {
                if code_opt.replace(decoded).is_some() {
                    return Err(DomainError::new(
                        ErrorCode::AdmissionInviteMalformed,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("duplicate code parameter in admin login URI"));
                }
            }
            _ => {
                return Err(DomainError::new(
                    ErrorCode::AdmissionInviteMalformed,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("unexpected parameter in admin login URI"));
            }
        }
    }

    let (Some(raw_relay), Some(challenge_id), Some(sas_code)) =
        (relay_opt, challenge_opt, code_opt)
    else {
        return Err(DomainError::new(
            ErrorCode::AdmissionInviteMalformed,
            "app-runtime",
            trace_id,
        )
        .with_detail("admin login URI missing required relay, challenge, or code parameter"));
    };

    let clean_relay = raw_relay.trim().trim_end_matches('/');
    let qr_host = parse_and_validate_bare_https_origin(clean_relay, trace_id).map_err(|_| {
        DomainError::new(ErrorCode::SignerRelayUrlMismatch, "app-runtime", trace_id)
            .with_detail("admin login QR relay parameter is not a valid HTTPS public origin")
    })?;
    if !qr_host.eq_ignore_ascii_case(active_relay_host) {
        return Err(DomainError::new(
            ErrorCode::SignerRelayUrlMismatch,
            "app-runtime",
            trace_id,
        )
        .with_detail(
            "relay origin mismatch: admin login QR targets a different server than active community",
        ));
    }

    let clean_challenge = challenge_id.trim();
    if !is_valid_admin_qr_challenge_id(clean_challenge) {
        return Err(DomainError::new(
            ErrorCode::AdmissionInviteMalformed,
            "app-runtime",
            trace_id,
        )
        .with_detail("admin login URI challenge parameter failed format validation"));
    }
    let clean_sas = sas_code.trim();
    if !is_valid_admin_qr_sas_code(clean_sas) {
        return Err(DomainError::new(
            ErrorCode::AdmissionInviteMalformed,
            "app-runtime",
            trace_id,
        )
        .with_detail("admin login URI code parameter must be exactly 4 digits"));
    }

    Ok(AdminQrResolveWireResponse {
        challenge_id: clean_challenge.to_string(),
        short_code: None,
        sas_code: clean_sas.to_string(),
        relay_origin: format!("https://{}", active_relay_host.to_ascii_lowercase()),
        expires_at_unix: now_unix.saturating_add(ADMIN_QR_DEFAULT_TTL_SECS),
    })
}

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
    #[serde(default)]
    pub read_notification_ids: Vec<String>,
    /// Last active Unix timestamp persisted for cold close/reopen auto-lock enforcement (Sprint K Bug #2).
    #[serde(default)]
    pub last_active_at_unix: Option<i64>,
    /// Opt-in Lock-Screen Quick Pay receive surface (Sprint N; default `false`).
    #[serde(default)]
    pub lock_screen_quick_pay_enabled: bool,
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

/// Validates a single read notification ID (`P1-8`):
/// `1..=128` bytes, strictly printable non-whitespace ASCII `0x21..=0x7E` (excluding control, BiDi,
/// whitespace, and non-ASCII), with zero HTML/script metacharacters (`<`, `>`, `"`, `'`, `` ` ``).
#[must_use]
fn is_valid_read_notification_id(raw: &str) -> bool {
    let len = raw.len();
    if len == 0 || len > MAX_READ_NOTIFICATION_ID_LEN {
        return false;
    }
    if !raw.bytes().all(|b| {
        (0x21..=0x7E).contains(&b)
            && !matches!(b, b'<' | b'>' | b'"' | b'\'' | b'`')
    }) {
        return false;
    }
    reject_raw_html_or_script(raw, "sanitize").is_ok()
}

/// Sanitizes and deduplicates read notification IDs keeping the newest `<= 256` valid entries
/// (FIFO eviction of oldest IDs while preserving oldest-to-newest chronological order, `P1-8`).
pub(crate) fn sanitize_read_notification_ids(raw_ids: Vec<String>) -> Vec<String> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut newest_first: Vec<String> =
        Vec::with_capacity(raw_ids.len().min(MAX_READ_NOTIFICATION_IDS));
    for id in raw_ids.into_iter().rev() {
        if !is_valid_read_notification_id(&id) {
            continue;
        }
        if seen.insert(id.clone()) {
            newest_first.push(id);
            if newest_first.len() >= MAX_READ_NOTIFICATION_IDS {
                break;
            }
        }
    }
    newest_first.reverse();
    newest_first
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
            read_notification_ids: Vec::new(),
            last_active_at_unix: None,
            lock_screen_quick_pay_enabled: false,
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
    pub read_notification_ids: Option<Vec<String>>,
    pub last_active_at_unix: Option<i64>,
    pub lock_screen_quick_pay_enabled: Option<bool>,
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
            let has_token_prefix = [
                "pqr_",
                "pop_",
                "adm_",
                "pos_",
                "mcl_",
                "srq_",
                "gsq_",
                "rsg_",
                "qch_",
                "qps_",
                "reporter_dedup_hash",
            ]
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
            for id in &mut prefs.read_notification_ids {
                id.zeroize();
            }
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
        persisted.read_notification_ids =
            sanitize_read_notification_ids(persisted.read_notification_ids);
        if persisted.last_active_at_unix.is_some_and(|ts| ts <= 0) {
            persisted.last_active_at_unix = None;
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
        let (active_comm, caller_roles, known_private_origins) = {
            let c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (
                c_guard.active(),
                c_guard.active_roles(),
                c_guard.known_private_origins(),
            )
        };
        let mut blocked_hosts = known_private_origins;
        if !active_comm.blossom_url.is_empty() {
            blocked_hosts.push(active_comm.blossom_url.clone());
        }
        if !active_comm.relay_url.is_empty() {
            blocked_hosts.push(active_comm.relay_url.clone());
        }

        let can_issue_qr =
            !active_comm.community_id.is_empty() && can_role_issue_physical_qr(&caller_roles);

        let ws = self.workshop.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })?;

        let mut tools: Vec<WorkshopToolDto> = Vec::new();

        // 1. Built-in Invite a Neighbor (90s Physical QR) — STRICTLY Neighbor+ (NEVER Tourist, ProbationMember, or delegated shop staff!)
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

        // 3b. Built-in Admin Dashboard Login (`ADR-0006` §12) — STRICTLY Owner | BoardAdmin | Moderator | Educator!
        if !active_comm.community_id.is_empty()
            && caller_roles
                .iter()
                .copied()
                .any(is_admin_dashboard_eligible_role)
        {
            tools.push(WorkshopToolDto {
                id: "builtin_admin_dashboard_login".to_string(),
                title: "Admin Dashboard Login".to_string(),
                subtitle: "Sign in to web admin with QR or code".to_string(),
                icon_id: "shield".to_string(),
                kind: "builtin_drawer".to_string(),
                drawer_type: Some("admin_dashboard_login".to_string()),
                url: None,
                domain: None,
                allowed_roles: vec![
                    "owner".to_string(),
                    "board_admin".to_string(),
                    "moderator".to_string(),
                    "educator".to_string(),
                ],
            });
        }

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
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        let (active_comm, caller_roles) = {
            let g = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (g.active(), g.active_roles())
        };
        if active_comm.community_id.is_empty() || active_comm.relay_url.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before issuing physical QR invites"));
        }
        if !can_role_issue_physical_qr(&caller_roles) {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail(
                "Tourist, ProbationMember, and delegated shop staff roles cannot issue 90s physical QR invites",
            ));
        }

        let canonical_relay = canonicalize_wss_relay_url(&active_comm.relay_url, trace_id)?;
        let (_, active_host) = adapter_relay_sync::http_client::validate_relay_origin_for_https(
            &canonical_relay,
            trace_id,
        )?;

        // ADR-0006 §19.1 #1 (`SEC-SJ-04`): On live networks (non-example relay), issue a real
        // single-use 90s admission invite via `POST /api/v1/admission/physical-qr-invite` (`NIP-98`).
        if self.network.is_live_enabled() && !crate::is_example_demo_relay(&active_comm.relay_url) {
            let body_sha = sha256_hex(b"{}");
            let url = format!("https://{active_host}/api/v1/admission/physical-qr-invite");
            let auth_json =
                self.sign_nip98_http_auth_json("POST", &url, Some(&body_sha), false, trace_id)?;
            let cancel_rx = self.cancel_tx.subscribe();
            self.ensure_epoch_unchanged(epoch, trace_id)?;
            let net = Arc::clone(&self.network);
            let wss_owned = canonical_relay;
            let tid = trace_id.to_string();
            let resp = self.run_async(trace_id, async move {
                net.issue_physical_qr_invite(&wss_owned, &auth_json, cancel_rx, &tid)
                    .await
            })?;
            self.ensure_epoch_unchanged(epoch, trace_id)?;

            if contains_gps_pattern(&resp.qr_uri.to_ascii_lowercase()) {
                return Err(DomainError::new(
                    ErrorCode::ZeroGpsViolation,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("physical QR invite payload failed Zero-GPS check"));
            }

            {
                let mut ws = self.workshop.lock().map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                })?;
                if let Some(ref mut prev) = ws.active_physical_qr {
                    prev.zeroize_fields();
                }
                ws.active_physical_qr = Some(ActivePhysicalQrNonce {
                    token: resp.token_preview.clone(),
                    issued_at_unix: resp.issued_at_unix,
                    expires_at_unix: resp.expires_at_unix,
                });
            }

            let out = serde_json::to_string(&serde_json::json!({
                "qr_payload": resp.qr_uri.as_str(),
                "qr_uri": resp.qr_uri.as_str(),
                "token_preview": resp.token_preview.as_str(),
                "issued_at_unix": resp.issued_at_unix,
                "expires_at_unix": resp.expires_at_unix,
                "ttl_seconds": resp.ttl_seconds,
                "active_community_name": active_comm.name,
            }))
            .map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            });
            drop(resp);
            return out;
        }

        // Deterministic offline fallback for headless R3 / pilot preview tests (`SEC-S11-04`).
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
            "qr_uri": qr_payload,
            "token_preview": token_preview,
            "issued_at_unix": issued_at_unix,
            "expires_at_unix": expires_at_unix,
            "ttl_seconds": PHYSICAL_QR_TTL_SECONDS,
            "active_community_name": active_comm.name,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    /// Issues an Admin-only remote invite code (`Owner | BoardAdmin | Moderator` ONLY) via
    /// `POST https://<active_relay_host>/api/v1/admission/invites` (`ADR-0006` §19.1 #2, `A-P0-1`).
    pub(crate) fn issue_admin_remote_invite_inner(
        &self,
        target_role_raw: &str,
        ttl_seconds: u64,
        max_uses: u32,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let _caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        let (active_comm, caller_roles) = {
            let g = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (g.active(), g.active_roles())
        };
        if active_comm.community_id.is_empty() || active_comm.relay_url.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before issuing admin invites"));
        }

        // Strict Admin RBAC (`Owner | BoardAdmin | Moderator` ONLY)
        let is_owner_or_board = caller_roles
            .iter()
            .any(|r| matches!(r, CommunityRole::Owner | CommunityRole::BoardAdmin));
        let is_moderator = caller_roles.contains(&CommunityRole::Moderator);
        if !is_owner_or_board && !is_moderator {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("only Owner, BoardAdmin, or Moderator may issue remote admin invites"));
        }

        let target_role_norm = target_role_raw.trim().to_ascii_lowercase();
        let parsed_target_role = match target_role_norm.as_str() {
            "probation_member" => CommunityRole::ProbationMember,
            "neighbor" => CommunityRole::Neighbor,
            "program_member" => CommunityRole::ProgramMember,
            "verified_merchant" => CommunityRole::VerifiedMerchant,
            "educator" => CommunityRole::Educator,
            _ => {
                return Err(DomainError::new(
                    ErrorCode::AdmissionInviteMalformed,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("target_role must be one of the 5 non-steward grantable roles"));
            }
        };
        // `steward_can_issue_role`: Moderator restricted strictly to probation_member | neighbor
        if !is_owner_or_board
            && !matches!(
                parsed_target_role,
                CommunityRole::ProbationMember | CommunityRole::Neighbor
            )
        {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("Moderator may only issue probation_member or neighbor invites"));
        }
        if !(300..=604_800).contains(&ttl_seconds) {
            return Err(DomainError::new(
                ErrorCode::AdmissionInviteMalformed,
                "app-runtime",
                trace_id,
            )
            .with_detail("ttl_seconds must be within 300..=604800"));
        }
        if !(1..=100).contains(&max_uses) {
            return Err(DomainError::new(
                ErrorCode::AdmissionInviteMalformed,
                "app-runtime",
                trace_id,
            )
            .with_detail("max_uses must be within 1..=100"));
        }

        let canonical_relay = canonicalize_wss_relay_url(&active_comm.relay_url, trace_id)?;
        let (_, active_host) = adapter_relay_sync::http_client::validate_relay_origin_for_https(
            &canonical_relay,
            trace_id,
        )?;

        if self.network.is_live_enabled() && !crate::is_example_demo_relay(&active_comm.relay_url) {
            let req_body = adapter_relay_sync::http_client::build_admin_remote_invite_request_body(
                &target_role_norm,
                ttl_seconds,
                max_uses,
            );
            let body_sha = sha256_hex(req_body.as_bytes());
            let url = format!("https://{active_host}/api/v1/admission/invites");
            let auth_json =
                self.sign_nip98_http_auth_json("POST", &url, Some(&body_sha), false, trace_id)?;
            let cancel_rx = self.cancel_tx.subscribe();
            self.ensure_epoch_unchanged(epoch, trace_id)?;
            let net = Arc::clone(&self.network);
            let wss_owned = canonical_relay;
            let role_owned = target_role_norm.clone();
            let tid = trace_id.to_string();
            let resp = self.run_async(trace_id, async move {
                net.issue_admin_remote_invite(
                    &wss_owned,
                    &role_owned,
                    ttl_seconds,
                    max_uses,
                    &auth_json,
                    cancel_rx,
                    &tid,
                )
                .await
            })?;
            self.ensure_epoch_unchanged(epoch, trace_id)?;

            let out = serde_json::to_string(&serde_json::json!({
                "invite_code": resp.invite_code.as_str(),
                "invite_uri": resp.invite_uri.as_str(),
                "target_role": target_role_norm,
                "expires_at_unix": resp.expires_at_unix,
                "max_uses": resp.max_uses,
            }))
            .map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            });
            drop(resp);
            return out;
        }

        // Deterministic offline fallback for headless R3 / pilot tests (zeroizing code & URI on drop)
        let mut raw_bytes = zeroize::Zeroizing::new([0u8; 16]);
        self.entropy.fill_bytes(&mut raw_bytes[..]);
        let invite_code = zeroize::Zeroizing::new(format!("inv_{}", hex::encode(*raw_bytes)));
        let invite_uri = zeroize::Zeroizing::new(format!(
            "nostr+community://{active_host}?invite={}",
            invite_code.as_str()
        ));
        let now = self.security.now_unix();
        let expires_at_unix = now.saturating_add(i64::try_from(ttl_seconds).unwrap_or(604_800));
        serde_json::to_string(&serde_json::json!({
            "invite_code": invite_code.as_str(),
            "invite_uri": invite_uri.as_str(),
            "target_role": target_role_norm,
            "expires_at_unix": expires_at_unix,
            "max_uses": max_uses,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    /// Resolves either a `kijiji-admin-login://v1?relay=...&challenge=...&code=...` URI
    /// (with fail-closed anti-phishing origin pinning against the active community's relay)
    /// OR an 8-character pairing code via `POST https://<active_relay_host>/api/v1/admin/auth/qr-resolve`
    /// (`ADR-0006` §12). Strictly restricted to `Owner | BoardAdmin | Moderator | Educator`.
    pub(crate) fn resolve_admin_qr_login_inner(
        &self,
        raw_input: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let _caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        let (active_comm, caller_roles) = {
            let g = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (g.active(), g.active_roles())
        };
        if active_comm.community_id.is_empty() || active_comm.relay_url.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before signing in to the Admin Dashboard"));
        }
        if !caller_roles
            .iter()
            .copied()
            .any(is_admin_dashboard_eligible_role)
        {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail(
                "Admin Dashboard login requires Owner, BoardAdmin, Moderator, or Educator role",
            ));
        }

        let (canonical_wss, active_host) =
            validate_relay_origin_for_https(&active_comm.relay_url, trace_id)?;
        let trimmed = raw_input.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_ADMIN_QR_INPUT_BYTES
            || has_forbidden_control_or_bidi(trimmed, false)
        {
            return Err(DomainError::new(
                ErrorCode::AdmissionInviteMalformed,
                "app-runtime",
                trace_id,
            )
            .with_detail("enter a valid 8-character pairing code or kijiji-admin-login:// link"));
        }

        // Case 1: Full `kijiji-admin-login://v1?relay=...&challenge=...&code=...` deep-link URI
        if trimmed.len() >= 21 && trimmed[..21].eq_ignore_ascii_case("kijiji-admin-login://") {
            let parsed = parse_and_pin_admin_qr_login_uri(
                trimmed,
                &active_host,
                self.security.now_unix(),
                trace_id,
            )?;
            return serde_json::to_string(&parsed).map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            });
        }

        // Case 2: Compact 8-character pairing code (e.g. `KJ48-AF1C` or `KJ48AF1C`) or `qch_*` challenge ID
        let normalized_code: String = if trimmed.starts_with("qch_") {
            if !is_valid_admin_qr_challenge_id(trimmed) {
                return Err(DomainError::new(
                    ErrorCode::AdmissionInviteMalformed,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("invalid admin login challenge_id format"));
            }
            trimmed.to_string()
        } else {
            let sc: String = trimmed
                .chars()
                .filter(|c| !matches!(c, '-' | ' '))
                .map(|c| c.to_ascii_uppercase())
                .collect();
            if sc.len() != 8 || !sc.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err(DomainError::new(
                    ErrorCode::AdmissionInviteMalformed,
                    "app-runtime",
                    trace_id,
                )
                .with_detail(
                    "pairing code must be 8 alphanumeric characters or a kijiji-admin-login:// link",
                ));
            }
            sc
        };

        let body = build_admin_qr_resolve_request_body(&normalized_code);
        let body_sha = sha256_hex(body.as_bytes());
        let url = format!("https://{active_host}/api/v1/admin/auth/qr-resolve");
        let auth_json =
            self.sign_nip98_http_auth_json("POST", &url, Some(&body_sha), false, trace_id)?;

        let cancel_rx = self.cancel_tx.subscribe();
        let net = Arc::clone(&self.network);
        let wss_owned = canonical_wss;
        let code_owned = normalized_code;
        let tid = trace_id.to_string();
        let resolved = self.run_async(trace_id, async move {
            net.resolve_admin_qr_login(&wss_owned, &code_owned, &auth_json, cancel_rx, &tid)
                .await
        })?;
        self.ensure_epoch_unchanged(epoch, trace_id)?;

        // Defense-in-depth origin pin on server response
        let returned_host = parse_and_validate_bare_https_origin(
            resolved.relay_origin.trim().trim_end_matches('/'),
            trace_id,
        )
        .map_err(|_| {
            DomainError::new(ErrorCode::SignerRelayUrlMismatch, "app-runtime", trace_id)
                .with_detail("resolved admin login relay_origin is invalid")
        })?;
        if !returned_host.eq_ignore_ascii_case(&active_host) {
            return Err(DomainError::new(
                ErrorCode::SignerRelayUrlMismatch,
                "app-runtime",
                trace_id,
            )
            .with_detail("resolved admin login relay_origin does not match active community"));
        }

        serde_json::to_string(&resolved).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    /// Signs a fresh single-use NIP-98 approval for an admin dashboard login challenge via
    /// `POST https://<active_relay_host>/api/v1/admin/auth/qr-approve` (`ADR-0006` §12).
    pub(crate) fn approve_admin_qr_login_inner(
        &self,
        challenge_id: &str,
        sas_code: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let _caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        let (active_comm, caller_roles) = {
            let g = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (g.active(), g.active_roles())
        };
        if active_comm.community_id.is_empty() || active_comm.relay_url.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before approving Admin Dashboard sign-in"));
        }
        if !caller_roles
            .iter()
            .copied()
            .any(is_admin_dashboard_eligible_role)
        {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail(
                "Admin Dashboard login approval requires Owner, BoardAdmin, Moderator, or Educator role",
            ));
        }

        let clean_challenge = challenge_id.trim();
        let clean_sas = sas_code.trim();
        if !is_valid_admin_qr_challenge_id(clean_challenge) {
            return Err(DomainError::new(
                ErrorCode::AdmissionInviteMalformed,
                "app-runtime",
                trace_id,
            )
            .with_detail("invalid admin login challenge_id"));
        }
        if !is_valid_admin_qr_sas_code(clean_sas) {
            return Err(DomainError::new(
                ErrorCode::AdmissionInviteMalformed,
                "app-runtime",
                trace_id,
            )
            .with_detail("admin login verification code must be exactly 4 digits"));
        }

        let (canonical_wss, active_host) =
            validate_relay_origin_for_https(&active_comm.relay_url, trace_id)?;
        let body = build_admin_qr_approve_request_body(clean_challenge, clean_sas);
        let body_sha = sha256_hex(body.as_bytes());
        let url = format!("https://{active_host}/api/v1/admin/auth/qr-approve");
        let auth_json =
            self.sign_nip98_http_auth_json("POST", &url, Some(&body_sha), false, trace_id)?;

        let cancel_rx = self.cancel_tx.subscribe();
        let net = Arc::clone(&self.network);
        let wss_owned = canonical_wss;
        let challenge_owned = clean_challenge.to_string();
        let sas_owned = clean_sas.to_string();
        let tid = trace_id.to_string();
        let approved = self.run_async(trace_id, async move {
            net.approve_admin_qr_login(
                &wss_owned,
                &challenge_owned,
                &sas_owned,
                &auth_json,
                cancel_rx,
                &tid,
            )
            .await
        })?;
        self.ensure_epoch_unchanged(epoch, trace_id)?;

        serde_json::to_string(&approved).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    // =========================================================================
    // Sprint F: Anti-Hijack Member Shop Verification Claims (`ADR-0007` §10.3)
    // =========================================================================

    /// Submits a member shop verification claim via `POST https://<active_relay_host>/api/v1/merchants/claims`
    /// (`ADR-0007` §10.3). Rejects `CommunityRole::Tourist` locally fail-closed (`RelayChannelAclDenied`)
    /// BEFORE touching the network, enforces plain-text & Zero-GPS validation, signs a fresh single-use
    /// NIP-98 payload hash, zeroizes the serialized `steward_note` body after dispatch, and returns
    /// typed JSON `{ "claim": ..., "error_code"?: ... }`.
    pub(crate) fn submit_merchant_claim_inner(
        &self,
        osm_node_id: Option<i64>,
        shop_name: &str,
        shop_category: Option<&str>,
        landmark_label: &str,
        steward_note: Option<&str>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let _caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        let (active_comm, caller_roles) = {
            let g = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (g.active(), g.active_roles())
        };
        if active_comm.community_id.is_empty() || active_comm.relay_url.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before requesting shop verification"));
        }
        if caller_roles.contains(&CommunityRole::VerifiedMerchant) {
            return Err(DomainError::new(
                ErrorCode::MerchantShopAlreadyClaimed,
                "app-runtime",
                trace_id,
            )
            .with_detail("Verified merchants already own a verified community shop"));
        }
        if are_roles_denied_merchant_claim(&caller_roles) {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("Tourists and delegated shop staff cannot submit shop verification claims"));
        }
        if let Some(node_id) = osm_node_id {
            if node_id <= 0 {
                return Err(DomainError::new(
                    ErrorCode::ProfileMetadataInvalid,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("osm_node_id must be a positive integer"));
            }
        }

        let clean_name = shop_name.trim();
        let clean_cat = shop_category.map(str::trim).filter(|s| !s.is_empty());
        let clean_landmark = landmark_label.trim();
        let clean_note = steward_note.map(str::trim).filter(|s| !s.is_empty());

        if osm_node_id.is_none() && clean_name.is_empty() {
            return Err(DomainError::new(
                ErrorCode::ProfileMetadataInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail("shop_name is required when requesting verification for a new shop"));
        }
        if osm_node_id.is_none() && clean_landmark.is_empty() {
            return Err(DomainError::new(
                ErrorCode::ProfileMetadataInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail("landmark_label is required when requesting verification for a new shop"));
        }
        if clean_name.chars().count() > 64 || has_forbidden_control_or_bidi(clean_name, false) {
            return Err(DomainError::new(
                ErrorCode::ProfileMetadataInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail("shop_name must be <= 64 clean plain-text characters"));
        }
        if !clean_name.is_empty() {
            reject_raw_html_or_script(clean_name, trace_id)?;
            if contains_gps_pattern(&clean_name.to_ascii_lowercase()) {
                return Err(DomainError::new(
                    ErrorCode::ZeroGpsViolation,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("shop_name must not contain GPS coordinates"));
            }
        }
        if let Some(cat) = clean_cat {
            if cat.chars().count() > 32 || has_forbidden_control_or_bidi(cat, false) {
                return Err(DomainError::new(
                    ErrorCode::ProfileMetadataInvalid,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("shop_category must be <= 32 clean plain-text characters"));
            }
            reject_raw_html_or_script(cat, trace_id)?;
            if contains_gps_pattern(&cat.to_ascii_lowercase()) {
                return Err(DomainError::new(
                    ErrorCode::ZeroGpsViolation,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("shop_category must not contain GPS coordinates"));
            }
        }
        if clean_landmark.chars().count() > 96
            || has_forbidden_control_or_bidi(clean_landmark, false)
        {
            return Err(DomainError::new(
                ErrorCode::ProfileMetadataInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail("landmark_label must be <= 96 clean plain-text characters"));
        }
        if !clean_landmark.is_empty() {
            reject_raw_html_or_script(clean_landmark, trace_id)?;
            if contains_gps_pattern(&clean_landmark.to_ascii_lowercase()) {
                return Err(DomainError::new(
                    ErrorCode::ZeroGpsViolation,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("landmark_label must not contain GPS coordinates"));
            }
        }
        let normalized_note_storage: Option<Zeroizing<String>> = if let Some(raw_note) = clean_note
        {
            let norm = Zeroizing::new(raw_note.replace(['\r', '\t'], " "));
            if norm.chars().count() > 280 || has_forbidden_control_or_bidi(&norm, true) {
                return Err(DomainError::new(
                    ErrorCode::ProfileMetadataInvalid,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("steward_note must be <= 280 clean plain-text characters"));
            }
            reject_raw_html_or_script(&norm, trace_id)?;
            if contains_gps_pattern(&norm.to_ascii_lowercase()) {
                return Err(DomainError::new(
                    ErrorCode::ZeroGpsViolation,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("steward_note must not contain GPS coordinates"));
            }
            Some(norm)
        } else {
            None
        };

        let (canonical_wss, active_host) =
            validate_relay_origin_for_https(&active_comm.relay_url, trace_id)?;
        let req_body = Zeroizing::new(build_merchant_claim_request_body(
            osm_node_id,
            (!clean_name.is_empty()).then_some(clean_name),
            clean_cat,
            (!clean_landmark.is_empty()).then_some(clean_landmark),
            normalized_note_storage.as_deref().map(String::as_str),
        ));
        let body_sha = sha256_hex(req_body.as_bytes());
        let url = format!("https://{active_host}/api/v1/merchants/claims");
        let auth_json = Zeroizing::new(self.sign_nip98_http_auth_json(
            "POST",
            &url,
            Some(&body_sha),
            false,
            trace_id,
        )?);

        let cancel_rx = self.cancel_tx.subscribe();
        let net = Arc::clone(&self.network);
        let wss_owned = canonical_wss;
        let body_owned = req_body;
        let tid = trace_id.to_string();
        let outcome = self.run_async(trace_id, async move {
            net.submit_merchant_claim(&wss_owned, &body_owned, &auth_json, cancel_rx, &tid)
                .await
        })?;
        self.ensure_epoch_unchanged(epoch, trace_id)?;

        serde_json::to_string(&outcome).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    /// Fetches the caller's active or most recent shop verification claim via
    /// `GET https://<active_relay_host>/api/v1/merchants/claims/me` (`ADR-0007` §10.3).
    pub(crate) fn load_my_merchant_claim_inner(&self, trace_id: &str) -> Result<String, DomainError> {
        let _caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        let (active_comm, caller_roles) = {
            let g = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (g.active(), g.active_roles())
        };
        if active_comm.community_id.is_empty() || active_comm.relay_url.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before loading shop verification status"));
        }
        if are_roles_denied_merchant_claim(&caller_roles) {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("Tourists and delegated shop staff cannot access shop verification claims"));
        }
        let (canonical_wss, active_host) =
            validate_relay_origin_for_https(&active_comm.relay_url, trace_id)?;
        let url = format!("https://{active_host}/api/v1/merchants/claims/me");
        let auth_json =
            Zeroizing::new(self.sign_nip98_http_auth_json("GET", &url, None, false, trace_id)?);

        let cancel_rx = self.cancel_tx.subscribe();
        let net = Arc::clone(&self.network);
        let wss_owned = canonical_wss;
        let tid = trace_id.to_string();
        let resp = self.run_async(trace_id, async move {
            net.fetch_my_merchant_claim(&wss_owned, &auth_json, cancel_rx, &tid)
                .await
        })?;
        self.ensure_epoch_unchanged(epoch, trace_id)?;

        serde_json::to_string(&resp).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    /// Withdraws the caller's active pending shop verification claim via
    /// `DELETE https://<active_relay_host>/api/v1/merchants/claims/me` (`ADR-0007` §10.3).
    pub(crate) fn withdraw_my_merchant_claim_inner(
        &self,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let _caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        let (active_comm, caller_roles) = {
            let g = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (g.active(), g.active_roles())
        };
        if active_comm.community_id.is_empty() || active_comm.relay_url.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before withdrawing a shop verification claim"));
        }
        if are_roles_denied_merchant_claim(&caller_roles) {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("Tourists and delegated shop staff cannot withdraw shop verification claims"));
        }
        let (canonical_wss, active_host) =
            validate_relay_origin_for_https(&active_comm.relay_url, trace_id)?;
        let url = format!("https://{active_host}/api/v1/merchants/claims/me");
        let auth_json = Zeroizing::new(
            self.sign_nip98_http_auth_json("DELETE", &url, None, false, trace_id)?,
        );

        let cancel_rx = self.cancel_tx.subscribe();
        let net = Arc::clone(&self.network);
        let wss_owned = canonical_wss;
        let tid = trace_id.to_string();
        let resp = self.run_async(trace_id, async move {
            net.withdraw_my_merchant_claim(&wss_owned, &auth_json, cancel_rx, &tid)
                .await
        })?;
        self.ensure_epoch_unchanged(epoch, trace_id)?;

        serde_json::to_string(&resp).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    // =========================================================================
    // Sprint F: Zero-Custody Classroom Phone Signing Queue (`ADR-0006` §13.3)
    // =========================================================================

    /// Fetches pending unexpired Classroom phone signing requests belonging strictly to the caller via
    /// `GET https://<active_relay_host>/api/v1/admin/classroom/sign-requests/pending` (`ADR-0006` §13.3).
    /// Strictly requires `Owner | BoardAdmin | Educator` (`Moderator` & lower roles DENIED fail-closed!).
    pub(crate) fn load_pending_admin_sign_requests_inner(
        &self,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let _caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        let (active_comm, caller_roles) = {
            let g = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (g.active(), g.active_roles())
        };
        if active_comm.community_id.is_empty() || active_comm.relay_url.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before loading pending Classroom signatures"));
        }
        if !caller_roles
            .iter()
            .copied()
            .any(is_classroom_author_eligible_role)
        {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("Classroom signing requires Owner, BoardAdmin, or Educator role"));
        }

        let (canonical_wss, active_host) =
            validate_relay_origin_for_https(&active_comm.relay_url, trace_id)?;
        let url = format!("https://{active_host}/api/v1/admin/classroom/sign-requests/pending");
        let auth_json =
            Zeroizing::new(self.sign_nip98_http_auth_json("GET", &url, None, false, trace_id)?);

        let cancel_rx = self.cancel_tx.subscribe();
        let net = Arc::clone(&self.network);
        let wss_owned = canonical_wss;
        let tid = trace_id.to_string();
        let resp = self.run_async(trace_id, async move {
            net.fetch_pending_admin_sign_requests(&wss_owned, &auth_json, cancel_rx, &tid)
                .await
        })?;
        self.ensure_epoch_unchanged(epoch, trace_id)?;

        serde_json::to_string(&resp).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    /// Validates, locally BIP-340 signs (zero key leaves device!), and submits a Classroom course
    /// (`kind:30004`), lesson (`kind:30023`), or permanent delete (`kind:5`) to
    /// `POST https://<active_relay_host>/api/v1/admin/classroom/sign-requests/{req_id}/complete`
    /// (`ADR-0006` §13.3 & §17.1–§17.2, `SEC-FB-04`). Strictly requires `Owner | BoardAdmin | Educator`.
    pub(crate) fn approve_and_sign_admin_request_inner(
        &self,
        req_id: &str,
        kind: u16,
        tags: Vec<Vec<String>>,
        content: String,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        // SEC-SF-04: Wrap local tags/content strings in `Zeroizing` immediately so every
        // error and post-sign exit scrubs transient event payloads from memory.
        let tags_z: Vec<Vec<Zeroizing<String>>> = tags
            .into_iter()
            .map(|row| row.into_iter().map(Zeroizing::new).collect())
            .collect();
        let content_z = Zeroizing::new(content);

        let caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        let (active_comm, caller_roles, known_private_origins) = {
            let g = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (g.active(), g.active_roles(), g.known_private_origins())
        };
        if active_comm.community_id.is_empty() || active_comm.relay_url.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before signing Classroom requests"));
        }
        if !caller_roles
            .iter()
            .copied()
            .any(is_classroom_author_eligible_role)
        {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("Classroom signing requires Owner, BoardAdmin, or Educator role"));
        }

        let clean_req_id = req_id.trim();
        if !is_valid_admin_sign_request_id(clean_req_id) {
            return Err(DomainError::new(
                ErrorCode::AdmissionInviteMalformed,
                "app-runtime",
                trace_id,
            )
            .with_detail("admin sign request req_id must match srq_<24lowerhex>"));
        }
        if !matches!(
            kind,
            KIND_CLASSROOM_SYLLABUS | KIND_CLASSROOM_LESSON | KIND_CLASSROOM_DELETE
        ) {
            return Err(DomainError::new(
                ErrorCode::RelayKindUnsupported,
                "app-runtime",
                trace_id,
            )
            .with_detail("Classroom phone signing only supports kind 30004, 30023, or 5"));
        }

        let caller_is_steward = caller_roles
            .iter()
            .any(|r| matches!(r, CommunityRole::Owner | CommunityRole::BoardAdmin));
        let active_blossom_host = parse_and_validate_bare_https_origin(
            active_comm.blossom_url.trim().trim_end_matches('/'),
            trace_id,
        )
        .unwrap_or_default();

        let mut signing_tags: Vec<Vec<String>> = tags_z
            .iter()
            .map(|row| row.iter().map(|s| (**s).clone()).collect())
            .collect();

        // SEC-FB-04: Delegate 100% identically to centralized `core_protocol_engine::classroom`
        // validators BEFORE touching the Schnorr signing key!
        let mut delete_target_coords: Vec<String> = Vec::new();
        let validation_res: Result<(), DomainError> = match kind {
            KIND_CLASSROOM_SYLLABUS | KIND_CLASSROOM_LESSON => {
                validate_classroom_event_tags_and_content(
                    kind,
                    &signing_tags,
                    &content_z,
                    &active_blossom_host,
                    &caller_pk,
                    caller_is_steward,
                    true, // forbid_community_news_tag = true for Classroom Admin API
                    trace_id,
                )
                .map(|_| ())
                .map_err(|err| err.to_domain_error(trace_id))
            }
            KIND_CLASSROOM_DELETE => validate_classroom_delete_kind5_tags_and_content(
                &signing_tags,
                &content_z,
                &caller_pk,
                caller_is_steward,
                trace_id,
            )
            .map(|plan| {
                delete_target_coords = plan.targets.into_iter().map(|t| t.coord).collect();
            })
            .map_err(|err| err.to_domain_error(trace_id)),
            _ => Err(DomainError::new(
                ErrorCode::RelayKindUnsupported,
                "app-runtime",
                trace_id,
            )),
        };
        if let Err(err) = validation_res {
            for row in &mut signing_tags {
                for s in row {
                    s.zeroize();
                }
            }
            return Err(err);
        }

        // Local zero-custody signing on device vault (exact unmodified kind, tags, content!)
        let known_private_refs: Vec<&str> =
            known_private_origins.iter().map(String::as_str).collect();
        let signed_ev = self.security.sign_and_validate_egress_event(
            RelayScope::LocalCommunity,
            RelayScope::LocalCommunity,
            &known_private_refs,
            kind,
            signing_tags,
            (*content_z).clone(),
            self.entropy.as_ref(),
            trace_id,
        )?;
        let signed_ev_json = Zeroizing::new(serde_json::to_string(&signed_ev).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed serializing signed Classroom event")
        })?);
        let request_body = Zeroizing::new(build_complete_admin_sign_request_body(&signed_ev_json));
        let body_sha = sha256_hex(request_body.as_bytes());

        let (canonical_wss, active_host) =
            validate_relay_origin_for_https(&active_comm.relay_url, trace_id)?;
        let url = format!(
            "https://{active_host}/api/v1/admin/classroom/sign-requests/{clean_req_id}/complete"
        );
        let auth_json = Zeroizing::new(self.sign_nip98_http_auth_json(
            "POST",
            &url,
            Some(&body_sha),
            false,
            trace_id,
        )?);

        let cancel_rx = self.cancel_tx.subscribe();
        let net = Arc::clone(&self.network);
        let wss_owned = canonical_wss;
        let req_id_owned = clean_req_id.to_string();
        let ev_json_owned = signed_ev_json;
        let tid = trace_id.to_string();
        let completed = self.run_async(trace_id, async move {
            net.complete_admin_sign_request(
                &wss_owned,
                &req_id_owned,
                &ev_json_owned,
                &auth_json,
                cancel_rx,
                &tid,
            )
            .await
        })?;
        self.ensure_epoch_unchanged(epoch, trace_id)?;

        // Best-effort local state sync so Classroom UI reflects publish or permanent delete immediately!
        if kind == KIND_CLASSROOM_DELETE {
            let coords_to_prune = if !completed.deleted_coords.is_empty() {
                &completed.deleted_coords
            } else {
                &delete_target_coords
            };
            self.prune_classroom_deleted_coords_internal(coords_to_prune, trace_id);
        } else {
            let _ = self.ingest_synced_event_bounded_internal(
                RelayScope::LocalCommunity,
                signed_ev,
                true,
                trace_id,
            );
        }

        serde_json::to_string(&completed).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    /// Fetches pending unexpired Governance phone signing requests belonging strictly to the caller via
    /// `GET https://<active_relay_host>/api/v1/admin/governance/sign-requests/pending` (`ADR-0006` §15.4 #6).
    /// Strictly requires `Owner | BoardAdmin` (`Moderator`, `Educator`, & lower roles DENIED fail-closed!).
    pub(crate) fn load_pending_governance_sign_requests_inner(
        &self,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let _caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        let (active_comm, caller_roles) = {
            let g = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (g.active(), g.active_roles())
        };
        if active_comm.community_id.is_empty() || active_comm.relay_url.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before loading pending Governance signatures"));
        }
        if !caller_roles
            .iter()
            .copied()
            .any(is_governance_sign_eligible_role)
        {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("Governance signing requires Owner or BoardAdmin role"));
        }

        let (canonical_wss, active_host) =
            validate_relay_origin_for_https(&active_comm.relay_url, trace_id)?;
        let url = format!("https://{active_host}/api/v1/admin/governance/sign-requests/pending");
        let auth_json =
            Zeroizing::new(self.sign_nip98_http_auth_json("GET", &url, None, false, trace_id)?);

        let cancel_rx = self.cancel_tx.subscribe();
        let net = Arc::clone(&self.network);
        let wss_owned = canonical_wss;
        let tid = trace_id.to_string();
        let resp = self.run_async(trace_id, async move {
            net.fetch_pending_governance_sign_requests(&wss_owned, &auth_json, cancel_rx, &tid)
                .await
        })?;
        self.ensure_epoch_unchanged(epoch, trace_id)?;

        serde_json::to_string(&resp).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    /// Validates, locally BIP-340 signs (zero key leaves device!), and submits a Governance
    /// announcement (`kind:1`) or official NIP-29 community group (`kind:30078`) to
    /// `POST https://<active_relay_host>/api/v1/admin/governance/sign-requests/{req_id}/complete`
    /// (`ADR-0006` §15.4 #6 & §15.5). Strictly requires `Owner | BoardAdmin`.
    pub(crate) fn approve_and_sign_governance_request_inner(
        &self,
        req_id: &str,
        kind: u16,
        tags: Vec<Vec<String>>,
        content: String,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let tags_z: Vec<Vec<Zeroizing<String>>> = tags
            .into_iter()
            .map(|row| row.into_iter().map(Zeroizing::new).collect())
            .collect();
        let content_z = Zeroizing::new(content);

        let _caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        let (active_comm, caller_roles, known_private_origins) = {
            let g = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (g.active(), g.active_roles(), g.known_private_origins())
        };
        if active_comm.community_id.is_empty() || active_comm.relay_url.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before signing Governance requests"));
        }
        if !caller_roles
            .iter()
            .copied()
            .any(is_governance_sign_eligible_role)
        {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("Governance signing requires Owner or BoardAdmin role"));
        }

        let clean_req_id = req_id.trim();
        if !is_valid_governance_sign_request_id(clean_req_id) {
            return Err(DomainError::new(
                ErrorCode::AdmissionInviteMalformed,
                "app-runtime",
                trace_id,
            )
            .with_detail("governance sign request req_id must match gsq_<24lowerhex>"));
        }
        if !matches!(kind, 1 | 30078) {
            return Err(DomainError::new(
                ErrorCode::RelayKindUnsupported,
                "app-runtime",
                trace_id,
            )
            .with_detail("Governance phone signing only supports kind 1 or 30078"));
        }

        // Mandatory NIP-70 protected tag `["-"]`
        let has_protected = tags_z
            .iter()
            .any(|t| t.len() == 1 && t[0].as_str() == "-");
        if !has_protected {
            return Err(DomainError::new(
                ErrorCode::RelayScopeLeakBlocked,
                "app-runtime",
                trace_id,
            )
            .with_detail("Governance event missing mandatory NIP-70 protected '-' tag"));
        }

        // Zero-GPS + control/BiDi + raw HTML/script across content and every tag value
        if has_forbidden_control_or_bidi(&content_z, true) {
            return Err(DomainError::new(
                ErrorCode::ClassroomRawHtmlRejected,
                "app-runtime",
                trace_id,
            )
            .with_detail("Governance content contains forbidden control or BiDi characters"));
        }
        reject_raw_html_or_script(&content_z, trace_id)?;
        if contains_gps_pattern(&content_z.to_ascii_lowercase()) {
            return Err(DomainError::new(
                ErrorCode::ZeroGpsViolation,
                "app-runtime",
                trace_id,
            )
            .with_detail("Governance content violates Zero-GPS policy"));
        }
        for tag in &tags_z {
            for elem in tag {
                if has_forbidden_control_or_bidi(elem, false) {
                    return Err(DomainError::new(
                        ErrorCode::ClassroomRawHtmlRejected,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("Governance tag contains forbidden control or BiDi characters"));
                }
                reject_raw_html_or_script(elem, trace_id)?;
                if contains_gps_pattern(&elem.to_ascii_lowercase()) {
                    return Err(DomainError::new(
                        ErrorCode::ZeroGpsViolation,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("Governance tag violates Zero-GPS policy"));
                }
            }
        }

        match kind {
            1 => {
                // Official Announcement (`ADR-0006` §15.3 #7):
                // non-empty <= 4096 bytes, mandatory `["h", "announcements"]` & `["t", "announcement"]`,
                // zero other `"h"` tags!
                if content_z.trim().is_empty() || content_z.len() > 4_096 {
                    return Err(DomainError::new(
                        ErrorCode::ProfileMetadataInvalid,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("Official announcement content must be 1..=4096 bytes"));
                }
                let mut has_announcements_h = false;
                let mut has_announcement_t = false;
                for tag in &tags_z {
                    let Some(name) = tag.first().map(|s| s.as_str()) else {
                        continue;
                    };
                    if name == "h" {
                        if tag.len() == 2 && tag[1].as_str() == "announcements" {
                            has_announcements_h = true;
                        } else {
                            return Err(DomainError::new(
                                ErrorCode::RelayChannelAclDenied,
                                "app-runtime",
                                trace_id,
                            )
                            .with_detail(
                                "Official announcement may only carry ['h', 'announcements']",
                            ));
                        }
                    } else if name == "t"
                        && tag.len() >= 2
                        && tag[1].as_str() == "announcement"
                    {
                        has_announcement_t = true;
                    }
                }
                if !has_announcements_h || !has_announcement_t {
                    return Err(DomainError::new(
                        ErrorCode::RelayChannelAclDenied,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail(
                        "Official announcement requires ['h', 'announcements'] and ['t', 'announcement']",
                    ));
                }
            }
            30078 => {
                // Official Community Group (`ADR-0006` §15.4 #2):
                // zero `"h"` tags, zero `"expiration"` tags, canonical `["d", "kijiji/group/group-..."]`,
                // and valid group metadata JSON!
                if content_z.trim().is_empty() || content_z.len() > 8 * 1024 {
                    return Err(DomainError::new(
                        ErrorCode::ProfileMetadataInvalid,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("Official community group metadata JSON must be 1..=8192 bytes"));
                }
                let mut d_tags: Vec<&str> = Vec::new();
                for tag in &tags_z {
                    let Some(name) = tag.first().map(|s| s.as_str()) else {
                        continue;
                    };
                    if name == "h" {
                        return Err(DomainError::new(
                            ErrorCode::RelayChannelAclDenied,
                            "app-runtime",
                            trace_id,
                        )
                        .with_detail(
                            "Official community group metadata must not carry 'h' tags",
                        ));
                    }
                    if name.eq_ignore_ascii_case("expiration") {
                        return Err(DomainError::new(
                            ErrorCode::RelayChannelAclDenied,
                            "app-runtime",
                            trace_id,
                        )
                        .with_detail(
                            "Official community group metadata must not carry 'expiration' tags",
                        ));
                    }
                    if name == "d" {
                        if tag.len() != 2 {
                            return Err(DomainError::new(
                                ErrorCode::ProfileMetadataInvalid,
                                "app-runtime",
                                trace_id,
                            )
                            .with_detail("Official group 'd' tag must have exactly 2 elements"));
                        }
                        d_tags.push(tag[1].as_str());
                    }
                }
                if d_tags.len() != 1 {
                    return Err(DomainError::new(
                        ErrorCode::ProfileMetadataInvalid,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("Official community group must carry exactly one 'd' tag"));
                }
                let Some(remainder) = d_tags[0].strip_prefix("kijiji/group/") else {
                    return Err(DomainError::new(
                        ErrorCode::ProfileMetadataInvalid,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail(
                        "Official community group 'd' tag must start with 'kijiji/group/group-'",
                    ));
                };
                let slug = if let Some((slug_part, owner_part)) = remainder.split_once('/') {
                    if owner_part.contains('/')
                        || slug_part.starts_with('#')
                        || !is_valid_member_group_slug(slug_part)
                        || !is_canonical_hex64(owner_part)
                    {
                        return Err(DomainError::new(
                            ErrorCode::ProfileMetadataInvalid,
                            "app-runtime",
                            trace_id,
                        )
                        .with_detail(
                            "Official community group 'd' tag slug/owner binding is invalid",
                        ));
                    }
                    slug_part
                } else {
                    if remainder.starts_with('#') || !is_valid_member_group_slug(remainder) {
                        return Err(DomainError::new(
                            ErrorCode::ProfileMetadataInvalid,
                            "app-runtime",
                            trace_id,
                        )
                        .with_detail(
                            "Official community group 'd' tag slug must be canonical 'group-...'",
                        ));
                    }
                    remainder
                };

                #[derive(Deserialize)]
                struct GovGroupMetaJson {
                    #[serde(default)]
                    slug: Option<String>,
                    name: String,
                    #[serde(default)]
                    description: Option<String>,
                    #[serde(default)]
                    access_mode: Option<String>,
                    #[serde(default)]
                    visibility: Option<String>,
                    #[serde(default)]
                    creator_pubkey: Option<String>,
                    #[serde(default)]
                    member_pubkeys: Vec<String>,
                }

                let meta: GovGroupMetaJson = serde_json::from_str(&content_z).map_err(|_| {
                    DomainError::new(
                        ErrorCode::ProfileMetadataInvalid,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("Official community group content must be valid group metadata JSON")
                })?;
                if let Some(ref wire_slug) = meta.slug {
                    let s = wire_slug.trim();
                    if s.starts_with('#') || s != slug {
                        return Err(DomainError::new(
                            ErrorCode::ProfileMetadataInvalid,
                            "app-runtime",
                            trace_id,
                        )
                        .with_detail("Official community group JSON slug must match 'd' tag slug"));
                    }
                }
                let name_trimmed = meta.name.trim();
                let name_len = name_trimmed.chars().count();
                if name_len == 0 || name_len > 64 || has_forbidden_control_or_bidi(name_trimmed, false)
                {
                    return Err(DomainError::new(
                        ErrorCode::ProfileMetadataInvalid,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("Official community group name must be 1..=64 clean chars"));
                }
                if let Some(ref desc) = meta.description {
                    let d = desc.trim();
                    if d.chars().count() > 280 || has_forbidden_control_or_bidi(d, false) {
                        return Err(DomainError::new(
                            ErrorCode::ProfileMetadataInvalid,
                            "app-runtime",
                            trace_id,
                        )
                        .with_detail(
                            "Official community group description must be <= 280 clean chars",
                        ));
                    }
                }
                let mode = meta
                    .access_mode
                    .as_deref()
                    .or(meta.visibility.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("open_community");
                if !matches!(
                    mode.to_ascii_lowercase().as_str(),
                    "open_community" | "invite_only"
                ) {
                    return Err(DomainError::new(
                        ErrorCode::ProfileMetadataInvalid,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail(
                        "Official community group access_mode must be open_community or invite_only",
                    ));
                }
                if let Some(ref pk) = meta.creator_pubkey {
                    if !is_canonical_hex64(pk.trim()) {
                        return Err(DomainError::new(
                            ErrorCode::ProfileMetadataInvalid,
                            "app-runtime",
                            trace_id,
                        )
                        .with_detail(
                            "Official community group creator_pubkey must be canonical 64-hex",
                        ));
                    }
                }
                if meta.member_pubkeys.len() > 256
                    || meta
                        .member_pubkeys
                        .iter()
                        .any(|pk| !is_canonical_hex64(pk.trim()))
                {
                    return Err(DomainError::new(
                        ErrorCode::ProfileMetadataInvalid,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("Official community group member_pubkeys failed validation"));
                }
            }
            _ => unreachable!(),
        }

        // Local zero-custody BIP-340 signing on device vault (exact unmodified kind, tags, content!)
        let known_private_refs: Vec<&str> =
            known_private_origins.iter().map(String::as_str).collect();
        let signing_tags: Vec<Vec<String>> = tags_z
            .iter()
            .map(|row| row.iter().map(|s| (**s).clone()).collect())
            .collect();
        let signed_ev = self.security.sign_and_validate_egress_event(
            RelayScope::LocalCommunity,
            RelayScope::LocalCommunity,
            &known_private_refs,
            kind,
            signing_tags,
            (*content_z).clone(),
            self.entropy.as_ref(),
            trace_id,
        )?;
        let signed_ev_json = Zeroizing::new(serde_json::to_string(&signed_ev).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed serializing signed Governance event")
        })?);
        let request_body = Zeroizing::new(build_complete_admin_sign_request_body(&signed_ev_json));
        let body_sha = sha256_hex(request_body.as_bytes());

        let (canonical_wss, active_host) =
            validate_relay_origin_for_https(&active_comm.relay_url, trace_id)?;
        let url = format!(
            "https://{active_host}/api/v1/admin/governance/sign-requests/{clean_req_id}/complete"
        );
        let auth_json = Zeroizing::new(self.sign_nip98_http_auth_json(
            "POST",
            &url,
            Some(&body_sha),
            false,
            trace_id,
        )?);

        let cancel_rx = self.cancel_tx.subscribe();
        let net = Arc::clone(&self.network);
        let wss_owned = canonical_wss;
        let req_id_owned = clean_req_id.to_string();
        let ev_json_owned = signed_ev_json;
        let tid = trace_id.to_string();
        let completed = self.run_async(trace_id, async move {
            net.complete_governance_sign_request(
                &wss_owned,
                &req_id_owned,
                &ev_json_owned,
                &auth_json,
                cancel_rx,
                &tid,
            )
            .await
        })?;
        self.ensure_epoch_unchanged(epoch, trace_id)?;

        // Best-effort local ingestion so Townsquare / Chats UI reflects newly published event immediately!
        let _ = self.ingest_synced_event_bounded_internal(
            RelayScope::LocalCommunity,
            signed_ev,
            true,
            trace_id,
        );

        serde_json::to_string(&completed).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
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

        let validated_last_active = if let Some(ts) = params.last_active_at_unix {
            if ts <= 0 {
                return Err(DomainError::new(
                    ErrorCode::WalletInvoiceMalformed,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("last_active_at_unix must be a positive Unix timestamp"));
            }
            Some(ts)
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
            if let Some(raw_ids) = params.read_notification_ids {
                prefs.read_notification_ids = sanitize_read_notification_ids(raw_ids);
            }
            if let Some(ts) = validated_last_active {
                prefs.last_active_at_unix = Some(ts);
            }
            if let Some(v) = params.lock_screen_quick_pay_enabled {
                prefs.lock_screen_quick_pay_enabled = v;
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
            c_guard.member_roles_by_community.remove(&left_id);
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
        let _ = self
            .persistence_port()
            .delete(NS_APP_STATE, APP_STATE_KEY_WALLET_BALANCE_CACHE);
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
        let invite_tool = def_tools["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["id"] == "builtin_invite_neighbor")
            .unwrap();
        let invite_roles: Vec<&str> = invite_tool["allowed_roles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap())
            .collect();
        assert!(!invite_roles.contains(&"shop_manager"));
        assert!(!invite_roles.contains(&"cashier_pos"));
        assert!(!invite_roles.contains(&"tourist"));
        assert!(!invite_roles.contains(&"probation_member"));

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

        // 2. Tourist, ProbationMember, ShopManager & CashierPos strictly DENIED Physical QR invite & hidden from tools!
        for denied_role in [
            CommunityRole::Tourist,
            CommunityRole::ProbationMember,
            CommunityRole::ShopManager,
            CommunityRole::CashierPos,
        ] {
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
        let root_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target")
            .join("pca-test-sandboxes")
            .join(uniq);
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
        let root_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target")
            .join("pca-test-sandboxes")
            .join(uniq);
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
        let root_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target")
            .join("pca-test-sandboxes")
            .join(uniq);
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

    #[test]
    fn sprint_e_workshop_admin_dashboard_tile_strict_rbac_and_qr_login_anti_phishing_and_osm_map_roundtrip() {
        use crate::network::{
            AdminQrApproveWireResponse, AdminQrResolveWireResponse, LiveNetworkTransport,
            MapBoundingBoxWire, MapMerchantPinWire, MapMerchantSourceWire,
            MapMerchantsWireResponse, Nip42SignerFn, RelayPublishResult, RelaySyncBatchResult,
            TransportFuture,
        };
        use adapter_relay_sync::http_client::{
            AdmissionRedeemWireResult, BlossomFetchWireResult, BlossomUploadWireResult,
            Nip11FetchedDocument,
        };
        use core_custody::verify_nostr_event_signature;
        use core_types::MediaClass;
        use std::sync::Mutex;

        let now = 1_799_000_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(20_261_225));

        struct MockSprintETransport {
            captured_resolve_code: Mutex<Option<String>>,
            captured_resolve_auth: Mutex<Option<String>>,
            captured_approve_challenge: Mutex<Option<String>>,
            captured_approve_sas: Mutex<Option<String>>,
            captured_approve_auth: Mutex<Option<String>>,
            map_response: MapMerchantsWireResponse,
        }

        impl LiveNetworkTransport for MockSprintETransport {
            fn is_live_enabled(&self) -> bool {
                true
            }
            fn fetch_nip11<'a>(
                &'a self,
                _r: &'a str,
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, Nip11FetchedDocument> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn redeem_admission_invite<'a>(
                &'a self,
                _r: &'a str,
                _i: &'a str,
                _a: &'a str,
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, AdmissionRedeemWireResult> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn sync_community_relay<'a>(
                &'a self,
                _r: &'a str,
                _s: Option<i64>,
                _sn: Nip42SignerFn,
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, RelaySyncBatchResult> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn publish_community_event<'a>(
                &'a self,
                _r: &'a str,
                _e: &'a NostrEventEnvelope,
                _sn: Nip42SignerFn,
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, RelayPublishResult> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn sync_public_relay<'a>(
                &'a self,
                _p: &'a str,
                _s: Option<i64>,
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, Vec<NostrEventEnvelope>> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn publish_public_event<'a>(
                &'a self,
                _p: &'a str,
                _e: &'a NostrEventEnvelope,
                _kp: &'a [String],
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, (bool, String)> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn upload_blossom<'a>(
                &'a self,
                _o: &'a str,
                _sc: MediaClass,
                _m: &'a str,
                _b: &'a [u8],
                _sha: &'a str,
                _a: &'a str,
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, BlossomUploadWireResult> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn fetch_blossom<'a>(
                &'a self,
                _o: &'a str,
                _sha: &'a str,
                _sc: MediaClass,
                _a: Option<&'a str>,
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, BlossomFetchWireResult> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn fetch_map_merchants<'a>(
                &'a self,
                _relay_wss_url: &'a str,
                _nip98_auth_json: &'a str,
                _cancel_rx: tokio::sync::watch::Receiver<u64>,
                _trace_id: &'a str,
            ) -> TransportFuture<'a, MapMerchantsWireResponse> {
                let resp = self.map_response.clone();
                Box::pin(async move { Ok(resp) })
            }
            fn resolve_admin_qr_login<'a>(
                &'a self,
                _relay_wss_url: &'a str,
                code: &'a str,
                nip98_auth_json: &'a str,
                _cancel_rx: tokio::sync::watch::Receiver<u64>,
                _trace_id: &'a str,
            ) -> TransportFuture<'a, AdminQrResolveWireResponse> {
                *self.captured_resolve_code.lock().unwrap() = Some(code.to_string());
                *self.captured_resolve_auth.lock().unwrap() = Some(nip98_auth_json.to_string());
                Box::pin(async move {
                    Ok(AdminQrResolveWireResponse {
                        challenge_id: "qch_sprint_e_short_001".to_string(),
                        short_code: Some("KJ48AF1C".to_string()),
                        sas_code: "7391".to_string(),
                        relay_origin: "https://relay.kijiji.org".to_string(),
                        expires_at_unix: 1_799_000_090,
                    })
                })
            }
            fn approve_admin_qr_login<'a>(
                &'a self,
                _relay_wss_url: &'a str,
                challenge_id: &'a str,
                sas_code: &'a str,
                nip98_auth_json: &'a str,
                _cancel_rx: tokio::sync::watch::Receiver<u64>,
                _trace_id: &'a str,
            ) -> TransportFuture<'a, AdminQrApproveWireResponse> {
                *self.captured_approve_challenge.lock().unwrap() = Some(challenge_id.to_string());
                *self.captured_approve_sas.lock().unwrap() = Some(sas_code.to_string());
                *self.captured_approve_auth.lock().unwrap() = Some(nip98_auth_json.to_string());
                let cid_owned = challenge_id.to_string();
                Box::pin(async move {
                    Ok(AdminQrApproveWireResponse {
                        approved: true,
                        challenge_id: Some(cid_owned),
                        pubkey: None,
                        roles: Some(vec![CommunityRole::BoardAdmin]),
                        expires_at_unix: 1_799_000_900,
                    })
                })
            }
        }

        let map_response = MapMerchantsWireResponse {
            tile_proxy_enabled: true,
            bbox: Some(MapBoundingBoxWire {
                min_lat: -1.1912,
                min_lon: 36.9155,
                max_lat: -1.1012,
                max_lon: 37.0055,
                center_lat: -1.1462,
                center_lon: 36.9605,
                min_zoom: 12,
                max_zoom: 17,
                default_zoom: Some(13),
                radius_meters: Some(5000),
            }),
            radius_meters: Some(5000),
            default_zoom: Some(13),
            last_osm_sync_unix: Some(now - 60),
            merchants: vec![MapMerchantPinWire {
                id: "osm:node-551122".to_string(),
                name: "Kimbo Solar Roastery".to_string(),
                category: "cafe".to_string(),
                landmark_label: "Kimbo Stage".to_string(),
                neighborhood: "Kimbo, Ruiru".to_string(),
                opening_hours: "Mo-Sa 07:00-19:00".to_string(),
                accepts_lightning: true,
                accepts_onchain: true,
                lat: -1.1471,
                lon: 36.9612,
                source: MapMerchantSourceWire::OsmExternal,
                verified_by_community: false,
                merchant_pubkey: None,
                osm_node_id: Some(551_122),
                updated_at_unix: now,
            }],
        };

        let transport = Arc::new(MockSprintETransport {
            captured_resolve_code: Mutex::new(None),
            captured_resolve_auth: Mutex::new(None),
            captured_approve_challenge: Mutex::new(None),
            captured_approve_sas: Mutex::new(None),
            captured_approve_auth: Mutex::new(None),
            map_response,
        });

        let uniq = format!("pca_sprint_e_map_persist_{}", std::process::id());
        let root_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target")
            .join("pca-test-sandboxes")
            .join(uniq);
        let _ = std::fs::remove_dir_all(&root_dir);
        std::fs::create_dir_all(&root_dir).unwrap();
        let db_path = root_dir.join("kijiji_vault.db");
        let msk_hex = "a7".repeat(32);

        let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(transport.clone());
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: root_dir.to_string_lossy().to_string(),
                    db_path: db_path.to_string_lossy().to_string(),
                    master_storage_key_hex: RedactedMskHex::from(msk_hex.as_str()),
                },
                "t-e3-cfg",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let _pk = rt
            .provision_native_account(rng.as_ref(), "246810", "t-e3-prov")
            .unwrap();
        {
            let mut cg = rt.communities.lock().unwrap();
            let mut seeded = CommunityRegistryState::seeded();
            for c in &mut seeded.joined {
                if c.community_id == seeded.active_community_id {
                    c.relay_url = "wss://relay.kijiji.org".to_string();
                    c.blossom_url = "https://media.kijiji.org".to_string();
                    c.lnurl_domain = "kijiji.org".to_string();
                }
            }
            seeded.joined.retain(|c| c.community_id == seeded.active_community_id);
            *cg = seeded;
        }
        rt.persist_communities_state_if_configured("t-e3-comm-save").unwrap();

        let set_role = |runtime: &AppRuntime, role: CommunityRole| {
            let mut cg = runtime.communities.lock().unwrap();
            let aid = cg.active_community_id.clone();
            for c in &mut cg.joined {
                if c.community_id == aid {
                    c.role = role;
                }
            }
        };

        // (a) Admin-eligible roles see `builtin_admin_dashboard_login`; ALL lower roles MUST NOT!
        for admin_role in [
            CommunityRole::Owner,
            CommunityRole::BoardAdmin,
            CommunityRole::Moderator,
            CommunityRole::Educator,
        ] {
            set_role(&rt, admin_role);
            let out = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({ "command": "load_workshop_tools" }),
            ));
            let tools = out["tools"].as_array().unwrap();
            assert!(
                tools.iter().any(|t| t["id"] == "builtin_admin_dashboard_login"
                    && t["drawer_type"] == "admin_dashboard_login"
                    && t["icon_id"] == "shield"),
                "expected builtin_admin_dashboard_login for role {admin_role:?}"
            );
        }

        for non_admin_role in [
            CommunityRole::VerifiedMerchant,
            CommunityRole::ShopManager,
            CommunityRole::CashierPos,
            CommunityRole::ProgramMember,
            CommunityRole::Neighbor,
            CommunityRole::ProbationMember,
            CommunityRole::Tourist,
        ] {
            set_role(&rt, non_admin_role);
            let out = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({ "command": "load_workshop_tools" }),
            ));
            let tools = out["tools"].as_array().unwrap();
            assert!(
                !tools.iter().any(|t| t["id"] == "builtin_admin_dashboard_login"),
                "builtin_admin_dashboard_login MUST NOT appear for role {non_admin_role:?}"
            );
            // Lower roles MUST be rejected by ResolveAdminQrLogin & ApproveAdminQrLogin with RelayChannelAclDenied!
            let res_err = dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "resolve_admin_qr_login",
                    "input": "kijiji-admin-login://v1?relay=https%3A%2F%2Frelay.kijiji.org&challenge=chg_abc12345&code=4829"
                }),
            );
            assert!(matches!(
                res_err,
                RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayChannelAclDenied
            ));
            let app_err = dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_admin_qr_login",
                    "challenge_id": "chg_abc12345",
                    "sas_code": "4829"
                }),
            );
            assert!(matches!(
                app_err,
                RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayChannelAclDenied
            ));
        }

        // (b) Anti-phishing origin pinning & short-code resolution for Owner
        set_role(&rt, CommunityRole::Owner);

        // Phishing QR pointing to a different server MUST fail closed with SignerRelayUrlMismatch!
        let phish = dispatch_json(
            &rt,
            serde_json::json!({
                "command": "resolve_admin_qr_login",
                "input": "kijiji-admin-login://v1?relay=https%3A%2F%2Fevil.phish.example&challenge=chg_abc12345&code=4829"
            }),
        );
        assert!(matches!(
            phish,
            RuntimeCommandResponse::Err { error } if error.code == ErrorCode::SignerRelayUrlMismatch
        ));

        // URI attempting to smuggle poll_secret MUST fail closed!
        let smuggle = dispatch_json(
            &rt,
            serde_json::json!({
                "command": "resolve_admin_qr_login",
                "input": "kijiji-admin-login://v1?relay=https%3A%2F%2Frelay.kijiji.org&challenge=chg_abc12345&code=4829&poll_secret=leak"
            }),
        );
        assert!(matches!(
            smuggle,
            RuntimeCommandResponse::Err { error } if error.code == ErrorCode::AdmissionInviteMalformed
        ));

        // Matching origin QR resolves locally without contacting the server!
        let uri_ok = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "resolve_admin_qr_login",
                "input": "kijiji-admin-login://v1?relay=https%3A%2F%2Frelay.kijiji.org&challenge=chg_local_9999&code=4829"
            }),
        ));
        assert_eq!(uri_ok["challenge_id"], "chg_local_9999");
        assert_eq!(uri_ok["sas_code"], "4829");
        assert_eq!(uri_ok["relay_origin"], "https://relay.kijiji.org");
        assert_eq!(uri_ok["expires_at_unix"], now + 90);
        assert!(transport.captured_resolve_code.lock().unwrap().is_none());

        // Compact 8-char code strips hyphens/spaces, uppercases, signs NIP-98 POST + payload hash, and resolves via transport!
        let short_ok = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "resolve_admin_qr_login",
                "input": "kj48-af1c"
            }),
        ));
        assert_eq!(short_ok["challenge_id"], "qch_sprint_e_short_001");
        assert_eq!(short_ok["short_code"], "KJ48AF1C");
        assert_eq!(short_ok["sas_code"], "7391");
        assert_eq!(
            transport.captured_resolve_code.lock().unwrap().as_deref(),
            Some("KJ48AF1C")
        );
        let res_auth_ev: NostrEventEnvelope = serde_json::from_str(
            transport.captured_resolve_auth.lock().unwrap().as_deref().unwrap(),
        )
        .unwrap();
        assert_eq!(res_auth_ev.kind, 27235);
        assert_eq!(res_auth_ev.first_tag_value("method"), Some("POST"));
        assert_eq!(
            res_auth_ev.first_tag_value("u"),
            Some("https://relay.kijiji.org/api/v1/admin/auth/qr-resolve")
        );
        let expected_res_sha =
            sha256_hex(build_admin_qr_resolve_request_body("KJ48AF1C").as_bytes());
        assert_eq!(
            res_auth_ev.first_tag_value("payload"),
            Some(expected_res_sha.as_str())
        );
        verify_nostr_event_signature(&res_auth_ev, "t-e3-res-sig").unwrap();

        // (c) ApproveAdminQrLogin signs valid single-use NIP-98 bound to POST /api/v1/admin/auth/qr-approve + payload SHA-256!
        let approve_ok = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "approve_admin_qr_login",
                "challenge_id": "qch_sprint_e_short_001",
                "sas_code": "7391"
            }),
        ));
        assert_eq!(approve_ok["approved"], true);
        assert_eq!(approve_ok["challenge_id"], "qch_sprint_e_short_001");
        assert_eq!(approve_ok["expires_at_unix"], 1_799_000_900);
        assert_eq!(
            transport.captured_approve_challenge.lock().unwrap().as_deref(),
            Some("qch_sprint_e_short_001")
        );
        assert_eq!(
            transport.captured_approve_sas.lock().unwrap().as_deref(),
            Some("7391")
        );
        let app_auth_ev: NostrEventEnvelope = serde_json::from_str(
            transport.captured_approve_auth.lock().unwrap().as_deref().unwrap(),
        )
        .unwrap();
        assert_eq!(app_auth_ev.kind, 27235);
        assert_eq!(app_auth_ev.first_tag_value("method"), Some("POST"));
        assert_eq!(
            app_auth_ev.first_tag_value("u"),
            Some("https://relay.kijiji.org/api/v1/admin/auth/qr-approve")
        );
        let expected_app_sha = sha256_hex(
            build_admin_qr_approve_request_body("qch_sprint_e_short_001", "7391").as_bytes(),
        );
        assert_eq!(
            app_auth_ev.first_tag_value("payload"),
            Some(expected_app_sha.as_str())
        );
        verify_nostr_event_signature(&app_auth_ev, "t-e3-app-sig").unwrap();

        // (d) OSM merchant fields (`neighborhood`, `opening_hours`, `accepts_lightning`, `accepts_onchain`,
        // `radius_meters`, `default_zoom`, `osm_external`) round-trip through FetchMapMerchants,
        // QueryCachedMapMerchants, AND encrypted SQLite cold restart!
        let fetched = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "fetch_map_merchants" }),
        ));
        assert_eq!(fetched["bbox"]["radius_meters"], 5000);
        assert_eq!(fetched["bbox"]["default_zoom"], 13);
        assert_eq!(fetched["merchants"][0]["source"], "osm_external");
        assert_eq!(fetched["merchants"][0]["neighborhood"], "Kimbo, Ruiru");
        assert_eq!(fetched["merchants"][0]["opening_hours"], "Mo-Sa 07:00-19:00");
        assert_eq!(fetched["merchants"][0]["accepts_lightning"], true);
        assert_eq!(fetched["merchants"][0]["accepts_onchain"], true);
        drop(rt);

        // Cold restart hydrates persisted `map_merchants_v1` with ALL OSM fields intact!
        let rt2 = AppRuntime::new_with_entropy(false, clock, rng);
        assert!(matches!(
            rt2.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: root_dir.to_string_lossy().to_string(),
                    db_path: db_path.to_string_lossy().to_string(),
                    master_storage_key_hex: RedactedMskHex::from(msk_hex.as_str()),
                },
                "t-e3-cfg2",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(matches!(
            rt2.execute_command(
                RuntimeCommand::UnlockSpendPin {
                    pin: RedactedPin::from("246810"),
                },
                "t-e3-unlock2",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let cached_restarted = expect_ok_json(dispatch_json(
            &rt2,
            serde_json::json!({ "command": "query_cached_map_merchants" }),
        ));
        assert_eq!(cached_restarted["bbox"]["radius_meters"], 5000);
        assert_eq!(cached_restarted["bbox"]["default_zoom"], 13);
        assert_eq!(cached_restarted["merchants"][0]["source"], "osm_external");
        assert_eq!(cached_restarted["merchants"][0]["neighborhood"], "Kimbo, Ruiru");
        assert_eq!(
            cached_restarted["merchants"][0]["opening_hours"],
            "Mo-Sa 07:00-19:00"
        );
        assert_eq!(cached_restarted["merchants"][0]["accepts_lightning"], true);
        assert_eq!(cached_restarted["merchants"][0]["accepts_onchain"], true);
        drop(rt2);
        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn sprint_f_merchant_claims_and_classroom_phone_signing_rbac_redaction_and_local_bip340() {
        use crate::network::{
            CompleteAdminSignRequestWireResponse, LiveNetworkTransport,
            MerchantClaimMeWireResponse, MerchantClaimSubmitWireOutcome,
            MerchantClaimWithdrawWireResponse, MerchantVerificationClaimWire, Nip42SignerFn,
            PendingAdminSignRequestWire, PendingAdminSignRequestsWireResponse, RelayPublishResult,
            RelaySyncBatchResult, TransportFuture,
        };
        use adapter_relay_sync::http_client::{
            AdmissionRedeemWireResult, BlossomFetchWireResult, BlossomUploadWireResult,
            Nip11FetchedDocument,
        };
        use core_custody::verify_nostr_event_signature;
        use core_types::MediaClass;
        use std::sync::Mutex;

        struct SprintFMockTransport {
            submit_calls: Mutex<usize>,
            captured_claim_body: Mutex<Option<String>>,
            captured_claim_auth: Mutex<Option<String>>,
            next_submit_error_code: Mutex<Option<String>>,
            captured_me_auth: Mutex<Option<String>>,
            captured_withdraw_auth: Mutex<Option<String>>,
            captured_pending_auth: Mutex<Option<String>>,
            captured_complete_req_id: Mutex<Option<String>>,
            captured_complete_ev_json: Mutex<Option<String>>,
            captured_complete_auth: Mutex<Option<String>>,
            claim_pk: String,
        }

        impl LiveNetworkTransport for SprintFMockTransport {
            fn is_live_enabled(&self) -> bool {
                true
            }
            fn fetch_nip11<'a>(
                &'a self,
                _: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> TransportFuture<'a, Nip11FetchedDocument> {
                Box::pin(async move {
                    Err(DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "mock",
                        trace_id,
                    ))
                })
            }
            fn redeem_admission_invite<'a>(
                &'a self,
                _: &'a str,
                _: &'a str,
                _: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> TransportFuture<'a, AdmissionRedeemWireResult> {
                Box::pin(async move {
                    Err(DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "mock",
                        trace_id,
                    ))
                })
            }
            fn sync_community_relay<'a>(
                &'a self,
                _: &'a str,
                _: Option<i64>,
                _: Nip42SignerFn,
                _: tokio::sync::watch::Receiver<u64>,
                _: &'a str,
            ) -> TransportFuture<'a, RelaySyncBatchResult> {
                Box::pin(async move {
                    Ok(RelaySyncBatchResult {
                        events: Vec::new(),
                        revoked_or_closed: false,
                    })
                })
            }
            fn publish_community_event<'a>(
                &'a self,
                _: &'a str,
                _: &'a NostrEventEnvelope,
                _: Nip42SignerFn,
                _: tokio::sync::watch::Receiver<u64>,
                _: &'a str,
            ) -> TransportFuture<'a, RelayPublishResult> {
                Box::pin(async move {
                    Ok(RelayPublishResult {
                        accepted: true,
                        message: String::new(),
                        revoked_or_closed: false,
                    })
                })
            }
            fn sync_public_relay<'a>(
                &'a self,
                _: &'a str,
                _: Option<i64>,
                _: tokio::sync::watch::Receiver<u64>,
                _: &'a str,
            ) -> TransportFuture<'a, Vec<NostrEventEnvelope>> {
                Box::pin(async move { Ok(Vec::new()) })
            }
            fn publish_public_event<'a>(
                &'a self,
                _: &'a str,
                _: &'a NostrEventEnvelope,
                _: &'a [String],
                _: tokio::sync::watch::Receiver<u64>,
                _: &'a str,
            ) -> TransportFuture<'a, (bool, String)> {
                Box::pin(async move { Ok((true, String::new())) })
            }
            fn upload_blossom<'a>(
                &'a self,
                _: &'a str,
                _: MediaClass,
                _: &'a str,
                _: &'a [u8],
                _: &'a str,
                _: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> TransportFuture<'a, BlossomUploadWireResult> {
                Box::pin(async move {
                    Err(DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "mock",
                        trace_id,
                    ))
                })
            }
            fn fetch_blossom<'a>(
                &'a self,
                _: &'a str,
                _: &'a str,
                _: MediaClass,
                _: Option<&'a str>,
                _: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> TransportFuture<'a, BlossomFetchWireResult> {
                Box::pin(async move {
                    Err(DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "mock",
                        trace_id,
                    ))
                })
            }
            fn submit_merchant_claim<'a>(
                &'a self,
                _relay_wss_url: &'a str,
                request_json: &'a str,
                nip98_auth_json: &'a str,
                _cancel_rx: tokio::sync::watch::Receiver<u64>,
                _trace_id: &'a str,
            ) -> TransportFuture<'a, MerchantClaimSubmitWireOutcome> {
                *self.submit_calls.lock().unwrap() += 1;
                *self.captured_claim_body.lock().unwrap() = Some(request_json.to_string());
                *self.captured_claim_auth.lock().unwrap() = Some(nip98_auth_json.to_string());
                let forced_err = self.next_submit_error_code.lock().unwrap().take();
                let pk = self.claim_pk.clone();
                Box::pin(async move {
                    if let Some(code) = forced_err {
                        return Ok(MerchantClaimSubmitWireOutcome {
                            claim: None,
                            error_code: Some(code),
                        });
                    }
                    Ok(MerchantClaimSubmitWireOutcome {
                        claim: Some(MerchantVerificationClaimWire {
                            claim_id: format!("mcl_{}", "ab".repeat(12)),
                            claimant_pubkey: pk,
                            osm_node_id: Some(9001001),
                            requested_shop_name: "Ruiru Bitcoin Roastery".to_string(),
                            requested_category: "cafe".to_string(),
                            requested_landmark: "Kimbo Bypass".to_string(),
                            requested_lat_e5: Some(-114980),
                            requested_lon_e5: Some(3696480),
                            steward_note: "Ask for Faith at front desk".to_string(),
                            status: "pending".to_string(),
                            reviewed_by_pubkey: None,
                            review_reason: String::new(),
                            created_at_unix: 1_799_500_000,
                            updated_at_unix: 1_799_500_000,
                        }),
                        error_code: None,
                    })
                })
            }
            fn fetch_my_merchant_claim<'a>(
                &'a self,
                _relay_wss_url: &'a str,
                nip98_auth_json: &'a str,
                _cancel_rx: tokio::sync::watch::Receiver<u64>,
                _trace_id: &'a str,
            ) -> TransportFuture<'a, MerchantClaimMeWireResponse> {
                *self.captured_me_auth.lock().unwrap() = Some(nip98_auth_json.to_string());
                let pk = self.claim_pk.clone();
                Box::pin(async move {
                    Ok(MerchantClaimMeWireResponse {
                        claim: Some(MerchantVerificationClaimWire {
                            claim_id: format!("mcl_{}", "ab".repeat(12)),
                            claimant_pubkey: pk,
                            osm_node_id: Some(9001001),
                            requested_shop_name: "Ruiru Bitcoin Roastery".to_string(),
                            requested_category: "cafe".to_string(),
                            requested_landmark: "Kimbo Bypass".to_string(),
                            requested_lat_e5: Some(-114980),
                            requested_lon_e5: Some(3696480),
                            steward_note: "Ask for Faith at front desk".to_string(),
                            status: "pending".to_string(),
                            reviewed_by_pubkey: None,
                            review_reason: String::new(),
                            created_at_unix: 1_799_500_000,
                            updated_at_unix: 1_799_500_000,
                        }),
                    })
                })
            }
            fn withdraw_my_merchant_claim<'a>(
                &'a self,
                _relay_wss_url: &'a str,
                nip98_auth_json: &'a str,
                _cancel_rx: tokio::sync::watch::Receiver<u64>,
                _trace_id: &'a str,
            ) -> TransportFuture<'a, MerchantClaimWithdrawWireResponse> {
                *self.captured_withdraw_auth.lock().unwrap() = Some(nip98_auth_json.to_string());
                let pk = self.claim_pk.clone();
                Box::pin(async move {
                    Ok(MerchantClaimWithdrawWireResponse {
                        claim: MerchantVerificationClaimWire {
                            claim_id: format!("mcl_{}", "ab".repeat(12)),
                            claimant_pubkey: pk,
                            osm_node_id: Some(9001001),
                            requested_shop_name: "Ruiru Bitcoin Roastery".to_string(),
                            requested_category: "cafe".to_string(),
                            requested_landmark: "Kimbo Bypass".to_string(),
                            requested_lat_e5: Some(-114980),
                            requested_lon_e5: Some(3696480),
                            steward_note: "Ask for Faith at front desk".to_string(),
                            status: "withdrawn".to_string(),
                            reviewed_by_pubkey: None,
                            review_reason: String::new(),
                            created_at_unix: 1_799_500_000,
                            updated_at_unix: 1_799_500_050,
                        },
                    })
                })
            }
            fn fetch_pending_admin_sign_requests<'a>(
                &'a self,
                _relay_wss_url: &'a str,
                nip98_auth_json: &'a str,
                _cancel_rx: tokio::sync::watch::Receiver<u64>,
                _trace_id: &'a str,
            ) -> TransportFuture<'a, PendingAdminSignRequestsWireResponse> {
                *self.captured_pending_auth.lock().unwrap() = Some(nip98_auth_json.to_string());
                Box::pin(async move {
                    Ok(PendingAdminSignRequestsWireResponse {
                        requests: vec![PendingAdminSignRequestWire {
                            req_id: format!("srq_{}", "cd".repeat(12)),
                            kind: 30004,
                            summary_label: "Community Tour".to_string(),
                            d_slug: "community-tour".to_string(),
                            tags: vec![
                                vec!["-".to_string()],
                                vec!["d".to_string(), "community-tour".to_string()],
                                vec!["title".to_string(), "Community Tour".to_string()],
                                vec!["role".to_string(), "tourist".to_string()],
                                vec!["role".to_string(), "neighbor".to_string()],
                            ],
                            content: "Welcome to our local Bitcoin circular economy.".to_string(),
                            created_at_unix: 1_799_500_000,
                            expires_at_unix: 1_799_500_600,
                        }],
                    })
                })
            }
            fn complete_admin_sign_request<'a>(
                &'a self,
                _relay_wss_url: &'a str,
                req_id: &'a str,
                signed_event_json: &'a str,
                nip98_auth_json: &'a str,
                _cancel_rx: tokio::sync::watch::Receiver<u64>,
                _trace_id: &'a str,
            ) -> TransportFuture<'a, CompleteAdminSignRequestWireResponse> {
                *self.captured_complete_req_id.lock().unwrap() = Some(req_id.to_string());
                *self.captured_complete_ev_json.lock().unwrap() =
                    Some(signed_event_json.to_string());
                *self.captured_complete_auth.lock().unwrap() = Some(nip98_auth_json.to_string());
                let ev: NostrEventEnvelope = serde_json::from_str(signed_event_json).unwrap();
                let req_owned = req_id.to_string();
                let d_slug = ev.first_tag_value("d").unwrap_or("community-tour").to_string();
                let kind = ev.kind;
                let event_id = ev.id;
                Box::pin(async move {
                    Ok(CompleteAdminSignRequestWireResponse {
                        req_id: req_owned,
                        status: "completed".to_string(),
                        event_id,
                        kind,
                        d_slug,
                        deleted_count: None,
                        deleted_coords: Vec::new(),
                        deleted_event_ids: Vec::new(),
                    })
                })
            }
        }

        // 1. RuntimeCommand::SubmitMerchantClaim Debug MUST redact steward_note!
        let cmd_dbg = format!(
            "{:?}",
            RuntimeCommand::SubmitMerchantClaim {
                osm_node_id: Some(9001001),
                shop_name: "Ruiru Bitcoin Roastery".to_string(),
                shop_category: Some("cafe".to_string()),
                landmark_label: "Kimbo Bypass".to_string(),
                steward_note: Some("SECRET_FAITH_FRONT_DESK".to_string()),
            }
        );
        assert!(!cmd_dbg.contains("SECRET_FAITH_FRONT_DESK"));
        assert!(cmd_dbg.contains("<REDACTED_STEWARD_NOTE>"));

        let now = 1_799_500_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(99_001));
        let base_rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone());
        let own_pk = base_rt
            .provision_native_account(rng.as_ref(), "246810", "t-sf-prov")
            .unwrap();
        drop(base_rt);

        let transport = Arc::new(SprintFMockTransport {
            submit_calls: Mutex::new(0),
            captured_claim_body: Mutex::new(None),
            captured_claim_auth: Mutex::new(None),
            next_submit_error_code: Mutex::new(None),
            captured_me_auth: Mutex::new(None),
            captured_withdraw_auth: Mutex::new(None),
            captured_pending_auth: Mutex::new(None),
            captured_complete_req_id: Mutex::new(None),
            captured_complete_ev_json: Mutex::new(None),
            captured_complete_auth: Mutex::new(None),
            claim_pk: own_pk.clone(),
        });
        let rng2 = Arc::new(SeededDeterministicRng::new(99_001));
        let rt = AppRuntime::new_with_entropy(false, clock, rng2.clone())
            .with_network_transport(transport.clone());
        let rt_pk = rt
            .provision_native_account(rng2.as_ref(), "246810", "t-sf-prov2")
            .unwrap();
        assert_eq!(rt_pk, own_pk);

        // 2. Tourist, ShopManager, CashierPos DENIED locally fail-closed BEFORE touching network!
        for denied_claim_role in [
            CommunityRole::Tourist,
            CommunityRole::ShopManager,
            CommunityRole::CashierPos,
        ] {
            set_active_role(&rt, denied_claim_role);
            expect_err_code(
                dispatch_json(
                    &rt,
                    serde_json::json!({
                        "command": "submit_merchant_claim",
                        "osm_node_id": 9001001,
                        "shop_name": "Ruiru Bitcoin Roastery",
                        "shop_category": "cafe",
                        "landmark_label": "Kimbo Bypass",
                        "steward_note": "Ask for Faith"
                    }),
                ),
                ErrorCode::RelayChannelAclDenied,
            );
            expect_err_code(
                dispatch_json(&rt, serde_json::json!({ "command": "load_my_merchant_claim" })),
                ErrorCode::RelayChannelAclDenied,
            );
            expect_err_code(
                dispatch_json(
                    &rt,
                    serde_json::json!({ "command": "withdraw_my_merchant_claim" }),
                ),
                ErrorCode::RelayChannelAclDenied,
            );
        }
        // SEC-SF-02: VerifiedMerchant rejected locally with MerchantShopAlreadyClaimed (zero network calls!)
        set_active_role(&rt, CommunityRole::VerifiedMerchant);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "submit_merchant_claim",
                    "osm_node_id": 9001001,
                    "shop_name": "Ruiru Bitcoin Roastery",
                    "shop_category": "cafe",
                    "landmark_label": "Kimbo Bypass"
                }),
            ),
            ErrorCode::MerchantShopAlreadyClaimed,
        );
        assert_eq!(*transport.submit_calls.lock().unwrap(), 0);

        // 3. Neighbor submits OSM-linked claim with private steward_note -> fresh NIP-98 SHA-256 verified!
        set_active_role(&rt, CommunityRole::Neighbor);
        let claim_ok = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "submit_merchant_claim",
                "osm_node_id": 9001001,
                "shop_name": "Ruiru Bitcoin Roastery",
                "shop_category": "cafe",
                "landmark_label": "Kimbo Bypass",
                "steward_note": "Ask for Faith at front desk"
            }),
        ));
        assert_eq!(claim_ok["claim"]["status"], "pending");
        assert_eq!(claim_ok["claim"]["osm_node_id"], 9001001);
        assert!(claim_ok.get("error_code").is_none());

        let sent_body = transport.captured_claim_body.lock().unwrap().clone().unwrap();
        let sent_val: serde_json::Value = serde_json::from_str(&sent_body).unwrap();
        assert_eq!(sent_val["osm_node_id"], 9001001);
        assert_eq!(sent_val["requested_shop_name"], "Ruiru Bitcoin Roastery");
        assert_eq!(sent_val["requested_category"], "cafe");
        assert_eq!(sent_val["requested_landmark"], "Kimbo Bypass");
        assert_eq!(sent_val["steward_note"], "Ask for Faith at front desk");
        assert!(sent_val.get("requested_lat_e5").is_none());
        let claim_auth: NostrEventEnvelope = serde_json::from_str(
            transport.captured_claim_auth.lock().unwrap().as_deref().unwrap(),
        )
        .unwrap();
        assert_eq!(claim_auth.first_tag_value("method"), Some("POST"));
        assert_eq!(
            claim_auth.first_tag_value("u"),
            Some("https://relay.kijiji.example/api/v1/merchants/claims")
        );
        assert_eq!(
            claim_auth.first_tag_value("payload"),
            Some(sha256_hex(sent_body.as_bytes()).as_str())
        );
        verify_nostr_event_signature(&claim_auth, "t-sf-claim-sig").unwrap();

        // Conflict code surfaces cleanly to Flutter!
        *transport.next_submit_error_code.lock().unwrap() =
            Some("MERCHANT_SHOP_ALREADY_CLAIMED".to_string());
        let conflict = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "submit_merchant_claim",
                "osm_node_id": 9001001,
                "shop_name": "Ruiru Bitcoin Roastery",
                "landmark_label": "Kimbo Bypass"
            }),
        ));
        assert!(conflict["claim"].is_null());
        assert_eq!(conflict["error_code"], "MERCHANT_SHOP_ALREADY_CLAIMED");

        // LoadMyMerchantClaim & WithdrawMyMerchantClaim
        let my_claim = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "load_my_merchant_claim" }),
        ));
        assert_eq!(my_claim["claim"]["status"], "pending");
        let withdrawn = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "withdraw_my_merchant_claim" }),
        ));
        assert_eq!(withdrawn["claim"]["status"], "withdrawn");

        // 4. Phone Signing Queue: Neighbor, Moderator, VerifiedMerchant, Tourist DENIED fail-closed!
        let req_id = format!("srq_{}", "cd".repeat(12));
        for denied in [
            CommunityRole::Tourist,
            CommunityRole::ProbationMember,
            CommunityRole::Neighbor,
            CommunityRole::VerifiedMerchant,
            CommunityRole::Moderator,
        ] {
            set_active_role(&rt, denied);
            expect_err_code(
                dispatch_json(
                    &rt,
                    serde_json::json!({ "command": "load_pending_admin_sign_requests" }),
                ),
                ErrorCode::RelayChannelAclDenied,
            );
            expect_err_code(
                dispatch_json(
                    &rt,
                    serde_json::json!({
                        "command": "approve_and_sign_admin_request",
                        "req_id": req_id,
                        "kind": 30004,
                        "tags": [["-"], ["d", "community-tour"], ["title", "Community Tour"], ["role", "tourist"]],
                        "content": "Welcome"
                    }),
                ),
                ErrorCode::RelayChannelAclDenied,
            );
        }

        // 5. Educator & Owner allowed: rejects HTML/missing `-`, then locally BIP-340 signs exact event & submits to /complete!
        set_active_role(&rt, CommunityRole::Educator);
        let pending = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "load_pending_admin_sign_requests" }),
        ));
        assert_eq!(pending["requests"].as_array().unwrap().len(), 1);
        assert_eq!(pending["requests"][0]["summary_label"], "Community Tour");

        // Raw HTML blocked before signing
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_admin_request",
                    "req_id": req_id,
                    "kind": 30004,
                    "tags": [["-"], ["d", "community-tour"], ["title", "Tour"], ["role", "tourist"]],
                    "content": "<script>alert(1)</script>"
                }),
            ),
            ErrorCode::ClassroomRawHtmlRejected,
        );

        // Missing NIP-70 `-` blocked before signing
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_admin_request",
                    "req_id": req_id,
                    "kind": 30004,
                    "tags": [["d", "community-tour"], ["title", "Tour"], ["role", "tourist"]],
                    "content": "Clean welcome"
                }),
            ),
            ErrorCode::RelayScopeLeakBlocked,
        );

        // SEC-SF-01: NIP-29 channel `"h"` tag blocked fail-closed BEFORE signing!
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_admin_request",
                    "req_id": req_id,
                    "kind": 30004,
                    "tags": [["-"], ["d", "community-tour"], ["h", "board-private"], ["title", "Tour"], ["role", "tourist"]],
                    "content": "Clean welcome"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_admin_request",
                    "req_id": req_id,
                    "kind": 30004,
                    "tags": [["-"], ["d", "community-tour"], ["h"], ["title", "Tour"], ["role", "tourist"]],
                    "content": "Clean welcome"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );

        // NB-SF-03: Duplicate `"d"` tag blocked before signing!
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_admin_request",
                    "req_id": req_id,
                    "kind": 30004,
                    "tags": [["-"], ["d", "community-tour"], ["d", "other-slug"], ["title", "Tour"], ["role", "tourist"]],
                    "content": "Clean welcome"
                }),
            ),
            ErrorCode::ClassroomCurriculumMissingLesson,
        );

        // NB-SF-03: Strict quiz_json parity (empty quiz_id, duplicate q.id / c.id, HTML in id, > 20 questions)
        let dup_choice_quiz = serde_json::json!({
            "schema_version": "1",
            "quiz_id": "quiz-1",
            "pass_threshold_pct": 80,
            "questions": [{
                "id": "q1",
                "prompt_plain_text": "What is Bitcoin?",
                "choices": [
                    { "id": "a", "text_plain_text": "Digital cash" },
                    { "id": "a", "text_plain_text": "Duplicate id" }
                ],
                "correct_choice_id": "a"
            }]
        })
        .to_string();
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_admin_request",
                    "req_id": req_id,
                    "kind": 30023,
                    "tags": [["-"], ["d", "lesson-1"], ["title", "Lesson 1"], ["quiz_json", dup_choice_quiz]],
                    "content": "Clean lesson"
                }),
            ),
            ErrorCode::ClassroomQuizSchemaInvalid,
        );

        let html_in_qid_quiz = serde_json::json!({
            "schema_version": "1",
            "quiz_id": "quiz-1",
            "pass_threshold_pct": 80,
            "questions": [{
                "id": "<script>x</script>",
                "prompt_plain_text": "What is Bitcoin?",
                "choices": [
                    { "id": "a", "text_plain_text": "Digital cash" },
                    { "id": "b", "text_plain_text": "Bank token" }
                ],
                "correct_choice_id": "a"
            }]
        })
        .to_string();
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_admin_request",
                    "req_id": req_id,
                    "kind": 30023,
                    "tags": [["-"], ["d", "lesson-1"], ["title", "Lesson 1"], ["quiz_json", html_in_qid_quiz]],
                    "content": "Clean lesson"
                }),
            ),
            ErrorCode::ClassroomRawHtmlRejected,
        );

        let empty_quiz_id = serde_json::json!({
            "schema_version": "1",
            "quiz_id": "   ",
            "pass_threshold_pct": 80,
            "questions": [{
                "id": "q1",
                "prompt_plain_text": "What is Bitcoin?",
                "choices": [
                    { "id": "a", "text_plain_text": "Digital cash" },
                    { "id": "b", "text_plain_text": "Bank token" }
                ],
                "correct_choice_id": "a"
            }]
        })
        .to_string();
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_admin_request",
                    "req_id": req_id,
                    "kind": 30023,
                    "tags": [["-"], ["d", "lesson-1"], ["title", "Lesson 1"], ["quiz_json", empty_quiz_id]],
                    "content": "Clean lesson"
                }),
            ),
            ErrorCode::ClassroomQuizSchemaInvalid,
        );
        let dup_question_quiz = serde_json::json!({
            "schema_version": "1",
            "quiz_id": "quiz-1",
            "pass_threshold_pct": 80,
            "questions": [
                {
                    "id": "q1",
                    "prompt_plain_text": "Q1?",
                    "choices": [
                        { "id": "a", "text_plain_text": "Yes" },
                        { "id": "b", "text_plain_text": "No" }
                    ],
                    "correct_choice_id": "a"
                },
                {
                    "id": "q1",
                    "prompt_plain_text": "Q2 duplicate id?",
                    "choices": [
                        { "id": "a", "text_plain_text": "Yes" },
                        { "id": "b", "text_plain_text": "No" }
                    ],
                    "correct_choice_id": "a"
                }
            ]
        })
        .to_string();
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_admin_request",
                    "req_id": req_id,
                    "kind": 30023,
                    "tags": [["-"], ["d", "lesson-1"], ["title", "Lesson 1"], ["quiz_json", dup_question_quiz]],
                    "content": "Clean lesson"
                }),
            ),
            ErrorCode::ClassroomQuizSchemaInvalid,
        );
        let too_many_questions: Vec<serde_json::Value> = (1..=21)
            .map(|i| {
                serde_json::json!({
                    "id": format!("q{i}"),
                    "prompt_plain_text": format!("Question {i}?"),
                    "choices": [
                        { "id": "a", "text_plain_text": "Yes" },
                        { "id": "b", "text_plain_text": "No" }
                    ],
                    "correct_choice_id": "a"
                })
            })
            .collect();
        let overflow_quiz = serde_json::json!({
            "schema_version": "1",
            "quiz_id": "quiz-overflow",
            "pass_threshold_pct": 80,
            "questions": too_many_questions
        })
        .to_string();
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_admin_request",
                    "req_id": req_id,
                    "kind": 30023,
                    "tags": [["-"], ["d", "lesson-1"], ["title", "Lesson 1"], ["quiz_json", overflow_quiz]],
                    "content": "Clean lesson"
                }),
            ),
            ErrorCode::ClassroomQuizSchemaInvalid,
        );
        assert!(transport.captured_complete_ev_json.lock().unwrap().is_none());

        // Valid sign & complete for Educator -> local vault signs exact event!
        set_active_role(&rt, CommunityRole::Owner);
        let exact_tags = vec![
            vec!["-".to_string()],
            vec!["d".to_string(), "community-tour".to_string()],
            vec!["title".to_string(), "Community Tour".to_string()],
            vec!["role".to_string(), "tourist".to_string()],
            vec!["role".to_string(), "neighbor".to_string()],
        ];
        let signed_resp = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "approve_and_sign_admin_request",
                "req_id": req_id,
                "kind": 30004,
                "tags": exact_tags,
                "content": "Welcome to our local Bitcoin circular economy."
            }),
        ));
        assert_eq!(signed_resp["status"], "completed");
        assert_eq!(signed_resp["req_id"], req_id);
        assert_eq!(signed_resp["kind"], 30004);
        assert_eq!(signed_resp["d_slug"], "community-tour");

        let sent_ev_json = transport
            .captured_complete_ev_json
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        let sent_ev: NostrEventEnvelope = serde_json::from_str(&sent_ev_json).unwrap();
        assert_eq!(sent_ev.pubkey, own_pk);
        assert_eq!(sent_ev.kind, 30004);
        assert_eq!(sent_ev.tags, exact_tags);
        assert_eq!(sent_ev.content, "Welcome to our local Bitcoin circular economy.");
        verify_nostr_event_signature(&sent_ev, "t-sf-signed-ev").unwrap();
        assert_eq!(signed_resp["event_id"], sent_ev.id);

        let complete_auth: NostrEventEnvelope = serde_json::from_str(
            transport.captured_complete_auth.lock().unwrap().as_deref().unwrap(),
        )
        .unwrap();
        assert_eq!(complete_auth.first_tag_value("method"), Some("POST"));
        assert_eq!(
            complete_auth.first_tag_value("u"),
            Some(
                format!(
                    "https://relay.kijiji.example/api/v1/admin/classroom/sign-requests/{req_id}/complete"
                )
                .as_str()
            )
        );
        let expected_complete_sha =
            sha256_hex(build_complete_admin_sign_request_body(&sent_ev_json).as_bytes());
        assert_eq!(
            complete_auth.first_tag_value("payload"),
            Some(expected_complete_sha.as_str())
        );
        verify_nostr_event_signature(&complete_auth, "t-sf-complete-auth").unwrap();

        // 6. Safe diagnostics scrubs `mcl_` and `srq_` prefixes
        let diag_mcl = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "build_safe_diagnostics",
                "last_trace_id": format!("mcl_{}", "11".repeat(12))
            }),
        ));
        assert!(!diag_mcl["diagnostics_text"].as_str().unwrap().contains("mcl_"));
        let diag_srq = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "build_safe_diagnostics",
                "last_trace_id": format!("srq_{}", "22".repeat(12))
            }),
        ));
        assert!(!diag_srq["diagnostics_text"].as_str().unwrap().contains("srq_"));
    }

    #[test]
    fn sprint_g_classroom_course_kind30004_pinned_image_presign_and_projection() {
        use crate::network::{
            CompleteAdminSignRequestWireResponse, LiveNetworkTransport, Nip42SignerFn,
            TransportFuture,
        };

        struct ClassroomCoverSignMockTransport;
        impl LiveNetworkTransport for ClassroomCoverSignMockTransport {
            fn is_live_enabled(&self) -> bool {
                true
            }
            fn fetch_nip11<'a>(
                &'a self,
                _: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, adapter_relay_sync::http_client::Nip11FetchedDocument> {
                Box::pin(async move {
                    Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t))
                })
            }
            fn redeem_admission_invite<'a>(
                &'a self,
                _: &'a str,
                _: &'a str,
                _: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, adapter_relay_sync::http_client::AdmissionRedeemWireResult>
            {
                Box::pin(async move {
                    Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t))
                })
            }
            fn sync_community_relay<'a>(
                &'a self,
                _: &'a str,
                _: Option<i64>,
                _: Nip42SignerFn,
                _: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, crate::network::RelaySyncBatchResult> {
                Box::pin(async move {
                    Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t))
                })
            }
            fn publish_community_event<'a>(
                &'a self,
                _: &'a str,
                _: &'a NostrEventEnvelope,
                _: Nip42SignerFn,
                _: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, crate::network::RelayPublishResult> {
                Box::pin(async move {
                    Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t))
                })
            }
            fn sync_public_relay<'a>(
                &'a self,
                _: &'a str,
                _: Option<i64>,
                _: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, Vec<NostrEventEnvelope>> {
                Box::pin(async move {
                    Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t))
                })
            }
            fn publish_public_event<'a>(
                &'a self,
                _: &'a str,
                _: &'a NostrEventEnvelope,
                _: &'a [String],
                _: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, (bool, String)> {
                Box::pin(async move {
                    Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t))
                })
            }
            fn upload_blossom<'a>(
                &'a self,
                _: &'a str,
                _: core_types::MediaClass,
                _: &'a str,
                _: &'a [u8],
                _: &'a str,
                _: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, adapter_relay_sync::http_client::BlossomUploadWireResult> {
                Box::pin(async move {
                    Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t))
                })
            }
            fn fetch_blossom<'a>(
                &'a self,
                _: &'a str,
                _: &'a str,
                _: core_types::MediaClass,
                _: Option<&'a str>,
                _: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, adapter_relay_sync::http_client::BlossomFetchWireResult> {
                Box::pin(async move {
                    Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t))
                })
            }
            fn complete_admin_sign_request<'a>(
                &'a self,
                _: &'a str,
                req_id: &'a str,
                signed_event_json: &'a str,
                _: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                _: &'a str,
            ) -> TransportFuture<'a, CompleteAdminSignRequestWireResponse> {
                let ev: NostrEventEnvelope = serde_json::from_str(signed_event_json).unwrap();
                let req_owned = req_id.to_string();
                let d_slug = ev.first_tag_value("d").unwrap_or("btc-basics").to_string();
                let kind = ev.kind;
                let event_id = ev.id;
                Box::pin(async move {
                    Ok(CompleteAdminSignRequestWireResponse {
                        req_id: req_owned,
                        status: "completed".to_string(),
                        event_id,
                        kind,
                        d_slug,
                        deleted_count: None,
                        deleted_coords: Vec::new(),
                        deleted_event_ids: Vec::new(),
                    })
                })
            }
        }

        let clock = Arc::new(VirtualClock::new(1_710_100_000));
        let rng = Arc::new(SeededDeterministicRng::new(0x56_C4));
        let rt = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(Arc::new(ClassroomCoverSignMockTransport));
        let _own_pk = rt
            .provision_native_account(rng.as_ref(), "1234", "t-sg-cls-prov")
            .unwrap();
        {
            let mut cg = rt.communities.lock().unwrap();
            let comm = crate::queries::CommunityStateDto {
                community_id: "hub-cls".to_string(),
                name: "Classroom Hub".to_string(),
                relay_url: "wss://relay.cls-hub.org".to_string(),
                blossom_url: "https://media.cls-hub.org".to_string(),
                lnurl_domain: "cls-hub.org".to_string(),
                address_rail_mode: core_types::CommunityLnurlMode::SelfHostedCommunityLnurl,
                relay_pubkey: None,
                authoritative_lnurl_nostr_pubkey: None,
                fiat_currency: "KES".to_string(),
                city_weather_code: crate::queries::CityWeatherCode::Sunny,
                role: CommunityRole::Owner,
                p2p_listing_expiry_days: core_types::DEFAULT_MARKET_P2P_EXPIRY_DAYS,
                market_categories: core_protocol_engine::commerce::default_market_listing_categories(),
                welcome_message: None,
                default_language: None,
                tourist_can_post_general: false,
                avatar_image_url: None,
                banner_image_url: None,
            };
            cg.active_community_id = comm.community_id.clone();
            cg.joined = vec![comm];
        }
        let active_blossom = rt.communities.lock().unwrap().active().blossom_url;
        let digest = "c3".repeat(32);
        let pinned_cover = format!("{active_blossom}/blossom/{digest}");
        let req_id = format!("srq_{}", "99".repeat(12));

        // 1. Rejects external unpinned `image` URL fail-closed (`BlossomOriginInsecure`)
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_admin_request",
                    "req_id": req_id,
                    "kind": 30004,
                    "tags": [
                        ["-"],
                        ["d", "btc-basics"],
                        ["title", "Bitcoin Basics"],
                        ["role", "neighbor"],
                        ["image", format!("https://external.cdn.net/blossom/{digest}")]
                    ],
                    "content": "Course summary"
                }),
            ),
            ErrorCode::BlossomOriginInsecure,
        );

        // 2. Rejects duplicate `image` tags fail-closed (`BlossomOriginInsecure`)
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_admin_request",
                    "req_id": req_id,
                    "kind": 30004,
                    "tags": [
                        ["-"],
                        ["d", "btc-basics"],
                        ["title", "Bitcoin Basics"],
                        ["role", "neighbor"],
                        ["image", pinned_cover],
                        ["image", pinned_cover]
                    ],
                    "content": "Course summary"
                }),
            ),
            ErrorCode::BlossomOriginInsecure,
        );

        // 3. Rejects `image` tag on `kind:30023` lesson fail-closed (`BlossomOriginInsecure`)
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_admin_request",
                    "req_id": req_id,
                    "kind": 30023,
                    "tags": [
                        ["-"],
                        ["d", "btc-lesson-1"],
                        ["title", "Lesson 1"],
                        ["image", pinned_cover]
                    ],
                    "content": "Lesson markdown"
                }),
            ),
            ErrorCode::BlossomOriginInsecure,
        );

        // 4. Accepts valid pinned `["image", "https://<blossom_host>/blossom/<64hex>"]` on `kind:30004`
        // and immediately projects `cover_image_url` in `query_classroom_overview`!
        let ok_resp = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "approve_and_sign_admin_request",
                "req_id": req_id,
                "kind": 30004,
                "tags": [
                    ["-"],
                    ["d", "btc-basics"],
                    ["title", "Bitcoin Basics"],
                    ["role", "neighbor"],
                    ["role", "owner"],
                    ["image", pinned_cover]
                ],
                "content": "Course summary"
            }),
        ));
        assert_eq!(ok_resp["status"], "completed");

        let cls_json = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "query_classroom_overview" }),
        ));
        let courses = cls_json["courses"].as_array().unwrap();
        let btc_course = courses
            .iter()
            .find(|c| c["id"] == "btc-basics")
            .expect("ingested kind:30004 course must appear in classroom overview");
        assert_eq!(btc_course["cover_image_url"], pinned_cover);
    }

    #[test]
    fn sprint_h_governance_phone_signing_validates_rbac_tags_and_signs_announcement_and_group() {
        use crate::network::{
            CompleteGovernanceSignRequestWireResponse, LiveNetworkTransport, Nip42SignerFn,
            PendingGovernanceSignRequestWire, PendingGovernanceSignRequestsWireResponse,
            TransportFuture,
        };
        use std::sync::Mutex;

        struct GovernanceSignMockTransport {
            captured_auths: Mutex<Vec<String>>,
            captured_events: Mutex<Vec<NostrEventEnvelope>>,
            gsq_ann: String,
            gsq_grp: String,
        }
        impl LiveNetworkTransport for GovernanceSignMockTransport {
            fn is_live_enabled(&self) -> bool {
                true
            }
            fn fetch_nip11<'a>(
                &'a self,
                _: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, adapter_relay_sync::http_client::Nip11FetchedDocument> {
                Box::pin(async move {
                    Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t))
                })
            }
            fn redeem_admission_invite<'a>(
                &'a self,
                _: &'a str,
                _: &'a str,
                _: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, adapter_relay_sync::http_client::AdmissionRedeemWireResult>
            {
                Box::pin(async move {
                    Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t))
                })
            }
            fn sync_community_relay<'a>(
                &'a self,
                _: &'a str,
                _: Option<i64>,
                _: Nip42SignerFn,
                _: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, crate::network::RelaySyncBatchResult> {
                Box::pin(async move {
                    Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t))
                })
            }
            fn publish_community_event<'a>(
                &'a self,
                _: &'a str,
                _: &'a NostrEventEnvelope,
                _: Nip42SignerFn,
                _: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, crate::network::RelayPublishResult> {
                Box::pin(async move {
                    Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t))
                })
            }
            fn sync_public_relay<'a>(
                &'a self,
                _: &'a str,
                _: Option<i64>,
                _: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, Vec<NostrEventEnvelope>> {
                Box::pin(async move {
                    Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t))
                })
            }
            fn publish_public_event<'a>(
                &'a self,
                _: &'a str,
                _: &'a NostrEventEnvelope,
                _: &'a [String],
                _: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, (bool, String)> {
                Box::pin(async move {
                    Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t))
                })
            }
            fn upload_blossom<'a>(
                &'a self,
                _: &'a str,
                _: core_types::MediaClass,
                _: &'a str,
                _: &'a [u8],
                _: &'a str,
                _: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, adapter_relay_sync::http_client::BlossomUploadWireResult> {
                Box::pin(async move {
                    Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t))
                })
            }
            fn fetch_blossom<'a>(
                &'a self,
                _: &'a str,
                _: &'a str,
                _: core_types::MediaClass,
                _: Option<&'a str>,
                _: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> TransportFuture<'a, adapter_relay_sync::http_client::BlossomFetchWireResult> {
                Box::pin(async move {
                    Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t))
                })
            }
            fn fetch_pending_governance_sign_requests<'a>(
                &'a self,
                _: &'a str,
                nip98_auth_json: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                _: &'a str,
            ) -> TransportFuture<'a, PendingGovernanceSignRequestsWireResponse> {
                self.captured_auths
                    .lock()
                    .unwrap()
                    .push(nip98_auth_json.to_string());
                let ann_id = self.gsq_ann.clone();
                let grp_id = self.gsq_grp.clone();
                Box::pin(async move {
                    Ok(PendingGovernanceSignRequestsWireResponse {
                        requests: vec![
                            PendingGovernanceSignRequestWire {
                                req_id: ann_id,
                                kind: 1,
                                target_slug: "announcements".to_string(),
                                summary_label: "Saturday Market".to_string(),
                                tags: vec![
                                    vec!["-".to_string()],
                                    vec!["h".to_string(), "announcements".to_string()],
                                    vec!["t".to_string(), "announcement".to_string()],
                                ],
                                content: "Saturday Market starts at 8am.".to_string(),
                                pin_after_publish: true,
                                created_at_unix: 1_710_100_000,
                                expires_at_unix: 1_710_100_600,
                            },
                            PendingGovernanceSignRequestWire {
                                req_id: grp_id,
                                kind: 30078,
                                target_slug: "group-solar-builders".to_string(),
                                summary_label: "Solar Builders".to_string(),
                                tags: vec![
                                    vec!["-".to_string()],
                                    vec![
                                        "d".to_string(),
                                        "kijiji/group/group-solar-builders".to_string(),
                                    ],
                                ],
                                content: r#"{"slug":"group-solar-builders","name":"Solar Builders","description":"Community solar installers","access_mode":"open_community"}"#.to_string(),
                                pin_after_publish: false,
                                created_at_unix: 1_710_100_001,
                                expires_at_unix: 1_710_100_601,
                            },
                        ],
                    })
                })
            }
            fn complete_governance_sign_request<'a>(
                &'a self,
                _: &'a str,
                req_id: &'a str,
                signed_event_json: &'a str,
                nip98_auth_json: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                _: &'a str,
            ) -> TransportFuture<'a, CompleteGovernanceSignRequestWireResponse> {
                self.captured_auths
                    .lock()
                    .unwrap()
                    .push(nip98_auth_json.to_string());
                let ev: NostrEventEnvelope = serde_json::from_str(signed_event_json).unwrap();
                let req_owned = req_id.to_string();
                let target_slug = if ev.kind == 1 {
                    "announcements".to_string()
                } else {
                    ev.first_tag_value("d")
                        .and_then(|d| d.strip_prefix("kijiji/group/"))
                        .unwrap_or("group-solar-builders")
                        .to_string()
                };
                let kind = ev.kind;
                let event_id = ev.id.clone();
                self.captured_events.lock().unwrap().push(ev);
                Box::pin(async move {
                    Ok(CompleteGovernanceSignRequestWireResponse {
                        req_id: req_owned,
                        status: "completed".to_string(),
                        event_id,
                        kind,
                        target_slug,
                    })
                })
            }
        }

        let gsq_ann = format!("gsq_{}", "11".repeat(12));
        let gsq_grp = format!("gsq_{}", "22".repeat(12));
        let transport = Arc::new(GovernanceSignMockTransport {
            captured_auths: Mutex::new(Vec::new()),
            captured_events: Mutex::new(Vec::new()),
            gsq_ann: gsq_ann.clone(),
            gsq_grp: gsq_grp.clone(),
        });
        let clock = Arc::new(VirtualClock::new(1_710_100_100));
        let rng = Arc::new(SeededDeterministicRng::new(0x58_A1));
        let rt = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(transport.clone());
        let own_pk = rt
            .provision_native_account(rng.as_ref(), "1234", "t-sh-gov-prov")
            .unwrap();

        let set_role = |role: CommunityRole| {
            let mut cg = rt.communities.lock().unwrap();
            let comm = crate::queries::CommunityStateDto {
                community_id: "kimbo-gov".to_string(),
                name: "Kimbo".to_string(),
                relay_url: "wss://relay.kimbo.example".to_string(),
                blossom_url: "https://media.kimbo.example".to_string(),
                lnurl_domain: "kimbo.example".to_string(),
                address_rail_mode: core_types::CommunityLnurlMode::SelfHostedCommunityLnurl,
                relay_pubkey: None,
                authoritative_lnurl_nostr_pubkey: None,
                fiat_currency: "KES".to_string(),
                city_weather_code: crate::queries::CityWeatherCode::Sunny,
                role,
                p2p_listing_expiry_days: core_types::DEFAULT_MARKET_P2P_EXPIRY_DAYS,
                market_categories:
                    core_protocol_engine::commerce::default_market_listing_categories(),
                welcome_message: None,
                default_language: None,
                tourist_can_post_general: false,
                avatar_image_url: None,
                banner_image_url: None,
            };
            cg.active_community_id = comm.community_id.clone();
            cg.member_roles_by_community
                .insert(comm.community_id.clone(), vec![role]);
            cg.joined = vec![comm];
        };

        // 1. Educator and Moderator MUST fail closed with `RelayChannelAclDenied`!
        for denied_role in [
            CommunityRole::Educator,
            CommunityRole::Moderator,
            CommunityRole::Neighbor,
            CommunityRole::Tourist,
        ] {
            set_role(denied_role);
            expect_err_code(
                dispatch_json(
                    &rt,
                    serde_json::json!({ "command": "load_pending_governance_sign_requests" }),
                ),
                ErrorCode::RelayChannelAclDenied,
            );
            expect_err_code(
                dispatch_json(
                    &rt,
                    serde_json::json!({
                        "command": "approve_and_sign_governance_request",
                        "req_id": gsq_ann,
                        "kind": 1,
                        "tags": [["-"], ["h", "announcements"], ["t", "announcement"]],
                        "content": "Blocked for non-Owner/BoardAdmin"
                    }),
                ),
                ErrorCode::RelayChannelAclDenied,
            );
        }

        // 2. Owner/BoardAdmin succeeds loading pending requests
        set_role(CommunityRole::BoardAdmin);
        let loaded = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "load_pending_governance_sign_requests" }),
        ));
        assert_eq!(loaded["requests"].as_array().unwrap().len(), 2);

        // 3. Forged extra 'h' tag on kind:1 announcement MUST fail closed BEFORE signing!
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_governance_request",
                    "req_id": gsq_ann,
                    "kind": 1,
                    "tags": [["-"], ["h", "announcements"], ["h", "board-private"], ["t", "announcement"]],
                    "content": "Forged h-tag"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );

        // 4. Missing NIP-70 '-' tag, raw HTML, GPS, and forged 'h' tag on kind:30078 ALL fail closed!
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_governance_request",
                    "req_id": gsq_ann,
                    "kind": 1,
                    "tags": [["h", "announcements"], ["t", "announcement"]],
                    "content": "No NIP-70 tag"
                }),
            ),
            ErrorCode::RelayScopeLeakBlocked,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_governance_request",
                    "req_id": gsq_ann,
                    "kind": 1,
                    "tags": [["-"], ["h", "announcements"], ["t", "announcement"]],
                    "content": "Meet at -1.14891, 36.96482"
                }),
            ),
            ErrorCode::ZeroGpsViolation,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_governance_request",
                    "req_id": gsq_grp,
                    "kind": 30078,
                    "tags": [["-"], ["h", "general"], ["d", "kijiji/group/group-solar-builders"]],
                    "content": r#"{"slug":"group-solar-builders","name":"Solar Builders"}"#
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );

        // 5. Valid kind:1 announcement signs on-device with caller vault key and exact NIP-98 SHA-256!
        let ann_done = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "approve_and_sign_governance_request",
                "req_id": gsq_ann,
                "kind": 1,
                "tags": [["-"], ["h", "announcements"], ["t", "announcement"]],
                "content": "Saturday Market starts at 8am."
            }),
        ));
        assert_eq!(ann_done["status"], "completed");
        assert_eq!(ann_done["kind"], 1);
        assert_eq!(ann_done["target_slug"], "announcements");

        // 6. Valid kind:30078 official group signs on-device and ingests locally!
        let grp_done = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "approve_and_sign_governance_request",
                "req_id": gsq_grp,
                "kind": 30078,
                "tags": [["-"], ["d", "kijiji/group/group-solar-builders"]],
                "content": r#"{"slug":"group-solar-builders","name":"Solar Builders","description":"Community solar installers","access_mode":"open_community"}"#
            }),
        ));
        assert_eq!(grp_done["status"], "completed");
        assert_eq!(grp_done["kind"], 30078);
        assert_eq!(grp_done["target_slug"], "group-solar-builders");

        let signed_evs = transport.captured_events.lock().unwrap();
        assert_eq!(signed_evs.len(), 2);
        assert_eq!(signed_evs[0].pubkey, own_pk);
        assert_eq!(signed_evs[1].pubkey, own_pk);

        // 7. Defense-in-depth Rust diagnostics scrubber scrubs gsq_, rsg_, and reporter_dedup_hash!
        let scrubbed = scrub_pubkeys_from_diagnostics(
            "req=gsq_0123456789abcdef01234567 sig=rsg_fedcba9876543210fedcba98 reporter_dedup_hash=abc",
        );
        assert!(!scrubbed.contains("gsq_0123456789abcdef01234567"));
        assert!(!scrubbed.contains("rsg_fedcba9876543210fedcba98"));
        assert!(!scrubbed.contains("reporter_dedup_hash"));
    }

    #[test]
    fn fb3_phone_signing_validator_parity_and_kind5_permanent_delete() {
        use crate::network::{
            AdminQrApproveWireResponse, AdminQrResolveWireResponse,
            CompleteAdminSignRequestWireResponse, LiveNetworkTransport, Nip42SignerFn,
            PendingAdminSignRequestsWireResponse, RelayPublishResult, RelaySyncBatchResult,
            TransportFuture,
        };
        use adapter_relay_sync::http_client::{
            AdmissionRedeemWireResult, BlossomFetchWireResult, BlossomUploadWireResult,
            Nip11FetchedDocument,
        };
        use core_types::MediaClass;
        use test_doubles::{SeededDeterministicRng, VirtualClock};

        struct ParitySignMockTransport {
            signed_events: Arc<std::sync::Mutex<Vec<NostrEventEnvelope>>>,
        }

        impl LiveNetworkTransport for ParitySignMockTransport {
            fn is_live_enabled(&self) -> bool {
                true
            }
            fn fetch_nip11<'a>(
                &'a self,
                _: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> TransportFuture<'a, Nip11FetchedDocument> {
                let tid = trace_id.to_string();
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", tid)) })
            }
            fn redeem_admission_invite<'a>(
                &'a self,
                _: &'a str,
                _: &'a str,
                _: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> TransportFuture<'a, AdmissionRedeemWireResult> {
                let tid = trace_id.to_string();
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", tid)) })
            }
            fn sync_community_relay<'a>(
                &'a self,
                _: &'a str,
                _: Option<i64>,
                _: Nip42SignerFn,
                _: tokio::sync::watch::Receiver<u64>,
                _: &'a str,
            ) -> TransportFuture<'a, RelaySyncBatchResult> {
                Box::pin(async move { Ok(RelaySyncBatchResult::default()) })
            }
            fn publish_community_event<'a>(
                &'a self,
                _: &'a str,
                _: &'a NostrEventEnvelope,
                _: Nip42SignerFn,
                _: tokio::sync::watch::Receiver<u64>,
                _: &'a str,
            ) -> TransportFuture<'a, RelayPublishResult> {
                Box::pin(async move {
                    Ok(RelayPublishResult {
                        accepted: true,
                        message: String::new(),
                        revoked_or_closed: false,
                    })
                })
            }
            fn sync_public_relay<'a>(
                &'a self,
                _: &'a str,
                _: Option<i64>,
                _: tokio::sync::watch::Receiver<u64>,
                _: &'a str,
            ) -> TransportFuture<'a, Vec<NostrEventEnvelope>> {
                Box::pin(async move { Ok(Vec::new()) })
            }
            fn publish_public_event<'a>(
                &'a self,
                _: &'a str,
                _: &'a NostrEventEnvelope,
                _: &'a [String],
                _: tokio::sync::watch::Receiver<u64>,
                _: &'a str,
            ) -> TransportFuture<'a, (bool, String)> {
                Box::pin(async move { Ok((true, String::new())) })
            }
            fn upload_blossom<'a>(
                &'a self,
                _: &'a str,
                _: MediaClass,
                _: &'a str,
                _: &'a [u8],
                _: &'a str,
                _: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> TransportFuture<'a, BlossomUploadWireResult> {
                let tid = trace_id.to_string();
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", tid)) })
            }
            fn fetch_blossom<'a>(
                &'a self,
                _: &'a str,
                _: &'a str,
                _: MediaClass,
                _: Option<&'a str>,
                _: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> TransportFuture<'a, BlossomFetchWireResult> {
                let tid = trace_id.to_string();
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", tid)) })
            }
            fn resolve_admin_qr_login<'a>(
                &'a self,
                _: &'a str,
                _: &'a str,
                _: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> TransportFuture<'a, AdminQrResolveWireResponse> {
                let tid = trace_id.to_string();
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", tid)) })
            }
            fn approve_admin_qr_login<'a>(
                &'a self,
                _: &'a str,
                _: &'a str,
                _: &'a str,
                _: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> TransportFuture<'a, AdminQrApproveWireResponse> {
                let tid = trace_id.to_string();
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", tid)) })
            }
            fn fetch_pending_admin_sign_requests<'a>(
                &'a self,
                _: &'a str,
                _: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                _: &'a str,
            ) -> TransportFuture<'a, PendingAdminSignRequestsWireResponse> {
                Box::pin(async move {
                    Ok(PendingAdminSignRequestsWireResponse { requests: vec![] })
                })
            }
            fn complete_admin_sign_request<'a>(
                &'a self,
                _: &'a str,
                req_id: &'a str,
                signed_event_json: &'a str,
                _: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                _: &'a str,
            ) -> TransportFuture<'a, CompleteAdminSignRequestWireResponse> {
                let ev: NostrEventEnvelope = serde_json::from_str(signed_event_json).unwrap();
                self.signed_events.lock().unwrap().push(ev.clone());
                let req_owned = req_id.to_string();
                let kind = ev.kind;
                let event_id = ev.id.clone();
                let (d_slug, deleted_coords, deleted_event_ids, deleted_count) = if kind == 5 {
                    let coords: Vec<String> = ev
                        .tag_values("a")
                        .into_iter()
                        .map(ToString::to_string)
                        .collect();
                    let primary = coords
                        .first()
                        .and_then(|c| c.splitn(3, ':').nth(2))
                        .unwrap_or("deleted-item")
                        .to_string();
                    let cnt = coords.len();
                    (primary, coords, vec!["ee".repeat(32); cnt], Some(cnt))
                } else {
                    (
                        ev.first_tag_value("d").unwrap_or("course-1").to_string(),
                        Vec::new(),
                        Vec::new(),
                        None,
                    )
                };
                Box::pin(async move {
                    Ok(CompleteAdminSignRequestWireResponse {
                        req_id: req_owned,
                        status: "completed".to_string(),
                        event_id,
                        kind,
                        d_slug,
                        deleted_count,
                        deleted_coords,
                        deleted_event_ids,
                    })
                })
            }
        }

        let transport = Arc::new(ParitySignMockTransport {
            signed_events: Arc::new(std::sync::Mutex::new(Vec::new())),
        });
        let clock = Arc::new(VirtualClock::new(1_780_000_000));
        let rng = Arc::new(SeededDeterministicRng::new(0xFB31));
        let rt = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(Arc::clone(&transport) as Arc<dyn LiveNetworkTransport>);
        let own_pk = rt
            .provision_native_account(rng.as_ref(), "1234", "t-fb3-prov")
            .unwrap();
        let other_pk = "99".repeat(32);
        let blossom_host = "media.fb3-hub.org";
        {
            let mut cg = rt.communities.lock().unwrap();
            let comm = crate::queries::CommunityStateDto {
                community_id: "hub-fb3".to_string(),
                name: "FB3 Hub".to_string(),
                relay_url: "wss://relay.fb3-hub.org".to_string(),
                blossom_url: format!("https://{blossom_host}"),
                lnurl_domain: "fb3-hub.org".to_string(),
                address_rail_mode: core_types::CommunityLnurlMode::SharedFallbackDomain,
                relay_pubkey: None,
                authoritative_lnurl_nostr_pubkey: None,
                fiat_currency: "KES".to_string(),
                city_weather_code: crate::queries::CityWeatherCode::Sunny,
                role: CommunityRole::Educator,
                p2p_listing_expiry_days: 30,
                market_categories: vec![],
                welcome_message: None,
                default_language: None,
                tourist_can_post_general: false,
                avatar_image_url: None,
                banner_image_url: None,
            };
            cg.joined = vec![comm];
            cg.active_community_id = "hub-fb3".to_string();
            cg.member_roles_by_community
                .insert("hub-fb3".to_string(), vec![CommunityRole::Educator]);
        }

        let req_id = format!("srq_{}", "42".repeat(12));
        let digest = "ab".repeat(32);
        let pinned_img = format!("https://{blossom_host}/blossom/{digest}");
        let pinned_audio = format!("https://{blossom_host}/blossom/{}", "cd".repeat(32));
        let own_lesson_coord = format!("30023:{own_pk}:lesson-1");
        let other_lesson_coord = format!("30023:{other_pk}:foreign-lesson");

        // 1. Valid §17.1 course with modules, pacing_mode, cohort_start_unix, unlocked_lesson (own_pk) SUCCEEDS
        let ok_course = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "approve_and_sign_admin_request",
                "req_id": req_id,
                "kind": 30004,
                "tags": [
                    ["-"],
                    ["d", "btc-101"],
                    ["title", "Bitcoin 101"],
                    ["role", "neighbor"],
                    ["status", "published"],
                    ["pacing_mode", "sequential"],
                    ["require_sequential_order", "true"],
                    ["require_quiz_pass", "true"],
                    ["cohort_start_unix", "1780000000"],
                    ["module", "mod-1", "Module 1: Foundations", "0"],
                    ["a", own_lesson_coord],
                    ["unlocked_lesson", own_lesson_coord],
                    ["image", pinned_img]
                ],
                "content": "Course overview"
            }),
        ));
        assert_eq!(ok_course["status"], "completed");

        // 2. Valid §17.1 lesson with 6-choice quiz, pinned audio_url, YouTube video_url, pinned Markdown image SUCCEEDS
        let quiz_6 = serde_json::json!({
            "schema_version": "1",
            "quiz_id": "q-6-choices",
            "pass_threshold_pct": 80,
            "questions": [{
                "id": "q1",
                "prompt_plain_text": "Pick the valid option",
                "choices": [
                    { "id": "c1", "text_plain_text": "One" },
                    { "id": "c2", "text_plain_text": "Two" },
                    { "id": "c3", "text_plain_text": "Three" },
                    { "id": "c4", "text_plain_text": "Four" },
                    { "id": "c5", "text_plain_text": "Five" },
                    { "id": "c6", "text_plain_text": "Six" }
                ],
                "correct_choice_id": "c6"
            }]
        })
        .to_string();
        let ok_lesson = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "approve_and_sign_admin_request",
                "req_id": req_id,
                "kind": 30023,
                "tags": [
                    ["-"],
                    ["d", "lesson-1"],
                    ["title", "Lesson One"],
                    ["status", "published"],
                    ["module", "mod-1"],
                    ["unlock_after_days", "3"],
                    ["drip_anchor", "enrollment"],
                    ["has_assignment", "true"],
                    ["audio_url", pinned_audio],
                    ["audio_duration", "320"],
                    ["video_url", "https://youtu.be/dQw4w9WgXcQ"],
                    ["quiz_json", quiz_6]
                ],
                "content": format!("# Welcome\n\n![Diagram [step 1]](<{pinned_img}>)")
            }),
        ));
        assert_eq!(ok_lesson["status"], "completed");

        // 3. Reject > 6 quiz choices BEFORE signing
        let quiz_7 = serde_json::json!({
            "schema_version": "1",
            "quiz_id": "q-7-choices",
            "pass_threshold_pct": 80,
            "questions": [{
                "id": "q1",
                "prompt_plain_text": "Too many choices",
                "choices": [
                    { "id": "c1", "text_plain_text": "1" },
                    { "id": "c2", "text_plain_text": "2" },
                    { "id": "c3", "text_plain_text": "3" },
                    { "id": "c4", "text_plain_text": "4" },
                    { "id": "c5", "text_plain_text": "5" },
                    { "id": "c6", "text_plain_text": "6" },
                    { "id": "c7", "text_plain_text": "7" }
                ],
                "correct_choice_id": "c1"
            }]
        })
        .to_string();
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_admin_request",
                    "req_id": req_id,
                    "kind": 30023,
                    "tags": [["-"], ["d", "lesson-bad-quiz"], ["quiz_json", quiz_7]],
                    "content": "Clean body"
                }),
            ),
            ErrorCode::ClassroomQuizSchemaInvalid,
        );

        // 4. Reject unpinned external Markdown image & reference-style image BEFORE signing
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_admin_request",
                    "req_id": req_id,
                    "kind": 30023,
                    "tags": [["-"], ["d", "lesson-ext-img"]],
                    "content": "![tracker](https://evil.example/pixel.png)"
                }),
            ),
            ErrorCode::BlossomOriginInsecure,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_admin_request",
                    "req_id": req_id,
                    "kind": 30023,
                    "tags": [["-"], ["d", "lesson-ref-img"]],
                    "content": "![alt][ref]\n\n[ref]: https://evil.example/a.png"
                }),
            ),
            ErrorCode::BlossomOriginInsecure,
        );

        // 5. Reject non-YouTube video_url BEFORE signing
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_admin_request",
                    "req_id": req_id,
                    "kind": 30023,
                    "tags": [["-"], ["d", "lesson-bad-vid"], ["video_url", "https://vimeo.com/123456"]],
                    "content": "Clean body"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );

        // 6. Reject non-Steward Educator cross-author `a`, `unlocked_lesson`, and `kind:5` BEFORE signing
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_admin_request",
                    "req_id": req_id,
                    "kind": 30004,
                    "tags": [["-"], ["d", "cross-a"], ["role", "neighbor"], ["a", other_lesson_coord]],
                    "content": "Cross-author course"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "approve_and_sign_admin_request",
                    "req_id": req_id,
                    "kind": 5,
                    "tags": [["-"], ["a", other_lesson_coord], ["k", "30023"]],
                    "content": "Attempt foreign delete"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );

        // 7. Educator CAN sign kind:5 for OWN lesson coordinate & immediately prunes local Classroom cache!
        assert!(rt
            .classroom
            .lock()
            .unwrap()
            .lessons_by_community
            .get("hub-fb3")
            .unwrap()
            .contains_key("lesson-1"));
        let del_done = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "approve_and_sign_admin_request",
                "req_id": req_id,
                "kind": 5,
                "tags": [["-"], ["a", own_lesson_coord], ["k", "30023"]],
                "content": "Permanent delete of own lesson"
            }),
        ));
        assert_eq!(del_done["status"], "completed");
        assert_eq!(del_done["kind"], 5);
        assert_eq!(del_done["deleted_count"], 1);
        assert!(
            !rt.classroom
                .lock()
                .unwrap()
                .lessons_by_community
                .get("hub-fb3")
                .is_some_and(|m| m.contains_key("lesson-1")),
            "Signed kind:5 MUST immediately prune deleted lesson from local Classroom cache"
        );

        // 8. BoardAdmin Steward CAN sign kind:5 targeting another author's coordinate
        set_active_role(&rt, CommunityRole::BoardAdmin);
        let steward_del = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "approve_and_sign_admin_request",
                "req_id": req_id,
                "kind": 5,
                "tags": [["-"], ["a", other_lesson_coord], ["k", "30023"]],
                "content": "Steward cleanup"
            }),
        ));
        assert_eq!(steward_del["status"], "completed");
        assert_eq!(steward_del["kind"], 5);
    }

    #[test]
    fn sprint_j_p1_8_persisted_read_notification_ids_fifo_sanitize_restart_lock_and_reset_wipe() {
        let clock = Arc::new(VirtualClock::new(1_767_000_000));
        let rng = Arc::new(SeededDeterministicRng::new(9808));
        let root_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target")
            .join("pca-test-sandboxes")
            .join(format!("sprint-j-p1-8-notif-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root_dir);
        std::fs::create_dir_all(&root_dir).unwrap();
        let db_path = root_dir.join("kijiji.db");
        let msk_hex = "c".repeat(64);

        let setup_rt = || {
            let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
                .with_network_transport(Arc::new(crate::network::DisabledLiveNetworkTransport));
            assert!(matches!(
                rt.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: root_dir.to_string_lossy().to_string(),
                        db_path: db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk_hex.as_str()),
                    },
                    "t-p18-cfg",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            rt
        };

        // 1. Provision account, verify initial read_notification_ids is empty
        {
            let rt = setup_rt();
            let _pk = rt
                .provision_native_account(rng.as_ref(), "123456", "t-p18-prov")
                .unwrap();

            let initial = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            assert_eq!(initial["read_notification_ids"], serde_json::json!([]));

            // 2. Supply >256 IDs mixed with duplicates + invalid IDs (empty, >128, whitespace, control, BiDi, HTML, JS, non-ASCII)
            let mut raw_ids: Vec<String> = Vec::new();
            raw_ids.push("notif:000".to_string()); // will appear again later -> dedup keeps newest position
            for i in 0..270usize {
                raw_ids.push(format!("notif:{i:03}"));
            }
            raw_ids.push(String::new()); // empty -> filtered
            raw_ids.push("a".repeat(129)); // > 128 -> filtered
            raw_ids.push("has space".to_string()); // whitespace -> filtered
            raw_ids.push("has\nnewline".to_string()); // control -> filtered
            raw_ids.push("bidi\u{202E}id".to_string()); // BiDi -> filtered
            raw_ids.push("<script>alert(1)</script>".to_string()); // HTML -> filtered
            raw_ids.push("javascript:alert(1)".to_string()); // script scheme -> filtered
            raw_ids.push("onerror=evil".to_string()); // HTML event handler -> filtered
            raw_ids.push("non_ascii_é".to_string()); // non-ASCII -> filtered
            raw_ids.push("notif:000".to_string()); // duplicate of oldest -> kept at newest tail!
            raw_ids.push("tx:abcdef0123456789".to_string()); // valid newest entry

            let updated = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "update_settings_preferences",
                    "read_notification_ids": raw_ids,
                }),
            ));
            let stored: Vec<&str> = updated["read_notification_ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            assert_eq!(stored.len(), MAX_READ_NOTIFICATION_IDS);
            // Oldest kept after FIFO eviction of 271 unique valid IDs -> 256 newest:
            // notif:016 .. notif:269 (254 items), notif:000, tx:abcdef0123456789
            assert_eq!(stored[0], "notif:016");
            assert_eq!(stored[253], "notif:269");
            assert_eq!(stored[254], "notif:000");
            assert_eq!(stored[255], "tx:abcdef0123456789");
            assert!(!stored.contains(&"notif:015"));

            // 3. Updating another preference with `read_notification_ids` omitted (`None`) preserves existing list!
            let partial = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "update_settings_preferences",
                    "notify_market": false,
                }),
            ));
            assert_eq!(partial["notify_market"], false);
            assert_eq!(partial["read_notification_ids"], updated["read_notification_ids"]);

            // 4. LockAndWipeSession clears volatile RAM while preserving encrypted SQLite on disk!
            assert!(matches!(
                rt.execute_command(RuntimeCommand::LockAndWipeSession, "t-p18-lock"),
                RuntimeCommandResponse::Ok { .. }
            ));
            let after_lock = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            assert_eq!(after_lock["read_notification_ids"], serde_json::json!([]));

            rt.wal_checkpoint_full_if_configured("t-p18-ckpt").unwrap();
        }

        // 5. Cold restart / reopen hydrates all 256 persisted read_notification_ids from encrypted SQLite!
        {
            let rt2 = setup_rt();
            let hydrated = expect_ok_json(dispatch_json(
                &rt2,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            let hydrated_ids: Vec<&str> = hydrated["read_notification_ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            assert_eq!(hydrated_ids.len(), MAX_READ_NOTIFICATION_IDS);
            assert_eq!(hydrated_ids[0], "notif:016");
            assert_eq!(hydrated_ids[254], "notif:000");
            assert_eq!(hydrated_ids[255], "tx:abcdef0123456789");

            // 6. ResetDeviceToOnboarding wipes read_notification_ids from BOTH RAM and encrypted disk!
            let _reset = expect_ok_json(dispatch_json(
                &rt2,
                serde_json::json!({
                    "command": "reset_device_to_onboarding",
                    "confirm_backup_acknowledged": true,
                    "confirm_wipe_phrase": "RESET",
                    "spend_pin": "123456",
                }),
            ));
            let after_reset = expect_ok_json(dispatch_json(
                &rt2,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            assert_eq!(after_reset["read_notification_ids"], serde_json::json!([]));
        }

        // 7. Re-opening after ResetDeviceToOnboarding confirms disk persistence is cleanly wiped!
        {
            let rt3 = setup_rt();
            let after_reopen = expect_ok_json(dispatch_json(
                &rt3,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            assert_eq!(after_reopen["read_notification_ids"], serde_json::json!([]));
        }

        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn sprint_k_bug2_last_active_at_unix_persists_validates_preserves_and_wipes_on_reset() {
        let clock = Arc::new(VirtualClock::new(1_767_100_000));
        let rng = Arc::new(SeededDeterministicRng::new(9822));
        let root_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target")
            .join("pca-test-sandboxes")
            .join(format!("sprint-k-bug2-last-active-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root_dir);
        std::fs::create_dir_all(&root_dir).unwrap();
        let db_path = root_dir.join("kijiji.db");
        let msk_hex = "d".repeat(64);

        let setup_rt = || {
            let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
                .with_network_transport(Arc::new(crate::network::DisabledLiveNetworkTransport));
            assert!(matches!(
                rt.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: root_dir.to_string_lossy().to_string(),
                        db_path: db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk_hex.as_str()),
                    },
                    "t-k2-cfg",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            rt
        };

        {
            let rt = setup_rt();
            let _pk = rt
                .provision_native_account(rng.as_ref(), "123456", "t-k2-prov")
                .unwrap();

            // 1. Default is None (null)
            let initial = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            assert_eq!(initial["last_active_at_unix"], serde_json::Value::Null);

            // 2. Non-positive timestamps (0, -42) fail closed without mutating persisted state!
            for bad_ts in [0i64, -42i64] {
                expect_err_code(
                    dispatch_json(
                        &rt,
                        serde_json::json!({
                            "command": "update_settings_preferences",
                            "last_active_at_unix": bad_ts,
                        }),
                    ),
                    ErrorCode::WalletInvoiceMalformed,
                );
            }
            let after_bad = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            assert_eq!(after_bad["last_active_at_unix"], serde_json::Value::Null);

            // 3. Valid positive timestamp persists cleanly
            let ts_saved = 1_767_100_123i64;
            let updated = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "update_settings_preferences",
                    "last_active_at_unix": ts_saved,
                }),
            ));
            assert_eq!(updated["last_active_at_unix"], ts_saved);

            // 4. Subsequent partial update omitting last_active_at_unix (`None`) preserves existing value!
            let partial = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "update_settings_preferences",
                    "notify_chats": false,
                }),
            ));
            assert_eq!(partial["notify_chats"], false);
            assert_eq!(partial["last_active_at_unix"], ts_saved);

            // 5. hydrate_settings_prefs sanitizes invalid <= 0 persisted timestamps to None
            let corrupt_dto = SettingsPreferencesDto {
                last_active_at_unix: Some(-5),
                ..Default::default()
            };
            rt.hydrate_settings_prefs(corrupt_dto, "t-k2-san").unwrap();
            let after_san = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            assert_eq!(after_san["last_active_at_unix"], serde_json::Value::Null);

            // Re-save valid timestamp, then verify LockAndWipeSession clears RAM while preserving SQLite!
            let _ = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "update_settings_preferences",
                    "last_active_at_unix": ts_saved,
                }),
            ));
            assert!(matches!(
                rt.execute_command(RuntimeCommand::LockAndWipeSession, "t-k2-lock"),
                RuntimeCommandResponse::Ok { .. }
            ));
            let after_lock = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            assert_eq!(after_lock["last_active_at_unix"], serde_json::Value::Null);
            rt.wal_checkpoint_full_if_configured("t-k2-ckpt").unwrap();
        }

        // 6. Cold close/reopen hydrates last_active_at_unix from encrypted SQLite!
        {
            let rt2 = setup_rt();
            let hydrated = expect_ok_json(dispatch_json(
                &rt2,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            assert_eq!(hydrated["last_active_at_unix"], 1_767_100_123i64);

            // 7. ResetDeviceToOnboarding wipes last_active_at_unix from BOTH RAM and encrypted disk!
            let _reset = expect_ok_json(dispatch_json(
                &rt2,
                serde_json::json!({
                    "command": "reset_device_to_onboarding",
                    "confirm_backup_acknowledged": true,
                    "confirm_wipe_phrase": "RESET",
                    "spend_pin": "123456",
                }),
            ));
            let after_reset = expect_ok_json(dispatch_json(
                &rt2,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            assert_eq!(after_reset["last_active_at_unix"], serde_json::Value::Null);
        }

        // 8. Subsequent reopen confirms encrypted disk wipe persisted!
        {
            let rt3 = setup_rt();
            let after_reopen = expect_ok_json(dispatch_json(
                &rt3,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            assert_eq!(after_reopen["last_active_at_unix"], serde_json::Value::Null);
        }

        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn sprint_n_lock_screen_quick_pay_setting_defaults_false_persists_and_resets() {
        let clock = Arc::new(VirtualClock::new(1_767_400_000));
        let rng = Arc::new(SeededDeterministicRng::new(9876));
        let root_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target")
            .join("pca-test-sandboxes")
            .join(format!("sprint-n-quickpay-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root_dir);
        std::fs::create_dir_all(&root_dir).unwrap();
        let db_path = root_dir.join("kijiji.db");
        let msk_hex = "9".repeat(64);

        let setup_rt = || {
            let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone());
            let _ = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "configure_native_storage",
                    "storage_root_dir": root_dir.to_string_lossy().to_string(),
                    "db_path": db_path.to_string_lossy().to_string(),
                    "master_storage_key_hex": msk_hex,
                }),
            ));
            rt
        };

        // 1. Default is strictly `false`; enable `true`, verify partial update preserves `true`,
        //    and verify LockAndWipeSession resets RAM while encrypted SQLite preserves `true`.
        {
            let rt = setup_rt();
            let _ = rt
                .provision_native_account(rng.as_ref(), "123456", "t-n-prov")
                .unwrap();

            let initial = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            assert_eq!(initial["lock_screen_quick_pay_enabled"], false);

            let enabled = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "update_settings_preferences",
                    "lock_screen_quick_pay_enabled": true,
                }),
            ));
            assert_eq!(enabled["lock_screen_quick_pay_enabled"], true);

            // Partial update omitting `lock_screen_quick_pay_enabled` preserves `true`!
            let partial = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "update_settings_preferences",
                    "notify_market": false,
                }),
            ));
            assert_eq!(partial["lock_screen_quick_pay_enabled"], true);

            assert!(matches!(
                rt.execute_command(RuntimeCommand::LockAndWipeSession, "t-n-lock"),
                RuntimeCommandResponse::Ok { .. }
            ));
            let locked_ram = expect_ok_json(dispatch_json(
                &rt,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            assert_eq!(locked_ram["lock_screen_quick_pay_enabled"], false);
            rt.wal_checkpoint_full_if_configured("t-n-ckpt1").unwrap();
        }

        // 2. Cold restart hydrates `true`; toggle `true -> false` and persist across restart!
        {
            let rt2 = setup_rt();
            let hydrated = expect_ok_json(dispatch_json(
                &rt2,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            assert_eq!(hydrated["lock_screen_quick_pay_enabled"], true);

            let disabled = expect_ok_json(dispatch_json(
                &rt2,
                serde_json::json!({
                    "command": "update_settings_preferences",
                    "lock_screen_quick_pay_enabled": false,
                }),
            ));
            assert_eq!(disabled["lock_screen_quick_pay_enabled"], false);
            rt2.wal_checkpoint_full_if_configured("t-n-ckpt2").unwrap();
        }
        {
            let rt3 = setup_rt();
            let hydrated_false = expect_ok_json(dispatch_json(
                &rt3,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            assert_eq!(hydrated_false["lock_screen_quick_pay_enabled"], false);

            // Re-enable `true`, then verify `ResetDeviceToOnboarding` wipes it back to `false`!
            let _ = expect_ok_json(dispatch_json(
                &rt3,
                serde_json::json!({
                    "command": "update_settings_preferences",
                    "lock_screen_quick_pay_enabled": true,
                }),
            ));
            let _ = expect_ok_json(dispatch_json(
                &rt3,
                serde_json::json!({
                    "command": "reset_device_to_onboarding",
                    "confirm_backup_acknowledged": true,
                    "confirm_wipe_phrase": "RESET",
                    "spend_pin": "123456",
                }),
            ));
            let after_reset = expect_ok_json(dispatch_json(
                &rt3,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            assert_eq!(after_reset["lock_screen_quick_pay_enabled"], false);
        }
        {
            let rt4 = setup_rt();
            let after_reopen = expect_ok_json(dispatch_json(
                &rt4,
                serde_json::json!({ "command": "load_settings_preferences" }),
            ));
            assert_eq!(after_reopen["lock_screen_quick_pay_enabled"], false);
        }

        let _ = std::fs::remove_dir_all(&root_dir);
    }
}
