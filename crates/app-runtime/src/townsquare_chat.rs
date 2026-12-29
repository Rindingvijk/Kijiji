//! ADR-0006 §10 Townsquare Interactions, Moderation & Hybrid Group Chats (`crates/app-runtime/src/townsquare_chat.rs`).
//!
//! Enforces:
//! - Authoritative `active_comm.role` RBAC across Townsquare post types, pins, hides, RSVPs & chats
//! - Fail-closed `RelayScope` & channel isolation on `NIP-10` replies, `NIP-18` `kind:6` reposts, `NIP-52` RSVPs, moderation & `Shop` slot
//! - Zero-GPS, raw-HTML/script & BiDi/control hygiene on all post/chat bodies and metadata
//! - `NIP-17` Private E2EE Groups (`3..=25` unique participants on creation, `>= 2` on send after leave, per-recipient single-`p`-tag `kind:1059` wraps)
//! - `NIP-29` Member Community Groups (`group-<slug>`, `3 / 86_400 s` `ClockPort` rate limit, Steward archive audit trail)
//! - Encrypted SQLite persistence under `NS_APP_STATE` (`townsquare_chat_v1`) and clean reset on `LockAndWipeSession` & community switch.

use super::{
    network::{
        read_bounded_staged_file, validate_staged_file_path, StagingFileCleanupGuard,
        TOWNSQUARE_ENGAGEMENT_MAX_EVENTS, TOWNSQUARE_ENGAGEMENT_MAX_EVENT_IDS,
        TOWNSQUARE_ENGAGEMENT_MAX_QUOTED_IDS, TOWNSQUARE_ENGAGEMENT_MAX_RELAYS,
    },
    outbox::{
        is_readable_public_international_note, MAX_FEED_EVENTS_IN_RAM,
        MAX_SYNC_WATERMARK_FUTURE_SKEW_SECS,
    },
    security::NS_APP_STATE,
    stamp_trace, validate_international_profile_media_url, validate_pinned_community_blossom_url,
    zeroize_envelope, AppRuntime, APP_STATE_KEY_TOWNSQUARE_CHAT, MAX_CHANNEL_H_LEN,
    MAX_PRIVATE_DM_BYTES, MAX_TOWNSQUARE_POST_BYTES,
};
use adapter_blossom_security::strip_image_metadata_strict;
use adapter_relay_sync::http_client::{
    build_townsquare_report_signal_request_body, is_valid_townsquare_report_signal_category,
    sha256_hex, validate_http_header_value_strict, validate_relay_origin_for_https,
    PUBLIC_BLOSSOM_IMAGE_MAX_BYTES,
};
use core_custody::{build_unsigned_nip59_rumor, verify_nostr_event_signature};
use core_protocol_engine::{
    channel_acl::{
        can_read_channel, can_read_event, can_write_channel, check_channel_read,
        check_channel_write, check_community_event_write, check_member_group_create_rate_limit,
        extract_event_channel_scopes, is_valid_member_group_slug,
        validate_event_location_zero_gps, validate_nip17_group_participants, ChannelAclPolicy,
        KIND_NIP52_DATE_EVENT, KIND_NIP52_RSVP, KIND_NIP52_TIME_EVENT,
    },
    classroom::{can_learner_access_course, parse_course_allowed_roles, reject_raw_html_or_script},
    directory_and_gps::enforce_zero_gps_on_event,
    handles_and_profiles::{has_forbidden_control_or_bidi, is_canonical_hex64},
    nip57::{
        verify_local_zap_receipt_envelope_for_network,
        verify_public_zap_receipt_envelope_for_network, KIND_ZAP_RECEIPT,
    },
    scope_firewall::{
        validate_outbound_scope, validate_reaction_scope, validate_repost_scope, KIND_DELETION,
        KIND_NIP29_CHAT_MESSAGE, KIND_REACTION, KIND_REPOST,
    },
    ssrf::{is_valid_public_fqdn, REQUIRED_HTTPS_PORT},
};
use core_redaction::contains_gps_pattern;
use core_types::{
    CommunityLnurlMode, CommunityRole, DomainError, ErrorCode, ListingType, NostrEventEnvelope,
    ProfileSlot, RelayScope, MAX_PINNED_TOWNSQUARE_POSTS, MAX_TOWNSQUARE_IMAGES,
    MERCHANT_DISCOUNT_MAX_EXPIRY_SECONDS, NIP17_MAX_GROUP_PARTICIPANTS,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

const MAX_REPLIES_PER_POST: usize = 256;
const MAX_SYNC_ACTORS_PER_TARGET: usize = 256;
const MAX_GROUP_MESSAGES_PER_GROUP: usize = 500;
const MAX_CHAT_GROUPS_IN_RAM: usize = 128;
const MAX_MODERATION_AUDIT_ENTRIES: usize = 256;
const MAX_EVENT_TITLE_CHARS: usize = 140;
const MAX_EVENT_LOCATION_CHARS: usize = 120;
const MAX_MODERATION_REASON_CHARS: usize = 200;
const MAX_GROUP_NAME_CHARS: usize = 64;
const MAX_GROUP_DESCRIPTION_CHARS: usize = 280;
const MAX_ENTITY_ID_CHARS: usize = 128;
const MAX_PREVIEW_CHARS: usize = 80;
const MAX_PUBLIC_IMAGE_URL_LEN: usize = 2_048;
/// Maximum unique `NIP-57` `kind:9735` payment hashes retained in FIFO dedup RAM (`SEC-FC-05`).
pub(crate) const MAX_SEEN_ZAP_PAYMENT_HASHES: usize = 8_192;
/// Maximum scope-isolated target event IDs tracked in `zap_totals_sats_by_event_id` (`SEC-FC-05`).
pub(crate) const MAX_ZAP_TOTALS_PER_SCOPE: usize = 2_048;

/// NIP-78 application-specific data event kind used for NIP-29 group metadata & Townsquare moderation (`C6`).
pub(crate) const KIND_APP_SPECIFIC_DATA: u16 = 30078;
/// Prefix for NIP-29 member group metadata `d`-tags (`kijiji/group/<slug>`).
pub(crate) const GROUP_METADATA_D_TAG_PREFIX: &str = "kijiji/group/";
/// Exact `d`-tag for Steward Townsquare pin/hide moderation broadcasts (`C6`).
pub(crate) const TOWNSQUARE_MODERATION_D_TAG: &str = "kijiji/townsquare-moderation";

/// Default user-configurable `BUD-03` Public Blossom Server for `PublicInternational` media uploads (`ADR-0006` §10.6 #5).
pub const DEFAULT_PUBLIC_BLOSSOM_SERVER_URL: &str = "https://blossom.primal.net";
/// Canonical ordered fallback `BUD-02` Public Blossom servers (`ADR-0006` §14.2).
pub const PUBLIC_BLOSSOM_FALLBACK_URLS: &[&str] = &[
    "https://blossom.primal.net",
    "https://blossom.band",
    "https://cdn.satellite.earth",
];
/// Maximum sequential Public Blossom upload attempts per image (`ADR-0006` §14.2).
pub const PUBLIC_BLOSSOM_MAX_ATTEMPTS: usize = 3;

fn default_public_blossom_server_url() -> String {
    DEFAULT_PUBLIC_BLOSSOM_SERVER_URL.to_string()
}

/// Builds the ordered, deduplicated, SSRF-validated Public Blossom candidate chain (`1..=3` servers):
/// user-configured primary first, followed by [`PUBLIC_BLOSSOM_FALLBACK_URLS`], strictly excluding
/// every host colliding with `known_private_origins` or `active_blossom_url` (`ADR-0006` §14.2, `NEG-01`).
pub(crate) fn build_public_blossom_candidate_chain(
    configured_primary: &str,
    known_private_origins: &[String],
    active_blossom_url: &str,
    trace_id: &str,
) -> Result<Vec<String>, DomainError> {
    let primary = validate_public_blossom_server_url(
        configured_primary,
        known_private_origins,
        active_blossom_url,
        trace_id,
    )?;
    let mut chain = Vec::with_capacity(PUBLIC_BLOSSOM_MAX_ATTEMPTS);
    chain.push(primary);
    for &fallback in PUBLIC_BLOSSOM_FALLBACK_URLS {
        if chain.len() >= PUBLIC_BLOSSOM_MAX_ATTEMPTS {
            break;
        }
        let Ok(canon) = validate_public_blossom_server_url(
            fallback,
            known_private_origins,
            active_blossom_url,
            trace_id,
        ) else {
            continue;
        };
        if !chain.iter().any(|existing| existing.eq_ignore_ascii_case(&canon)) {
            chain.push(canon);
        }
    }
    Ok(chain)
}

const fn default_show_international_images() -> bool {
    true
}

/// Zero-dependency RFC 4648 standard Base64 encoder for `BUD-01` `Authorization: Nostr <base64>` headers.
fn base64_encode_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Structured parameter bundle for `PublishTownsquarePost` avoiding excess positional arguments.
pub(crate) struct PublishTownsquarePostParams<'a> {
    pub scope: RelayScope,
    pub channel_h: &'a str,
    pub content: &'a str,
    pub discount_percent: Option<u8>,
    pub origin_scope: Option<RelayScope>,
    pub post_kind: Option<&'a str>,
    pub author_slot: Option<ProfileSlot>,
    pub image_refs: &'a [String],
    pub linked_listing_id: Option<&'a str>,
    pub discount_expires_at_unix: Option<i64>,
    pub event_title: Option<&'a str>,
    pub event_start_unix: Option<i64>,
    pub event_location_label: Option<&'a str>,
    pub pin_announcement: bool,
    pub reply_to_post_id: Option<&'a str>,
    pub reply_to_author_pubkey: Option<&'a str>,
}

/// Hash-chained local moderation audit record compatible with `/admin` sync (`ADR-0006` §10.2 & §10.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModerationAuditEntryDto {
    pub entry_id: String,
    pub action: String,
    pub target_id: String,
    pub actor_pubkey: String,
    pub reason: String,
    pub timestamp_unix: i64,
    pub prev_hash: String,
    pub entry_hash: String,
}

impl ModerationAuditEntryDto {
    fn zeroize_fields(&mut self) {
        self.entry_id.zeroize();
        self.action.zeroize();
        self.target_id.zeroize();
        self.actor_pubkey.zeroize();
        self.reason.zeroize();
        self.timestamp_unix = 0;
        self.prev_hash.zeroize();
        self.entry_hash.zeroize();
    }
}

/// Summary DTO for per-event `NIP-52` `kind:31925` RSVP state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventRsvpSummaryDto {
    pub going_count: u64,
    pub is_going: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

/// Read-only snapshot returned by `RuntimeCommand::LoadTownsquareState`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TownsquareStateDto {
    pub pinned_post_ids: Vec<String>,
    pub saved_post_ids: Vec<String>,
    pub muted_pubkeys: Vec<String>,
    pub hidden_post_ids: Vec<String>,
    pub reposted_post_ids: Vec<String>,
    pub repost_counts: BTreeMap<String, u64>,
    pub liked_post_ids: Vec<String>,
    pub like_counts: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub zap_totals_sats: BTreeMap<String, u64>,
    pub event_rsvps: BTreeMap<String, EventRsvpSummaryDto>,
    pub replies: BTreeMap<String, Vec<NostrEventEnvelope>>,
    pub tourist_can_post_general: bool,
    pub public_blossom_server_url: String,
    pub show_international_images: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_member_roles: Vec<String>,
}

/// Canonical DTO for an Official Role Channel, `NIP-29` Community Group, or `NIP-17` Private E2EE Group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatGroupDto {
    pub id: String,
    pub group_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_slug: Option<String>,
    pub name: String,
    /// `"role_channel" | "community_nip29" | "private_e2ee"`
    pub kind: String,
    /// `"role_gated" | "open_community" | "invite_only"`
    pub visibility: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_pubkey: Option<String>,
    pub member_pubkeys: Vec<String>,
    pub member_count: usize,
    pub is_joined: bool,
    pub is_archived: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_reason: Option<String>,
    pub can_write: bool,
    pub can_archive: bool,
    pub can_moderate: bool,
    pub created_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_message_at_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_message_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_message_preview: Option<String>,
    pub unread_count: u64,
}

/// Canonical DTO for a message in an Official Role Channel, `NIP-29` Community Group, or `NIP-17` Private E2EE Group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupChatMessageDto {
    pub id: String,
    pub group_id: String,
    pub sender_pubkey: String,
    pub content: String,
    pub created_at_unix: i64,
    /// `"nip29" | "nip17"`
    pub protocol: String,
    pub protocol_label: String,
    pub event: NostrEventEnvelope,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gift_wraps: Vec<NostrEventEnvelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_mime: Option<String>,
}

impl GroupChatMessageDto {
    fn zeroize_fields(&mut self) {
        self.id.zeroize();
        self.group_id.zeroize();
        self.sender_pubkey.zeroize();
        self.content.zeroize();
        self.created_at_unix = 0;
        self.protocol.zeroize();
        self.protocol_label.zeroize();
        zeroize_envelope(&mut self.event);
        for w in &mut self.gift_wraps {
            zeroize_envelope(w);
        }
        self.gift_wraps.clear();
        if let Some(ref mut v) = self.image_url {
            v.zeroize();
        }
        self.image_url = None;
        if let Some(ref mut v) = self.image_sha256 {
            v.zeroize();
        }
        self.image_sha256 = None;
        if let Some(ref mut v) = self.image_mime {
            v.zeroize();
        }
        self.image_mime = None;
    }
}

/// Response DTO returned by `RuntimeCommand::LoadChatGroups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadChatGroupsResponseDto {
    pub groups: Vec<ChatGroupDto>,
    pub unread_counts: BTreeMap<String, u64>,
    pub total_unread: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoredChatGroup {
    pub group_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    pub name: String,
    pub kind: String,
    pub visibility: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub creator_pubkey: String,
    pub member_pubkeys: Vec<String>,
    pub is_archived: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_reason: Option<String>,
    pub created_at_unix: i64,
}

impl StoredChatGroup {
    fn zeroize_fields(&mut self) {
        self.group_id.zeroize();
        if let Some(ref mut v) = self.slug {
            v.zeroize();
        }
        self.name.zeroize();
        self.kind.zeroize();
        self.visibility.zeroize();
        if let Some(ref mut v) = self.description {
            v.zeroize();
        }
        self.creator_pubkey.zeroize();
        for pk in &mut self.member_pubkeys {
            pk.zeroize();
        }
        self.member_pubkeys.clear();
        self.is_archived = false;
        if let Some(ref mut v) = self.archive_reason {
            v.zeroize();
        }
        self.created_at_unix = 0;
    }
}

/// Encrypted durable snapshot stored inside `NS_APP_STATE` / `"townsquare_chat_v1"` (`CR Important #9`, `ADR-0006` §10.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PersistedTownsquareChatState {
    #[serde(default)]
    pub community_id: String,
    #[serde(default)]
    pub saved_post_ids: Vec<String>,
    #[serde(default)]
    pub muted_pubkeys: Vec<String>,
    #[serde(default)]
    pub pinned_post_ids: Vec<String>,
    #[serde(default)]
    pub hidden_post_ids: Vec<String>,
    #[serde(default)]
    pub liked_post_ids: Vec<String>,
    #[serde(default)]
    pub like_counts: BTreeMap<String, u64>,
    #[serde(default)]
    pub reposted_post_ids: Vec<String>,
    #[serde(default)]
    pub repost_counts: BTreeMap<String, u64>,
    #[serde(default)]
    pub own_reaction_event_ids: BTreeMap<String, String>,
    #[serde(default)]
    pub own_repost_event_ids: BTreeMap<String, String>,
    #[serde(default)]
    pub chat_last_read_unix: BTreeMap<String, i64>,
    #[serde(default)]
    pub groups: Vec<StoredChatGroup>,
    #[serde(default = "default_public_blossom_server_url")]
    pub public_blossom_server_url: String,
    #[serde(default = "default_show_international_images")]
    pub show_international_images: bool,
}

impl Default for PersistedTownsquareChatState {
    fn default() -> Self {
        Self {
            community_id: String::new(),
            saved_post_ids: Vec::new(),
            muted_pubkeys: Vec::new(),
            pinned_post_ids: Vec::new(),
            hidden_post_ids: Vec::new(),
            liked_post_ids: Vec::new(),
            like_counts: BTreeMap::new(),
            reposted_post_ids: Vec::new(),
            repost_counts: BTreeMap::new(),
            own_reaction_event_ids: BTreeMap::new(),
            own_repost_event_ids: BTreeMap::new(),
            chat_last_read_unix: BTreeMap::new(),
            groups: Vec::new(),
            public_blossom_server_url: default_public_blossom_server_url(),
            show_international_images: default_show_international_images(),
        }
    }
}

/// Volatile runtime state for `ADR-0006` §10 Townsquare interactions & Hybrid Group Chats.
pub(crate) struct TownsquareAndChatState {
    pub pinned_post_ids: Vec<String>,
    pub saved_post_ids: BTreeSet<String>,
    pub muted_pubkeys: BTreeSet<String>,
    pub hidden_post_ids: BTreeSet<String>,
    pub reposted_post_ids: BTreeSet<String>,
    pub repost_counts: BTreeMap<String, u64>,
    /// Deduplicated set of reposter pubkeys per target `post_id`.
    pub repost_actors: BTreeMap<String, BTreeSet<String>>,
    /// Active member's liked `post_id` set (`NIP-25` `kind:7`, `ADR-0006` §10.6 #1).
    pub liked_post_ids: BTreeSet<String>,
    /// Deduplicated set of liker pubkeys per target `post_id`.
    pub like_actors: BTreeMap<String, BTreeSet<String>>,
    /// Aggregate like counts per target `post_id`.
    pub like_counts: BTreeMap<String, u64>,
    /// Own `kind:7` reaction event IDs indexed by target `post_id` for NIP-09 `kind:5` unlike deletion (`M3`).
    pub own_reaction_event_ids: BTreeMap<String, String>,
    /// Own `kind:6` repost event IDs indexed by target `post_id` for NIP-09 `kind:5` un-repost deletion (`M3`).
    pub own_repost_event_ids: BTreeMap<String, String>,
    /// Replaceable `(created_at, event_id)` tiebreak watermarks per NIP-29 group slug (`C6`).
    pub group_meta_timestamps: BTreeMap<String, (i64, String)>,
    /// Replaceable `(created_at, event_id)` tiebreak watermark for Townsquare Steward moderation (`C6`).
    pub moderation_state_timestamp: (i64, String),
    /// `event_post_id -> (attendee_pubkey -> status)`
    pub event_rsvps: BTreeMap<String, BTreeMap<String, String>>,
    /// `parent_post_id -> Vec<(RelayScope, NostrEventEnvelope)>`
    pub townsquare_replies: BTreeMap<String, Vec<(RelayScope, NostrEventEnvelope)>>,
    pub moderation_audit_entries: Vec<ModerationAuditEntryDto>,
    pub groups: BTreeMap<String, StoredChatGroup>,
    pub group_messages: BTreeMap<String, Vec<GroupChatMessageDto>>,
    pub member_group_create_timestamps: Vec<i64>,
    pub chat_last_read_unix: BTreeMap<String, i64>,
    pub tourist_can_post_general: bool,
    /// User-configurable `BUD-03` Public Blossom server URL for `PublicInternational` media (`ADR-0006` §10.6 #5).
    pub public_blossom_server_url: String,
    /// Opt-out privacy toggle for direct external `https://` images on `PublicInternational` (default `true`).
    pub show_international_images: bool,
    /// Bounded (`<= 8_192` FIFO) deduplication ring/set of verified `kind:9735` payment hashes (`SEC-FC-05`).
    pub seen_zap_payment_hashes_order: VecDeque<(RelayScope, String)>,
    pub seen_zap_payment_hashes_set: HashSet<(RelayScope, String)>,
    /// Strictly scope-isolated `LocalCommunity` verified `kind:9735` zap totals by target `event_id` (`<= 2_048`).
    pub zap_totals_sats_local: BTreeMap<String, u64>,
    /// Strictly scope-isolated `PublicInternational` verified `kind:9735` zap totals by target `event_id` (`<= 2_048`).
    pub zap_totals_sats_public: BTreeMap<String, u64>,
}

impl Default for TownsquareAndChatState {
    fn default() -> Self {
        Self {
            pinned_post_ids: Vec::new(),
            saved_post_ids: BTreeSet::new(),
            muted_pubkeys: BTreeSet::new(),
            hidden_post_ids: BTreeSet::new(),
            reposted_post_ids: BTreeSet::new(),
            repost_counts: BTreeMap::new(),
            repost_actors: BTreeMap::new(),
            liked_post_ids: BTreeSet::new(),
            like_actors: BTreeMap::new(),
            like_counts: BTreeMap::new(),
            own_reaction_event_ids: BTreeMap::new(),
            own_repost_event_ids: BTreeMap::new(),
            group_meta_timestamps: BTreeMap::new(),
            moderation_state_timestamp: (0, String::new()),
            event_rsvps: BTreeMap::new(),
            townsquare_replies: BTreeMap::new(),
            moderation_audit_entries: Vec::new(),
            groups: BTreeMap::new(),
            group_messages: BTreeMap::new(),
            member_group_create_timestamps: Vec::new(),
            chat_last_read_unix: BTreeMap::new(),
            tourist_can_post_general: false,
            public_blossom_server_url: default_public_blossom_server_url(),
            show_international_images: default_show_international_images(),
            seen_zap_payment_hashes_order: VecDeque::new(),
            seen_zap_payment_hashes_set: HashSet::new(),
            zap_totals_sats_local: BTreeMap::new(),
            zap_totals_sats_public: BTreeMap::new(),
        }
    }
}

impl TownsquareAndChatState {
    /// Returns the verified zap total in sats for `(scope, event_id)` (strictly scope-isolated!).
    #[must_use]
    pub(crate) fn zap_total_sats(&self, scope: RelayScope, event_id: &str) -> u64 {
        match scope {
            RelayScope::LocalCommunity => self.zap_totals_sats_local.get(event_id).copied().unwrap_or(0),
            RelayScope::PublicInternational => self.zap_totals_sats_public.get(event_id).copied().unwrap_or(0),
        }
    }

    /// Resets all community-scoped pins, hides, likes, RSVPs, groups, group messages, rate-limit history,
    /// and local Townsquare interaction caches on community switch/join/revocation so community-scoped
    /// state NEVER bleeds across communities (`SEC-T4-01`, `SEC-FC-05`, `ADR-0006` §10).
    pub(crate) fn reset_community_scoped_state(&mut self) {
        for id in &mut self.pinned_post_ids {
            id.zeroize();
        }
        self.pinned_post_ids.clear();
        self.hidden_post_ids.clear();
        self.saved_post_ids.clear();
        self.reposted_post_ids.clear();
        self.repost_counts.clear();
        self.repost_actors.clear();
        self.liked_post_ids.clear();
        self.like_actors.clear();
        self.like_counts.clear();
        for ev_id in self.own_reaction_event_ids.values_mut() {
            ev_id.zeroize();
        }
        self.own_reaction_event_ids.clear();
        for ev_id in self.own_repost_event_ids.values_mut() {
            ev_id.zeroize();
        }
        self.own_repost_event_ids.clear();
        self.group_meta_timestamps.clear();
        self.moderation_state_timestamp.0 = 0;
        self.moderation_state_timestamp.1.zeroize();
        self.event_rsvps.clear();
        for replies in self.townsquare_replies.values_mut() {
            for (_, ev) in replies.iter_mut() {
                zeroize_envelope(ev);
            }
            replies.clear();
        }
        self.townsquare_replies.clear();
        for entry in &mut self.moderation_audit_entries {
            entry.zeroize_fields();
        }
        self.moderation_audit_entries.clear();
        for group in self.groups.values_mut() {
            group.zeroize_fields();
        }
        self.groups.clear();
        for msgs in self.group_messages.values_mut() {
            for msg in msgs.iter_mut() {
                msg.zeroize_fields();
            }
            msgs.clear();
        }
        self.group_messages.clear();
        self.member_group_create_timestamps.clear();
        self.chat_last_read_unix.clear();
        self.tourist_can_post_general = false;
        // SEC-FC-05: clear community-scoped zap maps on community switch/leave while preserving public scope
        self.zap_totals_sats_local.clear();
        self.seen_zap_payment_hashes_set
            .retain(|(sc, _)| *sc != RelayScope::LocalCommunity);
        self.seen_zap_payment_hashes_order
            .retain(|(sc, _)| *sc != RelayScope::LocalCommunity);
    }

    /// Unconditionally zeroizes and wipes ALL volatile Townsquare & Chat state (including mutes,
    /// international media config, and all zap maps across scopes) on `LockAndWipeSession` or `Drop`.
    pub(crate) fn zeroize_and_clear(&mut self) {
        self.reset_community_scoped_state();
        self.muted_pubkeys.clear();
        self.public_blossom_server_url.zeroize();
        self.public_blossom_server_url = default_public_blossom_server_url();
        self.show_international_images = default_show_international_images();
        self.zap_totals_sats_public.clear();
        for (_, mut hash) in self.seen_zap_payment_hashes_order.drain(..) {
            hash.zeroize();
        }
        self.seen_zap_payment_hashes_set.clear();
    }
}

/// Checks multi-line message/post bodies for forbidden control characters & Unicode BiDi overrides
/// while permitting standard `\n`, `\r`, and `\t` (`SEC-T4-07`).
fn has_forbidden_body_control_or_bidi(raw: &str) -> bool {
    let normalized = raw.replace(['\r', '\t'], " ");
    has_forbidden_control_or_bidi(&normalized, true)
}

fn validate_entity_id(raw: &str, label: &str, trace_id: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_ENTITY_ID_CHARS
        || has_forbidden_control_or_bidi(trimmed, false)
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, "app-runtime", trace_id)
                .with_detail(format!("invalid {label}")),
        );
    }
    Ok(trimmed.to_string())
}

fn validate_clean_text_field(
    raw: &str,
    min_chars: usize,
    max_chars: usize,
    label: &str,
    trace_id: &str,
) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if count < min_chars || count > max_chars || has_forbidden_control_or_bidi(trimmed, false) {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, "app-runtime", trace_id)
                .with_detail(format!(
                    "{label} must be {min_chars}..={max_chars} clean plain-text chars"
                )),
        );
    }
    reject_raw_html_or_script(trimmed, trace_id)?;
    if contains_gps_pattern(&trimmed.to_ascii_lowercase()) {
        return Err(
            DomainError::new(ErrorCode::ZeroGpsViolation, "app-runtime", trace_id)
                .with_detail(format!("{label} violates Zero-GPS policy")),
        );
    }
    Ok(trimmed.to_string())
}

fn format_message_preview(raw: &str) -> Option<String> {
    let collapsed: String = raw
        .split_whitespace()
        .collect::<Vec<&str>>()
        .join(" ");
    if collapsed.is_empty() {
        return None;
    }
    let chars: Vec<char> = collapsed.chars().collect();
    if chars.len() <= MAX_PREVIEW_CHARS {
        Some(collapsed)
    } else {
        let mut out: String = chars.into_iter().take(MAX_PREVIEW_CHARS - 1).collect();
        out.push('…');
        Some(out)
    }
}

fn format_group_message_preview(msg: &GroupChatMessageDto) -> Option<String> {
    format_message_preview(&msg.content).or_else(|| {
        msg.image_url
            .as_ref()
            .filter(|u| !u.trim().is_empty())
            .map(|_| "Photo".to_string())
    })
}

/// Atomically validates a Community Group Chat (`kind:9`) Blossom photo attachment (`ADR-0006` §14.4):
/// requires canonical 64-lower-hex `sha256`, `image/jpeg|image/png|image/webp`, and exact
/// `https://<active_blossom_host>/blossom/<sha256>` pin.
fn validate_group_chat_image_attachment(
    image_url: Option<&str>,
    image_sha256: Option<&str>,
    image_mime: Option<&str>,
    active_blossom_url: &str,
    trace_id: &str,
) -> Result<(String, String, String), DomainError> {
    let (Some(raw_url), Some(raw_sha), Some(raw_mime)) = (image_url, image_sha256, image_mime)
    else {
        return Err(DomainError::new(
            ErrorCode::BlossomOriginInsecure,
            "app-runtime",
            trace_id,
        )
        .with_detail("group chat photo attachment requires image_url, image_sha256, and image_mime"));
    };
    let clean_sha = raw_sha.trim().to_ascii_lowercase();
    if !is_canonical_hex64(&clean_sha) {
        return Err(DomainError::new(
            ErrorCode::BlossomOriginInsecure,
            "app-runtime",
            trace_id,
        )
        .with_detail("group chat photo image_sha256 must be canonical 64-char lowercase hex"));
    }
    let clean_mime = raw_mime.trim().to_ascii_lowercase();
    if !matches!(clean_mime.as_str(), "image/jpeg" | "image/png" | "image/webp") {
        return Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "app-runtime",
            trace_id,
        )
        .with_detail("group chat photo image_mime must be image/jpeg, image/png, or image/webp"));
    }
    let Some(canonical_url) =
        validate_pinned_community_blossom_url(raw_url, active_blossom_url, trace_id)
    else {
        return Err(DomainError::new(
            ErrorCode::BlossomOriginInsecure,
            "app-runtime",
            trace_id,
        )
        .with_detail("group chat photo image_url must be strictly pinned to active community Blossom"));
    };
    let expected_suffix = format!("/blossom/{clean_sha}");
    if !canonical_url.ends_with(&expected_suffix) {
        return Err(DomainError::new(
            ErrorCode::BlossomOriginInsecure,
            "app-runtime",
            trace_id,
        )
        .with_detail("group chat photo image_url digest does not match image_sha256"));
    }
    Ok((canonical_url, clean_sha, clean_mime))
}

/// Parses and strictly re-validates a canonical NIP-92 `imeta` tag on an inbound `kind:9` message
/// (`ADR-0006` §14.4). Returns `Some((url, sha256, mime))` strictly when pinned to `active_blossom_url`.
fn extract_validated_group_chat_imeta(
    ev: &NostrEventEnvelope,
    active_blossom_url: &str,
    trace_id: &str,
) -> Option<(String, String, String)> {
    for tag in &ev.tags {
        if tag.first().map(String::as_str) != Some("imeta") {
            continue;
        }
        let mut raw_url: Option<&str> = None;
        let mut raw_mime: Option<&str> = None;
        let mut raw_sha: Option<&str> = None;
        for entry in tag.iter().skip(1) {
            let trimmed = entry.trim();
            if let Some(v) = trimmed.strip_prefix("url ") {
                raw_url = Some(v.trim());
            } else if let Some(v) = trimmed.strip_prefix("m ") {
                raw_mime = Some(v.trim());
            } else if let Some(v) = trimmed.strip_prefix("x ") {
                raw_sha = Some(v.trim());
            }
        }
        if let Ok(validated) = validate_group_chat_image_attachment(
            raw_url,
            raw_sha,
            raw_mime,
            active_blossom_url,
            trace_id,
        ) {
            return Some(validated);
        }
    }
    None
}

fn contains_any_private_origin(haystack: &str, origins: &[String]) -> bool {
    let lower = haystack.to_ascii_lowercase();
    origins.iter().any(|orig| {
        let norm = orig.trim().trim_end_matches('/').to_ascii_lowercase();
        !norm.is_empty() && lower.contains(&norm)
    })
}

fn extract_host_lower_from_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port
    } else {
        host_port.split_once(':').map(|(h, _)| h).unwrap_or(host_port)
    };
    let lower = host.trim().to_ascii_lowercase();
    (!lower.is_empty()).then_some(lower)
}

fn matches_private_community_host(
    host_lower: &str,
    known_private_origins: &[String],
    active_blossom_url: &str,
) -> bool {
    if let Some(blossom_host) = extract_host_lower_from_url(active_blossom_url) {
        if host_lower == blossom_host {
            return true;
        }
    }
    known_private_origins
        .iter()
        .any(|orig| extract_host_lower_from_url(orig).as_deref() == Some(host_lower))
}

/// Validates a user-configurable `BUD-03` Public Blossom Server bare HTTPS origin (`ADR-0006` §10.6 #5):
/// - Strictly `https://` scheme, `is_valid_public_fqdn`, port 443 only, zero path/userinfo/query/fragment/control/BiDi
///   (`ErrorCode::WalletLnurlSsrfBlocked` on malformed/private/non-public host).
/// - Fails closed with `ErrorCode::RelayScopeLeakBlocked` if the host matches ANY known private community relay
///   or active community Blossom host.
fn validate_public_blossom_server_url(
    raw: &str,
    known_private_origins: &[String],
    active_blossom_url: &str,
    trace_id: &str,
) -> Result<String, DomainError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.len() > 256
        || has_forbidden_control_or_bidi(trimmed, false)
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'#' || b == b'?')
    {
        return Err(DomainError::new(
            ErrorCode::WalletLnurlSsrfBlocked,
            "app-runtime",
            trace_id,
        )
        .with_detail("public_blossom_server_url failed hygiene validation"));
    }
    let Some(authority) = trimmed
        .get(8..)
        .filter(|_| trimmed.len() > 8 && trimmed[..8].eq_ignore_ascii_case("https://"))
    else {
        return Err(DomainError::new(
            ErrorCode::WalletLnurlSsrfBlocked,
            "app-runtime",
            trace_id,
        )
        .with_detail("public_blossom_server_url must use https:// scheme"));
    };
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('@')
        || authority.contains('[')
        || authority.contains(']')
    {
        return Err(DomainError::new(
            ErrorCode::WalletLnurlSsrfBlocked,
            "app-runtime",
            trace_id,
        )
        .with_detail("public_blossom_server_url must be a bare https://<public_fqdn> origin"));
    }
    let (host_raw, port) = if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(DomainError::new(
                ErrorCode::WalletLnurlSsrfBlocked,
                "app-runtime",
                trace_id,
            )
            .with_detail("malformed host/port in public_blossom_server_url"));
        }
        let parsed_port = p_str.parse::<u16>().map_err(|_| {
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, "app-runtime", trace_id)
                .with_detail("invalid port in public_blossom_server_url")
        })?;
        (h, parsed_port)
    } else {
        (authority, REQUIRED_HTTPS_PORT)
    };
    if port != REQUIRED_HTTPS_PORT {
        return Err(DomainError::new(
            ErrorCode::WalletLnurlSsrfBlocked,
            "app-runtime",
            trace_id,
        )
        .with_detail("public_blossom_server_url must use HTTPS port 443 only"));
    }
    let host_lower = host_raw.to_ascii_lowercase();
    if !is_valid_public_fqdn(&host_lower) {
        return Err(DomainError::new(
            ErrorCode::WalletLnurlSsrfBlocked,
            "app-runtime",
            trace_id,
        )
        .with_detail("public_blossom_server_url host must be a valid public FQDN"));
    }
    let canonical = format!("https://{host_lower}");
    if matches_private_community_host(&host_lower, known_private_origins, active_blossom_url)
        || contains_any_private_origin(&canonical, known_private_origins)
    {
        return Err(DomainError::new(
            ErrorCode::RelayScopeLeakBlocked,
            "app-runtime",
            trace_id,
        )
        .with_detail("private community relay or Blossom host cannot be configured as Public Blossom Server"));
    }
    Ok(canonical)
}

/// Validates a public `https://` image URL for `RelayScope::PublicInternational` `imeta` attachment (`ADR-0006` §10.6 #5):
/// - Rejects `blossom://` and ANY URL matching private community relay or Blossom hosts with `ErrorCode::RelayScopeLeakBlocked`.
/// - Rejects `http://`, non-public FQDNs, IP literals, non-443 ports, userinfo, fragments, control/BiDi, or missing path
///   with `ErrorCode::BlossomOriginInsecure`.
fn validate_public_international_image_url(
    raw: &str,
    known_private_origins: &[String],
    active_blossom_url: &str,
    trace_id: &str,
) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.starts_with("blossom://")
        || contains_any_private_origin(trimmed, known_private_origins)
        || (!active_blossom_url.is_empty()
            && trimmed
                .to_ascii_lowercase()
                .contains(&active_blossom_url.trim().trim_end_matches('/').to_ascii_lowercase()))
    {
        return Err(DomainError::new(
            ErrorCode::RelayScopeLeakBlocked,
            "app-runtime",
            trace_id,
        )
        .with_detail("private community Blossom image blocked on PublicInternational"));
    }
    if trimmed.is_empty()
        || trimmed.len() > MAX_PUBLIC_IMAGE_URL_LEN
        || has_forbidden_control_or_bidi(trimmed, false)
        || trimmed
            .bytes()
            .any(|b| !(0x21..=0x7e).contains(&b) || b == b'\\' || b == b'#')
    {
        return Err(DomainError::new(
            ErrorCode::BlossomOriginInsecure,
            "app-runtime",
            trace_id,
        )
        .with_detail("invalid PublicInternational image URL"));
    }
    let Some(rest) = trimmed
        .get(8..)
        .filter(|_| trimmed.len() > 8 && trimmed[..8].eq_ignore_ascii_case("https://"))
    else {
        return Err(DomainError::new(
            ErrorCode::BlossomOriginInsecure,
            "app-runtime",
            trace_id,
        )
        .with_detail("PublicInternational image URL must use https:// scheme"));
    };
    let Some(slash_idx) = rest.find('/') else {
        return Err(DomainError::new(
            ErrorCode::BlossomOriginInsecure,
            "app-runtime",
            trace_id,
        )
        .with_detail("PublicInternational image URL must include an image path"));
    };
    let authority = &rest[..slash_idx];
    let path_and_query = &rest[slash_idx..];
    if authority.is_empty()
        || path_and_query.len() < 2
        || authority.contains('@')
        || authority.contains('[')
        || authority.contains(']')
        || authority.contains('?')
    {
        return Err(DomainError::new(
            ErrorCode::BlossomOriginInsecure,
            "app-runtime",
            trace_id,
        )
        .with_detail("invalid authority or path in PublicInternational image URL"));
    }
    let (host_raw, port) = if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(DomainError::new(
                ErrorCode::BlossomOriginInsecure,
                "app-runtime",
                trace_id,
            )
            .with_detail("malformed host/port in PublicInternational image URL"));
        }
        let parsed_port = p_str.parse::<u16>().map_err(|_| {
            DomainError::new(ErrorCode::BlossomOriginInsecure, "app-runtime", trace_id)
                .with_detail("invalid port in PublicInternational image URL")
        })?;
        (h, parsed_port)
    } else {
        (authority, REQUIRED_HTTPS_PORT)
    };
    if port != REQUIRED_HTTPS_PORT {
        return Err(DomainError::new(
            ErrorCode::BlossomOriginInsecure,
            "app-runtime",
            trace_id,
        )
        .with_detail("PublicInternational image URL must use HTTPS port 443 only"));
    }
    let host_lower = host_raw.to_ascii_lowercase();
    if !is_valid_public_fqdn(&host_lower) {
        return Err(DomainError::new(
            ErrorCode::BlossomOriginInsecure,
            "app-runtime",
            trace_id,
        )
        .with_detail("PublicInternational image URL host must be a valid public FQDN"));
    }
    if matches_private_community_host(&host_lower, known_private_origins, active_blossom_url) {
        return Err(DomainError::new(
            ErrorCode::RelayScopeLeakBlocked,
            "app-runtime",
            trace_id,
        )
        .with_detail("private community relay or Blossom host blocked on PublicInternational"));
    }
    Ok(format!("https://{host_lower}{path_and_query}"))
}

/// Computes the 80-bit (20 lowercase hex char) cryptographic creator-binding suffix for
/// non-steward `NIP-29` community group slugs (`SEC-SB-02A`):
/// `hex(sha256("kijiji:group-owner:v1:" || creator_pubkey)[..10])`.
#[must_use]
pub(crate) fn creator_slug_tag(creator_pubkey: &str) -> String {
    let digest = Sha256::digest(format!("kijiji:group-owner:v1:{creator_pubkey}").as_bytes());
    hex::encode(&digest[..10])
}

fn normalize_non_steward_group_slug_prefix(raw: &str) -> String {
    let mut prefix = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            prefix.push(ch);
            prev_dash = false;
        } else if !prefix.is_empty() && !prev_dash {
            prefix.push('-');
            prev_dash = true;
        }
        if prefix.len() >= 11 {
            break;
        }
    }
    while prefix.ends_with('-') {
        prefix.pop();
    }
    if prefix.is_empty() {
        "c".to_string()
    } else {
        prefix
    }
}

fn derive_member_group_slug_from_name(name: &str) -> String {
    let mut suffix = String::new();
    let mut prev_dash = false;
    for ch in name.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            suffix.push(ch);
            prev_dash = false;
        } else if !suffix.is_empty() && !prev_dash {
            suffix.push('-');
            prev_dash = true;
        }
        if suffix.len() >= 32 {
            break;
        }
    }
    while suffix.ends_with('-') {
        suffix.pop();
    }
    format!("group-{suffix}")
}

fn push_pinned_bounded(pinned: &mut Vec<String>, post_id: &str) {
    pinned.retain(|id| id != post_id);
    pinned.insert(0, post_id.to_string());
    if pinned.len() > MAX_PINNED_TOWNSQUARE_POSTS {
        pinned.truncate(MAX_PINNED_TOWNSQUARE_POSTS);
    }
}

fn append_moderation_audit_entry(
    entries: &mut Vec<ModerationAuditEntryDto>,
    action: &str,
    target_id: &str,
    actor_pubkey: &str,
    reason: &str,
    timestamp_unix: i64,
) -> ModerationAuditEntryDto {
    let prev_hash = entries
        .last()
        .map(|e| e.entry_hash.clone())
        .unwrap_or_else(|| "0".repeat(64));
    let seq = entries.len().saturating_add(1);
    let material =
        format!("{prev_hash}|{seq}|{action}|{target_id}|{actor_pubkey}|{reason}|{timestamp_unix}");
    let entry_hash = hex::encode(Sha256::digest(material.as_bytes()));
    let entry_id = format!("mod_{}", &entry_hash[..16]);
    let entry = ModerationAuditEntryDto {
        entry_id,
        action: action.to_string(),
        target_id: target_id.to_string(),
        actor_pubkey: actor_pubkey.to_string(),
        reason: reason.to_string(),
        timestamp_unix,
        prev_hash,
        entry_hash,
    };
    entries.push(entry.clone());
    if entries.len() > MAX_MODERATION_AUDIT_ENTRIES {
        let mut evicted = entries.remove(0);
        evicted.zeroize_fields();
    }
    entry
}

fn is_public_townsquare_channel_slug(slug: &str) -> bool {
    matches!(slug, "general" | "announcements" | "discounts")
}

fn is_official_role_channel_slug(slug: &str) -> bool {
    matches!(slug, "merchants" | "program-mothers" | "board-private")
        || slug.starts_with("classroom-")
}

fn official_role_channel_display_name(slug: &str) -> String {
    match slug {
        "merchants" => "Verified Merchants".to_string(),
        "program-mothers" => "Program Mothers Circle".to_string(),
        "board-private" => "Community Stewards".to_string(),
        other if other.starts_with("classroom-") => format!("Classroom · {other}"),
        other => other.to_string(),
    }
}

/// Extracts canonical NIP-10 root/reply target event ID from `e`-tags (prefers `"root"`, then `"reply"`, then first `e`-tag).
fn extract_nip10_reply_root_id(ev: &NostrEventEnvelope) -> Option<String> {
    let mut fallback_reply: Option<&str> = None;
    let mut fallback_first: Option<&str> = None;
    for tag in &ev.tags {
        if tag.first().map(String::as_str) != Some("e") {
            continue;
        }
        let Some(eid) = tag.get(1).map(|s| s.trim()).filter(|s| !s.is_empty()) else {
            continue;
        };
        if fallback_first.is_none() {
            fallback_first = Some(eid);
        }
        if let Some(marker) = tag.get(3).map(String::as_str) {
            if marker == "root" {
                return Some(eid.to_string());
            }
            if marker == "reply" && fallback_reply.is_none() {
                fallback_reply = Some(eid);
            }
        }
    }
    fallback_reply.or(fallback_first).map(ToString::to_string)
}

impl AppRuntime {
    pub(crate) fn reset_community_scoped_townsquare_and_chat_state(&self) {
        // SEC-S106-02: Snapshot newly active community private origins BEFORE locking townsquare_chat
        // so we re-validate `public_blossom_server_url` without inverting lock order!
        let (known_private_origins, active_blossom_url) = self
            .communities
            .lock()
            .map(|g| (g.known_private_origins(), g.active().blossom_url))
            .unwrap_or_default();
        let blossom_url_collided = {
            let mut guard = self
                .townsquare_chat
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.reset_community_scoped_state();
            if validate_public_blossom_server_url(
                &guard.public_blossom_server_url,
                &known_private_origins,
                &active_blossom_url,
                "sec-s106-02",
            )
            .is_err()
            {
                guard.public_blossom_server_url.zeroize();
                guard.public_blossom_server_url = default_public_blossom_server_url();
                true
            } else {
                false
            }
        };
        if blossom_url_collided {
            let _ = self.persist_townsquare_chat_state_if_configured("sec-s106-02");
        }
    }

    pub(crate) fn wipe_townsquare_and_chat_state(&self) {
        let mut guard = self
            .townsquare_chat
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.zeroize_and_clear();
    }

    /// Persists §10 Townsquare & Chat preferences/state into encrypted `NS_APP_STATE` / `townsquare_chat_v1`
    /// when native encrypted SQLite storage is configured (`CR Important #9`).
    pub(crate) fn persist_townsquare_chat_state_if_configured(
        &self,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        if !self.is_native_storage_configured() {
            return Ok(());
        }
        let active_community_id = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active()
            .community_id;
        let persisted = {
            let st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            PersistedTownsquareChatState {
                community_id: active_community_id,
                saved_post_ids: st.saved_post_ids.iter().cloned().collect(),
                muted_pubkeys: st.muted_pubkeys.iter().cloned().collect(),
                pinned_post_ids: st.pinned_post_ids.clone(),
                hidden_post_ids: st.hidden_post_ids.iter().cloned().collect(),
                liked_post_ids: st.liked_post_ids.iter().cloned().collect(),
                like_counts: st.like_counts.clone(),
                reposted_post_ids: st.reposted_post_ids.iter().cloned().collect(),
                repost_counts: st.repost_counts.clone(),
                own_reaction_event_ids: st.own_reaction_event_ids.clone(),
                own_repost_event_ids: st.own_repost_event_ids.clone(),
                chat_last_read_unix: st.chat_last_read_unix.clone(),
                groups: st.groups.values().cloned().collect(),
                public_blossom_server_url: st.public_blossom_server_url.clone(),
                show_international_images: st.show_international_images,
            }
        };
        let bytes = serde_json::to_vec(&persisted).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode persisted townsquare_chat_v1")
        })?;
        self.persistence_port()
            .put(NS_APP_STATE, APP_STATE_KEY_TOWNSQUARE_CHAT, bytes)
            .map_err(|err| stamp_trace(err, trace_id))
    }

    /// Hydrates encrypted `townsquare_chat_v1` during `ConfigureNativeStorage` (`CR Important #9`),
    /// scoping community-specific pins/hides/groups/read-watermarks strictly to `active_community_id`.
    pub(crate) fn hydrate_townsquare_chat_state(
        &self,
        persisted: PersistedTownsquareChatState,
        active_community_id: &str,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let (known_private_origins, active_blossom_url) = self
            .communities
            .lock()
            .map(|g| (g.known_private_origins(), g.active().blossom_url))
            .unwrap_or_default();
        let own_pk = self.security.loaded_vault_pubkey(trace_id).ok();
        let mut st = self.townsquare_chat.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })?;
        st.zeroize_and_clear();
        st.show_international_images = persisted.show_international_images;
        if let Ok(clean_blossom) = validate_public_blossom_server_url(
            &persisted.public_blossom_server_url,
            &known_private_origins,
            &active_blossom_url,
            trace_id,
        ) {
            st.public_blossom_server_url = clean_blossom;
        }
        for pk in persisted.muted_pubkeys {
            if is_canonical_hex64(pk.trim()) {
                st.muted_pubkeys.insert(pk.trim().to_string());
            }
        }
        let same_community = !active_community_id.is_empty()
            && persisted.community_id == active_community_id;
        if same_community {
            for sid in persisted.saved_post_ids {
                if !sid.trim().is_empty() && sid.len() <= MAX_ENTITY_ID_CHARS {
                    st.saved_post_ids.insert(sid);
                }
            }
            for pid in persisted
                .pinned_post_ids
                .into_iter()
                .take(MAX_PINNED_TOWNSQUARE_POSTS)
            {
                if !pid.trim().is_empty() && pid.len() <= MAX_ENTITY_ID_CHARS {
                    st.pinned_post_ids.push(pid);
                }
            }
            for hid in persisted.hidden_post_ids {
                if !hid.trim().is_empty() && hid.len() <= MAX_ENTITY_ID_CHARS {
                    st.hidden_post_ids.insert(hid);
                }
            }
            for lid in persisted
                .liked_post_ids
                .into_iter()
                .take(MAX_FEED_EVENTS_IN_RAM)
            {
                if !lid.trim().is_empty() && lid.len() <= MAX_ENTITY_ID_CHARS {
                    if let Some(ref pk) = own_pk {
                        st.like_actors
                            .entry(lid.clone())
                            .or_default()
                            .insert(pk.clone());
                    }
                    st.liked_post_ids.insert(lid);
                }
            }
            for (lid, cnt) in persisted
                .like_counts
                .into_iter()
                .take(MAX_FEED_EVENTS_IN_RAM)
            {
                if !lid.trim().is_empty() && lid.len() <= MAX_ENTITY_ID_CHARS && cnt > 0 {
                    st.like_counts.insert(lid, cnt);
                }
            }
            for rid in persisted
                .reposted_post_ids
                .into_iter()
                .take(MAX_FEED_EVENTS_IN_RAM)
            {
                if !rid.trim().is_empty() && rid.len() <= MAX_ENTITY_ID_CHARS {
                    if let Some(ref pk) = own_pk {
                        st.repost_actors
                            .entry(rid.clone())
                            .or_default()
                            .insert(pk.clone());
                    }
                    st.reposted_post_ids.insert(rid);
                }
            }
            for (rid, cnt) in persisted
                .repost_counts
                .into_iter()
                .take(MAX_FEED_EVENTS_IN_RAM)
            {
                if !rid.trim().is_empty() && rid.len() <= MAX_ENTITY_ID_CHARS && cnt > 0 {
                    st.repost_counts.insert(rid, cnt);
                }
            }
            for (post_id, ev_id) in persisted
                .own_reaction_event_ids
                .into_iter()
                .take(MAX_FEED_EVENTS_IN_RAM)
            {
                if !post_id.trim().is_empty()
                    && post_id.len() <= MAX_ENTITY_ID_CHARS
                    && is_canonical_hex64(ev_id.trim())
                {
                    st.own_reaction_event_ids.insert(post_id, ev_id);
                }
            }
            for (post_id, ev_id) in persisted
                .own_repost_event_ids
                .into_iter()
                .take(MAX_FEED_EVENTS_IN_RAM)
            {
                if !post_id.trim().is_empty()
                    && post_id.len() <= MAX_ENTITY_ID_CHARS
                    && is_canonical_hex64(ev_id.trim())
                {
                    st.own_repost_event_ids.insert(post_id, ev_id);
                }
            }
            st.chat_last_read_unix = persisted.chat_last_read_unix;
            for grp in persisted.groups.into_iter().take(MAX_CHAT_GROUPS_IN_RAM) {
                if !grp.group_id.trim().is_empty()
                    && matches!(grp.kind.as_str(), "community_nip29" | "private_e2ee")
                {
                    st.groups.insert(grp.group_id.clone(), grp);
                }
            }
        }
        Ok(())
    }

    /// Authoritative `Tourist` 1-on-1 DM recipient check (`SEC-T4-03`, `ADR-0006` §4.2 & §10.4 #4):
    /// returns `true` ONLY when `recipient_pubkey` is authoritatively corroborated as a Verified Merchant
    /// or Steward in `active_community_id` (via verified merchant `kind:30402` listings, relay-enforced
    /// `#discounts`/`#merchants`/`#board-private` signed events, or loaded own shop vault).
    pub(crate) fn is_verified_merchant_or_steward_recipient(
        &self,
        recipient_pubkey: &str,
        active_community_id: &str,
    ) -> bool {
        if active_community_id.is_empty() || !is_canonical_hex64(recipient_pubkey) {
            return false;
        }
        // 1. Active-community Verified Merchant catalog / discount listing (`kind:30402`)
        if let Ok(listings) = self.market_listings.lock() {
            if listings.iter().any(|item| {
                item.community_id == active_community_id
                    && item.author_pubkey == recipient_pubkey
                    && matches!(
                        item.listing_type,
                        ListingType::VerifiedMerchant | ListingType::VerifiedMerchantDiscount
                    )
            }) {
                return true;
            }
        }
        // 2. Active-community relay-enforced Merchant/Steward channel events (`#discounts`, `#merchants`, `#board-private`)
        // SEC-T4-R2-01: strictly require relay-enforced `h`-channel tags (NEVER unverified `["t", "discount"]` hashtags!).
        if let Ok(feed) = self.townsquare_feed.lock() {
            if feed.iter().any(|(scope, ev)| {
                *scope == RelayScope::LocalCommunity
                    && ev.pubkey == recipient_pubkey
                    && ev.tag_values("h").iter().any(|h| {
                        matches!(
                            h.trim_start_matches('#'),
                            "discounts" | "merchants" | "board-private"
                        )
                    })
            }) {
                return true;
            }
        }
        // 3. Active-community role-gated Steward/Merchant group messages (`#board-private`, `#merchants`)
        if let Ok(st) = self.townsquare_chat.lock() {
            for ch in ["board-private", "merchants"] {
                if let Some(msgs) = st.group_messages.get(ch) {
                    if msgs.iter().any(|m| m.sender_pubkey == recipient_pubkey) {
                        return true;
                    }
                }
            }
        }
        // 4. Active-community Board/Owner-verified Stewards from authenticated Workshop manifest (`SEC-S11-04`)
        if let Ok(ws) = self.workshop.lock() {
            if ws.stewards.iter().any(|s| s.pubkey == recipient_pubkey) {
                return true;
            }
        }
        // 5. Authoritative community-verified merchant pins from `map_merchants_cache` (`ADR-0007`, `H2`)
        //    (NEVER trusts unverified self-asserted `kind:0` `role_badge`!)
        if let Ok(map_guard) = self.map_merchants_cache.lock() {
            if let Some(ref cached) = *map_guard {
                if cached.merchants.iter().any(|pin| {
                    pin.verified_by_community
                        && pin.merchant_pubkey.as_deref() == Some(recipient_pubkey)
                }) {
                    return true;
                }
            }
        }
        // 6. Own provisioned Shop vault pubkey
        self.security.loaded_shop_vault_pubkey().as_deref() == Some(recipient_pubkey)
    }

    fn enrolled_classroom_cohorts_for_active_community(
        &self,
        community_id: &str,
        role: CommunityRole,
    ) -> Vec<String> {
        if community_id.is_empty() || role == CommunityRole::Tourist {
            return Vec::new();
        }
        let Ok(c_guard) = self.classroom.lock() else {
            return Vec::new();
        };
        let Some(syllabi) = c_guard.syllabi_by_community.get(community_id) else {
            return Vec::new();
        };
        let mut cohorts = BTreeSet::new();
        for syllabus in syllabi.values() {
            let allowed = parse_course_allowed_roles(syllabus);
            if !can_learner_access_course(&allowed, &[role]) {
                continue;
            }
            for tag_key in ["h", "cohort"] {
                for raw in syllabus.tag_values(tag_key) {
                    let norm = raw.trim().trim_start_matches('#');
                    if norm.starts_with("classroom-") && norm.len() <= MAX_CHANNEL_H_LEN {
                        cohorts.insert(norm.to_string());
                    }
                }
            }
        }
        cohorts.into_iter().collect()
    }

    fn build_channel_acl_policy(
        &self,
        community_id: &str,
        role: CommunityRole,
        caller_pk: Option<&str>,
        state: &TownsquareAndChatState,
    ) -> ChannelAclPolicy {
        let enrolled_cohort_channels =
            self.enrolled_classroom_cohorts_for_active_community(community_id, role);
        let mut open_community_groups = Vec::new();
        let mut joined_invite_groups = Vec::new();
        for g in state.groups.values() {
            if g.kind != "community_nip29" {
                continue;
            }
            if g.visibility == "open_community" {
                open_community_groups.push(g.group_id.clone());
            } else if g.visibility == "invite_only"
                && caller_pk.is_some_and(|pk| g.member_pubkeys.iter().any(|m| m == pk))
            {
                joined_invite_groups.push(g.group_id.clone());
            }
        }
        ChannelAclPolicy {
            allow_shop_manager_in_merchants: true,
            enrolled_cohort_channels,
            tourist_can_post_general: state.tourist_can_post_general,
            open_community_groups,
            joined_invite_groups,
        }
    }

    fn lookup_post_authoritative_scope_and_event(
        &self,
        post_id: &str,
        trace_id: &str,
    ) -> Result<Option<(RelayScope, NostrEventEnvelope)>, DomainError> {
        {
            let feed = self.townsquare_feed.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            if let Some((sc, ev)) = feed.iter().find(|(_, ev)| ev.id == post_id) {
                return Ok(Some((*sc, ev.clone())));
            }
        }
        {
            let state = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            for replies in state.townsquare_replies.values() {
                if let Some((sc, ev)) = replies.iter().find(|(_, ev)| ev.id == post_id) {
                    return Ok(Some((*sc, ev.clone())));
                }
            }
        }
        // CR-SH-B4: Include `international_trending_cache` as an authoritative PublicInternational
        // lookup source so heart-tapping/reposting/replying to Trending-only notes succeeds!
        if let Ok(cache_guard) = self.international_trending_cache.lock() {
            if let Some(ref cached) = *cache_guard {
                if let Some(item) = cached.items.iter().find(|it| it.event.id == post_id) {
                    return Ok(Some((RelayScope::PublicInternational, item.event.clone())));
                }
            }
        }
        Ok(None)
    }

    /// Computes accurate unread counts across 1-on-1 DMs and ONLY joined, non-archived groups (`CR Important #5`).
    fn compute_unread_counts_locked(
        &self,
        own_pk: Option<&str>,
        joined_active_group_ids: &[String],
        state: &TownsquareAndChatState,
    ) -> (BTreeMap<String, u64>, u64) {
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();

        // 1. 1-on-1 NIP-17 DMs (LOW-02: muted senders & A-P0-2/SEC-SJ-10 classroom_progress envelopes never bump unread counts!)
        if let Ok(dms) = self.private_dms.lock() {
            for dm in dms.iter() {
                if own_pk == Some(dm.sender_pubkey.as_str())
                    || state.muted_pubkeys.contains(&dm.sender_pubkey)
                    || crate::is_classroom_progress_dm_envelope(&dm.content)
                {
                    continue;
                }
                let last_read = state
                    .chat_last_read_unix
                    .get(&dm.sender_pubkey)
                    .copied()
                    .unwrap_or(0);
                if dm.timestamp_unix > last_read {
                    let entry = counts.entry(dm.sender_pubkey.clone()).or_insert(0);
                    *entry = entry.saturating_add(1);
                }
            }
        }

        // 2. Joined, non-archived group chats ONLY (LOW-02: muted senders excluded!)
        for gid in joined_active_group_ids {
            let last_read = state.chat_last_read_unix.get(gid).copied().unwrap_or(0);
            if let Some(msgs) = state.group_messages.get(gid) {
                let unread = msgs
                    .iter()
                    .filter(|m| {
                        own_pk != Some(m.sender_pubkey.as_str())
                            && !state.muted_pubkeys.contains(&m.sender_pubkey)
                            && m.created_at_unix > last_read
                    })
                    .count() as u64;
                if unread > 0 {
                    counts.insert(gid.clone(), unread);
                }
            }
        }

        let total: u64 = counts.values().copied().sum();
        (counts, total)
    }

    fn project_visible_chat_groups_locked(
        &self,
        community_id: &str,
        role: CommunityRole,
        own_pk: Option<&str>,
        policy: &ChannelAclPolicy,
        state: &TownsquareAndChatState,
    ) -> Vec<ChatGroupDto> {
        let roles = [role];
        let mut out = Vec::new();

        // 1. Official Role-Gated Channels (`#merchants`, `#program-mothers`, `#board-private`, enrolled `#classroom-*`)
        let mut official_slugs: Vec<String> = vec![
            "merchants".to_string(),
            "program-mothers".to_string(),
            "board-private".to_string(),
        ];
        for cohort in &policy.enrolled_cohort_channels {
            let clean = cohort.trim_start_matches('#').to_string();
            if !official_slugs.contains(&clean) {
                official_slugs.push(clean);
            }
        }
        for slug in official_slugs {
            if !can_read_channel(&slug, &roles, policy) {
                continue;
            }
            let msgs = state.group_messages.get(&slug);
            let last_read = state.chat_last_read_unix.get(&slug).copied().unwrap_or(0);
            let unread_count = msgs
                .map(|list| {
                    list.iter()
                        .filter(|m| {
                            own_pk != Some(m.sender_pubkey.as_str())
                                && !state.muted_pubkeys.contains(&m.sender_pubkey)
                                && m.created_at_unix > last_read
                        })
                        .count() as u64
                })
                .unwrap_or(0);
            let last_msg = msgs.and_then(|list| {
                list.iter()
                    .rev()
                    .find(|m| !state.muted_pubkeys.contains(&m.sender_pubkey))
            });
            let last_message_at_unix = last_msg.map(|m| m.created_at_unix);
            let last_message_preview = last_msg.and_then(format_group_message_preview);
            let member_pubkeys = own_pk.map(|pk| vec![pk.to_string()]).unwrap_or_default();
            out.push(ChatGroupDto {
                id: slug.clone(),
                group_id: slug.clone(),
                slug: Some(slug.clone()),
                channel_slug: Some(slug.clone()),
                name: official_role_channel_display_name(&slug),
                kind: "role_channel".to_string(),
                visibility: "role_gated".to_string(),
                description: None,
                creator_pubkey: None,
                member_count: member_pubkeys.len(),
                member_pubkeys,
                is_joined: true,
                is_archived: false,
                archive_reason: None,
                can_write: can_write_channel(&slug, &roles, policy),
                can_archive: false,
                can_moderate: false,
                created_at_unix: 0,
                last_message_at_unix,
                last_message_unix: last_message_at_unix,
                last_message_preview,
                unread_count,
            });
        }

        // 2. Member Community Groups (`community_nip29`) & Private E2EE Groups (`private_e2ee`)
        for g in state.groups.values() {
            let is_member = own_pk.is_some_and(|pk| g.member_pubkeys.iter().any(|m| m == pk));
            match g.kind.as_str() {
                "community_nip29" => {
                    if role == CommunityRole::Tourist
                        || !can_read_channel(&g.group_id, &roles, policy)
                    {
                        continue;
                    }
                    let can_write = !g.is_archived
                        && is_member
                        && can_write_channel(&g.group_id, &roles, policy);
                    let can_archive = !g.is_archived
                        && (role.is_steward() || own_pk == Some(g.creator_pubkey.as_str()));
                    let msgs = state.group_messages.get(&g.group_id);
                    let last_read = state
                        .chat_last_read_unix
                        .get(&g.group_id)
                        .copied()
                        .unwrap_or(0);
                    let unread_count = if is_member && !g.is_archived {
                        msgs.map(|list| {
                            list.iter()
                                .filter(|m| {
                                    own_pk != Some(m.sender_pubkey.as_str())
                                        && !state.muted_pubkeys.contains(&m.sender_pubkey)
                                        && m.created_at_unix > last_read
                                })
                                .count() as u64
                        })
                        .unwrap_or(0)
                    } else {
                        0
                    };
                    let last_msg = msgs.and_then(|list| {
                        list.iter()
                            .rev()
                            .find(|m| !state.muted_pubkeys.contains(&m.sender_pubkey))
                    });
                    let last_message_at_unix = last_msg.map(|m| m.created_at_unix);
                    let last_message_preview = last_msg.and_then(format_group_message_preview);
                    out.push(ChatGroupDto {
                        id: g.group_id.clone(),
                        group_id: g.group_id.clone(),
                        slug: g.slug.clone(),
                        channel_slug: g.slug.clone(),
                        name: g.name.clone(),
                        kind: g.kind.clone(),
                        visibility: g.visibility.clone(),
                        description: g.description.clone(),
                        creator_pubkey: Some(g.creator_pubkey.clone()),
                        member_count: g.member_pubkeys.len(),
                        member_pubkeys: g.member_pubkeys.clone(),
                        is_joined: is_member,
                        is_archived: g.is_archived,
                        archive_reason: g.archive_reason.clone(),
                        can_write,
                        can_archive,
                        can_moderate: can_archive,
                        created_at_unix: g.created_at_unix,
                        last_message_at_unix,
                        last_message_unix: last_message_at_unix,
                        last_message_preview,
                        unread_count,
                    });
                }
                "private_e2ee" => {
                    if !is_member || role == CommunityRole::Tourist {
                        continue;
                    }
                    let can_write = !g.is_archived && is_member;
                    let msgs = state.group_messages.get(&g.group_id);
                    let last_read = state
                        .chat_last_read_unix
                        .get(&g.group_id)
                        .copied()
                        .unwrap_or(0);
                    let unread_count = if !g.is_archived {
                        msgs.map(|list| {
                            list.iter()
                                .filter(|m| {
                                    own_pk != Some(m.sender_pubkey.as_str())
                                        && !state.muted_pubkeys.contains(&m.sender_pubkey)
                                        && m.created_at_unix > last_read
                                })
                                .count() as u64
                        })
                        .unwrap_or(0)
                    } else {
                        0
                    };
                    let last_msg = msgs.and_then(|list| {
                        list.iter()
                            .rev()
                            .find(|m| !state.muted_pubkeys.contains(&m.sender_pubkey))
                    });
                    let last_message_at_unix = last_msg.map(|m| m.created_at_unix);
                    let last_message_preview = last_msg.and_then(format_group_message_preview);
                    out.push(ChatGroupDto {
                        id: g.group_id.clone(),
                        group_id: g.group_id.clone(),
                        slug: g.slug.clone(),
                        channel_slug: g.slug.clone(),
                        name: g.name.clone(),
                        kind: g.kind.clone(),
                        visibility: g.visibility.clone(),
                        description: g.description.clone(),
                        creator_pubkey: Some(g.creator_pubkey.clone()),
                        member_count: g.member_pubkeys.len(),
                        member_pubkeys: g.member_pubkeys.clone(),
                        is_joined: true,
                        is_archived: g.is_archived,
                        archive_reason: g.archive_reason.clone(),
                        can_write,
                        // SEC-T4-02: private_e2ee groups are never archived
                        can_archive: false,
                        can_moderate: false,
                        created_at_unix: g.created_at_unix,
                        last_message_at_unix,
                        last_message_unix: last_message_at_unix,
                        last_message_preview,
                        unread_count,
                    });
                }
                _ => {}
            }
        }

        let _ = community_id;
        out
    }

    fn project_single_group_dto_locked(
        &self,
        g: &StoredChatGroup,
        role: CommunityRole,
        own_pk: Option<&str>,
        policy: &ChannelAclPolicy,
        state: &TownsquareAndChatState,
    ) -> ChatGroupDto {
        let roles = [role];
        let is_member = own_pk.is_some_and(|pk| g.member_pubkeys.iter().any(|m| m == pk));
        let (can_write, can_archive) = if g.kind == "community_nip29" {
            (
                !g.is_archived && is_member && can_write_channel(&g.group_id, &roles, policy),
                !g.is_archived
                    && role != CommunityRole::Tourist
                    && (role.is_steward() || own_pk == Some(g.creator_pubkey.as_str())),
            )
        } else {
            (
                !g.is_archived && is_member && role != CommunityRole::Tourist,
                false,
            )
        };
        let msgs = state.group_messages.get(&g.group_id);
        let last_read = state
            .chat_last_read_unix
            .get(&g.group_id)
            .copied()
            .unwrap_or(0);
        let unread_count = if is_member && !g.is_archived {
            msgs.map(|list| {
                list.iter()
                    .filter(|m| {
                        own_pk != Some(m.sender_pubkey.as_str())
                            && !state.muted_pubkeys.contains(&m.sender_pubkey)
                            && m.created_at_unix > last_read
                    })
                    .count() as u64
            })
            .unwrap_or(0)
        } else {
            0
        };
        let last_msg = msgs.and_then(|list| {
            list.iter()
                .rev()
                .find(|m| !state.muted_pubkeys.contains(&m.sender_pubkey))
        });
        let last_message_at_unix = last_msg.map(|m| m.created_at_unix);
        let last_message_preview = last_msg.and_then(format_group_message_preview);
        ChatGroupDto {
            id: g.group_id.clone(),
            group_id: g.group_id.clone(),
            slug: g.slug.clone(),
            channel_slug: g.slug.clone(),
            name: g.name.clone(),
            kind: g.kind.clone(),
            visibility: g.visibility.clone(),
            description: g.description.clone(),
            creator_pubkey: Some(g.creator_pubkey.clone()),
            member_count: g.member_pubkeys.len(),
            member_pubkeys: g.member_pubkeys.clone(),
            is_joined: is_member,
            is_archived: g.is_archived,
            archive_reason: g.archive_reason.clone(),
            can_write,
            can_archive,
            can_moderate: can_archive,
            created_at_unix: g.created_at_unix,
            last_message_at_unix,
            last_message_unix: last_message_at_unix,
            last_message_preview,
            unread_count,
        }
    }

    // =========================================================================
    // Inbound Live Relay Sync Ingestion for ADR-0006 §10 Kinds (`CR Blocking #3`)
    // =========================================================================

    pub(crate) fn ingest_synced_group_chat_kind9(
        &self,
        ev: &NostrEventEnvelope,
        trace_id: &str,
    ) -> bool {
        if ev.kind != KIND_NIP29_CHAT_MESSAGE
            || !is_canonical_hex64(&ev.pubkey)
            || !ev.has_nip70_protected_tag()
        {
            return false;
        }
        let trimmed = ev.content.trim();
        if trimmed.len() > MAX_PRIVATE_DM_BYTES {
            return false;
        }
        if !trimmed.is_empty()
            && (reject_raw_html_or_script(trimmed, trace_id).is_err()
                || has_forbidden_body_control_or_bidi(trimmed)
                || contains_gps_pattern(&trimmed.to_ascii_lowercase()))
        {
            return false;
        }
        // SEC-T4-R2-02: strictly single `h`-tag on inbound `kind:9` (reject missing or multi-`h` spoofing).
        let h_tags = ev.tag_values("h");
        if h_tags.len() != 1 {
            return false;
        }
        let clean_h = h_tags[0].trim().trim_start_matches('#');
        if clean_h.is_empty() || clean_h.len() > MAX_CHANNEL_H_LEN {
            return false;
        }
        let active_comm = self
            .communities
            .lock()
            .map(|g| g.active())
            .unwrap_or_else(|_| self.default_communities_state().active());
        if active_comm.community_id.is_empty() || active_comm.role == CommunityRole::Tourist {
            return false;
        }
        let validated_image =
            extract_validated_group_chat_imeta(ev, &active_comm.blossom_url, trace_id);
        if trimmed.is_empty() && validated_image.is_none() {
            return false;
        }
        let (image_url, image_sha256, image_mime) = match validated_image {
            Some((u, s, m)) => (Some(u), Some(s), Some(m)),
            None => (None, None, None),
        };
        let own_pk = self.security.loaded_vault_pubkey(trace_id).ok();
        let Ok(mut st) = self.townsquare_chat.lock() else {
            return false;
        };
        // SEC-T4-R2-02: reject inbound `kind:9` targeting ANY `private_e2ee` or archived group (even for Stewards!).
        if let Some(grp) = st.groups.get(clean_h) {
            if grp.kind != "community_nip29" || grp.is_archived {
                return false;
            }
        }
        if st.groups.values().any(|g| {
            g.slug.as_deref() == Some(clean_h)
                && (g.kind != "community_nip29" || g.is_archived)
        }) {
            return false;
        }
        let policy = self.build_channel_acl_policy(
            &active_comm.community_id,
            active_comm.role,
            own_pk.as_deref(),
            &st,
        );
        if !can_read_event(ev, &[active_comm.role], &policy) {
            return false;
        }
        let protocol_label = if is_official_role_channel_slug(clean_h) {
            "Role Group".to_string()
        } else if st.groups.contains_key(clean_h) || is_valid_member_group_slug(clean_h) {
            "Community Group".to_string()
        } else {
            return false;
        };
        // SEC-T4-R2-03: bound outer map keys to `MAX_FEED_EVENTS_IN_RAM` against hostile relay RAM exhaustion.
        if !st.group_messages.contains_key(clean_h)
            && st.group_messages.len() >= MAX_FEED_EVENTS_IN_RAM
        {
            return false;
        }
        let list = st.group_messages.entry(clean_h.to_string()).or_default();
        if list.iter().any(|m| m.id == ev.id) {
            return false;
        }
        list.push(GroupChatMessageDto {
            id: ev.id.clone(),
            group_id: clean_h.to_string(),
            sender_pubkey: ev.pubkey.clone(),
            content: trimmed.to_string(),
            created_at_unix: ev.created_at,
            protocol: "nip29".to_string(),
            protocol_label,
            event: ev.clone(),
            gift_wraps: Vec::new(),
            image_url,
            image_sha256,
            image_mime,
        });
        while list.len() > MAX_GROUP_MESSAGES_PER_GROUP {
            let mut evicted = list.remove(0);
            evicted.zeroize_fields();
        }
        true
    }

    pub(crate) fn ingest_synced_repost_kind6(
        &self,
        scope: RelayScope,
        ev: &NostrEventEnvelope,
        trace_id: &str,
    ) -> bool {
        if ev.kind != KIND_REPOST || !is_canonical_hex64(&ev.pubkey) {
            return false;
        }
        let Some(target_raw) = ev.first_tag_value("e") else {
            return false;
        };
        let Ok(target_id) = validate_entity_id(target_raw, "repost target e-tag", trace_id) else {
            return false;
        };
        let (active_comm, known_priv) = match self.communities.lock() {
            Ok(g) => (g.active(), g.known_private_origins()),
            Err(_) => return false,
        };
        let priv_refs: Vec<&str> = known_priv.iter().map(String::as_str).collect();
        if validate_repost_scope(scope, scope, ev, &priv_refs, trace_id).is_err() {
            return false;
        }
        let own_pk = self.security.loaded_vault_pubkey(trace_id).ok();
        let Ok(mut st) = self.townsquare_chat.lock() else {
            return false;
        };
        if scope == RelayScope::LocalCommunity {
            let policy = self.build_channel_acl_policy(
                &active_comm.community_id,
                active_comm.role,
                own_pk.as_deref(),
                &st,
            );
            if !can_read_event(ev, &[active_comm.role], &policy) {
                return false;
            }
        }
        // SEC-T4-R2-03: bound outer map keys (`<= MAX_FEED_EVENTS_IN_RAM`) and per-target actor sets (`<= 256`).
        if (!st.repost_actors.contains_key(&target_id)
            && st.repost_actors.len() >= MAX_FEED_EVENTS_IN_RAM)
            || (!st.repost_counts.contains_key(&target_id)
                && st.repost_counts.len() >= MAX_FEED_EVENTS_IN_RAM)
        {
            return false;
        }
        let actors = st.repost_actors.entry(target_id.clone()).or_default();
        if !actors.contains(&ev.pubkey) && actors.len() >= MAX_SYNC_ACTORS_PER_TARGET {
            return false;
        }
        let inserted = actors.insert(ev.pubkey.clone());
        let new_count = actors.len() as u64;
        st.repost_counts.insert(target_id.clone(), new_count);
        if own_pk.as_deref() == Some(ev.pubkey.as_str()) {
            st.reposted_post_ids.insert(target_id.clone());
            st.own_repost_event_ids.insert(target_id, ev.id.clone());
        }
        inserted
    }

    pub(crate) fn ingest_synced_reaction_kind7(
        &self,
        scope: RelayScope,
        ev: &NostrEventEnvelope,
        trace_id: &str,
    ) -> bool {
        if ev.kind != KIND_REACTION || !is_canonical_hex64(&ev.pubkey) {
            return false;
        }
        let trimmed_content = ev.content.trim();
        if trimmed_content == "-"
            || trimmed_content.len() > 32
            || reject_raw_html_or_script(trimmed_content, trace_id).is_err()
            || has_forbidden_body_control_or_bidi(trimmed_content)
        {
            return false;
        }
        let Some(target_raw) = ev.first_tag_value("e") else {
            return false;
        };
        let Ok(target_id) = validate_entity_id(target_raw, "reaction target e-tag", trace_id)
        else {
            return false;
        };
        let (active_comm, known_priv) = match self.communities.lock() {
            Ok(g) => (g.active(), g.known_private_origins()),
            Err(_) => return false,
        };
        let priv_refs: Vec<&str> = known_priv.iter().map(String::as_str).collect();
        if validate_reaction_scope(scope, scope, ev, &priv_refs, trace_id).is_err() {
            return false;
        }
        let own_pk = self.security.loaded_vault_pubkey(trace_id).ok();
        let Ok(mut st) = self.townsquare_chat.lock() else {
            return false;
        };
        if scope == RelayScope::LocalCommunity {
            if active_comm.community_id.is_empty() {
                return false;
            }
            let policy = self.build_channel_acl_policy(
                &active_comm.community_id,
                active_comm.role,
                own_pk.as_deref(),
                &st,
            );
            if !can_read_event(ev, &[active_comm.role], &policy) {
                return false;
            }
        }
        // SEC-T4-R2-03: bound outer map keys (`<= MAX_FEED_EVENTS_IN_RAM`) and per-target actor sets (`<= 256`).
        if (!st.like_actors.contains_key(&target_id)
            && st.like_actors.len() >= MAX_FEED_EVENTS_IN_RAM)
            || (!st.like_counts.contains_key(&target_id)
                && st.like_counts.len() >= MAX_FEED_EVENTS_IN_RAM)
        {
            return false;
        }
        let actors = st.like_actors.entry(target_id.clone()).or_default();
        if !actors.contains(&ev.pubkey) && actors.len() >= MAX_SYNC_ACTORS_PER_TARGET {
            return false;
        }
        let inserted = actors.insert(ev.pubkey.clone());
        let new_count = actors.len() as u64;
        st.like_counts.insert(target_id.clone(), new_count);
        if own_pk.as_deref() == Some(ev.pubkey.as_str()) {
            st.liked_post_ids.insert(target_id.clone());
            st.own_reaction_event_ids.insert(target_id, ev.id.clone());
        }
        inserted
    }

    /// Verifies and aggregates an inbound `NIP-57` `kind: 9735` Zap Receipt (`SEC-FC-05`, `SEC-FC-13`):
    /// - Verifies outer `kind:9735` BIP-340 Schnorr signature AND inner `kind:9734` BIP-340 signature.
    /// - On `LocalCommunity`: pins outer `ev.pubkey` strictly to `active_comm.authoritative_lnurl_nostr_pubkey`
    ///   or the runtime-pinned platform LNURL `nostrPubkey` (failing closed on unpinned publishers!).
    /// - On `PublicInternational`: rejects self-spoofing (`receipt.pubkey == recipient || sender`),
    ///   verifies `validate_public_zap_request_9734`, bidirectional `p`/`e`/`a`/optional `P`, optional
    ///   `preimage`, and network-aware BOLT11 `description_hash` + `amount_msat >= 1_000`.
    /// - Deduplicates payment hashes in a bounded `<= 8_192` FIFO ring/set and aggregates scope-isolated
    ///   `zap_totals_sats_{local,public}` capped at `<= 2_048` event IDs per scope!
    pub(crate) fn ingest_synced_zap_receipt_9735(
        &self,
        scope: RelayScope,
        ev: &NostrEventEnvelope,
        trace_id: &str,
    ) -> bool {
        if ev.kind != KIND_ZAP_RECEIPT || !is_canonical_hex64(&ev.pubkey) {
            return false;
        }
        if verify_nostr_event_signature(ev, trace_id).is_err() {
            return false;
        }

        let network = self.active_bitcoin_network();
        let (verified, inner_req) = match scope {
            RelayScope::LocalCommunity => {
                let active_comm = match self.communities.lock() {
                    Ok(g) => g.active(),
                    Err(_) => return false,
                };
                if active_comm.community_id.is_empty() || active_comm.relay_url.is_empty() {
                    return false;
                }
                let pinned_platform_pk = self.pinned_platform_lnurl_nostr_pubkey();
                let comm_pk = active_comm.authoritative_lnurl_nostr_pubkey.as_deref();
                let matched_pin = if comm_pk.is_some_and(|pk| pk == ev.pubkey) {
                    comm_pk
                } else if pinned_platform_pk.as_deref().is_some_and(|pk| pk == ev.pubkey) {
                    pinned_platform_pk.as_deref()
                } else {
                    None
                };
                let Some(pinned_pk) = matched_pin else {
                    return false;
                };
                let is_external_lnurl = active_comm.address_rail_mode
                    != CommunityLnurlMode::SelfHostedCommunityLnurl;
                let Ok((v, inner, _bolt11)) = verify_local_zap_receipt_envelope_for_network(
                    ev,
                    pinned_pk,
                    &active_comm.relay_url,
                    false,
                    is_external_lnurl,
                    network,
                    trace_id,
                ) else {
                    return false;
                };
                (v, inner)
            }
            RelayScope::PublicInternational => {
                let known_priv = self.known_private_origins_snapshot();
                let priv_refs: Vec<&str> = known_priv.iter().map(String::as_str).collect();
                let Ok((v, inner, _bolt11)) = verify_public_zap_receipt_envelope_for_network(
                    ev,
                    &priv_refs,
                    network,
                    trace_id,
                ) else {
                    return false;
                };
                (v, inner)
            }
        };

        if verify_nostr_event_signature(&inner_req, trace_id).is_err() {
            return false;
        }

        let Ok(mut st) = self.townsquare_chat.lock() else {
            return false;
        };

        let dedup_key = (scope, verified.payment_hash_hex.clone());
        if st.seen_zap_payment_hashes_set.contains(&dedup_key) {
            return false;
        }
        if st.seen_zap_payment_hashes_order.len() >= MAX_SEEN_ZAP_PAYMENT_HASHES {
            if let Some(mut oldest) = st.seen_zap_payment_hashes_order.pop_front() {
                st.seen_zap_payment_hashes_set.remove(&oldest);
                oldest.1.zeroize();
            }
        }
        st.seen_zap_payment_hashes_set.insert(dedup_key.clone());
        st.seen_zap_payment_hashes_order.push_back(dedup_key);

        let sats = verified.amount_msat / 1_000;
        if let Some(target_eid) = verified.target_event_id {
            let totals_map = match scope {
                RelayScope::LocalCommunity => &mut st.zap_totals_sats_local,
                RelayScope::PublicInternational => &mut st.zap_totals_sats_public,
            };
            if totals_map.contains_key(&target_eid) || totals_map.len() < MAX_ZAP_TOTALS_PER_SCOPE {
                let next = totals_map
                    .get(&target_eid)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(sats);
                totals_map.insert(target_eid, next);
            }
        }
        true
    }

    pub(crate) fn ingest_synced_rsvp_kind31925(
        &self,
        ev: &NostrEventEnvelope,
        trace_id: &str,
    ) -> bool {
        if ev.kind != KIND_NIP52_RSVP
            || !is_canonical_hex64(&ev.pubkey)
            || !ev.has_nip70_protected_tag()
        {
            return false;
        }
        let Some(target_raw) = ev.first_tag_value("e") else {
            return false;
        };
        let Ok(event_id) = validate_entity_id(target_raw, "rsvp e-tag", trace_id) else {
            return false;
        };
        let Some(status_raw) = ev.first_tag_value("status") else {
            return false;
        };
        let normalized_status = match status_raw.trim().to_ascii_lowercase().as_str() {
            "accepted" => "accepted",
            "declined" => "declined",
            "tentative" => "tentative",
            _ => return false,
        };
        let active_comm = self
            .communities
            .lock()
            .map(|g| g.active())
            .unwrap_or_else(|_| self.default_communities_state().active());
        if active_comm.community_id.is_empty() {
            return false;
        }
        let own_pk = self.security.loaded_vault_pubkey(trace_id).ok();
        let Ok(mut st) = self.townsquare_chat.lock() else {
            return false;
        };
        let policy = self.build_channel_acl_policy(
            &active_comm.community_id,
            active_comm.role,
            own_pk.as_deref(),
            &st,
        );
        if !can_read_event(ev, &[active_comm.role], &policy) {
            return false;
        }
        // SEC-T4-R2-03: bound outer map keys (`<= MAX_FEED_EVENTS_IN_RAM`) and per-event actor maps (`<= 256`).
        if !st.event_rsvps.contains_key(&event_id)
            && st.event_rsvps.len() >= MAX_FEED_EVENTS_IN_RAM
        {
            return false;
        }
        let per_event = st.event_rsvps.entry(event_id).or_default();
        if !per_event.contains_key(&ev.pubkey) && per_event.len() >= MAX_SYNC_ACTORS_PER_TARGET {
            return false;
        }
        let prev = per_event.insert(ev.pubkey.clone(), normalized_status.to_string());
        prev.as_deref() != Some(normalized_status)
    }

    pub(crate) fn ingest_synced_townsquare_deletion_kind5(
        &self,
        scope: RelayScope,
        ev: &NostrEventEnvelope,
        trace_id: &str,
    ) -> bool {
        if ev.kind != KIND_DELETION || !is_canonical_hex64(&ev.pubkey) {
            return false;
        }
        let targets: Vec<&str> = ev.tag_values("e");
        if targets.is_empty() {
            return false;
        }
        let mut deleted_ids: Vec<String> = Vec::new();
        if let Ok(mut feed) = self.townsquare_feed.lock() {
            let mut idx = 0;
            while idx < feed.len() {
                let same_scope_and_author =
                    feed[idx].0 == scope && feed[idx].1.pubkey == ev.pubkey;
                if same_scope_and_author && targets.contains(&feed[idx].1.id.as_str()) {
                    let (_, mut removed) = feed.remove(idx);
                    deleted_ids.push(removed.id.clone());
                    zeroize_envelope(&mut removed);
                } else {
                    idx += 1;
                }
            }
        }
        let mut removed_any = !deleted_ids.is_empty();
        if let Ok(mut st) = self.townsquare_chat.lock() {
            for post_id in &deleted_ids {
                st.pinned_post_ids.retain(|id| id != post_id);
                st.saved_post_ids.remove(post_id);
                st.reposted_post_ids.remove(post_id);
                st.repost_counts.remove(post_id);
                st.repost_actors.remove(post_id);
                st.own_repost_event_ids.remove(post_id);
                st.liked_post_ids.remove(post_id);
                st.like_counts.remove(post_id);
                st.like_actors.remove(post_id);
                st.own_reaction_event_ids.remove(post_id);
                st.event_rsvps.remove(post_id);
                if let Some(mut child_replies) = st.townsquare_replies.remove(post_id) {
                    for (_, r_ev) in &mut child_replies {
                        zeroize_envelope(r_ev);
                    }
                }
            }
            // M3: If author deleted their own kind:7 reaction or kind:6 repost, reconcile local state!
            let own_pk = self.security.loaded_vault_pubkey(trace_id).ok();
            if own_pk.as_deref() == Some(ev.pubkey.as_str()) {
                let unliked_posts: Vec<String> = st
                    .own_reaction_event_ids
                    .iter()
                    .filter(|(_, react_id)| targets.contains(&react_id.as_str()))
                    .map(|(pid, _)| pid.clone())
                    .collect();
                for pid in unliked_posts {
                    st.own_reaction_event_ids.remove(&pid);
                    st.liked_post_ids.remove(&pid);
                    if let Some(actors) = st.like_actors.get_mut(&pid) {
                        actors.remove(&ev.pubkey);
                    }
                    let next_cnt = st
                        .like_counts
                        .get(&pid)
                        .copied()
                        .unwrap_or(0)
                        .saturating_sub(1);
                    if next_cnt == 0 {
                        st.like_counts.remove(&pid);
                        st.like_actors.remove(&pid);
                    } else {
                        st.like_counts.insert(pid, next_cnt);
                    }
                    removed_any = true;
                }
                let unreposted_posts: Vec<String> = st
                    .own_repost_event_ids
                    .iter()
                    .filter(|(_, rep_id)| targets.contains(&rep_id.as_str()))
                    .map(|(pid, _)| pid.clone())
                    .collect();
                for pid in unreposted_posts {
                    st.own_repost_event_ids.remove(&pid);
                    st.reposted_post_ids.remove(&pid);
                    if let Some(actors) = st.repost_actors.get_mut(&pid) {
                        actors.remove(&ev.pubkey);
                    }
                    let next_cnt = st
                        .repost_counts
                        .get(&pid)
                        .copied()
                        .unwrap_or(0)
                        .saturating_sub(1);
                    if next_cnt == 0 {
                        st.repost_counts.remove(&pid);
                        st.repost_actors.remove(&pid);
                    } else {
                        st.repost_counts.insert(pid, next_cnt);
                    }
                    removed_any = true;
                }
            }
            for list in st.townsquare_replies.values_mut() {
                let mut i = 0;
                while i < list.len() {
                    if list[i].0 == scope
                        && list[i].1.pubkey == ev.pubkey
                        && targets.contains(&list[i].1.id.as_str())
                    {
                        let (_, mut removed) = list.remove(i);
                        zeroize_envelope(&mut removed);
                        removed_any = true;
                    } else {
                        i += 1;
                    }
                }
            }
        }
        if removed_any {
            let _ = self.persist_townsquare_chat_state_if_configured(trace_id);
        }
        removed_any
    }

    pub(crate) fn ingest_synced_reply_kind1(
        &self,
        scope: RelayScope,
        ev: &NostrEventEnvelope,
        trace_id: &str,
    ) -> bool {
        if ev.kind != 1 || !is_canonical_hex64(&ev.pubkey) {
            return false;
        }
        let Some(root_raw) = extract_nip10_reply_root_id(ev) else {
            return false;
        };
        let Ok(root_id) = validate_entity_id(&root_raw, "nip10 reply e-tag", trace_id) else {
            return false;
        };
        let trimmed = ev.content.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_TOWNSQUARE_POST_BYTES
            || reject_raw_html_or_script(trimmed, trace_id).is_err()
            || has_forbidden_body_control_or_bidi(trimmed)
            || contains_gps_pattern(&trimmed.to_ascii_lowercase())
        {
            return false;
        }
        let active_comm = self
            .communities
            .lock()
            .map(|g| g.active())
            .unwrap_or_else(|_| self.default_communities_state().active());
        let own_pk = self.security.loaded_vault_pubkey(trace_id).ok();
        let Ok(mut st) = self.townsquare_chat.lock() else {
            return false;
        };
        if scope == RelayScope::LocalCommunity {
            let policy = self.build_channel_acl_policy(
                &active_comm.community_id,
                active_comm.role,
                own_pk.as_deref(),
                &st,
            );
            if !can_read_event(ev, &[active_comm.role], &policy) {
                return false;
            }
        }
        // SEC-T4-R2-03: bound outer map keys (`<= MAX_FEED_EVENTS_IN_RAM`); inner list already bounded to `MAX_REPLIES_PER_POST`.
        if !st.townsquare_replies.contains_key(&root_id)
            && st.townsquare_replies.len() >= MAX_FEED_EVENTS_IN_RAM
        {
            return false;
        }
        let list = st.townsquare_replies.entry(root_id).or_default();
        if list.iter().any(|(_, existing)| existing.id == ev.id) {
            return false;
        }
        list.push((scope, ev.clone()));
        while list.len() > MAX_REPLIES_PER_POST {
            let (_, mut evicted) = list.remove(0);
            zeroize_envelope(&mut evicted);
        }
        true
    }

    /// Ingests an authenticated, unwrapped `NIP-17` `kind:14` rumor carrying an `h` group tag into
    /// a `private_e2ee` group (`CRIT-02`):
    /// - Creates the group locally from `h`, `subject`, and `p` tags if absent (strictly `3..=25` unique participants).
    /// - Respects `muted_pubkeys` and rejects collisions with official role channels or `community_nip29` groups.
    /// - Deduplicates by `gift_wrap.id` AND `(rumor.pubkey, rumor.created_at, trimmed_content)`.
    pub(crate) fn ingest_unwrapped_e2ee_group_rumor_14(
        &self,
        gift_wrap: &NostrEventEnvelope,
        rumor: &NostrEventEnvelope,
        self_pk: &str,
        raw_h: &str,
        trace_id: &str,
    ) -> Result<bool, DomainError> {
        let Ok(group_id) =
            validate_entity_id(raw_h.trim().trim_start_matches('#'), "e2ee group h-tag", trace_id)
        else {
            return Ok(false);
        };
        if is_official_role_channel_slug(&group_id) || !is_canonical_hex64(&rumor.pubkey) {
            return Ok(false);
        }
        let trimmed = rumor.content.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_PRIVATE_DM_BYTES
            || reject_raw_html_or_script(trimmed, trace_id).is_err()
            || has_forbidden_body_control_or_bidi(trimmed)
            || contains_gps_pattern(&trimmed.to_ascii_lowercase())
        {
            return Ok(false);
        }
        let active_comm = self
            .communities
            .lock()
            .map(|g| g.active())
            .unwrap_or_else(|_| self.default_communities_state().active());
        if active_comm.community_id.is_empty() || active_comm.role == CommunityRole::Tourist {
            return Ok(false);
        }

        let mut participants_set = BTreeSet::new();
        for p in rumor.tag_values("p") {
            let clean = p.trim();
            if !is_canonical_hex64(clean) {
                return Ok(false);
            }
            participants_set.insert(clean.to_string());
        }
        participants_set.insert(rumor.pubkey.clone());
        participants_set.insert(self_pk.to_string());
        if participants_set.len() < 2 || participants_set.len() > NIP17_MAX_GROUP_PARTICIPANTS {
            return Ok(false);
        }
        let participants: Vec<String> = participants_set.into_iter().collect();

        let subject_name = match rumor
            .first_tag_value("subject")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw_subj) => match validate_clean_text_field(
                raw_subj,
                1,
                MAX_GROUP_NAME_CHARS,
                "group subject",
                trace_id,
            ) {
                Ok(clean) => clean,
                Err(_) => return Ok(false),
            },
            None => "Private Group".to_string(),
        };

        let (ingested, group_created) = {
            let mut st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            if st.muted_pubkeys.contains(&rumor.pubkey) {
                return Ok(false);
            }
            let mut created_now = false;
            if let Some(existing) = st.groups.get(&group_id) {
                if existing.kind != "private_e2ee"
                    || existing.is_archived
                    || !existing.member_pubkeys.iter().any(|m| m == &rumor.pubkey)
                    || !existing.member_pubkeys.iter().any(|m| m == self_pk)
                {
                    return Ok(false);
                }
            } else {
                // Creating a new Private E2EE group from inbound rumor strictly requires 3..=25 unique participants!
                if participants.len() < 3 || st.groups.len() >= MAX_CHAT_GROUPS_IN_RAM {
                    return Ok(false);
                }
                st.groups.insert(
                    group_id.clone(),
                    StoredChatGroup {
                        group_id: group_id.clone(),
                        slug: None,
                        name: subject_name,
                        kind: "private_e2ee".to_string(),
                        visibility: "invite_only".to_string(),
                        description: None,
                        creator_pubkey: rumor.pubkey.clone(),
                        member_pubkeys: participants,
                        is_archived: false,
                        archive_reason: None,
                        created_at_unix: rumor.created_at,
                    },
                );
                created_now = true;
            }

            if !st.group_messages.contains_key(&group_id)
                && st.group_messages.len() >= MAX_FEED_EVENTS_IN_RAM
            {
                return Ok(false);
            }
            let list = st.group_messages.entry(group_id.clone()).or_default();
            let duplicate = list.iter().any(|m| {
                m.id == gift_wrap.id
                    || m.gift_wraps.iter().any(|w| w.id == gift_wrap.id)
                    || (m.sender_pubkey == rumor.pubkey
                        && m.created_at_unix == rumor.created_at
                        && m.content == trimmed)
            });
            if duplicate {
                return Ok(false);
            }
            list.push(GroupChatMessageDto {
                id: gift_wrap.id.clone(),
                group_id: group_id.clone(),
                sender_pubkey: rumor.pubkey.clone(),
                content: trimmed.to_string(),
                created_at_unix: rumor.created_at,
                protocol: "nip17".to_string(),
                protocol_label: "Private Group · E2EE".to_string(),
                event: gift_wrap.clone(),
                gift_wraps: vec![gift_wrap.clone()],
                image_url: None,
                image_sha256: None,
                image_mime: None,
            });
            while list.len() > MAX_GROUP_MESSAGES_PER_GROUP {
                let mut evicted = list.remove(0);
                evicted.zeroize_fields();
            }
            (true, created_now)
        };
        if group_created {
            self.persist_townsquare_chat_state_if_configured(trace_id)?;
        }
        Ok(ingested)
    }

    /// Returns `true` iff `pubkey` is an authoritative Steward / Relay key for `active_comm` (`C6`):
    /// strictly `active_comm.relay_pubkey`, `active_comm.authoritative_lnurl_nostr_pubkey`, or
    /// `(own_pk == Some(pubkey) && active_comm.role.is_steward())`.
    fn is_authoritative_moderation_pubkey(
        pubkey: &str,
        active_comm: &crate::queries::CommunityStateDto,
        own_pk: Option<&str>,
    ) -> bool {
        if !is_canonical_hex64(pubkey) {
            return false;
        }
        active_comm.relay_pubkey.as_deref() == Some(pubkey)
            || active_comm.authoritative_lnurl_nostr_pubkey.as_deref() == Some(pubkey)
            || (own_pk == Some(pubkey) && active_comm.role.is_steward())
    }

    /// Ingests a `LocalCommunity` `kind:30078` event with `d = "kijiji/group/<slug>/<owner_hex64>"`
    /// (or legacy steward-only `"kijiji/group/<slug>"`) (`C6`, `SEC-SB-02`).
    /// Enforces cryptographic creator binding on BOTH create and update:
    /// - Bound `<slug>/<owner_hex64>`: requires `ev.pubkey == owner_hex64 || is_auth_steward`
    ///   and binds `creator_pubkey = owner_hex64` (never overwritten by steward `ev.pubkey`).
    /// - Legacy unbound `<slug>`: accepted ONLY when `is_auth_steward` (blocks Neighbor/Tourist hijack).
    pub(crate) fn ingest_synced_nip29_group_metadata_30078(
        &self,
        ev: &NostrEventEnvelope,
        trace_id: &str,
    ) -> bool {
        if ev.kind != KIND_APP_SPECIFIC_DATA
            || !ev.has_nip70_protected_tag()
            || !is_canonical_hex64(&ev.pubkey)
        {
            return false;
        }
        let Some(d_tag) = ev.first_tag_value("d") else {
            return false;
        };
        let Some(remainder) = d_tag.strip_prefix(GROUP_METADATA_D_TAG_PREFIX) else {
            return false;
        };
        let active_comm = match self.communities.lock() {
            Ok(g) => g.active(),
            Err(_) => return false,
        };
        if active_comm.community_id.is_empty() {
            return false;
        }
        let own_pk = self.security.loaded_vault_pubkey(trace_id).ok();
        let is_auth_steward =
            Self::is_authoritative_moderation_pubkey(&ev.pubkey, &active_comm, own_pk.as_deref());

        let (slug, bound_owner_pk): (&str, Option<&str>) =
            if let Some((slug_part, owner_part)) = remainder.split_once('/') {
                if owner_part.contains('/')
                    || slug_part.starts_with('#')
                    || !is_valid_member_group_slug(slug_part)
                    || !is_canonical_hex64(owner_part)
                {
                    return false;
                }
                // SEC-SB-02 CRITICAL AUTH CHECK on BOTH create and update!
                if ev.pubkey != owner_part && !is_auth_steward {
                    return false;
                }
                // SEC-SB-02A: Non-steward events MUST carry the 80-bit cryptographic creator-bound
                // slug suffix (`-<20hex>`), preventing both backdated/newest-first cross-owner
                // slug hijacks and squatting of Steward vanity slugs!
                if !is_auth_steward {
                    let expected_suffix = format!("-{}", creator_slug_tag(owner_part));
                    if !slug_part.ends_with(&expected_suffix) {
                        return false;
                    }
                }
                (slug_part, Some(owner_part))
            } else {
                if remainder.starts_with('#')
                    || !is_valid_member_group_slug(remainder)
                    || !is_auth_steward
                {
                    return false;
                }
                (remainder, None)
            };

        #[derive(Deserialize)]
        struct GroupMetaWire {
            #[serde(default)]
            slug: Option<String>,
            name: String,
            #[serde(default)]
            description: Option<String>,
            #[serde(default)]
            access_mode: Option<String>,
            #[serde(default)]
            archived: bool,
            #[serde(default)]
            archive_reason: Option<String>,
            #[serde(default)]
            creator_pubkey: Option<String>,
        }

        let Ok(wire) = serde_json::from_str::<GroupMetaWire>(&ev.content) else {
            return false;
        };
        if let Some(ref wire_slug) = wire.slug {
            let trimmed_wire_slug = wire_slug.trim();
            if trimmed_wire_slug.starts_with('#') || trimmed_wire_slug != slug {
                return false;
            }
        }
        let Ok(clean_name) =
            validate_clean_text_field(&wire.name, 1, MAX_GROUP_NAME_CHARS, "group name", trace_id)
        else {
            return false;
        };
        let clean_desc = match wire.description.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw_d) => match validate_clean_text_field(
                raw_d,
                1,
                MAX_GROUP_DESCRIPTION_CHARS,
                "group description",
                trace_id,
            ) {
                Ok(d) => Some(d),
                Err(_) => return false,
            },
            None => None,
        };
        let clean_archive_reason = match wire
            .archive_reason
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw_r) => match validate_clean_text_field(
                raw_r,
                1,
                MAX_MODERATION_REASON_CHARS,
                "archive reason",
                trace_id,
            ) {
                Ok(r) => Some(r),
                Err(_) => return false,
            },
            None => None,
        };
        let visibility = match wire
            .access_mode
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("open_community")
            .to_ascii_lowercase()
            .as_str()
        {
            "open_community" => "open_community",
            "invite_only" => "invite_only",
            _ => return false,
        };

        let updated = {
            let Ok(mut st) = self.townsquare_chat.lock() else {
                return false;
            };
            // Deterministic replaceable-event tiebreak `(created_at DESC, id ASC)`
            if let Some((prev_ts, prev_id)) = st.group_meta_timestamps.get(slug) {
                let is_newer = ev.created_at > *prev_ts
                    || (ev.created_at == *prev_ts && ev.id < *prev_id);
                if !is_newer {
                    return false;
                }
            }
            if let Some(existing) = st.groups.get_mut(slug) {
                if existing.kind != "community_nip29" {
                    return false;
                }
                // SEC-SB-02B: Monotonic archival — once archived, a non-steward creator can NEVER
                // un-archive or modify the group!
                if existing.is_archived && !is_auth_steward {
                    return false;
                }
                let owner_matches =
                    bound_owner_pk.is_none_or(|o| o == existing.creator_pubkey.as_str());
                let is_creator = existing.creator_pubkey == ev.pubkey && owner_matches;
                if !(is_creator || is_auth_steward) {
                    return false;
                }
                // SEC-SB-02A: Authoritative Steward corrective update repairs `creator_pubkey`
                // and ensures the bound owner is present in `member_pubkeys`.
                if is_auth_steward {
                    if let Some(owner_hex64) = bound_owner_pk {
                        existing.creator_pubkey = owner_hex64.to_string();
                        if !existing.member_pubkeys.iter().any(|m| m == owner_hex64) {
                            existing.member_pubkeys.push(owner_hex64.to_string());
                            existing.member_pubkeys.sort();
                            existing.member_pubkeys.dedup();
                        }
                    }
                }
                existing.name = clean_name;
                existing.description = clean_desc;
                existing.visibility = visibility.to_string();
                if wire.archived {
                    existing.is_archived = true;
                    existing.archive_reason = clean_archive_reason;
                } else {
                    existing.is_archived = false;
                    existing.archive_reason = None;
                }
            } else {
                if st.groups.len() >= MAX_CHAT_GROUPS_IN_RAM {
                    return false;
                }
                let creator_pk = if let Some(owner_hex64) = bound_owner_pk {
                    owner_hex64.to_string()
                } else {
                    wire.creator_pubkey
                        .as_deref()
                        .map(str::trim)
                        .filter(|pk| is_canonical_hex64(pk))
                        .map(ToString::to_string)
                        .unwrap_or_else(|| ev.pubkey.clone())
                };
                st.groups.insert(
                    slug.to_string(),
                    StoredChatGroup {
                        group_id: slug.to_string(),
                        slug: Some(slug.to_string()),
                        name: clean_name,
                        kind: "community_nip29".to_string(),
                        visibility: visibility.to_string(),
                        description: clean_desc,
                        creator_pubkey: creator_pk.clone(),
                        member_pubkeys: vec![creator_pk],
                        is_archived: wire.archived,
                        archive_reason: if wire.archived {
                            clean_archive_reason
                        } else {
                            None
                        },
                        created_at_unix: ev.created_at,
                    },
                );
            }
            st.group_meta_timestamps
                .insert(slug.to_string(), (ev.created_at, ev.id.clone()));
            true
        };
        if updated {
            let _ = self.persist_townsquare_chat_state_if_configured(trace_id);
        }
        updated
    }

    /// Ingests a `LocalCommunity` `kind:30078` event with `d = "kijiji/townsquare-moderation"` (`C6`).
    /// STRICT AUTHORIZATION GUARD: ONLY accepts events authored by `active_comm.relay_pubkey`,
    /// `active_comm.authoritative_lnurl_nostr_pubkey`, OR `(self_pk && active_comm.role.is_steward())`;
    /// rejects/ignores all other authors silently!
    pub(crate) fn ingest_synced_townsquare_moderation_30078(
        &self,
        ev: &NostrEventEnvelope,
        trace_id: &str,
    ) -> bool {
        if ev.kind != KIND_APP_SPECIFIC_DATA
            || !ev.has_nip70_protected_tag()
            || !is_canonical_hex64(&ev.pubkey)
            || ev.first_tag_value("d") != Some(TOWNSQUARE_MODERATION_D_TAG)
        {
            return false;
        }
        let active_comm = match self.communities.lock() {
            Ok(g) => g.active(),
            Err(_) => return false,
        };
        if active_comm.community_id.is_empty() {
            return false;
        }
        let own_pk = self.security.loaded_vault_pubkey(trace_id).ok();
        if !Self::is_authoritative_moderation_pubkey(&ev.pubkey, &active_comm, own_pk.as_deref()) {
            return false;
        }

        #[derive(Deserialize)]
        struct ModerationStateWire {
            #[serde(default)]
            pinned_post_ids: Vec<String>,
            #[serde(default)]
            hidden_post_ids: Vec<String>,
        }

        let Ok(wire) = serde_json::from_str::<ModerationStateWire>(&ev.content) else {
            return false;
        };

        let mut clean_hidden = Vec::new();
        for raw_h in wire.hidden_post_ids.into_iter().take(MAX_FEED_EVENTS_IN_RAM) {
            if let Ok(id) = validate_entity_id(&raw_h, "hidden post_id", trace_id) {
                if !clean_hidden.contains(&id) {
                    clean_hidden.push(id);
                }
            }
        }
        let mut clean_pinned = Vec::new();
        for raw_p in wire.pinned_post_ids {
            if clean_pinned.len() >= MAX_PINNED_TOWNSQUARE_POSTS {
                break;
            }
            if let Ok(id) = validate_entity_id(&raw_p, "pinned post_id", trace_id) {
                if !clean_hidden.contains(&id) && !clean_pinned.contains(&id) {
                    clean_pinned.push(id);
                }
            }
        }

        let applied = {
            let Ok(mut st) = self.townsquare_chat.lock() else {
                return false;
            };
            let (prev_ts, ref prev_id) = st.moderation_state_timestamp;
            let is_newer = ev.created_at > prev_ts
                || (ev.created_at == prev_ts && (prev_id.is_empty() || ev.id < *prev_id));
            if !is_newer {
                return false;
            }
            for hid in clean_hidden {
                if st.hidden_post_ids.len() >= MAX_FEED_EVENTS_IN_RAM
                    && !st.hidden_post_ids.contains(&hid)
                {
                    break;
                }
                st.hidden_post_ids.insert(hid);
            }
            st.pinned_post_ids = clean_pinned
                .into_iter()
                .filter(|id| !st.hidden_post_ids.contains(id))
                .take(MAX_PINNED_TOWNSQUARE_POSTS)
                .collect();
            st.moderation_state_timestamp = (ev.created_at, ev.id.clone());
            true
        };
        if applied {
            let _ = self.persist_townsquare_chat_state_if_configured(trace_id);
        }
        applied
    }

    // =========================================================================
    // RuntimeCommand Handlers (ADR-0006 §10)
    // =========================================================================

    pub(crate) fn publish_townsquare_post_inner(
        &self,
        params: PublishTownsquarePostParams<'_>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let trimmed_content = params.content.trim();
        if trimmed_content.is_empty() || trimmed_content.len() > MAX_TOWNSQUARE_POST_BYTES {
            return Err(
                DomainError::new(ErrorCode::WalletInvoiceMalformed, "app-runtime", trace_id)
                    .with_detail("Townsquare post content must be 1..=4096 bytes"),
            );
        }
        // SEC-T4-07: Enforce raw-HTML/script & BiDi/control hygiene on primary post body
        reject_raw_html_or_script(trimmed_content, trace_id)?;
        if has_forbidden_body_control_or_bidi(trimmed_content) {
            return Err(
                DomainError::new(ErrorCode::WalletInvoiceMalformed, "app-runtime", trace_id)
                    .with_detail("Townsquare post content contains forbidden control or BiDi characters"),
            );
        }
        if contains_gps_pattern(&trimmed_content.to_ascii_lowercase()) {
            return Err(
                DomainError::new(ErrorCode::ZeroGpsViolation, "app-runtime", trace_id)
                    .with_detail("Townsquare post content violates Zero-GPS policy"),
            );
        }

        if params.image_refs.len() > MAX_TOWNSQUARE_IMAGES {
            return Err(
                DomainError::new(ErrorCode::BlossomQuotaExceeded, "app-runtime", trace_id)
                    .with_detail("Townsquare posts support at most 4 images"),
            );
        }

        let (active_comm, known_private_origins) = {
            let c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (c_guard.active(), c_guard.known_private_origins())
        };
        let priv_refs: Vec<&str> = known_private_origins.iter().map(String::as_str).collect();
        let now = self.security.now_unix();
        let effective_slot = params.author_slot.unwrap_or(ProfileSlot::Personal);
        let raw_channel_clean = params.channel_h.trim().trim_start_matches('#');

        // Build ACL policy snapshot early so reply/post checks enforce authoritative policy
        let caller_pk_for_policy = self.security.loaded_vault_pubkey(trace_id).ok();
        let policy = {
            let st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            self.build_channel_acl_policy(
                &active_comm.community_id,
                active_comm.role,
                caller_pk_for_policy.as_deref(),
                &st,
            )
        };

        // Determine canonical post_kind
        let post_kind = match params.post_kind.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => match raw.to_ascii_lowercase().as_str() {
                "note" => "note",
                "discount" => "discount",
                "event" => "event",
                "announcement" => "announcement",
                _ => {
                    return Err(DomainError::new(
                        ErrorCode::MarketplaceListingTypeInvalid,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("post_kind must be one of note, discount, event, announcement"));
                }
            },
            None => {
                if params.discount_percent.is_some()
                    || params.linked_listing_id.is_some()
                    || params.discount_expires_at_unix.is_some()
                    || raw_channel_clean == "discounts"
                {
                    "discount"
                } else if params.event_title.is_some()
                    || params.event_start_unix.is_some()
                    || params.event_location_label.is_some()
                {
                    "event"
                } else if params.pin_announcement || raw_channel_clean == "announcements" {
                    "announcement"
                } else {
                    "note"
                }
            }
        };

        // Check Shop slot isolation BEFORE signing (Personal-only on PublicInternational!)
        if effective_slot == ProfileSlot::Shop {
            if params.scope == RelayScope::PublicInternational {
                return Err(DomainError::new(
                    ErrorCode::RelayScopeLeakBlocked,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("Verified Shop slot is strictly forbidden on PublicInternational"));
            }
            if !self.security.has_loaded_shop_vault() {
                return Err(DomainError::new(
                    ErrorCode::KeystoreUnavailable,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("Shop vault must be loaded to post as Verified Shop"));
            }
            if !matches!(
                active_comm.role,
                CommunityRole::VerifiedMerchant
                    | CommunityRole::ShopManager
                    | CommunityRole::Owner
                    | CommunityRole::BoardAdmin
            ) {
                return Err(DomainError::new(
                    ErrorCode::RelayChannelAclDenied,
                    "app-runtime",
                    trace_id,
                )
                .with_detail(
                    "Shop slot posting requires VerifiedMerchant, ShopManager, Owner, or BoardAdmin role",
                ));
            }
        }

        // Validate discount_percent range early (preserves MarketplaceListingTypeInvalid contract)
        if let Some(pct) = params.discount_percent {
            if params.scope == RelayScope::PublicInternational {
                return Err(DomainError::new(
                    ErrorCode::MarketplaceListingTypeInvalid,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("merchant discounts are strictly restricted to LocalCommunity scope"));
            }
            if !(1..=90).contains(&pct) {
                return Err(DomainError::new(
                    ErrorCode::MarketplaceListingTypeInvalid,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("discount_percent must be strictly within 1..=90"));
            }
        }

        // Validate reply_to_post_id against authoritative stored scope & channel ACL (`SEC-T4-04`)
        let validated_reply_target: Option<(String, String, Option<String>)> =
            if let Some(raw_parent) = params
                .reply_to_post_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let parent_id = validate_entity_id(raw_parent, "reply_to_post_id", trace_id)?;
                if active_comm.role == CommunityRole::Tourist {
                    return Err(DomainError::new(
                        ErrorCode::RelayChannelAclDenied,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("tourist role cannot publish replies"));
                }
                let Some((stored_scope, parent_ev)) =
                    self.lookup_post_authoritative_scope_and_event(&parent_id, trace_id)?
                else {
                    return Err(DomainError::new(
                        ErrorCode::RelayScopeLeakBlocked,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail(
                        "cannot reply to unknown post without verified same-scope provenance",
                    ));
                };
                if stored_scope != params.scope {
                    return Err(DomainError::new(
                        ErrorCode::RelayScopeLeakBlocked,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("cross-scope reply blocked fail-closed"));
                }
                if let Some(supplied_pk) = params
                    .reply_to_author_pubkey
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if !is_canonical_hex64(supplied_pk) {
                        return Err(DomainError::new(
                            ErrorCode::WalletInvoiceMalformed,
                            "app-runtime",
                            trace_id,
                        )
                        .with_detail(
                            "reply_to_author_pubkey must be canonical 64-char lowercase hex",
                        ));
                    }
                }
                let mut required_restricted_channel: Option<String> = None;
                if params.scope == RelayScope::LocalCommunity {
                    // Caller MUST hold read access to parent_ev (`SEC-T4-04`)
                    if !can_read_event(&parent_ev, &[active_comm.role], &policy) {
                        return Err(DomainError::new(
                            ErrorCode::RelayChannelAclDenied,
                            "app-runtime",
                            trace_id,
                        )
                        .with_detail("caller lacks read access to target reply parent post"));
                    }
                    // If parent_ev belongs to a restricted channel, block replying onto #general or any other channel!
                    let parent_scopes = extract_event_channel_scopes(&parent_ev);
                    let restricted_scopes: Vec<&str> = parent_scopes
                        .into_iter()
                        .filter(|s| !is_public_townsquare_channel_slug(s))
                        .collect();
                    if !restricted_scopes.is_empty() {
                        if restricted_scopes.len() != 1 {
                            return Err(DomainError::new(
                                ErrorCode::RelayChannelAclDenied,
                                "app-runtime",
                                trace_id,
                            )
                            .with_detail("cannot reply to multi-scope restricted parent post"));
                        }
                        let parent_restricted = restricted_scopes[0];
                        let requested_ch = if raw_channel_clean.is_empty() {
                            "general"
                        } else {
                            raw_channel_clean
                        };
                        if requested_ch != parent_restricted {
                            return Err(DomainError::new(
                                ErrorCode::RelayChannelAclDenied,
                                "app-runtime",
                                trace_id,
                            )
                            .with_detail(
                                "reply to restricted-channel post cannot be routed to a broader or different channel",
                            ));
                        }
                        required_restricted_channel = Some(parent_restricted.to_string());
                    }
                }
                Some((parent_id, parent_ev.pubkey, required_restricted_channel))
            } else {
                None
            };

        // Validate image_refs strictly
        let mut validated_images: Vec<String> = Vec::with_capacity(params.image_refs.len());
        for raw_img in params.image_refs {
            let trimmed = raw_img.trim();
            if trimmed.is_empty()
                || has_forbidden_control_or_bidi(trimmed, false)
                || trimmed.chars().any(char::is_whitespace)
            {
                return Err(DomainError::new(
                    ErrorCode::BlossomOriginInsecure,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("invalid image_ref format"));
            }
            if params.scope == RelayScope::PublicInternational {
                let clean_public_img = validate_public_international_image_url(
                    trimmed,
                    &known_private_origins,
                    &active_comm.blossom_url,
                    trace_id,
                )?;
                validated_images.push(clean_public_img);
                continue;
            }
            if let Some(digest) = trimmed.strip_prefix("blossom://") {
                if trimmed.len() == 74 && is_canonical_hex64(digest) {
                    validated_images.push(trimmed.to_string());
                } else {
                    return Err(DomainError::new(
                        ErrorCode::BlossomOriginInsecure,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail(
                        "blossom:// ref must carry canonical 64-char lowercase hex SHA-256",
                    ));
                }
            } else if let Some(clean_pinned) =
                validate_pinned_community_blossom_url(trimmed, &active_comm.blossom_url, trace_id)
            {
                validated_images.push(clean_pinned);
            } else {
                return Err(DomainError::new(
                    ErrorCode::BlossomOriginInsecure,
                    "app-runtime",
                    trace_id,
                )
                .with_detail(
                    "image_ref must be pinned to the active community Blossom origin or blossom://<sha256>",
                ));
            }
        }

        let mut tags: Vec<Vec<String>>;
        let event_kind: u16;

        match params.scope {
            RelayScope::PublicInternational => {
                if active_comm.role == CommunityRole::Tourist {
                    return Err(DomainError::new(
                        ErrorCode::RelayChannelAclDenied,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("tourist role cannot post to PublicInternational"));
                }
                if post_kind == "discount" {
                    return Err(DomainError::new(
                        ErrorCode::MarketplaceListingTypeInvalid,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail(
                        "merchant discounts are strictly restricted to LocalCommunity scope",
                    ));
                }
                if post_kind != "note" || params.pin_announcement {
                    return Err(DomainError::new(
                        ErrorCode::RelayScopeLeakBlocked,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail(
                        "PublicInternational strictly supports Personal note/reply posts only",
                    ));
                }
                event_kind = 1;
                tags = Vec::new();
            }
            RelayScope::LocalCommunity => {
                if active_comm.relay_url.is_empty() {
                    return Err(DomainError::new(
                        ErrorCode::RelayMembershipDenied,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("join a community before posting to local Townsquare"));
                }
                match post_kind {
                    "event" => {
                        if active_comm.role == CommunityRole::Tourist {
                            return Err(DomainError::new(
                                ErrorCode::RelayChannelAclDenied,
                                "app-runtime",
                                trace_id,
                            )
                            .with_detail("tourist role cannot publish NIP-52 events"));
                        }
                        let raw_title = params.event_title.unwrap_or("");
                        let title = validate_clean_text_field(
                            raw_title,
                            1,
                            MAX_EVENT_TITLE_CHARS,
                            "event_title",
                            trace_id,
                        )?;
                        let start_unix = params.event_start_unix.ok_or_else(|| {
                            DomainError::new(
                                ErrorCode::WalletInvoiceMalformed,
                                "app-runtime",
                                trace_id,
                            )
                            .with_detail("event post requires event_start_unix")
                        })?;
                        if start_unix <= 0 {
                            return Err(DomainError::new(
                                ErrorCode::WalletInvoiceMalformed,
                                "app-runtime",
                                trace_id,
                            )
                            .with_detail("event_start_unix must be positive"));
                        }
                        let location_opt = if let Some(raw_loc) = params
                            .event_location_label
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            validate_event_location_zero_gps(raw_loc, trace_id)?;
                            let clean_loc = validate_clean_text_field(
                                raw_loc,
                                1,
                                MAX_EVENT_LOCATION_CHARS,
                                "event_location_label",
                                trace_id,
                            )?;
                            Some(clean_loc)
                        } else {
                            None
                        };
                        let d_tag = format!(
                            "evt_{}",
                            hex::encode(&self.entropy.random_32_bytes()[..8])
                        );
                        event_kind = KIND_NIP52_TIME_EVENT;
                        tags = vec![
                            vec!["-".to_string()],
                            vec!["h".to_string(), "general".to_string()],
                            vec!["d".to_string(), d_tag],
                            vec!["title".to_string(), title],
                            vec!["start".to_string(), start_unix.to_string()],
                        ];
                        if let Some(loc) = location_opt {
                            tags.push(vec!["location".to_string(), loc]);
                        }
                    }
                    "discount" => {
                        if !matches!(
                            active_comm.role,
                            CommunityRole::VerifiedMerchant
                                | CommunityRole::ShopManager
                                | CommunityRole::Owner
                                | CommunityRole::BoardAdmin
                        ) {
                            return Err(DomainError::new(
                                ErrorCode::RelayChannelAclDenied,
                                "app-runtime",
                                trace_id,
                            )
                            .with_detail(
                                "discount showcase posts require VerifiedMerchant, ShopManager, Owner, or BoardAdmin role",
                            ));
                        }
                        event_kind = 1;
                        tags = vec![
                            vec!["-".to_string()],
                            vec!["h".to_string(), "discounts".to_string()],
                            vec!["t".to_string(), "discount".to_string()],
                        ];
                        if let Some(pct) = params.discount_percent {
                            tags.push(vec!["discount_pct".to_string(), pct.to_string()]);
                        }
                        if let Some(raw_lid) = params
                            .linked_listing_id
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            let lid = validate_entity_id(raw_lid, "linked_listing_id", trace_id)?;
                            tags.push(vec!["listing_id".to_string(), lid]);
                        }
                        if let Some(exp) = params.discount_expires_at_unix {
                            if exp <= now {
                                return Err(DomainError::new(
                                    ErrorCode::MarketplaceDiscountExpired,
                                    "app-runtime",
                                    trace_id,
                                )
                                .with_detail("discount_expires_at_unix must be in the future"));
                            }
                            let max_exp = now
                                .saturating_add(MERCHANT_DISCOUNT_MAX_EXPIRY_SECONDS as i64);
                            if exp > max_exp {
                                return Err(DomainError::new(
                                    ErrorCode::MarketplaceExpiryOutOfBounds,
                                    "app-runtime",
                                    trace_id,
                                )
                                .with_detail("discount_expires_at_unix exceeds 30-day policy cap"));
                            }
                            tags.push(vec!["expiration".to_string(), exp.to_string()]);
                        }
                    }
                    "announcement" => {
                        if !active_comm.role.can_publish_announcements() {
                            return Err(DomainError::new(
                                ErrorCode::RelayChannelAclDenied,
                                "app-runtime",
                                trace_id,
                            )
                            .with_detail(
                                "announcement posts require Owner, BoardAdmin, Moderator, or Educator role",
                            ));
                        }
                        if params.pin_announcement && !active_comm.role.is_steward() {
                            return Err(DomainError::new(
                                ErrorCode::RelayChannelAclDenied,
                                "app-runtime",
                                trace_id,
                            )
                            .with_detail(
                                "pinning announcements requires Steward role (Owner, BoardAdmin, or Moderator)",
                            ));
                        }
                        event_kind = 1;
                        tags = vec![
                            vec!["-".to_string()],
                            vec!["h".to_string(), "announcements".to_string()],
                            vec!["t".to_string(), "announcement".to_string()],
                        ];
                    }
                    _ => {
                        let clean_channel = if let Some((_, _, Some(ref restricted))) =
                            validated_reply_target
                        {
                            restricted.as_str()
                        } else if raw_channel_clean.is_empty() {
                            "general"
                        } else {
                            raw_channel_clean
                        };
                        if clean_channel.len() > MAX_CHANNEL_H_LEN
                            || !clean_channel.bytes().all(|b| {
                                b.is_ascii_lowercase()
                                    || b.is_ascii_digit()
                                    || matches!(b, b'-' | b'_')
                            })
                        {
                            return Err(DomainError::new(
                                ErrorCode::RelayChannelAclDenied,
                                "app-runtime",
                                trace_id,
                            )
                            .with_detail("invalid LocalCommunity channel_h identifier"));
                        }
                        check_channel_write(clean_channel, &[active_comm.role], &policy, trace_id)?;
                        event_kind = 1;
                        tags = vec![
                            vec!["-".to_string()],
                            vec!["h".to_string(), clean_channel.to_string()],
                        ];
                    }
                }
            }
        }

        for img in validated_images {
            if params.scope == RelayScope::PublicInternational {
                tags.push(vec!["imeta".to_string(), format!("url {img}")]);
            } else {
                tags.push(vec!["image".to_string(), img]);
            }
        }
        if let Some((ref parent_id, ref parent_pk, _)) = validated_reply_target {
            tags.push(vec![
                "e".to_string(),
                parent_id.clone(),
                String::new(),
                "reply".to_string(),
            ]);
            tags.push(vec!["p".to_string(), parent_pk.clone()]);
        }

        // Enforce complete protocol ACL before signing for LocalCommunity
        if params.scope == RelayScope::LocalCommunity {
            let signing_pk = self
                .security
                .loaded_slot_vault_pubkey(effective_slot, trace_id)?;
            let candidate = NostrEventEnvelope {
                id: String::new(),
                pubkey: signing_pk,
                created_at: now,
                kind: event_kind,
                tags: tags.clone(),
                content: trimmed_content.to_string(),
                sig: String::new(),
            };
            check_community_event_write(&candidate, &[active_comm.role], &policy, trace_id)?;
        }

        let effective_origin = params.origin_scope.unwrap_or(params.scope);
        let envelope = self.security.sign_and_validate_egress_event_for_slot(
            effective_slot,
            effective_origin,
            params.scope,
            &priv_refs,
            event_kind,
            tags,
            trimmed_content.to_string(),
            self.entropy.as_ref(),
            trace_id,
        )?;

        match params.scope {
            RelayScope::LocalCommunity => {
                let _ = self.enqueue_signed_event_to_outbox(
                    RelayScope::LocalCommunity,
                    &active_comm.relay_url,
                    envelope.clone(),
                    trace_id,
                )?;
                self.record_and_persist_local_event_cache(&envelope, trace_id)?;
            }
            RelayScope::PublicInternational => {
                let _ = self.enqueue_public_international_fanout(&envelope, trace_id)?;
            }
        }

        if let Some((parent_id, _, _)) = validated_reply_target {
            let mut st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let list = st.townsquare_replies.entry(parent_id).or_default();
            if !list.iter().any(|(_, ev)| ev.id == envelope.id) {
                list.push((params.scope, envelope.clone()));
                while list.len() > MAX_REPLIES_PER_POST {
                    let (_, mut evicted) = list.remove(0);
                    zeroize_envelope(&mut evicted);
                }
            }
        } else {
            let _ = self.push_feed_event_bounded(params.scope, envelope.clone(), trace_id)?;
            if params.scope == RelayScope::LocalCommunity
                && post_kind == "announcement"
                && params.pin_announcement
            {
                {
                    let mut st = self.townsquare_chat.lock().map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                    })?;
                    push_pinned_bounded(&mut st.pinned_post_ids, &envelope.id);
                }
                self.persist_townsquare_chat_state_if_configured(trace_id)?;
            }
        }

        serde_json::to_string(&envelope).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode NostrEventEnvelope JSON")
        })
    }

    pub(crate) fn repost_townsquare_post_inner(
        &self,
        scope: RelayScope,
        post_id_raw: &str,
        origin_scope: Option<RelayScope>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let post_id = validate_entity_id(post_id_raw, "post_id", trace_id)?;
        let caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let (active_comm, known_private_origins) = {
            let c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (c_guard.active(), c_guard.known_private_origins())
        };
        let priv_refs: Vec<&str> = known_private_origins.iter().map(String::as_str).collect();

        if active_comm.role == CommunityRole::Tourist {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("tourist role cannot repost posts"));
        }
        if let Some(supplied_origin) = origin_scope {
            if supplied_origin != scope {
                return Err(DomainError::new(
                    ErrorCode::RelayScopeLeakBlocked,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("cross-scope repost is strictly blocked fail-closed"));
            }
        }

        let Some((authoritative_scope, orig_ev)) =
            self.lookup_post_authoritative_scope_and_event(&post_id, trace_id)?
        else {
            return Err(DomainError::new(
                ErrorCode::RelayScopeLeakBlocked,
                "app-runtime",
                trace_id,
            )
            .with_detail("cannot repost unknown post without verified same-scope provenance"));
        };
        if authoritative_scope != scope {
            return Err(DomainError::new(
                ErrorCode::RelayScopeLeakBlocked,
                "app-runtime",
                trace_id,
            )
            .with_detail("cross-scope repost blocked against authoritative post scope"));
        }

        // SEC-T4-04: Enforce read ACL AND forbid reposting restricted-channel posts!
        let policy = {
            let st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            self.build_channel_acl_policy(
                &active_comm.community_id,
                active_comm.role,
                Some(&caller_pk),
                &st,
            )
        };
        if scope == RelayScope::LocalCommunity {
            if active_comm.relay_url.is_empty() {
                return Err(DomainError::new(
                    ErrorCode::RelayMembershipDenied,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("join a community before reposting locally"));
            }
            if !can_read_event(&orig_ev, &[active_comm.role], &policy) {
                return Err(DomainError::new(
                    ErrorCode::RelayChannelAclDenied,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("caller lacks read access to target repost event"));
            }
            let orig_scopes = extract_event_channel_scopes(&orig_ev);
            if orig_scopes
                .iter()
                .any(|s| !is_public_townsquare_channel_slug(s))
            {
                return Err(DomainError::new(
                    ErrorCode::RelayChannelAclDenied,
                    "app-runtime",
                    trace_id,
                )
                .with_detail(
                    "reposting restricted channel events (board-private/merchants/program-mothers/classroom/group) is forbidden",
                ));
            }
        }

        // M3: Toggle off cleanly on repeat tap, emit signed NIP-09 kind:5 deletion for the prior
        // kind:6 repost event ID, and persist updated state in encrypted SQLite!
        // CR-SB-08 + CR-SB-03: Peek toggle-off state first, sign & enqueue `kind:5` BEFORE mutating
        // RAM sets (so an outbox cap failure never corrupts RAM tracking), and prune/persist deletion!
        let toggle_off_preview: Option<Option<String>> = {
            let st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            if st.reposted_post_ids.contains(&post_id) {
                Some(st.own_repost_event_ids.get(&post_id).cloned())
            } else {
                None
            }
        };
        if let Some(prior_ev_id) = toggle_off_preview {
            let mut deletion_event_opt: Option<NostrEventEnvelope> = None;
            if let Some(ref ev_id) = prior_ev_id {
                let del_tags = match scope {
                    RelayScope::LocalCommunity => vec![
                        vec!["-".to_string()],
                        vec!["e".to_string(), ev_id.clone()],
                        vec!["k".to_string(), KIND_REPOST.to_string()],
                    ],
                    RelayScope::PublicInternational => vec![
                        vec!["e".to_string(), ev_id.clone()],
                        vec!["k".to_string(), KIND_REPOST.to_string()],
                    ],
                };
                let del_ev = self.security.sign_and_validate_egress_event_for_slot(
                    ProfileSlot::Personal,
                    authoritative_scope,
                    scope,
                    &priv_refs,
                    KIND_DELETION,
                    del_tags,
                    "unrepost".to_string(),
                    self.entropy.as_ref(),
                    trace_id,
                )?;
                match scope {
                    RelayScope::LocalCommunity => {
                        if !active_comm.relay_url.is_empty() {
                            let _ = self.enqueue_signed_event_to_outbox(
                                RelayScope::LocalCommunity,
                                &active_comm.relay_url,
                                del_ev.clone(),
                                trace_id,
                            )?;
                        }
                    }
                    RelayScope::PublicInternational => {
                        let _ = self.enqueue_public_international_fanout(&del_ev, trace_id)?;
                    }
                }
                deletion_event_opt = Some(del_ev);
            }
            let next_count = {
                let mut st = self.townsquare_chat.lock().map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                })?;
                st.reposted_post_ids.remove(&post_id);
                st.own_repost_event_ids.remove(&post_id);
                if let Some(actors) = st.repost_actors.get_mut(&post_id) {
                    actors.remove(&caller_pk);
                }
                let next_count = {
                    let entry = st.repost_counts.entry(post_id.clone()).or_insert(0);
                    *entry = entry.saturating_sub(1);
                    *entry
                };
                if next_count == 0 {
                    st.repost_counts.remove(&post_id);
                    st.repost_actors.remove(&post_id);
                }
                next_count
            };
            if scope == RelayScope::LocalCommunity {
                if let (Some(ref del_ev), Some(ref ev_id)) = (&deletion_event_opt, &prior_ev_id) {
                    self.record_local_deletion_and_prune_cache(
                        del_ev,
                        &[ev_id.as_str()],
                        &[],
                        trace_id,
                    )?;
                }
            }
            self.persist_townsquare_chat_state_if_configured(trace_id)?;
            return serde_json::to_string(&serde_json::json!({
                "post_id": post_id,
                "scope": scope,
                "reposts_count": next_count,
                "count": next_count,
                "reposted": false,
                "active": false,
                "repost_event": serde_json::Value::Null,
                "deletion_event": deletion_event_opt,
            }))
            .map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            });
        }

        let tags = match scope {
            RelayScope::LocalCommunity => vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "general".to_string()],
                vec!["e".to_string(), post_id.clone()],
                vec!["p".to_string(), orig_ev.pubkey.clone()],
            ],
            RelayScope::PublicInternational => vec![
                vec!["e".to_string(), post_id.clone()],
                vec!["p".to_string(), orig_ev.pubkey.clone()],
            ],
        };

        let now = self.security.now_unix();
        let candidate = NostrEventEnvelope {
            id: String::new(),
            pubkey: caller_pk.clone(),
            created_at: now,
            kind: KIND_REPOST,
            tags: tags.clone(),
            content: String::new(),
            sig: String::new(),
        };
        if scope == RelayScope::LocalCommunity {
            check_community_event_write(&candidate, &[active_comm.role], &policy, trace_id)?;
        }
        validate_repost_scope(authoritative_scope, scope, &candidate, &priv_refs, trace_id)?;

        let repost_event = self.security.sign_and_validate_egress_event_for_slot(
            ProfileSlot::Personal,
            authoritative_scope,
            scope,
            &priv_refs,
            KIND_REPOST,
            tags,
            String::new(),
            self.entropy.as_ref(),
            trace_id,
        )?;

        match scope {
            RelayScope::LocalCommunity => {
                let _ = self.enqueue_signed_event_to_outbox(
                    RelayScope::LocalCommunity,
                    &active_comm.relay_url,
                    repost_event.clone(),
                    trace_id,
                )?;
            }
            RelayScope::PublicInternational => {
                let _ = self.enqueue_public_international_fanout(&repost_event, trace_id)?;
            }
        }

        let reposts_count = {
            let mut st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            st.reposted_post_ids.insert(post_id.clone());
            st.own_repost_event_ids
                .insert(post_id.clone(), repost_event.id.clone());
            let actors = st.repost_actors.entry(post_id.clone()).or_default();
            actors.insert(caller_pk);
            let count = actors.len() as u64;
            st.repost_counts.insert(post_id.clone(), count);
            count
        };
        self.persist_townsquare_chat_state_if_configured(trace_id)?;

        serde_json::to_string(&serde_json::json!({
            "post_id": post_id,
            "scope": scope,
            "reposts_count": reposts_count,
            "count": reposts_count,
            "reposted": true,
            "active": true,
            "repost_event": repost_event,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    /// Toggles a `NIP-25` `kind:7` reaction/like on a Townsquare post (`ADR-0006` §10.6 #1).
    pub(crate) fn toggle_like_townsquare_post_inner(
        &self,
        scope: RelayScope,
        post_id_raw: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let post_id = validate_entity_id(post_id_raw, "post_id", trace_id)?;
        let caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let (active_comm, known_private_origins) = {
            let c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (c_guard.active(), c_guard.known_private_origins())
        };
        let priv_refs: Vec<&str> = known_private_origins.iter().map(String::as_str).collect();

        if active_comm.role == CommunityRole::Tourist {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("tourist role cannot like Townsquare posts"));
        }

        let Some((authoritative_scope, orig_ev)) =
            self.lookup_post_authoritative_scope_and_event(&post_id, trace_id)?
        else {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("target post not found for reaction"));
        };
        if authoritative_scope != scope {
            return Err(DomainError::new(
                ErrorCode::RelayScopeLeakBlocked,
                "app-runtime",
                trace_id,
            )
            .with_detail("cross-scope reaction blocked against authoritative post scope"));
        }

        let policy = {
            let st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            self.build_channel_acl_policy(
                &active_comm.community_id,
                active_comm.role,
                Some(&caller_pk),
                &st,
            )
        };
        if scope == RelayScope::LocalCommunity {
            if active_comm.relay_url.is_empty() {
                return Err(DomainError::new(
                    ErrorCode::RelayMembershipDenied,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("join a community before liking posts locally"));
            }
            if !can_read_event(&orig_ev, &[active_comm.role], &policy) {
                return Err(DomainError::new(
                    ErrorCode::RelayChannelAclDenied,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("caller lacks read access to target post"));
            }
            let orig_scopes = extract_event_channel_scopes(&orig_ev);
            if orig_scopes
                .iter()
                .any(|s| !is_public_townsquare_channel_slug(s))
            {
                return Err(DomainError::new(
                    ErrorCode::RelayChannelAclDenied,
                    "app-runtime",
                    trace_id,
                )
                .with_detail(
                    "liking restricted channel events (board-private/merchants/program-mothers/classroom/group) is forbidden",
                ));
            }
        }

        // M3 + CR-SB-08 + CR-SB-03: Peek toggle-off state first, sign & enqueue `kind:5` BEFORE
        // mutating RAM sets (so an outbox cap failure never corrupts RAM), and prune/persist deletion!
        let toggle_off_preview: Option<Option<String>> = {
            let st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            if st.liked_post_ids.contains(&post_id) {
                Some(st.own_reaction_event_ids.get(&post_id).cloned())
            } else {
                None
            }
        };
        if let Some(prior_ev_id) = toggle_off_preview {
            let mut deletion_event_opt: Option<NostrEventEnvelope> = None;
            if let Some(ref ev_id) = prior_ev_id {
                let del_tags = match scope {
                    RelayScope::LocalCommunity => vec![
                        vec!["-".to_string()],
                        vec!["e".to_string(), ev_id.clone()],
                        vec!["k".to_string(), KIND_REACTION.to_string()],
                    ],
                    RelayScope::PublicInternational => vec![
                        vec!["e".to_string(), ev_id.clone()],
                        vec!["k".to_string(), KIND_REACTION.to_string()],
                    ],
                };
                let del_ev = self.security.sign_and_validate_egress_event_for_slot(
                    ProfileSlot::Personal,
                    authoritative_scope,
                    scope,
                    &priv_refs,
                    KIND_DELETION,
                    del_tags,
                    "unlike".to_string(),
                    self.entropy.as_ref(),
                    trace_id,
                )?;
                match scope {
                    RelayScope::LocalCommunity => {
                        if !active_comm.relay_url.is_empty() {
                            let _ = self.enqueue_signed_event_to_outbox(
                                RelayScope::LocalCommunity,
                                &active_comm.relay_url,
                                del_ev.clone(),
                                trace_id,
                            )?;
                        }
                    }
                    RelayScope::PublicInternational => {
                        let _ = self.enqueue_public_international_fanout(&del_ev, trace_id)?;
                    }
                }
                deletion_event_opt = Some(del_ev);
            }
            let next_count = {
                let mut st = self.townsquare_chat.lock().map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                })?;
                st.liked_post_ids.remove(&post_id);
                st.own_reaction_event_ids.remove(&post_id);
                if let Some(actors) = st.like_actors.get_mut(&post_id) {
                    actors.remove(&caller_pk);
                }
                let next_count = {
                    let entry = st.like_counts.entry(post_id.clone()).or_insert(0);
                    *entry = entry.saturating_sub(1);
                    *entry
                };
                if next_count == 0 {
                    st.like_counts.remove(&post_id);
                    st.like_actors.remove(&post_id);
                }
                next_count
            };
            if scope == RelayScope::PublicInternational {
                if let Ok(mut cache_guard) = self.international_trending_cache.lock() {
                    if let Some(ref mut cached) = *cache_guard {
                        for item in &mut cached.items {
                            if item.event.id == post_id {
                                item.like_count = next_count;
                            }
                        }
                    }
                }
            }
            if scope == RelayScope::LocalCommunity {
                if let (Some(ref del_ev), Some(ref ev_id)) = (&deletion_event_opt, &prior_ev_id) {
                    self.record_local_deletion_and_prune_cache(
                        del_ev,
                        &[ev_id.as_str()],
                        &[],
                        trace_id,
                    )?;
                }
            }
            self.persist_townsquare_chat_state_if_configured(trace_id)?;
            return serde_json::to_string(&serde_json::json!({
                "post_id": post_id,
                "scope": scope,
                "likes_count": next_count,
                "count": next_count,
                "liked": false,
                "active": false,
                "reaction_event": serde_json::Value::Null,
                "deletion_event": deletion_event_opt,
            }))
            .map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            });
        }

        let tags = match scope {
            RelayScope::LocalCommunity => vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "general".to_string()],
                vec!["e".to_string(), post_id.clone()],
                vec!["p".to_string(), orig_ev.pubkey.clone()],
            ],
            RelayScope::PublicInternational => vec![
                vec!["e".to_string(), post_id.clone()],
                vec!["p".to_string(), orig_ev.pubkey.clone()],
            ],
        };

        let now = self.security.now_unix();
        let candidate = NostrEventEnvelope {
            id: String::new(),
            pubkey: caller_pk.clone(),
            created_at: now,
            kind: KIND_REACTION,
            tags: tags.clone(),
            content: "+".to_string(),
            sig: String::new(),
        };
        if scope == RelayScope::LocalCommunity {
            check_community_event_write(&candidate, &[active_comm.role], &policy, trace_id)?;
        }
        validate_reaction_scope(authoritative_scope, scope, &candidate, &priv_refs, trace_id)?;

        let reaction_event = self.security.sign_and_validate_egress_event_for_slot(
            ProfileSlot::Personal,
            authoritative_scope,
            scope,
            &priv_refs,
            KIND_REACTION,
            tags,
            "+".to_string(),
            self.entropy.as_ref(),
            trace_id,
        )?;
        validate_reaction_scope(
            authoritative_scope,
            scope,
            &reaction_event,
            &priv_refs,
            trace_id,
        )?;

        match scope {
            RelayScope::LocalCommunity => {
                let _ = self.enqueue_signed_event_to_outbox(
                    RelayScope::LocalCommunity,
                    &active_comm.relay_url,
                    reaction_event.clone(),
                    trace_id,
                )?;
            }
            RelayScope::PublicInternational => {
                let _ = self.enqueue_public_international_fanout(&reaction_event, trace_id)?;
            }
        }

        let likes_count = {
            let mut st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            if st.liked_post_ids.len() >= MAX_FEED_EVENTS_IN_RAM
                && !st.liked_post_ids.contains(&post_id)
            {
                if let Some(oldest) = st.liked_post_ids.iter().next().cloned() {
                    st.liked_post_ids.remove(&oldest);
                }
            }
            st.liked_post_ids.insert(post_id.clone());
            st.own_reaction_event_ids
                .insert(post_id.clone(), reaction_event.id.clone());
            if st.like_actors.len() >= MAX_FEED_EVENTS_IN_RAM && !st.like_actors.contains_key(&post_id) {
                if let Some(oldest) = st.like_actors.keys().next().cloned() {
                    st.like_actors.remove(&oldest);
                    st.like_counts.remove(&oldest);
                }
            }
            let actors = st.like_actors.entry(post_id.clone()).or_default();
            let inserted_actor = if actors.len() < MAX_SYNC_ACTORS_PER_TARGET {
                actors.insert(caller_pk)
            } else {
                !actors.contains(&caller_pk)
            };
            let actor_count = actors.len() as u64;
            let entry = st.like_counts.entry(post_id.clone()).or_insert(0);
            if inserted_actor {
                *entry = entry.saturating_add(1).max(actor_count);
            } else {
                *entry = (*entry).max(actor_count);
            }
            *entry
        };
        if scope == RelayScope::PublicInternational {
            if let Ok(mut cache_guard) = self.international_trending_cache.lock() {
                if let Some(ref mut cached) = *cache_guard {
                    for item in &mut cached.items {
                        if item.event.id == post_id {
                            item.like_count = likes_count;
                        }
                    }
                }
            }
        }
        self.persist_townsquare_chat_state_if_configured(trace_id)?;

        serde_json::to_string(&serde_json::json!({
            "post_id": post_id,
            "scope": scope,
            "likes_count": likes_count,
            "count": likes_count,
            "liked": true,
            "active": true,
            "reaction_event": reaction_event,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    /// Configures the user's `BUD-03` Public Blossom Server URL & external international images toggle (`ADR-0006` §10.6 #5).
    pub(crate) fn configure_international_media_inner(
        &self,
        public_blossom_server_url: Option<&str>,
        show_international_images: Option<bool>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let (active_comm, known_private_origins) = {
            let c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (c_guard.active(), c_guard.known_private_origins())
        };
        let validated_url = if let Some(raw) = public_blossom_server_url {
            Some(validate_public_blossom_server_url(
                raw,
                &known_private_origins,
                &active_comm.blossom_url,
                trace_id,
            )?)
        } else {
            None
        };

        let (current_url, current_show) = {
            let mut st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            if let Some(clean_url) = validated_url {
                st.public_blossom_server_url = clean_url;
            }
            if let Some(show) = show_international_images {
                st.show_international_images = show;
            }
            (
                st.public_blossom_server_url.clone(),
                st.show_international_images,
            )
        };
        self.persist_townsquare_chat_state_if_configured(trace_id)?;

        serde_json::to_string(&serde_json::json!({
            "public_blossom_server_url": current_url,
            "show_international_images": current_show,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    /// Uploads an EXIF-stripped `<= 2 MiB` image file to the user-configured public `BUD-02` Blossom Server
    /// (`PUT <public_blossom_server_url>/upload`) authenticated with a Personal BIP-340 `BUD-01` `kind:24242`
    /// `Authorization: Nostr <base64>` header (`ADR-0006` §10.6 #5, `CR Blocking #2`).
    pub(crate) fn upload_public_blossom_image_file_inner(
        &self,
        staged_file_path: &str,
        mime: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        if self.security.is_web_surface() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail("Web Companion forbids native staged media uploads"));
        }
        let (active_comm, known_private_origins) = {
            let c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (c_guard.active(), c_guard.known_private_origins())
        };
        if active_comm.role == CommunityRole::Tourist {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("tourist role cannot upload public international Blossom media"));
        }
        let _caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let root = self.storage_root_dir_opt().ok_or_else(|| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("native storage must be configured before Blossom media operations")
        })?;
        let epoch = self.session_epoch.load(Ordering::SeqCst);

        let configured_server_url = {
            let st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            st.public_blossom_server_url.clone()
        };
        // ADR-0006 §14.2: Ordered deduplicated candidate chain (primary + canonical defaults, <= 3 attempts),
        // strictly SSRF/HTTPS-443 validated and firewalling out every known private community host!
        let candidate_origins = build_public_blossom_candidate_chain(
            &configured_server_url,
            &known_private_origins,
            &active_comm.blossom_url,
            trace_id,
        )?;

        // Anti-symlink staging path validation + RAII unlink guard guarantees cleanup on success or error!
        let validated_path = validate_staged_file_path(&root, staged_file_path, trace_id)?;
        let _cleanup_guard = StagingFileCleanupGuard::new(validated_path.clone());

        let norm_mime = mime.trim().to_ascii_lowercase();
        if !matches!(norm_mime.as_str(), "image/jpeg" | "image/png" | "image/webp") {
            return Err(DomainError::new(
                ErrorCode::BlossomMimeRejected,
                "app-runtime",
                trace_id,
            )
            .with_detail("public Blossom image upload accepts only image/jpeg, image/png, or image/webp"));
        }

        let mut raw_bytes = read_bounded_staged_file(&validated_path, trace_id)?;
        if (raw_bytes.len() as u64) > PUBLIC_BLOSSOM_IMAGE_MAX_BYTES {
            raw_bytes.zeroize();
            return Err(DomainError::new(
                ErrorCode::BlossomQuotaExceeded,
                "app-runtime",
                trace_id,
            )
            .with_detail("public Blossom image upload exceeded 2 MiB limit"));
        }

        let strip_res = strip_image_metadata_strict(&raw_bytes, &norm_mime, trace_id);
        raw_bytes.zeroize();
        let mut stripped = strip_res?;
        if stripped.bytes.is_empty() || (stripped.bytes.len() as u64) > PUBLIC_BLOSSOM_IMAGE_MAX_BYTES
        {
            stripped.bytes.zeroize();
            return Err(DomainError::new(
                ErrorCode::BlossomQuotaExceeded,
                "app-runtime",
                trace_id,
            )
            .with_detail("EXIF-stripped public Blossom image must be 1..=2_097_152 bytes"));
        }
        let sha256 = hex::encode(Sha256::digest(&stripped.bytes));

        let priv_refs: Vec<&str> = known_private_origins.iter().map(String::as_str).collect();
        let mut last_err: Option<DomainError> = None;
        let mut succeeded: Option<(String, adapter_relay_sync::http_client::PublicBlossomUploadWireResult)> = None;

        for candidate_origin in candidate_origins {
            self.ensure_epoch_unchanged(epoch, trace_id)?;
            // Sign a fresh BIP-340 BUD-02 kind:24242 auth event per server bound to identical post-strip sha256
            // (ZERO ["-"] or private community tags!).
            let expiration_unix = self.security.now_unix().saturating_add(300);
            let auth_tags = vec![
                vec!["t".to_string(), "upload".to_string()],
                vec!["x".to_string(), sha256.clone()],
                vec!["expiration".to_string(), expiration_unix.to_string()],
            ];
            let auth_ev = self.security.sign_and_validate_egress_event(
                RelayScope::PublicInternational,
                RelayScope::PublicInternational,
                &priv_refs,
                24242,
                auth_tags,
                "Upload image".to_string(),
                self.entropy.as_ref(),
                trace_id,
            )?;
            let mut auth_json = serde_json::to_string(&auth_ev).map_err(|_| {
                DomainError::new(ErrorCode::RelayAuthChallengeFailed, "app-runtime", trace_id)
                    .with_detail("failed serializing BUD-01 kind:24242 auth JSON")
            })?;
            let mut auth_header =
                format!("Nostr {}", base64_encode_standard(auth_json.as_bytes()));
            auth_json.zeroize();
            validate_http_header_value_strict(
                &auth_header,
                ErrorCode::RelayAuthChallengeFailed,
                trace_id,
            )?;

            let cancel_rx = self.cancel_tx.subscribe();
            let net = Arc::clone(&self.network);
            let origin_owned = candidate_origin.clone();
            let mime_owned = norm_mime.clone();
            let bytes_owned = stripped.bytes.clone();
            let sha_owned = sha256.clone();
            let auth_hdr_owned = std::mem::take(&mut auth_header);
            let tid = trace_id.to_string();

            let attempt_res = self.run_async(trace_id, async move {
                let mut bytes_buf = bytes_owned;
                let mut auth_buf = auth_hdr_owned;
                let res = net
                    .upload_public_blossom(
                        &origin_owned,
                        &mime_owned,
                        &bytes_buf,
                        &sha_owned,
                        &auth_buf,
                        cancel_rx,
                        &tid,
                    )
                    .await;
                bytes_buf.zeroize();
                auth_buf.zeroize();
                res
            });
            self.ensure_epoch_unchanged(epoch, trace_id)?;

            match attempt_res {
                Ok(wire) => {
                    succeeded = Some((candidate_origin, wire));
                    break;
                }
                Err(err) if err.code == ErrorCode::KeystoreUnavailable => {
                    stripped.bytes.zeroize();
                    return Err(err);
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }
        stripped.bytes.zeroize();

        let (succeeded_origin, wire) = match succeeded {
            Some(pair) => pair,
            None => {
                return Err(last_err.unwrap_or_else(|| {
                    DomainError::new(ErrorCode::RelayUnreachable, "app-runtime", trace_id)
                        .with_detail("all public Blossom upload attempts failed")
                }));
            }
        };

        if !wire.sha256.trim().eq_ignore_ascii_case(&sha256) {
            return Err(DomainError::new(
                ErrorCode::BlossomHashMismatch,
                "app-runtime",
                trace_id,
            )
            .with_detail("public Blossom server returned mismatched SHA-256"));
        }
        let validated_url = validate_public_international_image_url(
            &wire.url,
            &known_private_origins,
            &active_comm.blossom_url,
            trace_id,
        )?;

        serde_json::to_string(&serde_json::json!({
            "blossom_url": succeeded_origin,
            "full_url": validated_url,
            "url": validated_url,
            "sha256": sha256,
            "mime": wire.mime,
            "size_bytes": wire.size_bytes,
            "auth_event_kind": 24242,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    pub(crate) fn rsvp_townsquare_event_inner(
        &self,
        event_post_id_raw: &str,
        status_raw: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let event_post_id = validate_entity_id(event_post_id_raw, "event_post_id", trace_id)?;
        let caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let (active_comm, known_private_origins) = {
            let c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (c_guard.active(), c_guard.known_private_origins())
        };
        if active_comm.relay_url.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before RSVPing to events"));
        }
        if active_comm.role == CommunityRole::Tourist {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("tourist role cannot publish NIP-52 event RSVPs"));
        }

        let status = match status_raw.trim().to_ascii_lowercase().as_str() {
            "accepted" => "accepted",
            "declined" => "declined",
            "tentative" => "tentative",
            _ => {
                return Err(DomainError::new(
                    ErrorCode::WalletInvoiceMalformed,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("RSVP status must be accepted, declined, or tentative"));
            }
        };

        let policy = {
            let st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            self.build_channel_acl_policy(
                &active_comm.community_id,
                active_comm.role,
                Some(&caller_pk),
                &st,
            )
        };

        // SEC-T4-04: Verify event exists in LocalCommunity, is NIP-52 kind:31922/31923, and caller can read it!
        let target_ev = match self.lookup_post_authoritative_scope_and_event(&event_post_id, trace_id)? {
            Some((RelayScope::PublicInternational, _)) => {
                return Err(DomainError::new(
                    ErrorCode::RelayScopeLeakBlocked,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("cannot RSVP to a PublicInternational post"));
            }
            Some((RelayScope::LocalCommunity, ev)) => ev,
            None => {
                return Err(DomainError::new(
                    ErrorCode::RelayChannelAclDenied,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("target NIP-52 event not found in active community"));
            }
        };
        if !matches!(target_ev.kind, KIND_NIP52_DATE_EVENT | KIND_NIP52_TIME_EVENT) {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("RSVP target must be a NIP-52 kind:31922 or kind:31923 event"));
        }
        if !can_read_event(&target_ev, &[active_comm.role], &policy) {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("caller lacks read permission for target NIP-52 event"));
        }

        let tags = vec![
            vec!["-".to_string()],
            vec!["d".to_string(), format!("rsvp:{event_post_id}")],
            vec!["e".to_string(), event_post_id.clone()],
            vec!["status".to_string(), status.to_string()],
        ];
        let now = self.security.now_unix();
        let candidate = NostrEventEnvelope {
            id: String::new(),
            pubkey: caller_pk.clone(),
            created_at: now,
            kind: KIND_NIP52_RSVP,
            tags: tags.clone(),
            content: String::new(),
            sig: String::new(),
        };
        check_community_event_write(&candidate, &[active_comm.role], &policy, trace_id)?;

        let priv_refs: Vec<&str> = known_private_origins.iter().map(String::as_str).collect();
        let rsvp_event = self.security.sign_and_validate_egress_event_for_slot(
            ProfileSlot::Personal,
            RelayScope::LocalCommunity,
            RelayScope::LocalCommunity,
            &priv_refs,
            KIND_NIP52_RSVP,
            tags,
            String::new(),
            self.entropy.as_ref(),
            trace_id,
        )?;
        let _ = self.enqueue_signed_event_to_outbox(
            RelayScope::LocalCommunity,
            &active_comm.relay_url,
            rsvp_event.clone(),
            trace_id,
        )?;

        let going_count = {
            let mut st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let per_event = st.event_rsvps.entry(event_post_id.clone()).or_default();
            per_event.insert(caller_pk, status.to_string());
            per_event
                .values()
                .filter(|v| v.as_str() == "accepted")
                .count() as u64
        };

        serde_json::to_string(&serde_json::json!({
            "event_post_id": event_post_id,
            "status": status,
            "going_count": going_count,
            "is_going": status == "accepted",
            "rsvp_event": rsvp_event,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    pub(crate) fn toggle_save_townsquare_post_inner(
        &self,
        post_id_raw: &str,
        saved: bool,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let post_id = validate_entity_id(post_id_raw, "post_id", trace_id)?;
        let saved_post_ids: Vec<String> = {
            let mut st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            if saved {
                st.saved_post_ids.insert(post_id.clone());
            } else {
                st.saved_post_ids.remove(&post_id);
            }
            st.saved_post_ids.iter().cloned().collect()
        };
        self.persist_townsquare_chat_state_if_configured(trace_id)?;

        serde_json::to_string(&serde_json::json!({
            "post_id": post_id,
            "saved": saved,
            "saved_post_ids": saved_post_ids,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    pub(crate) fn delete_townsquare_post_inner(
        &self,
        post_id_raw: &str,
        scope: RelayScope,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let post_id = validate_entity_id(post_id_raw, "post_id", trace_id)?;
        let personal_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let shop_pk = self.security.loaded_shop_vault_pubkey();
        let (active_comm, known_private_origins) = {
            let c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (c_guard.active(), c_guard.known_private_origins())
        };
        let priv_refs: Vec<&str> = known_private_origins.iter().map(String::as_str).collect();

        let Some((stored_scope, target_ev)) =
            self.lookup_post_authoritative_scope_and_event(&post_id, trace_id)?
        else {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("target post not found or not owned by caller"));
        };
        if stored_scope != scope {
            return Err(DomainError::new(
                ErrorCode::RelayScopeLeakBlocked,
                "app-runtime",
                trace_id,
            )
            .with_detail("deletion scope does not match target post authoritative scope"));
        }

        let signing_slot = if target_ev.pubkey == personal_pk {
            ProfileSlot::Personal
        } else if shop_pk.as_deref() == Some(target_ev.pubkey.as_str()) {
            if scope == RelayScope::PublicInternational {
                return Err(DomainError::new(
                    ErrorCode::RelayScopeLeakBlocked,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("Shop slot cannot sign PublicInternational events"));
            }
            ProfileSlot::Shop
        } else {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("only the post author may delete their own post (NIP-09 kind:5)"));
        };

        let tags = match scope {
            RelayScope::LocalCommunity => vec![
                vec!["-".to_string()],
                vec!["e".to_string(), post_id.clone()],
                vec!["k".to_string(), target_ev.kind.to_string()],
            ],
            RelayScope::PublicInternational => vec![
                vec!["e".to_string(), post_id.clone()],
                vec!["k".to_string(), target_ev.kind.to_string()],
            ],
        };

        let deletion_event = self.security.sign_and_validate_egress_event_for_slot(
            signing_slot,
            scope,
            scope,
            &priv_refs,
            KIND_DELETION,
            tags,
            String::new(),
            self.entropy.as_ref(),
            trace_id,
        )?;

        match scope {
            RelayScope::LocalCommunity => {
                if !active_comm.relay_url.is_empty() {
                    let _ = self.enqueue_signed_event_to_outbox(
                        RelayScope::LocalCommunity,
                        &active_comm.relay_url,
                        deletion_event.clone(),
                        trace_id,
                    )?;
                }
            }
            RelayScope::PublicInternational => {
                let _ = self.enqueue_public_international_fanout(&deletion_event, trace_id)?;
            }
        }

        // Remove & zeroize from townsquare_feed and interaction state
        {
            let mut feed = self.townsquare_feed.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let mut idx = 0;
            while idx < feed.len() {
                if feed[idx].0 == scope && feed[idx].1.id == post_id {
                    let (_, mut removed) = feed.remove(idx);
                    zeroize_envelope(&mut removed);
                } else {
                    idx += 1;
                }
            }
        }
        {
            let mut st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            st.pinned_post_ids.retain(|id| id != &post_id);
            st.saved_post_ids.remove(&post_id);
            st.reposted_post_ids.remove(&post_id);
            st.repost_counts.remove(&post_id);
            st.repost_actors.remove(&post_id);
            st.own_repost_event_ids.remove(&post_id);
            st.liked_post_ids.remove(&post_id);
            st.like_counts.remove(&post_id);
            st.like_actors.remove(&post_id);
            st.own_reaction_event_ids.remove(&post_id);
            st.event_rsvps.remove(&post_id);
            if let Some(mut child_replies) = st.townsquare_replies.remove(&post_id) {
                for (_, ev) in &mut child_replies {
                    zeroize_envelope(ev);
                }
            }
            for list in st.townsquare_replies.values_mut() {
                let mut i = 0;
                while i < list.len() {
                    if list[i].0 == scope && list[i].1.id == post_id {
                        let (_, mut removed) = list.remove(i);
                        zeroize_envelope(&mut removed);
                    } else {
                        i += 1;
                    }
                }
            }
        }
        self.persist_townsquare_chat_state_if_configured(trace_id)?;
        if scope == RelayScope::LocalCommunity {
            self.record_local_deletion_and_prune_cache(
                &deletion_event,
                &[post_id.as_str()],
                &[],
                trace_id,
            )?;
        }

        serde_json::to_string(&serde_json::json!({
            "post_id": post_id,
            "deleted": true,
            "scope": scope,
            "deletion_event": deletion_event,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    pub(crate) fn moderate_townsquare_post_inner(
        &self,
        post_id_raw: &str,
        action_raw: &str,
        reason_opt: Option<&str>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let post_id = validate_entity_id(post_id_raw, "post_id", trace_id)?;
        let actor_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        // SEC-T4-05: Require active community & LocalCommunity target post!
        if active_comm.relay_url.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join an active community before moderating Townsquare posts"));
        }
        if !active_comm.role.is_steward() {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("Townsquare pin/unpin/hide moderation requires Steward role"));
        }

        match self.lookup_post_authoritative_scope_and_event(&post_id, trace_id)? {
            Some((RelayScope::LocalCommunity, _)) => {}
            Some((RelayScope::PublicInternational, _)) => {
                return Err(DomainError::new(
                    ErrorCode::RelayScopeLeakBlocked,
                    "app-runtime",
                    trace_id,
                )
                .with_detail(
                    "Steward pin/unpin/hide moderation applies strictly to LocalCommunity posts",
                ));
            }
            None => {
                return Err(DomainError::new(
                    ErrorCode::RelayChannelAclDenied,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("target post not found in active community"));
            }
        }

        let action = match action_raw.trim().to_ascii_lowercase().as_str() {
            "pin" => "pin",
            "unpin" => "unpin",
            "hide" => "hide",
            _ => {
                return Err(DomainError::new(
                    ErrorCode::WalletInvoiceMalformed,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("moderation action must be pin, unpin, or hide"));
            }
        };

        let validated_reason = match action {
            "hide" => {
                let raw_r = reason_opt.unwrap_or("");
                validate_clean_text_field(
                    raw_r,
                    1,
                    MAX_MODERATION_REASON_CHARS,
                    "moderation reason",
                    trace_id,
                )?
            }
            _ => {
                if let Some(raw_r) = reason_opt.map(str::trim).filter(|s| !s.is_empty()) {
                    validate_clean_text_field(
                        raw_r,
                        1,
                        MAX_MODERATION_REASON_CHARS,
                        "moderation reason",
                        trace_id,
                    )?
                } else {
                    format!("steward_{action}")
                }
            }
        };

        let now = self.security.now_unix();
        let (pinned_post_ids, hidden_post_ids, audit_entry) = {
            let mut st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            match action {
                "pin" => {
                    st.hidden_post_ids.remove(&post_id);
                    push_pinned_bounded(&mut st.pinned_post_ids, &post_id);
                }
                "unpin" => {
                    st.pinned_post_ids.retain(|id| id != &post_id);
                }
                "hide" => {
                    st.hidden_post_ids.insert(post_id.clone());
                    st.pinned_post_ids.retain(|id| id != &post_id);
                }
                _ => {}
            }
            let entry = append_moderation_audit_entry(
                &mut st.moderation_audit_entries,
                action,
                &post_id,
                &actor_pk,
                &validated_reason,
                now,
            );
            (
                st.pinned_post_ids.clone(),
                st.hidden_post_ids.iter().cloned().collect::<Vec<String>>(),
                entry,
            )
        };
        // C6: Broadcast Steward Townsquare moderation state as LocalCommunity kind:30078 (`d = kijiji/townsquare-moderation`).
        if !active_comm.relay_url.is_empty() {
            let known_priv = self.known_private_origins_snapshot();
            let priv_refs: Vec<&str> = known_priv.iter().map(String::as_str).collect();
            let mod_payload = serde_json::json!({
                "pinned_post_ids": pinned_post_ids,
                "hidden_post_ids": hidden_post_ids,
                "updated_at_unix": now,
            })
            .to_string();
            let mod_ev = self.security.sign_and_validate_egress_event_for_slot(
                ProfileSlot::Personal,
                RelayScope::LocalCommunity,
                RelayScope::LocalCommunity,
                &priv_refs,
                KIND_APP_SPECIFIC_DATA,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), TOWNSQUARE_MODERATION_D_TAG.to_string()],
                ],
                mod_payload,
                self.entropy.as_ref(),
                trace_id,
            )?;
            let _ = self.enqueue_signed_event_to_outbox(
                RelayScope::LocalCommunity,
                &active_comm.relay_url,
                mod_ev,
                trace_id,
            )?;
        }
        self.persist_townsquare_chat_state_if_configured(trace_id)?;

        serde_json::to_string(&serde_json::json!({
            "post_id": post_id,
            "action": action,
            "pinned_post_ids": pinned_post_ids,
            "hidden_post_ids": hidden_post_ids,
            "audit_entry": audit_entry,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    pub(crate) fn toggle_mute_pubkey_inner(
        &self,
        pubkey_raw: &str,
        muted: bool,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let pubkey = pubkey_raw.trim();
        if !is_canonical_hex64(pubkey) {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("muted pubkey must be canonical 64-char lowercase hex"));
        }
        let own_personal = self.security.loaded_vault_pubkey(trace_id).ok();
        let own_shop = self.security.loaded_shop_vault_pubkey();
        if own_personal.as_deref() == Some(pubkey) || own_shop.as_deref() == Some(pubkey) {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("cannot mute own Personal or Shop pubkey"));
        }

        let muted_pubkeys: Vec<String> = {
            let mut st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            if muted {
                st.muted_pubkeys.insert(pubkey.to_string());
            } else {
                st.muted_pubkeys.remove(pubkey);
            }
            st.muted_pubkeys.iter().cloned().collect()
        };
        self.persist_townsquare_chat_state_if_configured(trace_id)?;

        serde_json::to_string(&serde_json::json!({
            "pubkey": pubkey,
            "muted": muted,
            "muted_pubkeys": muted_pubkeys,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    pub(crate) fn load_townsquare_state_inner(&self, trace_id: &str) -> Result<String, DomainError> {
        let own_pk = self.security.loaded_vault_pubkey(trace_id).ok();
        let active_member_roles: Vec<String> = self
            .communities
            .lock()
            .map(|c| {
                c.active_roles()
                    .into_iter()
                    .map(|r| r.as_tag_str().to_string())
                    .collect()
            })
            .unwrap_or_default();
        let dto = {
            let st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let event_rsvps: BTreeMap<String, EventRsvpSummaryDto> = st
                .event_rsvps
                .iter()
                .map(|(eid, map)| {
                    let going_count =
                        map.values().filter(|s| s.as_str() == "accepted").count() as u64;
                    let status = own_pk.as_ref().and_then(|pk| map.get(pk).cloned());
                    let is_going = status.as_deref() == Some("accepted");
                    (
                        eid.clone(),
                        EventRsvpSummaryDto {
                            going_count,
                            is_going,
                            status,
                        },
                    )
                })
                .collect();
            let replies: BTreeMap<String, Vec<NostrEventEnvelope>> = st
                .townsquare_replies
                .iter()
                .map(|(pid, list)| {
                    (
                        pid.clone(),
                        list.iter()
                            .filter(|(_, ev)| !st.muted_pubkeys.contains(&ev.pubkey))
                            .map(|(_, ev)| ev.clone())
                            .collect(),
                    )
                })
                .collect();
            TownsquareStateDto {
                pinned_post_ids: st.pinned_post_ids.clone(),
                saved_post_ids: st.saved_post_ids.iter().cloned().collect(),
                muted_pubkeys: st.muted_pubkeys.iter().cloned().collect(),
                hidden_post_ids: st.hidden_post_ids.iter().cloned().collect(),
                reposted_post_ids: st.reposted_post_ids.iter().cloned().collect(),
                repost_counts: st.repost_counts.clone(),
                liked_post_ids: st.liked_post_ids.iter().cloned().collect(),
                like_counts: st.like_counts.clone(),
                zap_totals_sats: st.zap_totals_sats_local.clone(),
                event_rsvps,
                replies,
                tourist_can_post_general: st.tourist_can_post_general,
                public_blossom_server_url: st.public_blossom_server_url.clone(),
                show_international_images: st.show_international_images,
                active_member_roles,
            }
        };

        serde_json::to_string(&dto)
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    /// Submits a privacy-first anonymous Townsquare report signal to
    /// `POST https://<active_relay_host>/api/v1/townsquare/report-signal` alongside the primary
    /// E2EE NIP-59 confidential report (`ADR-0006` §15.3 & §15.5).
    /// Strictly denies `Tourist` fail-closed and validates canonical 64-hex `target_event_id`
    /// plus `category ∈ {spam, scam, harassment, illegal, off_topic}`.
    pub(crate) fn submit_townsquare_report_signal_inner(
        &self,
        target_event_id: &str,
        category: &str,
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
            .with_detail("join a community before submitting a Townsquare report signal"));
        }
        if !caller_roles
            .iter()
            .any(|role| *role != CommunityRole::Tourist)
        {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("Tourists cannot submit Townsquare moderation report signals"));
        }

        let clean_target = target_event_id.trim().to_ascii_lowercase();
        if !is_canonical_hex64(&clean_target) {
            return Err(DomainError::new(
                ErrorCode::ProfileMetadataInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail("target_event_id must be canonical 64-char lowercase hex"));
        }
        let clean_category = category.trim().to_ascii_lowercase();
        if !is_valid_townsquare_report_signal_category(&clean_category) {
            return Err(DomainError::new(
                ErrorCode::ProfileMetadataInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail("category must be spam, scam, harassment, illegal, or off_topic"));
        }

        let request_body =
            build_townsquare_report_signal_request_body(&clean_target, &clean_category);
        let body_sha = sha256_hex(request_body.as_bytes());
        let (canonical_wss, active_host) =
            validate_relay_origin_for_https(&active_comm.relay_url, trace_id)?;
        let url = format!("https://{active_host}/api/v1/townsquare/report-signal");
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
        let target_owned = clean_target;
        let cat_owned = clean_category;
        let tid = trace_id.to_string();
        let resp = self.run_async(trace_id, async move {
            net.submit_townsquare_report_signal(
                &wss_owned,
                &target_owned,
                &cat_owned,
                &auth_json,
                cancel_rx,
                &tid,
            )
            .await
        })?;
        self.ensure_epoch_unchanged(epoch, trace_id)?;

        serde_json::to_string(&resp)
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    pub(crate) fn load_chat_groups_inner(&self, trace_id: &str) -> Result<String, DomainError> {
        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        let own_pk = self.security.loaded_vault_pubkey(trace_id).ok();

        let resp = {
            let st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let policy = self.build_channel_acl_policy(
                &active_comm.community_id,
                active_comm.role,
                own_pk.as_deref(),
                &st,
            );
            let groups = self.project_visible_chat_groups_locked(
                &active_comm.community_id,
                active_comm.role,
                own_pk.as_deref(),
                &policy,
                &st,
            );
            // CR Important #5: Only joined, non-archived groups contribute to unread counts!
            let joined_active_ids: Vec<String> = groups
                .iter()
                .filter(|g| g.is_joined && !g.is_archived)
                .map(|g| g.group_id.clone())
                .collect();
            let (unread_counts, total_unread) =
                self.compute_unread_counts_locked(own_pk.as_deref(), &joined_active_ids, &st);
            LoadChatGroupsResponseDto {
                groups,
                unread_counts,
                total_unread,
            }
        };

        serde_json::to_string(&resp)
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_chat_group_inner(
        &self,
        name_raw: &str,
        kind_raw: &str,
        visibility_opt: Option<&str>,
        description_opt: Option<&str>,
        member_pubkeys: &[String],
        slug_opt: Option<&str>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let creator_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        if active_comm.relay_url.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before creating chat groups"));
        }
        if active_comm.role == CommunityRole::Tourist {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("tourist role cannot create chat groups"));
        }

        let clean_name = validate_clean_text_field(
            name_raw,
            1,
            MAX_GROUP_NAME_CHARS,
            "group name",
            trace_id,
        )?;
        let clean_desc = if let Some(raw_d) =
            description_opt.map(str::trim).filter(|s| !s.is_empty())
        {
            Some(validate_clean_text_field(
                raw_d,
                1,
                MAX_GROUP_DESCRIPTION_CHARS,
                "group description",
                trace_id,
            )?)
        } else {
            None
        };

        let kind = match kind_raw.trim().to_ascii_lowercase().as_str() {
            "private_e2ee" => "private_e2ee",
            "community_nip29" => "community_nip29",
            _ => {
                return Err(DomainError::new(
                    ErrorCode::RelayChannelAclDenied,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("group kind must be private_e2ee or community_nip29"));
            }
        };

        let now = self.security.now_unix();
        let dto = {
            let mut st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            if st.groups.len() >= MAX_CHAT_GROUPS_IN_RAM {
                return Err(DomainError::new(
                    ErrorCode::RelayRateLimited,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("maximum active chat groups limit reached"));
            }

            let stored = if kind == "private_e2ee" {
                let participants =
                    validate_nip17_group_participants(member_pubkeys, &creator_pk, trace_id)?;
                let group_id =
                    format!("e2ee-{}", hex::encode(&self.entropy.random_32_bytes()[..8]));
                StoredChatGroup {
                    group_id,
                    slug: None,
                    name: clean_name,
                    kind: "private_e2ee".to_string(),
                    visibility: "invite_only".to_string(),
                    description: clean_desc,
                    creator_pubkey: creator_pk.clone(),
                    member_pubkeys: participants,
                    is_archived: false,
                    archive_reason: None,
                    created_at_unix: now,
                }
            } else {
                let candidate_slug = if active_comm.role.is_steward() {
                    let vanity = match slug_opt.map(str::trim).filter(|s| !s.is_empty()) {
                        Some(raw) => raw.strip_prefix('#').unwrap_or(raw).to_string(),
                        None => derive_member_group_slug_from_name(&clean_name),
                    };
                    if !is_valid_member_group_slug(&vanity) {
                        return Err(DomainError::new(
                            ErrorCode::RelayChannelAclDenied,
                            "app-runtime",
                            trace_id,
                        )
                        .with_detail(
                            "member community group slug must match ^group-[a-z0-9][a-z0-9-]{1,31}$ without reserved collision",
                        ));
                    }
                    vanity
                } else {
                    // SEC-SB-02A: Non-steward groups ALWAYS receive an 80-bit cryptographic
                    // creator-bound suffix `group-{prefix}-{creator_slug_tag}` (`28..=38` chars).
                    let human_source = match slug_opt.map(str::trim).filter(|s| !s.is_empty()) {
                        Some(raw) => {
                            let clean_raw = raw.strip_prefix('#').unwrap_or(raw);
                            if !is_valid_member_group_slug(clean_raw) {
                                return Err(DomainError::new(
                                    ErrorCode::RelayChannelAclDenied,
                                    "app-runtime",
                                    trace_id,
                                )
                                .with_detail(
                                    "member community group slug must match ^group-[a-z0-9][a-z0-9-]{1,31}$ without reserved collision",
                                ));
                            }
                            clean_raw.strip_prefix("group-").unwrap_or(clean_raw)
                        }
                        None => clean_name.as_str(),
                    };
                    let tag = creator_slug_tag(&creator_pk);
                    let suffix_tag = format!("-{tag}");
                    let human_trimmed = human_source.strip_suffix(&suffix_tag).unwrap_or(human_source);
                    let prefix = normalize_non_steward_group_slug_prefix(human_trimmed);
                    let bound_slug = format!("group-{prefix}-{tag}");
                    if !is_valid_member_group_slug(&bound_slug) {
                        return Err(DomainError::new(
                            ErrorCode::RelayChannelAclDenied,
                            "app-runtime",
                            trace_id,
                        )
                        .with_detail(
                            "member community group slug must match ^group-[a-z0-9][a-z0-9-]{1,31}$ without reserved collision",
                        ));
                    }
                    bound_slug
                };
                if st.groups.contains_key(&candidate_slug) {
                    return Err(DomainError::new(
                        ErrorCode::RelayChannelAclDenied,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("a community group with this slug already exists"));
                }

                // Deterministic ClockPort 3 / 86_400 s creation rate limit
                check_member_group_create_rate_limit(
                    &st.member_group_create_timestamps,
                    now,
                    trace_id,
                )?;

                let visibility = match visibility_opt
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("open_community")
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "open_community" => "open_community",
                    "invite_only" => "invite_only",
                    _ => {
                        return Err(DomainError::new(
                            ErrorCode::WalletInvoiceMalformed,
                            "app-runtime",
                            trace_id,
                        )
                        .with_detail(
                            "community_nip29 visibility must be open_community or invite_only",
                        ));
                    }
                };

                let mut unique_members = BTreeSet::new();
                unique_members.insert(creator_pk.clone());
                for pk in member_pubkeys {
                    if !is_canonical_hex64(pk) {
                        return Err(DomainError::new(
                            ErrorCode::RelayChannelAclDenied,
                            "app-runtime",
                            trace_id,
                        )
                        .with_detail("member_pubkeys must be canonical 64-char lowercase hex"));
                    }
                    unique_members.insert(pk.clone());
                }

                let cutoff = now.saturating_sub(core_types::MEMBER_GROUP_CREATE_WINDOW_SECS);
                st.member_group_create_timestamps.retain(|&ts| ts >= cutoff);
                st.member_group_create_timestamps.push(now);

                StoredChatGroup {
                    group_id: candidate_slug.clone(),
                    slug: Some(candidate_slug),
                    name: clean_name,
                    kind: "community_nip29".to_string(),
                    visibility: visibility.to_string(),
                    description: clean_desc,
                    creator_pubkey: creator_pk.clone(),
                    member_pubkeys: unique_members.into_iter().collect(),
                    is_archived: false,
                    archive_reason: None,
                    created_at_unix: now,
                }
            };

            let gid = stored.group_id.clone();
            st.groups.insert(gid.clone(), stored);
            let policy = self.build_channel_acl_policy(
                &active_comm.community_id,
                active_comm.role,
                Some(&creator_pk),
                &st,
            );
            let inserted = st.groups.get(&gid).ok_or_else(|| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            self.project_single_group_dto_locked(
                inserted,
                active_comm.role,
                Some(&creator_pk),
                &policy,
                &st,
            )
        };
        // C6 / SEC-SB-02: Broadcast NIP-29 Community Group metadata via LocalCommunity kind:30078
        // cryptographically bound to creator (`d = kijiji/group/<slug>/<creator_pubkey>`).
        if dto.kind == "community_nip29" && !active_comm.relay_url.is_empty() {
            if let Some(ref slug) = dto.slug {
                let known_priv = self.known_private_origins_snapshot();
                let priv_refs: Vec<&str> = known_priv.iter().map(String::as_str).collect();
                let meta_payload = serde_json::json!({
                    "slug": slug,
                    "name": dto.name,
                    "description": dto.description,
                    "access_mode": dto.visibility,
                    "archived": false,
                    "creator_pubkey": creator_pk,
                    "updated_at_unix": now,
                })
                .to_string();
                let meta_ev = self.security.sign_and_validate_egress_event_for_slot(
                    ProfileSlot::Personal,
                    RelayScope::LocalCommunity,
                    RelayScope::LocalCommunity,
                    &priv_refs,
                    KIND_APP_SPECIFIC_DATA,
                    vec![
                        vec!["-".to_string()],
                        vec![
                            "d".to_string(),
                            format!("{GROUP_METADATA_D_TAG_PREFIX}{slug}/{creator_pk}"),
                        ],
                    ],
                    meta_payload,
                    self.entropy.as_ref(),
                    trace_id,
                )?;
                let _ = self.enqueue_signed_event_to_outbox(
                    RelayScope::LocalCommunity,
                    &active_comm.relay_url,
                    meta_ev,
                    trace_id,
                )?;
            }
        }
        self.persist_townsquare_chat_state_if_configured(trace_id)?;

        serde_json::to_string(&dto)
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    pub(crate) fn join_or_leave_chat_group_inner(
        &self,
        group_id_raw: &str,
        join: bool,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let group_id = validate_entity_id(
            group_id_raw.trim().trim_start_matches('#'),
            "group_id",
            trace_id,
        )?;
        let caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        if active_comm.role == CommunityRole::Tourist {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("tourist role cannot join or leave chat groups"));
        }

        let dto = {
            let mut st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let group = st.groups.get_mut(&group_id).ok_or_else(|| {
                DomainError::new(ErrorCode::RelayChannelAclDenied, "app-runtime", trace_id)
                    .with_detail("chat group not found")
            })?;
            if join {
                if group.is_archived {
                    return Err(DomainError::new(
                        ErrorCode::RelayChannelAclDenied,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("cannot join an archived chat group"));
                }
                let already_member = group.member_pubkeys.iter().any(|m| m == &caller_pk);
                if (group.kind == "private_e2ee" || group.visibility == "invite_only")
                    && !already_member
                {
                    return Err(DomainError::new(
                        ErrorCode::RelayChannelAclDenied,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("invite-only group requires explicit invitation"));
                }
                if !already_member {
                    group.member_pubkeys.push(caller_pk.clone());
                    group.member_pubkeys.sort();
                    group.member_pubkeys.dedup();
                }
            } else {
                group.member_pubkeys.retain(|m| m != &caller_pk);
            }
            let policy = self.build_channel_acl_policy(
                &active_comm.community_id,
                active_comm.role,
                Some(&caller_pk),
                &st,
            );
            let updated = st.groups.get(&group_id).ok_or_else(|| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            self.project_single_group_dto_locked(
                updated,
                active_comm.role,
                Some(&caller_pk),
                &policy,
                &st,
            )
        };
        self.persist_townsquare_chat_state_if_configured(trace_id)?;

        serde_json::to_string(&dto)
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    pub(crate) fn send_group_chat_message_inner(
        &self,
        group_id_raw: &str,
        content_raw: &str,
        image_url_raw: Option<&str>,
        image_sha256_raw: Option<&str>,
        image_mime_raw: Option<&str>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let group_id = validate_entity_id(
            group_id_raw.trim().trim_start_matches('#'),
            "group_id",
            trace_id,
        )?;
        let sender_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let (active_comm, known_private_origins) = {
            let c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (c_guard.active(), c_guard.known_private_origins())
        };
        if active_comm.relay_url.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before sending group chat messages"));
        }
        if active_comm.role == CommunityRole::Tourist {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("tourist role cannot send group chat messages"));
        }

        let has_any_image_field =
            image_url_raw.is_some() || image_sha256_raw.is_some() || image_mime_raw.is_some();

        let trimmed = content_raw.trim();
        if trimmed.len() > MAX_PRIVATE_DM_BYTES {
            return Err(
                DomainError::new(ErrorCode::WalletInvoiceMalformed, "app-runtime", trace_id)
                    .with_detail("group chat message content must be <= 4096 bytes"),
            );
        }
        if !trimmed.is_empty() {
            // SEC-T4-07: Enforce raw-HTML/script & BiDi/control hygiene on group chat message body
            reject_raw_html_or_script(trimmed, trace_id)?;
            if has_forbidden_body_control_or_bidi(trimmed) {
                return Err(
                    DomainError::new(ErrorCode::WalletInvoiceMalformed, "app-runtime", trace_id)
                        .with_detail(
                            "group chat message content contains forbidden control or BiDi characters",
                        ),
                );
            }
            if contains_gps_pattern(&trimmed.to_ascii_lowercase()) {
                return Err(
                    DomainError::new(ErrorCode::ZeroGpsViolation, "app-runtime", trace_id)
                        .with_detail("group chat message violates Zero-GPS policy"),
                );
            }
        }

        let priv_refs: Vec<&str> = known_private_origins.iter().map(String::as_str).collect();
        let now = self.security.now_unix();

        let (policy, stored_group_opt) = {
            let st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let pol = self.build_channel_acl_policy(
                &active_comm.community_id,
                active_comm.role,
                Some(&sender_pk),
                &st,
            );
            (pol, st.groups.get(&group_id).cloned())
        };

        let msg_dto = if let Some(group) = stored_group_opt {
            if group.is_archived {
                return Err(DomainError::new(
                    ErrorCode::RelayChannelAclDenied,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("cannot send messages to an archived group"));
            }
            if !group.member_pubkeys.iter().any(|m| m == &sender_pk) {
                return Err(DomainError::new(
                    ErrorCode::RelayChannelAclDenied,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("caller is not a member of this group"));
            }

            if group.kind == "private_e2ee" {
                // ADR-0006 §14.4: Plaintext Blossom photo attachments are STRICTLY forbidden in private_e2ee!
                if has_any_image_field {
                    return Err(DomainError::new(
                        ErrorCode::BlossomClassB2PlaintextBlocked,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail(
                        "plaintext Blossom photos are strictly blocked on private_e2ee groups",
                    ));
                }
                if trimmed.is_empty() {
                    return Err(DomainError::new(
                        ErrorCode::WalletInvoiceMalformed,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("group chat message content must be 1..=4096 bytes"));
                }
                // CR Important #5 / Minor #16: Group creation enforces 3..=25; sending allows >= 2
                // so a 3-person group still functions cleanly if 1 member leaves!
                let mut unique = BTreeSet::new();
                unique.insert(sender_pk.clone());
                for pk in &group.member_pubkeys {
                    if !is_canonical_hex64(pk) {
                        return Err(DomainError::new(
                            ErrorCode::RelayChannelAclDenied,
                            "app-runtime",
                            trace_id,
                        )
                        .with_detail(
                            "private_e2ee participant must be canonical 64-char lowercase hex",
                        ));
                    }
                    unique.insert(pk.clone());
                }
                if unique.len() < 2 || unique.len() > NIP17_MAX_GROUP_PARTICIPANTS {
                    return Err(DomainError::new(
                        ErrorCode::RelayChannelAclDenied,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail(
                        "private_e2ee group send requires 2..=25 unique valid participants",
                    ));
                }
                let participants: Vec<String> = unique.into_iter().collect();

                // Build canonical unsigned NIP-17 kind:14 rumor carrying group `h`, `subject`, and all `p` tags
                let mut rumor_tags: Vec<Vec<String>> = vec![
                    vec!["h".to_string(), group.group_id.clone()],
                    vec!["subject".to_string(), group.name.clone()],
                ];
                for pk in &participants {
                    rumor_tags.push(vec!["p".to_string(), pk.clone()]);
                }
                let rumor = build_unsigned_nip59_rumor(
                    &sender_pk,
                    now,
                    14,
                    rumor_tags,
                    trimmed.to_string(),
                );
                enforce_zero_gps_on_event(&rumor, trace_id)?;

                // Emit individual real NIP-44 v2 / NIP-59 single-`p`-tag `kind:1059` gift wrap per participant
                // (including self for cross-restart self-copy sync — `CRIT-02`, `SEC-P4S1-04`!)
                let mut gift_wraps = Vec::with_capacity(participants.len());
                for rcpt_pk in &participants {
                    let wrap = self.security.create_nip59_gift_wrap(
                        &rumor,
                        rcpt_pk,
                        now,
                        self.entropy.as_ref(),
                        trace_id,
                    )?;
                    validate_outbound_scope(
                        &wrap,
                        RelayScope::LocalCommunity,
                        RelayScope::LocalCommunity,
                        &priv_refs,
                        trace_id,
                    )?;
                    let _ = self.enqueue_signed_event_to_outbox(
                        RelayScope::LocalCommunity,
                        &active_comm.relay_url,
                        wrap.clone(),
                        trace_id,
                    )?;
                    gift_wraps.push(wrap);
                }
                let primary_event = gift_wraps.first().cloned().ok_or_else(|| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                })?;
                GroupChatMessageDto {
                    id: primary_event.id.clone(),
                    group_id: group.group_id.clone(),
                    sender_pubkey: sender_pk,
                    content: trimmed.to_string(),
                    created_at_unix: now,
                    protocol: "nip17".to_string(),
                    protocol_label: "Private Group · E2EE".to_string(),
                    event: primary_event,
                    gift_wraps,
                    image_url: None,
                    image_sha256: None,
                    image_mime: None,
                }
            } else {
                // `community_nip29`
                check_channel_write(&group.group_id, &[active_comm.role], &policy, trace_id)?;
                let validated_image = if has_any_image_field {
                    Some(validate_group_chat_image_attachment(
                        image_url_raw,
                        image_sha256_raw,
                        image_mime_raw,
                        &active_comm.blossom_url,
                        trace_id,
                    )?)
                } else {
                    None
                };
                if trimmed.is_empty() && validated_image.is_none() {
                    return Err(DomainError::new(
                        ErrorCode::WalletInvoiceMalformed,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("group chat message content must be 1..=4096 bytes"));
                }
                let mut tags = vec![
                    vec!["-".to_string()],
                    vec!["h".to_string(), group.group_id.clone()],
                ];
                let (image_url, image_sha256, image_mime) = match validated_image {
                    Some((u, s, m)) => {
                        tags.push(vec![
                            "imeta".to_string(),
                            format!("url {u}"),
                            format!("m {m}"),
                            format!("x {s}"),
                        ]);
                        (Some(u), Some(s), Some(m))
                    }
                    None => (None, None, None),
                };
                let candidate = NostrEventEnvelope {
                    id: String::new(),
                    pubkey: sender_pk.clone(),
                    created_at: now,
                    kind: KIND_NIP29_CHAT_MESSAGE,
                    tags: tags.clone(),
                    content: trimmed.to_string(),
                    sig: String::new(),
                };
                check_community_event_write(&candidate, &[active_comm.role], &policy, trace_id)?;
                let signed = self.security.sign_and_validate_egress_event_for_slot(
                    ProfileSlot::Personal,
                    RelayScope::LocalCommunity,
                    RelayScope::LocalCommunity,
                    &priv_refs,
                    KIND_NIP29_CHAT_MESSAGE,
                    tags,
                    trimmed.to_string(),
                    self.entropy.as_ref(),
                    trace_id,
                )?;
                let _ = self.enqueue_signed_event_to_outbox(
                    RelayScope::LocalCommunity,
                    &active_comm.relay_url,
                    signed.clone(),
                    trace_id,
                )?;
                self.record_and_persist_local_event_cache(&signed, trace_id)?;
                GroupChatMessageDto {
                    id: signed.id.clone(),
                    group_id: group.group_id.clone(),
                    sender_pubkey: sender_pk,
                    content: trimmed.to_string(),
                    created_at_unix: now,
                    protocol: "nip29".to_string(),
                    protocol_label: "Community Group".to_string(),
                    event: signed,
                    gift_wraps: Vec::new(),
                    image_url,
                    image_sha256,
                    image_mime,
                }
            }
        } else if is_official_role_channel_slug(&group_id) {
            check_channel_write(&group_id, &[active_comm.role], &policy, trace_id)?;
            let validated_image = if has_any_image_field {
                Some(validate_group_chat_image_attachment(
                    image_url_raw,
                    image_sha256_raw,
                    image_mime_raw,
                    &active_comm.blossom_url,
                    trace_id,
                )?)
            } else {
                None
            };
            if trimmed.is_empty() && validated_image.is_none() {
                return Err(DomainError::new(
                    ErrorCode::WalletInvoiceMalformed,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("group chat message content must be 1..=4096 bytes"));
            }
            let mut tags = vec![
                vec!["-".to_string()],
                vec!["h".to_string(), group_id.clone()],
            ];
            let (image_url, image_sha256, image_mime) = match validated_image {
                Some((u, s, m)) => {
                    tags.push(vec![
                        "imeta".to_string(),
                        format!("url {u}"),
                        format!("m {m}"),
                        format!("x {s}"),
                    ]);
                    (Some(u), Some(s), Some(m))
                }
                None => (None, None, None),
            };
            let candidate = NostrEventEnvelope {
                id: String::new(),
                pubkey: sender_pk.clone(),
                created_at: now,
                kind: KIND_NIP29_CHAT_MESSAGE,
                tags: tags.clone(),
                content: trimmed.to_string(),
                sig: String::new(),
            };
            check_community_event_write(&candidate, &[active_comm.role], &policy, trace_id)?;
            let signed = self.security.sign_and_validate_egress_event_for_slot(
                ProfileSlot::Personal,
                RelayScope::LocalCommunity,
                RelayScope::LocalCommunity,
                &priv_refs,
                KIND_NIP29_CHAT_MESSAGE,
                tags,
                trimmed.to_string(),
                self.entropy.as_ref(),
                trace_id,
            )?;
            let _ = self.enqueue_signed_event_to_outbox(
                RelayScope::LocalCommunity,
                &active_comm.relay_url,
                signed.clone(),
                trace_id,
            )?;
            self.record_and_persist_local_event_cache(&signed, trace_id)?;
            GroupChatMessageDto {
                id: signed.id.clone(),
                group_id: group_id.clone(),
                sender_pubkey: sender_pk,
                content: trimmed.to_string(),
                created_at_unix: now,
                protocol: "nip29".to_string(),
                protocol_label: "Role Group".to_string(),
                event: signed,
                gift_wraps: Vec::new(),
                image_url,
                image_sha256,
                image_mime,
            }
        } else {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("unknown or unauthorized chat group"));
        };

        {
            let mut st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let list = st.group_messages.entry(group_id.clone()).or_default();
            list.push(msg_dto.clone());
            while list.len() > MAX_GROUP_MESSAGES_PER_GROUP {
                let mut evicted = list.remove(0);
                evicted.zeroize_fields();
            }
            let entry = st.chat_last_read_unix.entry(group_id).or_insert(0);
            if now > *entry {
                *entry = now;
            }
        }
        self.persist_townsquare_chat_state_if_configured(trace_id)?;

        serde_json::to_string(&msg_dto)
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    pub(crate) fn load_group_chat_messages_inner(
        &self,
        group_id_raw: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let group_id = validate_entity_id(
            group_id_raw.trim().trim_start_matches('#'),
            "group_id",
            trace_id,
        )?;
        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        if active_comm.role == CommunityRole::Tourist {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("tourist role is denied read access to role and community groups"));
        }
        let own_pk = self.security.loaded_vault_pubkey(trace_id).ok();

        let messages: Vec<GroupChatMessageDto> = {
            let st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let policy = self.build_channel_acl_policy(
                &active_comm.community_id,
                active_comm.role,
                own_pk.as_deref(),
                &st,
            );
            if let Some(group) = st.groups.get(&group_id) {
                if group.kind == "private_e2ee" {
                    let is_member = own_pk
                        .as_deref()
                        .is_some_and(|pk| group.member_pubkeys.iter().any(|m| m == pk));
                    if !is_member {
                        return Err(DomainError::new(
                            ErrorCode::RelayChannelAclDenied,
                            "app-runtime",
                            trace_id,
                        )
                        .with_detail(
                            "private_e2ee group messages are restricted strictly to participants",
                        ));
                    }
                } else {
                    check_channel_read(&group.group_id, &[active_comm.role], &policy, trace_id)?;
                }
            } else if is_official_role_channel_slug(&group_id) {
                check_channel_read(&group_id, &[active_comm.role], &policy, trace_id)?;
            } else {
                return Err(DomainError::new(
                    ErrorCode::RelayChannelAclDenied,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("unknown or unauthorized chat group"));
            }
            st.group_messages
                .get(&group_id)
                .map(|list| {
                    list.iter()
                        .filter(|m| !st.muted_pubkeys.contains(&m.sender_pubkey))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default()
        };

        serde_json::to_string(&serde_json::json!({
            "group_id": group_id,
            "messages": messages,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    pub(crate) fn archive_chat_group_inner(
        &self,
        group_id_raw: &str,
        reason_raw: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let group_id = validate_entity_id(
            group_id_raw.trim().trim_start_matches('#'),
            "group_id",
            trace_id,
        )?;
        let actor_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        // SEC-T4-02: Tourist is unconditionally denied archiving any chat group!
        if active_comm.role == CommunityRole::Tourist {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("tourist role cannot archive chat groups"));
        }
        let reason = validate_clean_text_field(
            reason_raw,
            1,
            MAX_MODERATION_REASON_CHARS,
            "archive reason",
            trace_id,
        )?;
        let now = self.security.now_unix();

        let dto = {
            let mut st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let group = st.groups.get_mut(&group_id).ok_or_else(|| {
                DomainError::new(ErrorCode::RelayChannelAclDenied, "app-runtime", trace_id)
                    .with_detail("group not found or cannot be archived")
            })?;
            // SEC-T4-02: Only community_nip29 groups may be archived; private_e2ee cannot be archived!
            if group.kind != "community_nip29" {
                return Err(DomainError::new(
                    ErrorCode::RelayChannelAclDenied,
                    "app-runtime",
                    trace_id,
                )
                .with_detail(
                    "only community_nip29 groups may be archived; private_e2ee groups cannot be archived",
                ));
            }
            let is_creator = group.creator_pubkey == actor_pk;
            if !(active_comm.role.is_steward() || is_creator) {
                return Err(DomainError::new(
                    ErrorCode::RelayChannelAclDenied,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("caller lacks permission to archive this chat group"));
            }
            group.is_archived = true;
            group.archive_reason = Some(reason.clone());
            let _audit = append_moderation_audit_entry(
                &mut st.moderation_audit_entries,
                "archive_group",
                &group_id,
                &actor_pk,
                &reason,
                now,
            );
            let policy = self.build_channel_acl_policy(
                &active_comm.community_id,
                active_comm.role,
                Some(&actor_pk),
                &st,
            );
            let updated = st.groups.get(&group_id).ok_or_else(|| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            self.project_single_group_dto_locked(
                updated,
                active_comm.role,
                Some(&actor_pk),
                &policy,
                &st,
            )
        };
        // C6 / SEC-SB-02: Broadcast archived NIP-29 Community Group metadata bound to creator
        // (`d = kijiji/group/<slug>/<creator_pubkey>`).
        if dto.kind == "community_nip29" && !active_comm.relay_url.is_empty() {
            if let Some(ref slug) = dto.slug {
                let bound_creator_pk = dto
                    .creator_pubkey
                    .as_deref()
                    .filter(|pk| is_canonical_hex64(pk))
                    .unwrap_or(actor_pk.as_str());
                let known_priv = self.known_private_origins_snapshot();
                let priv_refs: Vec<&str> = known_priv.iter().map(String::as_str).collect();
                let meta_payload = serde_json::json!({
                    "slug": slug,
                    "name": dto.name,
                    "description": dto.description,
                    "access_mode": dto.visibility,
                    "archived": true,
                    "archive_reason": dto.archive_reason,
                    "creator_pubkey": bound_creator_pk,
                    "updated_at_unix": now,
                })
                .to_string();
                let meta_ev = self.security.sign_and_validate_egress_event_for_slot(
                    ProfileSlot::Personal,
                    RelayScope::LocalCommunity,
                    RelayScope::LocalCommunity,
                    &priv_refs,
                    KIND_APP_SPECIFIC_DATA,
                    vec![
                        vec!["-".to_string()],
                        vec![
                            "d".to_string(),
                            format!("{GROUP_METADATA_D_TAG_PREFIX}{slug}/{bound_creator_pk}"),
                        ],
                    ],
                    meta_payload,
                    self.entropy.as_ref(),
                    trace_id,
                )?;
                let _ = self.enqueue_signed_event_to_outbox(
                    RelayScope::LocalCommunity,
                    &active_comm.relay_url,
                    meta_ev,
                    trace_id,
                )?;
            }
        }
        self.persist_townsquare_chat_state_if_configured(trace_id)?;

        serde_json::to_string(&dto)
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    pub(crate) fn mark_chat_read_inner(
        &self,
        thread_id_raw: &str,
        _read_at_unix: Option<i64>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let thread_id = validate_entity_id(
            thread_id_raw.trim().trim_start_matches('#'),
            "thread_id",
            trace_id,
        )?;
        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        let own_pk = self.security.loaded_vault_pubkey(trace_id).ok();
        let now = self.security.now_unix();

        // CR Important #5: Advance read cursor to max(existing, now, max_msg_ts_in_thread) so
        // slightly future-skewed messages (up to now + 600s) clear immediately!
        let max_dm_ts = self
            .private_dms
            .lock()
            .ok()
            .and_then(|dms| {
                dms.iter()
                    .filter(|dm| {
                        dm.sender_pubkey == thread_id || dm.recipient_pubkey == thread_id
                    })
                    .map(|dm| dm.timestamp_unix)
                    .max()
            })
            .unwrap_or(0);

        let (unread_counts, total_unread) = {
            let mut st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let max_group_ts = st
                .group_messages
                .get(&thread_id)
                .and_then(|msgs| msgs.iter().map(|m| m.created_at_unix).max())
                .unwrap_or(0);
            // SEC-SB-04: Clamp read cursor to `<= now + 600s` so no future-skewed timestamp can ever lock unread counts!
            let max_allowed_cursor = now.saturating_add(MAX_SYNC_WATERMARK_FUTURE_SKEW_SECS);
            let max_msg_ts = max_dm_ts.max(max_group_ts).min(max_allowed_cursor);
            let entry = st.chat_last_read_unix.entry(thread_id.clone()).or_insert(0);
            *entry = (*entry).min(max_allowed_cursor).max(now).max(max_msg_ts);

            let policy = self.build_channel_acl_policy(
                &active_comm.community_id,
                active_comm.role,
                own_pk.as_deref(),
                &st,
            );
            let groups = self.project_visible_chat_groups_locked(
                &active_comm.community_id,
                active_comm.role,
                own_pk.as_deref(),
                &policy,
                &st,
            );
            let joined_active_ids: Vec<String> = groups
                .iter()
                .filter(|g| g.is_joined && !g.is_archived)
                .map(|g| g.group_id.clone())
                .collect();
            self.compute_unread_counts_locked(own_pk.as_deref(), &joined_active_ids, &st)
        };
        self.persist_townsquare_chat_state_if_configured(trace_id)?;

        serde_json::to_string(&serde_json::json!({
            "thread_id": thread_id,
            "unread_counts": unread_counts,
            "total_unread": total_unread,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    /// Batched, bounded Townsquare engagement (`kinds: [1, 6, 7, 9735]`) & quoted-note (`kind:1` + `kind:0`)
    /// hydration (`ADR-0006` §19.3 #1, `R-10`, `R-14`, `SEC-SJ-06`, `0` new C-ABI exports):
    /// - Caps `event_ids <= 40`, `quoted_event_ids <= 20`, `<= 5` relays, `<= 1_000` global events, `8 s` deadline.
    /// - Pre-egress `NEG-01` firewall unconditionally drops any local private event ID before any `PublicInternational` REQ.
    /// - Verifies BIP-340 sigs, Zero-GPS, `["-"]` drop on Public, scope-correct `kind:9735` anti-spoofing,
    ///   Local `can_read_event` + muted/banned + Classroom `kind:30023` mutual exclusion, `max_quote_depth = 1`,
    ///   `content_preview <= 280`, strict scope-bound `author_picture_url` validation, and `session_epoch` commit re-check!
    pub(crate) fn hydrate_townsquare_engagement_inner(
        &self,
        scope: RelayScope,
        raw_event_ids: &[String],
        raw_quoted_ids: &[String],
        trace_id: &str,
    ) -> Result<String, DomainError> {
        self.ensure_authenticated_session(trace_id)?;
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        let now = self.security.now_unix();
        let own_pk = self.security.loaded_vault_pubkey(trace_id).ok();

        let (active_comm, active_roles, known_priv_origins) = {
            let g = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (g.active(), g.active_roles(), g.known_private_origins())
        };
        let known_priv_hosts = self.known_private_hosts_snapshot();

        // Collect all local private event IDs for pre-egress `NEG-01` firewall on PublicInternational
        let local_private_ids: HashSet<String> = if scope == RelayScope::PublicInternational {
            let mut set = HashSet::new();
            if let Ok(feed) = self.townsquare_feed.lock() {
                for (sc, ev) in feed.iter() {
                    if *sc == RelayScope::LocalCommunity {
                        set.insert(ev.id.clone());
                    }
                }
            }
            if let Ok(cache) = self.cached_local_events.lock() {
                for ev in cache.iter() {
                    set.insert(ev.id.clone());
                }
            }
            if let Ok(cls) = self.classroom.lock() {
                for courses in cls.syllabi_by_community.values() {
                    for ev in courses.values() {
                        set.insert(ev.id.clone());
                    }
                }
                for lessons in cls.lessons_by_community.values() {
                    for ev in lessons.values() {
                        set.insert(ev.id.clone());
                    }
                }
            }
            if let Ok(mk) = self.market_listings.lock() {
                for item in mk.iter() {
                    set.insert(item.id.clone());
                }
            }
            set
        } else {
            HashSet::new()
        };

        let mut clean_event_ids: Vec<String> = Vec::new();
        for raw in raw_event_ids {
            let norm = raw.trim().to_ascii_lowercase();
            if is_canonical_hex64(&norm)
                && !local_private_ids.contains(&norm)
                && !clean_event_ids.contains(&norm)
            {
                clean_event_ids.push(norm);
                if clean_event_ids.len() >= TOWNSQUARE_ENGAGEMENT_MAX_EVENT_IDS {
                    break;
                }
            }
        }
        let mut clean_quoted_ids: Vec<String> = Vec::new();
        for raw in raw_quoted_ids {
            let norm = raw.trim().to_ascii_lowercase();
            if is_canonical_hex64(&norm)
                && !local_private_ids.contains(&norm)
                && !clean_quoted_ids.contains(&norm)
            {
                clean_quoted_ids.push(norm);
                if clean_quoted_ids.len() >= TOWNSQUARE_ENGAGEMENT_MAX_QUOTED_IDS {
                    break;
                }
            }
        }

        // Determine scope-strict target relays
        let (target_relays, nip42_signer_opt) = match scope {
            RelayScope::PublicInternational => {
                let configured_pub = self
                    .public_relays
                    .lock()
                    .map(|g| g.relay_urls.clone())
                    .unwrap_or_default();
                let priv_hosts: Vec<String> = known_priv_origins
                    .iter()
                    .filter_map(|o| {
                        adapter_relay_sync::extract_canonical_wss_host_port(o, trace_id)
                            .ok()
                            .map(|(h, _)| h)
                    })
                    .collect();
                let clean: Vec<String> = configured_pub
                    .into_iter()
                    .filter(|u| {
                        adapter_relay_sync::validate_public_wss_url(u, trace_id).is_ok()
                            && adapter_relay_sync::extract_canonical_wss_host_port(u, trace_id)
                                .ok()
                                .is_some_and(|(h, _)| !priv_hosts.contains(&h))
                    })
                    .take(TOWNSQUARE_ENGAGEMENT_MAX_RELAYS)
                    .collect();
                (clean, None)
            }
            RelayScope::LocalCommunity => {
                if active_comm.community_id.is_empty() || active_comm.relay_url.is_empty() {
                    (Vec::new(), None)
                } else {
                    (
                        vec![active_comm.relay_url.clone()],
                        Some(self.make_nip42_signer(trace_id)),
                    )
                }
            }
        };

        // Fetch batched wire engagement & quoted notes when target relays are configured
        let wire_batch = if !target_relays.is_empty()
            && (!clean_event_ids.is_empty() || !clean_quoted_ids.is_empty())
        {
            let cancel_rx = self.cancel_tx.subscribe();
            self.ensure_epoch_unchanged(epoch, trace_id)?;
            let net = Arc::clone(&self.network);
            let relays_owned = target_relays;
            let priv_owned = known_priv_origins.clone();
            let ev_ids_owned = clean_event_ids.clone();
            let q_ids_owned = clean_quoted_ids.clone();
            let tid = trace_id.to_string();
            self.run_async(trace_id, async move {
                net.fetch_townsquare_engagement_batch(
                    scope,
                    &relays_owned,
                    &priv_owned,
                    &ev_ids_owned,
                    &q_ids_owned,
                    nip42_signer_opt,
                    cancel_rx,
                    &tid,
                )
                .await
            })
            .unwrap_or_default()
        } else {
            super::network::TownsquareEngagementWireBatch::default()
        };

        // SEC-SJ-06: Re-verify `session_epoch` strictly BEFORE committing any hydrated data!
        self.ensure_epoch_unchanged(epoch, trace_id)?;

        let clean_event_set: HashSet<&str> =
            clean_event_ids.iter().map(String::as_str).collect();
        let clean_quoted_set: HashSet<&str> =
            clean_quoted_ids.iter().map(String::as_str).collect();
        let max_created_at = now.saturating_add(MAX_SYNC_WATERMARK_FUTURE_SKEW_SECS);

        let (muted_pubkeys, hidden_post_ids, local_policy_opt) = {
            let st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let pol = if scope == RelayScope::LocalCommunity {
                Some(self.build_channel_acl_policy(
                    &active_comm.community_id,
                    active_comm.role,
                    own_pk.as_deref(),
                    &st,
                ))
            } else {
                None
            };
            (st.muted_pubkeys.clone(), st.hidden_post_ids.clone(), pol)
        };

        // Process remote engagement events (strictly <= 1_000, BIP-340 + scope + ACL verified)
        for ev in wire_batch
            .engagement_events
            .into_iter()
            .take(TOWNSQUARE_ENGAGEMENT_MAX_EVENTS)
        {
            if !is_canonical_hex64(&ev.id)
                || !is_canonical_hex64(&ev.pubkey)
                || ev.created_at > max_created_at
            {
                continue;
            }
            if verify_nostr_event_signature(&ev, trace_id).is_err()
                || enforce_zero_gps_on_event(&ev, trace_id).is_err()
            {
                continue;
            }
            match scope {
                RelayScope::PublicInternational => {
                    if ev.has_nip70_protected_tag() || ev.first_tag_value("h").is_some() {
                        continue;
                    }
                    if ev
                        .tag_values("e")
                        .iter()
                        .any(|eid| local_private_ids.contains(&eid.to_ascii_lowercase()))
                    {
                        continue;
                    }
                }
                RelayScope::LocalCommunity => {
                    if ev.kind != KIND_ZAP_RECEIPT && !ev.has_nip70_protected_tag() {
                        continue;
                    }
                    if muted_pubkeys.contains(&ev.pubkey) || hidden_post_ids.contains(&ev.id) {
                        continue;
                    }
                    if let Some(ref pol) = local_policy_opt {
                        if !can_read_event(&ev, &active_roles, pol) {
                            continue;
                        }
                    }
                }
            }
            let targets_requested = ev
                .tag_values("e")
                .iter()
                .any(|eid| clean_event_set.contains(eid.to_ascii_lowercase().as_str()));
            if !targets_requested && ev.kind != KIND_ZAP_RECEIPT {
                continue;
            }

            match ev.kind {
                1 => {
                    if scope == RelayScope::PublicInternational
                        && !is_readable_public_international_note(&ev)
                    {
                        continue;
                    }
                    let _ = self.ingest_synced_reply_kind1(scope, &ev, trace_id);
                }
                KIND_REPOST => {
                    let _ = self.ingest_synced_repost_kind6(scope, &ev, trace_id);
                }
                KIND_REACTION => {
                    let _ = self.ingest_synced_reaction_kind7(scope, &ev, trace_id);
                }
                KIND_ZAP_RECEIPT => {
                    let _ = self.ingest_synced_zap_receipt_9735(scope, &ev, trace_id);
                }
                _ => {}
            }
        }

        // Build scope-isolated temporary author metadata lookup from verified `kind:0` batch
        let mut fetched_quoted_profiles: BTreeMap<String, (String, Option<String>)> =
            BTreeMap::new();
        for prof_ev in wire_batch
            .quoted_author_profiles
            .into_iter()
            .take(TOWNSQUARE_ENGAGEMENT_MAX_QUOTED_IDS)
        {
            if prof_ev.kind != 0
                || !is_canonical_hex64(&prof_ev.pubkey)
                || verify_nostr_event_signature(&prof_ev, trace_id).is_err()
                || enforce_zero_gps_on_event(&prof_ev, trace_id).is_err()
            {
                continue;
            }
            if scope == RelayScope::PublicInternational && prof_ev.has_nip70_protected_tag() {
                continue;
            }
            if scope == RelayScope::LocalCommunity && !prof_ev.has_nip70_protected_tag() {
                continue;
            }
            let Ok(val) = serde_json::from_str::<serde_json::Value>(&prof_ev.content) else {
                continue;
            };
            let Some(obj) = val.as_object() else {
                continue;
            };
            let raw_name = obj
                .get("display_name")
                .or_else(|| obj.get("name"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| {
                    !s.is_empty()
                        && s.chars().count() <= 64
                        && !has_forbidden_control_or_bidi(s, false)
                        && reject_raw_html_or_script(s, trace_id).is_ok()
                })
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("{}…", &prof_ev.pubkey[..8]));
            let raw_pic = obj
                .get("picture")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let validated_pic = match (scope, raw_pic) {
                (RelayScope::PublicInternational, Some(u)) => {
                    validate_international_profile_media_url(u, &known_priv_hosts, trace_id)
                }
                (RelayScope::LocalCommunity, Some(u)) => {
                    validate_pinned_community_blossom_url(u, &active_comm.blossom_url, trace_id)
                }
                (_, None) => None,
            };
            fetched_quoted_profiles.insert(prof_ev.pubkey.clone(), (raw_name, validated_pic));
            let _ = self.ingest_synced_profile_metadata_kind0(scope, &prof_ev, trace_id);
        }

        // Gather candidate quoted notes strictly from `wire_batch.quoted_notes` + scope-matching local RAM feed
        let mut candidate_quotes: Vec<NostrEventEnvelope> = wire_batch.quoted_notes;
        if let Ok(feed) = self.townsquare_feed.lock() {
            for (sc, ev) in feed.iter() {
                if *sc == scope
                    && ev.kind == 1
                    && clean_quoted_set.contains(ev.id.as_str())
                    && !candidate_quotes.iter().any(|existing| existing.id == ev.id)
                {
                    candidate_quotes.push(ev.clone());
                }
            }
        }

        // Project strictly validated quoted notes (`max_quote_depth = 1`, `<= 280` chars plain text)
        let mut quoted_notes: BTreeMap<String, QuotedNoteSummaryDto> = BTreeMap::new();
        {
            let p_guard = self.profiles.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            for q_ev in candidate_quotes {
                if quoted_notes.len() >= TOWNSQUARE_ENGAGEMENT_MAX_QUOTED_IDS {
                    break;
                }
                if q_ev.kind != 1
                    || !clean_quoted_set.contains(q_ev.id.as_str())
                    || quoted_notes.contains_key(&q_ev.id)
                    || !is_canonical_hex64(&q_ev.pubkey)
                    || q_ev.created_at > max_created_at
                {
                    continue;
                }
                if verify_nostr_event_signature(&q_ev, trace_id).is_err()
                    || enforce_zero_gps_on_event(&q_ev, trace_id).is_err()
                    || reject_raw_html_or_script(&q_ev.content, trace_id).is_err()
                    || has_forbidden_control_or_bidi(&q_ev.content, true)
                {
                    continue;
                }
                match scope {
                    RelayScope::PublicInternational => {
                        if q_ev.has_nip70_protected_tag()
                            || q_ev.first_tag_value("h").is_some()
                            || !is_readable_public_international_note(&q_ev)
                        {
                            continue;
                        }
                    }
                    RelayScope::LocalCommunity => {
                        if !q_ev.has_nip70_protected_tag()
                            || muted_pubkeys.contains(&q_ev.pubkey)
                            || hidden_post_ids.contains(&q_ev.id)
                        {
                            continue;
                        }
                        if let Some(ref pol) = local_policy_opt {
                            if !can_read_event(&q_ev, &active_roles, pol) {
                                continue;
                            }
                        }
                    }
                }

                // Resolve author name + strictly scope-validated avatar URL (`NEG-01`, `SEC-SJ-06`)
                let (author_name, author_picture_url) =
                    if let Some((n, pic)) = fetched_quoted_profiles.get(&q_ev.pubkey) {
                        (n.clone(), pic.clone())
                    } else {
                        match scope {
                            RelayScope::PublicInternational => {
                                if let Some(rec) = p_guard.international_profiles.get(&q_ev.pubkey)
                                {
                                    let name = if !rec.display_name.trim().is_empty() {
                                        rec.display_name.clone()
                                    } else if !rec.name.trim().is_empty() {
                                        rec.name.clone()
                                    } else {
                                        format!("{}…", &q_ev.pubkey[..8])
                                    };
                                    let pic = rec.picture.as_deref().and_then(|u| {
                                        validate_international_profile_media_url(
                                            u,
                                            &known_priv_hosts,
                                            trace_id,
                                        )
                                    });
                                    (name, pic)
                                } else {
                                    (format!("{}…", &q_ev.pubkey[..8]), None)
                                }
                            }
                            RelayScope::LocalCommunity => {
                                if let Some(rec) = p_guard.synced_by_pubkey.get(&q_ev.pubkey) {
                                    let name = if !rec.display_name.trim().is_empty() {
                                        rec.display_name.clone()
                                    } else if !rec.name.trim().is_empty() {
                                        rec.name.clone()
                                    } else {
                                        format!("{}…", &q_ev.pubkey[..8])
                                    };
                                    let pic = rec.picture.as_deref().and_then(|u| {
                                        validate_pinned_community_blossom_url(
                                            u,
                                            &active_comm.blossom_url,
                                            trace_id,
                                        )
                                    });
                                    (name, pic)
                                } else {
                                    (format!("{}…", &q_ev.pubkey[..8]), None)
                                }
                            }
                        }
                    };

                let content_preview: String = q_ev.content.trim().chars().take(280).collect();
                quoted_notes.insert(
                    q_ev.id.clone(),
                    QuotedNoteSummaryDto {
                        event_id: q_ev.id,
                        pubkey: q_ev.pubkey,
                        author_name,
                        author_picture_url,
                        content_preview,
                        created_at: q_ev.created_at,
                    },
                );
            }
        }

        // Project scope-isolated engagement counts for all requested `clean_event_ids`
        let mut engagement: BTreeMap<String, TownsquareEngagementCountsDto> = BTreeMap::new();
        {
            let st = self.townsquare_chat.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let zap_map = match scope {
                RelayScope::LocalCommunity => &st.zap_totals_sats_local,
                RelayScope::PublicInternational => &st.zap_totals_sats_public,
            };
            for eid in &clean_event_ids {
                let reply_count = st
                    .townsquare_replies
                    .get(eid)
                    .map(|list| {
                        list.iter()
                            .filter(|(sc, ev)| {
                                *sc == scope && !st.muted_pubkeys.contains(&ev.pubkey)
                            })
                            .count() as u64
                    })
                    .unwrap_or(0);
                let repost_count = st.repost_counts.get(eid).copied().unwrap_or(0);
                let like_count = st.like_counts.get(eid).copied().unwrap_or(0);
                let zap_total_sats = zap_map.get(eid).copied().unwrap_or(0);
                engagement.insert(
                    eid.clone(),
                    TownsquareEngagementCountsDto {
                        reply_count,
                        repost_count,
                        like_count,
                        zap_total_sats,
                    },
                );
            }
        }

        let scope_str = match scope {
            RelayScope::LocalCommunity => "local_community",
            RelayScope::PublicInternational => "public_international",
        };
        serde_json::to_string(&HydrateTownsquareEngagementResponseDto {
            scope: scope_str.to_string(),
            engagement,
            quoted_notes,
        })
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }
}

/// Per-note aggregated engagement counts returned by `HydrateTownsquareEngagement` (`ADR-0006` §19.3 #1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TownsquareEngagementCountsDto {
    pub reply_count: u64,
    pub repost_count: u64,
    pub like_count: u64,
    pub zap_total_sats: u64,
}

/// Validated depth-1 quoted note summary returned by `HydrateTownsquareEngagement` (`ADR-0006` §19.3 #1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotedNoteSummaryDto {
    pub event_id: String,
    pub pubkey: String,
    pub author_name: String,
    pub author_picture_url: Option<String>,
    pub content_preview: String,
    pub created_at: i64,
}

/// Wire response DTO for `RuntimeCommand::HydrateTownsquareEngagement` (`ADR-0006` §19.3 #1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydrateTownsquareEngagementResponseDto {
    pub scope: String,
    pub engagement: BTreeMap<String, TownsquareEngagementCountsDto>,
    pub quoted_notes: BTreeMap<String, QuotedNoteSummaryDto>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{
        network::DisabledLiveNetworkTransport, queries::PrivateDmRecordDto, RedactedMskHex,
        RuntimeCommand, RuntimeCommandResponse, DEFAULT_KILIFI_INVITE_CODE,
        KILIFI_COMMUNITY_RELAY_URL,
    };
    use core_custody::verify_nostr_event_signature;
    use core_ports::ClockPort;
    use k256::schnorr::SigningKey;
    use std::sync::Arc;
    use test_doubles::{SeededDeterministicRng, VirtualClock};

    fn mk_runtime(
        now: i64,
        seed: u64,
    ) -> (
        AppRuntime,
        Arc<VirtualClock>,
        Arc<SeededDeterministicRng>,
        String,
    ) {
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(seed));
        let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let pk = rt
            .provision_native_account(rng.as_ref(), "123456", "t-prov")
            .unwrap();
        (rt, clock, rng, pk)
    }

    fn sign_test_ev(
        sk_byte: u8,
        created_at: i64,
        kind: u16,
        tags: Vec<Vec<String>>,
        content: String,
    ) -> NostrEventEnvelope {
        let sk_bytes = [sk_byte; 32];
        let sk = SigningKey::from_bytes(&sk_bytes).unwrap();
        let pubkey = hex::encode(sk.verifying_key().to_bytes());
        let serialized = serde_json::json!([0, pubkey, created_at, kind, tags, content]).to_string();
        let id_bytes: [u8; 32] = Sha256::digest(serialized.as_bytes()).into();
        let sig = sk.sign_prehash_with_aux_rand(&id_bytes, &[0x42; 32]).unwrap();
        NostrEventEnvelope {
            id: hex::encode(id_bytes),
            pubkey,
            created_at,
            kind,
            tags,
            content,
            sig: hex::encode(sig.to_bytes()),
        }
    }

    fn set_active_role(rt: &AppRuntime, role: CommunityRole) {
        let mut guard = rt.communities.lock().unwrap();
        let active_id = guard.active_community_id.clone();
        for c in &mut guard.joined {
            if c.community_id == active_id {
                c.role = role;
            }
        }
    }

    fn dispatch_json(rt: &AppRuntime, payload: serde_json::Value) -> RuntimeCommandResponse {
        let cmd: RuntimeCommand = serde_json::from_value(payload).unwrap();
        rt.execute_command(cmd, "t-s10")
    }

    fn expect_ok_json(resp: RuntimeCommandResponse) -> serde_json::Value {
        match resp {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            RuntimeCommandResponse::Err { error } => panic!("expected Ok, got Err({error})"),
        }
    }

    fn expect_err_code(resp: RuntimeCommandResponse, code: ErrorCode) {
        match resp {
            RuntimeCommandResponse::Ok { message } => {
                panic!("expected Err({code}), got Ok({message})")
            }
            RuntimeCommandResponse::Err { error } => assert_eq!(error.code, code),
        }
    }

    #[test]
    fn townsquare_post_types_acl_shop_slot_images_replies_reposts_rsvp_delete_mute_and_moderation() {
        let now = 1_700_500_000i64;
        let (rt, _clock, rng, personal_pk) = mk_runtime(now, 1001);
        let shop_pk = rt
            .provision_shop_account(rng.as_ref(), "654321", "t-shop-prov")
            .unwrap();

        // 1. Tourist denied on note, event, discount, announcement, International, RSVP!
        set_active_role(&rt, CommunityRole::Tourist);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "local_community",
                    "channel_h": "general",
                    "content": "Tourist note denied by default"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "public_international",
                    "content": "Tourist international denied"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "rsvp_townsquare_event",
                    "event_post_id": "a".repeat(64),
                    "status": "accepted"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );

        // Enable Board toggle tourist_can_post_general -> plain #general note allowed, event/International STILL denied!
        rt.townsquare_chat.lock().unwrap().tourist_can_post_general = true;
        let tourist_note = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "publish_townsquare_post",
                "scope": "local_community",
                "channel_h": "general",
                "content": "Warm greetings as a visitor!"
            }),
        ));
        assert_eq!(tourist_note["kind"], 1);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "local_community",
                    "post_kind": "event",
                    "content": "Tourist event blocked",
                    "event_title": "Meetup",
                    "event_start_unix": now + 3600
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );

        // 2. Member+ (Neighbor) can publish kind:31923 event with coarse location; GPS/HTML/BiDi rejected fail-closed!
        set_active_role(&rt, CommunityRole::Neighbor);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "local_community",
                    "channel_h": "general",
                    "content": "<script>alert(1)</script>"
                }),
            ),
            ErrorCode::ClassroomRawHtmlRejected,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "local_community",
                    "channel_h": "general",
                    "content": "BiDi \u{202E} spoofing"
                }),
            ),
            ErrorCode::WalletInvoiceMalformed,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "local_community",
                    "post_kind": "event",
                    "content": "Come join our cleanup",
                    "event_title": "Neighborhood Cleanup",
                    "event_start_unix": now + 7200,
                    "event_location_label": "HTTPS://MAPS.GOOGLE.COM/?q=-1.29,36.82"
                }),
            ),
            ErrorCode::ZeroGpsViolation,
        );
        let event_json = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "publish_townsquare_post",
                "scope": "local_community",
                "post_kind": "event",
                "content": "Bring gardening tools!\nAll neighbors welcome.",
                "event_title": "Weekend Swap",
                "event_start_unix": now + 7200,
                "event_location_label": "North Market Square"
            }),
        ));
        let event_env: NostrEventEnvelope = serde_json::from_value(event_json).unwrap();
        verify_nostr_event_signature(&event_env, "t-ver-ev").unwrap();
        assert_eq!(event_env.kind, KIND_NIP52_TIME_EVENT);
        assert_eq!(
            event_env.first_tag_value("location"),
            Some("North Market Square")
        );
        assert!(event_env.has_nip70_protected_tag());

        // SEC-T4-04: RSVP rejects non-event post & missing event ID & PublicInternational post!
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "rsvp_townsquare_event",
                    "event_post_id": tourist_note["id"],
                    "status": "accepted"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "rsvp_townsquare_event",
                    "event_post_id": "a".repeat(64),
                    "status": "accepted"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );
        let pub_note = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "publish_townsquare_post",
                "scope": "public_international",
                "content": "Public note on international Nostr"
            }),
        ));
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "rsvp_townsquare_event",
                    "event_post_id": pub_note["id"],
                    "status": "accepted"
                }),
            ),
            ErrorCode::RelayScopeLeakBlocked,
        );

        // RSVP on real LocalCommunity NIP-52 event succeeds
        let rsvp_resp = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "rsvp_townsquare_event",
                "event_post_id": event_env.id,
                "status": "accepted"
            }),
        ));
        assert_eq!(rsvp_resp["going_count"], 1);
        assert_eq!(rsvp_resp["is_going"], true);
        assert_eq!(rsvp_resp["rsvp_event"]["kind"], KIND_NIP52_RSVP);

        // Neighbor denied on discount & announcement & Shop slot!
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "local_community",
                    "post_kind": "discount",
                    "content": "Unauthorized deal",
                    "discount_percent": 15
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "local_community",
                    "author_slot": "shop",
                    "content": "Neighbor cannot use shop slot"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );

        // 3. VerifiedMerchant can post discount as Shop slot with pinned Blossom image; >4 or external rejected!
        set_active_role(&rt, CommunityRole::VerifiedMerchant);
        let good_img = format!("blossom://{}", "a".repeat(64));
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "local_community",
                    "post_kind": "discount",
                    "author_slot": "shop",
                    "content": "External image blocked",
                    "discount_percent": 10,
                    "image_refs": ["https://evil.tracker.example/pixel.png"]
                }),
            ),
            ErrorCode::BlossomOriginInsecure,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "local_community",
                    "post_kind": "discount",
                    "author_slot": "shop",
                    "content": "Too many images",
                    "discount_percent": 10,
                    "image_refs": [good_img, good_img, good_img, good_img, good_img]
                }),
            ),
            ErrorCode::BlossomQuotaExceeded,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "public_international",
                    "author_slot": "shop",
                    "content": "Shop leak blocked"
                }),
            ),
            ErrorCode::RelayScopeLeakBlocked,
        );

        let deal_json = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "publish_townsquare_post",
                "scope": "local_community",
                "post_kind": "discount",
                "author_slot": "shop",
                "content": "Fresh coffee beans 20% off!",
                "discount_percent": 20,
                "linked_listing_id": "lst_coffee_01",
                "discount_expires_at_unix": now + 86_400,
                "image_refs": [good_img]
            }),
        ));
        let deal_env: NostrEventEnvelope = serde_json::from_value(deal_json).unwrap();
        verify_nostr_event_signature(&deal_env, "t-ver-deal").unwrap();
        assert_eq!(deal_env.pubkey, shop_pk);
        assert_eq!(deal_env.first_tag_value("h"), Some("discounts"));
        assert_eq!(deal_env.first_tag_value("t"), Some("discount"));
        assert_eq!(deal_env.first_tag_value("listing_id"), Some("lst_coffee_01"));
        assert_eq!(deal_env.first_tag_value("image"), Some(good_img.as_str()));

        // 4. Same-scope NIP-10 reply & NIP-18 kind:6 repost + toggle-off + cross-scope/restricted-channel leak block!
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "public_international",
                    "content": "Leaking local reply to public",
                    "reply_to_post_id": event_env.id
                }),
            ),
            ErrorCode::RelayScopeLeakBlocked,
        );
        let reply_json = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "publish_townsquare_post",
                "scope": "local_community",
                "channel_h": "general",
                "content": "Count me in!",
                "reply_to_post_id": event_env.id
            }),
        ));
        let reply_env: NostrEventEnvelope = serde_json::from_value(reply_json).unwrap();
        assert_eq!(reply_env.first_tag_value("e"), Some(event_env.id.as_str()));
        assert_eq!(reply_env.first_tag_value("p"), Some(personal_pk.as_str()));

        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "repost_townsquare_post",
                    "scope": "public_international",
                    "post_id": event_env.id
                }),
            ),
            ErrorCode::RelayScopeLeakBlocked,
        );
        let repost_ok = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "repost_townsquare_post",
                "scope": "local_community",
                "post_id": event_env.id
            }),
        ));
        assert_eq!(repost_ok["reposts_count"], 1);
        assert_eq!(repost_ok["reposted"], true);
        assert_eq!(repost_ok["repost_event"]["kind"], KIND_REPOST);

        // M3: Repeat tap toggles repost off cleanly and emits a signed NIP-09 kind:5 deletion for the prior kind:6!
        let prior_repost_id = repost_ok["repost_event"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let outbox_before_toggle = rt.query_outbox_snapshot().entries.len();
        let repost_off = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "repost_townsquare_post",
                "scope": "local_community",
                "post_id": event_env.id
            }),
        ));
        assert_eq!(repost_off["reposts_count"], 0);
        assert_eq!(repost_off["reposted"], false);
        assert!(repost_off["repost_event"].is_null());
        let ob_after = rt.query_outbox_snapshot().entries;
        assert_eq!(ob_after.len(), outbox_before_toggle + 1);
        let del_ev = &ob_after.last().unwrap().event;
        assert_eq!(del_ev.kind, KIND_DELETION);
        assert_eq!(del_ev.first_tag_value("e"), Some(prior_repost_id.as_str()));
        assert_eq!(del_ev.first_tag_value("k"), Some("6"));

        // Re-repost once more to verify state snapshot
        let _repost_again = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "repost_townsquare_post",
                "scope": "local_community",
                "post_id": event_env.id
            }),
        ));

        // SEC-T4-04: Restricted channel (#board-private) post cannot be reposted OR replied to on #general!
        set_active_role(&rt, CommunityRole::Owner);
        let board_post = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "publish_townsquare_post",
                "scope": "local_community",
                "channel_h": "board-private",
                "content": "Internal steward review item"
            }),
        ));
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "repost_townsquare_post",
                    "scope": "local_community",
                    "post_id": board_post["id"]
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "local_community",
                    "channel_h": "general",
                    "content": "Attempting to leak board-private into #general via reply",
                    "reply_to_post_id": board_post["id"]
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );

        // 5. Save, Mute (refuses self-mute), Steward Pin (max 2) & Hide (mandatory reason, LocalCommunity only), Delete!
        let saved_resp = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "toggle_save_townsquare_post",
                "post_id": event_env.id,
                "saved": true
            }),
        ));
        assert_eq!(saved_resp["saved"], true);

        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "toggle_mute_pubkey",
                    "pubkey": personal_pk,
                    "muted": true
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );
        let peer_pk = "f".repeat(64);
        let mute_resp = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "toggle_mute_pubkey",
                "pubkey": peer_pk,
                "muted": true
            }),
        ));
        assert_eq!(mute_resp["muted"], true);

        // Non-steward denied moderation
        set_active_role(&rt, CommunityRole::VerifiedMerchant);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "moderate_townsquare_post",
                    "post_id": event_env.id,
                    "action": "pin"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );

        // SEC-T4-05: Steward moderation rejects PublicInternational post & missing post!
        set_active_role(&rt, CommunityRole::Owner);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "moderate_townsquare_post",
                    "post_id": pub_note["id"],
                    "action": "pin"
                }),
            ),
            ErrorCode::RelayScopeLeakBlocked,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "moderate_townsquare_post",
                    "post_id": "8".repeat(64),
                    "action": "pin"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );

        // Steward pins 3 posts -> max 2 retained; hide requires non-empty reason
        let ann1 = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "publish_townsquare_post",
                "scope": "local_community",
                "post_kind": "announcement",
                "content": "Announcement 1",
                "pin_announcement": true
            }),
        ));
        let ann2 = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "publish_townsquare_post",
                "scope": "local_community",
                "post_kind": "announcement",
                "content": "Announcement 2",
                "pin_announcement": true
            }),
        ));
        let pin3 = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "moderate_townsquare_post",
                "post_id": event_env.id,
                "action": "pin"
            }),
        ));
        let pinned_arr = pin3["pinned_post_ids"].as_array().unwrap();
        assert_eq!(pinned_arr.len(), MAX_PINNED_TOWNSQUARE_POSTS);
        assert_eq!(pinned_arr[0], event_env.id);
        assert_eq!(pinned_arr[1], ann2["id"]);
        assert!(ann1["id"].as_str().is_some());

        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "moderate_townsquare_post",
                    "post_id": event_env.id,
                    "action": "hide",
                    "reason": "   "
                }),
            ),
            ErrorCode::WalletInvoiceMalformed,
        );
        let hide_ok = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "moderate_townsquare_post",
                "post_id": event_env.id,
                "action": "hide",
                "reason": "Off-topic duplicate post"
            }),
        ));
        assert!(hide_ok["audit_entry"]["entry_hash"].as_str().is_some());
        assert!(!hide_ok["pinned_post_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == event_env.id.as_str()));

        let state_json = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "load_townsquare_state" }),
        ));
        assert_eq!(state_json["repost_counts"][&event_env.id], 1);
        assert_eq!(state_json["event_rsvps"][&event_env.id]["going_count"], 1);
        assert_eq!(
            state_json["replies"][&event_env.id]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // Delete own Shop post succeeds (signed with shop_pk); deleting someone else's post denied!
        let foreign_ev = NostrEventEnvelope {
            id: "9".repeat(64),
            pubkey: peer_pk,
            created_at: now,
            kind: 1,
            tags: vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "general".to_string()],
            ],
            content: "Foreign post".to_string(),
            sig: "0".repeat(128),
        };
        rt.townsquare_feed
            .lock()
            .unwrap()
            .push((RelayScope::LocalCommunity, foreign_ev.clone()));
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "delete_townsquare_post",
                    "post_id": foreign_ev.id,
                    "scope": "local_community"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );
        let del_ok = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "delete_townsquare_post",
                "post_id": deal_env.id,
                "scope": "local_community"
            }),
        ));
        assert_eq!(del_ok["deleted"], true);
        assert_eq!(del_ok["deletion_event"]["kind"], KIND_DELETION);
        assert_eq!(del_ok["deletion_event"]["pubkey"], shop_pk);
    }

    #[test]
    fn hybrid_group_chats_acl_rate_limit_nip17_wraps_steward_archive_unread_and_reset() {
        let now = 1_700_600_000i64;
        let (rt, clock, _rng, creator_pk) = mk_runtime(now, 2002);
        let peer_a = core_custody::SeparatedKeyVault::generate_new(
            &SeededDeterministicRng::new(2011),
            "111111",
            "t-pa",
        )
        .unwrap()
        .nostr_pubkey_hex64()
        .to_string();
        let peer_b = core_custody::SeparatedKeyVault::generate_new(
            &SeededDeterministicRng::new(2012),
            "111111",
            "t-pb",
        )
        .unwrap()
        .nostr_pubkey_hex64()
        .to_string();
        let peer_c = core_custody::SeparatedKeyVault::generate_new(
            &SeededDeterministicRng::new(2013),
            "111111",
            "t-pc",
        )
        .unwrap()
        .nostr_pubkey_hex64()
        .to_string();

        // 1. Tourist sees ZERO role groups, ZERO community groups, and CANNOT create groups!
        set_active_role(&rt, CommunityRole::Tourist);
        let t_groups = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "load_chat_groups" }),
        ));
        assert_eq!(t_groups["groups"].as_array().unwrap().len(), 0);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "create_chat_group",
                    "name": "Tourist Club",
                    "kind": "community_nip29",
                    "slug": "group-tourist"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );

        // 2. Owner sees official role channels (#merchants, #program-mothers, #board-private)
        set_active_role(&rt, CommunityRole::Owner);
        let owner_groups = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "load_chat_groups" }),
        ));
        let owner_ids: Vec<&str> = owner_groups["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["group_id"].as_str().unwrap())
            .collect();
        assert!(owner_ids.contains(&"merchants"));
        assert!(owner_ids.contains(&"program-mothers"));
        assert!(owner_ids.contains(&"board-private"));

        // 3. Neighbor creates NIP-17 Private E2EE group (<3 denied; 3 allowed; per-recipient single-p kind:1059!)
        set_active_role(&rt, CommunityRole::Neighbor);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "create_chat_group",
                    "name": "Too Small",
                    "kind": "private_e2ee",
                    "member_pubkeys": [peer_a]
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );
        let e2ee_group = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "create_chat_group",
                "name": "Savings Circle",
                "kind": "private_e2ee",
                "member_pubkeys": [peer_a, peer_b]
            }),
        ));
        let e2ee_id = e2ee_group["group_id"].as_str().unwrap().to_string();
        assert_eq!(e2ee_group["member_count"], 3);
        assert_eq!(e2ee_group["can_archive"], false);

        // SEC-T4-07: Raw HTML & BiDi rejected in group chat messages!
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "send_group_chat_message",
                    "group_id": e2ee_id,
                    "content": "<img src=x onerror=alert(1)>"
                }),
            ),
            ErrorCode::ClassroomRawHtmlRejected,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "send_group_chat_message",
                    "group_id": e2ee_id,
                    "content": "Hi \u{202E} spoofing"
                }),
            ),
            ErrorCode::WalletInvoiceMalformed,
        );

        let e2ee_msg = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "send_group_chat_message",
                "group_id": e2ee_id,
                "content": "Weekly check-in!"
            }),
        ));
        let wraps = e2ee_msg["gift_wraps"].as_array().unwrap();
        assert_eq!(wraps.len(), 3);
        for wrap in wraps {
            let env: NostrEventEnvelope = serde_json::from_value(wrap.clone()).unwrap();
            assert_eq!(env.kind, 1059);
            assert!(env.has_nip70_protected_tag());
            assert_eq!(
                env.tag_values("p").len(),
                1,
                "SEC-P4S1-04 single-p-tag invariant"
            );
            assert_ne!(env.pubkey, creator_pk, "ephemeral outer key required");
        }

        // CR Important #5 / Minor #16: After 1 peer leaves a 3-person E2EE group (leaving 2), remaining 2 can still chat!
        {
            let mut st = rt.townsquare_chat.lock().unwrap();
            st.groups
                .get_mut(&e2ee_id)
                .unwrap()
                .member_pubkeys
                .retain(|m| m != &peer_b);
        }
        let e2ee_msg2 = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "send_group_chat_message",
                "group_id": e2ee_id,
                "content": "Still chatting with 2 remaining members!"
            }),
        ));
        assert_eq!(e2ee_msg2["gift_wraps"].as_array().unwrap().len(), 2);

        // SEC-T4-02: Neither creator NOR Steward may archive a private_e2ee group!
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "archive_chat_group",
                    "group_id": e2ee_id,
                    "reason": "Creator cannot archive private_e2ee"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );

        // 4. Member community_nip29 groups: Zero-GPS check, slug check, 3/24h ClockPort rate limit!
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "create_chat_group",
                    "name": "Meet at -1.2921, 36.8219",
                    "kind": "community_nip29",
                    "slug": "group-gps-bad"
                }),
            ),
            ErrorCode::ZeroGpsViolation,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "create_chat_group",
                    "name": "Reserved Spoof",
                    "kind": "community_nip29",
                    "slug": "board-private"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );

        let g1 = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "create_chat_group",
                "name": "Bakers Circle",
                "kind": "community_nip29",
                "visibility": "open_community",
                "slug": "group-bakers"
            }),
        ));
        let g2 = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "create_chat_group",
                "name": "Solar Builders",
                "kind": "community_nip29",
                "visibility": "open_community",
                "slug": "group-solar"
            }),
        ));
        let _g3 = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "create_chat_group",
                "name": "Cyclists",
                "kind": "community_nip29",
                "visibility": "invite_only",
                "slug": "group-cyclists"
            }),
        ));
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "create_chat_group",
                    "name": "Fourth Group",
                    "kind": "community_nip29",
                    "slug": "group-fourth"
                }),
            ),
            ErrorCode::RelayRateLimited,
        );
        let creator_tag = creator_slug_tag(&creator_pk);
        let bakers_id = g1["group_id"].as_str().unwrap().to_string();
        let solar_id = g2["group_id"].as_str().unwrap().to_string();
        assert!(bakers_id.starts_with("group-bakers-"));
        assert!(bakers_id.ends_with(&creator_tag));
        assert!(solar_id.starts_with("group-solar-"));
        assert!(solar_id.ends_with(&creator_tag));

        let nip29_msg = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "send_group_chat_message",
                "group_id": bakers_id,
                "content": "Sourdough loaves ready!"
            }),
        ));
        assert_eq!(nip29_msg["protocol"], "nip29");
        assert_eq!(nip29_msg["event"]["kind"], KIND_NIP29_CHAT_MESSAGE);

        // CR Important #5: Unjoined open_community group contributes ZERO unread; future-skewed msg clears on MarkChatRead; last_message_preview populated!
        let _left_solar = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "join_or_leave_chat_group",
                "group_id": solar_id,
                "join": false
            }),
        ));
        clock.advance_seconds(10);
        let skewed_future_ts = clock.now_unix() + 300;
        {
            let mut st = rt.townsquare_chat.lock().unwrap();
            st.group_messages
                .entry(bakers_id.clone())
                .or_default()
                .push(GroupChatMessageDto {
                    id: "c".repeat(64),
                    group_id: bakers_id.clone(),
                    sender_pubkey: peer_c.clone(),
                    content: "Save two loaves for me please! ".repeat(4),
                    created_at_unix: skewed_future_ts,
                    protocol: "nip29".to_string(),
                    protocol_label: "Community Group".to_string(),
                    event: serde_json::from_value(nip29_msg["event"].clone()).unwrap(),
                    gift_wraps: Vec::new(),
                    image_url: None,
                    image_sha256: None,
                    image_mime: None,
                });
            // Message in unjoined solar group MUST NOT inflate unread counts!
            st.group_messages
                .entry(solar_id.clone())
                .or_default()
                .push(GroupChatMessageDto {
                    id: "e".repeat(64),
                    group_id: solar_id.clone(),
                    sender_pubkey: peer_c.clone(),
                    content: "Unjoined solar chat".to_string(),
                    created_at_unix: clock.now_unix(),
                    protocol: "nip29".to_string(),
                    protocol_label: "Community Group".to_string(),
                    event: serde_json::from_value(nip29_msg["event"].clone()).unwrap(),
                    gift_wraps: Vec::new(),
                    image_url: None,
                    image_sha256: None,
                    image_mime: None,
                });
        }
        {
            let mut dms = rt.private_dms.lock().unwrap();
            dms.push(PrivateDmRecordDto {
                id: "d".repeat(64),
                sender_pubkey: peer_a.clone(),
                recipient_pubkey: creator_pk.clone(),
                peer_pubkey: peer_a.clone(),
                is_outgoing: false,
                content: "Hey neighbor".to_string(),
                created_at_unix: clock.now_unix(),
                timestamp_unix: clock.now_unix(),
                protocol: "nip17".to_string(),
                inner_kind: 14,
                wrap_kind: 1059,
                gift_wrap_event: serde_json::from_value(nip29_msg["event"].clone()).unwrap(),
            });
        }

        let loaded = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "load_chat_groups" }),
        ));
        assert_eq!(loaded["total_unread"], 2);
        assert_eq!(loaded["unread_counts"][&bakers_id], 1);
        assert!(loaded["unread_counts"].get(&solar_id).is_none());
        assert_eq!(loaded["unread_counts"][&peer_a], 1);
        let bakers_dto = loaded["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["id"] == bakers_id)
            .unwrap();
        let preview = bakers_dto["last_message_preview"].as_str().unwrap();
        assert!(preview.chars().count() <= MAX_PREVIEW_CHARS);
        assert!(preview.ends_with('…'));

        // Future-skewed message in bakers group clears immediately via MarkChatRead!
        let after_read_group = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "mark_chat_read",
                "thread_id": bakers_id
            }),
        ));
        assert_eq!(after_read_group["total_unread"], 1);

        let after_read_dm = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "mark_chat_read",
                "thread_id": peer_a
            }),
        ));
        assert_eq!(after_read_dm["total_unread"], 0);

        // 5. Steward can archive community_nip29 (blocking further messages); Tourist NEVER can!
        set_active_role(&rt, CommunityRole::Tourist);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "archive_chat_group",
                    "group_id": bakers_id,
                    "reason": "Tourist cannot archive"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );

        set_active_role(&rt, CommunityRole::Moderator);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "archive_chat_group",
                    "group_id": e2ee_id,
                    "reason": "Stewards cannot archive private E2EE groups"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );
        let archived = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "archive_chat_group",
                "group_id": bakers_id,
                "reason": "Spam cleanup by Steward"
            }),
        ));
        assert_eq!(archived["is_archived"], true);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "send_group_chat_message",
                    "group_id": bakers_id,
                    "content": "Cannot post after archive"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );

        // 6. Tourist denied LoadGroupChatMessages even on open_community group!
        set_active_role(&rt, CommunityRole::Tourist);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "load_group_chat_messages",
                    "group_id": solar_id
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );
    }

    #[test]
    fn sec_t4_01_03_community_switch_wipes_local_preserves_public_and_tourist_dm_allowlist() {
        let now = 1_700_700_000i64;
        let (rt, _clock, _rng, own_pk) = mk_runtime(now, 3003);

        // Seed Community A posts (Local + Public) + DM + VerifiedMerchant post
        let local_a = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "publish_townsquare_post",
                "scope": "local_community",
                "channel_h": "general",
                "content": "Community A local post"
            }),
        ));
        let local_a_id = local_a["id"].as_str().unwrap().to_string();
        let pub_post = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "publish_townsquare_post",
                "scope": "public_international",
                "content": "International note survives switch"
            }),
        ));
        let pub_id = pub_post["id"].as_str().unwrap().to_string();

        let merchant_ev = sign_test_ev(
            0x21,
            now,
            1,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "discounts".to_string()],
                vec!["t".to_string(), "discount".to_string()],
            ],
            "Verified merchant deal".to_string(),
        );
        let merchant_pk = merchant_ev.pubkey.clone();
        let random_neighbor_pk = "7".repeat(64);
        // SEC-T4-R2-01: Regular Neighbor posting `kind:1` in `#general` with spoofed `["t", "discount"]`
        // MUST NOT unlock Tourist DM privileges!
        let spoofed_discount_neighbor_ev = sign_test_ev(
            0x22,
            now + 1,
            1,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "general".to_string()],
                vec!["t".to_string(), "discount".to_string()],
            ],
            "Check out this #discount hashtag in general".to_string(),
        );
        let spoofed_neighbor_pk = spoofed_discount_neighbor_ev.pubkey.clone();
        {
            let mut feed = rt.townsquare_feed.lock().unwrap();
            feed.push((RelayScope::LocalCommunity, merchant_ev));
            feed.push((RelayScope::LocalCommunity, spoofed_discount_neighbor_ev));
        }

        // SEC-T4-03 & SEC-T4-R2-01: Tourist denied DMing unknown Neighbor AND `#general`+`#discount` spoofed Neighbor, allowed DMing Verified Merchant!
        set_active_role(&rt, CommunityRole::Tourist);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "send_private_dm",
                    "recipient_pubkey": random_neighbor_pk,
                    "content": "Tourist cannot DM random member",
                    "protocol": "nip17"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "send_private_dm",
                    "recipient_pubkey": spoofed_neighbor_pk,
                    "content": "Tourist cannot DM regular Neighbor who used #discount hashtag",
                    "protocol": "nip17"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );
        let dm_ok = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "send_private_dm",
                "recipient_pubkey": merchant_pk,
                "content": "Is fresh bread available?",
                "protocol": "nip17"
            }),
        ));
        assert_eq!(dm_ok["peer_pubkey"], merchant_pk);
        assert_eq!(dm_ok["is_outgoing"], true);

        // CR Blocking #1: query_private_dms accurately marks outgoing vs incoming + peer_pubkey!
        {
            let mut dms = rt.private_dms.lock().unwrap();
            dms.push(PrivateDmRecordDto {
                id: "b".repeat(64),
                sender_pubkey: merchant_pk.clone(),
                recipient_pubkey: own_pk.clone(),
                peer_pubkey: String::new(),
                is_outgoing: true, // intentionally wrong raw flag to verify dynamic normalization!
                content: "Yes, ready now!".to_string(),
                created_at_unix: now + 5,
                timestamp_unix: now + 5,
                protocol: "nip17".to_string(),
                inner_kind: 14,
                wrap_kind: 1059,
                gift_wrap_event: serde_json::from_value(dm_ok["gift_wrap_event"].clone()).unwrap(),
            });
        }
        let queried_dms = rt.query_private_dms();
        assert_eq!(queried_dms.len(), 2);
        assert!(queried_dms[0].is_outgoing);
        assert_eq!(queried_dms[0].peer_pubkey, merchant_pk);
        assert!(!queried_dms[1].is_outgoing);
        assert_eq!(queried_dms[1].peer_pubkey, merchant_pk);

        // SEC-T4-01: Switch Community A -> Community B wipes LocalCommunity feed & private_dms, preserves PublicInternational!
        set_active_role(&rt, CommunityRole::Neighbor);
        let _joined_b = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "join_community_with_invite",
                "relay_url": KILIFI_COMMUNITY_RELAY_URL,
                "invite_code": DEFAULT_KILIFI_INVITE_CODE
            }),
        ));
        assert!(rt.query_townsquare_feed(RelayScope::LocalCommunity).is_empty());
        assert!(rt.query_private_dms().is_empty());
        assert_eq!(
            rt.query_townsquare_feed(RelayScope::PublicInternational).len(),
            1
        );
        assert_eq!(
            rt.query_townsquare_feed(RelayScope::PublicInternational)[0].id,
            pub_id
        );

        // Reposting or replying to Community A's post ID under Community B fails closed with RELAY_SCOPE_LEAK_BLOCKED!
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "repost_townsquare_post",
                    "scope": "local_community",
                    "post_id": local_a_id
                }),
            ),
            ErrorCode::RelayScopeLeakBlocked,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "local_community",
                    "channel_h": "general",
                    "content": "Cross-community reply blocked",
                    "reply_to_post_id": local_a_id
                }),
            ),
            ErrorCode::RelayScopeLeakBlocked,
        );
    }

    #[test]
    fn cr_blocking_3_live_sync_ingests_kind9_kind6_kind31925_kind5_and_nip10_replies() {
        let now = 1_700_800_000i64;
        let (rt, _clock, _rng, _own_pk) = mk_runtime(now, 4004);
        set_active_role(&rt, CommunityRole::Owner);

        // Create community group & publish root event
        let _grp = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "create_chat_group",
                "name": "Bakers",
                "kind": "community_nip29",
                "slug": "group-bakers"
            }),
        ));
        let root_ev = sign_test_ev(
            0x31,
            now,
            KIND_NIP52_TIME_EVENT,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "general".to_string()],
                vec!["title".to_string(), "Market Day".to_string()],
            ],
            "Come visit!".to_string(),
        );
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, root_ev.clone(), "t-ing-root")
            .unwrap());

        // 1. Inbound kind:1 with NIP-10 e-tag routes to replies (NOT top-level townsquare_feed!)
        let reply_ev = sign_test_ev(
            0x32,
            now + 1,
            1,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "general".to_string()],
                vec!["e".to_string(), root_ev.id.clone(), String::new(), "root".to_string()],
            ],
            "See you there!".to_string(),
        );
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, reply_ev.clone(), "t-ing-rep")
            .unwrap());
        assert_eq!(rt.query_townsquare_feed(RelayScope::LocalCommunity).len(), 1);

        // 2. Inbound kind:6 reposts deduplicate per (target, pubkey)
        let repost1 = sign_test_ev(
            0x32,
            now + 2,
            KIND_REPOST,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "general".to_string()],
                vec!["e".to_string(), root_ev.id.clone()],
            ],
            String::new(),
        );
        let repost_dup = sign_test_ev(
            0x32,
            now + 3,
            KIND_REPOST,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "general".to_string()],
                vec!["e".to_string(), root_ev.id.clone()],
            ],
            String::new(),
        );
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, repost1, "t-ing-r1")
            .unwrap());
        assert!(!rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, repost_dup, "t-ing-r2")
            .unwrap());

        // 3. Inbound kind:31925 RSVP updates event_rsvps
        let rsvp_ev = sign_test_ev(
            0x33,
            now + 4,
            KIND_NIP52_RSVP,
            vec![
                vec!["-".to_string()],
                vec!["e".to_string(), root_ev.id.clone()],
                vec!["status".to_string(), "accepted".to_string()],
            ],
            String::new(),
        );
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, rsvp_ev, "t-ing-rsvp")
            .unwrap());

        // 4. Inbound kind:9 routes to group_messages (for both community_nip29 and role channel)
        let k9_ev = sign_test_ev(
            0x34,
            now + 5,
            KIND_NIP29_CHAT_MESSAGE,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "group-bakers".to_string()],
            ],
            "Fresh bread out of oven!".to_string(),
        );
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, k9_ev, "t-ing-k9")
            .unwrap());
        let msgs = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "load_group_chat_messages",
                "group_id": "group-bakers"
            }),
        ));
        assert_eq!(msgs["messages"].as_array().unwrap().len(), 1);

        let st_before_del = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "load_townsquare_state" }),
        ));
        assert_eq!(st_before_del["repost_counts"][&root_ev.id], 1);
        assert_eq!(st_before_del["event_rsvps"][&root_ev.id]["going_count"], 1);
        assert_eq!(
            st_before_del["replies"][&root_ev.id]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // 5. Inbound kind:5 from non-author is IGNORED; kind:5 from real author deletes post + replies!
        let forged_del = sign_test_ev(
            0x35,
            now + 6,
            KIND_DELETION,
            vec![vec!["-".to_string()], vec!["e".to_string(), root_ev.id.clone()]],
            String::new(),
        );
        assert!(!rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, forged_del, "t-ing-del-bad")
            .unwrap());
        assert_eq!(rt.query_townsquare_feed(RelayScope::LocalCommunity).len(), 1);

        let real_del = sign_test_ev(
            0x31,
            now + 7,
            KIND_DELETION,
            vec![vec!["-".to_string()], vec!["e".to_string(), root_ev.id.clone()]],
            String::new(),
        );
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, real_del, "t-ing-del-ok")
            .unwrap());
        assert!(rt.query_townsquare_feed(RelayScope::LocalCommunity).is_empty());
    }

    #[test]
    fn sec_t4_r2_02_and_03_kind9_hardening_and_bounded_sync_ram_maps() {
        let now = 1_700_850_000i64;
        let (rt, _clock, _rng, own_pk) = mk_runtime(now, 4005);
        set_active_role(&rt, CommunityRole::Owner);

        // Create a `community_nip29` group and archive it, plus create a Steward `private_e2ee` group!
        let _nip29 = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "create_chat_group",
                "name": "Closed Club",
                "kind": "community_nip29",
                "slug": "group-closed"
            }),
        ));
        let _archived = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "archive_chat_group",
                "group_id": "group-closed",
                "reason": "Season ended"
            }),
        ));
        let peer_a = "1".repeat(64);
        let peer_b = "2".repeat(64);
        let e2ee = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "create_chat_group",
                "name": "Steward Private Circle",
                "kind": "private_e2ee",
                "member_pubkeys": [own_pk, peer_a, peer_b]
            }),
        ));
        let e2ee_id = e2ee["id"].as_str().unwrap().to_string();

        // Active group for multi-h spoofing test
        let _active_grp = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "create_chat_group",
                "name": "Active Club",
                "kind": "community_nip29",
                "slug": "group-active"
            }),
        ));

        // SEC-T4-R2-02 (a): Archived `community_nip29` group rejects inbound synced `kind:9` (even for Owner/Steward!)
        let archived_k9 = sign_test_ev(
            0x41,
            now + 1,
            KIND_NIP29_CHAT_MESSAGE,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "group-closed".to_string()],
            ],
            "Should be dropped on archived group".to_string(),
        );
        assert!(!rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, archived_k9, "t-r2-arch")
            .unwrap());

        // SEC-T4-R2-02 (b): Steward's `private_e2ee` group rejects inbound synced `kind:9`!
        let e2ee_k9 = sign_test_ev(
            0x42,
            now + 2,
            KIND_NIP29_CHAT_MESSAGE,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), e2ee_id.clone()],
            ],
            "Plaintext kind:9 must NEVER enter private_e2ee group".to_string(),
        );
        assert!(!rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, e2ee_k9, "t-r2-e2ee")
            .unwrap());

        // SEC-T4-R2-02 (c): Multi-`h` `kind:9` event is rejected!
        let multi_h_k9 = sign_test_ev(
            0x43,
            now + 3,
            KIND_NIP29_CHAT_MESSAGE,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "group-active".to_string()],
                vec!["h".to_string(), "board-private".to_string()],
            ],
            "Multi-h tag smuggling blocked".to_string(),
        );
        assert!(!rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, multi_h_k9, "t-r2-multih")
            .unwrap());
        assert!(!rt
            .townsquare_chat
            .lock()
            .unwrap()
            .group_messages
            .contains_key("group-active"));

        // SEC-T4-R2-03 (a): Outer map keys bounded to `MAX_FEED_EVENTS_IN_RAM` across reposts, RSVPs, replies & group_messages
        let make_ev = |seed: usize, kind: u16, tags: Vec<Vec<String>>, content: &str| {
            let id = format!("{:064x}", seed + 1);
            let pk = format!("{:064x}", (seed % 4096) + 10_000);
            NostrEventEnvelope {
                id,
                pubkey: pk,
                created_at: now + (seed as i64),
                kind,
                tags,
                content: content.to_string(),
                sig: "b".repeat(128),
            }
        };

        for idx in 0..(MAX_FEED_EVENTS_IN_RAM + 5) {
            let target = format!("{:064x}", 100_000 + idx);
            let repost_ev = make_ev(
                idx,
                KIND_REPOST,
                vec![vec!["e".to_string(), target.clone()]],
                "",
            );
            let accepted = rt.ingest_synced_repost_kind6(
                RelayScope::PublicInternational,
                &repost_ev,
                "t-r2-rep-cap",
            );
            assert_eq!(accepted, idx < MAX_FEED_EVENTS_IN_RAM);

            let rsvp_ev = make_ev(
                200_000 + idx,
                KIND_NIP52_RSVP,
                vec![
                    vec!["-".to_string()],
                    vec!["e".to_string(), target.clone()],
                    vec!["status".to_string(), "accepted".to_string()],
                ],
                "",
            );
            let rsvp_ok = rt.ingest_synced_rsvp_kind31925(&rsvp_ev, "t-r2-rsvp-cap");
            assert_eq!(rsvp_ok, idx < MAX_FEED_EVENTS_IN_RAM);

            let reply_ev = make_ev(
                300_000 + idx,
                1,
                vec![vec![
                    "e".to_string(),
                    target.clone(),
                    String::new(),
                    "root".to_string(),
                ]],
                "Bounded reply",
            );
            let reply_ok = rt.ingest_synced_reply_kind1(
                RelayScope::PublicInternational,
                &reply_ev,
                "t-r2-reply-cap",
            );
            assert_eq!(reply_ok, idx < MAX_FEED_EVENTS_IN_RAM);

            let slug = format!("group-cap{}", idx);
            let k9_ev = make_ev(
                400_000 + idx,
                KIND_NIP29_CHAT_MESSAGE,
                vec![vec!["-".to_string()], vec!["h".to_string(), slug]],
                "Bounded group chat",
            );
            let k9_ok = rt.ingest_synced_group_chat_kind9(&k9_ev, "t-r2-k9-cap");
            assert_eq!(k9_ok, idx < MAX_FEED_EVENTS_IN_RAM);
        }

        // SEC-T4-R2-03 (b): Per-target actor sets bounded to `MAX_SYNC_ACTORS_PER_TARGET` (256)
        let hot_target = format!("{:064x}", 100_000);
        for actor_idx in 1..(MAX_SYNC_ACTORS_PER_TARGET + 5) {
            let ev_rep = NostrEventEnvelope {
                id: format!("{:064x}", 500_000 + actor_idx),
                pubkey: format!("{:064x}", 600_000 + actor_idx),
                created_at: now + (actor_idx as i64),
                kind: KIND_REPOST,
                tags: vec![vec!["e".to_string(), hot_target.clone()]],
                content: String::new(),
                sig: "c".repeat(128),
            };
            let ok = rt.ingest_synced_repost_kind6(
                RelayScope::PublicInternational,
                &ev_rep,
                "t-r2-actor-rep",
            );
            assert_eq!(ok, actor_idx < MAX_SYNC_ACTORS_PER_TARGET);

            let ev_rsvp = NostrEventEnvelope {
                id: format!("{:064x}", 700_000 + actor_idx),
                pubkey: format!("{:064x}", 600_000 + actor_idx),
                created_at: now + (actor_idx as i64),
                kind: KIND_NIP52_RSVP,
                tags: vec![
                    vec!["-".to_string()],
                    vec!["e".to_string(), hot_target.clone()],
                    vec!["status".to_string(), "accepted".to_string()],
                ],
                content: String::new(),
                sig: "c".repeat(128),
            };
            let r_ok = rt.ingest_synced_rsvp_kind31925(&ev_rsvp, "t-r2-actor-rsvp");
            assert_eq!(r_ok, actor_idx < MAX_SYNC_ACTORS_PER_TARGET);
        }

        {
            let st = rt.townsquare_chat.lock().unwrap();
            assert_eq!(st.repost_actors.len(), MAX_FEED_EVENTS_IN_RAM);
            assert_eq!(st.repost_counts.len(), MAX_FEED_EVENTS_IN_RAM);
            assert_eq!(st.event_rsvps.len(), MAX_FEED_EVENTS_IN_RAM);
            assert_eq!(st.townsquare_replies.len(), MAX_FEED_EVENTS_IN_RAM);
            assert_eq!(st.group_messages.len(), MAX_FEED_EVENTS_IN_RAM);
            assert_eq!(
                st.repost_actors.get(&hot_target).unwrap().len(),
                MAX_SYNC_ACTORS_PER_TARGET
            );
            assert_eq!(
                st.event_rsvps.get(&hot_target).unwrap().len(),
                MAX_SYNC_ACTORS_PER_TARGET
            );
        }
    }

    #[test]
    fn cr_important_9_encrypted_sqlite_persistence_and_cold_restart_hydration() {
        let now = 1_700_900_000i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(5005));
        let msk_hex = "a1".repeat(32);

        let uniq = format!("pca_s10_persist_{}", std::process::id());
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
        let canary_group_name = "SECRET_CANARY_GROUP_ALPHA_999";

        let muted_pk = "d".repeat(64);
        let pinned_id: String;
        let hidden_id: String;

        {
            let rt1 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
                .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
            assert!(matches!(
                rt1.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: root_dir.to_string_lossy().to_string(),
                        db_path: db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk_hex.as_str()),
                    },
                    "t-p-cfg1",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            let _pk = rt1
                .provision_native_account(rng.as_ref(), "123456", "t-p-prov")
                .unwrap();
            set_active_role(&rt1, CommunityRole::Owner);

            let p1 = expect_ok_json(dispatch_json(
                &rt1,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "local_community",
                    "post_kind": "announcement",
                    "content": "Pinned durable announcement",
                    "pin_announcement": true
                }),
            ));
            pinned_id = p1["id"].as_str().unwrap().to_string();
            let p2 = expect_ok_json(dispatch_json(
                &rt1,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "local_community",
                    "channel_h": "general",
                    "content": "Post to hide"
                }),
            ));
            hidden_id = p2["id"].as_str().unwrap().to_string();
            let _ = expect_ok_json(dispatch_json(
                &rt1,
                serde_json::json!({
                    "command": "moderate_townsquare_post",
                    "post_id": hidden_id,
                    "action": "hide",
                    "reason": "Duplicate notice"
                }),
            ));
            let _ = expect_ok_json(dispatch_json(
                &rt1,
                serde_json::json!({
                    "command": "toggle_save_townsquare_post",
                    "post_id": pinned_id,
                    "saved": true
                }),
            ));
            let _ = expect_ok_json(dispatch_json(
                &rt1,
                serde_json::json!({
                    "command": "toggle_mute_pubkey",
                    "pubkey": muted_pk,
                    "muted": true
                }),
            ));
            let _ = expect_ok_json(dispatch_json(
                &rt1,
                serde_json::json!({
                    "command": "create_chat_group",
                    "name": canary_group_name,
                    "kind": "community_nip29",
                    "slug": "group-canary"
                }),
            ));
            let _ = expect_ok_json(dispatch_json(
                &rt1,
                serde_json::json!({
                    "command": "mark_chat_read",
                    "thread_id": "group-canary"
                }),
            ));

            // LockAndWipeSession wipes RAM while preserving encrypted SQLite!
            assert!(matches!(
                rt1.execute_command(RuntimeCommand::LockAndWipeSession, "t-p-lock"),
                RuntimeCommandResponse::Ok { .. }
            ));
            assert!(rt1.townsquare_chat.lock().unwrap().groups.is_empty());
            rt1.wal_checkpoint_full_if_configured("t-p-ckpt").unwrap();
        }

        // Verify ZERO plaintext canary bytes in raw SQLite DB files!
        #[allow(clippy::disallowed_methods)]
        let read_test_file = |p: &std::path::Path| std::fs::read(p);
        for suffix in ["", "-wal", "-shm"] {
            let candidate = std::path::PathBuf::from(format!("{}{}", db_path.display(), suffix));
            if let Ok(bytes) = read_test_file(&candidate) {
                let lossy = String::from_utf8_lossy(&bytes);
                assert!(
                    !lossy.contains(canary_group_name),
                    "plaintext canary leaked into {}",
                    candidate.display()
                );
            }
        }

        // Cold restart hydrates saved, muted, pinned, hidden, chat_last_read_unix & groups!
        {
            let rt2 = AppRuntime::new_with_entropy(false, clock, rng)
                .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
            assert!(matches!(
                rt2.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: root_dir.to_string_lossy().to_string(),
                        db_path: db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk_hex.as_str()),
                    },
                    "t-p-cfg2",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            let hydrated = expect_ok_json(dispatch_json(
                &rt2,
                serde_json::json!({ "command": "load_townsquare_state" }),
            ));
            assert_eq!(hydrated["pinned_post_ids"][0], pinned_id);
            assert_eq!(hydrated["saved_post_ids"][0], pinned_id);
            assert_eq!(hydrated["hidden_post_ids"][0], hidden_id);
            assert_eq!(hydrated["muted_pubkeys"][0], muted_pk);
            let groups = expect_ok_json(dispatch_json(
                &rt2,
                serde_json::json!({ "command": "load_chat_groups" }),
            ));
            assert!(groups["groups"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["id"] == "group-canary"));
            assert_eq!(
                rt2.townsquare_chat
                    .lock()
                    .unwrap()
                    .chat_last_read_unix
                    .get("group-canary")
                    .copied(),
                Some(now)
            );
        }

        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn adr0006_s10_6_nip25_likes_agenda_is_going_and_international_media() {
        // UTC 2026-12-23T12:00:00Z = 1_798_027_200
        let now = 1_798_027_200i64;
        let (rt, _clock, _rng, _own_pk) = mk_runtime(now, 6006);
        set_active_role(&rt, CommunityRole::Owner);

        // 1. Default international media state
        let init_state = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "load_townsquare_state" }),
        ));
        assert_eq!(
            init_state["public_blossom_server_url"],
            DEFAULT_PUBLIC_BLOSSOM_SERVER_URL
        );
        assert_eq!(init_state["show_international_images"], true);
        assert_eq!(init_state["liked_post_ids"].as_array().unwrap().len(), 0);

        // 2. Publish LocalCommunity note, restricted #board-private note, and PublicInternational note with 2 public https:// photos!
        let local_post = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "publish_townsquare_post",
                "scope": "local_community",
                "channel_h": "general",
                "content": "Fresh local harvest today!"
            }),
        ));
        let local_id = local_post["id"].as_str().unwrap().to_string();

        let board_post = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "publish_townsquare_post",
                "scope": "local_community",
                "channel_h": "board-private",
                "content": "Steward planning note"
            }),
        ));
        let board_id = board_post["id"].as_str().unwrap().to_string();

        let pub_img_1 = format!("https://blossom.primal.net/{}.jpg", "a".repeat(64));
        let pub_img_2 = "https://image.nostr.build/demo-photo.png".to_string();
        let pub_post = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "publish_townsquare_post",
                "scope": "public_international",
                "content": "Worldwide Nostr photo post!",
                "image_refs": [pub_img_1, pub_img_2]
            }),
        ));
        let pub_env: NostrEventEnvelope = serde_json::from_value(pub_post.clone()).unwrap();
        verify_nostr_event_signature(&pub_env, "t-106-pub-img").unwrap();
        assert!(!pub_env.has_nip70_protected_tag());
        assert!(pub_env.first_tag_value("h").is_none());
        let imeta_vals = pub_env.tag_values("imeta");
        assert_eq!(imeta_vals.len(), 2);
        assert_eq!(imeta_vals[0], format!("url {pub_img_1}"));
        assert_eq!(imeta_vals[1], format!("url {pub_img_2}"));
        let pub_id = pub_env.id.clone();

        // International image negative checks: private blossom://, private community host, http://, IP literal, non-443 port, >4 images
        let active_blossom = rt.communities.lock().unwrap().active().blossom_url;
        let active_relay_host = extract_host_lower_from_url(&rt.communities.lock().unwrap().active().relay_url).unwrap();
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "public_international",
                    "content": "Leak blossom://",
                    "image_refs": [format!("blossom://{}", "b".repeat(64))]
                }),
            ),
            ErrorCode::RelayScopeLeakBlocked,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "public_international",
                    "content": "Leak private community blossom",
                    "image_refs": [format!("{active_blossom}/{}.jpg", "c".repeat(64))]
                }),
            ),
            ErrorCode::RelayScopeLeakBlocked,
        );
        for bad_img in [
            "http://blossom.primal.net/a.jpg",
            "https://127.0.0.1/a.jpg",
            "https://localhost/a.jpg",
            "https://blossom.primal.net:8443/a.jpg",
            "javascript:alert(1)",
        ] {
            expect_err_code(
                dispatch_json(
                    &rt,
                    serde_json::json!({
                        "command": "publish_townsquare_post",
                        "scope": "public_international",
                        "content": "Bad public img",
                        "image_refs": [bad_img]
                    }),
                ),
                ErrorCode::BlossomOriginInsecure,
            );
        }

        // 3. ConfigureInternationalMedia validation & persistence
        for bad_server in [
            "http://blossom.primal.net",
            "https://127.0.0.1",
            "https://localhost",
            "https://blossom.primal.net:8443",
            "https://user@blossom.primal.net",
            "https://blossom.primal.net/upload",
            "https://blossom.primal.net?foo=bar",
        ] {
            expect_err_code(
                dispatch_json(
                    &rt,
                    serde_json::json!({
                        "command": "configure_international_media",
                        "public_blossom_server_url": bad_server
                    }),
                ),
                ErrorCode::WalletLnurlSsrfBlocked,
            );
        }
        // Private community relay or Blossom host MUST fail closed with RelayScopeLeakBlocked!
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "configure_international_media",
                    "public_blossom_server_url": format!("https://{active_relay_host}")
                }),
            ),
            ErrorCode::RelayScopeLeakBlocked,
        );
        if !active_blossom.is_empty() {
            expect_err_code(
                dispatch_json(
                    &rt,
                    serde_json::json!({
                        "command": "configure_international_media",
                        "public_blossom_server_url": active_blossom
                    }),
                ),
                ErrorCode::RelayScopeLeakBlocked,
            );
        }
        let cfg_ok = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "configure_international_media",
                "public_blossom_server_url": "https://blossom.nostr.build/",
                "show_international_images": false
            }),
        ));
        assert_eq!(cfg_ok["public_blossom_server_url"], "https://blossom.nostr.build");
        assert_eq!(cfg_ok["show_international_images"], false);

        // 4. NIP-25 Likes (kind:7): ACL, cross-scope, toggle ON/OFF, live sync & caps
        // Tourist denied
        set_active_role(&rt, CommunityRole::Tourist);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "toggle_like_townsquare_post",
                    "scope": "local_community",
                    "post_id": local_id
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );
        set_active_role(&rt, CommunityRole::Owner);

        // Missing post -> RelayChannelAclDenied
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "toggle_like_townsquare_post",
                    "scope": "local_community",
                    "post_id": "f".repeat(64)
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );

        // Cross-scope -> RelayScopeLeakBlocked
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "toggle_like_townsquare_post",
                    "scope": "public_international",
                    "post_id": local_id
                }),
            ),
            ErrorCode::RelayScopeLeakBlocked,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "toggle_like_townsquare_post",
                    "scope": "local_community",
                    "post_id": pub_id
                }),
            ),
            ErrorCode::RelayScopeLeakBlocked,
        );

        // Restricted channel (#board-private) like denied!
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "toggle_like_townsquare_post",
                    "scope": "local_community",
                    "post_id": board_id
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );

        // LocalCommunity like ON -> valid signed kind:7 with ["-"] & ["h", "general"]
        let like_local_on = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "toggle_like_townsquare_post",
                "scope": "local_community",
                "post_id": local_id
            }),
        ));
        assert_eq!(like_local_on["liked"], true);
        assert_eq!(like_local_on["likes_count"], 1);
        let local_k7: NostrEventEnvelope =
            serde_json::from_value(like_local_on["reaction_event"].clone()).unwrap();
        verify_nostr_event_signature(&local_k7, "t-106-k7-local").unwrap();
        assert_eq!(local_k7.kind, KIND_REACTION);
        assert_eq!(local_k7.content, "+");
        assert!(local_k7.has_nip70_protected_tag());
        assert_eq!(local_k7.first_tag_value("h"), Some("general"));
        assert_eq!(local_k7.first_tag_value("e"), Some(local_id.as_str()));

        // Toggle OFF cleanly (reaction_event null, likes_count 0)
        let like_local_off = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "toggle_like_townsquare_post",
                "scope": "local_community",
                "post_id": local_id
            }),
        ));
        assert_eq!(like_local_off["liked"], false);
        assert_eq!(like_local_off["likes_count"], 0);
        assert!(like_local_off["reaction_event"].is_null());

        // PublicInternational like ON -> valid signed kind:7 with ZERO ["-"] & ZERO h-tags
        let like_pub_on = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "toggle_like_townsquare_post",
                "scope": "public_international",
                "post_id": pub_id
            }),
        ));
        assert_eq!(like_pub_on["liked"], true);
        assert_eq!(like_pub_on["likes_count"], 1);
        let pub_k7: NostrEventEnvelope =
            serde_json::from_value(like_pub_on["reaction_event"].clone()).unwrap();
        verify_nostr_event_signature(&pub_k7, "t-106-k7-pub").unwrap();
        assert_eq!(pub_k7.kind, KIND_REACTION);
        assert!(!pub_k7.has_nip70_protected_tag());
        assert!(pub_k7.first_tag_value("h").is_none());

        // Live sync ingestion for kind:7 (dedup, dislike "-" ignored, NIP-70 enforced!)
        let sync_like = sign_test_ev(
            0x51,
            now + 5,
            KIND_REACTION,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "general".to_string()],
                vec!["e".to_string(), local_id.clone()],
            ],
            "+".to_string(),
        );
        let sync_dislike = sign_test_ev(
            0x52,
            now + 6,
            KIND_REACTION,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "general".to_string()],
                vec!["e".to_string(), local_id.clone()],
            ],
            "-".to_string(),
        );
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, sync_like.clone(), "t-k7-1")
            .unwrap());
        assert!(!rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, sync_like, "t-k7-dup")
            .unwrap());
        assert!(!rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, sync_dislike, "t-k7-neg")
            .unwrap());

        let state_after = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "load_townsquare_state" }),
        ));
        assert_eq!(state_after["like_counts"][&local_id], 1);
        assert_eq!(state_after["like_counts"][&pub_id], 1);
        assert_eq!(state_after["liked_post_ids"][0], pub_id);

        // 5. Home Agenda `is_going` RSVP surfacing for both kind:31923 (Unix) and kind:31922 (YYYY-MM-DD)!
        let time_ev_json = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "publish_townsquare_post",
                "scope": "local_community",
                "post_kind": "event",
                "content": "Saturday Bitcoin Coffee",
                "event_title": "Bitcoin Coffee",
                "event_start_unix": now + 86_400,
                "event_location_label": "Town Center Cafe"
            }),
        ));
        let time_ev_id = time_ev_json["id"].as_str().unwrap().to_string();

        // Ingest a kind:31922 date-based event for 2026-12-25 (day offset +2 from 2026-12-23!)
        let date_ev = sign_test_ev(
            0x55,
            now + 10,
            KIND_NIP52_DATE_EVENT,
            vec![
                vec!["-".to_string()],
                vec!["h".to_string(), "general".to_string()],
                vec!["d".to_string(), "ev-date-1".to_string()],
                vec!["title".to_string(), "Community Potluck".to_string()],
                vec!["start".to_string(), "2026-12-25".to_string()],
            ],
            "Bring a dish!".to_string(),
        );
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, date_ev.clone(), "t-ev-date")
            .unwrap());

        // Before RSVP: both projected on AgendaSevenDay with is_going == false
        let tiles_before = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "query_home_tiles" }),
        ));
        let agenda_before = tiles_before["tiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["tile_kind"] == "agenda_seven_day")
            .unwrap();
        assert_eq!(agenda_before["days"][1]["events"][0]["event_id"], time_ev_id);
        assert_eq!(agenda_before["days"][1]["events"][0]["is_going"], false);
        assert_eq!(agenda_before["days"][2]["events"][0]["event_id"], date_ev.id);
        assert_eq!(agenda_before["days"][2]["events"][0]["is_date_based"], true);
        assert_eq!(agenda_before["days"][2]["events"][0]["is_going"], false);

        // RSVP "accepted" on time_ev_id -> Home Agenda flips is_going == true!
        let _rsvp = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "rsvp_townsquare_event",
                "event_post_id": time_ev_id,
                "status": "accepted"
            }),
        ));
        let tiles_after = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "query_home_tiles" }),
        ));
        let agenda_after = tiles_after["tiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["tile_kind"] == "agenda_seven_day")
            .unwrap();
        assert_eq!(agenda_after["days"][1]["events"][0]["event_id"], time_ev_id);
        assert_eq!(agenda_after["days"][1]["events"][0]["is_going"], true);
        assert_eq!(agenda_after["days"][2]["events"][0]["is_going"], false);
    }

    #[test]
    fn sec_s106_02_and_cr_blocking_2_public_blossom_upload_and_switch_reset() {
        use crate::network::{
            LiveNetworkTransport, Nip42SignerFn, RelayPublishResult, RelaySyncBatchResult,
            TransportFuture, MEDIA_STAGING_DIR_NAME,
        };
        use adapter_relay_sync::http_client::{
            parse_public_blossom_upload_http_response, AdmissionRedeemWireResult,
            BlossomFetchWireResult, BlossomUploadWireResult, Nip11FetchedDocument,
            PublicBlossomUploadWireResult,
        };
        use core_types::MediaClass;
        use std::sync::Mutex;

        fn base64_decode_standard(input: &str) -> Vec<u8> {
            let mut vals = Vec::with_capacity(input.len());
            for b in input.bytes() {
                if b == b'=' {
                    break;
                }
                let v = match b {
                    b'A'..=b'Z' => b - b'A',
                    b'a'..=b'z' => b - b'a' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => panic!("invalid base64 byte {b}"),
                };
                vals.push(v);
            }
            let mut out = Vec::new();
            for chunk in vals.chunks(4) {
                let n0 = chunk[0];
                let n1 = chunk[1];
                out.push((n0 << 2) | (n1 >> 4));
                if chunk.len() > 2 {
                    let n2 = chunk[2];
                    out.push((n1 << 4) | (n2 >> 2));
                    if chunk.len() > 3 {
                        let n3 = chunk[3];
                        out.push((n2 << 6) | n3);
                    }
                }
            }
            out
        }

        #[derive(Clone)]
        enum MockUploadMode {
            Valid,
            BadSha256,
            SpoofPrivateUrl(String),
            SpoofHttpUrl,
        }

        struct CapturedUpload {
            origin: String,
            mime: String,
            sha256: String,
            auth_header: String,
            bytes_len: usize,
        }

        struct MockPublicBlossomTransport {
            mode: Mutex<MockUploadMode>,
            captured: Mutex<Option<CapturedUpload>>,
        }

        impl LiveNetworkTransport for MockPublicBlossomTransport {
            fn is_live_enabled(&self) -> bool {
                true
            }
            fn fetch_nip11<'a>(
                &'a self,
                relay_url: &'a str,
                cancel_rx: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> TransportFuture<'a, Nip11FetchedDocument> {
                DisabledLiveNetworkTransport.fetch_nip11(relay_url, cancel_rx, trace_id)
            }
            fn redeem_admission_invite<'a>(
                &'a self,
                relay_url: &'a str,
                invite_code: &'a str,
                x_nostr_auth_json: &'a str,
                cancel_rx: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> TransportFuture<'a, AdmissionRedeemWireResult> {
                DisabledLiveNetworkTransport.redeem_admission_invite(
                    relay_url,
                    invite_code,
                    x_nostr_auth_json,
                    cancel_rx,
                    trace_id,
                )
            }
            fn sync_community_relay<'a>(
                &'a self,
                canonical_relay_url: &'a str,
                since_unix: Option<i64>,
                sign_nip42: Nip42SignerFn,
                cancel_rx: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> TransportFuture<'a, RelaySyncBatchResult> {
                DisabledLiveNetworkTransport.sync_community_relay(
                    canonical_relay_url,
                    since_unix,
                    sign_nip42,
                    cancel_rx,
                    trace_id,
                )
            }
            fn publish_community_event<'a>(
                &'a self,
                canonical_relay_url: &'a str,
                event: &'a NostrEventEnvelope,
                sign_nip42: Nip42SignerFn,
                cancel_rx: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> TransportFuture<'a, RelayPublishResult> {
                DisabledLiveNetworkTransport.publish_community_event(
                    canonical_relay_url,
                    event,
                    sign_nip42,
                    cancel_rx,
                    trace_id,
                )
            }
            fn sync_public_relay<'a>(
                &'a self,
                public_relay_url: &'a str,
                since_unix: Option<i64>,
                cancel_rx: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> TransportFuture<'a, Vec<NostrEventEnvelope>> {
                DisabledLiveNetworkTransport.sync_public_relay(
                    public_relay_url,
                    since_unix,
                    cancel_rx,
                    trace_id,
                )
            }
            fn publish_public_event<'a>(
                &'a self,
                public_relay_url: &'a str,
                event: &'a NostrEventEnvelope,
                known_private_origins: &'a [String],
                cancel_rx: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> TransportFuture<'a, (bool, String)> {
                DisabledLiveNetworkTransport.publish_public_event(
                    public_relay_url,
                    event,
                    known_private_origins,
                    cancel_rx,
                    trace_id,
                )
            }
            fn upload_blossom<'a>(
                &'a self,
                blossom_origin: &'a str,
                storage_class: MediaClass,
                mime: &'a str,
                stripped_bytes: &'a [u8],
                expected_sha256: &'a str,
                x_nostr_auth_json: &'a str,
                cancel_rx: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> TransportFuture<'a, BlossomUploadWireResult> {
                DisabledLiveNetworkTransport.upload_blossom(
                    blossom_origin,
                    storage_class,
                    mime,
                    stripped_bytes,
                    expected_sha256,
                    x_nostr_auth_json,
                    cancel_rx,
                    trace_id,
                )
            }
            fn fetch_blossom<'a>(
                &'a self,
                blossom_origin: &'a str,
                sha256: &'a str,
                storage_class: MediaClass,
                x_nostr_auth_json: Option<&'a str>,
                cancel_rx: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> TransportFuture<'a, BlossomFetchWireResult> {
                DisabledLiveNetworkTransport.fetch_blossom(
                    blossom_origin,
                    sha256,
                    storage_class,
                    x_nostr_auth_json,
                    cancel_rx,
                    trace_id,
                )
            }
            fn upload_public_blossom<'a>(
                &'a self,
                blossom_origin: &'a str,
                mime: &'a str,
                stripped_bytes: &'a [u8],
                expected_sha256: &'a str,
                authorization_header: &'a str,
                _cancel_rx: tokio::sync::watch::Receiver<u64>,
                _trace_id: &'a str,
            ) -> TransportFuture<'a, PublicBlossomUploadWireResult> {
                let origin = blossom_origin.to_string();
                let mime_s = mime.to_string();
                let sha = expected_sha256.to_string();
                let auth = authorization_header.to_string();
                let size_bytes = stripped_bytes.len() as u64;
                *self.captured.lock().unwrap() = Some(CapturedUpload {
                    origin: origin.clone(),
                    mime: mime_s.clone(),
                    sha256: sha.clone(),
                    auth_header: auth,
                    bytes_len: stripped_bytes.len(),
                });
                let mode = self.mode.lock().unwrap().clone();
                Box::pin(async move {
                    match mode {
                        MockUploadMode::Valid => Ok(PublicBlossomUploadWireResult {
                            url: format!("{origin}/{sha}.png"),
                            sha256: sha,
                            mime: mime_s,
                            size_bytes,
                        }),
                        MockUploadMode::BadSha256 => Ok(PublicBlossomUploadWireResult {
                            url: format!("{origin}/{sha}.png"),
                            sha256: "f".repeat(64),
                            mime: mime_s,
                            size_bytes,
                        }),
                        MockUploadMode::SpoofPrivateUrl(priv_url) => {
                            Ok(PublicBlossomUploadWireResult {
                                url: priv_url,
                                sha256: sha,
                                mime: mime_s,
                                size_bytes,
                            })
                        }
                        MockUploadMode::SpoofHttpUrl => Ok(PublicBlossomUploadWireResult {
                            url: format!("http://blossom.primal.net/{sha}.png"),
                            sha256: sha,
                            mime: mime_s,
                            size_bytes,
                        }),
                    }
                })
            }
        }

        let now = 1_798_030_000i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(7007));
        let transport = Arc::new(MockPublicBlossomTransport {
            mode: Mutex::new(MockUploadMode::Valid),
            captured: Mutex::new(None),
        });
        let rt = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(transport.clone());

        let uniq = format!("pca_s106_bud02_{}", std::process::id());
        let root_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target")
            .join("pca-test-sandboxes")
            .join(uniq);
        let _ = std::fs::remove_dir_all(&root_dir);
        let staging_dir = root_dir.join(MEDIA_STAGING_DIR_NAME);
        std::fs::create_dir_all(&staging_dir).unwrap();
        let db_path = root_dir.join("runtime.db");
        let msk_hex = "b2".repeat(32);

        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: root_dir.to_string_lossy().to_string(),
                    db_path: db_path.to_string_lossy().to_string(),
                    master_storage_key_hex: RedactedMskHex::from(msk_hex.as_str()),
                },
                "t-bud02-cfg",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let own_pk = rt
            .provision_native_account(rng.as_ref(), "123456", "t-bud02-prov")
            .unwrap();
        // Seed live-mode Community A (since live transport prunes RFC 2606 `.example` demo communities!)
        {
            let mut c_guard = rt.communities.lock().unwrap();
            let mut comm_a = c_guard.active();
            comm_a.community_id = "comm-a".to_string();
            comm_a.name = "Community A".to_string();
            comm_a.relay_url = "wss://relay.comm-a.org".to_string();
            comm_a.blossom_url = "https://media.comm-a.org".to_string();
            comm_a.lnurl_domain = "comm-a.org".to_string();
            comm_a.role = CommunityRole::Neighbor;
            c_guard.active_community_id = comm_a.community_id.clone();
            c_guard
                .catalog_by_relay
                .insert(comm_a.relay_url.clone(), comm_a.clone());
            c_guard.joined.push(comm_a);
        }

        let minimal_png: &[u8] = &[
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H',
            b'D', b'R', 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00,
            0x00, 0x90, 0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, b'I', b'D', b'A', b'T', 0x08,
            0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D,
            0xB0, 0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82,
        ];
        #[allow(clippy::disallowed_methods)]
        let write_staged = |name: &str, bytes: &[u8]| -> std::path::PathBuf {
            let p = staging_dir.join(name);
            std::fs::write(&p, bytes).unwrap();
            p
        };

        // 1. Happy path: valid PNG upload signs BUD-01 kind:24242 auth event (zero ["-"]), verifies BIP-340 sig & unlinks staged file!
        let p_ok = write_staged("photo_ok.png", minimal_png);
        let up_ok = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "upload_public_blossom_image_file",
                "staged_file_path": p_ok.to_string_lossy().to_string(),
                "mime": "image/png"
            }),
        ));
        assert_eq!(up_ok["auth_event_kind"], 24242);
        assert_eq!(up_ok["mime"], "image/png");
        assert!(!p_ok.exists(), "staged file MUST be unlinked after upload");

        let cap = transport.captured.lock().unwrap().take().unwrap();
        assert_eq!(cap.origin, DEFAULT_PUBLIC_BLOSSOM_SERVER_URL);
        assert_eq!(cap.mime, "image/png");
        assert_eq!(up_ok["sha256"], cap.sha256);
        assert_eq!(
            up_ok["url"],
            format!("{}/{}.png", DEFAULT_PUBLIC_BLOSSOM_SERVER_URL, cap.sha256)
        );
        assert!(cap.bytes_len > 0);
        let b64_payload = cap
            .auth_header
            .strip_prefix("Nostr ")
            .expect("Authorization header must start with 'Nostr '");
        let auth_ev: NostrEventEnvelope =
            serde_json::from_slice(&base64_decode_standard(b64_payload)).unwrap();
        verify_nostr_event_signature(&auth_ev, "t-bud02-sig").unwrap();
        assert_eq!(auth_ev.kind, 24242);
        assert_eq!(auth_ev.pubkey, own_pk);
        assert_eq!(auth_ev.content, "Upload image");
        assert!(!auth_ev.has_nip70_protected_tag());
        assert!(auth_ev.first_tag_value("h").is_none());
        assert_eq!(auth_ev.first_tag_value("t"), Some("upload"));
        assert_eq!(auth_ev.first_tag_value("x"), Some(cap.sha256.as_str()));
        assert_eq!(
            auth_ev.first_tag_value("expiration"),
            Some((now + 300).to_string().as_str())
        );

        // 2. Negative: Tourist denied fail-closed (`RelayChannelAclDenied`)
        set_active_role(&rt, CommunityRole::Tourist);
        let p_tour = write_staged("photo_tour.png", minimal_png);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "upload_public_blossom_image_file",
                    "staged_file_path": p_tour.to_string_lossy().to_string(),
                    "mime": "image/png"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );
        set_active_role(&rt, CommunityRole::Neighbor);

        // 3. Negative: Unsupported MIME (`BlossomMimeRejected`) & oversized > 2 MiB (`BlossomQuotaExceeded`)
        let p_mime = write_staged("photo_bad_mime.gif", minimal_png);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "upload_public_blossom_image_file",
                    "staged_file_path": p_mime.to_string_lossy().to_string(),
                    "mime": "image/gif"
                }),
            ),
            ErrorCode::BlossomMimeRejected,
        );
        let oversized = vec![0u8; (PUBLIC_BLOSSOM_IMAGE_MAX_BYTES as usize) + 1];
        let p_big = write_staged("photo_big.png", &oversized);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "upload_public_blossom_image_file",
                    "staged_file_path": p_big.to_string_lossy().to_string(),
                    "mime": "image/png"
                }),
            ),
            ErrorCode::BlossomQuotaExceeded,
        );

        // 4. Negative: Descriptor SHA-256 mismatch, spoofed private community URL, spoofed http:// URL
        *transport.mode.lock().unwrap() = MockUploadMode::BadSha256;
        let p_sha = write_staged("photo_sha.png", minimal_png);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "upload_public_blossom_image_file",
                    "staged_file_path": p_sha.to_string_lossy().to_string(),
                    "mime": "image/png"
                }),
            ),
            ErrorCode::BlossomHashMismatch,
        );

        let active_blossom = rt.communities.lock().unwrap().active().blossom_url;
        *transport.mode.lock().unwrap() =
            MockUploadMode::SpoofPrivateUrl(format!("{active_blossom}/{}.png", "d".repeat(64)));
        let p_priv = write_staged("photo_priv.png", minimal_png);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "upload_public_blossom_image_file",
                    "staged_file_path": p_priv.to_string_lossy().to_string(),
                    "mime": "image/png"
                }),
            ),
            ErrorCode::RelayScopeLeakBlocked,
        );

        *transport.mode.lock().unwrap() = MockUploadMode::SpoofHttpUrl;
        let p_http = write_staged("photo_http.png", minimal_png);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "upload_public_blossom_image_file",
                    "staged_file_path": p_http.to_string_lossy().to_string(),
                    "mime": "image/png"
                }),
            ),
            ErrorCode::BlossomOriginInsecure,
        );

        // 5. Negative: HTTP parser blocks 3xx redirects (`BlossomSsrfBlocked`) & SHA-256 mismatches (`BlossomHashMismatch`)
        assert_eq!(
            parse_public_blossom_upload_http_response(
                302,
                b"",
                &cap.sha256,
                "image/png",
                67,
                "t-bud02-302"
            )
            .unwrap_err()
            .code,
            ErrorCode::BlossomSsrfBlocked
        );
        assert_eq!(
            parse_public_blossom_upload_http_response(
                200,
                format!(
                    "{{\"url\":\"https://blossom.primal.net/{}.png\",\"sha256\":\"{}\"}}",
                    cap.sha256,
                    "e".repeat(64)
                )
                .as_bytes(),
                &cap.sha256,
                "image/png",
                67,
                "t-bud02-badsha"
            )
            .unwrap_err()
            .code,
            ErrorCode::BlossomHashMismatch
        );

        // 6. Negative: Private-community-host collision fails closed on upload (`RelayScopeLeakBlocked`)
        {
            rt.townsquare_chat.lock().unwrap().public_blossom_server_url = active_blossom;
        }
        let p_coll = write_staged("photo_coll.png", minimal_png);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "upload_public_blossom_image_file",
                    "staged_file_path": p_coll.to_string_lossy().to_string(),
                    "mime": "image/png"
                }),
            ),
            ErrorCode::RelayScopeLeakBlocked,
        );

        // 7. SEC-S106-02: Configure `https://media.comm-b.org` while in Community A, then switch to Community B
        // whose Blossom host is `media.comm-b.org` -> automatically resets to `DEFAULT_PUBLIC_BLOSSOM_SERVER_URL`!
        let cfg_b = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "configure_international_media",
                "public_blossom_server_url": "https://media.comm-b.org"
            }),
        ));
        assert_eq!(
            cfg_b["public_blossom_server_url"],
            "https://media.comm-b.org"
        );
        {
            let mut c_guard = rt.communities.lock().unwrap();
            let mut comm_b = c_guard.active();
            comm_b.community_id = "comm-b".to_string();
            comm_b.name = "Community B".to_string();
            comm_b.relay_url = "wss://relay.comm-b.org".to_string();
            comm_b.blossom_url = "https://media.comm-b.org".to_string();
            comm_b.lnurl_domain = "comm-b.org".to_string();
            comm_b.role = CommunityRole::Neighbor;
            c_guard
                .catalog_by_relay
                .insert(comm_b.relay_url.clone(), comm_b.clone());
            c_guard.joined.push(comm_b);
        }
        let _switched = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "switch_active_community",
                "community_id": "comm-b"
            }),
        ));
        let state_after_switch = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({ "command": "load_townsquare_state" }),
        ));
        assert_eq!(
            state_after_switch["public_blossom_server_url"],
            DEFAULT_PUBLIC_BLOSSOM_SERVER_URL
        );

        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn sec_d_02_ingest_group_metadata_30078_rejects_leading_hash_slugs_fail_closed() {
        let (rt, _clock, _rng, own_pk) = mk_runtime(1_760_000_000, 9901);
        let suffix = creator_slug_tag(&own_pk);
        let valid_slug = format!("group-builders-{suffix}");

        // Helper to sign a local NIP-70 kind:30078 event from own vault
        let sign_30078 = |d_tag: &str, content: serde_json::Value| {
            rt.security
                .sign_and_validate_egress_event(
                    RelayScope::LocalCommunity,
                    RelayScope::LocalCommunity,
                    &[],
                    30078,
                    vec![vec!["-".to_string()], vec!["d".to_string(), d_tag.to_string()]],
                    content.to_string(),
                    rt.entropy.as_ref(),
                    "t-secd02-sign",
                )
                .expect("sign 30078")
        };

        // 1. Leading `#` in `d`-tag slug (`kijiji/group/#group-builders-.../<pk>`) rejected fail-closed
        let bad_d_tag_owner = sign_30078(
            &format!("{GROUP_METADATA_D_TAG_PREFIX}#{valid_slug}/{own_pk}"),
            serde_json::json!({
                "slug": format!("#{valid_slug}"),
                "name": "Hash Prefix Group",
                "access_mode": "open_community",
                "archived": false
            }),
        );
        assert!(
            !rt.ingest_synced_nip29_group_metadata_30078(&bad_d_tag_owner, "t-secd02-bad-d1"),
            "leading '#' in d-tag owner slug must be rejected fail-closed"
        );

        // 2. Leading `#` in steward vanity `d`-tag (`kijiji/group/#group-stewards`) rejected fail-closed
        {
            let mut cg = rt.communities.lock().unwrap();
            let active_id = cg.active_community_id.clone();
            if let Some(c) = cg.joined.iter_mut().find(|c| c.community_id == active_id) {
                c.role = CommunityRole::Owner;
            }
        }
        let bad_d_tag_steward = sign_30078(
            &format!("{GROUP_METADATA_D_TAG_PREFIX}#group-stewards"),
            serde_json::json!({
                "slug": "#group-stewards",
                "name": "Hash Steward Group",
                "access_mode": "open_community",
                "archived": false
            }),
        );
        assert!(
            !rt.ingest_synced_nip29_group_metadata_30078(&bad_d_tag_steward, "t-secd02-bad-d2"),
            "leading '#' in steward vanity d-tag slug must be rejected fail-closed"
        );

        // 3. Clean `d`-tag with `#`-prefixed JSON `slug` rejected fail-closed
        let bad_json_slug = sign_30078(
            &format!("{GROUP_METADATA_D_TAG_PREFIX}{valid_slug}/{own_pk}"),
            serde_json::json!({
                "slug": format!("#{valid_slug}"),
                "name": "Mismatch JSON Hash Slug",
                "access_mode": "open_community",
                "archived": false
            }),
        );
        assert!(
            !rt.ingest_synced_nip29_group_metadata_30078(&bad_json_slug, "t-secd02-bad-json"),
            "leading '#' in JSON slug must be rejected fail-closed"
        );

        // 4. Clean `d`-tag and clean JSON `slug` ingests cleanly
        let clean_ev = sign_30078(
            &format!("{GROUP_METADATA_D_TAG_PREFIX}{valid_slug}/{own_pk}"),
            serde_json::json!({
                "slug": valid_slug,
                "name": "Builders Circle",
                "access_mode": "open_community",
                "archived": false
            }),
        );
        assert!(
            rt.ingest_synced_nip29_group_metadata_30078(&clean_ev, "t-secd02-clean"),
            "clean group metadata 30078 must ingest"
        );
    }

    #[test]
    fn sprint_g_public_blossom_fallback_chain_and_private_host_firewall() {
        use crate::network::{LiveNetworkTransport, Nip42SignerFn, TransportFuture};
        use adapter_relay_sync::http_client::PublicBlossomUploadWireResult;
        use std::sync::Mutex;

        struct FallbackMockTransport {
            attempted_origins: Mutex<Vec<String>>,
            auth_headers: Mutex<Vec<String>>,
            succeed_on_origin: Mutex<Option<String>>,
        }

        impl LiveNetworkTransport for FallbackMockTransport {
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
            fn upload_public_blossom<'a>(
                &'a self,
                blossom_origin: &'a str,
                mime: &'a str,
                stripped_bytes: &'a [u8],
                expected_sha256: &'a str,
                authorization_header: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> TransportFuture<'a, PublicBlossomUploadWireResult> {
                self.attempted_origins
                    .lock()
                    .unwrap()
                    .push(blossom_origin.to_string());
                self.auth_headers
                    .lock()
                    .unwrap()
                    .push(authorization_header.to_string());
                let target = self.succeed_on_origin.lock().unwrap().clone();
                let origin = blossom_origin.to_string();
                let sha = expected_sha256.to_string();
                let m = mime.to_string();
                let sz = stripped_bytes.len() as u64;
                Box::pin(async move {
                    if target.as_deref() == Some(origin.as_str()) {
                        Ok(PublicBlossomUploadWireResult {
                            url: format!("{origin}/{sha}.png"),
                            sha256: sha,
                            mime: m,
                            size_bytes: sz,
                        })
                    } else {
                        Err(DomainError::new(
                            ErrorCode::RelayRateLimited,
                            "mock-public-blossom",
                            trace_id,
                        ))
                    }
                })
            }
        }

        // Candidate chain strictly excludes private community hosts and caps at 3 attempts!
        let chain_priv_excluded = build_public_blossom_candidate_chain(
            "https://blossom.primal.net",
            &[
                "wss://relay.kijiji.org".to_string(),
                "https://blossom.band".to_string(),
            ],
            "https://media.kijiji.org",
            "t-sg-chain",
        )
        .unwrap();
        assert_eq!(
            chain_priv_excluded,
            vec![
                "https://blossom.primal.net".to_string(),
                "https://cdn.satellite.earth".to_string(),
            ],
            "private community host colliding with fallback MUST be excluded"
        );
        let chain_custom_capped = build_public_blossom_candidate_chain(
            "https://blossom.nostr.build",
            &["wss://relay.kijiji.org".to_string()],
            "https://media.kijiji.org",
            "t-sg-chain-cap",
        )
        .unwrap();
        assert_eq!(chain_custom_capped.len(), PUBLIC_BLOSSOM_MAX_ATTEMPTS);
        assert_eq!(
            chain_custom_capped,
            vec![
                "https://blossom.nostr.build".to_string(),
                "https://blossom.primal.net".to_string(),
                "https://blossom.band".to_string(),
            ]
        );

        // Live upload: primary fails (429) -> fallback 2 (`https://blossom.band`) succeeds with fresh BUD-02 auth!
        let transport = Arc::new(FallbackMockTransport {
            attempted_origins: Mutex::new(Vec::new()),
            auth_headers: Mutex::new(Vec::new()),
            succeed_on_origin: Mutex::new(Some("https://blossom.band".to_string())),
        });
        let clock = Arc::new(VirtualClock::new(1_710_000_500));
        let rng = Arc::new(SeededDeterministicRng::new(0x56_B1));
        let rt = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(transport.clone());

        let tmp = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target")
            .join("pca-test-sandboxes")
            .join(format!("pca_sg_blossom_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let staging = tmp.join("media_staging");
        std::fs::create_dir_all(&staging).unwrap();
        let db = tmp.join("vault.db");
        let _ = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "configure_native_storage",
                "storage_root_dir": tmp.to_string_lossy().to_string(),
                "db_path": db.to_string_lossy().to_string(),
                "master_storage_key_hex": "88".repeat(32)
            }),
        ));
        let _own_pk = rt
            .provision_native_account(rng.as_ref(), "1234", "t-sg-bl-prov")
            .unwrap();
        {
            let mut cg = rt.communities.lock().unwrap();
            let comm = crate::queries::CommunityStateDto {
                community_id: "hub-bl".to_string(),
                name: "Blossom Hub".to_string(),
                relay_url: "wss://relay.bl-hub.org".to_string(),
                blossom_url: "https://media.bl-hub.org".to_string(),
                lnurl_domain: "bl-hub.org".to_string(),
                address_rail_mode: core_types::CommunityLnurlMode::SelfHostedCommunityLnurl,
                relay_pubkey: None,
                authoritative_lnurl_nostr_pubkey: None,
                fiat_currency: "KES".to_string(),
                city_weather_code: crate::queries::CityWeatherCode::Sunny,
                role: CommunityRole::Neighbor,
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

        let minimal_png: &[u8] = &[
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H',
            b'D', b'R', 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00,
            0x00, 0x90, 0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, b'I', b'D', b'A', b'T', 0x08,
            0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D,
            0xB0, 0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82,
        ];
        let p_fb = staging.join("fallback_ok.png");
        #[allow(clippy::disallowed_methods)]
        std::fs::write(&p_fb, minimal_png).unwrap();
        let res = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "upload_public_blossom_image_file",
                "staged_file_path": p_fb.to_string_lossy().to_string(),
                "mime": "image/png"
            }),
        ));
        assert_eq!(res["blossom_url"], "https://blossom.band");
        let sha = res["sha256"].as_str().unwrap();
        assert_eq!(res["full_url"], format!("https://blossom.band/{sha}.png"));
        let attempted = transport.attempted_origins.lock().unwrap().clone();
        assert_eq!(
            attempted,
            vec![
                "https://blossom.primal.net".to_string(),
                "https://blossom.band".to_string(),
            ]
        );
        assert_eq!(transport.auth_headers.lock().unwrap().len(), 2);

        drop(rt);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sprint_g_group_chat_kind9_imeta_accepted_and_private_e2ee_blocked() {
        let clock = Arc::new(VirtualClock::new(1_710_000_900));
        let rng = Arc::new(SeededDeterministicRng::new(0x56_99));
        let rt = AppRuntime::new_with_entropy(false, clock, rng.clone());
        let own_pk = rt
            .provision_native_account(rng.as_ref(), "1234", "t-sg-k9-prov")
            .unwrap();
        {
            let mut cg = rt.communities.lock().unwrap();
            let comm = crate::queries::CommunityStateDto {
                community_id: "hub-sg-k9".to_string(),
                name: "Group Media Hub".to_string(),
                relay_url: "wss://relay.sg-k9.org".to_string(),
                blossom_url: "https://media.sg-k9.org".to_string(),
                lnurl_domain: "sg-k9.org".to_string(),
                address_rail_mode: core_types::CommunityLnurlMode::SelfHostedCommunityLnurl,
                relay_pubkey: None,
                authoritative_lnurl_nostr_pubkey: None,
                fiat_currency: "KES".to_string(),
                city_weather_code: crate::queries::CityWeatherCode::Sunny,
                role: CommunityRole::Neighbor,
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
        set_active_role(&rt, CommunityRole::Neighbor);
        let peer_a = "aa".repeat(32);
        let peer_b = "bb".repeat(32);

        // 1. Create a public community group (`community_nip29`)
        let comm_grp = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "create_chat_group",
                "name": "Market Growers",
                "kind": "community_nip29",
                "visibility": "open_community",
                "slug": "group-market-growers"
            }),
        ));
        let comm_gid = comm_grp["group_id"].as_str().unwrap().to_string();

        // 2. Create a private E2EE group (`private_e2ee`, 3 participants)
        let e2ee_grp = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "create_chat_group",
                "name": "Secret Circle",
                "kind": "private_e2ee",
                "visibility": "invite_only",
                "member_pubkeys": [peer_a, peer_b]
            }),
        ));
        let e2ee_gid = e2ee_grp["group_id"].as_str().unwrap().to_string();

        let active_blossom = rt.communities.lock().unwrap().active().blossom_url;
        let digest = "a1".repeat(32);
        let pinned_url = format!("{active_blossom}/blossom/{digest}");

        // 3. Community group accepts pinned Blossom photo EVEN with empty text caption & emits NIP-92 imeta!
        let photo_msg = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "send_group_chat_message",
                "group_id": comm_gid,
                "content": "",
                "image_url": pinned_url,
                "image_sha256": digest,
                "image_mime": "image/jpeg"
            }),
        ));
        assert_eq!(photo_msg["image_url"], pinned_url);
        assert_eq!(photo_msg["image_sha256"], digest);
        assert_eq!(photo_msg["image_mime"], "image/jpeg");
        let signed_ev: NostrEventEnvelope =
            serde_json::from_value(photo_msg["event"].clone()).unwrap();
        assert_eq!(signed_ev.kind, KIND_NIP29_CHAT_MESSAGE);
        assert!(signed_ev.tags.iter().any(|t| {
            t.len() == 4
                && t[0] == "imeta"
                && t[1] == format!("url {pinned_url}")
                && t[2] == "m image/jpeg"
                && t[3] == format!("x {digest}")
        }));

        // 4. Symmetric inbound `ingest_synced_group_chat_kind9` re-hydrates `imeta` cleanly!
        let remote_ev = {
            let mut ev = signed_ev.clone();
            ev.id = "f2".repeat(32);
            ev.pubkey = own_pk;
            ev
        };
        assert!(rt.ingest_synced_group_chat_kind9(&remote_ev, "t-sg-k9-ingest"));
        let loaded = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "load_group_chat_messages",
                "group_id": comm_gid
            }),
        ));
        let msgs = loaded["messages"].as_array().unwrap();
        let synced_msg = msgs.iter().find(|m| m["id"] == remote_ev.id).unwrap();
        assert_eq!(synced_msg["image_url"], pinned_url);
        assert_eq!(synced_msg["image_sha256"], digest);
        assert_eq!(synced_msg["image_mime"], "image/jpeg");

        // 5. External unpinned URL or hash mismatch fails closed (`BlossomOriginInsecure`)!
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "send_group_chat_message",
                    "group_id": comm_gid,
                    "content": "bad host",
                    "image_url": format!("https://evil.tracker.net/blossom/{digest}"),
                    "image_sha256": digest,
                    "image_mime": "image/jpeg"
                }),
            ),
            ErrorCode::BlossomOriginInsecure,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "send_group_chat_message",
                    "group_id": comm_gid,
                    "content": "hash mismatch",
                    "image_url": pinned_url,
                    "image_sha256": "b2".repeat(32),
                    "image_mime": "image/jpeg"
                }),
            ),
            ErrorCode::BlossomOriginInsecure,
        );

        // 6. `private_e2ee` group with ANY `image_*` field MUST fail closed with `BlossomClassB2PlaintextBlocked`!
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "send_group_chat_message",
                    "group_id": e2ee_gid,
                    "content": "nope",
                    "image_url": pinned_url,
                    "image_sha256": digest,
                    "image_mime": "image/jpeg"
                }),
            ),
            ErrorCode::BlossomClassB2PlaintextBlocked,
        );
    }

    #[test]
    fn sprint_h_submit_townsquare_report_signal_enforces_rbac_validation_and_nip98_payload_hash() {
        use crate::network::{
            LiveNetworkTransport, Nip42SignerFn, RelayPublishResult, RelaySyncBatchResult,
            TownsquareReportSignalWireResponse, TransportFuture,
        };
        use std::sync::Mutex;

        struct ReportSignalMockTransport {
            calls: Mutex<Vec<(String, String, String)>>,
        }
        impl LiveNetworkTransport for ReportSignalMockTransport {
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
            ) -> TransportFuture<'a, RelaySyncBatchResult> {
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
            ) -> TransportFuture<'a, RelayPublishResult> {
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
            fn submit_townsquare_report_signal<'a>(
                &'a self,
                _: &'a str,
                target_event_id: &'a str,
                category: &'a str,
                nip98_auth_json: &'a str,
                _: tokio::sync::watch::Receiver<u64>,
                _: &'a str,
            ) -> TransportFuture<'a, TownsquareReportSignalWireResponse> {
                self.calls.lock().unwrap().push((
                    target_event_id.to_string(),
                    category.to_string(),
                    nip98_auth_json.to_string(),
                ));
                Box::pin(async move {
                    Ok(TownsquareReportSignalWireResponse {
                        status: "recorded".to_string(),
                    })
                })
            }
        }

        let transport = Arc::new(ReportSignalMockTransport {
            calls: Mutex::new(Vec::new()),
        });
        let clock = Arc::new(VirtualClock::new(1_710_200_000));
        let rng = Arc::new(SeededDeterministicRng::new(0x58_B2));
        let rt = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(transport.clone());
        let _own_pk = rt
            .provision_native_account(rng.as_ref(), "1234", "t-sh-rsg-prov")
            .unwrap();

        let set_role = |role: CommunityRole| {
            let mut cg = rt.communities.lock().unwrap();
            let comm = crate::queries::CommunityStateDto {
                community_id: "kimbo-rsg".to_string(),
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

        let target_id = "ab".repeat(32);

        // 1. Tourist MUST be denied fail-closed (`RelayChannelAclDenied`)
        set_role(CommunityRole::Tourist);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "submit_townsquare_report_signal",
                    "target_event_id": target_id,
                    "category": "spam"
                }),
            ),
            ErrorCode::RelayChannelAclDenied,
        );

        // 2. Neighbor with invalid category or malformed target_event_id fails closed (`ProfileMetadataInvalid`)
        set_role(CommunityRole::Neighbor);
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "submit_townsquare_report_signal",
                    "target_event_id": target_id,
                    "category": "bogus_category"
                }),
            ),
            ErrorCode::ProfileMetadataInvalid,
        );
        expect_err_code(
            dispatch_json(
                &rt,
                serde_json::json!({
                    "command": "submit_townsquare_report_signal",
                    "target_event_id": "not-64-hex",
                    "category": "scam"
                }),
            ),
            ErrorCode::ProfileMetadataInvalid,
        );

        // 3. Valid Neighbor request succeeds and signs exact NIP-98 SHA-256 payload digest!
        let ok = expect_ok_json(dispatch_json(
            &rt,
            serde_json::json!({
                "command": "submit_townsquare_report_signal",
                "target_event_id": target_id,
                "category": "scam"
            }),
        ));
        assert_eq!(ok["status"], "recorded");
        let calls = transport.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, target_id);
        assert_eq!(calls[0].1, "scam");
        let auth_ev: NostrEventEnvelope = serde_json::from_str(&calls[0].2).unwrap();
        assert_eq!(auth_ev.kind, 27235);
        let expected_sha =
            sha256_hex(build_townsquare_report_signal_request_body(&target_id, "scam").as_bytes());
        assert_eq!(auth_ev.first_tag_value("payload"), Some(expected_sha.as_str()));
        assert_eq!(
            auth_ev.first_tag_value("u"),
            Some("https://relay.kimbo.example/api/v1/townsquare/report-signal")
        );
    }
}
