//! Role-Gated `NIP-29` Townsquare & Classroom Channel ACLs (`FE-01`, `FE-03`, `SEC-EXP-01`, `SEC-P4S0-01`, `NEG-13`).
//!
//! Enforces **ALL** `h`-tags, **ALL** `d`-tags (`kind:39000..=39003`), AND **ALL** cohort `NIP-52` tags
//! (`kind:31922..=31925`) without short-circuiting, defeating multi-tag spoofing (`SEC-P4S0-01`).

use crate::classroom::{
    can_learner_access_course, is_classroom_status_visible_to_learners_at,
    is_classroom_status_visible_to_learners_at_parts, parse_course_allowed_roles,
    reject_raw_html_or_script, KIND_CLASSROOM_DRAFT, KIND_CLASSROOM_LESSON,
    KIND_CLASSROOM_SYLLABUS,
};
use crate::handles_and_profiles::is_canonical_hex64;
use crate::scope_firewall::{KIND_NIP29_CHAT_MESSAGE, KIND_REPOST};
use core_types::{
    ClassroomPublishStatus, CommunityRole, DomainError, ErrorCode, NostrEventEnvelope,
    MEMBER_GROUP_CREATE_MAX_PER_24H, MEMBER_GROUP_CREATE_WINDOW_SECS, NIP17_MAX_GROUP_PARTICIPANTS,
    NIP17_MIN_GROUP_PARTICIPANTS,
};
use std::collections::BTreeSet;

pub const KIND_NIP09_DELETION: u16 = 5;
pub const KIND_NIP23_LONGFORM: u16 = 30023;
pub const KIND_NIP52_DATE_EVENT: u16 = 31922;
pub const KIND_NIP52_TIME_EVENT: u16 = 31923;
pub const KIND_NIP52_CALENDAR: u16 = 31924;
pub const KIND_NIP52_RSVP: u16 = 31925;
pub const KIND_NIP59_GIFT_WRAP: u16 = 1059;
pub const KIND_NIP43_MEMBERSHIP_LIST: u16 = 13534;
pub const KIND_NIP58_BADGE_AWARD: u16 = 8;
pub const KIND_NIP58_BADGE_DEFINITION: u16 = 30009;

/// Per-course publish visibility and role ACL snapshot used to dynamically evaluate `kind:30023`
/// lesson visibility at read time without pre-baking static flags (`ADR-0006` §17.2, `SEC-FB-03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassroomCoursePublishAcl {
    pub allowed_roles: Vec<CommunityRole>,
    pub status: ClassroomPublishStatus,
    pub publish_at_unix: Option<i64>,
}

/// Classroom-specific tag keys forbidden on `["t", "community-news"]` longform events (`SEC-FB-03`).
const FORBIDDEN_CLASSROOM_TAGS_ON_COMMUNITY_NEWS: &[&str] = &[
    "course",
    "course_slug",
    "module",
    "prerequisite",
    "audio_url",
    "video_url",
    "quiz_json",
    "unlock_at",
    "unlock_at_unix",
    "unlock_after_days",
    "drip_anchor",
];

/// Policy toggles configurable by the Community Board within safe bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelAclPolicy {
    /// Whether active delegated `shop_manager` can access `#merchants` (`ADR-0004` §4.2 #2, default `true`).
    pub allow_shop_manager_in_merchants: bool,
    /// Active cohort channel slugs that a specific caller is enrolled in (e.g. `classroom-btc-101`).
    pub enrolled_cohort_channels: Vec<String>,
    /// Optional Board policy permitting `Tourist` guests to post plain `kind:1` notes in `#general`
    /// (`ADR-0006` §10.1 #3, default `false` fail-closed).
    pub tourist_can_post_general: bool,
    /// Active member-created `open_community` `NIP-29` `group-<slug>` channels in the community.
    pub open_community_groups: Vec<String>,
    /// Active member-created `invite_only` `NIP-29` `group-<slug>` channels the caller has joined.
    pub joined_invite_groups: Vec<String>,
}

impl Default for ChannelAclPolicy {
    fn default() -> Self {
        Self {
            allow_shop_manager_in_merchants: true,
            enrolled_cohort_channels: Vec::new(),
            tourist_can_post_general: false,
            open_community_groups: Vec::new(),
            joined_invite_groups: Vec::new(),
        }
    }
}

/// Validates a member-created `NIP-29` community group slug (`ADR-0006` §10.2 #3):
/// - Strips optional single leading `#`
/// - MUST start with `"group-"` and have total length `8..=38` (suffix `2..=32` chars)
/// - First suffix char: ASCII lowercase alphanumeric (`a-z0-9`)
/// - Remaining suffix chars: ASCII lowercase alphanumeric or `-`, with no `--` and no trailing `-`
/// - Strictly disjoint from reserved official channels (`general`, `announcements`, `discounts`,
///   `board-private`, `program-mothers`, `merchants`, `classroom-*`).
#[must_use]
pub fn is_valid_member_group_slug(slug: &str) -> bool {
    let ch = slug.strip_prefix('#').unwrap_or(slug);
    if !(8..=38).contains(&ch.len()) {
        return false;
    }
    if matches!(
        ch,
        "general" | "announcements" | "discounts" | "board-private" | "program-mothers" | "merchants"
    ) || ch.starts_with("classroom-")
    {
        return false;
    }
    let Some(suffix) = ch.strip_prefix("group-") else {
        return false;
    };
    if !(2..=32).contains(&suffix.len()) || suffix.contains("--") || suffix.ends_with('-') {
        return false;
    }
    let bytes = suffix.as_bytes();
    let first_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    if !first_ok {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Validates and deterministically deduplicates participants for a `NIP-17` Private E2EE Group
/// (`ADR-0006` §10.2 #3): canonical 64-char lowercase hex on `creator_pubkey` and every participant,
/// creator included, strictly `3..=25` unique participants (`NIP17_MIN_GROUP_PARTICIPANTS..=NIP17_MAX_GROUP_PARTICIPANTS`).
pub fn validate_nip17_group_participants(
    participants: &[String],
    creator_pubkey: &str,
    trace_id: &str,
) -> Result<Vec<String>, DomainError> {
    if !is_canonical_hex64(creator_pubkey) {
        return Err(DomainError::new(
            ErrorCode::RelayChannelAclDenied,
            "core-protocol-engine::channel_acl",
            trace_id,
        )
        .with_detail("NIP-17 group creator pubkey must be canonical 64-char lowercase hex"));
    }
    let mut unique = BTreeSet::new();
    unique.insert(creator_pubkey.to_string());
    for pk in participants {
        if !is_canonical_hex64(pk) {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "core-protocol-engine::channel_acl",
                trace_id,
            )
            .with_detail("every NIP-17 group participant must be canonical 64-char lowercase hex"));
        }
        unique.insert(pk.clone());
    }
    if unique.len() < NIP17_MIN_GROUP_PARTICIPANTS || unique.len() > NIP17_MAX_GROUP_PARTICIPANTS {
        return Err(DomainError::new(
            ErrorCode::RelayChannelAclDenied,
            "core-protocol-engine::channel_acl",
            trace_id,
        )
        .with_detail("NIP-17 private E2EE group requires 3..=25 unique participants inclusive of creator"));
    }
    Ok(unique.into_iter().collect())
}

/// Enforces the deterministic `ClockPort` creation rate limit for member-created `NIP-29`
/// community groups (`ADR-0006` §10.2 #3: max `3` creations per `86_400 s` rolling window).
/// Counts timestamps `>= now_unix - 86_400` conservatively and fails closed with `ErrorCode::RelayRateLimited`.
pub fn check_member_group_create_rate_limit(
    recent_timestamps_unix: &[i64],
    now_unix: i64,
    trace_id: &str,
) -> Result<(), DomainError> {
    let window_start = now_unix.saturating_sub(MEMBER_GROUP_CREATE_WINDOW_SECS);
    let recent_count = recent_timestamps_unix
        .iter()
        .filter(|&&ts| ts >= window_start)
        .count();
    if recent_count >= MEMBER_GROUP_CREATE_MAX_PER_24H {
        return Err(DomainError::new(
            ErrorCode::RelayRateLimited,
            "core-protocol-engine::channel_acl",
            trace_id,
        )
        .with_detail("member community group creation rate limit (3 per 24h) exceeded"));
    }
    Ok(())
}

/// Validates a `NIP-52` event location label against Zero-GPS coordinate/map-URL leakage (`ADR-0006` §10.1 #2).
/// Normalizes via `.to_ascii_lowercase()` before invoking `core_redaction::contains_gps_pattern`.
pub fn validate_event_location_zero_gps(label: &str, trace_id: &str) -> Result<(), DomainError> {
    if core_redaction::contains_gps_pattern(&label.to_ascii_lowercase()) {
        return Err(DomainError::new(
            ErrorCode::ZeroGpsViolation,
            "core-protocol-engine::channel_acl",
            trace_id,
        )
        .with_detail("event location label violates Zero-GPS policy (coordinates or map URLs forbidden)"));
    }
    Ok(())
}

/// Extracts **ALL** effective channel scope identifiers across `h`-tags, addressable `NIP-29`
/// `d`-tags (`kind:39000..=39003`), and cohort-tagged `NIP-52` events (`SEC-EXP-01`, `SEC-P4S0-01`).
#[must_use]
pub fn extract_event_channel_scopes(event: &NostrEventEnvelope) -> Vec<&str> {
    let mut scopes: Vec<&str> = Vec::new();

    for h in event.tag_values("h") {
        let norm = h.trim_start_matches('#');
        if !scopes.contains(&norm) {
            scopes.push(norm);
        }
    }

    if (39000..=39003).contains(&event.kind) {
        for d in event.tag_values("d") {
            let norm = d.trim_start_matches('#');
            if !scopes.contains(&norm) {
                scopes.push(norm);
            }
        }
    }

    if matches!(
        event.kind,
        KIND_NIP52_DATE_EVENT | KIND_NIP52_TIME_EVENT | KIND_NIP52_CALENDAR | KIND_NIP52_RSVP
    ) {
        for cohort in event.tag_values("cohort") {
            let norm = cohort.trim_start_matches('#');
            if !scopes.contains(&norm) {
                scopes.push(norm);
            }
        }
    }

    scopes
}

/// Evaluates whether a caller holding `roles` may `REQ` (read) a channel scope (`SEC-EXP-01`, `NEG-13`).
#[must_use]
pub fn can_read_channel(
    channel_id: &str,
    roles: &[CommunityRole],
    policy: &ChannelAclPolicy,
) -> bool {
    if roles.is_empty() {
        return false;
    }
    let ch = channel_id.trim_start_matches('#');
    match ch {
        "general" | "announcements" | "discounts" => true,
        "board-private" => roles.iter().any(|r| r.is_steward()),
        "program-mothers" => roles.iter().any(|r| {
            matches!(
                r,
                CommunityRole::ProgramMember
                    | CommunityRole::Educator
                    | CommunityRole::Owner
                    | CommunityRole::BoardAdmin
            )
        }),
        "merchants" => roles.iter().any(|r| match r {
            CommunityRole::VerifiedMerchant | CommunityRole::Owner | CommunityRole::BoardAdmin => {
                true
            }
            CommunityRole::ShopManager => policy.allow_shop_manager_in_merchants,
            _ => false,
        }),
        other if other.starts_with("classroom-") => {
            if roles.iter().any(|r| {
                matches!(
                    r,
                    CommunityRole::Educator | CommunityRole::Owner | CommunityRole::BoardAdmin
                )
            }) {
                return true;
            }
            if !roles.iter().any(|r| *r != CommunityRole::Tourist) {
                return false;
            }
            policy
                .enrolled_cohort_channels
                .iter()
                .any(|c| c.trim_start_matches('#') == other)
        }
        other if is_valid_member_group_slug(other) => {
            if !roles.iter().any(|r| *r != CommunityRole::Tourist) {
                return false;
            }
            if roles.iter().any(|r| r.is_steward()) {
                return true;
            }
            policy
                .open_community_groups
                .iter()
                .chain(policy.joined_invite_groups.iter())
                .any(|g| g.trim_start_matches('#') == other)
        }
        // Default-deny unknown restricted channels unless Steward
        _ => roles.iter().any(|r| r.is_steward()),
    }
}

/// Evaluates whether a caller may `REQ` (read) an event considering **ALL** its channel scopes (`SEC-P4S0-01`).
#[must_use]
pub fn can_read_event(
    event: &NostrEventEnvelope,
    roles: &[CommunityRole],
    policy: &ChannelAclPolicy,
) -> bool {
    if roles.is_empty() {
        return false;
    }
    let scopes = extract_event_channel_scopes(event);
    scopes
        .iter()
        .all(|scope| can_read_channel(scope, roles, policy))
}

/// Dynamic read-time ACL evaluator for an authenticated `caller_pubkey` at `now_unix`, enforcing:
/// - Single-recipient isolation on `kind:1059` (`NIP-17`/`NIP-59` gift wraps — `SEC-P4S1-04`)
/// - Strict `Owner | BoardAdmin | Educator` isolation on `kind:30024` Classroom drafts
/// - Dynamic server-side `draft`/`scheduled`/`archived` hiding (`is_classroom_status_visible_to_learners_at`)
///   **unconditionally FIRST** on ALL `kind:30004` and ALL `kind:30023` (including `community-news`
///   and standalone `role` events) for non-Educator learners (`ADR-0006` §17.2 #1, `SEC-FB-03`)
/// - Per-course `ClassroomCoursePublishAcl` evaluation requiring at least ONE referencing course
///   entry to satisfy BOTH `is_classroom_status_visible_to_learners_at_parts(entry, now_unix)` AND
///   `can_learner_access_course(&entry.allowed_roles, roles)`
/// - All `h`/`d`/`cohort` channel scopes (`can_read_event`).
#[must_use]
pub fn can_read_classroom_event_at(
    event: &NostrEventEnvelope,
    caller_pubkey: &str,
    roles: &[CommunityRole],
    policy: &ChannelAclPolicy,
    lesson_course_acls: Option<&[ClassroomCoursePublishAcl]>,
    now_unix: i64,
) -> bool {
    if roles.is_empty() || caller_pubkey.is_empty() {
        return false;
    }
    if event.kind == KIND_NIP59_GIFT_WRAP {
        let p_tags = event.tag_values("p");
        return p_tags.len() == 1 && p_tags[0] == caller_pubkey;
    }
    let is_educator_or_steward = roles.iter().any(|r| {
        matches!(
            r,
            CommunityRole::Owner | CommunityRole::BoardAdmin | CommunityRole::Educator
        )
    });
    if event.kind == KIND_CLASSROOM_DRAFT {
        return is_educator_or_steward;
    }
    if event.kind == KIND_CLASSROOM_SYLLABUS {
        if is_educator_or_steward {
            return can_read_event(event, roles, policy);
        }
        if !is_classroom_status_visible_to_learners_at(event, now_unix) {
            return false;
        }
        let allowed_roles = parse_course_allowed_roles(event);
        return can_learner_access_course(&allowed_roles, roles)
            && can_read_event(event, roles, policy);
    }
    if event.kind == KIND_CLASSROOM_LESSON {
        if is_educator_or_steward {
            return can_read_event(event, roles, policy);
        }
        // SEC-FB-03: Unconditional first gate on ALL kind:30023 (incl. community-news & standalone role)
        if !is_classroom_status_visible_to_learners_at(event, now_unix) {
            return false;
        }
        if let Some(course_acls) = lesson_course_acls {
            let authorized_by_visible_course = course_acls.iter().any(|entry| {
                is_classroom_status_visible_to_learners_at_parts(
                    entry.status,
                    entry.publish_at_unix,
                    now_unix,
                ) && can_learner_access_course(&entry.allowed_roles, roles)
            });
            return authorized_by_visible_course && can_read_event(event, roles, policy);
        }
        let targets_course = !event.tag_values("course").is_empty()
            || !event.tag_values("course_slug").is_empty();
        if targets_course {
            return false;
        }
        let raw_role_tags = event.tag_values("role");
        if !raw_role_tags.is_empty() {
            let mut explicit_roles = Vec::new();
            for raw in raw_role_tags {
                if let Some(role) = CommunityRole::from_tag_str(raw) {
                    if !explicit_roles.contains(&role) {
                        explicit_roles.push(role);
                    }
                }
            }
            return can_learner_access_course(&explicit_roles, roles)
                && can_read_event(event, roles, policy);
        }
        let is_community_news = event
            .tag_values("t")
            .iter()
            .any(|t| t.eq_ignore_ascii_case("community-news"));
        if is_community_news {
            return can_read_event(event, roles, policy);
        }
        return false;
    }
    can_read_event(event, roles, policy)
}

/// Evaluates read permission for an authenticated `caller_pubkey`, delegating to
/// [`can_read_classroom_event_at`] with published-course ACL projection (fail-closed for
/// draft/archived/scheduled events without a live clock).
#[must_use]
pub fn can_read_event_for_pubkey_with_classroom_acl(
    event: &NostrEventEnvelope,
    caller_pubkey: &str,
    roles: &[CommunityRole],
    policy: &ChannelAclPolicy,
    lesson_course_allowed_roles: Option<&[CommunityRole]>,
) -> bool {
    let projected_acl: Option<[ClassroomCoursePublishAcl; 1]> =
        lesson_course_allowed_roles.map(|allowed| {
            [ClassroomCoursePublishAcl {
                allowed_roles: allowed.to_vec(),
                status: ClassroomPublishStatus::Published,
                publish_at_unix: None,
            }]
        });
    let acls_slice = projected_acl.as_ref().map(|arr| &arr[..]);
    can_read_classroom_event_at(event, caller_pubkey, roles, policy, acls_slice, i64::MIN)
}

/// Evaluates read permission for an authenticated `caller_pubkey`, enforcing strict single-recipient
/// isolation on `kind:1059` (`NIP-17`/`NIP-59` gift wraps for DMs, Confidential Reports & Homework — `SEC-P4S1-04`)
/// in addition to all `h`/`d`/`cohort` channel ACLs and fail-closed `kind:30023` Classroom lesson ACLs.
#[must_use]
pub fn can_read_event_for_pubkey(
    event: &NostrEventEnvelope,
    caller_pubkey: &str,
    roles: &[CommunityRole],
    policy: &ChannelAclPolicy,
) -> bool {
    can_read_event_for_pubkey_with_classroom_acl(event, caller_pubkey, roles, policy, None)
}

/// Enforces privileged write gates for community governance and credential kinds (`SEC-P4S1-02`):
/// - `kind:39000..=39003` (`NIP-29` group metadata/admins/members/roles): Steward (`Owner`/`BoardAdmin`/`Moderator`) only
/// - `kind:13534` (`NIP-43` membership roster): Steward only
/// - `kind:8` & `kind:30009` (`NIP-58` badge definitions/awards): `Owner`/`BoardAdmin`/`Educator` only
pub fn check_governance_kind_write(
    event: &NostrEventEnvelope,
    author_roles: &[CommunityRole],
    trace_id: &str,
) -> Result<(), DomainError> {
    if ((39000..=39003).contains(&event.kind) || event.kind == KIND_NIP43_MEMBERSHIP_LIST)
        && !author_roles.iter().any(|r| r.is_steward())
    {
        return Err(DomainError::new(
            ErrorCode::RelayChannelAclDenied,
            "core-protocol-engine::channel_acl",
            trace_id,
        )
        .with_detail("NIP-29/NIP-43 governance events strictly restricted to Stewards"));
    }
    if matches!(event.kind, KIND_NIP58_BADGE_AWARD | KIND_NIP58_BADGE_DEFINITION) {
        let allowed = author_roles.iter().any(|r| {
            matches!(
                r,
                CommunityRole::Owner | CommunityRole::BoardAdmin | CommunityRole::Educator
            )
        });
        if !allowed {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "core-protocol-engine::channel_acl",
                trace_id,
            )
            .with_detail("NIP-58 badge events restricted to Owner, BoardAdmin, or Educator"));
        }
    }
    if event.kind == crate::workshop::KIND_WORKSHOP_MANIFEST
        && event.first_tag_value("d") == Some(crate::workshop::WORKSHOP_MANIFEST_D_TAG)
    {
        crate::workshop::check_workshop_manifest_write(event, author_roles, trace_id)?;
    }
    Ok(())
}

/// Evaluates whether a caller holding `roles` may `EVENT` (write) into a single channel scope
/// (`FE-03`, `NEG-13`, `ADR-0006` §4.2 & §9.1: `Tourist` is denied on `#general` and all restricted channels).
#[must_use]
pub fn can_write_channel(
    channel_id: &str,
    roles: &[CommunityRole],
    policy: &ChannelAclPolicy,
) -> bool {
    if roles.is_empty() {
        return false;
    }
    let ch = channel_id.trim_start_matches('#');
    match ch {
        "general" => {
            roles.iter().any(|r| *r != CommunityRole::Tourist) || policy.tourist_can_post_general
        }
        "announcements" => roles.iter().any(|r| r.can_publish_announcements()),
        "discounts" => roles.iter().any(|r| {
            matches!(
                r,
                CommunityRole::VerifiedMerchant
                    | CommunityRole::ShopManager
                    | CommunityRole::Owner
                    | CommunityRole::BoardAdmin
            )
        }),
        "board-private" => roles.iter().any(|r| r.is_steward()),
        "program-mothers" => roles.iter().any(|r| {
            matches!(
                r,
                CommunityRole::ProgramMember
                    | CommunityRole::Educator
                    | CommunityRole::Owner
                    | CommunityRole::BoardAdmin
            )
        }),
        "merchants" => roles.iter().any(|r| match r {
            CommunityRole::VerifiedMerchant | CommunityRole::Owner | CommunityRole::BoardAdmin => {
                true
            }
            CommunityRole::ShopManager => policy.allow_shop_manager_in_merchants,
            _ => false,
        }),
        other if other.starts_with("classroom-") => {
            roles.iter().any(|r| *r != CommunityRole::Tourist)
                && can_read_channel(other, roles, policy)
        }
        other if is_valid_member_group_slug(other) => {
            roles.iter().any(|r| *r != CommunityRole::Tourist)
                && can_read_channel(other, roles, policy)
        }
        _ => roles.iter().any(|r| r.is_steward()),
    }
}

/// Evaluates whether a caller holding `roles` may `EVENT` (write) into a single channel scope (`FE-03`, `NEG-13`).
pub fn check_channel_write(
    channel_id: &str,
    roles: &[CommunityRole],
    policy: &ChannelAclPolicy,
    trace_id: &str,
) -> Result<(), DomainError> {
    if roles.is_empty() {
        return Err(DomainError::new(
            ErrorCode::RelayMembershipDenied,
            "core-protocol-engine::channel_acl",
            trace_id,
        ));
    }
    if can_write_channel(channel_id, roles, policy) {
        Ok(())
    } else {
        Err(DomainError::new(
            ErrorCode::RelayChannelAclDenied,
            "core-protocol-engine::channel_acl",
            trace_id,
        )
        .with_detail("caller role lacks write permission for channel"))
    }
}

/// Validates writes across ALL scopes present on an event (`SEC-P4S0-01`).
/// Rejects multi-scope channel-spoofing events (`scopes.len() > 1`) fail-closed AND verifies
/// write permission on every scope present.
pub fn check_event_channel_writes(
    event: &NostrEventEnvelope,
    roles: &[CommunityRole],
    policy: &ChannelAclPolicy,
    trace_id: &str,
) -> Result<(), DomainError> {
    let scopes = extract_event_channel_scopes(event);
    if scopes.len() > 1 {
        return Err(DomainError::new(
            ErrorCode::RelayChannelAclDenied,
            "core-protocol-engine::channel_acl",
            trace_id,
        )
        .with_detail("multi-scope channel tags (h/d/cohort) rejected fail-closed"));
    }
    for scope in scopes {
        check_channel_write(scope, roles, policy, trace_id)?;
    }
    Ok(())
}

/// Evaluates whether an explicit `REQ` for `channel_id` is permitted (`RELAY_CHANNEL_ACL_DENIED`).
pub fn check_channel_read(
    channel_id: &str,
    roles: &[CommunityRole],
    policy: &ChannelAclPolicy,
    trace_id: &str,
) -> Result<(), DomainError> {
    if roles.is_empty() {
        return Err(DomainError::new(
            ErrorCode::RelayMembershipDenied,
            "core-protocol-engine::channel_acl",
            trace_id,
        ));
    }
    if can_read_channel(channel_id, roles, policy) {
        Ok(())
    } else {
        Err(DomainError::new(
            ErrorCode::RelayChannelAclDenied,
            "core-protocol-engine::channel_acl",
            trace_id,
        )
        .with_detail("caller role lacks REQ permission for channel"))
    }
}

/// Wildcard `REQ` filter: strips EVERY event where the caller lacks permission for ANY
/// `h`-tag, `d`-tag (`39000..=39003`), or cohort `NIP-52` scope (`SEC-EXP-01`, `SEC-P4S0-01`, `NEG-13`).
#[must_use]
pub fn filter_events_for_caller(
    events: &[NostrEventEnvelope],
    roles: &[CommunityRole],
    policy: &ChannelAclPolicy,
) -> Vec<NostrEventEnvelope> {
    if roles.is_empty() {
        return Vec::new();
    }
    events
        .iter()
        .filter(|ev| can_read_event(ev, roles, policy))
        .cloned()
        .collect()
}

/// Enforces `FE-01` & `ADR-0004` §4.2 #3 write-gating for `NIP-23` `community-news` (incl. HTML hygiene)
/// and `NIP-52` calendars.
pub fn check_news_and_calendar_write(
    event: &NostrEventEnvelope,
    author_roles: &[CommunityRole],
    trace_id: &str,
) -> Result<(), DomainError> {
    let is_community_news = event.kind == KIND_NIP23_LONGFORM
        && event
            .tag_values("t")
            .iter()
            .any(|t| t.eq_ignore_ascii_case("community-news"));

    if is_community_news {
        if !author_roles.iter().any(|r| r.can_publish_community_news()) {
            return Err(DomainError::new(
                ErrorCode::RelayNewsWriteDenied,
                "core-protocol-engine::channel_acl",
                trace_id,
            )
            .with_detail("only owner, board_admin, or educator may publish community-news"));
        }
        // SEC-FB-03: Mutual exclusion between community-news and Classroom-specific tags
        if event.tags.iter().any(|tag| {
            tag.first().is_some_and(|k| {
                FORBIDDEN_CLASSROOM_TAGS_ON_COMMUNITY_NEWS
                    .iter()
                    .any(|f| k.eq_ignore_ascii_case(f))
            })
        }) {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "core-protocol-engine::channel_acl",
                trace_id,
            )
            .with_detail("classroom-specific tags are forbidden on community-news events"));
        }
        reject_raw_html_or_script(&event.content, trace_id)?;
    } else if event.kind == KIND_NIP23_LONGFORM {
        let allowed = author_roles.iter().any(|r| {
            matches!(
                r,
                CommunityRole::Owner | CommunityRole::BoardAdmin | CommunityRole::Educator
            )
        });
        if !allowed {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "core-protocol-engine::channel_acl",
                trace_id,
            )
            .with_detail("kind:30023 classroom/longform writes restricted to Owner, BoardAdmin, or Educator"));
        }
    }

    if event.kind == KIND_NIP52_CALENDAR {
        let allowed = author_roles.iter().any(|r| {
            matches!(
                r,
                CommunityRole::Owner | CommunityRole::BoardAdmin | CommunityRole::Educator
            )
        });
        if !allowed {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "core-protocol-engine::channel_acl",
                trace_id,
            )
            .with_detail("kind:31924 calendar write restricted to owner/board_admin/educator"));
        }
    }

    if matches!(event.kind, KIND_NIP52_DATE_EVENT | KIND_NIP52_TIME_EVENT) {
        if !author_roles.iter().any(|r| *r != CommunityRole::Tourist) {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "core-protocol-engine::channel_acl",
                trace_id,
            )
            .with_detail("NIP-52 calendar event write requires Member+ standing (Tourist denied)"));
        }
        for loc in event.tag_values("location") {
            validate_event_location_zero_gps(loc, trace_id)?;
        }
    }

    if event.kind == KIND_NIP52_RSVP
        && !author_roles.iter().any(|r| *r != CommunityRole::Tourist)
    {
        return Err(DomainError::new(
            ErrorCode::RelayChannelAclDenied,
            "core-protocol-engine::channel_acl",
            trace_id,
        )
        .with_detail("tourist role cannot publish NIP-52 RSVPs"));
    }

    Ok(())
}

/// Enforces complete community write ACLs across governance, channel scopes, news/calendar,
/// `Tourist` write isolation, Educator/Admin classroom syllabus/draft (`kind:30004`/`30024`),
/// and raw HTML rejection on `kind:30004`/`30023`/`30024` (`SEC-T3-03`, `ADR-0006` §4.2 & §9.1).
pub fn check_community_event_write(
    event: &NostrEventEnvelope,
    author_roles: &[CommunityRole],
    policy: &ChannelAclPolicy,
    trace_id: &str,
) -> Result<(), DomainError> {
    if author_roles.is_empty() {
        return Err(DomainError::new(
            ErrorCode::RelayMembershipDenied,
            "core-protocol-engine::channel_acl",
            trace_id,
        ));
    }
    check_governance_kind_write(event, author_roles, trace_id)?;
    check_event_channel_writes(event, author_roles, policy, trace_id)?;
    check_news_and_calendar_write(event, author_roles, trace_id)?;

    if matches!(
        event.kind,
        KIND_CLASSROOM_SYLLABUS | KIND_CLASSROOM_LESSON | KIND_CLASSROOM_DRAFT
    ) {
        let allowed = author_roles.iter().any(|r| {
            matches!(
                r,
                CommunityRole::Owner | CommunityRole::BoardAdmin | CommunityRole::Educator
            )
        });
        if !allowed {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "core-protocol-engine::channel_acl",
                trace_id,
            )
            .with_detail(
                "kind:30004/30023/30024 classroom writes restricted to Owner, BoardAdmin, or Educator",
            ));
        }
    }

    if event.kind == crate::workshop::KIND_WORKSHOP_MANIFEST
        && event.first_tag_value("d") == Some(crate::workshop::WORKSHOP_MANIFEST_D_TAG)
    {
        crate::workshop::check_workshop_manifest_write(event, author_roles, trace_id)?;
    }

    if !author_roles.iter().any(|r| *r != CommunityRole::Tourist) {
        let scopes = extract_event_channel_scopes(event);
        let has_e_tag = event
            .tags
            .iter()
            .any(|t| t.first().map(String::as_str) == Some("e"));
        let is_allowed_tourist_general_note = event.kind == 1
            && policy.tourist_can_post_general
            && scopes.len() == 1
            && scopes[0] == "general"
            && !has_e_tag;
        if !is_allowed_tourist_general_note
            && matches!(
                event.kind,
                1 | KIND_NIP09_DELETION
                    | KIND_REPOST
                    | KIND_NIP29_CHAT_MESSAGE
                    | 30402
                    | 30403
                    | KIND_NIP52_DATE_EVENT
                    | KIND_NIP52_TIME_EVENT
                    | KIND_NIP52_CALENDAR
                    | KIND_NIP52_RSVP
                    | KIND_NIP23_LONGFORM
                    | KIND_CLASSROOM_SYLLABUS
                    | KIND_CLASSROOM_DRAFT
                    | crate::workshop::KIND_WORKSHOP_MANIFEST
            )
        {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "core-protocol-engine::channel_acl",
                trace_id,
            )
            .with_detail("tourist role is denied write access for this event kind"));
        }
    }

    if matches!(
        event.kind,
        KIND_CLASSROOM_SYLLABUS | KIND_NIP23_LONGFORM | KIND_CLASSROOM_DRAFT
    ) {
        reject_raw_html_or_script(&event.content, trace_id)?;
    }

    Ok(())
}

/// Evaluates whether a caller holding `roles` may publish a community event across governance,
/// channel scopes, news/longform articles (`kind:30023`), `NIP-52` calendars/events/RSVPs,
/// and restricted kinds (`ADR-0006` §4.2 & §9.1).
#[must_use]
pub fn can_write_community_event(
    event: &NostrEventEnvelope,
    roles: &[CommunityRole],
    policy: &ChannelAclPolicy,
) -> bool {
    check_community_event_write(event, roles, policy, "acl-check").is_ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn mk_event(kind: u16, tags: Vec<Vec<&str>>, content: &str) -> NostrEventEnvelope {
        NostrEventEnvelope {
            id: "1".repeat(64),
            pubkey: "2".repeat(64),
            created_at: 1_700_000_000,
            kind,
            tags: tags
                .into_iter()
                .map(|row| row.into_iter().map(ToString::to_string).collect())
                .collect(),
            content: content.to_string(),
            sig: "3".repeat(128),
        }
    }

    #[test]
    fn tourist_read_access_is_strictly_limited_to_general_announcements_and_discounts() {
        let tourist = [CommunityRole::Tourist];
        let policy_with_cohort = ChannelAclPolicy {
            allow_shop_manager_in_merchants: true,
            enrolled_cohort_channels: vec!["classroom-btc-101".to_string()],
            ..ChannelAclPolicy::default()
        };

        for allowed in ["general", "#general", "announcements", "discounts"] {
            assert!(
                can_read_channel(allowed, &tourist, &policy_with_cohort),
                "Tourist should read {allowed}"
            );
        }

        for denied in [
            "board-private",
            "program-mothers",
            "merchants",
            "classroom-btc-101",
            "classroom-tour",
            "unknown-private",
        ] {
            assert!(
                !can_read_channel(denied, &tourist, &policy_with_cohort),
                "Tourist must be denied read on {denied}"
            );
        }
    }

    #[test]
    fn tourist_write_access_is_denied_on_general_and_all_restricted_channels() {
        let tourist = [CommunityRole::Tourist];
        let neighbor = [CommunityRole::Neighbor];
        let policy_with_cohort = ChannelAclPolicy {
            allow_shop_manager_in_merchants: true,
            enrolled_cohort_channels: vec!["classroom-btc-101".to_string()],
            ..ChannelAclPolicy::default()
        };

        assert!(can_write_channel("general", &neighbor, &policy_with_cohort));
        assert!(check_channel_write("general", &neighbor, &policy_with_cohort, "t-n").is_ok());

        for denied in [
            "general",
            "announcements",
            "discounts",
            "board-private",
            "program-mothers",
            "merchants",
            "classroom-btc-101",
            "unknown-private",
        ] {
            assert!(
                !can_write_channel(denied, &tourist, &policy_with_cohort),
                "Tourist must be denied write on {denied}"
            );
            assert_eq!(
                check_channel_write(denied, &tourist, &policy_with_cohort, "t-t")
                    .unwrap_err()
                    .code,
                ErrorCode::RelayChannelAclDenied
            );
        }
    }

    #[test]
    fn tourist_cannot_publish_restricted_events_nip52_events_rsvps_or_kind30023_articles() {
        let tourist = [CommunityRole::Tourist];
        let neighbor = [CommunityRole::Neighbor];
        let policy = ChannelAclPolicy::default();

        let general_post = mk_event(1, vec![vec!["-"], vec!["h", "general"]], "Hello");
        assert!(!can_write_community_event(&general_post, &tourist, &policy));
        assert!(can_write_community_event(&general_post, &neighbor, &policy));

        let restricted_post = mk_event(1, vec![vec!["-"], vec!["h", "board-private"]], "Secret");
        assert!(!can_write_community_event(&restricted_post, &tourist, &policy));

        let nip52_date = mk_event(KIND_NIP52_DATE_EVENT, vec![vec!["-"]], "Festival");
        let nip52_time = mk_event(KIND_NIP52_TIME_EVENT, vec![vec!["-"]], "Meetup");
        let nip52_cal = mk_event(KIND_NIP52_CALENDAR, vec![vec!["-"]], "Calendar");
        let nip52_rsvp = mk_event(KIND_NIP52_RSVP, vec![vec!["-"]], "Going");
        assert!(!can_write_community_event(&nip52_date, &tourist, &policy));
        assert!(!can_write_community_event(&nip52_time, &tourist, &policy));
        assert!(!can_write_community_event(&nip52_cal, &tourist, &policy));
        assert!(!can_write_community_event(&nip52_rsvp, &tourist, &policy));
        assert!(can_write_community_event(&nip52_rsvp, &neighbor, &policy));

        let article = mk_event(KIND_NIP23_LONGFORM, vec![vec!["-"], vec!["d", "guide"]], "Article");
        let news = mk_event(
            KIND_NIP23_LONGFORM,
            vec![vec!["-"], vec!["t", "community-news"]],
            "News",
        );
        assert!(!can_write_community_event(&article, &tourist, &policy));
        assert!(!can_write_community_event(&news, &tourist, &policy));
        assert_eq!(
            check_news_and_calendar_write(&article, &tourist, "t-art")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );
        assert_eq!(
            check_news_and_calendar_write(&news, &tourist, "t-news")
                .unwrap_err()
                .code,
            ErrorCode::RelayNewsWriteDenied
        );
        assert_eq!(
            check_news_and_calendar_write(&nip52_rsvp, &tourist, "t-rsvp")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );

        // SEC-T3-03: unscoped kind:1, market listings, classroom 30004/30024 writes & reads
        let unscoped_note = mk_event(1, vec![vec!["-"]], "Unscoped note");
        assert_eq!(
            check_community_event_write(&unscoped_note, &tourist, &policy, "t-unscoped")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );
        assert!(check_community_event_write(&unscoped_note, &neighbor, &policy, "t-ok").is_ok());

        let syllabus = mk_event(
            KIND_CLASSROOM_SYLLABUS,
            vec![vec!["-"], vec!["d", "cohort-1"], vec!["role", "program_member"]],
            "Syllabus body",
        );
        let draft = mk_event(KIND_CLASSROOM_DRAFT, vec![vec!["-"], vec!["d", "draft-1"]], "Draft");
        let html_syllabus = mk_event(
            KIND_CLASSROOM_SYLLABUS,
            vec![vec!["-"], vec!["d", "xss"], vec!["role", "neighbor"]],
            "<script>alert(1)</script>",
        );
        assert_eq!(
            check_community_event_write(&syllabus, &neighbor, &policy, "t-syl-n")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );
        assert_eq!(
            check_community_event_write(&draft, &neighbor, &policy, "t-drf-n")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );
        assert!(
            check_community_event_write(&syllabus, &[CommunityRole::Educator], &policy, "t-syl-ed")
                .is_ok()
        );
        assert!(
            check_community_event_write(&draft, &[CommunityRole::BoardAdmin], &policy, "t-drf-adm")
                .is_ok()
        );
        assert_eq!(
            check_community_event_write(&html_syllabus, &[CommunityRole::Owner], &policy, "t-xss")
                .unwrap_err()
                .code,
            ErrorCode::ClassroomRawHtmlRejected
        );

        // Read isolation on kind:30024 (Educator/Admin/Owner only) & kind:30004 (allowed_roles gate)
        let pk = "a".repeat(64);
        assert!(!can_read_event_for_pubkey(&draft, &pk, &tourist, &policy));
        assert!(!can_read_event_for_pubkey(&draft, &pk, &neighbor, &policy));
        assert!(can_read_event_for_pubkey(
            &draft,
            &pk,
            &[CommunityRole::Educator],
            &policy
        ));
        assert!(!can_read_event_for_pubkey(&syllabus, &pk, &tourist, &policy));
        assert!(!can_read_event_for_pubkey(&syllabus, &pk, &neighbor, &policy));
        assert!(can_read_event_for_pubkey(
            &syllabus,
            &pk,
            &[CommunityRole::ProgramMember],
            &policy
        ));
        assert!(can_read_event_for_pubkey(
            &syllabus,
            &pk,
            &[CommunityRole::Educator],
            &policy
        ));
    }

    #[test]
    fn adr0006_s10_member_plus_nip52_events_and_zero_gps_location_guard() {
        let policy = ChannelAclPolicy::default();
        let valid_time_event = mk_event(
            KIND_NIP52_TIME_EVENT,
            vec![
                vec!["-"],
                vec!["h", "general"],
                vec!["title", "Weekend Farmers Swap"],
                vec!["location", "North Market Square"],
            ],
            "Bring fresh produce!",
        );
        let valid_date_event = mk_event(
            KIND_NIP52_DATE_EVENT,
            vec![
                vec!["-"],
                vec!["h", "general"],
                vec!["location", "Community Center Hall"],
            ],
            "Annual Community Day",
        );

        // Member+ (ProbationMember, Neighbor, VerifiedMerchant, Owner) allowed on kind:31922/31923
        for role in [
            CommunityRole::ProbationMember,
            CommunityRole::Neighbor,
            CommunityRole::VerifiedMerchant,
            CommunityRole::Owner,
        ] {
            assert!(
                check_community_event_write(&valid_time_event, &[role], &policy, "t-ev-ok").is_ok(),
                "{role:?} should be allowed to publish kind:31923"
            );
            assert!(
                check_community_event_write(&valid_date_event, &[role], &policy, "t-de-ok").is_ok(),
                "{role:?} should be allowed to publish kind:31922"
            );
        }

        // Tourist strictly denied on kind:31922/31923/31924/31925 even when tourist_can_post_general=true
        let tourist_post_policy = ChannelAclPolicy {
            tourist_can_post_general: true,
            ..ChannelAclPolicy::default()
        };
        let tourist = [CommunityRole::Tourist];
        for ev in [
            &valid_time_event,
            &valid_date_event,
            &mk_event(KIND_NIP52_CALENDAR, vec![vec!["-"]], "Cal"),
            &mk_event(KIND_NIP52_RSVP, vec![vec!["-"]], "Going"),
        ] {
            assert_eq!(
                check_community_event_write(ev, &tourist, &tourist_post_policy, "t-t-deny")
                    .unwrap_err()
                    .code,
                ErrorCode::RelayChannelAclDenied
            );
        }

        // kind:31924 official calendar remains strictly Owner/BoardAdmin/Educator only
        let cal_ev = mk_event(KIND_NIP52_CALENDAR, vec![vec!["-"]], "Official Cal");
        assert_eq!(
            check_community_event_write(&cal_ev, &[CommunityRole::Neighbor], &policy, "t-cal-nb")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );
        assert!(
            check_community_event_write(&cal_ev, &[CommunityRole::Educator], &policy, "t-cal-ed")
                .is_ok()
        );

        // Zero-GPS event location rejection (case-insensitive URL & raw decimal coords)
        for bad_loc in [
            "-1.2921, 36.8219",
            "Meet at HTTPS://MAPS.GOOGLE.COM/?q=-1.31,36.78",
            "GEO:37.7749,-122.4194",
            "https://www.OpenStreetMap.org/#map=16/52.37/4.89",
        ] {
            assert_eq!(
                validate_event_location_zero_gps(bad_loc, "t-loc").unwrap_err().code,
                ErrorCode::ZeroGpsViolation,
                "must block GPS pattern: {bad_loc}"
            );
            let bad_event = mk_event(
                KIND_NIP52_TIME_EVENT,
                vec![vec!["-"], vec!["h", "general"], vec!["location", bad_loc]],
                "Event",
            );
            assert_eq!(
                check_community_event_write(&bad_event, &[CommunityRole::Neighbor], &policy, "t-ev-gps")
                    .unwrap_err()
                    .code,
                ErrorCode::ZeroGpsViolation
            );
        }
    }

    #[test]
    fn adr0006_s10_tourist_policy_toggle_and_group_slug_acl_isolation() {
        let tourist = [CommunityRole::Tourist];
        let neighbor = [CommunityRole::Neighbor];
        let steward = [CommunityRole::Moderator];

        // Slug validation
        for ok_slug in [
            "group-ab",
            "#group-bakers",
            "group-solar-coop-2026",
            &format!("group-{}", "a".repeat(32)),
        ] {
            assert!(is_valid_member_group_slug(ok_slug), "expected valid: {ok_slug}");
        }
        for bad_slug in [
            "general",
            "announcements",
            "discounts",
            "board-private",
            "program-mothers",
            "merchants",
            "classroom-btc-101",
            "group-a",
            "group--ab",
            "group-ab-",
            "group-a--b",
            "group-Upper",
            "group_under",
            " group-abc",
            &format!("group-{}", "a".repeat(33)),
        ] {
            assert!(!is_valid_member_group_slug(bad_slug), "expected invalid: {bad_slug}");
        }

        let policy = ChannelAclPolicy {
            tourist_can_post_general: true,
            open_community_groups: vec!["group-bakers".to_string()],
            joined_invite_groups: vec!["group-secret-coop".to_string()],
            ..ChannelAclPolicy::default()
        };

        // Tourist can post plain kind:1 in #general ONLY when tourist_can_post_general=true (zero e-tags)
        let general_note = mk_event(1, vec![vec!["-"], vec!["h", "general"]], "Hello!");
        assert!(check_community_event_write(&general_note, &tourist, &policy, "t-t-gen-ok").is_ok());

        // SEC-T4-02: Tourist STILL unconditionally denied NIP-10 replies (any `e`-tag) even when tourist_can_post_general=true!
        let general_reply = mk_event(
            1,
            vec![
                vec!["-"],
                vec!["h", "general"],
                vec!["e", &"a".repeat(64), "", "reply"],
            ],
            "Reply from tourist must be blocked",
        );
        assert_eq!(
            check_community_event_write(&general_reply, &tourist, &policy, "t-t-reply-deny")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );
        let bare_e_reply = mk_event(
            1,
            vec![vec!["-"], vec!["h", "general"], vec!["e"]],
            "Malformed e-tag from tourist must also be blocked",
        );
        assert_eq!(
            check_community_event_write(&bare_e_reply, &tourist, &policy, "t-t-bare-e")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );

        // Tourist STILL denied unscoped kind:1, kind:6, kind:9, and ALL group-* channels!
        let unscoped = mk_event(1, vec![vec!["-"]], "No channel");
        let kind9_open = mk_event(
            KIND_NIP29_CHAT_MESSAGE,
            vec![vec!["-"], vec!["h", "group-bakers"]],
            "Hi bakers",
        );
        let kind6_repost = mk_event(KIND_REPOST, vec![vec!["-"], vec!["h", "general"]], "");
        assert_eq!(
            check_community_event_write(&unscoped, &tourist, &policy, "t-t-unscoped")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );
        assert_eq!(
            check_community_event_write(&kind9_open, &tourist, &policy, "t-t-k9")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );
        assert_eq!(
            check_community_event_write(&kind6_repost, &tourist, &policy, "t-t-k6")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );
        assert!(!can_read_channel("group-bakers", &tourist, &policy));
        assert!(!can_read_channel("group-secret-coop", &tourist, &policy));
        assert!(!can_write_channel("group-bakers", &tourist, &policy));

        // Neighbor reads/writes open_community + joined_invite, denied unjoined invite_only
        assert!(can_read_channel("group-bakers", &neighbor, &policy));
        assert!(can_write_channel("group-bakers", &neighbor, &policy));
        assert!(can_read_channel("group-secret-coop", &neighbor, &policy));
        assert!(can_write_channel("group-secret-coop", &neighbor, &policy));
        assert!(!can_read_channel("group-other-private", &neighbor, &policy));
        assert!(!can_write_channel("group-other-private", &neighbor, &policy));

        // Steward has emergency visibility into any valid group-*
        assert!(can_read_channel("group-other-private", &steward, &policy));
    }

    #[test]
    fn adr0006_s10_nip17_participant_bounds_and_24h_group_create_rate_limit() {
        let creator = "0".repeat(64);
        let mk_pk = |n: u8| format!("{:064x}", n);

        // 2 participants (creator + 1 peer) -> denied (< 3)
        assert_eq!(
            validate_nip17_group_participants(&[mk_pk(1)], &creator, "t-2")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );

        // Duplicate peers yielding only 2 unique -> denied
        assert_eq!(
            validate_nip17_group_participants(&[creator.clone(), mk_pk(1), mk_pk(1)], &creator, "t-dup")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );

        // 3 unique participants -> ok, sorted deterministically
        let three = validate_nip17_group_participants(&[mk_pk(2), mk_pk(1)], &creator, "t-3").unwrap();
        assert_eq!(three.len(), 3);
        assert_eq!(three[0], creator);

        // 25 unique participants (creator + 24 peers) -> ok
        let peers_24: Vec<String> = (1u8..=24).map(mk_pk).collect();
        let twenty_five = validate_nip17_group_participants(&peers_24, &creator, "t-25").unwrap();
        assert_eq!(twenty_five.len(), 25);

        // 26 unique participants (creator + 25 peers) -> denied (> 25)
        let peers_25: Vec<String> = (1u8..=25).map(mk_pk).collect();
        assert_eq!(
            validate_nip17_group_participants(&peers_25, &creator, "t-26")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );

        // Invalid / uppercase hex denied
        assert_eq!(
            validate_nip17_group_participants(&[mk_pk(1), "A".repeat(64)], &creator, "t-upper")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );

        // Deterministic 3 / 86_400s rate limit via ClockPort
        let now = 1_700_100_000i64;
        assert!(check_member_group_create_rate_limit(&[], now, "t-rl-0").is_ok());
        assert!(check_member_group_create_rate_limit(&[now - 10, now - 5], now, "t-rl-2").is_ok());
        assert_eq!(
            check_member_group_create_rate_limit(&[now - 86_400, now - 100, now - 1], now, "t-rl-3")
                .unwrap_err()
                .code,
            ErrorCode::RelayRateLimited
        );
        // Once oldest timestamp falls outside [now - 86_400, ..], 3rd creation is allowed again!
        assert!(
            check_member_group_create_rate_limit(&[now - 86_401, now - 100, now - 1], now, "t-rl-exp")
                .is_ok()
        );
    }

    #[test]
    fn sec_s11_01_kind30078_workshop_manifest_acl_denies_non_board_and_allows_owner_board_admin() {
        let policy = ChannelAclPolicy::default();
        let manifest_ev = mk_event(
            crate::workshop::KIND_WORKSHOP_MANIFEST,
            vec![
                vec!["-"],
                vec!["d", crate::workshop::WORKSHOP_MANIFEST_D_TAG],
            ],
            "{}",
        );

        for denied in [
            CommunityRole::Tourist,
            CommunityRole::ProbationMember,
            CommunityRole::Neighbor,
            CommunityRole::Moderator,
            CommunityRole::Educator,
            CommunityRole::VerifiedMerchant,
        ] {
            assert_eq!(
                check_governance_kind_write(&manifest_ev, &[denied], "t-s11-gov")
                    .unwrap_err()
                    .code,
                ErrorCode::RelayChannelAclDenied
            );
            assert_eq!(
                check_community_event_write(&manifest_ev, &[denied], &policy, "t-s11-wr")
                    .unwrap_err()
                    .code,
                ErrorCode::RelayChannelAclDenied
            );
        }

        // Tourist is also denied ANY kind:30078 write (even with another d-tag!)
        let other_30078 = mk_event(
            crate::workshop::KIND_WORKSHOP_MANIFEST,
            vec![vec!["-"], vec!["d", "other-app-data"]],
            "{}",
        );
        assert_eq!(
            check_community_event_write(&other_30078, &[CommunityRole::Tourist], &policy, "t-s11-t")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );

        for allowed in [CommunityRole::Owner, CommunityRole::BoardAdmin] {
            assert!(check_governance_kind_write(&manifest_ev, &[allowed], "t-s11-ok-g").is_ok());
            assert!(
                check_community_event_write(&manifest_ev, &[allowed], &policy, "t-s11-ok-w")
                    .is_ok()
            );
        }
    }

    #[test]
    fn fa1_kind30023_classroom_lesson_acl_enforces_course_roles_and_fails_closed() {
        let policy = ChannelAclPolicy::default();
        let pk = "b".repeat(64);
        let lesson = mk_event(
            KIND_CLASSROOM_LESSON,
            vec![
                vec!["-"],
                vec!["d", "mothers-lesson-1"],
                vec!["course", "mothers-cohort"],
                vec!["title", "Cohort Private Lesson"],
            ],
            "Private lesson body",
        );

        // 1. Course restricted to `ProgramMember`: Tourist & Neighbor DENIED, ProgramMember & Educator/Owner/BoardAdmin ALLOWED
        let pm_only = [CommunityRole::ProgramMember];
        assert!(!can_read_event_for_pubkey_with_classroom_acl(
            &lesson,
            &pk,
            &[CommunityRole::Tourist],
            &policy,
            Some(&pm_only),
        ));
        assert!(!can_read_event_for_pubkey_with_classroom_acl(
            &lesson,
            &pk,
            &[CommunityRole::Neighbor],
            &policy,
            Some(&pm_only),
        ));
        assert!(can_read_event_for_pubkey_with_classroom_acl(
            &lesson,
            &pk,
            &[CommunityRole::ProgramMember],
            &policy,
            Some(&pm_only),
        ));
        for staff in [
            CommunityRole::Educator,
            CommunityRole::BoardAdmin,
            CommunityRole::Owner,
        ] {
            assert!(can_read_event_for_pubkey_with_classroom_acl(
                &lesson,
                &pk,
                &[staff],
                &policy,
                Some(&pm_only),
            ));
        }

        // 2. Visitors Welcome (`Tourist` + `Neighbor`) course: Tourist ALLOWED!
        let visitors_welcome = [CommunityRole::Tourist, CommunityRole::Neighbor];
        assert!(can_read_event_for_pubkey_with_classroom_acl(
            &lesson,
            &pk,
            &[CommunityRole::Tourist],
            &policy,
            Some(&visitors_welcome),
        ));
        assert!(can_read_event_for_pubkey_with_classroom_acl(
            &lesson,
            &pk,
            &[CommunityRole::Neighbor],
            &policy,
            Some(&visitors_welcome),
        ));
        assert!(!can_read_event_for_pubkey_with_classroom_acl(
            &lesson,
            &pk,
            &[CommunityRole::VerifiedMerchant],
            &policy,
            Some(&visitors_welcome),
        ));

        // 3. No course resolved (`None`) -> fails closed on `["course", ...]` and on unattached lessons
        assert!(!can_read_event_for_pubkey(&lesson, &pk, &[CommunityRole::Tourist], &policy));
        assert!(!can_read_event_for_pubkey(&lesson, &pk, &[CommunityRole::Neighbor], &policy));
        assert!(!can_read_event_for_pubkey(&lesson, &pk, &[CommunityRole::ProgramMember], &policy));
        assert!(can_read_event_for_pubkey(&lesson, &pk, &[CommunityRole::Educator], &policy));

        let unattached_lesson = mk_event(
            KIND_CLASSROOM_LESSON,
            vec![vec!["-"], vec!["d", "orphan-lesson"]],
            "Unattached lesson",
        );
        assert!(!can_read_event_for_pubkey(
            &unattached_lesson,
            &pk,
            &[CommunityRole::Tourist],
            &policy,
        ));
        assert!(!can_read_event_for_pubkey(
            &unattached_lesson,
            &pk,
            &[CommunityRole::Neighbor],
            &policy,
        ));
        assert!(can_read_event_for_pubkey(
            &unattached_lesson,
            &pk,
            &[CommunityRole::Owner],
            &policy,
        ));

        // 4. Explicit `["role", ...]` tags on lesson honored when no course ACL overrides
        let explicit_role_lesson = mk_event(
            KIND_CLASSROOM_LESSON,
            vec![vec!["-"], vec!["d", "explicit-l1"], vec!["role", "neighbor"]],
            "Neighbor-only standalone lesson",
        );
        assert!(can_read_event_for_pubkey(
            &explicit_role_lesson,
            &pk,
            &[CommunityRole::Neighbor],
            &policy,
        ));
        assert!(!can_read_event_for_pubkey(
            &explicit_role_lesson,
            &pk,
            &[CommunityRole::Tourist],
            &policy,
        ));
        // Invalid explicit role fails closed
        let bogus_role_lesson = mk_event(
            KIND_CLASSROOM_LESSON,
            vec![vec!["-"], vec!["d", "bogus-l1"], vec!["role", "superadmin"]],
            "Bogus role",
        );
        assert!(!can_read_event_for_pubkey(
            &bogus_role_lesson,
            &pk,
            &[CommunityRole::Neighbor],
            &policy,
        ));

        // 5. Community News (`["t", "community-news"]` without course attachment) remains readable by members/tourists
        let news_article = mk_event(
            KIND_CLASSROOM_LESSON,
            vec![
                vec!["-"],
                vec!["d", "weekly-news"],
                vec!["t", "community-news"],
                vec!["h", "announcements"],
            ],
            "Community newsletter",
        );
        assert!(can_read_event_for_pubkey(
            &news_article,
            &pk,
            &[CommunityRole::Tourist],
            &policy,
        ));
        assert!(can_read_event_for_pubkey(
            &news_article,
            &pk,
            &[CommunityRole::Neighbor],
            &policy,
        ));
        // Spoofing `["t", "community-news"]` on a course-attached lesson NEVER bypasses course ACL!
        let spoofed_news_lesson = mk_event(
            KIND_CLASSROOM_LESSON,
            vec![
                vec!["-"],
                vec!["d", "spoofed-l1"],
                vec!["t", "community-news"],
                vec!["course", "mothers-cohort"],
            ],
            "Spoofed news tag on restricted lesson",
        );
        assert!(!can_read_event_for_pubkey_with_classroom_acl(
            &spoofed_news_lesson,
            &pk,
            &[CommunityRole::Tourist],
            &policy,
            Some(&pm_only),
        ));
        assert!(!can_read_event_for_pubkey(
            &spoofed_news_lesson,
            &pk,
            &[CommunityRole::Tourist],
            &policy,
        ));

        // 6. CR-FA-02: Course-targeted lesson with explicit `["role", "tourist"]` MUST STILL fail closed when course ACL is None!
        let course_plus_role_spoof = mk_event(
            KIND_CLASSROOM_LESSON,
            vec![
                vec!["-"],
                vec!["d", "delisted-l1"],
                vec!["course", "mothers-cohort"],
                vec!["role", "tourist"],
            ],
            "Delisted lesson carrying stale role tag",
        );
        assert!(!can_read_event_for_pubkey(
            &course_plus_role_spoof,
            &pk,
            &[CommunityRole::Tourist],
            &policy,
        ));
        assert!(can_read_event_for_pubkey(
            &course_plus_role_spoof,
            &pk,
            &[CommunityRole::Educator],
            &policy,
        ));

        // 7. MED-2: `kind:30004` scoped to `board-private` MUST respect channel ACL for non-Steward Educator!
        let board_private_syllabus = mk_event(
            KIND_CLASSROOM_SYLLABUS,
            vec![
                vec!["-"],
                vec!["d", "board-only-syllabus"],
                vec!["h", "board-private"],
                vec!["role", "owner"],
            ],
            "Board-private syllabus",
        );
        assert!(!can_read_event_for_pubkey(
            &board_private_syllabus,
            &pk,
            &[CommunityRole::Educator],
            &policy,
        ));
        assert!(can_read_event_for_pubkey(
            &board_private_syllabus,
            &pk,
            &[CommunityRole::BoardAdmin],
            &policy,
        ));

        // 8. HIGH-2: ALL `kind:30023` writes strictly restricted to Owner | BoardAdmin | Educator!
        let plain_30023 = mk_event(
            KIND_CLASSROOM_LESSON,
            vec![vec!["-"], vec!["d", "lesson-write-test"]],
            "Lesson content",
        );
        for denied in [
            CommunityRole::Tourist,
            CommunityRole::ProbationMember,
            CommunityRole::Neighbor,
            CommunityRole::ProgramMember,
            CommunityRole::VerifiedMerchant,
            CommunityRole::Moderator,
        ] {
            assert_eq!(
                check_community_event_write(&plain_30023, &[denied], &policy, "t-k30023-deny")
                    .unwrap_err()
                    .code,
                ErrorCode::RelayChannelAclDenied,
                "{denied:?} must be denied kind:30023 write"
            );
        }
        for allowed in [
            CommunityRole::Educator,
            CommunityRole::BoardAdmin,
            CommunityRole::Owner,
        ] {
            assert!(
                check_community_event_write(&plain_30023, &[allowed], &policy, "t-k30023-ok")
                    .is_ok(),
                "{allowed:?} must be allowed kind:30023 write"
            );
        }
    }

    #[test]
    fn fb1_sec_fb_03_unconditional_status_gate_multi_course_isolation_and_write_denials() {
        let policy = ChannelAclPolicy::default();
        let learner_pk = "a".repeat(64);
        let now = 1_800_000_000i64;

        // 1. Unconditional status gate on ALL kind:30023 (even community-news & standalone role!)
        let draft_news = mk_event(
            KIND_CLASSROOM_LESSON,
            vec![
                vec!["-"],
                vec!["d", "draft-news"],
                vec!["t", "community-news"],
                vec!["status", "draft"],
            ],
            "Unpublished community news draft",
        );
        assert!(!can_read_classroom_event_at(
            &draft_news,
            &learner_pk,
            &[CommunityRole::Neighbor],
            &policy,
            None,
            now
        ));
        assert!(can_read_classroom_event_at(
            &draft_news,
            &learner_pk,
            &[CommunityRole::Educator],
            &policy,
            None,
            now
        ));

        let archived_standalone = mk_event(
            KIND_CLASSROOM_LESSON,
            vec![
                vec!["-"],
                vec!["d", "arch-lesson"],
                vec!["role", "tourist"],
                vec!["status", "archived"],
            ],
            "Archived standalone lesson",
        );
        assert!(!can_read_classroom_event_at(
            &archived_standalone,
            &learner_pk,
            &[CommunityRole::Tourist],
            &policy,
            None,
            now
        ));

        // 2. Scheduled course activates dynamically at exact `now >= publish_at_unix`
        let sched_course = mk_event(
            KIND_CLASSROOM_SYLLABUS,
            vec![
                vec!["-"],
                vec!["d", "sched-c"],
                vec!["role", "neighbor"],
                vec!["status", "scheduled"],
                vec!["publish_at_unix", "1800001000"],
            ],
            "Scheduled course",
        );
        assert!(!can_read_classroom_event_at(
            &sched_course,
            &learner_pk,
            &[CommunityRole::Neighbor],
            &policy,
            None,
            1_800_000_999
        ));
        assert!(can_read_classroom_event_at(
            &sched_course,
            &learner_pk,
            &[CommunityRole::Neighbor],
            &policy,
            None,
            1_800_001_000
        ));

        // 3. Multi-course shared lesson: Draft Tourist course MUST NOT grant access to Tourist,
        //    while Published ProgramMember course grants access ONLY to ProgramMember!
        let shared_lesson = mk_event(
            KIND_CLASSROOM_LESSON,
            vec![vec!["-"], vec!["d", "shared-l1"]],
            "Shared lesson",
        );
        let acls = vec![
            ClassroomCoursePublishAcl {
                allowed_roles: vec![CommunityRole::Tourist],
                status: ClassroomPublishStatus::Draft,
                publish_at_unix: None,
            },
            ClassroomCoursePublishAcl {
                allowed_roles: vec![CommunityRole::ProgramMember],
                status: ClassroomPublishStatus::Published,
                publish_at_unix: None,
            },
        ];
        assert!(!can_read_classroom_event_at(
            &shared_lesson,
            &learner_pk,
            &[CommunityRole::Tourist],
            &policy,
            Some(&acls),
            now
        ));
        assert!(can_read_classroom_event_at(
            &shared_lesson,
            &learner_pk,
            &[CommunityRole::ProgramMember],
            &policy,
            Some(&acls),
            now
        ));

        // 4. Tourist kind:5 deletion denied fail-closed
        let del_ev = mk_event(KIND_NIP09_DELETION, vec![vec!["-"]], "delete");
        assert_eq!(
            check_community_event_write(&del_ev, &[CommunityRole::Tourist], &policy, "t-tr-k5")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );

        // 5. Classroom-specific tags forbidden on community-news kind:30023 WS writes
        for forbidden_tag in [
            "course",
            "course_slug",
            "module",
            "prerequisite",
            "audio_url",
            "video_url",
            "quiz_json",
            "unlock_at",
            "unlock_at_unix",
            "unlock_after_days",
            "drip_anchor",
        ] {
            let spoof_news = mk_event(
                KIND_NIP23_LONGFORM,
                vec![
                    vec!["-"],
                    vec!["d", "news-1"],
                    vec!["t", "community-news"],
                    vec![forbidden_tag, "val"],
                ],
                "News body",
            );
            assert_eq!(
                check_news_and_calendar_write(&spoof_news, &[CommunityRole::Owner], "t-news-tag")
                    .unwrap_err()
                    .code,
                ErrorCode::RelayChannelAclDenied,
                "community-news with tag `{forbidden_tag}` must be rejected"
            );
        }
    }
}
