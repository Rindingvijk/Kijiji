//! Role-Gated `NIP-29` Townsquare & Classroom Channel ACLs (`FE-01`, `FE-03`, `SEC-EXP-01`, `SEC-P4S0-01`, `NEG-13`).
//!
//! Enforces **ALL** `h`-tags, **ALL** `d`-tags (`kind:39000..=39003`), AND **ALL** cohort `NIP-52` tags
//! (`kind:31922..=31925`) without short-circuiting, defeating multi-tag spoofing (`SEC-P4S0-01`).

use crate::classroom::{
    can_learner_access_course, parse_course_allowed_roles, reject_raw_html_or_script,
    KIND_CLASSROOM_DRAFT, KIND_CLASSROOM_SYLLABUS,
};
use core_types::{CommunityRole, DomainError, ErrorCode, NostrEventEnvelope};

pub const KIND_NIP23_LONGFORM: u16 = 30023;
pub const KIND_NIP52_DATE_EVENT: u16 = 31922;
pub const KIND_NIP52_TIME_EVENT: u16 = 31923;
pub const KIND_NIP52_CALENDAR: u16 = 31924;
pub const KIND_NIP52_RSVP: u16 = 31925;
pub const KIND_NIP59_GIFT_WRAP: u16 = 1059;
pub const KIND_NIP43_MEMBERSHIP_LIST: u16 = 13534;
pub const KIND_NIP58_BADGE_AWARD: u16 = 8;
pub const KIND_NIP58_BADGE_DEFINITION: u16 = 30009;

/// Policy toggles configurable by the Community Board within safe bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelAclPolicy {
    /// Whether active delegated `shop_manager` can access `#merchants` (`ADR-0004` §4.2 #2, default `true`).
    pub allow_shop_manager_in_merchants: bool,
    /// Active cohort channel slugs that a specific caller is enrolled in (e.g. `classroom-btc-101`).
    pub enrolled_cohort_channels: Vec<String>,
}

impl Default for ChannelAclPolicy {
    fn default() -> Self {
        Self {
            allow_shop_manager_in_merchants: true,
            enrolled_cohort_channels: Vec::new(),
        }
    }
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

/// Evaluates read permission for an authenticated `caller_pubkey`, enforcing strict single-recipient
/// isolation on `kind:1059` (`NIP-17`/`NIP-59` gift wraps for DMs, Confidential Reports & Homework — `SEC-P4S1-04`)
/// in addition to all `h`/`d`/`cohort` channel ACLs.
#[must_use]
pub fn can_read_event_for_pubkey(
    event: &NostrEventEnvelope,
    caller_pubkey: &str,
    roles: &[CommunityRole],
    policy: &ChannelAclPolicy,
) -> bool {
    if roles.is_empty() || caller_pubkey.is_empty() {
        return false;
    }
    if event.kind == KIND_NIP59_GIFT_WRAP {
        let p_tags = event.tag_values("p");
        return p_tags.len() == 1 && p_tags[0] == caller_pubkey;
    }
    if event.kind == KIND_CLASSROOM_DRAFT {
        return roles.iter().any(|r| {
            matches!(
                r,
                CommunityRole::Owner | CommunityRole::BoardAdmin | CommunityRole::Educator
            )
        });
    }
    if event.kind == KIND_CLASSROOM_SYLLABUS {
        if roles.iter().any(|r| {
            matches!(
                r,
                CommunityRole::Owner | CommunityRole::BoardAdmin | CommunityRole::Educator
            )
        }) {
            return true;
        }
        let allowed_roles = parse_course_allowed_roles(event);
        return can_learner_access_course(&allowed_roles, roles)
            && can_read_event(event, roles, policy);
    }
    can_read_event(event, roles, policy)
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
        "general" => roles.iter().any(|r| *r != CommunityRole::Tourist),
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
        reject_raw_html_or_script(&event.content, trace_id)?;
    } else if event.kind == KIND_NIP23_LONGFORM
        && !author_roles.iter().any(|r| *r != CommunityRole::Tourist)
    {
        return Err(DomainError::new(
            ErrorCode::RelayChannelAclDenied,
            "core-protocol-engine::channel_acl",
            trace_id,
        )
        .with_detail("tourist role cannot publish kind:30023 articles"));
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
        let allowed = author_roles.iter().any(|r| {
            matches!(
                r,
                CommunityRole::Owner
                    | CommunityRole::BoardAdmin
                    | CommunityRole::Moderator
                    | CommunityRole::Educator
                    | CommunityRole::VerifiedMerchant
            )
        });
        if !allowed {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "core-protocol-engine::channel_acl",
                trace_id,
            )
            .with_detail("NIP-52 calendar event write denied for caller role"));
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

    if matches!(event.kind, KIND_CLASSROOM_SYLLABUS | KIND_CLASSROOM_DRAFT) {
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
            .with_detail("kind:30004/30024 classroom writes restricted to Owner, BoardAdmin, or Educator"));
        }
    }

    if !author_roles.iter().any(|r| *r != CommunityRole::Tourist)
        && matches!(
            event.kind,
            1 | 30402
                | 30403
                | KIND_NIP52_DATE_EVENT
                | KIND_NIP52_TIME_EVENT
                | KIND_NIP52_CALENDAR
                | KIND_NIP52_RSVP
                | KIND_NIP23_LONGFORM
                | KIND_CLASSROOM_SYLLABUS
                | KIND_CLASSROOM_DRAFT
        )
    {
        return Err(DomainError::new(
            ErrorCode::RelayChannelAclDenied,
            "core-protocol-engine::channel_acl",
            trace_id,
        )
        .with_detail("tourist role is denied write access for this event kind"));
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
}
