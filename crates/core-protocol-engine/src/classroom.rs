//! Federated Classroom LMS Pure Rules: Trusted Educators, Draft Isolation, Raw HTML Reject,
//! Decision A4 Upstream Alert, `quiz_schema_v1`, Strict Drip-Only Clock Floor (`SEC-P3-05`),
//! and Multi-Educator Homework Recipient Verification (`OQ-EXP-03`, `NEG-04A`, `NEG-10`, `NEG-13`).

use crate::handles_and_profiles::{has_forbidden_control_or_bidi, is_canonical_hex64};
use core_redaction::contains_gps_pattern;
use core_types::{
    ClassroomCourseModule, ClassroomDripAnchor, ClassroomPacingMode, ClassroomPublishStatus,
    ClassroomRewardStatus, CommunityRole, DomainError, ErrorCode, LessonLockReason,
    LessonLockState, LessonUnlockDecision, LessonUnlockInput, LessonUnlockPredecessor,
    NostrEventEnvelope, QuizEvaluationResult, QuizQuestionResult, QuizSchemaV1,
    CLASSROOM_DELETE_MAX_CONTENT_CHARS, CLASSROOM_MAX_AUDIO_DURATION_SECS,
    CLASSROOM_MAX_DELETE_TARGETS, CLASSROOM_MAX_EVENT_TAGS, CLASSROOM_MAX_MODULES_PER_COURSE,
    CLASSROOM_MAX_UNIX_TIMESTAMP, CLASSROOM_MAX_UNLOCKED_LESSONS, CLASSROOM_MAX_UNLOCK_AFTER_DAYS,
    CLASSROOM_MIN_UNIX_TIMESTAMP, CLASSROOM_QUIZ_MAX_CHOICES, CLASSROOM_QUIZ_MAX_QUESTIONS,
    CLASSROOM_QUIZ_MIN_CHOICES, MAX_COURSE_EDUCATORS_FANOUT, SECONDS_PER_DAY, SECONDS_PER_WEEK,
};
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub const KIND_CLASSROOM_LESSON: u16 = 30023;
pub const KIND_CLASSROOM_DRAFT: u16 = 30024;
pub const KIND_CLASSROOM_SYLLABUS: u16 = 30004;
pub const KIND_CLASSROOM_DELETE: u16 = 5;

/// Maximum tags permitted on a Classroom permanent delete (`kind:5`) event:
/// `1` (`["-"]`) + `64` (`["a", ...]`) + `2` (`["k", ...]`) = `67` (`ADR-0006` §17.2).
pub const CLASSROOM_DELETE_MAX_TAGS: usize = CLASSROOM_MAX_DELETE_TARGETS + 3;

/// Rejects raw HTML, SVG, dangerous `data:` URIs, or inline script/event-handler injection inside
/// Classroom lessons, news, profiles, or quizzes (`NEG-04A`, `NEG-13`, `SEC-T3-06`).
pub fn reject_raw_html_or_script(text: &str, trace_id: &str) -> Result<(), DomainError> {
    let lower = text.to_ascii_lowercase();
    let forbidden = [
        "<script",
        "</script",
        "<svg",
        "<iframe",
        "<object",
        "<embed",
        "<img",
        "<video",
        "<audio",
        "<style",
        "<form",
        "<meta",
        "<link",
        "<base",
        "<math",
        "<a ",
        "<a\t",
        "<a\n",
        "<a\r",
        "<a/",
        "<html",
        "<body",
        "javascript:",
        "vbscript:",
        "data:text/html",
        "onerror=",
        "onload=",
    ];
    if forbidden.iter().any(|p| lower.contains(p))
        || has_dangerous_data_uri(&lower)
        || has_inline_js_event_handler(&lower)
    {
        return Err(DomainError::new(
            ErrorCode::ClassroomRawHtmlRejected,
            "core-protocol-engine::classroom",
            trace_id,
        )
        .with_detail("raw HTML/SVG/JS payload rejected in Classroom/News content"));
    }
    Ok(())
}

/// Detects dangerous `data:` URI prefixes (ignoring ASCII whitespace immediately after `data:`)
/// while allowing benign prose like `"Data: 2026 summary"`.
fn has_dangerous_data_uri(lower: &str) -> bool {
    const DANGEROUS_PREFIXES: &[&str] = &[
        "text/",
        "image/",
        "application/",
        "audio/",
        "video/",
        ",",
        ";",
        "base64",
    ];
    let mut rest = lower;
    while let Some(idx) = rest.find("data:") {
        let after = &rest[idx + 5..];
        let trimmed = after.trim_start_matches([' ', '\t', '\n', '\r']);
        if DANGEROUS_PREFIXES.iter().any(|p| trimmed.starts_with(p)) {
            return true;
        }
        rest = after;
    }
    false
}

/// Detects inline HTML/JS event handlers matching `\bon[a-z]+\s*=` in linear time.
fn has_inline_js_event_handler(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i + 3 < len {
        if bytes[i] == b'o'
            && bytes[i + 1] == b'n'
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let mut j = i + 2;
            while j < len && bytes[j].is_ascii_lowercase() {
                j += 1;
            }
            if j > i + 2 {
                let mut k = j;
                while k < len && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < len && bytes[k] == b'=' {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Validates an incoming Classroom lesson/syllabus/draft against the Board-allowlisted Educator list,
/// learner draft isolation (`kind:30024`), and raw HTML rules (`NEG-04A`).
pub fn validate_classroom_event(
    event: &NostrEventEnvelope,
    trusted_educator_pubkeys: &[&str],
    caller_is_educator_or_admin: bool,
    trace_id: &str,
) -> Result<(), DomainError> {
    if !trusted_educator_pubkeys
        .iter()
        .any(|pk| pk.eq_ignore_ascii_case(&event.pubkey))
    {
        return Err(DomainError::new(
            ErrorCode::ClassroomUntrustedEducator,
            "core-protocol-engine::classroom",
            trace_id,
        )
        .with_detail("author pubkey is not on the Board Trusted Educator allowlist"));
    }

    if event.kind == KIND_CLASSROOM_DRAFT && !caller_is_educator_or_admin {
        return Err(DomainError::new(
            ErrorCode::ClassroomDraftLeakBlocked,
            "core-protocol-engine::classroom",
            trace_id,
        )
        .with_detail("kind:30024 draft lesson is strictly isolated from learners"));
    }

    reject_raw_html_or_script(&event.content, trace_id)?;
    Ok(())
}

/// Decision A4 (`OQ-004` / `NEG-10`): Deterministically detects when a mirrored canonical lesson
/// has been updated newer than a local community translation's `upstream_event_id` & `upstream_created_at`.
pub fn detect_upstream_lesson_update(
    canonical_event: &NostrEventEnvelope,
    local_translation_event: &NostrEventEnvelope,
    trace_id: &str,
) -> Result<bool, DomainError> {
    let canonical_d = canonical_event.first_tag_value("d").ok_or_else(|| {
        DomainError::new(
            ErrorCode::ClassroomCurriculumMissingLesson,
            "core-protocol-engine::classroom",
            trace_id,
        )
    })?;
    let expected_a = format!("30023:{}:{}", canonical_event.pubkey, canonical_d);

    let local_a = local_translation_event.first_tag_value("a");
    if local_a != Some(expected_a.as_str()) {
        return Ok(false);
    }

    let upstream_id = local_translation_event
        .first_tag_value("upstream_event_id")
        .unwrap_or("");
    let upstream_ts = local_translation_event
        .first_tag_value("upstream_created_at")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);

    Ok(canonical_event.id != upstream_id && canonical_event.created_at > upstream_ts)
}

/// Validates and evaluates an offline self-check quiz (`FE-02` `quiz_schema_v1`, `NEG-13`).
pub fn evaluate_quiz_v1(
    quiz: &QuizSchemaV1,
    answers: &BTreeMap<String, String>,
    trace_id: &str,
) -> Result<QuizEvaluationResult, DomainError> {
    if quiz.schema_version != "1"
        || quiz.questions.is_empty()
        || quiz.questions.len() > CLASSROOM_QUIZ_MAX_QUESTIONS
        || quiz.pass_threshold_pct > 100
    {
        return Err(DomainError::new(
            ErrorCode::ClassroomQuizSchemaInvalid,
            "core-protocol-engine::classroom",
            trace_id,
        ));
    }

    let mut results = Vec::with_capacity(quiz.questions.len());
    let mut correct_count = 0usize;

    for q in &quiz.questions {
        if q.prompt_plain_text.trim().is_empty()
            || q.choices.len() < CLASSROOM_QUIZ_MIN_CHOICES
            || q.choices.len() > CLASSROOM_QUIZ_MAX_CHOICES
        {
            return Err(DomainError::new(
                ErrorCode::ClassroomQuizSchemaInvalid,
                "core-protocol-engine::classroom",
                trace_id,
            ));
        }
        reject_raw_html_or_script(&q.prompt_plain_text, trace_id)?;
        if let Some(exp) = &q.explanation_plain_text {
            reject_raw_html_or_script(exp, trace_id)?;
        }
        let mut found_correct_choice = false;
        for c in &q.choices {
            reject_raw_html_or_script(&c.text_plain_text, trace_id)?;
            if c.id == q.correct_choice_id {
                found_correct_choice = true;
            }
        }
        if !found_correct_choice {
            return Err(DomainError::new(
                ErrorCode::ClassroomQuizSchemaInvalid,
                "core-protocol-engine::classroom",
                trace_id,
            ));
        }

        let is_correct = answers
            .get(&q.id)
            .is_some_and(|ans| ans == &q.correct_choice_id);
        if is_correct {
            correct_count += 1;
        }
        results.push(QuizQuestionResult {
            question_id: q.id.clone(),
            correct: is_correct,
        });
    }

    let score_pct = ((correct_count * 100) / quiz.questions.len()) as u8;
    Ok(QuizEvaluationResult {
        quiz_id: quiz.quiz_id.clone(),
        score_pct,
        passed: score_pct >= quiz.pass_threshold_pct,
        per_question_results: results,
    })
}

/// Strictly isolated Classroom Drip-Schedule Clock Floor (`SEC-EXP-02` & `SEC-P3-05`).
///
/// INVARIANT (`SEC-P3-05`): `DripClockFloor` is structurally scoped ONLY to non-cryptographic
/// Classroom drip pacing (`evaluate_lesson_drip_unlocked`) and NEVER implements `ClockPort`,
/// making it impossible for `last_verified_relay_time_unix` to override security timers
/// (`NIP-42` `±300s`, `72h` merchant payout warning, or `> 24h` stale-rate suppression).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DripClockFloor {
    last_verified_relay_time_unix: i64,
}

impl DripClockFloor {
    #[must_use]
    pub const fn new(initial_relay_time_unix: i64) -> Self {
        Self {
            last_verified_relay_time_unix: initial_relay_time_unix,
        }
    }

    /// Monotonically updates floor strictly from an authenticated (`NIP-42`) Community Relay response.
    pub fn observe_authenticated_relay_time(&mut self, verified_relay_unix: i64) {
        if verified_relay_unix > self.last_verified_relay_time_unix {
            self.last_verified_relay_time_unix = verified_relay_unix;
        }
    }

    #[must_use]
    pub const fn effective_drip_now_unix(&self, clock_now_unix: i64) -> i64 {
        if self.last_verified_relay_time_unix > clock_now_unix {
            self.last_verified_relay_time_unix
        } else {
            clock_now_unix
        }
    }

    /// Evaluates whether a Classroom lesson is unlocked under week-by-week drip rules (`FE-02`).
    pub fn check_lesson_unlocked(
        &self,
        clock_now_unix: i64,
        cohort_start_unix: i64,
        cohort_week_offset: u64,
        explicit_unlock_at_unix: Option<i64>,
        manual_override_unlocked: bool,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        if manual_override_unlocked {
            return Ok(());
        }
        let effective_unlock = explicit_unlock_at_unix.unwrap_or_else(|| {
            let offset_secs =
                i64::try_from(cohort_week_offset.saturating_mul(SECONDS_PER_WEEK))
                    .unwrap_or(i64::MAX);
            cohort_start_unix.saturating_add(offset_secs)
        });
        let drip_now = self.effective_drip_now_unix(clock_now_unix);
        if drip_now < effective_unlock {
            return Err(DomainError::new(
                ErrorCode::ClassroomDripLocked,
                "core-protocol-engine::classroom",
                trace_id,
            ));
        }
        Ok(())
    }
}

/// Validates `OQ-EXP-03` Homework E2EE recipient pubkeys strictly against the course's
/// Board-allowlisted `educator_pubkeys[]` (`CLASSROOM_HOMEWORK_RECIPIENT_INVALID`, `NEG-13`).
pub fn validate_homework_recipients(
    target_pubkeys: &[String],
    course_allowlisted_educators: &[String],
    trace_id: &str,
) -> Result<(), DomainError> {
    if target_pubkeys.is_empty() || target_pubkeys.len() > MAX_COURSE_EDUCATORS_FANOUT {
        return Err(DomainError::new(
            ErrorCode::ClassroomHomeworkRecipientInvalid,
            "core-protocol-engine::classroom",
            trace_id,
        ));
    }
    for pk in target_pubkeys {
        if !course_allowlisted_educators
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(pk))
        {
            return Err(DomainError::new(
                ErrorCode::ClassroomHomeworkRecipientInvalid,
                "core-protocol-engine::classroom",
                trace_id,
            )
            .with_detail("homework recipient is not an active allowlisted course educator"));
        }
    }
    Ok(())
}

/// Validates that `video_id` is strictly an 11-character ASCII YouTube video ID (`[A-Za-z0-9_-]{11}`).
#[must_use]
pub fn is_valid_youtube_video_id(video_id: &str) -> bool {
    video_id.len() == 11
        && video_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Extracts and validates an 11-character YouTube video ID from a strict allowlist of `https://` URLs
/// (`ADR-0006` §9.2, `CR-TAB3-NB-04`, unified with Dart `lesson_markdown_parser.dart`):
/// - `https://youtu.be[:443]/<11-char-id>` (optional clean query params)
/// - `https://{www.,m.}youtube.com[:443]/watch?v=<11-char-id>`
/// - `https://www.youtube-nocookie.com[:443]/embed/<11-char-id>`
///
/// Fails closed on `http://`, bare `youtube.com`, non-443 ports, `javascript:`, `data:`,
/// lookalike hosts, credentials (`@`), `%`-encoding, length `> 512`, path traversal (`..`),
/// extra path segments, HTML chars, whitespace, or invalid ID length.
#[must_use]
pub fn extract_youtube_video_id(raw_url: &str) -> Option<String> {
    if raw_url.is_empty()
        || raw_url.len() > 512
        || raw_url.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, '<' | '>' | '"' | '\'' | '`' | '\\' | '@' | '#' | '%')
        })
    {
        return None;
    }

    let after_scheme = raw_url.strip_prefix("https://")?;
    let slash_idx = after_scheme.find('/')?;
    let host_port = &after_scheme[..slash_idx];
    let rest = &after_scheme[slash_idx..];

    let (path_part, query_opt) = match rest.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rest, None),
    };

    if path_part.contains("..") {
        return None;
    }
    if let Some(q) = query_opt {
        if q.contains('?')
            || !q.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'=' | b'&' | b'_' | b'-' | b'.' | b'+')
            })
        {
            return None;
        }
    }

    let host_port_lower = host_port.to_ascii_lowercase();
    let host_lower = host_port_lower
        .strip_suffix(":443")
        .unwrap_or(host_port_lower.as_str());
    let candidate = match host_lower {
        "youtu.be" => {
            let trimmed = path_part.strip_prefix('/')?;
            let id = trimmed.strip_suffix('/').unwrap_or(trimmed);
            if id.contains('/') {
                return None;
            }
            id
        }
        "www.youtube.com" | "m.youtube.com" => {
            if path_part != "/watch" {
                return None;
            }
            let query = query_opt?;
            let mut found_v: Option<&str> = None;
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k == "v" {
                        if found_v.is_some() {
                            return None;
                        }
                        found_v = Some(v);
                    }
                }
            }
            found_v?
        }
        "www.youtube-nocookie.com" => {
            let trimmed = path_part.strip_prefix("/embed/")?;
            let id = trimmed.strip_suffix('/').unwrap_or(trimmed);
            if id.contains('/') {
                return None;
            }
            id
        }
        _ => return None,
    };

    if is_valid_youtube_video_id(candidate) {
        Some(candidate.to_string())
    } else {
        None
    }
}

/// Builds the canonical privacy-enhanced `youtube-nocookie.com` embed URL strictly for a validated 11-char ID.
#[must_use]
pub fn canonical_youtube_nocookie_embed_url(video_id: &str) -> Option<String> {
    if !is_valid_youtube_video_id(video_id) {
        return None;
    }
    Some(format!(
        "https://www.youtube-nocookie.com/embed/{video_id}?rel=0&modestbranding=1"
    ))
}

/// Fail-closed per-course role access gate (`ADR-0006` §9.1).
/// Returns `false` if either `allowed_roles` or `caller_roles` is empty, and `true` strictly on intersection.
#[must_use]
pub fn can_learner_access_course(
    allowed_roles: &[CommunityRole],
    caller_roles: &[CommunityRole],
) -> bool {
    if allowed_roles.is_empty() || caller_roles.is_empty() {
        return false;
    }
    caller_roles.iter().any(|r| allowed_roles.contains(r))
}

/// Parses `["role", "<snake_case>"]` tags on a `kind:30004` course syllabus into deduplicated `Vec<CommunityRole>`
/// (fail-closed: ignores non-syllabus events and unknown/empty role values).
#[must_use]
pub fn parse_course_allowed_roles(event: &NostrEventEnvelope) -> Vec<CommunityRole> {
    if event.kind != KIND_CLASSROOM_SYLLABUS {
        return Vec::new();
    }
    let mut roles = Vec::new();
    for raw in event.tag_values("role") {
        if let Some(role) = CommunityRole::from_tag_str(raw) {
            if !roles.contains(&role) {
                roles.push(role);
            }
        }
    }
    roles
}

/// Deterministically computes a learner's capped Learn-and-Earn course reward status (`ADR-0006` §9.3).
#[must_use]
pub const fn compute_course_reward_status(
    reward_sats: u64,
    reward_max_spots: u32,
    reward_spots_claimed: u32,
    course_completed: bool,
    learner_already_paid: bool,
) -> ClassroomRewardStatus {
    if reward_sats == 0 || reward_max_spots == 0 {
        return ClassroomRewardStatus::None;
    }
    if learner_already_paid {
        return ClassroomRewardStatus::Paid;
    }
    if reward_spots_claimed >= reward_max_spots {
        return ClassroomRewardStatus::SpotsFilled;
    }
    if course_completed {
        return ClassroomRewardStatus::PendingEducatorApproval;
    }
    ClassroomRewardStatus::None
}

/// Structured fail-closed validation failure returned by centralized Classroom tag/content validators
/// so Admin API, WebSocket ingestion, and Workshop Phone Signing (`FB3`) share ONE single policy seam (`SEC-FB-04`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassroomValidationError {
    pub code: ErrorCode,
    pub admin_wire_code: &'static str,
    pub is_forbidden: bool,
    pub detail: &'static str,
}

impl ClassroomValidationError {
    #[must_use]
    pub const fn bad_request(
        code: ErrorCode,
        admin_wire_code: &'static str,
        detail: &'static str,
    ) -> Self {
        Self {
            code,
            admin_wire_code,
            is_forbidden: false,
            detail,
        }
    }

    #[must_use]
    pub const fn forbidden(
        code: ErrorCode,
        admin_wire_code: &'static str,
        detail: &'static str,
    ) -> Self {
        Self {
            code,
            admin_wire_code,
            is_forbidden: true,
            detail,
        }
    }

    #[must_use]
    pub fn to_domain_error(&self, trace_id: &str) -> DomainError {
        DomainError::new(self.code, "core-protocol-engine::classroom", trace_id)
            .with_detail(self.detail)
    }
}

/// Validates canonical Classroom `["d", "<d_slug>"]` (`1..=128` chars, `^[a-z0-9][a-z0-9_-]{0,127}$`).
#[must_use]
pub fn is_valid_classroom_d_slug(slug: &str) -> bool {
    let bytes = slug.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

/// Validates canonical Classroom module identifier (`1..=64` chars, `^[a-z0-9][a-z0-9_-]{0,63}$`, `ADR-0006` §17.1).
#[must_use]
pub fn is_valid_classroom_module_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

/// Exact 9-role allowlist for `kind:30004` per-course role gating (`ADR-0006` §13.2 #6 & §17.1).
#[must_use]
pub fn is_allowed_classroom_course_role(raw: &str) -> bool {
    matches!(
        raw,
        "tourist"
            | "probation_member"
            | "neighbor"
            | "program_member"
            | "verified_merchant"
            | "educator"
            | "moderator"
            | "board_admin"
            | "owner"
    )
}

/// Strictly parses a base-10 non-negative integer string without leading `+`, whitespace, or leading zeros.
#[must_use]
fn parse_strict_base10_u64(raw: &str) -> Option<u64> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return None;
    }
    raw.parse::<u64>().ok()
}

/// Strictly parses a Classroom Unix timestamp (`1_577_836_800..=4_102_444_800`, `ADR-0006` §17.1).
#[must_use]
pub fn parse_classroom_unix_timestamp_strict(raw: &str) -> Option<i64> {
    let val = parse_strict_base10_u64(raw)?;
    let ts = i64::try_from(val).ok()?;
    if (CLASSROOM_MIN_UNIX_TIMESTAMP..=CLASSROOM_MAX_UNIX_TIMESTAMP).contains(&ts) {
        Some(ts)
    } else {
        None
    }
}

/// Strictly parses a bounded base-10 `u16` (`min..=max`) with zero leading zeros/signs/whitespace.
#[must_use]
pub fn parse_classroom_base10_u16_strict(raw: &str, min: u16, max: u16) -> Option<u16> {
    let val = parse_strict_base10_u64(raw)?;
    let n = u16::try_from(val).ok()?;
    if (min..=max).contains(&n) {
        Some(n)
    } else {
        None
    }
}

/// Strictly parses a bounded base-10 `u32` (`min..=max`) with zero leading zeros/signs/whitespace.
#[must_use]
pub fn parse_classroom_base10_u32_strict(raw: &str, min: u32, max: u32) -> Option<u32> {
    let val = parse_strict_base10_u64(raw)?;
    let n = u32::try_from(val).ok()?;
    if (min..=max).contains(&n) {
        Some(n)
    } else {
        None
    }
}

/// Parses a canonical lesson coordinate `"30023:<64-lower-hex>:<d_slug>"` into `(pubkey, d_slug)`.
#[must_use]
pub fn parse_classroom_lesson_coord(raw: &str) -> Option<(&str, &str)> {
    let mut parts = raw.splitn(3, ':');
    let kind_str = parts.next()?;
    let pk = parts.next()?;
    let d_slug = parts.next()?;
    if kind_str != "30023" || !is_canonical_hex64(pk) || !is_valid_classroom_d_slug(d_slug) {
        return None;
    }
    Some((pk, d_slug))
}

/// Parses a canonical Classroom target coordinate `"<30004|30023>:<64-lower-hex>:<d_slug>"`.
#[must_use]
pub fn parse_classroom_target_coord(raw: &str) -> Option<(u16, &str, &str)> {
    let mut parts = raw.splitn(3, ':');
    let kind = match parts.next()? {
        "30004" => KIND_CLASSROOM_SYLLABUS,
        "30023" => KIND_CLASSROOM_LESSON,
        _ => return None,
    };
    let pk = parts.next()?;
    let d_slug = parts.next()?;
    if !is_canonical_hex64(pk) || !is_valid_classroom_d_slug(d_slug) {
        return None;
    }
    Some((kind, pk, d_slug))
}

/// Validates and canonicalizes a Classroom media URL pinned strictly to the community Blossom host:
/// `https://<active_blossom_host>[:443]/blossom/<64-lower-hex>` (`ADR-0006` §14.1 #2 & §17.1).
/// Rejects `http://`, non-443 ports, unpinned hosts, uppercase digests, query/fragment/userinfo/control/BiDi.
#[must_use]
pub fn canonicalize_pinned_classroom_blossom_url(
    raw_url: &str,
    active_blossom_host: &str,
) -> Option<String> {
    let expected_host = active_blossom_host.trim();
    if expected_host.is_empty()
        || raw_url.is_empty()
        || raw_url.len() > 2048
        || raw_url.contains('\\')
        || raw_url.contains('@')
        || raw_url.contains('?')
        || raw_url.contains('#')
        || raw_url.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || has_forbidden_control_or_bidi(raw_url, false)
    {
        return None;
    }
    let without_scheme = raw_url.strip_prefix("https://")?;
    let (authority, rest_path) = without_scheme.split_once('/')?;
    let host = if let Some((h, port)) = authority.split_once(':') {
        if port != "443" {
            return None;
        }
        h
    } else {
        authority
    };
    if host != expected_host {
        return None;
    }
    let digest = rest_path.strip_prefix("blossom/")?;
    if !is_canonical_hex64(digest) {
        return None;
    }
    Some(format!("https://{expected_host}/blossom/{digest}"))
}

/// Strict canonical validator for serialized `quiz_schema_v1` payloads (`ADR-0006` §13.2 & §17.1):
/// `schema_version == "1"`, `1..=20` questions, **`2..=6` choices**, unique IDs, valid `correct_choice_id`,
/// `pass_threshold_pct <= 100`, zero control/BiDi, zero HTML/script, and zero GPS patterns.
pub fn validate_quiz_json_v1(raw_json: &str, trace_id: &str) -> Result<QuizSchemaV1, DomainError> {
    let quiz: QuizSchemaV1 = serde_json::from_str(raw_json).map_err(|_| {
        DomainError::new(
            ErrorCode::ClassroomQuizSchemaInvalid,
            "core-protocol-engine::classroom",
            trace_id,
        )
        .with_detail("quiz_json failed strict QuizSchemaV1 deserialization")
    })?;
    if quiz.schema_version != "1"
        || quiz.quiz_id.trim().is_empty()
        || has_forbidden_control_or_bidi(&quiz.quiz_id, false)
        || quiz.questions.is_empty()
        || quiz.questions.len() > CLASSROOM_QUIZ_MAX_QUESTIONS
        || quiz.pass_threshold_pct > 100
    {
        return Err(DomainError::new(
            ErrorCode::ClassroomQuizSchemaInvalid,
            "core-protocol-engine::classroom",
            trace_id,
        )
        .with_detail("quiz_json failed schema_version, question count (1..=20), or threshold bounds"));
    }
    reject_raw_html_or_script(&quiz.quiz_id, trace_id)?;
    if contains_gps_pattern(&quiz.quiz_id.to_ascii_lowercase()) {
        return Err(DomainError::new(
            ErrorCode::ZeroGpsViolation,
            "core-protocol-engine::classroom",
            trace_id,
        ));
    }

    let mut seen_q_ids: HashSet<&str> = HashSet::with_capacity(quiz.questions.len());
    for q in &quiz.questions {
        if q.id.trim().is_empty()
            || has_forbidden_control_or_bidi(&q.id, false)
            || !seen_q_ids.insert(q.id.as_str())
            || q.prompt_plain_text.trim().is_empty()
            || has_forbidden_control_or_bidi(&q.prompt_plain_text, true)
            || q.choices.len() < CLASSROOM_QUIZ_MIN_CHOICES
            || q.choices.len() > CLASSROOM_QUIZ_MAX_CHOICES
        {
            return Err(DomainError::new(
                ErrorCode::ClassroomQuizSchemaInvalid,
                "core-protocol-engine::classroom",
                trace_id,
            )
            .with_detail("quiz question failed id, prompt, or 2..=6 choice bounds"));
        }
        reject_raw_html_or_script(&q.id, trace_id)?;
        reject_raw_html_or_script(&q.prompt_plain_text, trace_id)?;
        if contains_gps_pattern(&q.id.to_ascii_lowercase())
            || contains_gps_pattern(&q.prompt_plain_text.to_ascii_lowercase())
        {
            return Err(DomainError::new(
                ErrorCode::ZeroGpsViolation,
                "core-protocol-engine::classroom",
                trace_id,
            ));
        }
        if let Some(exp) = q.explanation_plain_text.as_deref() {
            if has_forbidden_control_or_bidi(exp, true) {
                return Err(DomainError::new(
                    ErrorCode::ClassroomQuizSchemaInvalid,
                    "core-protocol-engine::classroom",
                    trace_id,
                ));
            }
            reject_raw_html_or_script(exp, trace_id)?;
            if contains_gps_pattern(&exp.to_ascii_lowercase()) {
                return Err(DomainError::new(
                    ErrorCode::ZeroGpsViolation,
                    "core-protocol-engine::classroom",
                    trace_id,
                ));
            }
        }
        let mut seen_c_ids: HashSet<&str> = HashSet::with_capacity(q.choices.len());
        let mut found_correct = false;
        for c in &q.choices {
            if c.id.trim().is_empty()
                || has_forbidden_control_or_bidi(&c.id, false)
                || !seen_c_ids.insert(c.id.as_str())
                || c.text_plain_text.trim().is_empty()
                || has_forbidden_control_or_bidi(&c.text_plain_text, true)
            {
                return Err(DomainError::new(
                    ErrorCode::ClassroomQuizSchemaInvalid,
                    "core-protocol-engine::classroom",
                    trace_id,
                ));
            }
            reject_raw_html_or_script(&c.id, trace_id)?;
            reject_raw_html_or_script(&c.text_plain_text, trace_id)?;
            if contains_gps_pattern(&c.id.to_ascii_lowercase())
                || contains_gps_pattern(&c.text_plain_text.to_ascii_lowercase())
            {
                return Err(DomainError::new(
                    ErrorCode::ZeroGpsViolation,
                    "core-protocol-engine::classroom",
                    trace_id,
                ));
            }
            if c.id == q.correct_choice_id {
                found_correct = true;
            }
        }
        if !found_correct {
            return Err(DomainError::new(
                ErrorCode::ClassroomQuizSchemaInvalid,
                "core-protocol-engine::classroom",
                trace_id,
            ));
        }
    }
    Ok(quiz)
}

/// Single-pass `O(n)` zero-backtracking Markdown image & link-reference pinning scanner (`SEC-FB-04`, `ADR-0006` §17.1).
/// - Validates EVERY inline `![alt](dest "title")` image (including nested `[...]` alt text, `<...>`
///   angle-bracketed destinations, and optional quoted/parenthesized titles) strictly against
///   [`canonicalize_pinned_classroom_blossom_url`].
/// - Fails closed with `ErrorCode::BlossomOriginInsecure` on ANY reference-style image syntax
///   (`![alt][ref]`, `![alt][]`, `![ref]`) OR ANY Markdown link reference definition
///   (`^[ ]{0,3}\[[^\]]+\]:\s*<dest>`) whose destination is not a pinned community Blossom URL.
pub fn validate_markdown_pinned_images_linear(
    markdown: &str,
    active_blossom_host: &str,
    trace_id: &str,
) -> Result<(), DomainError> {
    let make_err = |detail: &'static str| {
        DomainError::new(
            ErrorCode::BlossomOriginInsecure,
            "core-protocol-engine::classroom",
            trace_id,
        )
        .with_detail(detail)
    };

    // Pass 1 (`O(n)`): Scan line-start Markdown link reference definitions (`^[ ]{0,3}[label]: dest`).
    let lines: Vec<&str> = markdown.split('\n').collect();
    let mut line_idx = 0usize;
    while line_idx < lines.len() {
        let raw_line = lines[line_idx].trim_end_matches('\r');
        let bytes = raw_line.as_bytes();
        let mut p = 0usize;
        while p < bytes.len() && p < 3 && bytes[p] == b' ' {
            p += 1;
        }
        if p < bytes.len() && bytes[p] == b'[' {
            p += 1;
            let label_start = p;
            let mut label_closed = false;
            while p < bytes.len() {
                if bytes[p] == b'\\' && p + 1 < bytes.len() {
                    p += 2;
                    continue;
                }
                if bytes[p] == b'[' {
                    break;
                }
                if bytes[p] == b']' {
                    label_closed = p > label_start;
                    p += 1;
                    break;
                }
                p += 1;
            }
            if label_closed && p < bytes.len() && bytes[p] == b':' {
                let mut rest = raw_line[p + 1..].trim_start_matches([' ', '\t']);
                if rest.is_empty() && line_idx + 1 < lines.len() {
                    rest = lines[line_idx + 1]
                        .trim_end_matches('\r')
                        .trim_start_matches([' ', '\t']);
                }
                let dest = if let Some(after_lt) = rest.strip_prefix('<') {
                    let Some(gt_pos) = after_lt.find('>') else {
                        return Err(make_err(
                            "malformed angle-bracket destination in Markdown link reference definition",
                        ));
                    };
                    let inner = &after_lt[..gt_pos];
                    if inner.contains('<') || inner.contains('\\') {
                        return Err(make_err(
                            "invalid characters in Markdown link reference definition destination",
                        ));
                    }
                    inner
                } else {
                    rest.split_ascii_whitespace().next().unwrap_or("")
                };
                if canonicalize_pinned_classroom_blossom_url(dest, active_blossom_host).is_none() {
                    return Err(make_err(
                        "Markdown link reference definition destination must be pinned community Blossom URL",
                    ));
                }
            }
        }
        line_idx += 1;
    }

    // Pass 2 (`O(n)`): Single-pass stack-based inline & reference-style image scanner (zero backtracking).
    enum BracketFrame {
        Plain,
        Image { saw_nested_link_paren: bool },
    }

    let bytes = markdown.as_bytes();
    let len = bytes.len();
    let mut stack: Vec<BracketFrame> = Vec::new();
    let mut i = 0usize;

    while i < len {
        match bytes[i] {
            b'\\' => {
                i = (i + 2).min(len);
            }
            b'!' if i + 1 < len && bytes[i + 1] == b'[' => {
                stack.push(BracketFrame::Image {
                    saw_nested_link_paren: false,
                });
                i += 2;
            }
            b'[' => {
                stack.push(BracketFrame::Plain);
                i += 1;
            }
            b']' => match stack.pop() {
                None => {
                    i += 1;
                }
                Some(BracketFrame::Plain) => {
                    if i + 1 < len && bytes[i + 1] == b'(' {
                        for frame in &mut stack {
                            if let BracketFrame::Image {
                                saw_nested_link_paren,
                            } = frame
                            {
                                *saw_nested_link_paren = true;
                            }
                        }
                    }
                    i += 1;
                }
                Some(BracketFrame::Image { .. }) => {
                    let next_pos = i + 1;
                    if next_pos >= len || bytes[next_pos] != b'(' {
                        // Reference-style (`![alt][ref]`, `![alt][]`) or shortcut (`![ref]`) image rejected fail-closed!
                        return Err(make_err(
                            "reference-style or shortcut Markdown image syntax is forbidden",
                        ));
                    }
                    let mut p = next_pos + 1;
                    while p < len && matches!(bytes[p], b' ' | b'\t' | b'\n' | b'\r') {
                        p += 1;
                    }
                    if p >= len {
                        return Err(make_err("unclosed inline Markdown image destination"));
                    }
                    let dest = if bytes[p] == b'<' {
                        p += 1;
                        let start = p;
                        while p < len && bytes[p] != b'>' {
                            if matches!(bytes[p], b'\n' | b'\r' | b'<' | b'\\') {
                                return Err(make_err(
                                    "invalid byte inside angle-bracket Markdown image destination",
                                ));
                            }
                            p += 1;
                        }
                        if p >= len {
                            return Err(make_err(
                                "unclosed angle-bracket Markdown image destination",
                            ));
                        }
                        let slice = &markdown[start..p];
                        p += 1; // consume '>'
                        slice
                    } else {
                        let start = p;
                        let mut paren_depth = 0usize;
                        while p < len {
                            let b = bytes[p];
                            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                                break;
                            }
                            if b == b'(' {
                                paren_depth += 1;
                                p += 1;
                            } else if b == b')' {
                                if paren_depth == 0 {
                                    break;
                                }
                                paren_depth -= 1;
                                p += 1;
                            } else {
                                p += 1;
                            }
                        }
                        &markdown[start..p]
                    };

                    if canonicalize_pinned_classroom_blossom_url(dest, active_blossom_host)
                        .is_none()
                    {
                        return Err(make_err(
                            "inline Markdown image URL must strictly match pinned community Blossom origin",
                        ));
                    }

                    while p < len && matches!(bytes[p], b' ' | b'\t' | b'\n' | b'\r') {
                        p += 1;
                    }
                    if p < len && matches!(bytes[p], b'"' | b'\'' | b'(') {
                        let close_byte = if bytes[p] == b'(' { b')' } else { bytes[p] };
                        p += 1;
                        let mut title_closed = false;
                        while p < len {
                            if bytes[p] == b'\\' && p + 1 < len {
                                p += 2;
                                continue;
                            }
                            if bytes[p] == close_byte {
                                p += 1;
                                title_closed = true;
                                break;
                            }
                            p += 1;
                        }
                        if !title_closed {
                            return Err(make_err("unclosed optional Markdown image title"));
                        }
                        while p < len && matches!(bytes[p], b' ' | b'\t' | b'\n' | b'\r') {
                            p += 1;
                        }
                    }
                    if p >= len || bytes[p] != b')' {
                        return Err(make_err("malformed closing parenthesis on Markdown image"));
                    }
                    i = p + 1;
                }
            },
            _ => {
                i += 1;
            }
        }
    }

    if stack.iter().any(|f| {
        matches!(
            f,
            BracketFrame::Image {
                saw_nested_link_paren: true
            }
        )
    }) {
        return Err(make_err(
            "ambiguous unclosed Markdown image prefix enclosing link syntax rejected fail-closed",
        ));
    }

    Ok(())
}

/// Centralized Fail-Closed Classroom Tag & Content Validator (`ADR-0006` §17.1, `SEC-FB-04`).
/// Invoked identically across Relay Admin API (`/publish`, `/sign-requests`), Relay WebSocket
/// `EVENT` ingestion, and `app-runtime::workshop_settings` Phone Signing.
/// Returns the validated canonical `d_slug`.
#[allow(clippy::too_many_arguments)]
pub fn validate_classroom_event_tags_and_content(
    kind: u16,
    tags: &[Vec<String>],
    content: &str,
    active_blossom_host: &str,
    caller_pubkey: &str,
    caller_is_steward: bool,
    forbid_community_news_tag: bool,
    trace_id: &str,
) -> Result<String, ClassroomValidationError> {
    if kind != KIND_CLASSROOM_SYLLABUS && kind != KIND_CLASSROOM_LESSON {
        return Err(ClassroomValidationError::bad_request(
            ErrorCode::RelayKindUnsupported,
            "ADMIN_CLASSROOM_INVALID_KIND",
            "Classroom authoring supports only kind:30004 and kind:30023",
        ));
    }
    if tags.len() > CLASSROOM_MAX_EVENT_TAGS {
        return Err(ClassroomValidationError::bad_request(
            ErrorCode::RelayChannelAclDenied,
            "ADMIN_INVALID_PAYLOAD",
            "Classroom event exceeds CLASSROOM_MAX_EVENT_TAGS (256)",
        ));
    }

    let caller_pk_lower = caller_pubkey.to_ascii_lowercase();
    let mut has_nip70 = false;
    let mut found_d_slug: Option<&str> = None;
    let mut status_opt: Option<ClassroomPublishStatus> = None;
    let mut publish_at_opt: Option<i64> = None;
    let mut seen_pacing = false;
    let mut seen_req_seq = false;
    let mut seen_req_quiz = false;
    let mut seen_cohort_start = false;
    let mut unlocked_lesson_count: usize = 0;
    let mut module_count: usize = 0;
    let mut seen_module_ids: HashSet<&str> = HashSet::new();
    let mut seen_unlock_at = false;
    let mut seen_unlock_after_days = false;
    let mut seen_drip_anchor = false;
    let mut prerequisite_coord: Option<&str> = None;
    let mut seen_has_assignment = false;
    let mut seen_audio_url = false;
    let mut seen_audio_duration = false;
    let mut seen_video_url = false;
    let mut quiz_count: usize = 0;
    let mut role_count: usize = 0;
    let mut image_count: usize = 0;

    for tag in tags {
        let Some(key) = tag.first().map(String::as_str) else {
            return Err(ClassroomValidationError::bad_request(
                ErrorCode::RelayChannelAclDenied,
                "ADMIN_INVALID_PAYLOAD",
                "empty tag row in Classroom event",
            ));
        };
        if key.is_empty() {
            return Err(ClassroomValidationError::bad_request(
                ErrorCode::RelayChannelAclDenied,
                "ADMIN_INVALID_PAYLOAD",
                "empty tag key in Classroom event",
            ));
        }

        // Universal hygiene across EVERY element of EVERY tag (tag key + all values) (`SEC-FB-04`).
        for (idx, elem) in tag.iter().enumerate() {
            let allow_nl = idx >= 1 && matches!(key, "summary" | "description");
            if has_forbidden_control_or_bidi(elem, allow_nl) {
                if idx >= 1 && key == "quiz_json" {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::ClassroomQuizSchemaInvalid,
                        ErrorCode::ClassroomQuizSchemaInvalid.as_str(),
                        "forbidden control or BiDi character in Classroom quiz_json tag",
                    ));
                }
                return Err(ClassroomValidationError::bad_request(
                    ErrorCode::RelayChannelAclDenied,
                    "ADMIN_INVALID_PAYLOAD",
                    "forbidden control or BiDi character in Classroom tag",
                ));
            }
            if reject_raw_html_or_script(elem, trace_id).is_err() {
                return Err(ClassroomValidationError::bad_request(
                    ErrorCode::ClassroomRawHtmlRejected,
                    ErrorCode::ClassroomRawHtmlRejected.as_str(),
                    "raw HTML/SVG/JS rejected in Classroom tag",
                ));
            }
            if contains_gps_pattern(&elem.to_ascii_lowercase()) {
                return Err(ClassroomValidationError::bad_request(
                    ErrorCode::ZeroGpsViolation,
                    ErrorCode::ZeroGpsViolation.as_str(),
                    "Zero-GPS violation in Classroom tag",
                ));
            }
        }

        match key {
            "-" => {
                if tag.len() != 1 {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_INVALID_PAYLOAD",
                        "NIP-70 protected tag must have exact element count 1",
                    ));
                }
                has_nip70 = true;
            }
            "h" => {
                return Err(ClassroomValidationError::bad_request(
                    ErrorCode::RelayChannelAclDenied,
                    ErrorCode::RelayChannelAclDenied.as_str(),
                    "channel h-tag forbidden on Classroom events",
                ));
            }
            "g" => {
                return Err(ClassroomValidationError::bad_request(
                    ErrorCode::ZeroGpsViolation,
                    ErrorCode::ZeroGpsViolation.as_str(),
                    "geohash g-tag forbidden on Classroom events",
                ));
            }
            k if kind == KIND_CLASSROOM_SYLLABUS && k.eq_ignore_ascii_case("expiration") => {
                return Err(ClassroomValidationError::bad_request(
                    ErrorCode::RelayChannelAclDenied,
                    ErrorCode::RelayChannelAclDenied.as_str(),
                    "NIP-40 expiration tag forbidden on kind:30004 course syllabus",
                ));
            }
            "t" => {
                if forbid_community_news_tag
                    && tag
                        .get(1)
                        .is_some_and(|v| v.eq_ignore_ascii_case("community-news"))
                {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_INVALID_PAYLOAD",
                        "community-news tag forbidden on Classroom Admin API writes",
                    ));
                }
            }
            "d" => {
                if tag.len() != 2 || found_d_slug.is_some() || !is_valid_classroom_d_slug(&tag[1]) {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::ClassroomCurriculumMissingLesson,
                        "ADMIN_CLASSROOM_INVALID_SLUG",
                        "Classroom event must carry exactly one canonical d-slug tag",
                    ));
                }
                found_d_slug = Some(&tag[1]);
            }
            "status" => {
                if tag.len() != 2 || status_opt.is_some() {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_CLASSROOM_INVALID_STATUS",
                        "Classroom status tag must occur at most once with exact length 2",
                    ));
                }
                let Some(parsed_status) = ClassroomPublishStatus::from_tag_str(&tag[1]) else {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_CLASSROOM_INVALID_STATUS",
                        "Classroom status must be draft, scheduled, published, or archived",
                    ));
                };
                status_opt = Some(parsed_status);
            }
            "publish_at_unix" => {
                if tag.len() != 2 || publish_at_opt.is_some() {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_CLASSROOM_INVALID_SCHEDULE",
                        "publish_at_unix tag must occur at most once with exact length 2",
                    ));
                }
                let Some(ts) = parse_classroom_unix_timestamp_strict(&tag[1]) else {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_CLASSROOM_INVALID_SCHEDULE",
                        "publish_at_unix must be a canonical Unix timestamp in 2020..=2100",
                    ));
                };
                publish_at_opt = Some(ts);
            }
            "pacing_mode" => {
                if kind != KIND_CLASSROOM_SYLLABUS
                    || tag.len() != 2
                    || seen_pacing
                    || ClassroomPacingMode::from_tag_str(&tag[1]).is_none()
                {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_CLASSROOM_INVALID_PACING",
                        "invalid or misplaced pacing_mode tag",
                    ));
                }
                seen_pacing = true;
            }
            "require_sequential_order" => {
                if kind != KIND_CLASSROOM_SYLLABUS
                    || tag.len() != 2
                    || seen_req_seq
                    || !matches!(tag[1].as_str(), "true" | "false")
                {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_INVALID_PAYLOAD",
                        "invalid require_sequential_order tag",
                    ));
                }
                seen_req_seq = true;
            }
            "require_quiz_pass" => {
                if tag.len() != 2
                    || seen_req_quiz
                    || !matches!(tag[1].as_str(), "true" | "false")
                {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_INVALID_PAYLOAD",
                        "invalid require_quiz_pass tag",
                    ));
                }
                seen_req_quiz = true;
            }
            "cohort_start_unix" => {
                if kind != KIND_CLASSROOM_SYLLABUS
                    || tag.len() != 2
                    || seen_cohort_start
                    || parse_classroom_unix_timestamp_strict(&tag[1]).is_none()
                {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_CLASSROOM_INVALID_SCHEDULE",
                        "invalid cohort_start_unix tag",
                    ));
                }
                seen_cohort_start = true;
            }
            "unlocked_lesson" => {
                if kind != KIND_CLASSROOM_SYLLABUS || tag.len() != 2 {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_INVALID_PAYLOAD",
                        "invalid unlocked_lesson tag",
                    ));
                }
                unlocked_lesson_count += 1;
                if unlocked_lesson_count > CLASSROOM_MAX_UNLOCKED_LESSONS {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_INVALID_PAYLOAD",
                        "unlocked_lesson count exceeds 128 cap",
                    ));
                }
                let Some((target_pk, _)) = parse_classroom_lesson_coord(&tag[1]) else {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_INVALID_PAYLOAD",
                        "unlocked_lesson coordinate must match 30023:<64-lower-hex>:<d_slug>",
                    ));
                };
                if !caller_is_steward && target_pk != caller_pk_lower {
                    return Err(ClassroomValidationError::forbidden(
                        ErrorCode::RelayChannelAclDenied,
                        ErrorCode::RelayChannelAclDenied.as_str(),
                        "non-Steward Educator may only reference own pubkey in unlocked_lesson",
                    ));
                }
            }
            "module" => {
                if kind == KIND_CLASSROOM_SYLLABUS {
                    module_count += 1;
                    if module_count > CLASSROOM_MAX_MODULES_PER_COURSE || tag.len() != 4 {
                        return Err(ClassroomValidationError::bad_request(
                            ErrorCode::RelayChannelAclDenied,
                            "ADMIN_CLASSROOM_INVALID_MODULE",
                            "kind:30004 module tag must have exact length 4 and count <= 32",
                        ));
                    }
                    let mod_id = tag[1].as_str();
                    let mod_title = tag[2].trim();
                    if !is_valid_classroom_module_id(mod_id)
                        || !seen_module_ids.insert(mod_id)
                        || mod_title.is_empty()
                        || mod_title.chars().count() > 80
                        || parse_classroom_base10_u16_strict(&tag[3], 0, 9_999).is_none()
                    {
                        return Err(ClassroomValidationError::bad_request(
                            ErrorCode::RelayChannelAclDenied,
                            "ADMIN_CLASSROOM_INVALID_MODULE",
                            "kind:30004 module id, title (1..=80), or order (0..=9999) invalid",
                        ));
                    }
                } else {
                    module_count += 1;
                    if module_count > 1
                        || tag.len() != 2
                        || !is_valid_classroom_module_id(&tag[1])
                    {
                        return Err(ClassroomValidationError::bad_request(
                            ErrorCode::RelayChannelAclDenied,
                            "ADMIN_CLASSROOM_INVALID_MODULE",
                            "kind:30023 module tag must occur at most once with exact length 2 and valid id",
                        ));
                    }
                }
            }
            "unlock_at_unix" => {
                if kind != KIND_CLASSROOM_LESSON
                    || tag.len() != 2
                    || seen_unlock_at
                    || parse_classroom_unix_timestamp_strict(&tag[1]).is_none()
                {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_CLASSROOM_INVALID_SCHEDULE",
                        "invalid unlock_at_unix tag",
                    ));
                }
                seen_unlock_at = true;
            }
            "unlock_after_days" => {
                if kind != KIND_CLASSROOM_LESSON
                    || tag.len() != 2
                    || seen_unlock_after_days
                    || parse_classroom_base10_u16_strict(&tag[1], 0, CLASSROOM_MAX_UNLOCK_AFTER_DAYS)
                        .is_none()
                {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_CLASSROOM_INVALID_SCHEDULE",
                        "invalid unlock_after_days tag (must be 0..=3650)",
                    ));
                }
                seen_unlock_after_days = true;
            }
            "drip_anchor" => {
                if kind != KIND_CLASSROOM_LESSON
                    || tag.len() != 2
                    || seen_drip_anchor
                    || ClassroomDripAnchor::from_tag_str(&tag[1]).is_none()
                {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_CLASSROOM_INVALID_PACING",
                        "invalid drip_anchor tag",
                    ));
                }
                seen_drip_anchor = true;
            }
            "prerequisite" => {
                if kind != KIND_CLASSROOM_LESSON
                    || tag.len() != 2
                    || prerequisite_coord.is_some()
                    || parse_classroom_lesson_coord(&tag[1]).is_none()
                {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_INVALID_PAYLOAD",
                        "invalid prerequisite tag (expected 30023:<64-lower-hex>:<d_slug>)",
                    ));
                }
                prerequisite_coord = Some(&tag[1]);
            }
            "has_assignment" => {
                if kind != KIND_CLASSROOM_LESSON
                    || tag.len() != 2
                    || seen_has_assignment
                    || !matches!(tag[1].as_str(), "true" | "false")
                {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_INVALID_PAYLOAD",
                        "invalid has_assignment tag",
                    ));
                }
                seen_has_assignment = true;
            }
            "audio_url" => {
                if kind != KIND_CLASSROOM_LESSON
                    || tag.len() != 2
                    || seen_audio_url
                    || canonicalize_pinned_classroom_blossom_url(&tag[1], active_blossom_host)
                        .is_none()
                {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::BlossomOriginInsecure,
                        ErrorCode::BlossomOriginInsecure.as_str(),
                        "audio_url must be pinned community Blossom https://<host>/blossom/<64hex>",
                    ));
                }
                seen_audio_url = true;
            }
            "audio_duration" => {
                if kind != KIND_CLASSROOM_LESSON
                    || tag.len() != 2
                    || seen_audio_duration
                    || parse_classroom_base10_u32_strict(&tag[1], 1, CLASSROOM_MAX_AUDIO_DURATION_SECS)
                        .is_none()
                {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_INVALID_PAYLOAD",
                        "audio_duration must be a base-10 integer in 1..=14400 seconds",
                    ));
                }
                seen_audio_duration = true;
            }
            "video_url" => {
                if kind != KIND_CLASSROOM_LESSON
                    || tag.len() != 2
                    || seen_video_url
                    || extract_youtube_video_id(&tag[1]).is_none()
                {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_CLASSROOM_INVALID_VIDEO_URL",
                        "video_url must pass strict YouTube URL allowlist",
                    ));
                }
                seen_video_url = true;
            }
            "quiz_json" => {
                quiz_count += 1;
                if kind != KIND_CLASSROOM_LESSON || quiz_count > 1 || tag.len() != 2 {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::ClassroomQuizSchemaInvalid,
                        ErrorCode::ClassroomQuizSchemaInvalid.as_str(),
                        "quiz_json must occur at most once on kind:30023 with exact length 2",
                    ));
                }
                if let Err(err) = validate_quiz_json_v1(&tag[1], trace_id) {
                    return Err(ClassroomValidationError::bad_request(
                        err.code,
                        err.code.as_str(),
                        "quiz_json failed strict QuizSchemaV1 validation",
                    ));
                }
            }
            "role" => {
                if tag.len() != 2 || !is_allowed_classroom_course_role(&tag[1]) {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_CLASSROOM_INVALID_ROLES",
                        "invalid Classroom role tag",
                    ));
                }
                role_count += 1;
            }
            "a" => {
                if tag.len() != 2 {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_INVALID_PAYLOAD",
                        "a-tag must have exact element count 2",
                    ));
                }
                if kind == KIND_CLASSROOM_SYLLABUS {
                    let Some((target_pk, _)) = parse_classroom_lesson_coord(&tag[1]) else {
                        return Err(ClassroomValidationError::bad_request(
                            ErrorCode::RelayChannelAclDenied,
                            "ADMIN_INVALID_PAYLOAD",
                            "kind:30004 a-tag must match 30023:<64-lower-hex>:<d_slug>",
                        ));
                    };
                    if !caller_is_steward && target_pk != caller_pk_lower {
                        return Err(ClassroomValidationError::forbidden(
                            ErrorCode::RelayChannelAclDenied,
                            ErrorCode::RelayChannelAclDenied.as_str(),
                            "non-Steward Educator may only reference own pubkey in kind:30004 a-tag",
                        ));
                    }
                } else if parse_classroom_target_coord(&tag[1]).is_none() {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_INVALID_PAYLOAD",
                        "kind:30023 a-tag must match <30004|30023>:<64-lower-hex>:<d_slug>",
                    ));
                }
            }
            "k" => {
                if tag.len() != 2 {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_INVALID_PAYLOAD",
                        "k-tag must have exact element count 2",
                    ));
                }
            }
            "image" => {
                image_count += 1;
                if kind != KIND_CLASSROOM_SYLLABUS
                    || image_count > 1
                    || tag.len() != 2
                    || canonicalize_pinned_classroom_blossom_url(&tag[1], active_blossom_host)
                        .is_none()
                {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::BlossomOriginInsecure,
                        ErrorCode::BlossomOriginInsecure.as_str(),
                        "course cover image URL must be pinned community Blossom URL on kind:30004",
                    ));
                }
            }
            _ => {}
        }
    }

    if !has_nip70 {
        return Err(ClassroomValidationError::bad_request(
            ErrorCode::RelayScopeLeakBlocked,
            ErrorCode::RelayScopeLeakBlocked.as_str(),
            "mandatory NIP-70 protected tag [\"-\"] missing",
        ));
    }

    let Some(d_slug) = found_d_slug else {
        return Err(ClassroomValidationError::bad_request(
            ErrorCode::ClassroomCurriculumMissingLesson,
            "ADMIN_CLASSROOM_INVALID_SLUG",
            "mandatory canonical d-slug tag missing",
        ));
    };

    // Enforce publish_at_unix required IFF status == scheduled, strictly forbidden otherwise.
    let effective_status = status_opt.unwrap_or(ClassroomPublishStatus::Published);
    if effective_status == ClassroomPublishStatus::Scheduled {
        if publish_at_opt.is_none() {
            return Err(ClassroomValidationError::bad_request(
                ErrorCode::RelayChannelAclDenied,
                "ADMIN_CLASSROOM_INVALID_SCHEDULE",
                "publish_at_unix is required when status is scheduled",
            ));
        }
    } else if publish_at_opt.is_some() {
        return Err(ClassroomValidationError::bad_request(
            ErrorCode::RelayChannelAclDenied,
            "ADMIN_CLASSROOM_INVALID_SCHEDULE",
            "publish_at_unix is strictly forbidden unless status is scheduled",
        ));
    }

    // Reject self-referencing prerequisite (`30023:<caller_pubkey>:<own_d_slug>`).
    if let Some(prereq) = prerequisite_coord {
        let own_coord = format!("30023:{caller_pk_lower}:{d_slug}");
        if prereq == own_coord {
            return Err(ClassroomValidationError::bad_request(
                ErrorCode::RelayChannelAclDenied,
                "ADMIN_INVALID_PAYLOAD",
                "lesson prerequisite MUST NOT reference itself",
            ));
        }
    }

    // Content hygiene: zero control/BiDi, zero raw HTML/script, zero GPS, and linear pinned Markdown images.
    if has_forbidden_control_or_bidi(content, true) {
        return Err(ClassroomValidationError::bad_request(
            ErrorCode::RelayChannelAclDenied,
            "ADMIN_INVALID_PAYLOAD",
            "forbidden control or BiDi character in Classroom event content",
        ));
    }
    if reject_raw_html_or_script(content, trace_id).is_err() {
        return Err(ClassroomValidationError::bad_request(
            ErrorCode::ClassroomRawHtmlRejected,
            ErrorCode::ClassroomRawHtmlRejected.as_str(),
            "raw HTML/SVG/JS rejected in Classroom content",
        ));
    }
    if contains_gps_pattern(&content.to_ascii_lowercase()) {
        return Err(ClassroomValidationError::bad_request(
            ErrorCode::ZeroGpsViolation,
            ErrorCode::ZeroGpsViolation.as_str(),
            "Zero-GPS violation in Classroom content",
        ));
    }
    if validate_markdown_pinned_images_linear(content, active_blossom_host, trace_id).is_err() {
        return Err(ClassroomValidationError::bad_request(
            ErrorCode::BlossomOriginInsecure,
            ErrorCode::BlossomOriginInsecure.as_str(),
            "unpinned or reference-style Markdown image rejected fail-closed",
        ));
    }

    // kind:30004 MUST carry >= 1 allowlisted `["role", "<role>"]` tag.
    if kind == KIND_CLASSROOM_SYLLABUS && role_count == 0 {
        return Err(ClassroomValidationError::bad_request(
            ErrorCode::RelayChannelAclDenied,
            "ADMIN_CLASSROOM_INVALID_ROLES",
            "kind:30004 course syllabus requires at least one allowlisted role tag",
        ));
    }

    Ok(d_slug.to_string())
}

/// Validated coordinate extracted from a Classroom `kind:5` permanent delete request (`ADR-0006` §17.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedClassroomDeleteTarget {
    pub kind: u16,
    pub pubkey: String,
    pub d_slug: String,
    pub coord: String,
}

/// Validated deletion plan produced by [`validate_classroom_delete_kind5_tags_and_content`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedClassroomDeletePlan {
    pub targets: Vec<ValidatedClassroomDeleteTarget>,
    pub primary_d_slug: String,
}

/// Centralized Fail-Closed Classroom Permanent Delete (`NIP-09` `kind:5`) Validator (`ADR-0006` §17.2, `SEC-FB-03`, `SEC-FB-04`).
/// Enforces strict 3-key tag allowlist (`["-"]`, `["a", "30004|30023:<64hex>:<d_slug>"]` `1..=64` deduped,
/// matching `["k", "30004"|"30023"]` `1..=2`), exact element counts (`1`/`2`/`2`), `tags.len() <= 67`,
/// non-Steward `Educator` `target_pk == caller_pubkey` (`403 ADMIN_CLASSROOM_DELETE_FORBIDDEN`), and
/// plain-text `content <= 256` chars with zero HTML/control/BiDi/GPS.
pub fn validate_classroom_delete_kind5_tags_and_content(
    tags: &[Vec<String>],
    content: &str,
    caller_pubkey: &str,
    caller_is_steward: bool,
    trace_id: &str,
) -> Result<ValidatedClassroomDeletePlan, ClassroomValidationError> {
    if tags.len() > CLASSROOM_DELETE_MAX_TAGS {
        return Err(ClassroomValidationError::bad_request(
            ErrorCode::RelayChannelAclDenied,
            "ADMIN_INVALID_PAYLOAD",
            "kind:5 delete exceeds 67-tag ceiling",
        ));
    }
    if content.chars().count() > CLASSROOM_DELETE_MAX_CONTENT_CHARS
        || has_forbidden_control_or_bidi(content, true)
    {
        return Err(ClassroomValidationError::bad_request(
            ErrorCode::RelayChannelAclDenied,
            "ADMIN_INVALID_PAYLOAD",
            "kind:5 delete reason exceeds 256 chars or contains forbidden control/BiDi",
        ));
    }
    if reject_raw_html_or_script(content, trace_id).is_err() {
        return Err(ClassroomValidationError::bad_request(
            ErrorCode::ClassroomRawHtmlRejected,
            ErrorCode::ClassroomRawHtmlRejected.as_str(),
            "raw HTML/SVG/JS rejected in kind:5 delete content",
        ));
    }
    if contains_gps_pattern(&content.to_ascii_lowercase()) {
        return Err(ClassroomValidationError::bad_request(
            ErrorCode::ZeroGpsViolation,
            ErrorCode::ZeroGpsViolation.as_str(),
            "Zero-GPS violation in kind:5 delete content",
        ));
    }

    let caller_pk_lower = caller_pubkey.to_ascii_lowercase();
    let mut dash_count: usize = 0;
    let mut targets: Vec<ValidatedClassroomDeleteTarget> = Vec::new();
    let mut seen_coords: HashSet<String> = HashSet::new();
    let mut referenced_kinds: BTreeSet<u16> = BTreeSet::new();
    let mut k_kinds: BTreeSet<u16> = BTreeSet::new();

    for tag in tags {
        let Some(key) = tag.first().map(String::as_str) else {
            return Err(ClassroomValidationError::bad_request(
                ErrorCode::RelayChannelAclDenied,
                "ADMIN_INVALID_PAYLOAD",
                "empty tag row in kind:5 delete",
            ));
        };
        for elem in tag {
            if has_forbidden_control_or_bidi(elem, false) {
                return Err(ClassroomValidationError::bad_request(
                    ErrorCode::RelayChannelAclDenied,
                    "ADMIN_INVALID_PAYLOAD",
                    "forbidden control or BiDi character in kind:5 tag",
                ));
            }
            if reject_raw_html_or_script(elem, trace_id).is_err() {
                return Err(ClassroomValidationError::bad_request(
                    ErrorCode::ClassroomRawHtmlRejected,
                    ErrorCode::ClassroomRawHtmlRejected.as_str(),
                    "raw HTML/SVG/JS rejected in kind:5 tag",
                ));
            }
            if contains_gps_pattern(&elem.to_ascii_lowercase()) {
                return Err(ClassroomValidationError::bad_request(
                    ErrorCode::ZeroGpsViolation,
                    ErrorCode::ZeroGpsViolation.as_str(),
                    "Zero-GPS violation in kind:5 tag",
                ));
            }
        }

        match key {
            "-" => {
                if tag.len() != 1 || dash_count >= 1 {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_INVALID_PAYLOAD",
                        "kind:5 must carry [\"-\"] exactly once with length 1",
                    ));
                }
                dash_count += 1;
            }
            "a" => {
                if tag.len() != 2 {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_INVALID_PAYLOAD",
                        "kind:5 a-tag must have exact element count 2",
                    ));
                }
                let Some((target_kind, target_pk, d_slug)) = parse_classroom_target_coord(&tag[1])
                else {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_INVALID_PAYLOAD",
                        "kind:5 a-tag must match <30004|30023>:<64-lower-hex>:<d_slug>",
                    ));
                };
                if !caller_is_steward && target_pk != caller_pk_lower {
                    return Err(ClassroomValidationError::forbidden(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_CLASSROOM_DELETE_FORBIDDEN",
                        "non-Steward Educator may only permanently delete own coordinates",
                    ));
                }
                let coord = format!("{target_kind}:{target_pk}:{d_slug}");
                if seen_coords.insert(coord.clone()) {
                    if targets.len() >= CLASSROOM_MAX_DELETE_TARGETS {
                        return Err(ClassroomValidationError::bad_request(
                            ErrorCode::RelayChannelAclDenied,
                            "ADMIN_INVALID_PAYLOAD",
                            "kind:5 delete exceeds CLASSROOM_MAX_DELETE_TARGETS (64)",
                        ));
                    }
                    referenced_kinds.insert(target_kind);
                    targets.push(ValidatedClassroomDeleteTarget {
                        kind: target_kind,
                        pubkey: target_pk.to_string(),
                        d_slug: d_slug.to_string(),
                        coord,
                    });
                }
            }
            "k" => {
                if tag.len() != 2 {
                    return Err(ClassroomValidationError::bad_request(
                        ErrorCode::RelayChannelAclDenied,
                        "ADMIN_INVALID_PAYLOAD",
                        "kind:5 k-tag must have exact element count 2",
                    ));
                }
                let parsed_k = match tag[1].as_str() {
                    "30004" => KIND_CLASSROOM_SYLLABUS,
                    "30023" => KIND_CLASSROOM_LESSON,
                    _ => {
                        return Err(ClassroomValidationError::bad_request(
                            ErrorCode::RelayChannelAclDenied,
                            "ADMIN_INVALID_PAYLOAD",
                            "kind:5 k-tag must be 30004 or 30023",
                        ));
                    }
                };
                k_kinds.insert(parsed_k);
            }
            _ => {
                return Err(ClassroomValidationError::bad_request(
                    ErrorCode::RelayChannelAclDenied,
                    "ADMIN_INVALID_PAYLOAD",
                    "strict 3-key tag allowlist (-, a, k) violated on kind:5 delete",
                ));
            }
        }
    }

    if dash_count != 1 {
        return Err(ClassroomValidationError::bad_request(
            ErrorCode::RelayScopeLeakBlocked,
            ErrorCode::RelayScopeLeakBlocked.as_str(),
            "mandatory NIP-70 [\"-\"] tag missing on kind:5 delete",
        ));
    }
    if targets.is_empty() || k_kinds.is_empty() || k_kinds != referenced_kinds {
        return Err(ClassroomValidationError::bad_request(
            ErrorCode::RelayChannelAclDenied,
            "ADMIN_INVALID_PAYLOAD",
            "kind:5 delete requires 1..=64 a-tags with exact matching k-tags",
        ));
    }

    let primary_d_slug = targets[0].d_slug.clone();
    Ok(ValidatedClassroomDeletePlan {
        targets,
        primary_d_slug,
    })
}

/// Fail-closed parser for Classroom `status` & `publish_at_unix` tags (`ADR-0006` §17.2 #1, `SEC-FB-03`):
/// - Missing `status` (and missing `publish_at_unix`) -> `(Published, None)`.
/// - Any duplicate/unrecognized `status`, duplicate/malformed `publish_at_unix`, `Scheduled` without
///   `publish_at_unix`, or non-`Scheduled` with `publish_at_unix` fails closed to `(Draft, None)`!
#[must_use]
pub fn parse_classroom_publish_status_strict(
    tags: &[Vec<String>],
) -> (ClassroomPublishStatus, Option<i64>) {
    let mut status_count = 0usize;
    let mut parsed_status = ClassroomPublishStatus::Published;
    let mut publish_at_count = 0usize;
    let mut parsed_publish_at: Option<i64> = None;

    for tag in tags {
        match tag.first().map(String::as_str) {
            Some("status") => {
                status_count += 1;
                if status_count > 1 || tag.len() != 2 {
                    return (ClassroomPublishStatus::Draft, None);
                }
                let Some(s) = ClassroomPublishStatus::from_tag_str(&tag[1]) else {
                    return (ClassroomPublishStatus::Draft, None);
                };
                parsed_status = s;
            }
            Some("publish_at_unix") => {
                publish_at_count += 1;
                if publish_at_count > 1 || tag.len() != 2 {
                    return (ClassroomPublishStatus::Draft, None);
                }
                let Some(ts) = parse_classroom_unix_timestamp_strict(&tag[1]) else {
                    return (ClassroomPublishStatus::Draft, None);
                };
                parsed_publish_at = Some(ts);
            }
            _ => {}
        }
    }

    if parsed_status == ClassroomPublishStatus::Scheduled {
        if parsed_publish_at.is_none() {
            return (ClassroomPublishStatus::Draft, None);
        }
    } else if parsed_publish_at.is_some() {
        return (ClassroomPublishStatus::Draft, None);
    }

    (parsed_status, parsed_publish_at)
}

/// Pure-core learner visibility check for parsed `(status, publish_at_unix)` at `now_unix` (`ADR-0006` §17.2 #1).
#[must_use]
pub fn is_classroom_status_visible_to_learners_at_parts(
    status: ClassroomPublishStatus,
    publish_at_unix: Option<i64>,
    now_unix: i64,
) -> bool {
    match status {
        ClassroomPublishStatus::Published => true,
        ClassroomPublishStatus::Scheduled => publish_at_unix.is_some_and(|t| now_unix >= t),
        ClassroomPublishStatus::Draft | ClassroomPublishStatus::Archived => false,
    }
}

/// Pure-core learner visibility check for a Classroom `kind:30004` / `kind:30023` event at `now_unix`
/// (`ADR-0006` §17.2 #1, `SEC-FB-03`). Fails closed (`false`) on duplicate/malformed `status` or `publish_at_unix`.
#[must_use]
pub fn is_classroom_status_visible_to_learners_at(
    event: &NostrEventEnvelope,
    now_unix: i64,
) -> bool {
    let (status, publish_at_unix) = parse_classroom_publish_status_strict(&event.tags);
    is_classroom_status_visible_to_learners_at_parts(status, publish_at_unix, now_unix)
}

/// Parses valid ordered `["module", id, title, order_u16]` tags from a `kind:30004` syllabus (`ADR-0006` §17.1).
#[must_use]
pub fn parse_classroom_course_modules(tags: &[Vec<String>]) -> Vec<ClassroomCourseModule> {
    let mut modules = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    for tag in tags {
        if tag.len() != 4 || tag[0] != "module" {
            continue;
        }
        let id = tag[1].as_str();
        let title = tag[2].trim();
        let Some(order) = parse_classroom_base10_u16_strict(&tag[3], 0, 9_999) else {
            continue;
        };
        if !is_valid_classroom_module_id(id)
            || title.is_empty()
            || title.chars().count() > 80
            || has_forbidden_control_or_bidi(title, false)
            || !seen_ids.insert(id.to_string())
        {
            continue;
        }
        modules.push(ClassroomCourseModule {
            id: id.to_string(),
            title: title.to_string(),
            order,
        });
        if modules.len() >= CLASSROOM_MAX_MODULES_PER_COURSE {
            break;
        }
    }
    modules.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.id.cmp(&b.id)));
    modules
}

fn days_remaining_ceil(target_unix: i64, effective_now: i64) -> u32 {
    if target_unix <= effective_now {
        return 0;
    }
    let delta = target_unix.abs_diff(effective_now);
    let days = delta.div_ceil(SECONDS_PER_DAY);
    u32::try_from(days).unwrap_or(u32::MAX)
}

fn evaluate_predecessor_mastery(prev: &LessonUnlockPredecessor) -> Option<LessonUnlockDecision> {
    if !prev.completed {
        return Some(LessonUnlockDecision {
            lock_state: LessonLockState::Locked,
            lock_reason: LessonLockReason::PrerequisiteIncomplete,
            unlock_at_unix: None,
            unlock_in_days: 0,
            prerequisite_lesson_id: Some(prev.lesson_id.clone()),
        });
    }
    if prev.has_quiz && prev.effective_require_quiz_pass && !prev.quiz_passed {
        return Some(LessonUnlockDecision {
            lock_state: LessonLockState::Locked,
            lock_reason: LessonLockReason::QuizPassRequired,
            unlock_at_unix: None,
            unlock_in_days: 0,
            prerequisite_lesson_id: Some(prev.lesson_id.clone()),
        });
    }
    None
}

/// Deterministic Pure-Core Classroom Lesson Lock Evaluator (`ADR-0006` §17.4 #1).
///
/// Exact precedence:
/// 1. Educator / Steward preview (`is_educator_or_steward`, derived strictly from authoritative `active_roles`) -> `Unlocked`
/// 2. Course or Lesson `Draft`/`Archived`/future-`Scheduled` -> `Locked(DraftOrScheduled)`
/// 3. Mastery gates (explicit `prerequisite` and/or `Sequential`/`require_sequential_order` predecessor completion + `require_quiz_pass`) -> `Locked(PrerequisiteIncomplete | QuizPassRequired)`
/// 4. Manual override (`unlocked_lesson` -> `Unlocked(ManualOverride)`), else pacing/drip via `DripClockFloor` (`AwaitingEducatorUnlock`, `ScheduledDate`, `RelativeDripDays`, legacy `cohort_start + week_offset`, or `Unlocked`).
#[must_use]
pub fn evaluate_lesson_unlock_state(
    input: &LessonUnlockInput,
    drip_clock_floor: &DripClockFloor,
    clock_now_unix: i64,
) -> LessonUnlockDecision {
    let effective_now = drip_clock_floor.effective_drip_now_unix(clock_now_unix);

    // 1. Educator / Steward Preview Bypass
    if input.is_educator_or_steward {
        return LessonUnlockDecision {
            lock_state: LessonLockState::Unlocked,
            lock_reason: LessonLockReason::Unlocked,
            unlock_at_unix: None,
            unlock_in_days: 0,
            prerequisite_lesson_id: None,
        };
    }

    // 2. Publication Visibility Gate (Course & Lesson)
    let course_visible = is_classroom_status_visible_to_learners_at_parts(
        input.course_status,
        input.course_publish_at_unix,
        effective_now,
    );
    let lesson_visible = is_classroom_status_visible_to_learners_at_parts(
        input.lesson_status,
        input.lesson_publish_at_unix,
        effective_now,
    );
    if !course_visible || !lesson_visible {
        let course_draft_or_missing = !course_visible
            && (input.course_status != ClassroomPublishStatus::Scheduled
                || input.course_publish_at_unix.is_none());
        let lesson_draft_or_missing = !lesson_visible
            && (input.lesson_status != ClassroomPublishStatus::Scheduled
                || input.lesson_publish_at_unix.is_none());
        let scheduled_unlock_at = if course_draft_or_missing || lesson_draft_or_missing {
            None
        } else {
            let mut target: Option<i64> = None;
            if !course_visible {
                if let Some(t) = input.course_publish_at_unix {
                    target = Some(target.map_or(t, |cur| cur.max(t)));
                }
            }
            if !lesson_visible {
                if let Some(t) = input.lesson_publish_at_unix {
                    target = Some(target.map_or(t, |cur| cur.max(t)));
                }
            }
            target
        };
        let unlock_in_days =
            scheduled_unlock_at.map_or(0, |t| days_remaining_ceil(t, effective_now));
        return LessonUnlockDecision {
            lock_state: LessonLockState::Locked,
            lock_reason: LessonLockReason::DraftOrScheduled,
            unlock_at_unix: scheduled_unlock_at,
            unlock_in_days,
            prerequisite_lesson_id: None,
        };
    }

    // 3. Mastery Gates (Explicit `prerequisite` & Sequential Order / Quiz Pass)
    if let Some(ref prereq) = input.explicit_prerequisite {
        if let Some(decision) = evaluate_predecessor_mastery(prereq) {
            return decision;
        }
    }
    let require_seq = input.course_pacing_mode == ClassroomPacingMode::Sequential
        || input.course_require_sequential_order;
    if require_seq {
        if let Some(ref prev) = input.sequential_previous_lesson {
            let already_checked = input
                .explicit_prerequisite
                .as_ref()
                .is_some_and(|p| p.lesson_id == prev.lesson_id);
            if !already_checked {
                if let Some(decision) = evaluate_predecessor_mastery(prev) {
                    return decision;
                }
            }
        }
    }

    // 4. Manual Override (`unlocked_lesson`) & Pacing / Drip Gates
    if !input.lesson_coord.is_empty()
        && input
            .course_unlocked_lesson_coords
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&input.lesson_coord))
    {
        return LessonUnlockDecision {
            lock_state: LessonLockState::Unlocked,
            lock_reason: LessonLockReason::ManualOverride,
            unlock_at_unix: None,
            unlock_in_days: 0,
            prerequisite_lesson_id: None,
        };
    }

    if input.course_pacing_mode == ClassroomPacingMode::Manual {
        return LessonUnlockDecision {
            lock_state: LessonLockState::Locked,
            lock_reason: LessonLockReason::AwaitingEducatorUnlock,
            unlock_at_unix: None,
            unlock_in_days: 0,
            prerequisite_lesson_id: None,
        };
    }

    if let Some(unlock_at) = input.lesson_unlock_at_unix {
        if effective_now < unlock_at {
            return LessonUnlockDecision {
                lock_state: LessonLockState::Locked,
                lock_reason: LessonLockReason::ScheduledDate,
                unlock_at_unix: Some(unlock_at),
                unlock_in_days: days_remaining_ceil(unlock_at, effective_now),
                prerequisite_lesson_id: None,
            };
        }
    }

    let relative_days = input.lesson_unlock_after_days.unwrap_or(0);
    if relative_days > 0 {
        let offset_secs = i64::from(relative_days).saturating_mul(SECONDS_PER_DAY as i64);
        match input.lesson_drip_anchor {
            ClassroomDripAnchor::Enrollment => {
                let Some(enrolled_at) = input.enrolled_at_unix else {
                    return LessonUnlockDecision {
                        lock_state: LessonLockState::Locked,
                        lock_reason: LessonLockReason::RelativeDripDays,
                        unlock_at_unix: None,
                        unlock_in_days: u32::from(relative_days),
                        prerequisite_lesson_id: None,
                    };
                };
                let target_unix = enrolled_at.saturating_add(offset_secs);
                if effective_now < target_unix {
                    return LessonUnlockDecision {
                        lock_state: LessonLockState::Locked,
                        lock_reason: LessonLockReason::RelativeDripDays,
                        unlock_at_unix: Some(target_unix),
                        unlock_in_days: days_remaining_ceil(target_unix, effective_now),
                        prerequisite_lesson_id: None,
                    };
                }
            }
            ClassroomDripAnchor::PreviousLesson => {
                let predecessor = input
                    .explicit_prerequisite
                    .as_ref()
                    .or(input.sequential_previous_lesson.as_ref());
                if let Some(prev) = predecessor {
                    if !prev.completed {
                        return LessonUnlockDecision {
                            lock_state: LessonLockState::Locked,
                            lock_reason: LessonLockReason::PrerequisiteIncomplete,
                            unlock_at_unix: None,
                            unlock_in_days: 0,
                            prerequisite_lesson_id: Some(prev.lesson_id.clone()),
                        };
                    }
                    // M-02: Upgraded pre-Fase-B vaults may store `completed == true` without
                    // `completed_at_unix`; fall back cleanly to `enrolled_at_unix.unwrap_or(0)`
                    // instead of permanently deadlocking the learner.
                    let prev_done_at = prev
                        .completed_at_unix
                        .unwrap_or_else(|| input.enrolled_at_unix.unwrap_or(0));
                    let target_unix = prev_done_at.saturating_add(offset_secs);
                    if effective_now < target_unix {
                        return LessonUnlockDecision {
                            lock_state: LessonLockState::Locked,
                            lock_reason: LessonLockReason::RelativeDripDays,
                            unlock_at_unix: Some(target_unix),
                            unlock_in_days: days_remaining_ceil(target_unix, effective_now),
                            prerequisite_lesson_id: Some(prev.lesson_id.clone()),
                        };
                    }
                }
            }
            ClassroomDripAnchor::CohortStart => {
                let cohort_start = input
                    .course_cohort_start_unix
                    .or(input.legacy_cohort_start_unix);
                let Some(cs) = cohort_start else {
                    return LessonUnlockDecision {
                        lock_state: LessonLockState::Locked,
                        lock_reason: LessonLockReason::ScheduledDate,
                        unlock_at_unix: None,
                        unlock_in_days: u32::from(relative_days),
                        prerequisite_lesson_id: None,
                    };
                };
                let target_unix = cs.saturating_add(offset_secs);
                if effective_now < target_unix {
                    return LessonUnlockDecision {
                        lock_state: LessonLockState::Locked,
                        lock_reason: LessonLockReason::RelativeDripDays,
                        unlock_at_unix: Some(target_unix),
                        unlock_in_days: days_remaining_ceil(target_unix, effective_now),
                        prerequisite_lesson_id: None,
                    };
                }
            }
        }
    }

    // Legacy `cohort_start` + `week_offset` fallback via `DripClockFloor`
    if input.lesson_unlock_at_unix.is_none() {
        if let (Some(cs), Some(week_offset)) = (
            input
                .legacy_cohort_start_unix
                .or(input.course_cohort_start_unix),
            input.legacy_cohort_week_offset,
        ) {
            let offset_secs =
                i64::try_from(week_offset.saturating_mul(SECONDS_PER_WEEK)).unwrap_or(i64::MAX);
            let target_unix = cs.saturating_add(offset_secs);
            if effective_now < target_unix {
                return LessonUnlockDecision {
                    lock_state: LessonLockState::Locked,
                    lock_reason: LessonLockReason::ScheduledDate,
                    unlock_at_unix: Some(target_unix),
                    unlock_in_days: days_remaining_ceil(target_unix, effective_now),
                    prerequisite_lesson_id: None,
                };
            }
        }
    }

    LessonUnlockDecision {
        lock_state: LessonLockState::Unlocked,
        lock_reason: LessonLockReason::Unlocked,
        unlock_at_unix: None,
        unlock_in_days: 0,
        prerequisite_lesson_id: None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn mk_syllabus(tags: Vec<Vec<&str>>) -> NostrEventEnvelope {
        NostrEventEnvelope {
            id: "a".repeat(64),
            pubkey: "b".repeat(64),
            created_at: 1_700_000_000,
            kind: KIND_CLASSROOM_SYLLABUS,
            tags: tags
                .into_iter()
                .map(|row| row.into_iter().map(ToString::to_string).collect())
                .collect(),
            content: "Course syllabus".to_string(),
            sig: "c".repeat(128),
        }
    }

    #[test]
    fn reject_raw_html_blocks_media_and_script_schemes() {
        for bad in [
            "<video src=x>",
            "<AUDIO src=x>",
            "<style>body{display:none}</style>",
            "<form action=https://evil.example>",
            "<meta http-equiv=refresh content=0>",
            "<link rel=stylesheet href=x>",
            "<base href=https://evil.example/>",
            "<math><mtext></mtext></math>",
            "<a href=https://evil.example>click</a>",
            "vbscript:msgbox(1)",
            "data:text/html,<script>alert(1)</script>",
            "DATA:  text/plain,hello",
            "data:image/svg+xml,<svg/>",
            "data:application/javascript,alert(1)",
            "data:audio/mp3,AAAA",
            "data:video/mp4,AAAA",
            "data:,inline",
            "data:;base64,SGVsbG8=",
            "data:base64,SGVsbG8=",
            "onclick=alert(1)",
            "onmouseover = steal()",
            "onfocus=x",
            "<iframe src=\"https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ\"></iframe>",
            "<script>alert(1)</script>",
        ] {
            assert_eq!(
                reject_raw_html_or_script(bad, "t-html").unwrap_err().code,
                ErrorCode::ClassroomRawHtmlRejected,
                "Expected rejection for {bad}"
            );
        }
        assert!(reject_raw_html_or_script(
            "# Lesson 1\nWatch: https://youtu.be/dQw4w9WgXcQ\nData: 2026 summary\naction=save&option=1",
            "t-clean"
        )
        .is_ok());
    }

    #[test]
    fn youtube_video_id_extraction_accepts_strict_allowlist_and_blocks_bypasses() {
        let valid_cases = [
            "https://youtu.be/dQw4w9WgXcQ",
            "https://youtu.be:443/dQw4w9WgXcQ",
            "https://youtu.be/dQw4w9WgXcQ/",
            "https://youtu.be/dQw4w9WgXcQ?si=abc_123&t=42",
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
            "https://www.youtube.com:443/watch?t=15&v=dQw4w9WgXcQ&list=PL_123",
            "https://m.youtube.com/watch?v=dQw4w9WgXcQ",
            "https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ",
            "https://www.youtube-nocookie.com:443/embed/dQw4w9WgXcQ?rel=0&modestbranding=1",
            "https://youtu.be/A1_b-C2dE3f",
        ];
        for url in valid_cases {
            let extracted = extract_youtube_video_id(url);
            assert!(extracted.is_some(), "Expected valid extraction for {url}");
            let id = extracted.unwrap();
            assert!(is_valid_youtube_video_id(&id));
            assert_eq!(
                canonical_youtube_nocookie_embed_url(&id).as_deref(),
                Some(
                    format!("https://www.youtube-nocookie.com/embed/{id}?rel=0&modestbranding=1")
                        .as_str()
                )
            );
        }
        assert_eq!(
            extract_youtube_video_id("https://youtu.be/dQw4w9WgXcQ").as_deref(),
            Some("dQw4w9WgXcQ")
        );

        let overlong_url = format!("https://youtu.be/dQw4w9WgXcQ?si={}", "a".repeat(500));
        let malicious_cases = [
            "http://youtu.be/dQw4w9WgXcQ",
            "http://www.youtube.com/watch?v=dQw4w9WgXcQ",
            "https://youtube.com/watch?v=dQw4w9WgXcQ",
            "javascript:alert(1)//youtu.be/dQw4w9WgXcQ",
            "data:text/html,https://youtu.be/dQw4w9WgXcQ",
            "https://evil-youtube.com/watch?v=dQw4w9WgXcQ",
            "https://youtube.com.evil.com/watch?v=dQw4w9WgXcQ",
            "https://youtu.be.evil.com/dQw4w9WgXcQ",
            "https://user@youtu.be/dQw4w9WgXcQ",
            "https://youtu.be/dQw4w9WgXcQ/extra",
            "https://youtu.be/../dQw4w9WgXcQ",
            "https://www.youtube-nocookie.com/embed/../dQw4w9WgXcQ",
            "https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ/extra",
            "https://www.youtube.com/embed/dQw4w9WgXcQ",
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ&v=12345678901",
            "https://youtu.be/short123",
            "https://youtu.be/toolong123456",
            "https://youtu.be/dQw4w9WgXc<",
            "https://youtu.be/dQw4w9WgXc\"",
            "https://youtu.be/dQw4w9WgXc'",
            " https://youtu.be/dQw4w9WgXcQ",
            "https://youtu.be/dQw4w9WgXcQ ",
            "https://youtu.be/dQw4w9WgXcQ?q=<script>",
            "https://youtu.be/dQw4w9WgXcQ?si=%3Cscript%3E",
            "https://youtu.be/dQw4w9WgXcQ#frag",
            "https://youtu.be:8443/dQw4w9WgXcQ",
            "https://youtu.be:80/dQw4w9WgXcQ",
            overlong_url.as_str(),
        ];
        for bad in malicious_cases {
            assert_eq!(
                extract_youtube_video_id(bad),
                None,
                "Expected rejection for {bad}"
            );
        }
        assert_eq!(canonical_youtube_nocookie_embed_url("short"), None);
        assert_eq!(canonical_youtube_nocookie_embed_url("bad<script>"), None);
    }

    #[test]
    fn course_role_gating_is_fail_closed_and_supports_opt_in_tourist_tour() {
        let tour_syllabus = mk_syllabus(vec![
            vec!["d", "community-tour"],
            vec!["role", "tourist"],
            vec!["role", "neighbor"],
            vec!["role", "tourist"],
            vec!["role", "unknown_role"],
            vec!["role", ""],
        ]);
        let tour_roles = parse_course_allowed_roles(&tour_syllabus);
        assert_eq!(
            tour_roles,
            vec![CommunityRole::Tourist, CommunityRole::Neighbor]
        );
        assert!(can_learner_access_course(
            &tour_roles,
            &[CommunityRole::Tourist]
        ));
        assert!(can_learner_access_course(
            &tour_roles,
            &[CommunityRole::Neighbor]
        ));
        assert!(!can_learner_access_course(
            &tour_roles,
            &[CommunityRole::ProgramMember]
        ));

        let cohort_syllabus = mk_syllabus(vec![
            vec!["d", "mothers-cohort"],
            vec!["role", "program_member"],
            vec!["role", "verified_merchant"],
        ]);
        let cohort_roles = parse_course_allowed_roles(&cohort_syllabus);
        assert!(!can_learner_access_course(
            &cohort_roles,
            &[CommunityRole::Tourist]
        ));
        assert!(!can_learner_access_course(
            &cohort_roles,
            &[CommunityRole::Neighbor]
        ));
        assert!(can_learner_access_course(
            &cohort_roles,
            &[CommunityRole::ProgramMember]
        ));
        assert!(can_learner_access_course(
            &cohort_roles,
            &[CommunityRole::VerifiedMerchant]
        ));

        // Fail-closed on empty allowed_roles or empty caller_roles
        assert!(!can_learner_access_course(&[], &[CommunityRole::Owner]));
        assert!(!can_learner_access_course(&tour_roles, &[]));
    }

    #[test]
    fn compute_course_reward_status_covers_all_transitions() {
        assert_eq!(
            compute_course_reward_status(0, 10, 0, true, false),
            ClassroomRewardStatus::None
        );
        assert_eq!(
            compute_course_reward_status(1000, 0, 0, true, false),
            ClassroomRewardStatus::None
        );
        assert_eq!(
            compute_course_reward_status(1000, 10, 10, true, true),
            ClassroomRewardStatus::Paid
        );
        assert_eq!(
            compute_course_reward_status(1000, 10, 10, true, false),
            ClassroomRewardStatus::SpotsFilled
        );
        assert_eq!(
            compute_course_reward_status(1000, 10, 12, false, false),
            ClassroomRewardStatus::SpotsFilled
        );
        assert_eq!(
            compute_course_reward_status(1000, 10, 3, true, false),
            ClassroomRewardStatus::PendingEducatorApproval
        );
        assert_eq!(
            compute_course_reward_status(1000, 10, 3, false, false),
            ClassroomRewardStatus::None
        );
    }

    #[test]
    fn cr_fa_07_evaluate_quiz_v1_enforces_canonical_max_20_questions() {
        use core_types::{QuizChoice, QuizQuestion};

        let build_quiz = |count: usize| -> QuizSchemaV1 {
            QuizSchemaV1 {
                schema_version: "1".to_string(),
                quiz_id: "q-cap-test".to_string(),
                pass_threshold_pct: 80,
                questions: (1..=count)
                    .map(|i| QuizQuestion {
                        id: format!("q{i}"),
                        prompt_plain_text: format!("Question {i}?"),
                        choices: vec![
                            QuizChoice {
                                id: "a".to_string(),
                                text_plain_text: "Yes".to_string(),
                            },
                            QuizChoice {
                                id: "b".to_string(),
                                text_plain_text: "No".to_string(),
                            },
                        ],
                        correct_choice_id: "a".to_string(),
                        explanation_plain_text: None,
                    })
                    .collect(),
            }
        };

        let answers: BTreeMap<String, String> = (1..=CLASSROOM_QUIZ_MAX_QUESTIONS)
            .map(|i| (format!("q{i}"), "a".to_string()))
            .collect();
        let ok_res = evaluate_quiz_v1(&build_quiz(CLASSROOM_QUIZ_MAX_QUESTIONS), &answers, "t-20")
            .unwrap();
        assert!(ok_res.passed);
        assert_eq!(ok_res.score_pct, 100);

        let err = evaluate_quiz_v1(
            &build_quiz(CLASSROOM_QUIZ_MAX_QUESTIONS + 1),
            &answers,
            "t-21",
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::ClassroomQuizSchemaInvalid);
    }

    #[test]
    fn fb1_quiz_2_to_6_choices_bounds_enforced_uniformly() {
        use core_types::{QuizChoice, QuizQuestion};

        let make_quiz = |choice_count: usize| -> QuizSchemaV1 {
            QuizSchemaV1 {
                schema_version: "1".to_string(),
                quiz_id: "q-choices".to_string(),
                pass_threshold_pct: 50,
                questions: vec![QuizQuestion {
                    id: "q1".to_string(),
                    prompt_plain_text: "Pick one?".to_string(),
                    choices: (1..=choice_count)
                        .map(|i| QuizChoice {
                            id: format!("c{i}"),
                            text_plain_text: format!("Option {i}"),
                        })
                        .collect(),
                    correct_choice_id: "c1".to_string(),
                    explanation_plain_text: None,
                }],
            }
        };

        let mut ans = BTreeMap::new();
        ans.insert("q1".to_string(), "c1".to_string());

        // 1 choice -> rejected
        assert_eq!(
            evaluate_quiz_v1(&make_quiz(1), &ans, "t-c1").unwrap_err().code,
            ErrorCode::ClassroomQuizSchemaInvalid
        );
        assert_eq!(
            validate_quiz_json_v1(&serde_json::to_string(&make_quiz(1)).unwrap(), "t-c1j")
                .unwrap_err()
                .code,
            ErrorCode::ClassroomQuizSchemaInvalid
        );

        // 2..=6 choices -> accepted
        for count in CLASSROOM_QUIZ_MIN_CHOICES..=CLASSROOM_QUIZ_MAX_CHOICES {
            assert!(evaluate_quiz_v1(&make_quiz(count), &ans, "t-ok").unwrap().passed);
            assert!(validate_quiz_json_v1(
                &serde_json::to_string(&make_quiz(count)).unwrap(),
                "t-ok-j"
            )
            .is_ok());
        }

        // 7 choices -> rejected
        assert_eq!(
            evaluate_quiz_v1(&make_quiz(7), &ans, "t-c7").unwrap_err().code,
            ErrorCode::ClassroomQuizSchemaInvalid
        );
        assert_eq!(
            validate_quiz_json_v1(&serde_json::to_string(&make_quiz(7)).unwrap(), "t-c7j")
                .unwrap_err()
                .code,
            ErrorCode::ClassroomQuizSchemaInvalid
        );
    }

    #[test]
    fn fb1_markdown_pinned_images_linear_handles_nesting_angles_titles_and_rejects_bypasses() {
        let host = "media.kijiji.example";
        let hash = "a".repeat(64);
        let pinned = format!("https://{host}/blossom/{hash}");

        // Valid pinned inline images: plain, nested brackets, angle-bracketed, titles, escaped literal
        let valid_md = format!(
            "# Lesson\n\
             ![Simple]({pinned})\n\
             ![Diagram [step 1]]({pinned} \"Bitcoin Step\")\n\
             ![Angle](<{pinned}> 'Caption')\n\
             ![Paren]({pinned} (Note))\n\
             \\![escaped not image](https://evil.example/tracker.png)\n\
             [pinned-ref]: {pinned}\n"
        );
        assert!(validate_markdown_pinned_images_linear(&valid_md, host, "t-md-ok").is_ok());

        // Malicious / bypass patterns MUST fail closed with BlossomOriginInsecure
        let evil_cases = [
            format!("![tracker](https://evil.example/blossom/{hash})"),
            format!("![http](http://{host}/blossom/{hash})"),
            format!("![port](https://{host}:8443/blossom/{hash})"),
            format!("![query]({pinned}?track=1)"),
            "![alt][ref]".to_string(),
            "![alt][]".to_string(),
            "![shortcut]".to_string(),
            "[ref]: https://evil.example/pixel.png".to_string(),
            "   [ref]: <https://evil.example/pixel.png>".to_string(),
            "[ref]:\n  https://evil.example/pixel.png".to_string(),
            format!("![outer ![inner](https://evil.example/x.png)]({pinned})"),
            "![unclosed [link](https://evil.example/x.png)".to_string(),
            "\\\\![real after escaped backslash](https://evil.example/x.png)".to_string(),
        ];
        for bad in &evil_cases {
            assert_eq!(
                validate_markdown_pinned_images_linear(bad, host, "t-md-bad")
                    .unwrap_err()
                    .code,
                ErrorCode::BlossomOriginInsecure,
                "Expected BlossomOriginInsecure for: {bad}"
            );
        }

        // Linear O(n) anti-ReDoS stress test (32 KiB adversarial unclosed `![`)
        let adversarial = "![".repeat(16_384);
        assert!(validate_markdown_pinned_images_linear(&adversarial, host, "t-md-linear").is_ok());
    }

    #[test]
    fn fb1_validate_classroom_event_tags_and_content_enforces_17_1_bounds() {
        let host = "media.kijiji.example";
        let ed_pk = "1".repeat(64);
        let other_pk = "2".repeat(64);
        let hash = "a".repeat(64);
        let blossom_url = format!("https://{host}/blossom/{hash}");

        // Valid full kind:30004 course with all §17.1 additive tags
        let valid_course_tags = vec![
            vec!["-".to_string()],
            vec!["d".to_string(), "btc-101".to_string()],
            vec!["title".to_string(), "Bitcoin Basics".to_string()],
            vec!["role".to_string(), "neighbor".to_string()],
            vec!["status".to_string(), "scheduled".to_string()],
            vec!["publish_at_unix".to_string(), "1800000000".to_string()],
            vec!["pacing_mode".to_string(), "relative_days".to_string()],
            vec!["require_sequential_order".to_string(), "true".to_string()],
            vec!["require_quiz_pass".to_string(), "true".to_string()],
            vec!["cohort_start_unix".to_string(), "1800086400".to_string()],
            vec!["unlocked_lesson".to_string(), format!("30023:{ed_pk}:l1")],
            vec!["module".to_string(), "mod-1".to_string(), "Week 1".to_string(), "0".to_string()],
            vec!["image".to_string(), blossom_url.clone()],
            vec!["a".to_string(), format!("30023:{ed_pk}:l1")],
        ];
        assert_eq!(
            validate_classroom_event_tags_and_content(
                KIND_CLASSROOM_SYLLABUS,
                &valid_course_tags,
                "Course intro",
                host,
                &ed_pk,
                false,
                true,
                "t-c-ok"
            )
            .unwrap(),
            "btc-101"
        );

        // Non-Steward Educator referencing another author's pubkey on `a` OR `unlocked_lesson` -> 403!
        let mut cross_a = valid_course_tags.clone();
        cross_a.push(vec!["a".to_string(), format!("30023:{other_pk}:foreign-l1")]);
        let err_a = validate_classroom_event_tags_and_content(
            KIND_CLASSROOM_SYLLABUS,
            &cross_a,
            "Course intro",
            host,
            &ed_pk,
            false,
            true,
            "t-cross-a",
        )
        .unwrap_err();
        assert!(err_a.is_forbidden);
        assert_eq!(err_a.code, ErrorCode::RelayChannelAclDenied);
        // Steward IS permitted cross-author references
        assert!(validate_classroom_event_tags_and_content(
            KIND_CLASSROOM_SYLLABUS,
            &cross_a,
            "Course intro",
            host,
            &ed_pk,
            true,
            true,
            "t-steward-a",
        )
        .is_ok());

        let mut cross_unlock = valid_course_tags.clone();
        cross_unlock.push(vec![
            "unlocked_lesson".to_string(),
            format!("30023:{other_pk}:foreign-l1"),
        ]);
        let err_u = validate_classroom_event_tags_and_content(
            KIND_CLASSROOM_SYLLABUS,
            &cross_unlock,
            "Course intro",
            host,
            &ed_pk,
            false,
            true,
            "t-cross-u",
        )
        .unwrap_err();
        assert!(err_u.is_forbidden);

        // Scheduled without publish_at_unix -> ADMIN_CLASSROOM_INVALID_SCHEDULE
        let bad_sched_missing = vec![
            vec!["-".to_string()],
            vec!["d".to_string(), "c1".to_string()],
            vec!["role".to_string(), "neighbor".to_string()],
            vec!["status".to_string(), "scheduled".to_string()],
        ];
        assert_eq!(
            validate_classroom_event_tags_and_content(
                KIND_CLASSROOM_SYLLABUS,
                &bad_sched_missing,
                "Body",
                host,
                &ed_pk,
                false,
                true,
                "t-sched-miss"
            )
            .unwrap_err()
            .admin_wire_code,
            "ADMIN_CLASSROOM_INVALID_SCHEDULE"
        );

        // Published WITH publish_at_unix -> ADMIN_CLASSROOM_INVALID_SCHEDULE
        let bad_sched_extra = vec![
            vec!["-".to_string()],
            vec!["d".to_string(), "c1".to_string()],
            vec!["role".to_string(), "neighbor".to_string()],
            vec!["status".to_string(), "published".to_string()],
            vec!["publish_at_unix".to_string(), "1800000000".to_string()],
        ];
        assert_eq!(
            validate_classroom_event_tags_and_content(
                KIND_CLASSROOM_SYLLABUS,
                &bad_sched_extra,
                "Body",
                host,
                &ed_pk,
                false,
                true,
                "t-sched-extra"
            )
            .unwrap_err()
            .admin_wire_code,
            "ADMIN_CLASSROOM_INVALID_SCHEDULE"
        );

        // Exact element count check (`["status", "draft", "extra"]`, `["-", "x"]`, 3-elem course `module`)
        let bad_elem_count = vec![
            vec!["-".to_string()],
            vec!["d".to_string(), "c1".to_string()],
            vec!["role".to_string(), "neighbor".to_string()],
            vec!["status".to_string(), "draft".to_string(), "extra".to_string()],
        ];
        assert_eq!(
            validate_classroom_event_tags_and_content(
                KIND_CLASSROOM_SYLLABUS,
                &bad_elem_count,
                "Body",
                host,
                &ed_pk,
                false,
                true,
                "t-len"
            )
            .unwrap_err()
            .admin_wire_code,
            "ADMIN_CLASSROOM_INVALID_STATUS"
        );

        // Universal tag key BiDi / HTML / GPS rejection
        let bad_bidi_key = vec![
            vec!["-".to_string()],
            vec!["d".to_string(), "c1".to_string()],
            vec!["role".to_string(), "neighbor".to_string()],
            vec!["note\u{202E}x".to_string(), "ok".to_string()],
        ];
        assert_eq!(
            validate_classroom_event_tags_and_content(
                KIND_CLASSROOM_SYLLABUS,
                &bad_bidi_key,
                "Body",
                host,
                &ed_pk,
                false,
                true,
                "t-bidi-k"
            )
            .unwrap_err()
            .admin_wire_code,
            "ADMIN_INVALID_PAYLOAD"
        );

        // Lesson: self-prerequisite, non-YouTube video_url, unpinned audio_url, community-news tag forbidden
        let valid_lesson_tags = vec![
            vec!["-".to_string()],
            vec!["d".to_string(), "l2".to_string()],
            vec!["module".to_string(), "mod-1".to_string()],
            vec!["unlock_after_days".to_string(), "7".to_string()],
            vec!["drip_anchor".to_string(), "previous_lesson".to_string()],
            vec!["prerequisite".to_string(), format!("30023:{ed_pk}:l1")],
            vec!["has_assignment".to_string(), "true".to_string()],
            vec!["audio_url".to_string(), blossom_url.clone()],
            vec!["audio_duration".to_string(), "600".to_string()],
            vec!["video_url".to_string(), "https://youtu.be/dQw4w9WgXcQ".to_string()],
        ];
        assert!(validate_classroom_event_tags_and_content(
            KIND_CLASSROOM_LESSON,
            &valid_lesson_tags,
            &format!("![ok]({blossom_url})"),
            host,
            &ed_pk,
            false,
            true,
            "t-l-ok",
        )
        .is_ok());

        let self_prereq = vec![
            vec!["-".to_string()],
            vec!["d".to_string(), "l2".to_string()],
            vec!["prerequisite".to_string(), format!("30023:{ed_pk}:l2")],
        ];
        assert_eq!(
            validate_classroom_event_tags_and_content(
                KIND_CLASSROOM_LESSON,
                &self_prereq,
                "Body",
                host,
                &ed_pk,
                false,
                true,
                "t-self-pr"
            )
            .unwrap_err()
            .admin_wire_code,
            "ADMIN_INVALID_PAYLOAD"
        );

        let bad_video = vec![
            vec!["-".to_string()],
            vec!["d".to_string(), "l2".to_string()],
            vec!["video_url".to_string(), "https://vimeo.com/123456".to_string()],
        ];
        assert_eq!(
            validate_classroom_event_tags_and_content(
                KIND_CLASSROOM_LESSON,
                &bad_video,
                "Body",
                host,
                &ed_pk,
                false,
                true,
                "t-bad-vid"
            )
            .unwrap_err()
            .admin_wire_code,
            "ADMIN_CLASSROOM_INVALID_VIDEO_URL"
        );

        let news_on_admin = vec![
            vec!["-".to_string()],
            vec!["d".to_string(), "l2".to_string()],
            vec!["t".to_string(), "community-news".to_string()],
        ];
        assert_eq!(
            validate_classroom_event_tags_and_content(
                KIND_CLASSROOM_LESSON,
                &news_on_admin,
                "Body",
                host,
                &ed_pk,
                false,
                true,
                "t-news-admin"
            )
            .unwrap_err()
            .admin_wire_code,
            "ADMIN_INVALID_PAYLOAD"
        );
    }

    #[test]
    fn fb1_validate_classroom_delete_kind5_enforces_3key_allowlist_and_rbac() {
        let ed_pk = "1".repeat(64);
        let other_pk = "2".repeat(64);

        let valid_tags = vec![
            vec!["-".to_string()],
            vec!["a".to_string(), format!("30004:{ed_pk}:btc-101")],
            vec!["a".to_string(), format!("30023:{ed_pk}:l1")],
            vec!["k".to_string(), "30004".to_string()],
            vec!["k".to_string(), "30023".to_string()],
        ];
        let plan = validate_classroom_delete_kind5_tags_and_content(
            &valid_tags,
            "Remove obsolete course",
            &ed_pk,
            false,
            "t-del-ok",
        )
        .unwrap();
        assert_eq!(plan.primary_d_slug, "btc-101");
        assert_eq!(plan.targets.len(), 2);

        // Disallowed 4th tag key (`h`, `e`, `p`, `d`, `g`) rejected
        let mut bad_key = valid_tags.clone();
        bad_key.push(vec!["e".to_string(), "a".repeat(64)]);
        assert!(validate_classroom_delete_kind5_tags_and_content(
            &bad_key,
            "",
            &ed_pk,
            false,
            "t-del-key"
        )
        .is_err());

        // Mismatched `k` tag rejected
        let missing_k = vec![
            vec!["-".to_string()],
            vec!["a".to_string(), format!("30023:{ed_pk}:l1")],
            vec!["k".to_string(), "30004".to_string()],
        ];
        assert!(validate_classroom_delete_kind5_tags_and_content(
            &missing_k,
            "",
            &ed_pk,
            false,
            "t-del-k"
        )
        .is_err());

        // Non-Steward Educator targeting other pubkey -> 403 ADMIN_CLASSROOM_DELETE_FORBIDDEN
        let cross_del = vec![
            vec!["-".to_string()],
            vec!["a".to_string(), format!("30023:{other_pk}:l1")],
            vec!["k".to_string(), "30023".to_string()],
        ];
        let err = validate_classroom_delete_kind5_tags_and_content(
            &cross_del,
            "",
            &ed_pk,
            false,
            "t-del-rbac",
        )
        .unwrap_err();
        assert!(err.is_forbidden);
        assert_eq!(err.admin_wire_code, "ADMIN_CLASSROOM_DELETE_FORBIDDEN");
        assert!(validate_classroom_delete_kind5_tags_and_content(
            &cross_del,
            "",
            &ed_pk,
            true,
            "t-del-steward"
        )
        .is_ok());

        // Content > 256 chars rejected
        let long_reason = "x".repeat(CLASSROOM_DELETE_MAX_CONTENT_CHARS + 1);
        assert!(validate_classroom_delete_kind5_tags_and_content(
            &valid_tags,
            &long_reason,
            &ed_pk,
            false,
            "t-del-len"
        )
        .is_err());
    }

    #[test]
    fn fb1_publish_status_visibility_and_evaluate_lesson_unlock_state_all_8_reasons() {
        // 1. Fail-closed publish status parsing
        assert_eq!(
            parse_classroom_publish_status_strict(&[]),
            (ClassroomPublishStatus::Published, None)
        );
        assert_eq!(
            parse_classroom_publish_status_strict(&[
                vec!["status".to_string(), "published".to_string()],
                vec!["status".to_string(), "draft".to_string()],
            ]),
            (ClassroomPublishStatus::Draft, None)
        );
        assert_eq!(
            parse_classroom_publish_status_strict(&[vec![
                "status".to_string(),
                "scheduled".to_string(),
            ]]),
            (ClassroomPublishStatus::Draft, None)
        );
        let sched_ev = mk_syllabus(vec![
            vec!["status", "scheduled"],
            vec!["publish_at_unix", "1800000000"],
        ]);
        assert!(!is_classroom_status_visible_to_learners_at(&sched_ev, 1_799_999_999));
        assert!(is_classroom_status_visible_to_learners_at(&sched_ev, 1_800_000_000));

        // 2. All 8 LessonLockReason transitions & exact §17.4 precedence
        let now = 1_800_000_000i64;
        let mut floor = DripClockFloor::new(now);
        let coord = format!("30023:{}:l2", "1".repeat(64));

        // (a) Educator preview bypasses Draft & incomplete prerequisite
        let draft_input = LessonUnlockInput {
            is_educator_or_steward: true,
            course_status: ClassroomPublishStatus::Draft,
            lesson_coord: coord.clone(),
            ..LessonUnlockInput::default()
        };
        let dec = evaluate_lesson_unlock_state(&draft_input, &floor, now);
        assert_eq!(dec.lock_state, LessonLockState::Unlocked);
        assert_eq!(dec.lock_reason, LessonLockReason::Unlocked);

        // (b) DraftOrScheduled — EVEN WHEN unlocked_lesson contains coord ("Unlock Now" NEVER leaks Draft!)
        let learner_draft = LessonUnlockInput {
            is_educator_or_steward: false,
            course_status: ClassroomPublishStatus::Draft,
            lesson_coord: coord.clone(),
            course_unlocked_lesson_coords: vec![coord.clone()],
            ..LessonUnlockInput::default()
        };
        let dec = evaluate_lesson_unlock_state(&learner_draft, &floor, now);
        assert_eq!(dec.lock_state, LessonLockState::Locked);
        assert_eq!(dec.lock_reason, LessonLockReason::DraftOrScheduled);

        // (c) PrerequisiteIncomplete — EVEN WHEN unlocked_lesson contains coord ("Unlock Now" NEVER bypasses mastery!)
        let prereq_incomplete = LessonUnlockInput {
            lesson_coord: coord.clone(),
            course_unlocked_lesson_coords: vec![coord.clone()],
            explicit_prerequisite: Some(LessonUnlockPredecessor {
                lesson_id: "l1".to_string(),
                has_quiz: true,
                effective_require_quiz_pass: true,
                completed: false,
                completed_at_unix: None,
                quiz_passed: false,
            }),
            ..LessonUnlockInput::default()
        };
        let dec = evaluate_lesson_unlock_state(&prereq_incomplete, &floor, now);
        assert_eq!(dec.lock_state, LessonLockState::Locked);
        assert_eq!(dec.lock_reason, LessonLockReason::PrerequisiteIncomplete);
        assert_eq!(dec.prerequisite_lesson_id.as_deref(), Some("l1"));

        // (d) QuizPassRequired — EVEN WHEN unlocked_lesson contains coord!
        let quiz_required = LessonUnlockInput {
            lesson_coord: coord.clone(),
            course_pacing_mode: ClassroomPacingMode::Sequential,
            course_unlocked_lesson_coords: vec![coord.clone()],
            sequential_previous_lesson: Some(LessonUnlockPredecessor {
                lesson_id: "l1".to_string(),
                has_quiz: true,
                effective_require_quiz_pass: true,
                completed: true,
                completed_at_unix: Some(now - 100),
                quiz_passed: false,
            }),
            ..LessonUnlockInput::default()
        };
        let dec = evaluate_lesson_unlock_state(&quiz_required, &floor, now);
        assert_eq!(dec.lock_state, LessonLockState::Locked);
        assert_eq!(dec.lock_reason, LessonLockReason::QuizPassRequired);
        assert_eq!(dec.prerequisite_lesson_id.as_deref(), Some("l1"));

        // (e) AwaitingEducatorUnlock (Manual pacing) -> overridden by ManualOverride (`unlocked_lesson`)!
        let manual_locked = LessonUnlockInput {
            lesson_coord: coord.clone(),
            course_pacing_mode: ClassroomPacingMode::Manual,
            ..LessonUnlockInput::default()
        };
        let dec = evaluate_lesson_unlock_state(&manual_locked, &floor, now);
        assert_eq!(dec.lock_state, LessonLockState::Locked);
        assert_eq!(dec.lock_reason, LessonLockReason::AwaitingEducatorUnlock);

        let mut manual_override = manual_locked.clone();
        manual_override.course_unlocked_lesson_coords.push(coord.clone());
        let dec = evaluate_lesson_unlock_state(&manual_override, &floor, now);
        assert_eq!(dec.lock_state, LessonLockState::Unlocked);
        assert_eq!(dec.lock_reason, LessonLockReason::ManualOverride);

        // (f) ScheduledDate via DripClockFloor (device clock rollback cannot bypass; advancing floor unlocks)
        let sched_locked = LessonUnlockInput {
            lesson_coord: coord.clone(),
            course_pacing_mode: ClassroomPacingMode::Scheduled,
            lesson_unlock_at_unix: Some(now + 2 * 86_400),
            ..LessonUnlockInput::default()
        };
        let dec = evaluate_lesson_unlock_state(&sched_locked, &floor, now);
        assert_eq!(dec.lock_state, LessonLockState::Locked);
        assert_eq!(dec.lock_reason, LessonLockReason::ScheduledDate);
        assert_eq!(dec.unlock_in_days, 2);

        // (g) RelativeDripDays across Enrollment, PreviousLesson, and CohortStart
        let rel_enroll = LessonUnlockInput {
            lesson_coord: coord.clone(),
            course_pacing_mode: ClassroomPacingMode::RelativeDays,
            lesson_unlock_after_days: Some(3),
            lesson_drip_anchor: ClassroomDripAnchor::Enrollment,
            enrolled_at_unix: Some(now - 86_400),
            ..LessonUnlockInput::default()
        };
        let dec = evaluate_lesson_unlock_state(&rel_enroll, &floor, now);
        assert_eq!(dec.lock_state, LessonLockState::Locked);
        assert_eq!(dec.lock_reason, LessonLockReason::RelativeDripDays);
        assert_eq!(dec.unlock_in_days, 2);

        // RelativeDripDays anchored to CohortStart without cohort_start -> fails closed ScheduledDate
        let rel_cohort_unset = LessonUnlockInput {
            lesson_coord: coord.clone(),
            course_pacing_mode: ClassroomPacingMode::RelativeDays,
            lesson_unlock_after_days: Some(3),
            lesson_drip_anchor: ClassroomDripAnchor::CohortStart,
            ..LessonUnlockInput::default()
        };
        let dec = evaluate_lesson_unlock_state(&rel_cohort_unset, &floor, now);
        assert_eq!(dec.lock_state, LessonLockState::Locked);
        assert_eq!(dec.lock_reason, LessonLockReason::ScheduledDate);

        // Advance DripClockFloor past target -> Unlocked!
        floor.observe_authenticated_relay_time(now + 3 * 86_400);
        let dec = evaluate_lesson_unlock_state(&rel_enroll, &floor, now - 500);
        assert_eq!(dec.lock_state, LessonLockState::Unlocked);
        assert_eq!(dec.lock_reason, LessonLockReason::Unlocked);

        // (h) M-02: Upgraded pre-Fase-B vault (`prev.completed == true && prev.completed_at_unix == None`)
        //     under `drip_anchor == PreviousLesson` MUST fall back to `enrolled_at_unix.unwrap_or(0)`
        //     instead of deadlocking with `unlock_at_unix: None`!
        let fresh_floor = DripClockFloor::new(now);
        let prev_no_ts_with_enroll = LessonUnlockInput {
            lesson_coord: coord.clone(),
            course_pacing_mode: ClassroomPacingMode::RelativeDays,
            lesson_unlock_after_days: Some(3),
            lesson_drip_anchor: ClassroomDripAnchor::PreviousLesson,
            enrolled_at_unix: Some(now - 86_400),
            sequential_previous_lesson: Some(LessonUnlockPredecessor {
                lesson_id: "l1".to_string(),
                has_quiz: false,
                effective_require_quiz_pass: false,
                completed: true,
                completed_at_unix: None,
                quiz_passed: false,
            }),
            ..LessonUnlockInput::default()
        };
        let dec = evaluate_lesson_unlock_state(&prev_no_ts_with_enroll, &fresh_floor, now);
        assert_eq!(dec.lock_state, LessonLockState::Locked);
        assert_eq!(dec.lock_reason, LessonLockReason::RelativeDripDays);
        assert_eq!(dec.unlock_at_unix, Some(now + 2 * 86_400));
        assert_eq!(dec.unlock_in_days, 2);
        // Once elapsed past enrolled_at + 3d -> unlocks cleanly!
        let dec_elapsed =
            evaluate_lesson_unlock_state(&prev_no_ts_with_enroll, &fresh_floor, now + 2 * 86_400);
        assert_eq!(dec_elapsed.lock_state, LessonLockState::Unlocked);
        assert_eq!(dec_elapsed.lock_reason, LessonLockReason::Unlocked);

        // And with `enrolled_at_unix == None`, fallback to `0` unlocks immediately (zero deadlock!)
        let mut prev_no_ts_no_enroll = prev_no_ts_with_enroll;
        prev_no_ts_no_enroll.enrolled_at_unix = None;
        let dec_no_enroll =
            evaluate_lesson_unlock_state(&prev_no_ts_no_enroll, &fresh_floor, now);
        assert_eq!(dec_no_enroll.lock_state, LessonLockState::Unlocked);
        assert_eq!(dec_no_enroll.lock_reason, LessonLockReason::Unlocked);
    }
}
