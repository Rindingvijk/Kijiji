//! Federated Classroom LMS Pure Rules: Trusted Educators, Draft Isolation, Raw HTML Reject,
//! Decision A4 Upstream Alert, `quiz_schema_v1`, Strict Drip-Only Clock Floor (`SEC-P3-05`),
//! and Multi-Educator Homework Recipient Verification (`OQ-EXP-03`, `NEG-04A`, `NEG-10`, `NEG-13`).

use core_types::{
    ClassroomRewardStatus, CommunityRole, DomainError, ErrorCode, NostrEventEnvelope,
    QuizEvaluationResult, QuizQuestionResult, QuizSchemaV1, CLASSROOM_QUIZ_MAX_QUESTIONS,
    MAX_COURSE_EDUCATORS_FANOUT, SECONDS_PER_WEEK,
};
use std::collections::BTreeMap;

pub const KIND_CLASSROOM_LESSON: u16 = 30023;
pub const KIND_CLASSROOM_DRAFT: u16 = 30024;
pub const KIND_CLASSROOM_SYLLABUS: u16 = 30004;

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
        if q.prompt_plain_text.trim().is_empty() || q.choices.len() < 2 {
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
}
