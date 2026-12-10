//! Federated Classroom LMS Pure Rules: Trusted Educators, Draft Isolation, Raw HTML Reject,
//! Decision A4 Upstream Alert, `quiz_schema_v1`, Strict Drip-Only Clock Floor (`SEC-P3-05`),
//! and Multi-Educator Homework Recipient Verification (`OQ-EXP-03`, `NEG-04A`, `NEG-10`, `NEG-13`).

use core_types::{
    DomainError, ErrorCode, NostrEventEnvelope, QuizEvaluationResult, QuizQuestionResult,
    QuizSchemaV1, MAX_COURSE_EDUCATORS_FANOUT, SECONDS_PER_WEEK,
};
use std::collections::BTreeMap;

pub const KIND_CLASSROOM_LESSON: u16 = 30023;
pub const KIND_CLASSROOM_DRAFT: u16 = 30024;
pub const KIND_CLASSROOM_SYLLABUS: u16 = 30004;

/// Rejects raw HTML, SVG, or script injection inside Classroom lessons, news, or quizzes (`NEG-04A`, `NEG-13`).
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
        "<html",
        "<body",
        "javascript:",
        "onerror=",
        "onload=",
    ];
    if forbidden.iter().any(|p| lower.contains(p)) {
        return Err(DomainError::new(
            ErrorCode::ClassroomRawHtmlRejected,
            "core-protocol-engine::classroom",
            trace_id,
        )
        .with_detail("raw HTML/SVG/JS payload rejected in Classroom/News content"));
    }
    Ok(())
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
    if quiz.schema_version != "1" || quiz.questions.is_empty() || quiz.pass_threshold_pct > 100 {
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
