//! Canonical Domain Models shared across Client, Relay, and Deterministic Harnesses.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Community-scoped RBAC roles (`NIP-43` `kind:13534` & Decision A1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommunityRole {
    Owner,
    BoardAdmin,
    Moderator,
    Educator,
    VerifiedMerchant,
    ShopManager,
    CashierPos,
    ProgramMember,
    Neighbor,
    ProbationMember,
    Tourist,
}

impl CommunityRole {
    /// Returns the canonical lowercase `snake_case` wire/tag value for all 11 roles.
    #[must_use]
    pub const fn as_tag_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::BoardAdmin => "board_admin",
            Self::Moderator => "moderator",
            Self::Educator => "educator",
            Self::VerifiedMerchant => "verified_merchant",
            Self::ShopManager => "shop_manager",
            Self::CashierPos => "cashier_pos",
            Self::ProgramMember => "program_member",
            Self::Neighbor => "neighbor",
            Self::ProbationMember => "probation_member",
            Self::Tourist => "tourist",
        }
    }

    /// Parses an exact canonical lowercase `snake_case` role tag string (fail-closed on unknown/malformed values).
    #[must_use]
    pub fn from_tag_str(raw: &str) -> Option<Self> {
        match raw {
            "owner" => Some(Self::Owner),
            "board_admin" => Some(Self::BoardAdmin),
            "moderator" => Some(Self::Moderator),
            "educator" => Some(Self::Educator),
            "verified_merchant" => Some(Self::VerifiedMerchant),
            "shop_manager" => Some(Self::ShopManager),
            "cashier_pos" => Some(Self::CashierPos),
            "program_member" => Some(Self::ProgramMember),
            "neighbor" => Some(Self::Neighbor),
            "probation_member" => Some(Self::ProbationMember),
            "tourist" => Some(Self::Tourist),
            _ => None,
        }
    }

    #[must_use]
    pub const fn is_steward(self) -> bool {
        matches!(self, Self::Owner | Self::BoardAdmin | Self::Moderator)
    }

    #[must_use]
    pub const fn can_publish_community_news(self) -> bool {
        matches!(self, Self::Owner | Self::BoardAdmin | Self::Educator)
    }

    #[must_use]
    pub const fn can_publish_announcements(self) -> bool {
        matches!(
            self,
            Self::Owner | Self::BoardAdmin | Self::Moderator | Self::Educator
        )
    }

    #[must_use]
    pub const fn is_merchant_staff(self) -> bool {
        matches!(self, Self::ShopManager | Self::CashierPos)
    }

    #[must_use]
    pub const fn can_manage_pos_display(self) -> bool {
        matches!(
            self,
            Self::VerifiedMerchant | Self::ShopManager | Self::CashierPos
        )
    }
}

/// Decision A3 Hybrid Blossom Media Storage Classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MediaClass {
    /// Class A: Public Classroom / explicit public International (`BUD-04` mirror allowed).
    #[serde(rename = "A")]
    ClassA,
    /// Class B-1: Auth-gated Community Blossom (`NIP-42`/`BUD-11` on GET & PUT, mirror blocked).
    #[serde(rename = "B-1")]
    ClassB1,
    /// Class B-2: Client-side E2EE (DMs, Reports, Homework; `uploader_pubkey: null`, mirror blocked).
    #[serde(rename = "B-2")]
    ClassB2,
}

/// Canonical 8 `NIP-56` (`kind:1984`) Confidential Report Categories (`INT-06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportCategory {
    ScamPayment,
    PhysicalSafety,
    Impersonation,
    Harassment,
    Spam,
    DoxxingPii,
    MisleadingOffer,
    IllegalCsam,
}

impl ReportCategory {
    /// Post-decryption deterministic `P0_URGENT` triage promotion (`PHASE_2_INTEGRATION_CONTRACTS.md` §0.2.5).
    #[must_use]
    pub const fn is_p0_urgent(self) -> bool {
        matches!(
            self,
            Self::ScamPayment | Self::PhysicalSafety | Self::IllegalCsam
        )
    }
}

/// Decision A2 Hard Wallet-Activation Backup State.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WalletBackupState {
    LockedUnbacked,
    Active,
}

/// Payment reconciliation terminal/transient states (`INT-04` / `NEG-07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PaymentStatus {
    Settled,
    PendingVerification,
    DefinitelyFailed,
}

/// `NIP-99` (`kind:30402`/`30403`) mandatory `listing_type` discriminator (§0.2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListingType {
    VerifiedMerchantDiscount,
    VerifiedMerchant,
    MemberP2p,
}

/// Inventory stock semantics for `kind: 30402` community market listings.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarketStockMode {
    #[default]
    SingleItem,
    InStock,
}

impl MarketStockMode {
    #[must_use]
    pub const fn as_tag_str(self) -> &'static str {
        match self {
            Self::SingleItem => "single_item",
            Self::InStock => "in_stock",
        }
    }

    #[must_use]
    pub fn from_tag_str(raw: &str) -> Option<Self> {
        match raw {
            "single_item" => Some(Self::SingleItem),
            "in_stock" => Some(Self::InStock),
            _ => None,
        }
    }
}

/// Fulfillment mode for `kind: 30402` community market listings.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarketFulfillmentMode {
    #[default]
    Pickup,
    LocalDelivery,
    PickupOrDelivery,
}

impl MarketFulfillmentMode {
    #[must_use]
    pub const fn as_tag_str(self) -> &'static str {
        match self {
            Self::Pickup => "pickup",
            Self::LocalDelivery => "local_delivery",
            Self::PickupOrDelivery => "pickup_or_delivery",
        }
    }

    #[must_use]
    pub fn from_tag_str(raw: &str) -> Option<Self> {
        match raw {
            "pickup" => Some(Self::Pickup),
            "local_delivery" => Some(Self::LocalDelivery),
            "pickup_or_delivery" => Some(Self::PickupOrDelivery),
            _ => None,
        }
    }
}

/// Payment preference for `kind: 30402` community market listings.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarketPaymentPreference {
    #[default]
    PayAtPickup,
    InstantBitcoin,
    Both,
}

impl MarketPaymentPreference {
    #[must_use]
    pub const fn as_tag_str(self) -> &'static str {
        match self {
            Self::PayAtPickup => "pay_at_pickup",
            Self::InstantBitcoin => "instant_bitcoin",
            Self::Both => "both",
        }
    }

    #[must_use]
    pub fn from_tag_str(raw: &str) -> Option<Self> {
        match raw {
            "pay_at_pickup" => Some(Self::PayAtPickup),
            "instant_bitcoin" => Some(Self::InstantBitcoin),
            "both" => Some(Self::Both),
            _ => None,
        }
    }
}

/// Lifecycle availability status for `kind: 30402` community market listings.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarketListingStatus {
    #[default]
    Available,
    Reserved,
    Sold,
}

impl MarketListingStatus {
    #[must_use]
    pub const fn as_tag_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Reserved => "reserved",
            Self::Sold => "sold",
        }
    }

    #[must_use]
    pub fn from_tag_str(raw: &str) -> Option<Self> {
        match raw {
            "available" => Some(Self::Available),
            "reserved" => Some(Self::Reserved),
            "sold" => Some(Self::Sold),
            _ => None,
        }
    }
}

/// Relay routing scope (`INT-05` / `NEG-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RelayScope {
    LocalCommunity,
    PublicInternational,
}

/// Bitcoin network for L1 prefix validation (`ADR-0003` §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BitcoinNetwork {
    Mainnet,
    Testnet,
    Signet,
    Regtest,
}

/// Exchange-rate freshness band (`INT-04` / `SEC-EXP-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RateFreshnessBand {
    Fresh,
    StaleAmberWarn,
    #[serde(rename = "SUPPRESSED_SATS_ONLY_24H")]
    SuppressedSatsOnly24h,
}

/// Orthogonal UI View State (`PHASE_1_UX_AND_FLOWS.md` §3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ViewState {
    Default,
    Loading,
    Empty,
    Error,
    PermissionDenied,
    RateLimited,
    PendingVerification,
}

/// Orthogonal Connectivity State (`PHASE_1_UX_AND_FLOWS.md` §3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConnectivityState {
    Online,
    Degraded,
    Offline,
}

/// Exact 7-Field Non-PII Public Community Directory Card (`PHASE_2_INTEGRATION_CONTRACTS.md` §0.2.1).
/// `deny_unknown_fields` fails closed on any injected PII or GPS coordinate field!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryCard7Fields {
    pub name: String,
    pub welcome_summary: String,
    pub approx_member_count: u64,
    pub verified_merchant_count: u64,
    pub supported_languages: Vec<String>,
    pub local_currency: String,
    #[serde(default)]
    pub public_classroom_preview_refs: Vec<String>,
}

/// Decision A5 Board Policy Summary advertised in `NIP-11`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoardPolicySummary {
    pub merchant_max_active_discounts: u32,
    pub merchant_broadcast_max_per_24h: u32,
    pub merchant_discount_max_expiry_seconds: u64,
}

/// Minimal `NIP-11` Limitation block required to verify closed auth posture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nip11Limitation {
    pub auth_required: bool,
    pub restricted_writes: bool,
}

/// Community LNURL deployment mode advertised inside `NIP-11` (`LIGHTNING_ADDRESS_AND_NIP57_ZAPS.md` §1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommunityLnurlMode {
    SelfHostedCommunityLnurl,
    BreezManagedCustomDomain,
    SharedFallbackDomain,
}

const fn default_true() -> bool {
    true
}

/// Optional Lightning Address & `NIP-57` configuration block inside `CircularEconomyProfileV1` (§1.2).
/// `expose_public_nip05` defaults to `false` (zero roster enumeration, `SEC-P4S5-07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommunityLnurlProfileV1 {
    pub mode: CommunityLnurlMode,
    pub lnurl_domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nip05_domain: Option<String>,
    pub authoritative_lnurl_nostr_pubkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zap_receipt_publisher_pubkey: Option<String>,
    #[serde(default)]
    pub expose_public_nip05: bool,
    #[serde(default = "default_true")]
    pub allow_custom_byo_lud16: bool,
}

/// Circular-Economy `NIP-11` Profile v1.0 (§0.2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CircularEconomyProfileV1 {
    pub version: String,
    pub relay_auth_mode: String,
    pub nip42_max_skew_seconds: i64,
    pub admission_modes: Vec<String>,
    pub blossom_url: String,
    pub blossom_private_class: String,
    pub steward_report_delivery: String,
    pub directory_card: DirectoryCard7Fields,
    pub board_policy_summary: BoardPolicySummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lnurl_profile: Option<CommunityLnurlProfileV1>,
}

/// Full parsed `NIP-11` circular-economy document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircularEconomyNip11V1 {
    pub supported_nips: Vec<u16>,
    pub limitation: Nip11Limitation,
    pub circular_economy_profile: CircularEconomyProfileV1,
}

/// Minimal Nostr Event representation for zero-I/O `CoreProtocolEngine` policy validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NostrEventEnvelope {
    pub id: String,
    pub pubkey: String,
    pub created_at: i64,
    pub kind: u16,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub sig: String,
}

impl NostrEventEnvelope {
    /// Returns true if the event carries the `NIP-70` protected tag `["-"]`.
    #[must_use]
    pub fn has_nip70_protected_tag(&self) -> bool {
        self.tags
            .iter()
            .any(|t| t.len() == 1 && t.first().map(String::as_str) == Some("-"))
    }

    /// Returns the first value for a given single-key tag (e.g., `"h"`, `"d"`, `"listing_type"`).
    #[must_use]
    pub fn first_tag_value(&self, key: &str) -> Option<&str> {
        self.tags
            .iter()
            .find(|t| t.first().map(String::as_str) == Some(key) && t.len() >= 2)
            .and_then(|t| t.get(1))
            .map(String::as_str)
    }

    /// Returns all values matching a given tag key.
    #[must_use]
    pub fn tag_values(&self, key: &str) -> Vec<&str> {
        self.tags
            .iter()
            .filter(|t| t.first().map(String::as_str) == Some(key) && t.len() >= 2)
            .filter_map(|t| t.get(1).map(String::as_str))
            .collect()
    }
}

/// Structured Offline Self-Check Quiz Schema (`FE-02` `quiz_schema_v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuizChoice {
    pub id: String,
    pub text_plain_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuizQuestion {
    pub id: String,
    pub prompt_plain_text: String,
    pub choices: Vec<QuizChoice>,
    pub correct_choice_id: String,
    pub explanation_plain_text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuizSchemaV1 {
    pub schema_version: String,
    pub quiz_id: String,
    pub questions: Vec<QuizQuestion>,
    pub pass_threshold_pct: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuizQuestionResult {
    pub question_id: String,
    pub correct: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuizEvaluationResult {
    pub quiz_id: String,
    pub score_pct: u8,
    pub passed: bool,
    pub per_question_results: Vec<QuizQuestionResult>,
}

/// Federated Classroom course provenance mode (`ADR-0006` §9 & Decision A4).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CourseProvenanceMode {
    #[default]
    Local,
    LiveMirror,
    ForkAdapt,
}

/// Deterministic capped Learn-and-Earn learner reward status (`ADR-0006` §9.3, `SEC-P2-001` zero server hot keys).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassroomRewardStatus {
    #[default]
    None,
    PendingEducatorApproval,
    Paid,
    SpotsFilled,
}

/// Publication lifecycle status for `kind:30004` courses and `kind:30023` lessons (`ADR-0006` §17.1 & §17.2).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassroomPublishStatus {
    Draft,
    Scheduled,
    #[default]
    Published,
    Archived,
}

impl ClassroomPublishStatus {
    #[must_use]
    pub const fn as_tag_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Scheduled => "scheduled",
            Self::Published => "published",
            Self::Archived => "archived",
        }
    }

    #[must_use]
    pub fn from_tag_str(raw: &str) -> Option<Self> {
        match raw {
            "draft" => Some(Self::Draft),
            "scheduled" => Some(Self::Scheduled),
            "published" => Some(Self::Published),
            "archived" => Some(Self::Archived),
            _ => None,
        }
    }
}

/// Course-level pacing strategy (`ADR-0006` §17.1 & §17.4).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassroomPacingMode {
    #[default]
    Free,
    Sequential,
    Scheduled,
    RelativeDays,
    Manual,
}

impl ClassroomPacingMode {
    #[must_use]
    pub const fn as_tag_str(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Sequential => "sequential",
            Self::Scheduled => "scheduled",
            Self::RelativeDays => "relative_days",
            Self::Manual => "manual",
        }
    }

    #[must_use]
    pub fn from_tag_str(raw: &str) -> Option<Self> {
        match raw {
            "free" => Some(Self::Free),
            "sequential" => Some(Self::Sequential),
            "scheduled" => Some(Self::Scheduled),
            "relative_days" => Some(Self::RelativeDays),
            "manual" => Some(Self::Manual),
            _ => None,
        }
    }
}

/// Anchor timestamp used by `RelativeDays` drip schedules (`ADR-0006` §17.1 & §17.4).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassroomDripAnchor {
    #[default]
    Enrollment,
    PreviousLesson,
    CohortStart,
}

impl ClassroomDripAnchor {
    #[must_use]
    pub const fn as_tag_str(self) -> &'static str {
        match self {
            Self::Enrollment => "enrollment",
            Self::PreviousLesson => "previous_lesson",
            Self::CohortStart => "cohort_start",
        }
    }

    #[must_use]
    pub fn from_tag_str(raw: &str) -> Option<Self> {
        match raw {
            "enrollment" => Some(Self::Enrollment),
            "previous_lesson" => Some(Self::PreviousLesson),
            "cohort_start" => Some(Self::CohortStart),
            _ => None,
        }
    }
}

/// Binary lesson lock outcome returned by pure-core `evaluate_lesson_unlock_state` (`ADR-0006` §17.4).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LessonLockState {
    #[default]
    Unlocked,
    Locked,
}

impl LessonLockState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unlocked => "unlocked",
            Self::Locked => "locked",
        }
    }
}

/// Canonical 8-variant reason taxonomy explaining why a lesson is unlocked or locked (`ADR-0006` §17.4).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LessonLockReason {
    #[default]
    Unlocked,
    ManualOverride,
    PrerequisiteIncomplete,
    QuizPassRequired,
    ScheduledDate,
    RelativeDripDays,
    AwaitingEducatorUnlock,
    DraftOrScheduled,
}

impl LessonLockReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unlocked => "unlocked",
            Self::ManualOverride => "manual_override",
            Self::PrerequisiteIncomplete => "prerequisite_incomplete",
            Self::QuizPassRequired => "quiz_pass_required",
            Self::ScheduledDate => "scheduled_date",
            Self::RelativeDripDays => "relative_drip_days",
            Self::AwaitingEducatorUnlock => "awaiting_educator_unlock",
            Self::DraftOrScheduled => "draft_or_scheduled",
        }
    }
}

/// Ordered module/section definition carried in `kind:30004` `["module", id, title, order]` tags (`ADR-0006` §17.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassroomCourseModule {
    pub id: String,
    pub title: String,
    pub order: u16,
}

/// Predecessor mastery and completion snapshot passed to `evaluate_lesson_unlock_state` (`ADR-0006` §17.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LessonUnlockPredecessor {
    pub lesson_id: String,
    pub has_quiz: bool,
    pub effective_require_quiz_pass: bool,
    pub completed: bool,
    pub completed_at_unix: Option<i64>,
    pub quiz_passed: bool,
}

/// Pure input record for deterministic `evaluate_lesson_unlock_state` (`ADR-0006` §17.4).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LessonUnlockInput {
    /// Derived strictly from authoritative `active_roles` (`Owner | BoardAdmin | Educator`).
    pub is_educator_or_steward: bool,
    pub course_status: ClassroomPublishStatus,
    pub course_publish_at_unix: Option<i64>,
    pub lesson_status: ClassroomPublishStatus,
    pub lesson_publish_at_unix: Option<i64>,
    /// Canonical lesson coordinate `"30023:<64-lower-hex>:<d_slug>"`.
    pub lesson_coord: String,
    pub course_pacing_mode: ClassroomPacingMode,
    pub course_require_sequential_order: bool,
    pub course_cohort_start_unix: Option<i64>,
    /// Course-level `["unlocked_lesson", coord]` time/manual pacing override list.
    pub course_unlocked_lesson_coords: Vec<String>,
    /// Explicit `["prerequisite", coord]` predecessor within the same course, if any.
    pub explicit_prerequisite: Option<LessonUnlockPredecessor>,
    /// Immediately preceding lesson in canonical `a`-tag syllabus order, if any.
    pub sequential_previous_lesson: Option<LessonUnlockPredecessor>,
    pub lesson_unlock_at_unix: Option<i64>,
    pub lesson_unlock_after_days: Option<u16>,
    pub lesson_drip_anchor: ClassroomDripAnchor,
    /// Legacy `cohort_start` + `week_offset` fallback fields.
    pub legacy_cohort_start_unix: Option<i64>,
    pub legacy_cohort_week_offset: Option<u64>,
    /// Local monotonic learner enrollment timestamp for this course.
    pub enrolled_at_unix: Option<i64>,
}

/// Deterministic unlock evaluation returned by `evaluate_lesson_unlock_state` (`ADR-0006` §17.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LessonUnlockDecision {
    pub lock_state: LessonLockState,
    pub lock_reason: LessonLockReason,
    pub unlock_at_unix: Option<i64>,
    pub unlock_in_days: u32,
    pub prerequisite_lesson_id: Option<String>,
}

/// Spec alias matching `ADR-0006` §17.4 `LessonUnlockEvaluation`.
pub type LessonUnlockEvaluation = LessonUnlockDecision;

/// Release 1.1 Reserved `AiAssistantPort` strict opt-in context reference (`FE-05` / `NEG-14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AiContextRef {
    PublicClassroomLesson {
        addressable_coord: String,
        sanitized_text: String,
    },
    CommunityCalendarEvent {
        event_id: String,
        sanitized_summary: String,
        is_cohort_private: bool,
    },
    VerifiedMerchantDirectoryEntry {
        shop_name: String,
        coarse_area_label: String,
        categories: Vec<String>,
    },
}

/// Zeroizing secret capability token wrapper for Class B-2 Homework zero-correlation deletion (`SEC-P3-01`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DeleteCapabilityToken(pub [u8; 32]);

/// Deterministic 4-state lifecycle for wallet-bound Lightning Addresses respecting Decision A2 (`NEG-09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LightningAddressState {
    Unclaimed,
    ReservedPendingBackup,
    ActiveSparkBound,
    ActiveByoOverride,
}

/// Separated identity profile slot (`D5` + Decision A1: Personal vs Verified Shop).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileSlot {
    #[default]
    Personal,
    Shop,
}

/// Canonical `kind: 0` Nostr Profile Metadata schema (`LIGHTNING_ADDRESS_AND_NIP57_ZAPS.md` §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NostrProfileMetadata {
    /// Normalized short handle (`3..=32` ASCII `a-z0-9._-` for community profiles).
    pub name: String,
    /// Human-readable display name (`1..=64` UTF-8 chars, plain text, zero HTML/BiDi).
    pub display_name: String,
    /// Plain-text bio (`0..=500` UTF-8 chars, Zero-GPS verified).
    #[serde(default)]
    pub about: String,
    /// Optional EXIF-stripped Blossom `https://` avatar URL (pinned to community Blossom for `LocalCommunity`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    /// Optional EXIF-stripped Blossom `https://` banner URL (pinned to community Blossom for `LocalCommunity`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    /// Wallet-bound Lightning Address (`None` strictly while `WalletBackupState::LockedUnbacked`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lud16: Option<String>,
    /// Community or portable `NIP-05` identifier (`handle@domain`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nip05: Option<String>,
    /// Optional `https://`-only public-FQDN website (`<= 256` chars, Zero-GPS checked).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    /// Coarse Zero-GPS area label (`0..=64` chars, stripped on `PublicInternational`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighborhood_label: Option<String>,
    /// Optional 64-hex `shop_pubkey` set on Personal `kind: 0` (rendered ONLY when reciprocally verified).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_shop_pubkey: Option<String>,
    /// Optional 64-hex `owner_pubkey` set on Shop `kind: 0` to reciprocally confirm owner link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_owner_pubkey: Option<String>,
}

/// Wallet counterparty contact summary record (`WalletContactRecord`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletContactRecord {
    pub pubkey_hex64: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lud16: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nip05: Option<String>,
    pub is_verified_merchant: bool,
    pub last_interacted_unix: i64,
}

/// Active Lightning Address source for a wallet profile slot (`ADR-0006` §8 Amendment 1, `ARCH-M2S3-001` §1.4).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActiveLightningAddressSource {
    #[default]
    PermanentKijiji,
    CommunityAlias,
    CustomByo,
}

/// Zero-PII structured digital/paper receipt payload for Tier-1 ESC/POS formatting (`ADR-0006` §4.5 #2, `ARCH-M2S3-001` §4.3).
/// `deny_unknown_fields` fails closed on any unexpected PII or secret field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptDocument {
    pub shop_or_wallet_label: String,
    pub community_name: String,
    pub receipt_ref_short: String,
    pub settled_at_utc_bucket: String,
    pub amount_sats: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fiat_currency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fiat_major_label: Option<String>,
    pub payment_method_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_merchant_qr_text: Option<String>,
    pub thank_you_line: String,
}
