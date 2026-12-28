//! Master Canonical Constants Registry (`PHASE_2_INTEGRATION_CONTRACTS.md` §0.3 & `ADR-0004`).

/// Canonical NIP-42 auth skew window (±5 min inclusive; `>= 301s` rejected).
pub const NIP42_MAX_SKEW_SECONDS: i64 = 300;

/// Decision A2 Hard Wallet-Activation Gate (immutable: `false` forbidden).
pub const WALLET_ACTIVATION_BACKUP_REQUIRED: bool = true;

/// Number of BIP-39 words required in interactive 3-word verification quiz.
pub const WALLET_BACKUP_QUIZ_WORDS: usize = 3;

/// Default Spend PIN inactivity auto-lock timeout (seconds).
pub const SPEND_PIN_AUTOLOCK_SECONDS: u64 = 300;
pub const SPEND_PIN_MAX_FAILED_ATTEMPTS: u32 = 5;
pub const SPEND_PIN_BACKOFF_SECONDS: [u64; 5] = [30, 60, 120, 300, 900];

/// Quick-Zap PIN-less ceiling in sats (never bypasses L1 withdraw or anti-swap warnings).
pub const DEFAULT_QUICK_ZAP_SATS: u64 = 21;
pub const QUICK_ZAP_CAP_SATS: u64 = 1_000;
pub const QUICK_ZAP_MAX_CONFIG_SATS: u64 = 5_000;

/// Allowlisted per-user fiat display preferences (`ARCH-M2S3-001` §2.3).
pub const ALLOWED_FIAT_PREFERENCES: &[&str] = &[
    "KES",
    "EUR",
    "USD",
    "TZS",
    "UGX",
    "BIF",
    "PKR",
    "SATS_ONLY",
];

/// Anti-double-spend payment windows (seconds).
pub const PAYMENT_DUPLICATE_WINDOW_SECONDS: u64 = 120;
pub const PAYMENT_PENDING_VERIFICATION_TIMEOUT_SECONDS: u64 = 15;

/// Merchant anti-swap recent payout target change threshold (hours / seconds).
pub const MERCHANT_PAYOUT_TARGET_CHANGED_WARN_HOURS: u64 = 72;
pub const MERCHANT_PAYOUT_TARGET_CHANGED_WARN_SECONDS: u64 = 72 * 3600;

/// Fiat exchange-rate freshness bands (seconds) & multi-source divergence guard.
pub const EXCHANGE_RATE_STALE_SECONDS: u64 = 3_600;
pub const EXCHANGE_RATE_SUPPRESS_SECONDS: u64 = 86_400;
/// `5.00%` expressed in basis points (100 bps = 1%). Strictly `> 500` bps trips divergence guard.
pub const EXCHANGE_RATE_MAX_DIVERGENCE_BPS: u64 = 500;

/// L1 on-chain dust floor and dust-exit warning threshold (`> 20.00%` = `> 2000` bps).
pub const L1_EXIT_FEE_RATIO_WARN_BPS: u64 = 2_000;
pub const L1_DUST_MIN_SATS: u64 = 546;

/// Admission QR & WoT Vouching constants.
pub const INVITE_QR_TTL_SECONDS: u64 = 3_600;
pub const INVITE_QR_MAX_USES_DEFAULT: u32 = 1;
pub const ADMISSION_CLAIM_RATE_LIMIT_MAX: u32 = 5;
pub const ADMISSION_CLAIM_RATE_WINDOW_SECONDS: u64 = 15 * 60;
pub const WOT_VOUCHES_FOR_PROBATION: u32 = 1;
pub const WOT_VOUCHES_FOR_NEIGHBOR_PROMOTION: u32 = 2;
pub const WOT_MAX_VOUCHES_PER_30D: u32 = 3;
pub const WOT_NEWCOMER_COOLDOWN_DAYS: u64 = 14;
pub const WOT_ACCOUNTABILITY_PAUSE_DAYS: u64 = 30;
pub const SECONDS_PER_DAY: u64 = 86_400;
pub const SECONDS_PER_WEEK: u64 = 7 * 86_400;

/// Decision A5 Merchant Discount anti-spam defaults.
pub const MERCHANT_MAX_ACTIVE_DISCOUNTS: usize = 3;
pub const MERCHANT_BROADCAST_MAX_PER_24H: usize = 1;
pub const MERCHANT_DISCOUNT_MAX_EXPIRY_SECONDS: u64 = 30 * 86_400;
pub const MERCHANT_POS_PAIRING_TTL_SECONDS: u64 = 300;

/// Blind Push Bridge (`INT-02`) constants.
pub const PUSH_TOKEN_TTL_DAYS: u64 = 30;
pub const PUSH_TOKEN_TTL_SECONDS: u64 = 30 * 86_400;
pub const PUSH_BURST_COALESCE_SECONDS: u64 = 60;
pub const PUSH_RATE_LIMIT_MAX_PER_HOUR: u32 = 30;
pub const PUSH_SENDER_BURST_MAX_PER_MIN: u32 = 3;

/// Moderation & Confidential Reporting (`INT-06`) constants.
pub const REPORT_MAX_PER_HOUR: u32 = 5;
pub const REPORT_MAX_PER_24H: u32 = 15;
pub const REPORT_PROBATION_MAX_PER_HOUR: u32 = 2;
pub const REPORT_PROBATION_MAX_PER_24H: u32 = 5;
pub const STEWARD_BULK_DESTRUCTIVE_LIMIT: u32 = 10;
pub const STEWARD_BULK_WINDOW_SECONDS: u64 = 10 * 60;
pub const MAX_ACTIVE_STEWARDS_FANOUT: usize = 25;
pub const MAX_COURSE_EDUCATORS_FANOUT: usize = 10;

/// Blossom & Canonical Homework Class B-2 Quotas (`ADR-0004` §4.2 #4 & `SEC-P3-01`).
pub const AUDIO_CLASSROOM_MAX_BITRATE_KBPS: u32 = 32;
pub const MEDIA_IMAGE_MAX_BYTES: u64 = 5 * 1024 * 1024;
pub const MEDIA_AUDIO_MAX_BYTES: u64 = 15 * 1024 * 1024;
pub const MEDIA_PDF_MAX_BYTES: u64 = 15 * 1024 * 1024;
pub const PDF_MAX_PAGES: u32 = 200;

pub const HOMEWORK_PHOTO_TARGET_BYTES: u64 = 2 * 1024 * 1024;
pub const HOMEWORK_PHOTO_MAX_BYTES: u64 = 5 * 1024 * 1024;
pub const HOMEWORK_AUDIO_MAX_BYTES: u64 = 5 * 1024 * 1024;
pub const HOMEWORK_MAX_ATTACHMENTS_PER_SUBMISSION: usize = 3;
pub const HOMEWORK_MAX_SUBMISSION_TOTAL_BYTES: u64 = 7 * 1024 * 1024;
pub const HOMEWORK_LEARNER_ACTIVE_CAP_BYTES: u64 = 25 * 1024 * 1024;
pub const HOMEWORK_UPLOAD_RATE_CAP_PER_24H: u32 = 5;
pub const HOMEWORK_CLASS_B2_HARD_TTL_DAYS: u64 = 90;
pub const HOMEWORK_CLASS_B2_HARD_TTL_SECONDS: u64 = 90 * 86_400;

/// Mandatory NIPs required in `NIP-11` `supported_nips` (`PHASE_2_INTEGRATION_CONTRACTS.md` §0.2.1).
pub const REQUIRED_SUPPORTED_NIPS: &[u16] = &[
    1, 9, 10, 11, 17, 22, 23, 25, 29, 40, 42, 43, 44, 50, 51, 52, 56, 57, 58, 59, 65, 70, 78, 86,
    92, 98, 99,
];

/// Canonical NIP-11 circular economy profile version.
pub const CIRCULAR_ECONOMY_PROFILE_VERSION: &str = "1.0";

/// Canonical permanent Kijiji platform LNURL domain (`ADR-0006` §4.1, §8 Amendment 1, & §18.1).
/// Official permanent neutral brand domain `"getkijiji.com"` — propagated atomically across
/// the Rust runtime, Relay server, and Flutter projections via [`DEFAULT_PLATFORM_LNURL_DOMAIN`].
pub const DEFAULT_FALLBACK_LNURL_DOMAIN: &str = "getkijiji.com";

/// Canonical platform LNURL domain alias pointing strictly to [`DEFAULT_FALLBACK_LNURL_DOMAIN`].
pub const DEFAULT_PLATFORM_LNURL_DOMAIN: &str = DEFAULT_FALLBACK_LNURL_DOMAIN;

/// Handle registration length bounds (`3..=32` lowercase ASCII `a-z0-9._-`).
pub const HANDLE_MIN_LEN: usize = 3;
pub const HANDLE_MAX_LEN: usize = 32;

/// Default handle reservation TTL while `WalletBackupState == LockedUnbacked` (7 days).
pub const DEFAULT_HANDLE_RESERVATION_TTL_SECONDS: u64 = 7 * 86_400;

/// Post-release cooldown tombstone duration for privileged (`VerifiedMerchant`/`Steward`) handles (30 days).
pub const PRIVILEGED_HANDLE_COOLDOWN_SECONDS: u64 = 30 * 86_400;

/// Maximum handle renames per 30-day rolling window for `Neighbor`+ members (`ProbationMember` = 0).
pub const MAX_HANDLE_RENAMES_PER_30D: u32 = 2;

/// Community Market `kind: 30402` P2P listing expiry & catalog bounds.
pub const DEFAULT_MARKET_P2P_EXPIRY_DAYS: u32 = 30;
pub const MIN_MARKET_P2P_EXPIRY_DAYS: u32 = 1;
pub const MAX_MARKET_P2P_EXPIRY_DAYS: u32 = 365;
pub const MARKET_LISTING_MAX_PHOTOS: usize = 4;
pub const MARKET_LISTING_MAX_TAGS: usize = 5;
pub const MARKET_LISTING_MAX_CUSTOM_CATEGORIES: usize = 20;
pub const MARKET_LISTING_MAX_CATEGORY_LEN: usize = 32;

/// ADR-0006 §10 Townsquare & Hybrid Group Chat canonical bounds.
pub const NIP17_MAX_GROUP_PARTICIPANTS: usize = 25;
pub const NIP17_MIN_GROUP_PARTICIPANTS: usize = 3;
pub const MEMBER_GROUP_CREATE_MAX_PER_24H: usize = 3;
pub const MEMBER_GROUP_CREATE_WINDOW_SECS: i64 = 86_400;
pub const MAX_PINNED_TOWNSQUARE_POSTS: usize = 2;
pub const MAX_TOWNSQUARE_IMAGES: usize = 4;

/// Canonical Classroom `quiz_schema_v1` question ceiling (`ADR-0006` §9.2 & §13.2).
/// Enforced uniformly across Flutter/Rust client runtime and Relay Admin API.
pub const CLASSROOM_QUIZ_MAX_QUESTIONS: usize = 20;

/// Canonical Classroom `quiz_schema_v1` choices per question bounds (`ADR-0006` §17.1).
pub const CLASSROOM_QUIZ_MIN_CHOICES: usize = 2;
pub const CLASSROOM_QUIZ_MAX_CHOICES: usize = 6;

/// Canonical Classroom event tag, module, manual unlock, and delete caps (`ADR-0006` §17.1 & §17.2).
pub const CLASSROOM_MAX_EVENT_TAGS: usize = 256;
pub const CLASSROOM_MAX_MODULES_PER_COURSE: usize = 32;
pub const CLASSROOM_MAX_UNLOCKED_LESSONS: usize = 128;
pub const CLASSROOM_MAX_DELETE_TARGETS: usize = 64;

/// Canonical Classroom Unix schedule timestamp bounds (`2020-01-01T00:00:00Z..=2100-01-01T00:00:00Z`, `ADR-0006` §17.1).
pub const CLASSROOM_MIN_UNIX_TIMESTAMP: i64 = 1_577_836_800;
pub const CLASSROOM_MAX_UNIX_TIMESTAMP: i64 = 4_102_444_800;

/// Canonical Classroom drip & audio duration caps (`ADR-0006` §17.1).
pub const CLASSROOM_MAX_UNLOCK_AFTER_DAYS: u16 = 3_650;
pub const CLASSROOM_MAX_AUDIO_DURATION_SECS: u32 = 14_400;

/// Maximum plain-text reason length on Classroom permanent delete `kind:5` events (`ADR-0006` §17.2).
pub const CLASSROOM_DELETE_MAX_CONTENT_CHARS: usize = 256;
