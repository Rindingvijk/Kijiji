//! Master Typed Error Taxonomy (Pillar R3.3 Stable Error Codes — `PHASE_2_INTEGRATION_CONTRACTS.md` §0.4).

use serde::{Deserialize, Serialize};
use std::fmt;

/// Every failure crossing a module or integration seam emits one stable `ErrorCode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    // Relay & Transport (INT-05, INT-08)
    RelayAuthChallengeFailed,
    RelayMembershipDenied,
    RelayScopeLeakBlocked,
    RelayKindUnsupported,
    RelayNip04Forbidden,
    RelayRateLimited,
    RelayMigrating,
    RelayNip11NonCompliant,
    RelayFailClosedMisconfigured,
    RelayUnreachable,

    // Identity, Key Custody & Admission (INT-01)
    KeystoreUnavailable,
    SignerExternalTimeout,
    SignerExternalRejected,
    SignerRelayUrlMismatch,
    PinLockedCooldown,
    /// Uniform unauthenticated wire error (anti-enumeration).
    AdmissionInviteInvalid,
    AdmissionRateLimited,
    /// Internal audit-only invite failure codes (never emitted on unauthenticated wire).
    AdmissionInviteExpired,
    AdmissionInviteRevoked,
    AdmissionInviteReplayed,
    AdmissionInviteQuotaExhausted,
    AdmissionInviteMalformed,
    AdmissionWotQuotaExceeded,
    VoucherInProbation,
    VoucherAccountabilityPaused,
    DirectorySignatureInvalid,
    DirectoryPiiSchemaViolation,
    ZeroGpsViolation,

    // Wallet, Payments & Merchant Delegation (INT-04, INT-09)
    WalletBackupRequired,
    WalletInsufficientBalance,
    WalletInvoiceExpired,
    WalletInvoiceMalformed,
    WalletPaymentTargetMismatch,
    WalletPayoutTargetRecentlyChanged,
    WalletPlaintextHttpLnurlBlocked,
    WalletLnurlSsrfBlocked,
    WalletDuplicatePaymentGuard,
    WalletPendingVerification,
    WalletFeeExceedsCap,
    WalletDustExitWarning,
    WalletRecoveryBundleSyncFailed,
    WalletSspUnreachable,
    WalletZapReceiptInvalid,
    WalletNwcUnavailable,
    ExchangeRateStale,
    #[serde(rename = "EXCHANGE_RATE_SUPPRESSED_24H")]
    ExchangeRateSuppressed24h,
    ExchangeRateDivergenceGuard,
    ExchangeRateUnavailable,
    MerchantPosSpendForbidden,
    MerchantPosPayoutEditForbidden,
    MerchantPosDiscountForbidden,
    MerchantManagerSpendForbidden,
    MerchantManagerPayoutEditForbidden,
    MerchantManagerStaffMgmtForbidden,
    MerchantDelegationRevoked,
    MerchantPairingCodeExpired,
    MerchantPairingCodeReplayed,

    // Media & Safety (INT-03, INT-06)
    BlossomHashMismatch,
    BlossomMimeRejected,
    BlossomExifStripFailed,
    BlossomQuotaExceeded,
    BlossomPrivateMirrorBlocked,
    BlossomClassB2PlaintextBlocked,
    BlossomHashDenylisted,
    BlossomSsrfBlocked,
    BlossomOriginInsecure,
    BlossomDeleteTokenInvalid,
    ModerationScanQuarantined,
    ModerationScanMatchBlocked,
    ModerationScanUnavailable,
    ModerationAuditChainBroken,
    ModerationLastOwnerBlocked,

    // Marketplace & Classroom (INT-05)
    MarketplaceListingTypeInvalid,
    MarketplaceDiscountExpired,
    MarketplaceExpiryOutOfBounds,
    ClassroomUntrustedEducator,
    ClassroomCurriculumMissingLesson,
    ClassroomUpstreamUpdated,
    ClassroomDraftLeakBlocked,
    ClassroomRawHtmlRejected,

    // Push, Telemetry & Provisioning (INT-02, INT-07, INT-08)
    PushOsPermissionDenied,
    PushRegistrationUnavailable,
    PushPayloadPiiViolation,
    PushRateLimited,
    PushSsrfBlocked,
    TelemetryRedactionBreach,
    ProvisionTenantSlugTaken,
    ProvisionRateLimited,
    ExportBundleIntegrityFailed,

    // Feature Expansion Addendum (FE-01..FE-05)
    RelayNewsWriteDenied,
    RelayChannelAclDenied,
    ClassroomHomeworkRecipientInvalid,
    ClassroomQuizSchemaInvalid,
    ClassroomDripLocked,
    WalletOnchainAddressInvalid,
    WalletOnchainDustBelowMin,
    AiPrivacyFirewallBlocked,
    AiProviderUnavailable,
    ToolsSandboxBridgeDenied,

    // Wallet-Bound Handles, Profiles & NIP-57 Zaps (Phase 4 Slice 5)
    HandleFormatInvalid,
    HandleReservedOrImpersonation,
    HandleAlreadyTaken,
    ProfileMetadataInvalid,

    // Paper Receipt & Isolated ESC/POS Printing (Milestone 2 · Slice M2.3, ADR-0006 §4.5 #2)
    ReceiptPiiViolation,

    // Anti-Hijack Merchant Verification Claims & Shop-Linked Invites (ADR-0007 §10.4, Sprint F)
    MerchantShopAlreadyClaimed,
    MerchantClaimAlreadyPending,
    MerchantClaimRateLimited,
}

impl ErrorCode {
    /// Returns the canonical `SCREAMING_SNAKE_CASE` wire code string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RelayAuthChallengeFailed => "RELAY_AUTH_CHALLENGE_FAILED",
            Self::RelayMembershipDenied => "RELAY_MEMBERSHIP_DENIED",
            Self::RelayScopeLeakBlocked => "RELAY_SCOPE_LEAK_BLOCKED",
            Self::RelayKindUnsupported => "RELAY_KIND_UNSUPPORTED",
            Self::RelayNip04Forbidden => "RELAY_NIP04_FORBIDDEN",
            Self::RelayRateLimited => "RELAY_RATE_LIMITED",
            Self::RelayMigrating => "RELAY_MIGRATING",
            Self::RelayNip11NonCompliant => "RELAY_NIP11_NON_COMPLIANT",
            Self::RelayFailClosedMisconfigured => "RELAY_FAIL_CLOSED_MISCONFIGURED",
            Self::RelayUnreachable => "RELAY_UNREACHABLE",
            Self::KeystoreUnavailable => "KEYSTORE_UNAVAILABLE",
            Self::SignerExternalTimeout => "SIGNER_EXTERNAL_TIMEOUT",
            Self::SignerExternalRejected => "SIGNER_EXTERNAL_REJECTED",
            Self::SignerRelayUrlMismatch => "SIGNER_RELAY_URL_MISMATCH",
            Self::PinLockedCooldown => "PIN_LOCKED_COOLDOWN",
            Self::AdmissionInviteInvalid => "ADMISSION_INVITE_INVALID",
            Self::AdmissionRateLimited => "ADMISSION_RATE_LIMITED",
            Self::AdmissionInviteExpired => "ADMISSION_INVITE_EXPIRED",
            Self::AdmissionInviteRevoked => "ADMISSION_INVITE_REVOKED",
            Self::AdmissionInviteReplayed => "ADMISSION_INVITE_REPLAYED",
            Self::AdmissionInviteQuotaExhausted => "ADMISSION_INVITE_QUOTA_EXHAUSTED",
            Self::AdmissionInviteMalformed => "ADMISSION_INVITE_MALFORMED",
            Self::AdmissionWotQuotaExceeded => "ADMISSION_WOT_QUOTA_EXCEEDED",
            Self::VoucherInProbation => "VOUCHER_IN_PROBATION",
            Self::VoucherAccountabilityPaused => "VOUCHER_ACCOUNTABILITY_PAUSED",
            Self::DirectorySignatureInvalid => "DIRECTORY_SIGNATURE_INVALID",
            Self::DirectoryPiiSchemaViolation => "DIRECTORY_PII_SCHEMA_VIOLATION",
            Self::ZeroGpsViolation => "ZERO_GPS_VIOLATION",
            Self::WalletBackupRequired => "WALLET_BACKUP_REQUIRED",
            Self::WalletInsufficientBalance => "WALLET_INSUFFICIENT_BALANCE",
            Self::WalletInvoiceExpired => "WALLET_INVOICE_EXPIRED",
            Self::WalletInvoiceMalformed => "WALLET_INVOICE_MALFORMED",
            Self::WalletPaymentTargetMismatch => "WALLET_PAYMENT_TARGET_MISMATCH",
            Self::WalletPayoutTargetRecentlyChanged => "WALLET_PAYOUT_TARGET_RECENTLY_CHANGED",
            Self::WalletPlaintextHttpLnurlBlocked => "WALLET_PLAINTEXT_HTTP_LNURL_BLOCKED",
            Self::WalletLnurlSsrfBlocked => "WALLET_LNURL_SSRF_BLOCKED",
            Self::WalletDuplicatePaymentGuard => "WALLET_DUPLICATE_PAYMENT_GUARD",
            Self::WalletPendingVerification => "WALLET_PENDING_VERIFICATION",
            Self::WalletFeeExceedsCap => "WALLET_FEE_EXCEEDS_CAP",
            Self::WalletDustExitWarning => "WALLET_DUST_EXIT_WARNING",
            Self::WalletRecoveryBundleSyncFailed => "WALLET_RECOVERY_BUNDLE_SYNC_FAILED",
            Self::WalletSspUnreachable => "WALLET_SSP_UNREACHABLE",
            Self::WalletZapReceiptInvalid => "WALLET_ZAP_RECEIPT_INVALID",
            Self::WalletNwcUnavailable => "WALLET_NWC_UNAVAILABLE",
            Self::ExchangeRateStale => "EXCHANGE_RATE_STALE",
            Self::ExchangeRateSuppressed24h => "EXCHANGE_RATE_SUPPRESSED_24H",
            Self::ExchangeRateDivergenceGuard => "EXCHANGE_RATE_DIVERGENCE_GUARD",
            Self::ExchangeRateUnavailable => "EXCHANGE_RATE_UNAVAILABLE",
            Self::MerchantPosSpendForbidden => "MERCHANT_POS_SPEND_FORBIDDEN",
            Self::MerchantPosPayoutEditForbidden => "MERCHANT_POS_PAYOUT_EDIT_FORBIDDEN",
            Self::MerchantPosDiscountForbidden => "MERCHANT_POS_DISCOUNT_FORBIDDEN",
            Self::MerchantManagerSpendForbidden => "MERCHANT_MANAGER_SPEND_FORBIDDEN",
            Self::MerchantManagerPayoutEditForbidden => "MERCHANT_MANAGER_PAYOUT_EDIT_FORBIDDEN",
            Self::MerchantManagerStaffMgmtForbidden => "MERCHANT_MANAGER_STAFF_MGMT_FORBIDDEN",
            Self::MerchantDelegationRevoked => "MERCHANT_DELEGATION_REVOKED",
            Self::MerchantPairingCodeExpired => "MERCHANT_PAIRING_CODE_EXPIRED",
            Self::MerchantPairingCodeReplayed => "MERCHANT_PAIRING_CODE_REPLAYED",
            Self::BlossomHashMismatch => "BLOSSOM_HASH_MISMATCH",
            Self::BlossomMimeRejected => "BLOSSOM_MIME_REJECTED",
            Self::BlossomExifStripFailed => "BLOSSOM_EXIF_STRIP_FAILED",
            Self::BlossomQuotaExceeded => "BLOSSOM_QUOTA_EXCEEDED",
            Self::BlossomPrivateMirrorBlocked => "BLOSSOM_PRIVATE_MIRROR_BLOCKED",
            Self::BlossomClassB2PlaintextBlocked => "BLOSSOM_CLASS_B2_PLAINTEXT_BLOCKED",
            Self::BlossomHashDenylisted => "BLOSSOM_HASH_DENYLISTED",
            Self::BlossomSsrfBlocked => "BLOSSOM_SSRF_BLOCKED",
            Self::BlossomOriginInsecure => "BLOSSOM_ORIGIN_INSECURE",
            Self::BlossomDeleteTokenInvalid => "BLOSSOM_DELETE_TOKEN_INVALID",
            Self::ModerationScanQuarantined => "MODERATION_SCAN_QUARANTINED",
            Self::ModerationScanMatchBlocked => "MODERATION_SCAN_MATCH_BLOCKED",
            Self::ModerationScanUnavailable => "MODERATION_SCAN_UNAVAILABLE",
            Self::ModerationAuditChainBroken => "MODERATION_AUDIT_CHAIN_BROKEN",
            Self::ModerationLastOwnerBlocked => "MODERATION_LAST_OWNER_BLOCKED",
            Self::MarketplaceListingTypeInvalid => "MARKETPLACE_LISTING_TYPE_INVALID",
            Self::MarketplaceDiscountExpired => "MARKETPLACE_DISCOUNT_EXPIRED",
            Self::MarketplaceExpiryOutOfBounds => "MARKETPLACE_EXPIRY_OUT_OF_BOUNDS",
            Self::ClassroomUntrustedEducator => "CLASSROOM_UNTRUSTED_EDUCATOR",
            Self::ClassroomCurriculumMissingLesson => "CLASSROOM_CURRICULUM_MISSING_LESSON",
            Self::ClassroomUpstreamUpdated => "CLASSROOM_UPSTREAM_UPDATED",
            Self::ClassroomDraftLeakBlocked => "CLASSROOM_DRAFT_LEAK_BLOCKED",
            Self::ClassroomRawHtmlRejected => "CLASSROOM_RAW_HTML_REJECTED",
            Self::PushOsPermissionDenied => "PUSH_OS_PERMISSION_DENIED",
            Self::PushRegistrationUnavailable => "PUSH_REGISTRATION_UNAVAILABLE",
            Self::PushPayloadPiiViolation => "PUSH_PAYLOAD_PII_VIOLATION",
            Self::PushRateLimited => "PUSH_RATE_LIMITED",
            Self::PushSsrfBlocked => "PUSH_SSRF_BLOCKED",
            Self::TelemetryRedactionBreach => "TELEMETRY_REDACTION_BREACH",
            Self::ProvisionTenantSlugTaken => "PROVISION_TENANT_SLUG_TAKEN",
            Self::ProvisionRateLimited => "PROVISION_RATE_LIMITED",
            Self::ExportBundleIntegrityFailed => "EXPORT_BUNDLE_INTEGRITY_FAILED",
            Self::RelayNewsWriteDenied => "RELAY_NEWS_WRITE_DENIED",
            Self::RelayChannelAclDenied => "RELAY_CHANNEL_ACL_DENIED",
            Self::ClassroomHomeworkRecipientInvalid => "CLASSROOM_HOMEWORK_RECIPIENT_INVALID",
            Self::ClassroomQuizSchemaInvalid => "CLASSROOM_QUIZ_SCHEMA_INVALID",
            Self::ClassroomDripLocked => "CLASSROOM_DRIP_LOCKED",
            Self::WalletOnchainAddressInvalid => "WALLET_ONCHAIN_ADDRESS_INVALID",
            Self::WalletOnchainDustBelowMin => "WALLET_ONCHAIN_DUST_BELOW_MIN",
            Self::AiPrivacyFirewallBlocked => "AI_PRIVACY_FIREWALL_BLOCKED",
            Self::AiProviderUnavailable => "AI_PROVIDER_UNAVAILABLE",
            Self::ToolsSandboxBridgeDenied => "TOOLS_SANDBOX_BRIDGE_DENIED",
            Self::HandleFormatInvalid => "HANDLE_FORMAT_INVALID",
            Self::HandleReservedOrImpersonation => "HANDLE_RESERVED_OR_IMPERSONATION",
            Self::HandleAlreadyTaken => "HANDLE_ALREADY_TAKEN",
            Self::ProfileMetadataInvalid => "PROFILE_METADATA_INVALID",
            Self::ReceiptPiiViolation => "RECEIPT_PII_VIOLATION",
            Self::MerchantShopAlreadyClaimed => "MERCHANT_SHOP_ALREADY_CLAIMED",
            Self::MerchantClaimAlreadyPending => "MERCHANT_CLAIM_ALREADY_PENDING",
            Self::MerchantClaimRateLimited => "MERCHANT_CLAIM_RATE_LIMITED",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Sanitized structured error crossing any bounded-context seam.
/// Never carries raw PII, secrets, or stack traces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainError {
    pub code: ErrorCode,
    pub module_boundary: String,
    pub trace_id: String,
    /// Optional safe, static, non-PII diagnostic reason code/hint.
    pub safe_detail: Option<String>,
}

impl DomainError {
    #[must_use]
    pub fn new(
        code: ErrorCode,
        module_boundary: impl Into<String>,
        trace_id: impl Into<String>,
    ) -> Self {
        Self {
            code,
            module_boundary: module_boundary.into(),
            trace_id: trace_id.into(),
            safe_detail: None,
        }
    }

    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.safe_detail = Some(detail.into());
        self
    }
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} [boundary={}, trace_id={}]",
            self.code, self.module_boundary, self.trace_id
        )
    }
}

impl std::error::Error for DomainError {}
