//! Tier-1 Zero-I/O `CoreProtocolEngine` (`crates/core-protocol-engine`).
//!
//! Shared identically across Client (`apps/client_flutter` via `app-runtime`) AND Community Relay
//! (`services/relay-server`), guaranteeing zero cross-language policy drift (`ADR-0004`, `DAG-01`).
//! Strictly ZERO network, filesystem, OS clock, or unseeded RNG calls.

pub mod channel_acl;
pub mod classroom;
pub mod commerce;
pub mod directory_and_gps;
pub mod handles_and_profiles;
pub mod moderation_and_blossom;
pub mod nip42;
pub mod nip57;
pub mod scope_firewall;
pub mod ssrf;

pub use commerce::{
    classify_and_hash_payout_target_v1, decode_and_verify_payout_pin_record,
    evaluate_customer_payout_pin, MerchantPayoutPinRecord, PayoutPinDecision, PayoutTargetClass,
    StoredPayoutPinState, NS_MERCHANT_PAYOUT_PINS,
};
pub use nip57::{validate_mainnet_bolt11_amount_sats, validate_public_zap_request_9734};
