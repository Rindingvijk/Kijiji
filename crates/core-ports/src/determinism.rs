//! Four Promoted Cross-Cutting R3.2 Determinism Ports (`PHASE_2_INTEGRATION_CONTRACTS.md` §4.1).

use core_types::{DomainError, ErrorCode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 1. `ClockPort` — Mandatory injectable monotonic & UTC wall clock (zero raw `SystemTime::now()`).
pub trait ClockPort: Send + Sync {
    /// Current Unix timestamp in seconds.
    fn now_unix(&self) -> i64;
}

/// 2. `EntropyPort` / `IdGeneratorPort` — CSPRNG in production, `SeededDeterministicRng` in tests.
pub trait EntropyPort: Send + Sync {
    /// Fill `buf` with cryptographically secure (or deterministically seeded) random bytes.
    fn fill_bytes(&self, buf: &mut [u8]);

    /// Generate a 32-byte (256-bit) secret/token array.
    fn random_32_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.fill_bytes(&mut out);
        out
    }

    /// Generate an opaque 128-bit hex identifier (`trace_id`, `wake_id`, `idempotency_key`, `report_nonce`).
    fn next_opaque_id(&self) -> String {
        let mut bytes = [0u8; 16];
        self.fill_bytes(&mut bytes);
        let mut hex = String::with_capacity(32);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    }
}

/// 3. `LocalPersistencePort` — Non-keystore local cache/outbox/index store (`0` secret bytes permitted).
pub trait LocalPersistencePort: Send + Sync {
    fn put(&self, namespace: &str, key: &str, value: Vec<u8>) -> Result<(), DomainError>;
    fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>, DomainError>;
    fn delete(&self, namespace: &str, key: &str) -> Result<(), DomainError>;
    fn list_keys(&self, namespace: &str) -> Result<Vec<String>, DomainError>;
    fn wipe_namespace(&self, namespace: &str) -> Result<(), DomainError>;
}

/// Severity level for Pillar R3.3 structured telemetry records (`INT-07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TelemetryLevel {
    Info,
    Warn,
    Error,
}

/// Pre-egress sanitized structured log / error record (`INT-07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredTelemetryRecord {
    pub timestamp_unix: i64,
    pub level: TelemetryLevel,
    pub module_boundary: String,
    pub trace_id: String,
    pub error_code: Option<ErrorCode>,
    pub build_commit_sha: String,
    pub component: String,
    pub sanitized_context: BTreeMap<String, String>,
}

/// 4. `TelemetryAndRedactionPort` — Mandatory in-process R3.3 redaction gate + Halt-on-Leak breaker.
pub trait TelemetryAndRedactionPort: Send + Sync {
    /// Scrubs all 16 R3.3 deny-list classes before emitting.
    /// Returns `Err(TELEMETRY_REDACTION_BREACH)` and trips Halt-on-Leak breaker if a secret/PII
    /// class was intercepted so callers & CI immediately detect redaction violations.
    fn emit(&self, record: StructuredTelemetryRecord) -> Result<(), DomainError>;

    /// Returns true when the runtime `TELEMETRY_REDACTION_HALT` breaker has been tripped.
    fn is_redaction_halt_tripped(&self) -> bool;
}
