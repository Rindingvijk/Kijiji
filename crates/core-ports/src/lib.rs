//! Tier-1 Hexagonal Port Traits (`crates/core-ports`).
//! Contains strictly trait definitions & DTOs: 4 Cross-Cutting Determinism Ports + 12 Domain Ports
//! (including BC-03 `LnurlHttpClientPort` / `LnurlHttpResponse` sub-port under #6 `WalletPaymentPort`).
//! Zero I/O, zero network, zero vendor SDK imports (`DAG-01`).

pub mod determinism;
pub mod domain;

pub use determinism::*;
pub use domain::*;
