//! Tier-1 Canonical Types, Constants & Stable R3.3 Error Taxonomy (`crates/core-types`).
//! Zero I/O, zero network, zero wall-clock dependencies (`DAG-01`).

pub mod constants;
pub mod error;
pub mod models;

pub use constants::*;
pub use error::{DomainError, ErrorCode};
pub use models::*;
