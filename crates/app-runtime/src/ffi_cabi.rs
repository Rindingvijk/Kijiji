//! Localized C-ABI FFI Marshal for Real Rust `cdylib` <-> Flutter `dart:ffi` Host Parity (`ADR-0002` §7 #2).
//!
//! Security invariants (`SEC-P4S1-03`, `SEC-P4S2-06`):
//! - Production builds (`default` features) bind strictly to OS `SystemClock` + `getrandom` CSPRNG;
//!   ZERO caller-supplied clock timestamps exist on the production ABI.
//! - Deterministic virtual-clock controls (`pca_runtime_new_with_virtual_clock`,
//!   `pca_runtime_advance_virtual_clock`) compile ONLY under `#[cfg(feature = "test-ffi-harness")]`.
//! - Uses `Box::into_raw` cleanly (zero Stacked Borrows UB), zeroizes EVERY intermediate JSON string
//!   and Spend PIN buffer on all paths (zero `serde_json::Value` mnemonic copies!), marks `cstr_to_str`
//!   `unsafe fn`, and wraps ALL `extern "C"` entrypoints in `catch_unwind`!

#![allow(unsafe_code)]

use crate::queries::{
    CommunityStateDto, MarketListingDto, PrivateDmRecordDto, ProfileSlotSnapshotDto,
    SyncedProfileSnapshotDto, WalletSnapshotDto,
};
use crate::{
    parse_relay_scope_compat, AppRuntime, OsCsprngEntropy, RuntimeCommand, RuntimeCommandResponse,
};
use core_ports::ClockPort;
use core_types::{
    DomainError, ErrorCode, NostrEventEnvelope, WalletBackupState, WALLET_BACKUP_QUIZ_WORDS,
};
use serde::Serialize;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

#[cfg(feature = "test-ffi-harness")]
use adapter_wallet_spark::SparkSettlementMode;
#[cfg(feature = "test-ffi-harness")]
use std::sync::Mutex;

struct SystemClock;
impl ClockPort for SystemClock {
    #[allow(clippy::disallowed_methods)]
    fn now_unix(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
}

#[cfg(feature = "test-ffi-harness")]
struct VirtualClockCell {
    now: Mutex<i64>,
}

#[cfg(feature = "test-ffi-harness")]
impl ClockPort for VirtualClockCell {
    fn now_unix(&self) -> i64 {
        self.now.lock().map(|g| *g).unwrap_or(0)
    }
}

/// Opaque heap-allocated FFI handle wrapping a single `AppRuntime` instance.
pub struct PcaRuntimeHandle {
    runtime: AppRuntime,
    #[cfg(feature = "test-ffi-harness")]
    virtual_clock: Option<Arc<VirtualClockCell>>,
}

// SEC-M22-SPEC-04: Compile-time proof that `PcaRuntimeHandle` is safely shareable across
// the main UI isolate and the serialized background Dart worker isolate (`0` new C-ABI exports!).
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<PcaRuntimeHandle>();
};

/// Borrowed serialization wrapper for 12-word recovery display (zero intermediate `serde_json::Value` copies — `SEC-P4S2-06`).
#[derive(Serialize)]
struct BackupWordsJson<'a> {
    status: &'static str,
    words: &'a [String],
}

/// Serialization wrapper for Shop 3-word Decision A2 backup quiz completion (`SEC-P4S5-CODE-03`).
#[derive(Serialize)]
struct ShopBackupQuizResponseJson {
    status: &'static str,
    state: WalletBackupState,
}

/// Read-only serialization wrapper for Wallet Snapshot DTO (zero intermediate `serde_json::Value` copies).
#[derive(Serialize)]
struct WalletSnapshotResponseJson {
    status: &'static str,
    wallet: WalletSnapshotDto,
}

/// Read-only serialization wrapper for scope-isolated Townsquare feed query.
#[derive(Serialize)]
struct TownsquareFeedResponseJson {
    status: &'static str,
    events: Vec<NostrEventEnvelope>,
}

/// Read-only serialization wrapper for Profile & Multi-Community state query.
#[derive(Serialize)]
struct ProfileStateResponseJson {
    status: &'static str,
    personal_profile: ProfileSlotSnapshotDto,
    shop_profile: ProfileSlotSnapshotDto,
    active_community: CommunityStateDto,
    communities: Vec<CommunityStateDto>,
    synced_profiles: Vec<SyncedProfileSnapshotDto>,
    platform_lnurl_domain: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    optional_community_alias_domain: Option<String>,
}

/// Read-only serialization wrapper for volatile NIP-17 private DMs query.
#[derive(Serialize)]
struct PrivateDmsResponseJson {
    status: &'static str,
    dms: Vec<PrivateDmRecordDto>,
}

/// Read-only serialization wrapper for active-community NIP-99 (`kind: 30402`) Market Listings.
#[derive(Serialize)]
struct MarketListingsResponseJson {
    status: &'static str,
    listings: Vec<MarketListingDto>,
}

/// # Safety
/// Caller guarantees `ptr` is either null or points to a valid NUL-terminated UTF-8 C string
/// alive for `'a`.
unsafe fn cstr_to_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `ptr` points to a valid NUL-terminated C string alive for `'a`.
    unsafe { CStr::from_ptr(ptr) }.to_str().ok()
}

/// Consumes `json` by value, strips any interior NULs, converts to a C string, and unconditionally
/// zeroizes both `json` and temporary buffers on all paths (`SEC-P4S2-06`).
fn json_to_cstr(mut json: String) -> *mut c_char {
    let mut sanitized = json.replace('\0', "");
    json.zeroize();
    let ptr = match CString::new(sanitized.as_bytes()) {
        Ok(cs) => cs.into_raw(),
        Err(_) => std::ptr::null_mut(),
    };
    sanitized.zeroize();
    ptr
}

fn err_response_json(code: ErrorCode, trace_id: &str, detail: &str) -> *mut c_char {
    let resp = RuntimeCommandResponse::Err {
        error: DomainError::new(code, "app-runtime::ffi_cabi", trace_id).with_detail(detail),
    };
    json_to_cstr(serde_json::to_string(&resp).unwrap_or_else(|_| {
        r#"{"status":"err","error":{"code":"KEYSTORE_UNAVAILABLE"}}"#.to_string()
    }))
}

/// Allocates a zero-initialized byte buffer using Rust's allocator (`Box::into_raw` — zero Stacked Borrows UB, `SEC-P4S2-06`).
#[no_mangle]
pub extern "C" fn pca_runtime_alloc_bytes(len: usize) -> *mut u8 {
    catch_unwind(AssertUnwindSafe(|| {
        if len == 0 || len > 1024 * 1024 {
            return std::ptr::null_mut();
        }
        let buf = vec![0u8; len].into_boxed_slice();
        Box::into_raw(buf).cast::<u8>()
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Zeroizes and frees a byte buffer previously allocated by `pca_runtime_alloc_bytes`.
///
/// # Safety
/// `ptr` and `len` must originate from `pca_runtime_alloc_bytes` and must not be freed more than once.
#[no_mangle]
pub unsafe extern "C" fn pca_runtime_free_bytes(ptr: *mut u8, len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ptr.is_null() || len == 0 || len > 1024 * 1024 {
            return;
        }
        // SAFETY: `ptr` and `len` originate strictly from `pca_runtime_alloc_bytes` (`Box::into_raw`).
        let mut boxed: Box<[u8]> =
            unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) };
        boxed.zeroize();
        drop(boxed);
    }));
}

/// Zeroizes and frees a NUL-terminated string returned by any `pca_runtime_*` FFI call.
///
/// # Safety
/// `ptr` must originate from a `pca_runtime_*` FFI call and must not be freed more than once.
#[no_mangle]
pub unsafe extern "C" fn pca_runtime_free_string(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ptr.is_null() {
            return;
        }
        // SAFETY: `ptr` originates strictly from `CString::into_raw` inside `json_to_cstr`.
        let cstr = unsafe { CString::from_raw(ptr) };
        let mut bytes = cstr.into_bytes();
        bytes.zeroize();
    }));
}

/// Production FFI constructor bound strictly to OS `SystemClock` (`SEC-P4S1-03`).
#[no_mangle]
pub extern "C" fn pca_runtime_new(is_web_surface: u8) -> *mut PcaRuntimeHandle {
    catch_unwind(AssertUnwindSafe(|| {
        let handle = PcaRuntimeHandle {
            runtime: AppRuntime::new(is_web_surface != 0, Arc::new(SystemClock)),
            #[cfg(feature = "test-ffi-harness")]
            virtual_clock: None,
        };
        Box::into_raw(Box::new(handle))
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Test-harness-only constructor with deterministic `VirtualClockCell` (`ADR-0002` §7 #2).
#[cfg(feature = "test-ffi-harness")]
#[no_mangle]
pub extern "C" fn pca_runtime_new_with_virtual_clock(
    is_web_surface: u8,
    initial_unix_secs: i64,
) -> *mut PcaRuntimeHandle {
    catch_unwind(AssertUnwindSafe(|| {
        let clock = Arc::new(VirtualClockCell {
            now: Mutex::new(initial_unix_secs),
        });
        let handle = PcaRuntimeHandle {
            runtime: AppRuntime::new(is_web_surface != 0, clock.clone()),
            virtual_clock: Some(clock),
        };
        Box::into_raw(Box::new(handle))
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Test-harness-only clock advance helper (returns `1` on success, `0` on invalid handle).
///
/// # Safety
/// `handle` must be a live pointer returned by `pca_runtime_new_with_virtual_clock`.
#[cfg(feature = "test-ffi-harness")]
#[no_mangle]
pub unsafe extern "C" fn pca_runtime_advance_virtual_clock(
    handle: *mut PcaRuntimeHandle,
    delta_secs: i64,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return 0;
        }
        // SAFETY: Caller passes a live handle from `pca_runtime_new_with_virtual_clock`.
        let h = unsafe { &*handle };
        let Some(ref vc) = h.virtual_clock else {
            return 0;
        };
        let Ok(mut guard) = vc.now.lock() else {
            return 0;
        };
        *guard = guard.saturating_add(delta_secs);
        1
    }))
    .unwrap_or(0)
}

/// Provisions a separated native key vault using OS CSPRNG (`getrandom`), returning `RuntimeCommandResponse` JSON.
///
/// # Safety
/// `handle` must be a live `PcaRuntimeHandle` and string pointers must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn pca_runtime_provision_native(
    handle: *mut PcaRuntimeHandle,
    pin_utf8: *const c_char,
    trace_utf8: *const c_char,
) -> *mut c_char {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return err_response_json(ErrorCode::KeystoreUnavailable, "ffi-null", "null handle");
        }
        // SAFETY: Validated non-null pointers from FFI caller.
        let Some(pin) = (unsafe { cstr_to_str(pin_utf8) }) else {
            return err_response_json(ErrorCode::PinLockedCooldown, "ffi-pin", "invalid pin UTF-8");
        };
        let trace_id = unsafe { cstr_to_str(trace_utf8) }.unwrap_or("ffi-provision");
        let h = unsafe { &*handle };
        let entropy = OsCsprngEntropy;
        let resp = match h.runtime.provision_native_account(&entropy, pin, trace_id) {
            Ok(pubkey) => RuntimeCommandResponse::Ok { message: pubkey },
            Err(error) => RuntimeCommandResponse::Err { error },
        };
        json_to_cstr(serde_json::to_string(&resp).unwrap_or_default())
    }));
    outcome.unwrap_or_else(|_| {
        err_response_json(
            ErrorCode::KeystoreUnavailable,
            "ffi-panic",
            "panic caught across FFI boundary",
        )
    })
}

/// Retrieves the 12 recovery words JSON array strictly subject to `SEC-P4S1-08` PIN gating once `Active`.
/// Serializes borrowed words directly into a zeroized buffer with zero intermediate `Value` copies (`SEC-P4S2-06`).
///
/// # Safety
/// `handle` must be a live `PcaRuntimeHandle` and `trace_utf8` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn pca_runtime_get_backup_words_json(
    handle: *mut PcaRuntimeHandle,
    trace_utf8: *const c_char,
) -> *mut c_char {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return err_response_json(ErrorCode::KeystoreUnavailable, "ffi-null", "null handle");
        }
        // SAFETY: Validated non-null handle and caller-owned C string.
        let trace_id = unsafe { cstr_to_str(trace_utf8) }.unwrap_or("ffi-words");
        let h = unsafe { &*handle };
        match h.runtime.security().wallet_words_for_backup(trace_id) {
            Ok(words) => {
                let payload = serde_json::to_string(&BackupWordsJson {
                    status: "ok",
                    words: words.words(),
                })
                .unwrap_or_default();
                json_to_cstr(payload)
            }
            Err(error) => {
                let resp = RuntimeCommandResponse::Err { error };
                json_to_cstr(serde_json::to_string(&resp).unwrap_or_default())
            }
        }
    }));
    outcome.unwrap_or_else(|_| {
        err_response_json(
            ErrorCode::KeystoreUnavailable,
            "ffi-panic",
            "panic caught across FFI boundary",
        )
    })
}

/// Executes Decision A2 3-word wallet backup verification quiz across FFI.
///
/// # Safety
/// `handle` must be a live `PcaRuntimeHandle` and all string pointers must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn pca_runtime_complete_backup_quiz(
    handle: *mut PcaRuntimeHandle,
    idx0: usize,
    idx1: usize,
    idx2: usize,
    w0: *const c_char,
    w1: *const c_char,
    w2: *const c_char,
    trace_utf8: *const c_char,
) -> *mut c_char {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return err_response_json(ErrorCode::KeystoreUnavailable, "ffi-null", "null handle");
        }
        // SAFETY: Validated non-null handle and caller-owned C strings.
        let trace_id = unsafe { cstr_to_str(trace_utf8) }.unwrap_or("ffi-quiz");
        let (Some(s0), Some(s1), Some(s2)) = (
            unsafe { cstr_to_str(w0) },
            unsafe { cstr_to_str(w1) },
            unsafe { cstr_to_str(w2) },
        ) else {
            return err_response_json(
                ErrorCode::WalletBackupRequired,
                trace_id,
                "invalid quiz word UTF-8",
            );
        };
        let h = unsafe { &*handle };
        let indices: [usize; WALLET_BACKUP_QUIZ_WORDS] = [idx0, idx1, idx2];
        let words: [&str; WALLET_BACKUP_QUIZ_WORDS] = [s0, s1, s2];
        let resp = match h.runtime.complete_backup_quiz(indices, words, trace_id) {
            Ok(state) => RuntimeCommandResponse::Ok {
                message: format!("{state:?}"),
            },
            Err(error) => RuntimeCommandResponse::Err { error },
        };
        json_to_cstr(serde_json::to_string(&resp).unwrap_or_default())
    }));
    outcome.unwrap_or_else(|_| {
        err_response_json(
            ErrorCode::KeystoreUnavailable,
            "ffi-panic",
            "panic caught across FFI boundary",
        )
    })
}

/// Provisions an independent Shop Treasury vault using OS CSPRNG (`getrandom`), enforcing
/// `shop_pubkey != personal_pubkey` and failing closed on Web with `KEYSTORE_UNAVAILABLE` (`SEC-P4S5-CODE-03`).
///
/// # Safety
/// `handle` must be a live `PcaRuntimeHandle` and string pointers must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn pca_runtime_provision_shop(
    handle: *mut PcaRuntimeHandle,
    initial_shop_pin_utf8: *const c_char,
    trace_utf8: *const c_char,
) -> *mut c_char {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return err_response_json(ErrorCode::KeystoreUnavailable, "ffi-null", "null handle");
        }
        // SAFETY: Validated non-null pointers from FFI caller.
        let trace_id = unsafe { cstr_to_str(trace_utf8) }.unwrap_or("ffi-provision-shop");
        let Some(pin_raw) = (unsafe { cstr_to_str(initial_shop_pin_utf8) }) else {
            return err_response_json(
                ErrorCode::PinLockedCooldown,
                trace_id,
                "invalid shop pin UTF-8",
            );
        };
        let mut pin_buf = pin_raw.to_string();
        let h = unsafe { &*handle };
        let entropy = OsCsprngEntropy;
        let resp = match h.runtime.provision_shop_account(&entropy, &pin_buf, trace_id) {
            Ok(pubkey) => RuntimeCommandResponse::Ok { message: pubkey },
            Err(error) => RuntimeCommandResponse::Err { error },
        };
        pin_buf.zeroize();
        json_to_cstr(serde_json::to_string(&resp).unwrap_or_default())
    }));
    outcome.unwrap_or_else(|_| {
        err_response_json(
            ErrorCode::KeystoreUnavailable,
            "ffi-panic",
            "panic caught across FFI boundary",
        )
    })
}

/// Retrieves the dedicated Shop vault's 12 recovery words JSON array (`{"status":"ok","words":[...]}`),
/// strictly PIN-gated once Shop is `Active`, zeroizing intermediate JSON buffers (`SEC-P4S5-CODE-03`).
///
/// # Safety
/// `handle` must be a live `PcaRuntimeHandle` and `trace_utf8` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn pca_runtime_get_shop_backup_words_json(
    handle: *mut PcaRuntimeHandle,
    trace_utf8: *const c_char,
) -> *mut c_char {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return err_response_json(ErrorCode::KeystoreUnavailable, "ffi-null", "null handle");
        }
        // SAFETY: Validated non-null handle and caller-owned C string.
        let trace_id = unsafe { cstr_to_str(trace_utf8) }.unwrap_or("ffi-shop-words");
        let h = unsafe { &*handle };
        match h.runtime.security().shop_wallet_words_for_backup(trace_id) {
            Ok(words) => {
                let payload = serde_json::to_string(&BackupWordsJson {
                    status: "ok",
                    words: words.words(),
                })
                .unwrap_or_default();
                json_to_cstr(payload)
            }
            Err(error) => {
                let resp = RuntimeCommandResponse::Err { error };
                json_to_cstr(serde_json::to_string(&resp).unwrap_or_default())
            }
        }
    }));
    outcome.unwrap_or_else(|_| {
        err_response_json(
            ErrorCode::KeystoreUnavailable,
            "ffi-panic",
            "panic caught across FFI boundary",
        )
    })
}

/// Executes Decision A2 3-word backup quiz for the dedicated Shop vault across FFI, returning
/// `{"status":"ok","state":"ACTIVE"}` and promoting `self.shop_wallet` reserved handles (`SEC-P4S5-CODE-03`).
///
/// # Safety
/// `handle` must be a live `PcaRuntimeHandle` and all string pointers must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn pca_runtime_complete_shop_backup_quiz(
    handle: *mut PcaRuntimeHandle,
    indices_json_utf8: *const c_char,
    words_json_utf8: *const c_char,
    trace_utf8: *const c_char,
) -> *mut c_char {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return err_response_json(ErrorCode::KeystoreUnavailable, "ffi-null", "null handle");
        }
        // SAFETY: Validated non-null handle and caller-owned C strings.
        let trace_id = unsafe { cstr_to_str(trace_utf8) }.unwrap_or("ffi-shop-quiz");
        let Some(indices_str) = (unsafe { cstr_to_str(indices_json_utf8) }) else {
            return err_response_json(
                ErrorCode::WalletBackupRequired,
                trace_id,
                "invalid shop quiz indices UTF-8",
            );
        };
        let Some(words_str) = (unsafe { cstr_to_str(words_json_utf8) }) else {
            return err_response_json(
                ErrorCode::WalletBackupRequired,
                trace_id,
                "invalid shop quiz words UTF-8",
            );
        };
        let Ok(indices) = serde_json::from_str::<[usize; WALLET_BACKUP_QUIZ_WORDS]>(indices_str)
        else {
            return err_response_json(
                ErrorCode::WalletBackupRequired,
                trace_id,
                "malformed shop quiz indices JSON (expected [usize; 3])",
            );
        };
        let Ok(mut words_vec) = serde_json::from_str::<Vec<String>>(words_str) else {
            return err_response_json(
                ErrorCode::WalletBackupRequired,
                trace_id,
                "malformed shop quiz words JSON (expected [string; 3])",
            );
        };
        if words_vec.len() != WALLET_BACKUP_QUIZ_WORDS {
            for w in &mut words_vec {
                w.zeroize();
            }
            return err_response_json(
                ErrorCode::WalletBackupRequired,
                trace_id,
                "shop quiz words JSON must contain exactly 3 words",
            );
        }
        let h = unsafe { &*handle };
        let word_refs: [&str; WALLET_BACKUP_QUIZ_WORDS] = [
            words_vec[0].as_str(),
            words_vec[1].as_str(),
            words_vec[2].as_str(),
        ];
        let result = h
            .runtime
            .complete_shop_backup_quiz(indices, word_refs, trace_id);
        for w in &mut words_vec {
            w.zeroize();
        }
        match result {
            Ok(state) => match serde_json::to_string(&ShopBackupQuizResponseJson {
                status: "ok",
                state,
            }) {
                Ok(payload) => json_to_cstr(payload),
                Err(_) => err_response_json(
                    ErrorCode::KeystoreUnavailable,
                    trace_id,
                    "failed to serialize shop backup quiz state",
                ),
            },
            Err(error) => {
                let resp = RuntimeCommandResponse::Err { error };
                json_to_cstr(serde_json::to_string(&resp).unwrap_or_default())
            }
        }
    }));
    outcome.unwrap_or_else(|_| {
        err_response_json(
            ErrorCode::KeystoreUnavailable,
            "ffi-panic",
            "panic caught across FFI boundary",
        )
    })
}

/// Dispatches any typed `RuntimeCommand` JSON payload into `AppRuntime::execute_command`.
///
/// # Safety
/// `handle` must be a live `PcaRuntimeHandle` and string pointers must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn pca_runtime_dispatch_json(
    handle: *mut PcaRuntimeHandle,
    cmd_json_utf8: *const c_char,
    trace_utf8: *const c_char,
) -> *mut c_char {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return err_response_json(ErrorCode::KeystoreUnavailable, "ffi-null", "null handle");
        }
        // SAFETY: Validated non-null handle and caller-owned C strings.
        let trace_id = unsafe { cstr_to_str(trace_utf8) }.unwrap_or("ffi-dispatch");
        let Some(cmd_str) = (unsafe { cstr_to_str(cmd_json_utf8) }) else {
            return err_response_json(
                ErrorCode::WalletInvoiceMalformed,
                trace_id,
                "invalid command JSON UTF-8",
            );
        };
        let Ok(cmd) = serde_json::from_str::<RuntimeCommand>(cmd_str) else {
            return err_response_json(
                ErrorCode::WalletInvoiceMalformed,
                trace_id,
                "malformed RuntimeCommand JSON",
            );
        };
        let h = unsafe { &*handle };
        let resp = h.runtime.execute_command(cmd, trace_id);
        json_to_cstr(serde_json::to_string(&resp).unwrap_or_default())
    }));
    outcome.unwrap_or_else(|_| {
        err_response_json(
            ErrorCode::KeystoreUnavailable,
            "ffi-panic",
            "panic caught across FFI boundary",
        )
    })
}

/// Projects a read-only Wallet Snapshot JSON envelope (`backup_state`, `balance_sats`,
/// `fiat_currency`, `sats_per_fiat_major_x100`, `community_name`, Zero-GPS `city_weather_code`,
/// and `activities`).
///
/// # Safety
/// `handle` must be a live `PcaRuntimeHandle` and `trace_utf8` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn pca_runtime_query_wallet_snapshot_json(
    handle: *mut PcaRuntimeHandle,
    trace_utf8: *const c_char,
) -> *mut c_char {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return err_response_json(ErrorCode::KeystoreUnavailable, "ffi-null", "null handle");
        }
        // SAFETY: Validated non-null handle and caller-owned C string.
        let trace_id = unsafe { cstr_to_str(trace_utf8) }.unwrap_or("ffi-wallet-snapshot");
        let h = unsafe { &*handle };
        let wallet = h.runtime.query_wallet_snapshot();
        match serde_json::to_string(&WalletSnapshotResponseJson {
            status: "ok",
            wallet,
        }) {
            Ok(payload) => json_to_cstr(payload),
            Err(_) => err_response_json(
                ErrorCode::KeystoreUnavailable,
                trace_id,
                "failed to serialize wallet snapshot",
            ),
        }
    }));
    outcome.unwrap_or_else(|_| {
        err_response_json(
            ErrorCode::KeystoreUnavailable,
            "ffi-panic",
            "panic caught across FFI boundary",
        )
    })
}

/// Projects a read-only Townsquare feed JSON envelope strictly isolated to a single `RelayScope`
/// (`"local_community"` or `"public_international"`), returning `{"status":"ok","events":[...]}`.
///
/// # Safety
/// `handle` must be a live `PcaRuntimeHandle` and string pointers must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn pca_runtime_query_townsquare_feed_json(
    handle: *mut PcaRuntimeHandle,
    scope_utf8: *const c_char,
    trace_utf8: *const c_char,
) -> *mut c_char {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return err_response_json(ErrorCode::KeystoreUnavailable, "ffi-null", "null handle");
        }
        // SAFETY: Validated non-null handle and caller-owned C strings.
        let trace_id = unsafe { cstr_to_str(trace_utf8) }.unwrap_or("ffi-townsquare-feed");
        let Some(scope_raw) = (unsafe { cstr_to_str(scope_utf8) }) else {
            return err_response_json(
                ErrorCode::RelayScopeLeakBlocked,
                trace_id,
                "invalid scope UTF-8",
            );
        };
        let Some(scope) = parse_relay_scope_compat(scope_raw) else {
            return err_response_json(
                ErrorCode::RelayScopeLeakBlocked,
                trace_id,
                "invalid relay scope (expected local_community or public_international)",
            );
        };
        let h = unsafe { &*handle };
        let events = h.runtime.query_townsquare_feed(scope);
        match serde_json::to_string(&TownsquareFeedResponseJson {
            status: "ok",
            events,
        }) {
            Ok(payload) => json_to_cstr(payload),
            Err(_) => err_response_json(
                ErrorCode::KeystoreUnavailable,
                trace_id,
                "failed to serialize townsquare feed",
            ),
        }
    }));
    outcome.unwrap_or_else(|_| {
        err_response_json(
            ErrorCode::KeystoreUnavailable,
            "ffi-panic",
            "panic caught across FFI boundary",
        )
    })
}

/// Projects a read-only Profile & Multi-Community state JSON envelope:
/// `{"status":"ok","personal_profile":{...},"shop_profile":{...},"active_community":{...},"communities":[...]}`.
///
/// # Safety
/// `handle` must be a live `PcaRuntimeHandle` and `trace_utf8` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn pca_runtime_query_profile_state_json(
    handle: *mut PcaRuntimeHandle,
    trace_utf8: *const c_char,
) -> *mut c_char {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return err_response_json(ErrorCode::KeystoreUnavailable, "ffi-null", "null handle");
        }
        // SAFETY: Validated non-null handle and caller-owned C string.
        let trace_id = unsafe { cstr_to_str(trace_utf8) }.unwrap_or("ffi-profile-state");
        let h = unsafe { &*handle };
        let snap = h.runtime.query_profile_state();
        match serde_json::to_string(&ProfileStateResponseJson {
            status: "ok",
            personal_profile: snap.personal_profile,
            shop_profile: snap.shop_profile,
            active_community: snap.active_community,
            communities: snap.communities,
            synced_profiles: snap.synced_profiles,
            platform_lnurl_domain: snap.platform_lnurl_domain,
            optional_community_alias_domain: snap.optional_community_alias_domain,
        }) {
            Ok(payload) => json_to_cstr(payload),
            Err(_) => err_response_json(
                ErrorCode::KeystoreUnavailable,
                trace_id,
                "failed to serialize profile state",
            ),
        }
    }));
    outcome.unwrap_or_else(|_| {
        err_response_json(
            ErrorCode::KeystoreUnavailable,
            "ffi-panic",
            "panic caught across FFI boundary",
        )
    })
}

/// Projects a read-only volatile NIP-17 private DMs JSON envelope: `{"status":"ok","dms":[...]}`.
///
/// # Safety
/// `handle` must be a live `PcaRuntimeHandle` and `trace_utf8` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn pca_runtime_query_private_dms_json(
    handle: *mut PcaRuntimeHandle,
    trace_utf8: *const c_char,
) -> *mut c_char {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return err_response_json(ErrorCode::KeystoreUnavailable, "ffi-null", "null handle");
        }
        // SAFETY: Validated non-null handle and caller-owned C string.
        let trace_id = unsafe { cstr_to_str(trace_utf8) }.unwrap_or("ffi-private-dms");
        let h = unsafe { &*handle };
        let dms = h.runtime.query_private_dms();
        match serde_json::to_string(&PrivateDmsResponseJson { status: "ok", dms }) {
            Ok(payload) => json_to_cstr(payload),
            Err(_) => err_response_json(
                ErrorCode::KeystoreUnavailable,
                trace_id,
                "failed to serialize private DMs",
            ),
        }
    }));
    outcome.unwrap_or_else(|_| {
        err_response_json(
            ErrorCode::KeystoreUnavailable,
            "ffi-panic",
            "panic caught across FFI boundary",
        )
    })
}

/// Projects read-only active-community NIP-99 (`kind: 30402`) Market Listings:
/// `{"status":"ok","listings":[...]}`.
///
/// # Safety
/// `handle` must be a live `PcaRuntimeHandle` and `trace_utf8` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn pca_runtime_query_market_listings_json(
    handle: *mut PcaRuntimeHandle,
    trace_utf8: *const c_char,
) -> *mut c_char {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return err_response_json(ErrorCode::KeystoreUnavailable, "ffi-null", "null handle");
        }
        // SAFETY: Validated non-null handle and caller-owned C string.
        let trace_id = unsafe { cstr_to_str(trace_utf8) }.unwrap_or("ffi-market-listings");
        let h = unsafe { &*handle };
        let listings = h.runtime.query_market_listings();
        match serde_json::to_string(&MarketListingsResponseJson {
            status: "ok",
            listings,
        }) {
            Ok(payload) => json_to_cstr(payload),
            Err(_) => err_response_json(
                ErrorCode::KeystoreUnavailable,
                trace_id,
                "failed to serialize market listings",
            ),
        }
    }));
    outcome.unwrap_or_else(|_| {
        err_response_json(
            ErrorCode::KeystoreUnavailable,
            "ffi-panic",
            "panic caught across FFI boundary",
        )
    })
}

/// Test-harness-only incoming settled sats helper for deterministic host parity tests.
/// Strictly absent from production default-feature builds!
///
/// # Safety
/// `handle` must be a live `PcaRuntimeHandle` and string pointers must be valid NUL-terminated UTF-8 C strings.
#[cfg(feature = "test-ffi-harness")]
#[no_mangle]
pub unsafe extern "C" fn pca_runtime_credit_settled_receive_for_test(
    handle: *mut PcaRuntimeHandle,
    idempotency_key_utf8: *const c_char,
    label_utf8: *const c_char,
    amount_sats: u64,
    trace_utf8: *const c_char,
) -> *mut c_char {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return err_response_json(ErrorCode::KeystoreUnavailable, "ffi-null", "null handle");
        }
        // SAFETY: Validated non-null handle and caller-owned C strings.
        let trace_id = unsafe { cstr_to_str(trace_utf8) }.unwrap_or("ffi-credit-test");
        let Some(idem_key) = (unsafe { cstr_to_str(idempotency_key_utf8) }) else {
            return err_response_json(
                ErrorCode::WalletInvoiceMalformed,
                trace_id,
                "invalid idempotency_key UTF-8",
            );
        };
        let label = unsafe { cstr_to_str(label_utf8) }.unwrap_or("");
        let h = unsafe { &*handle };
        let resp = match h
            .runtime
            .credit_settled_receive(idem_key, label, amount_sats, trace_id)
        {
            Ok(receipt) => match serde_json::to_string(&receipt) {
                Ok(msg) => RuntimeCommandResponse::Ok { message: msg },
                Err(_) => RuntimeCommandResponse::Err {
                    error: DomainError::new(
                        ErrorCode::KeystoreUnavailable,
                        "app-runtime::ffi_cabi",
                        trace_id,
                    )
                    .with_detail("failed to encode PaymentReceipt JSON"),
                },
            },
            Err(error) => RuntimeCommandResponse::Err { error },
        };
        json_to_cstr(serde_json::to_string(&resp).unwrap_or_default())
    }));
    outcome.unwrap_or_else(|_| {
        err_response_json(
            ErrorCode::KeystoreUnavailable,
            "ffi-panic",
            "panic caught across FFI boundary",
        )
    })
}

/// Test-harness-only settlement mode setter for deterministic offline pending/reconciliation parity tests.
/// Strictly absent from production default-feature builds (`SEC-P4S3-01`)!
///
/// # Safety
/// `handle` must be a live `PcaRuntimeHandle` and `trace_utf8` must be a valid NUL-terminated UTF-8 C string.
#[cfg(feature = "test-ffi-harness")]
#[no_mangle]
pub unsafe extern "C" fn pca_runtime_set_settlement_mode_for_test(
    handle: *mut PcaRuntimeHandle,
    mode: u8,
    trace_utf8: *const c_char,
) -> *mut c_char {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return err_response_json(ErrorCode::KeystoreUnavailable, "ffi-null", "null handle");
        }
        // SAFETY: Validated non-null handle and caller-owned C string.
        let trace_id = unsafe { cstr_to_str(trace_utf8) }.unwrap_or("ffi-settlement-mode");
        let parsed_mode = match mode {
            0 => SparkSettlementMode::Immediate,
            1 => SparkSettlementMode::PendingThenSettle,
            2 => SparkSettlementMode::PendingThenFail,
            _ => {
                return err_response_json(
                    ErrorCode::WalletInvoiceMalformed,
                    trace_id,
                    "unknown SparkSettlementMode (expected 0=Immediate, 1=PendingThenSettle, 2=PendingThenFail)",
                );
            }
        };
        let h = unsafe { &*handle };
        h.runtime.set_wallet_settlement_mode_for_test(parsed_mode);
        let resp = RuntimeCommandResponse::Ok {
            message: format!("{parsed_mode:?}"),
        };
        json_to_cstr(serde_json::to_string(&resp).unwrap_or_default())
    }));
    outcome.unwrap_or_else(|_| {
        err_response_json(
            ErrorCode::KeystoreUnavailable,
            "ffi-panic",
            "panic caught across FFI boundary",
        )
    })
}

/// Drops the `AppRuntime` handle, immediately zeroizing any loaded in-memory vault keys and volatile wallet state.
///
/// # Safety
/// `handle` must originate from `pca_runtime_new*` and must not be dropped more than once.
#[no_mangle]
pub unsafe extern "C" fn pca_runtime_drop(handle: *mut PcaRuntimeHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return;
        }
        // SAFETY: Caller transfers ownership back from `pca_runtime_new*`.
        let h = unsafe { Box::from_raw(handle) };
        h.runtime.wipe_all_volatile_state();
        drop(h);
    }));
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::ffi::CString;

    unsafe fn read_and_free(ptr: *mut c_char) -> serde_json::Value {
        assert!(!ptr.is_null());
        let s = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        unsafe { pca_runtime_free_string(ptr) };
        serde_json::from_str(&s).unwrap()
    }

    #[test]
    fn ffi_query_wallet_snapshot_returns_zero_gps_json_and_handles_null() {
        let trace = CString::new("t-ffi-snap").unwrap();

        // Null handle fails closed cleanly
        let null_resp = unsafe {
            read_and_free(pca_runtime_query_wallet_snapshot_json(
                std::ptr::null_mut(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(null_resp["status"], "err");
        assert_eq!(null_resp["error"]["code"], "KEYSTORE_UNAVAILABLE");

        // Live native handle returns exact expected snapshot contract
        let handle = pca_runtime_new(0);
        assert!(!handle.is_null());
        let snap = unsafe {
            read_and_free(pca_runtime_query_wallet_snapshot_json(
                handle,
                trace.as_ptr(),
            ))
        };
        assert_eq!(snap["status"], "ok");
        assert_eq!(snap["wallet"]["backup_state"], "LOCKED_UNBACKED");
        assert_eq!(snap["wallet"]["balance_sats"], 0);
        assert_eq!(snap["wallet"]["available_balance_sats"], 0);
        assert_eq!(snap["wallet"]["fiat_currency"], "KES");
        assert_eq!(snap["wallet"]["sats_per_fiat_major_x100"], 1000);
        assert!(snap["wallet"]["rate_fetched_at_unix"].as_i64().unwrap() > 0);
        assert!(
            snap["wallet"]["now_unix"].as_i64().unwrap()
                >= snap["wallet"]["rate_fetched_at_unix"].as_i64().unwrap()
        );
        #[cfg(feature = "live-network")]
        assert_eq!(snap["wallet"]["community_name"], "Kijiji");
        #[cfg(not(feature = "live-network"))]
        assert_eq!(snap["wallet"]["community_name"], "Kijiji Community");
        assert_eq!(snap["wallet"]["city_weather_code"], "rainy");
        assert_eq!(snap["wallet"]["activities"].as_array().unwrap().len(), 0);

        unsafe { pca_runtime_drop(handle) };
    }

    #[cfg(feature = "test-ffi-harness")]
    #[test]
    fn ffi_test_harness_end_to_end_credit_send_and_wallet_snapshot() {
        let handle = pca_runtime_new_with_virtual_clock(0, 1_700_000_000);
        assert!(!handle.is_null());
        let trace = CString::new("t-ffi-e2e").unwrap();
        let pin = CString::new("246810").unwrap();

        let prov = unsafe {
            read_and_free(pca_runtime_provision_native(
                handle,
                pin.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(prov["status"], "ok");

        let words_resp =
            unsafe { read_and_free(pca_runtime_get_backup_words_json(handle, trace.as_ptr())) };
        let words: Vec<String> = words_resp["words"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let w0 = CString::new(words[0].as_str()).unwrap();
        let w1 = CString::new(words[5].as_str()).unwrap();
        let w2 = CString::new(words[11].as_str()).unwrap();
        let quiz = unsafe {
            read_and_free(pca_runtime_complete_backup_quiz(
                handle,
                0,
                5,
                11,
                w0.as_ptr(),
                w1.as_ptr(),
                w2.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(quiz["status"], "ok");

        let idem = CString::new("ffi-in-1").unwrap();
        let lbl = CString::new("Demo Market Settlement").unwrap();
        let credit = unsafe {
            read_and_free(pca_runtime_credit_settled_receive_for_test(
                handle,
                idem.as_ptr(),
                lbl.as_ptr(),
                124_500,
                trace.as_ptr(),
            ))
        };
        assert_eq!(credit["status"], "ok");

        let unlock_cmd = CString::new(r#"{"command":"unlock_spend_pin","pin":"246810"}"#).unwrap();
        let unlock = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                unlock_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(unlock["status"], "ok");

        let send_cmd = CString::new(
            r#"{"command":"execute_send_payment","idempotency_key":"ffi-send-1","target":"mama@kibera.example","amount_sats":4500,"label":"Mama Grace"}"#,
        )
        .unwrap();
        let send = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                send_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(send["status"], "ok");

        let snap = unsafe {
            read_and_free(pca_runtime_query_wallet_snapshot_json(
                handle,
                trace.as_ptr(),
            ))
        };
        assert_eq!(snap["status"], "ok");
        assert_eq!(snap["wallet"]["backup_state"], "ACTIVE");
        assert_eq!(snap["wallet"]["balance_sats"], 120_000);
        assert_eq!(snap["wallet"]["available_balance_sats"], 120_000);
        assert_eq!(snap["wallet"]["rate_fetched_at_unix"], 1_700_000_000);
        assert_eq!(snap["wallet"]["now_unix"], 1_700_000_000);
        assert_eq!(snap["wallet"]["activities"].as_array().unwrap().len(), 2);

        // Advance authoritative virtual clock and assert now_unix moves while rate_fetched_at_unix stays anchored
        assert_eq!(unsafe { pca_runtime_advance_virtual_clock(handle, 45) }, 1);
        let snap_later = unsafe {
            read_and_free(pca_runtime_query_wallet_snapshot_json(
                handle,
                trace.as_ptr(),
            ))
        };
        assert_eq!(snap_later["wallet"]["rate_fetched_at_unix"], 1_700_000_000);
        assert_eq!(snap_later["wallet"]["now_unix"], 1_700_000_045);

        // Verify pca_runtime_set_settlement_mode_for_test guards null handle & invalid mode, then exercises pending->settle & pending->fail
        let null_mode = unsafe {
            read_and_free(pca_runtime_set_settlement_mode_for_test(
                std::ptr::null_mut(),
                1,
                trace.as_ptr(),
            ))
        };
        assert_eq!(null_mode["status"], "err");
        assert_eq!(null_mode["error"]["code"], "KEYSTORE_UNAVAILABLE");

        let bad_mode = unsafe {
            read_and_free(pca_runtime_set_settlement_mode_for_test(
                handle,
                3,
                trace.as_ptr(),
            ))
        };
        assert_eq!(bad_mode["status"], "err");
        assert_eq!(bad_mode["error"]["code"], "WALLET_INVOICE_MALFORMED");

        let set_pend = unsafe {
            read_and_free(pca_runtime_set_settlement_mode_for_test(
                handle,
                1,
                trace.as_ptr(),
            ))
        };
        assert_eq!(set_pend["status"], "ok");

        let send_pend_cmd = CString::new(
            r#"{"command":"execute_send_payment","idempotency_key":"ffi-pend-1","target":"spark1qpzry9x8gf2tvdw0s3jn54khce6mua7l","amount_sats":5000,"label":"Coop Escrow"}"#,
        )
        .unwrap();
        let send_pend = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                send_pend_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(send_pend["status"], "ok");
        let pend_receipt: serde_json::Value =
            serde_json::from_str(send_pend["message"].as_str().unwrap()).unwrap();
        assert_eq!(pend_receipt["status"], "PENDING_VERIFICATION");

        let snap_pend = unsafe {
            read_and_free(pca_runtime_query_wallet_snapshot_json(
                handle,
                trace.as_ptr(),
            ))
        };
        assert_eq!(snap_pend["wallet"]["balance_sats"], 120_000);
        assert_eq!(snap_pend["wallet"]["available_balance_sats"], 115_000);

        let rec_cmd = CString::new(
            r#"{"command":"reconcile_pending_payment","idempotency_key":"ffi-pend-1"}"#,
        )
        .unwrap();
        let rec = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                rec_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(rec["status"], "ok");
        let rec_receipt: serde_json::Value =
            serde_json::from_str(rec["message"].as_str().unwrap()).unwrap();
        assert_eq!(rec_receipt["status"], "SETTLED");

        let snap_settled = unsafe {
            read_and_free(pca_runtime_query_wallet_snapshot_json(
                handle,
                trace.as_ptr(),
            ))
        };
        assert_eq!(snap_settled["wallet"]["balance_sats"], 115_000);
        assert_eq!(snap_settled["wallet"]["available_balance_sats"], 115_000);

        // Mode 2 (PendingThenFail) reserves available_balance_sats then releases on DefinitelyFailed
        let set_fail = unsafe {
            read_and_free(pca_runtime_set_settlement_mode_for_test(
                handle,
                2,
                trace.as_ptr(),
            ))
        };
        assert_eq!(set_fail["status"], "ok");
        let send_fail_cmd = CString::new(
            r#"{"command":"execute_send_payment","idempotency_key":"ffi-pend-fail","target":"spark1qpzry9x8gf2tvdw0s3jn54khce6mua7l","amount_sats":3000,"label":"Timeout Stall"}"#,
        )
        .unwrap();
        let send_fail = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                send_fail_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(send_fail["status"], "ok");
        let rec_fail_cmd = CString::new(
            r#"{"command":"reconcile_pending_payment","idempotency_key":"ffi-pend-fail"}"#,
        )
        .unwrap();
        let rec_fail = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                rec_fail_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(rec_fail["status"], "ok");
        let fail_receipt: serde_json::Value =
            serde_json::from_str(rec_fail["message"].as_str().unwrap()).unwrap();
        assert_eq!(fail_receipt["status"], "DEFINITELY_FAILED");
        let snap_after_fail = unsafe {
            read_and_free(pca_runtime_query_wallet_snapshot_json(
                handle,
                trace.as_ptr(),
            ))
        };
        assert_eq!(snap_after_fail["wallet"]["balance_sats"], 115_000);
        assert_eq!(snap_after_fail["wallet"]["available_balance_sats"], 115_000);

        // Reset back to Immediate (mode=0)
        let reset_imm = unsafe {
            read_and_free(pca_runtime_set_settlement_mode_for_test(
                handle,
                0,
                trace.as_ptr(),
            ))
        };
        assert_eq!(reset_imm["status"], "ok");

        unsafe { pca_runtime_drop(handle) };
    }

    #[cfg(feature = "test-ffi-harness")]
    #[test]
    fn ffi_slice4_backup_quiz_nip49_townsquare_feed_and_merchant_pos_cabi() {
        let handle = pca_runtime_new_with_virtual_clock(0, 1_700_000_000);
        assert!(!handle.is_null());
        let trace = CString::new("t-ffi-s4").unwrap();
        let pin = CString::new("246810").unwrap();
        let local_scope = CString::new("local_community").unwrap();
        let public_scope = CString::new("public_international").unwrap();
        let bad_scope = CString::new("evil_scope").unwrap();

        // Null handle & invalid scope fail closed on pca_runtime_query_townsquare_feed_json
        let null_feed = unsafe {
            read_and_free(pca_runtime_query_townsquare_feed_json(
                std::ptr::null_mut(),
                local_scope.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(null_feed["status"], "err");
        assert_eq!(null_feed["error"]["code"], "KEYSTORE_UNAVAILABLE");

        let bad_feed = unsafe {
            read_and_free(pca_runtime_query_townsquare_feed_json(
                handle,
                bad_scope.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(bad_feed["status"], "err");
        assert_eq!(bad_feed["error"]["code"], "RELAY_SCOPE_LEAK_BLOCKED");

        // Provision native vault
        let prov = unsafe {
            read_and_free(pca_runtime_provision_native(
                handle,
                pin.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(prov["status"], "ok");
        let shop_pubkey = prov["message"].as_str().unwrap().to_string();
        assert_eq!(shop_pubkey.len(), 64);

        // Generate 3 distinct 0..12 quiz indices via C-ABI dispatch
        let idx_cmd = CString::new(r#"{"command":"generate_backup_quiz_indices"}"#).unwrap();
        let idx_resp = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                idx_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(idx_resp["status"], "ok");
        let indices: Vec<usize> =
            serde_json::from_str(idx_resp["message"].as_str().unwrap()).unwrap();
        assert_eq!(indices.len(), 3);
        assert!(indices.iter().all(|&i| i < 12));
        assert_ne!(indices[0], indices[1]);
        assert_ne!(indices[1], indices[2]);
        assert_ne!(indices[0], indices[2]);

        // Fetch words & complete Decision A2 quiz using generated indices
        let words_resp =
            unsafe { read_and_free(pca_runtime_get_backup_words_json(handle, trace.as_ptr())) };
        let words: Vec<String> = words_resp["words"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let w0 = CString::new(words[indices[0]].as_str()).unwrap();
        let w1 = CString::new(words[indices[1]].as_str()).unwrap();
        let w2 = CString::new(words[indices[2]].as_str()).unwrap();
        let quiz = unsafe {
            read_and_free(pca_runtime_complete_backup_quiz(
                handle,
                indices[0],
                indices[1],
                indices[2],
                w0.as_ptr(),
                w1.as_ptr(),
                w2.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(quiz["status"], "ok");

        // Export NIP-49 card is PIN-gated once Active -> unlock -> succeeds with ncryptsec1...
        let export_cmd = CString::new(
            r#"{"command":"export_nostr_backup_card","passphrase":"strong-kibera-passphrase"}"#,
        )
        .unwrap();
        let export_locked = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                export_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(export_locked["status"], "err");
        assert_eq!(export_locked["error"]["code"], "PIN_LOCKED_COOLDOWN");

        let unlock_cmd = CString::new(r#"{"command":"unlock_spend_pin","pin":"246810"}"#).unwrap();
        let unlock = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                unlock_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(unlock["status"], "ok");

        let export_ok = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                export_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(export_ok["status"], "ok");
        assert!(export_ok["message"]
            .as_str()
            .unwrap()
            .starts_with("ncryptsec1"));

        // Publish LocalCommunity & PublicInternational posts and verify strict feed isolation + leak block
        let local_post_cmd = CString::new(
            r#"{"command":"publish_townsquare_post","scope":"local_community","channel_h":"discounts","content":"Fresh mangoes 15% off today!","discount_percent":15}"#,
        )
        .unwrap();
        // Default Neighbor role is denied merchant-gated `#discounts` fail-closed
        let local_post_denied = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                local_post_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(local_post_denied["status"], "err");
        assert_eq!(
            local_post_denied["error"]["code"],
            "RELAY_CHANNEL_ACL_DENIED"
        );
        // Promote test merchant account to VerifiedMerchant before posting to `#discounts`
        unsafe {
            let mut c_guard = (*handle).runtime.communities.lock().unwrap();
            let aid = c_guard.active_community_id.clone();
            for c in &mut c_guard.joined {
                if c.community_id == aid {
                    c.role = core_types::CommunityRole::VerifiedMerchant;
                }
            }
        }
        let local_post = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                local_post_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(local_post["status"], "ok");

        let pub_post_cmd = CString::new(
            r#"{"command":"publish_townsquare_post","scope":"public_international","content":"Hello Bitcoin circular economies worldwide!"}"#,
        )
        .unwrap();
        let pub_post = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                pub_post_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(pub_post["status"], "ok");

        let leak_cmd = CString::new(
            r#"{"command":"publish_townsquare_post","scope":"public_international","origin_scope":"local_community","content":"Private board note attempt"}"#,
        )
        .unwrap();
        let leak_resp = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                leak_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(leak_resp["status"], "err");
        assert_eq!(leak_resp["error"]["code"], "RELAY_SCOPE_LEAK_BLOCKED");

        // SEC-P4S4-09: discount_percent strictly rejected on PublicInternational scope
        let pub_disc_cmd = CString::new(
            r#"{"command":"publish_townsquare_post","scope":"public_international","content":"Global discount attempt","discount_percent":10}"#,
        )
        .unwrap();
        let pub_disc_resp = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                pub_disc_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(pub_disc_resp["status"], "err");
        assert_eq!(
            pub_disc_resp["error"]["code"],
            "MARKETPLACE_LISTING_TYPE_INVALID"
        );

        let local_feed = unsafe {
            read_and_free(pca_runtime_query_townsquare_feed_json(
                handle,
                local_scope.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(local_feed["status"], "ok");
        assert_eq!(local_feed["events"].as_array().unwrap().len(), 1);
        assert_eq!(
            local_feed["events"][0]["content"],
            "Fresh mangoes 15% off today!"
        );
        // CR-P4S4-05: canonical `["discount_pct", "15"]` tag emitted with zero redundant `discount_percent` tag
        let local_tags = local_feed["events"][0]["tags"].as_array().unwrap();
        assert!(local_tags
            .iter()
            .any(|t| t[0] == "discount_pct" && t[1] == "15"));
        assert!(!local_tags.iter().any(|t| t[0] == "discount_percent"));

        let public_feed = unsafe {
            read_and_free(pca_runtime_query_townsquare_feed_json(
                handle,
                public_scope.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(public_feed["status"], "ok");
        assert_eq!(public_feed["events"].as_array().unwrap().len(), 1);
        assert_eq!(
            public_feed["events"][0]["content"],
            "Hello Bitcoin circular economies worldwide!"
        );

        // Staff pairing -> claim -> CashierPos invoice -> instant revoke -> blocked!
        let cashier_pk = "d".repeat(64);
        let issue_cmd = CString::new(format!(
            r#"{{"command":"issue_staff_pairing","shop_pubkey":"{shop_pubkey}","role":"cashier_pos"}}"#
        ))
        .unwrap();
        let issue = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                issue_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(issue["status"], "ok");
        let pairing_code = issue["message"].as_str().unwrap();

        let claim_cmd = CString::new(format!(
            r#"{{"command":"claim_staff_pairing","pairing_code":"{pairing_code}","staff_pubkey":"{cashier_pk}"}}"#
        ))
        .unwrap();
        let claim = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                claim_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(claim["status"], "ok");

        let pos_cmd = CString::new(format!(
            r#"{{"command":"create_pos_invoice","shop_pubkey":"{shop_pubkey}","actor_role":"cashier_pos","staff_pubkey":"{cashier_pk}","amount_sats":3500}}"#
        ))
        .unwrap();
        let pos_ok = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                pos_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(pos_ok["status"], "ok");
        assert!(pos_ok["message"].as_str().unwrap().starts_with("lnbc35000n1p"));

        let revoke_cmd = CString::new(format!(
            r#"{{"command":"revoke_staff_delegation","shop_pubkey":"{shop_pubkey}","staff_pubkey":"{cashier_pk}","auto_pause_offers":true}}"#
        ))
        .unwrap();
        let revoke = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                revoke_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(revoke["status"], "ok");
        assert_eq!(revoke["message"], "0");

        let pos_revoked = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                pos_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(pos_revoked["status"], "err");
        assert_eq!(pos_revoked["error"]["code"], "MERCHANT_DELEGATION_REVOKED");

        // Owner alias `"merchant_owner"` (and `"verified_merchant"`) succeeds for matching shop_pubkey
        let owner_pos_cmd = CString::new(format!(
            r#"{{"command":"create_pos_invoice","shop_pubkey":"{shop_pubkey}","actor_role":"merchant_owner","amount_sats":4200}}"#
        ))
        .unwrap();
        let owner_pos = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                owner_pos_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(owner_pos["status"], "ok");
        assert!(owner_pos["message"]
            .as_str()
            .unwrap()
            .starts_with("lnbc42000n1p"));

        // SEC-P4S4-02 negative FFI checks: non-owner targeting a victim `shop_pubkey` fails closed with RELAY_MEMBERSHIP_DENIED
        let victim_shop_pubkey = "f".repeat(64);
        assert_ne!(victim_shop_pubkey, shop_pubkey);

        let spoof_owner_pos_cmd = CString::new(format!(
            r#"{{"command":"create_pos_invoice","shop_pubkey":"{victim_shop_pubkey}","actor_role":"merchant_owner","amount_sats":4200}}"#
        ))
        .unwrap();
        let spoof_owner_pos = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                spoof_owner_pos_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(spoof_owner_pos["status"], "err");
        assert_eq!(spoof_owner_pos["error"]["code"], "RELAY_MEMBERSHIP_DENIED");

        let spoof_issue_cmd = CString::new(format!(
            r#"{{"command":"issue_staff_pairing","shop_pubkey":"{victim_shop_pubkey}","role":"cashier_pos"}}"#
        ))
        .unwrap();
        let spoof_issue = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                spoof_issue_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(spoof_issue["status"], "err");
        assert_eq!(spoof_issue["error"]["code"], "RELAY_MEMBERSHIP_DENIED");

        let spoof_revoke_cmd = CString::new(format!(
            r#"{{"command":"revoke_staff_delegation","shop_pubkey":"{victim_shop_pubkey}","staff_pubkey":"{cashier_pk}","auto_pause_offers":true}}"#
        ))
        .unwrap();
        let spoof_revoke = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                spoof_revoke_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(spoof_revoke["status"], "err");
        assert_eq!(spoof_revoke["error"]["code"], "RELAY_MEMBERSHIP_DENIED");

        // LockAndWipeSession wipes feed & delegations cleanly
        let wipe_cmd = CString::new(r#"{"command":"lock_and_wipe_session"}"#).unwrap();
        let wipe = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                wipe_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(wipe["status"], "ok");
        let empty_local = unsafe {
            read_and_free(pca_runtime_query_townsquare_feed_json(
                handle,
                local_scope.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(empty_local["events"].as_array().unwrap().len(), 0);

        unsafe { pca_runtime_drop(handle) };
    }

    #[test]
    fn ffi_query_profile_state_and_private_dms_work_on_default_production_abi() {
        let trace = CString::new("t-ffi-s5").unwrap();

        // Null handles fail closed cleanly
        let null_prof = unsafe {
            read_and_free(pca_runtime_query_profile_state_json(
                std::ptr::null_mut(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(null_prof["status"], "err");
        assert_eq!(null_prof["error"]["code"], "KEYSTORE_UNAVAILABLE");

        let null_dms = unsafe {
            read_and_free(pca_runtime_query_private_dms_json(
                std::ptr::null_mut(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(null_dms["status"], "err");
        assert_eq!(null_dms["error"]["code"], "KEYSTORE_UNAVAILABLE");

        // Live native handle returns seeded Kijiji community & empty volatile DM list
        let handle = pca_runtime_new(0);
        assert!(!handle.is_null());

        let prof = unsafe {
            read_and_free(pca_runtime_query_profile_state_json(
                handle,
                trace.as_ptr(),
            ))
        };
        assert_eq!(prof["status"], "ok");
        #[cfg(feature = "live-network")]
        {
            assert_eq!(prof["active_community"]["community_id"], "");
            assert_eq!(prof["active_community"]["name"], "Kijiji");
            assert_eq!(prof["active_community"]["relay_url"], "");
            assert_eq!(prof["communities"].as_array().unwrap().len(), 0);
        }
        #[cfg(not(feature = "live-network"))]
        {
            assert_eq!(prof["active_community"]["community_id"], "kijiji-local");
            assert_eq!(prof["communities"].as_array().unwrap().len(), 1);
        }
        assert_eq!(prof["active_community"]["lnurl_domain"], "rindingvijk.com");
        assert_eq!(
            prof["platform_lnurl_domain"],
            core_types::DEFAULT_PLATFORM_LNURL_DOMAIN
        );
        assert!(prof["optional_community_alias_domain"].is_null());
        assert_eq!(prof["personal_profile"]["address_state"], "UNCLAIMED");
        assert_eq!(prof["shop_profile"]["address_state"], "UNCLAIMED");

        let dms = unsafe {
            read_and_free(pca_runtime_query_private_dms_json(
                handle,
                trace.as_ptr(),
            ))
        };
        assert_eq!(dms["status"], "ok");
        assert_eq!(dms["dms"].as_array().unwrap().len(), 0);

        unsafe { pca_runtime_drop(handle) };
    }

    #[test]
    fn ffi_shop_vault_cabi_strict_isolation_quiz_promotion_and_unlock_shop_pin() {
        let trace = CString::new("t-ffi-shop").unwrap();
        let personal_pin = CString::new("135790").unwrap();
        let shop_pin = CString::new("975310").unwrap();
        let indices_ok = CString::new("[0,5,11]").unwrap();
        let words_dummy = CString::new(r#"["a","b","c"]"#).unwrap();

        // 1. Null handles fail closed on all 3 new Shop C-ABI exports
        let null_prov = unsafe {
            read_and_free(pca_runtime_provision_shop(
                std::ptr::null_mut(),
                shop_pin.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(null_prov["status"], "err");
        assert_eq!(null_prov["error"]["code"], "KEYSTORE_UNAVAILABLE");

        let null_words = unsafe {
            read_and_free(pca_runtime_get_shop_backup_words_json(
                std::ptr::null_mut(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(null_words["status"], "err");
        assert_eq!(null_words["error"]["code"], "KEYSTORE_UNAVAILABLE");

        let null_quiz = unsafe {
            read_and_free(pca_runtime_complete_shop_backup_quiz(
                std::ptr::null_mut(),
                indices_ok.as_ptr(),
                words_dummy.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(null_quiz["status"], "err");
        assert_eq!(null_quiz["error"]["code"], "KEYSTORE_UNAVAILABLE");

        // 2. Web handle strictly refuses pca_runtime_provision_shop with KEYSTORE_UNAVAILABLE
        let web_handle = pca_runtime_new(1);
        let web_prov = unsafe {
            read_and_free(pca_runtime_provision_shop(
                web_handle,
                shop_pin.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(web_prov["status"], "err");
        assert_eq!(web_prov["error"]["code"], "KEYSTORE_UNAVAILABLE");
        unsafe { pca_runtime_drop(web_handle) };

        // 3. Native handle: provision & activate Personal + unlock Personal PIN; Shop MUST fail closed!
        let handle = pca_runtime_new(0);
        let p_prov = unsafe {
            read_and_free(pca_runtime_provision_native(
                handle,
                personal_pin.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(p_prov["status"], "ok");
        let personal_pk = p_prov["message"].as_str().unwrap().to_string();

        let p_words_resp =
            unsafe { read_and_free(pca_runtime_get_backup_words_json(handle, trace.as_ptr())) };
        let p_words: Vec<String> = p_words_resp["words"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let pw0 = CString::new(p_words[0].as_str()).unwrap();
        let pw1 = CString::new(p_words[5].as_str()).unwrap();
        let pw2 = CString::new(p_words[11].as_str()).unwrap();
        let p_quiz = unsafe {
            read_and_free(pca_runtime_complete_backup_quiz(
                handle,
                0,
                5,
                11,
                pw0.as_ptr(),
                pw1.as_ptr(),
                pw2.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(p_quiz["status"], "ok");

        let p_unlock_cmd =
            CString::new(r#"{"command":"unlock_spend_pin","pin":"135790"}"#).unwrap();
        let p_unlock = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                p_unlock_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(p_unlock["status"], "ok");

        // Shop slot pubkey is null & Shop operations fail closed with KEYSTORE_UNAVAILABLE before provision_shop!
        let prof_before =
            unsafe { read_and_free(pca_runtime_query_profile_state_json(handle, trace.as_ptr())) };
        assert!(prof_before["shop_profile"]["pubkey_hex64"].is_null());

        let shop_words_unprov = unsafe {
            read_and_free(pca_runtime_get_shop_backup_words_json(
                handle,
                trace.as_ptr(),
            ))
        };
        assert_eq!(shop_words_unprov["status"], "err");
        assert_eq!(shop_words_unprov["error"]["code"], "KEYSTORE_UNAVAILABLE");

        let shop_byo_cmd = CString::new(
            r#"{"command":"set_custom_byo_lightning_address","slot":"shop","lud16":"stall@pay.kimbo.example"}"#,
        )
        .unwrap();
        let shop_byo_unprov = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                shop_byo_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(shop_byo_unprov["status"], "err");
        assert_eq!(shop_byo_unprov["error"]["code"], "KEYSTORE_UNAVAILABLE");

        // 4. Provision independent Shop vault -> distinct pubkey, reserve handle, get words, pass 3-word quiz!
        let s_prov = unsafe {
            read_and_free(pca_runtime_provision_shop(
                handle,
                shop_pin.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(s_prov["status"], "ok");
        let shop_pk = s_prov["message"].as_str().unwrap().to_string();
        assert_eq!(shop_pk.len(), 64);
        assert_ne!(shop_pk, personal_pk);

        let reserve_shop_cmd = CString::new(
            r#"{"command":"reserve_lightning_handle","slot":"shop","handle":"kibera_stall"}"#,
        )
        .unwrap();
        let res_shop = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                reserve_shop_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(res_shop["status"], "ok");

        let s_words_resp = unsafe {
            read_and_free(pca_runtime_get_shop_backup_words_json(
                handle,
                trace.as_ptr(),
            ))
        };
        assert_eq!(s_words_resp["status"], "ok");
        let s_words: Vec<String> = s_words_resp["words"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(s_words.len(), 12);

        // Malformed quiz JSON fails closed cleanly
        let bad_words = CString::new(r#"["only","two"]"#).unwrap();
        let bad_quiz = unsafe {
            read_and_free(pca_runtime_complete_shop_backup_quiz(
                handle,
                indices_ok.as_ptr(),
                bad_words.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(bad_quiz["status"], "err");
        assert_eq!(bad_quiz["error"]["code"], "WALLET_BACKUP_REQUIRED");

        // Correct 3-word Shop quiz returns {"status":"ok","state":"ACTIVE"} and promotes reserved Shop handle!
        let quiz_words_json =
            CString::new(serde_json::to_string(&[&s_words[0], &s_words[5], &s_words[11]]).unwrap())
                .unwrap();
        let s_quiz = unsafe {
            read_and_free(pca_runtime_complete_shop_backup_quiz(
                handle,
                indices_ok.as_ptr(),
                quiz_words_json.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(s_quiz["status"], "ok");
        assert_eq!(s_quiz["state"], "ACTIVE");

        let prof_active =
            unsafe { read_and_free(pca_runtime_query_profile_state_json(handle, trace.as_ptr())) };
        assert_eq!(prof_active["shop_profile"]["pubkey_hex64"], shop_pk);
        assert_eq!(
            prof_active["shop_profile"]["address_state"],
            "ACTIVE_SPARK_BOUND"
        );
        assert_eq!(
            prof_active["shop_profile"]["lud16"],
            "kibera_stall@rindingvijk.com"
        );

        // 5. Once Shop is Active: Shop words, active Shop handle rename, and Shop BYO are gated by SHOP PIN!
        let s_words_locked = unsafe {
            read_and_free(pca_runtime_get_shop_backup_words_json(
                handle,
                trace.as_ptr(),
            ))
        };
        assert_eq!(s_words_locked["status"], "err");
        assert_eq!(s_words_locked["error"]["code"], "PIN_LOCKED_COOLDOWN");

        let rename_shop_cmd = CString::new(
            r#"{"command":"reserve_lightning_handle","slot":"shop","handle":"kibera_stall_v2"}"#,
        )
        .unwrap();
        let ren_locked = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                rename_shop_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(ren_locked["status"], "err");
        assert_eq!(ren_locked["error"]["code"], "PIN_LOCKED_COOLDOWN");

        let byo_locked = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                shop_byo_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(byo_locked["status"], "err");
        assert_eq!(byo_locked["error"]["code"], "PIN_LOCKED_COOLDOWN");

        // Dispatch unlock_shop_spend_pin -> Shop words, active Shop rename, and Shop BYO all succeed!
        let s_unlock_cmd =
            CString::new(r#"{"command":"unlock_shop_spend_pin","pin":"975310"}"#).unwrap();
        let s_unlock = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                s_unlock_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(s_unlock["status"], "ok");

        let s_words_unlocked = unsafe {
            read_and_free(pca_runtime_get_shop_backup_words_json(
                handle,
                trace.as_ptr(),
            ))
        };
        assert_eq!(s_words_unlocked["status"], "ok");
        assert_eq!(s_words_unlocked["words"].as_array().unwrap().len(), 12);

        let ren_ok = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                rename_shop_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(ren_ok["status"], "ok");

        let byo_ok = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                shop_byo_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(byo_ok["status"], "ok");

        // Revert Shop BYO back to prior community handle ("kibera_stall_v2@rindingvijk.com") with 72h anti-swap stamp!
        let reset_shop_cmd = CString::new(
            r#"{"command":"reset_to_community_lightning_address","slot":"shop"}"#,
        )
        .unwrap();
        let reset_shop = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                reset_shop_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(reset_shop["status"], "ok");
        let reset_payload: serde_json::Value =
            serde_json::from_str(reset_shop["message"].as_str().unwrap()).unwrap();
        assert_eq!(reset_payload["state"], "ACTIVE_SPARK_BOUND");
        assert_eq!(reset_payload["lud16"], "kibera_stall_v2@rindingvijk.com");
        assert_eq!(reset_payload["payout_target_changed_recently"], true);

        unsafe { pca_runtime_drop(handle) };
    }

    #[test]
    fn ffi_query_market_listings_30402_null_guard_publish_replace_and_wipe() {
        let trace = CString::new("t-ffi-mkt").unwrap();

        // 1. Null handle fails closed with KEYSTORE_UNAVAILABLE
        let null_resp = unsafe {
            read_and_free(pca_runtime_query_market_listings_json(
                std::ptr::null_mut(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(null_resp["status"], "err");
        assert_eq!(null_resp["error"]["code"], "KEYSTORE_UNAVAILABLE");

        // 2. Provision native vault and verify empty initial list
        let handle = pca_runtime_new(0);
        assert!(!handle.is_null());
        let empty = unsafe {
            read_and_free(pca_runtime_query_market_listings_json(
                handle,
                trace.as_ptr(),
            ))
        };
        assert_eq!(empty["status"], "ok");
        assert_eq!(empty["listings"].as_array().unwrap().len(), 0);

        let pin = CString::new("246810").unwrap();
        let prov = unsafe {
            read_and_free(pca_runtime_provision_native(
                handle,
                pin.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(prov["status"], "ok");
        let personal_pk = prov["message"].as_str().unwrap().to_string();

        // Shop slot fails closed before provision_shop
        let shop_unprov_cmd = CString::new(
            r#"{"command":"publish_market_listing","slot":"shop","title":"Avocados","description":"Fresh","price_sats":3000,"price_amount_str":"300","currency":"KES","category":"Food & Groceries"}"#,
        )
        .unwrap();
        let shop_unprov = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                shop_unprov_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(shop_unprov["status"], "err");
        assert_eq!(shop_unprov["error"]["code"], "KEYSTORE_UNAVAILABLE");

        // Under live-network clean start, join a community first before publishing a local listing
        #[cfg(feature = "live-network")]
        {
            let join_cmd = CString::new(format!(
                r#"{{"command":"join_community_with_invite","relay_url":"wss://kilifi.circular.example","invite_code":"{}"}}"#,
                crate::DEFAULT_KILIFI_INVITE_CODE
            ))
            .unwrap();
            let join_resp = unsafe {
                read_and_free(pca_runtime_dispatch_json(
                    handle,
                    join_cmd.as_ptr(),
                    trace.as_ptr(),
                ))
            };
            assert_eq!(join_resp["status"], "ok");
        }

        // Publish valid member_p2p listing
        let pub_cmd = CString::new(format!(
            r#"{{"command":"publish_market_listing","listing_id":"lst_avocados","title":"Fresh Hass Avocados","description":"Picked today at Kimbo Stall 4","price_sats":3000,"price_amount_str":"300","currency":"KES","category":"Food & Groceries","discount_label":"-10% Sats Deal","image_ref":"blossom://{}"}}"#,
            "a".repeat(64)
        ))
        .unwrap();
        let pub_resp = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                pub_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(pub_resp["status"], "ok");

        let queried = unsafe {
            read_and_free(pca_runtime_query_market_listings_json(
                handle,
                trace.as_ptr(),
            ))
        };
        assert_eq!(queried["status"], "ok");
        let arr = queried["listings"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["listing_id"], "lst_avocados");
        assert_eq!(arr[0]["author_pubkey"], personal_pk);
        assert_eq!(arr[0]["price_sats"], 3000);
        assert_eq!(arr[0]["event"]["kind"], 30402);

        // Update same listing_id replaces existing entry (still 1 listing!)
        let upd_cmd = CString::new(
            r#"{"command":"publish_market_listing","listing_id":"lst_avocados","title":"Fresh Hass Avocados","description":"Updated price","price_sats":2500,"price_amount_str":"250","currency":"KES","category":"Food & Groceries"}"#,
        )
        .unwrap();
        let upd_resp = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                upd_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(upd_resp["status"], "ok");

        let queried2 = unsafe {
            read_and_free(pca_runtime_query_market_listings_json(
                handle,
                trace.as_ptr(),
            ))
        };
        assert_eq!(queried2["listings"].as_array().unwrap().len(), 1);
        assert_eq!(queried2["listings"][0]["price_sats"], 2500);

        // LockAndWipeSession wipes market listings cleanly
        let wipe_cmd = CString::new(r#"{"command":"lock_and_wipe_session"}"#).unwrap();
        let _ = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                handle,
                wipe_cmd.as_ptr(),
                trace.as_ptr(),
            ))
        };
        let after_wipe = unsafe {
            read_and_free(pca_runtime_query_market_listings_json(
                handle,
                trace.as_ptr(),
            ))
        };
        assert_eq!(after_wipe["listings"].as_array().unwrap().len(), 0);

        unsafe { pca_runtime_drop(handle) };
    }

    #[test]
    fn ffi_m21_configure_native_storage_round_trip_and_web_reject_via_dispatch_json() {
        struct FfiSandboxDir(std::path::PathBuf);
        impl Drop for FfiSandboxDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let sandbox_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target")
            .join("m21-test-sandboxes")
            .join(format!("ffi-cabi-m21-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sandbox_root);
        std::fs::create_dir_all(&sandbox_root).unwrap();
        let sandbox = FfiSandboxDir(sandbox_root);
        let db_path = sandbox.0.join("cabi_client.db");
        let msk_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let trace = CString::new("t-ffi-m21").unwrap();

        let cfg_payload = serde_json::json!({
            "command": "configure_native_storage",
            "storage_root_dir": sandbox.0.to_string_lossy(),
            "db_path": db_path.to_string_lossy(),
            "master_storage_key_hex": msk_hex,
        })
        .to_string();
        let cfg_cstr = CString::new(cfg_payload).unwrap();

        // 1. Web handle strictly rejects configure_native_storage with 0 files created
        let web_h = pca_runtime_new(1);
        let web_resp = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                web_h,
                cfg_cstr.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(web_resp["status"], "err");
        assert_eq!(web_resp["error"]["code"], "KEYSTORE_UNAVAILABLE");
        assert!(!db_path.exists());
        unsafe { pca_runtime_drop(web_h) };

        // 2. Native handle: configure -> provision -> quiz -> drop -> reopen -> verify exact 6 keys + LOCKED hydration
        let h1 = pca_runtime_new(0);
        let cfg1 = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                h1,
                cfg_cstr.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(cfg1["status"], "ok");
        let status1: serde_json::Value =
            serde_json::from_str(cfg1["message"].as_str().unwrap()).unwrap();
        assert_eq!(status1.as_object().unwrap().len(), 6);
        assert_eq!(status1["storage_configured"], true);
        assert_eq!(status1["has_personal_vault"], false);
        assert_eq!(status1["has_shop_vault"], false);
        assert!(status1["personal_backup_state"].is_null());
        assert!(status1["shop_backup_state"].is_null());
        assert_eq!(status1["personal_nostr_backup_confirmed"], false);

        // Repeat configure_native_storage on same handle fails closed (one-shot guard)
        let cfg1_dup = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                h1,
                cfg_cstr.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(cfg1_dup["status"], "err");
        assert_eq!(cfg1_dup["error"]["code"], "KEYSTORE_UNAVAILABLE");

        let pin = CString::new("246810").unwrap();
        let prov = unsafe {
            read_and_free(pca_runtime_provision_native(
                h1,
                pin.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(prov["status"], "ok");
        let personal_pk = prov["message"].as_str().unwrap().to_string();

        // Re-provisioning over existing vault fails closed (`SEC-M21-02`)
        let prov_dup = unsafe {
            read_and_free(pca_runtime_provision_native(
                h1,
                pin.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(prov_dup["status"], "err");
        assert_eq!(prov_dup["error"]["code"], "KEYSTORE_UNAVAILABLE");

        // Drop first handle cleanly (closing SQLite pool)
        unsafe { pca_runtime_drop(h1) };

        // Reopen with fresh handle and same DB + MSK -> Personal vault hydrated LOCKED
        let h2 = pca_runtime_new(0);
        let cfg2 = unsafe {
            read_and_free(pca_runtime_dispatch_json(
                h2,
                cfg_cstr.as_ptr(),
                trace.as_ptr(),
            ))
        };
        assert_eq!(cfg2["status"], "ok");
        let status2: serde_json::Value =
            serde_json::from_str(cfg2["message"].as_str().unwrap()).unwrap();
        assert_eq!(status2.as_object().unwrap().len(), 6);
        assert_eq!(status2["storage_configured"], true);
        assert_eq!(status2["has_personal_vault"], true);
        assert_eq!(status2["has_shop_vault"], false);
        assert_eq!(status2["personal_backup_state"], "LOCKED_UNBACKED");
        assert!(status2["shop_backup_state"].is_null());
        assert_eq!(status2["personal_nostr_backup_confirmed"], false);

        let prof2 =
            unsafe { read_and_free(pca_runtime_query_profile_state_json(h2, trace.as_ptr())) };
        assert_eq!(prof2["personal_profile"]["pubkey_hex64"], personal_pk);
        assert_eq!(
            prof2["platform_lnurl_domain"],
            core_types::DEFAULT_PLATFORM_LNURL_DOMAIN
        );
        assert!(prof2["optional_community_alias_domain"].is_null());

        // Verify optional_community_alias_domain serializes when active community offers a custom alias domain (`CR-M23-01`)
        let snap = unsafe { (&*h2).runtime.query_profile_state() };
        let with_alias = serde_json::to_value(ProfileStateResponseJson {
            status: "ok",
            personal_profile: snap.personal_profile,
            shop_profile: snap.shop_profile,
            active_community: snap.active_community,
            communities: snap.communities,
            synced_profiles: snap.synced_profiles,
            platform_lnurl_domain: snap.platform_lnurl_domain,
            optional_community_alias_domain: Some("kimbo.bitcoinbabies.org".to_string()),
        })
        .unwrap();
        assert_eq!(
            with_alias["platform_lnurl_domain"],
            core_types::DEFAULT_PLATFORM_LNURL_DOMAIN
        );
        assert_eq!(
            with_alias["optional_community_alias_domain"],
            "kimbo.bitcoinbabies.org"
        );

        unsafe { pca_runtime_drop(h2) };
    }
}
