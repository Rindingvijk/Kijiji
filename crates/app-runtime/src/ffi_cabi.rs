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

use crate::{AppRuntime, RuntimeCommand, RuntimeCommandResponse};
use core_ports::{ClockPort, EntropyPort};
use core_types::{DomainError, ErrorCode, WALLET_BACKUP_QUIZ_WORDS};
use serde::Serialize;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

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

struct OsCsprngEntropy;
impl EntropyPort for OsCsprngEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) {
        if getrandom::getrandom(dest).is_err() {
            std::process::abort();
        }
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

/// Borrowed serialization wrapper for 12-word recovery display (zero intermediate `serde_json::Value` copies — `SEC-P4S2-06`).
#[derive(Serialize)]
struct BackupWordsJson<'a> {
    status: &'static str,
    words: &'a [String],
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

/// Drops the `AppRuntime` handle, immediately zeroizing any loaded in-memory vault keys.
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
        h.runtime.security().lock_and_wipe_session();
        drop(h);
    }));
}
