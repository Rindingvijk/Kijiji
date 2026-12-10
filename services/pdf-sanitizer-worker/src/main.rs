//! Standalone jailed stdin->stdout CLI worker binary for `--network=none` container execution (`ADR-0005`).
//!
//! Bounds stdin strictly to `MEDIA_PDF_MAX_BYTES + 1` bytes so hostile oversized pipes cannot OOM
//! the worker before `sanitize_pdf_strict` fails closed with `BLOSSOM_QUOTA_EXCEEDED`.

use core_types::{ErrorCode, MEDIA_PDF_MAX_BYTES};
use pdf_sanitizer_worker::sanitize_pdf_strict;
use std::io::{self, Read, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut input = Vec::new();
    let max_read = MEDIA_PDF_MAX_BYTES.saturating_add(1);
    if io::stdin().take(max_read).read_to_end(&mut input).is_err() {
        let _ = writeln!(
            io::stderr(),
            "{{\"error\":\"{}\"}}",
            ErrorCode::BlossomMimeRejected.as_str()
        );
        return ExitCode::FAILURE;
    }
    if (input.len() as u64) > MEDIA_PDF_MAX_BYTES {
        let _ = writeln!(
            io::stderr(),
            "{{\"error\":\"{}\"}}",
            ErrorCode::BlossomQuotaExceeded.as_str()
        );
        return ExitCode::FAILURE;
    }
    match sanitize_pdf_strict(&input, "pdf-worker-cli") {
        Ok(sanitized) => {
            if io::stdout().write_all(&sanitized.bytes).is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            let _ = writeln!(io::stderr(), "{{\"error\":\"{}\"}}", err.code.as_str());
            ExitCode::FAILURE
        }
    }
}
