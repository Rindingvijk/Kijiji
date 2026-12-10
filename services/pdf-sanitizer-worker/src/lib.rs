//! Tier-1 Jailed PDF Structural Sanitizer Worker (`services/pdf-sanitizer-worker`, `ADR-0004` §4.2 #5, `ADR-0005`, `SEC-P3-03`, `NEG-04B`).
//!
//! Executes strictly isolated from `services/relay-server` inside a `--network=none`,
//! `uid=65534`, `readOnlyRootFilesystem`, `cap_drop: ALL`, single-threaded `seccomp-bpf` container
//! (`256 MB` RAM, `30s` kill timeout, zero `rayon` threads) with a `1`-job BYOR concurrency semaphore.
//!
//! Defeats ALL raw-substring & ISO 32000 optional-Type bypasses (`SEC-P4S1-06`, `SEC-P4S2-03`):
//! - Pre-scans raw nesting depth (`<= 64`) before invoking `lopdf >= 0.42` (`RUSTSEC-2026-0187` closed).
//! - Parses full PDF object graphs including compressed `/ObjStm` streams and PDF `#XX` hex-escaped
//!   names (e.g. `/J#61vaScript` -> `JavaScript`) via `lopdf` + explicit `#XX` defense-in-depth unescaper!
//! - Enforces `%PDF-` header, `<= 15 MB` (`MEDIA_PDF_MAX_BYTES`), `<= 200` pages (`core_types::PDF_MAX_PAGES`),
//!   and bounded streaming `FlateDecode` decompression-bomb guard (`<= 64 MB` cumulative, `<= 100:1` ratio)!
//! - Rejects ALL active / scripting / embedded (`/EF`, `/FS`, `/F`, `/UF`, `/FileAttachment`) /
//!   annotation (`/Annot`, `/Annots`, `/A`, `/Action`) / form / external-action dictionaries fail-closed!
//! - Strips `/Info` and `/Metadata` indirect objects + catalog/trailer links, re-serializes clean static PDF,
//!   and re-parses output to verify zero active constructs or metadata survive!

use core_types::{DomainError, ErrorCode, MEDIA_PDF_MAX_BYTES, PDF_MAX_PAGES as CORE_PDF_MAX_PAGES};
use flate2::read::ZlibDecoder;
use lopdf::{Document, Object, ObjectId};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::sync::Arc;
use tokio::sync::Semaphore;

/// Hard maximum page count per Classroom Educator PDF (`core_types::PDF_MAX_PAGES = 200`).
pub const PDF_MAX_PAGES: usize = CORE_PDF_MAX_PAGES as usize;

/// Hard ceiling on cumulative decompressed stream bytes (`FlateDecode` bomb guard).
pub const PDF_MAX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

/// Hard ceiling on single-stream decompression expansion ratio (`100:1`).
pub const PDF_MAX_EXPANSION_RATIO: usize = 100;

/// Maximum dictionary/array nesting depth permitted in raw or parsed PDFs (`SEC-P4S2-03`).
const PDF_MAX_NESTING_DEPTH: usize = 64;

/// Forbidden active/scripting/embedded/annotation/external PDF dictionary keys (matched AFTER `#XX` name decoding).
/// Includes ISO 32000-1 optional-Type embedded-file & external-stream keys (`/EF`, `/FS`, `/F`, `/UF`,
/// `/FDecodeParms`, `/FileAttachment`, `/Action`, `/A`, `/Annot`, `/Annots`, etc. — `SEC-P4S2-03`).
const FORBIDDEN_PDF_KEYS: &[&[u8]] = &[
    b"JavaScript",
    b"JS",
    b"Launch",
    b"OpenAction",
    b"AA",
    b"Action",
    b"A",
    b"Named",
    b"EmbeddedFile",
    b"EmbeddedFiles",
    b"Filespec",
    b"FileAttachment",
    b"EF",
    b"FS",
    b"F",
    b"UF",
    b"FDecodeParms",
    b"Annot",
    b"Annots",
    b"Widget",
    b"Screen",
    b"PieceInfo",
    b"RichMedia",
    b"RichMediaExecute",
    b"XFA",
    b"SubmitForm",
    b"ImportData",
    b"AcroForm",
    b"URI",
    b"GoToR",
    b"GoToE",
    b"GoTo3DView",
    b"Sound",
    b"Movie",
    b"3D",
    b"Rendition",
    b"ResetForm",
    b"Trans",
];

/// Output of a successful static PDF sanitization pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedPdfOutput {
    pub bytes: Vec<u8>,
    pub sha256_hex: String,
    pub page_count: usize,
}

/// BYOR 1-job concurrency-bounded PDF Sanitizer queue (`ADR-0004` §4.2 #5 & `ADR-0005`).
pub struct ByorPdfSanitizerQueue {
    semaphore: Arc<Semaphore>,
}

impl ByorPdfSanitizerQueue {
    /// Creates a bounded queue (`max_concurrent_jobs = 1` for `$5/mo` BYOR nodes; clamps `0 -> 1`).
    #[must_use]
    pub fn new(max_concurrent_jobs: usize) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(max_concurrent_jobs.max(1))),
        }
    }

    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// Acquires a bounded permit and offloads CPU-bound PDF sanitization onto `spawn_blocking` (`CR-P4S2-09`).
    pub async fn sanitize_bounded(
        &self,
        raw_pdf: &[u8],
        trace_id: &str,
    ) -> Result<SanitizedPdfOutput, DomainError> {
        let _permit = self.semaphore.acquire().await.map_err(|_| {
            DomainError::new(
                ErrorCode::ModerationScanUnavailable,
                "pdf-sanitizer-worker",
                trace_id,
            )
        })?;
        let owned_pdf = raw_pdf.to_vec();
        let owned_trace = trace_id.to_string();
        tokio::task::spawn_blocking(move || sanitize_pdf_strict(&owned_pdf, &owned_trace))
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::ModerationScanUnavailable,
                    "pdf-sanitizer-worker",
                    trace_id,
                )
            })?
    }
}

/// Fast linear-time pre-parser nesting-depth guard (`<= 64`) before `Document::load_mem` (`SEC-P4S2-03`).
fn precheck_raw_nesting_depth(raw_pdf: &[u8], trace_id: &str) -> Result<(), DomainError> {
    let mut depth = 0usize;
    let mut in_stream = false;
    let mut i = 0;
    while i < raw_pdf.len() {
        if !in_stream {
            if raw_pdf[i..].starts_with(b"stream")
                && (i == 0 || raw_pdf[i - 1].is_ascii_whitespace())
                && raw_pdf
                    .get(i + 6)
                    .is_some_and(|&b| b == b'\n' || b == b'\r')
            {
                in_stream = true;
                i += 6;
                continue;
            }
            if raw_pdf[i] == b'[' {
                depth = depth.saturating_add(1);
                if depth > PDF_MAX_NESTING_DEPTH {
                    return Err(DomainError::new(
                        ErrorCode::BlossomMimeRejected,
                        "pdf-sanitizer-worker",
                        trace_id,
                    )
                    .with_detail("PDF raw array/dict nesting depth limit exceeded"));
                }
            } else if raw_pdf[i] == b']' {
                depth = depth.saturating_sub(1);
            } else if raw_pdf[i..].starts_with(b"<<") {
                depth = depth.saturating_add(1);
                if depth > PDF_MAX_NESTING_DEPTH {
                    return Err(DomainError::new(
                        ErrorCode::BlossomMimeRejected,
                        "pdf-sanitizer-worker",
                        trace_id,
                    )
                    .with_detail("PDF raw array/dict nesting depth limit exceeded"));
                }
                i += 2;
                continue;
            } else if raw_pdf[i..].starts_with(b">>") {
                depth = depth.saturating_sub(1);
                i += 2;
                continue;
            }
        } else if raw_pdf[i..].starts_with(b"endstream") {
            in_stream = false;
            i += 9;
            continue;
        }
        i += 1;
    }
    Ok(())
}

/// Structurally parses, inspects, strips metadata from, and re-serializes an Educator Classroom PDF.
/// Fails closed with `ErrorCode::BlossomMimeRejected` or `ErrorCode::BlossomQuotaExceeded` on ANY violation.
pub fn sanitize_pdf_strict(
    raw_pdf: &[u8],
    trace_id: &str,
) -> Result<SanitizedPdfOutput, DomainError> {
    if raw_pdf.is_empty() || (raw_pdf.len() as u64) > MEDIA_PDF_MAX_BYTES {
        return Err(DomainError::new(
            ErrorCode::BlossomQuotaExceeded,
            "pdf-sanitizer-worker",
            trace_id,
        )
        .with_detail("PDF empty or exceeds 15 MB MEDIA_PDF_MAX_BYTES cap"));
    }

    if !raw_pdf.starts_with(b"%PDF-") {
        return Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "pdf-sanitizer-worker",
            trace_id,
        )
        .with_detail("missing %PDF- magic header"));
    }

    precheck_raw_nesting_depth(raw_pdf, trace_id)?;

    // Parse full PDF structure (including `/ObjStm` compressed object streams & PDF `#XX` name unescaping!)
    let mut doc = Document::load_mem(raw_pdf).map_err(|_| {
        DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "pdf-sanitizer-worker",
            trace_id,
        )
        .with_detail("malformed or encrypted PDF rejected fail-closed")
    })?;

    if doc.is_encrypted() {
        return Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "pdf-sanitizer-worker",
            trace_id,
        )
        .with_detail("encrypted PDFs are forbidden in Classroom"));
    }

    // 1. Page count ceiling (`<= 200` pages — `ADR-0004` §4.2 #5)
    let page_count = doc.get_pages().len();
    if page_count == 0 || page_count > PDF_MAX_PAGES {
        return Err(DomainError::new(
            ErrorCode::BlossomQuotaExceeded,
            "pdf-sanitizer-worker",
            trace_id,
        )
        .with_detail("PDF page count must be in 1..=200"));
    }

    // 2. Bounded FlateDecode decompression-bomb guard + deep recursive AST active-object walk!
    let mut total_decompressed = 0usize;
    inspect_dict_recursive(&doc.trailer, 0, &mut total_decompressed, trace_id)?;
    for object in doc.objects.values() {
        inspect_object_recursive(object, 0, &mut total_decompressed, trace_id)?;
    }

    // 3. Strip privacy-leaking `/Info` & `/Metadata` objects AND their trailer/catalog/object references!
    let mut strip_ids: Vec<ObjectId> = Vec::new();
    if let Some(Object::Reference(info_id)) = doc.trailer.remove(b"Info") {
        strip_ids.push(info_id);
    }
    if let Ok(catalog) = doc.catalog_mut() {
        if let Some(Object::Reference(meta_id)) = catalog.remove(b"Metadata") {
            strip_ids.push(meta_id);
        }
    }
    for (&oid, obj) in &mut doc.objects {
        match obj {
            Object::Dictionary(d) => {
                if let Some(Object::Reference(m)) = d.remove(b"Metadata") {
                    strip_ids.push(m);
                }
            }
            Object::Stream(s) => {
                if s.dict
                    .get(b"Type")
                    .ok()
                    .and_then(|v| v.as_name().ok())
                    .is_some_and(|n| n.eq_ignore_ascii_case(b"Metadata"))
                {
                    strip_ids.push(oid);
                } else if let Some(Object::Reference(m)) = s.dict.remove(b"Metadata") {
                    strip_ids.push(m);
                }
            }
            _ => {}
        }
    }
    for oid in strip_ids {
        doc.objects.remove(&oid);
    }

    // 4. Re-serialize clean static PDF & verify clean round-trip!
    let mut out = Vec::with_capacity(raw_pdf.len());
    doc.save_to(&mut out).map_err(|_| {
        DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "pdf-sanitizer-worker",
            trace_id,
        )
        .with_detail("failed serializing sanitized static PDF")
    })?;

    if (out.len() as u64) > MEDIA_PDF_MAX_BYTES {
        return Err(DomainError::new(
            ErrorCode::BlossomQuotaExceeded,
            "pdf-sanitizer-worker",
            trace_id,
        ));
    }

    // Post-serialization structural verification (fail closed if anything forbidden survived!)
    let verify_doc = Document::load_mem(&out).map_err(|_| {
        DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "pdf-sanitizer-worker",
            trace_id,
        )
        .with_detail("post-sanitization PDF verification failed")
    })?;
    if verify_doc.trailer.has(b"Info")
        || verify_doc
            .catalog()
            .ok()
            .is_some_and(|c| c.has(b"Metadata"))
    {
        return Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "pdf-sanitizer-worker",
            trace_id,
        )
        .with_detail("post-sanitization PDF retained Info or Metadata"));
    }
    let mut verify_decomp = 0usize;
    inspect_dict_recursive(&verify_doc.trailer, 0, &mut verify_decomp, trace_id)?;
    for obj in verify_doc.objects.values() {
        inspect_object_recursive(obj, 0, &mut verify_decomp, trace_id)?;
    }

    let sha256_hex = hex::encode(Sha256::digest(&out));
    Ok(SanitizedPdfOutput {
        bytes: out,
        sha256_hex,
        page_count,
    })
}

/// Decodes PDF `#XX` hex-escapes in a name token as defense-in-depth (`SEC-P4S1-06`).
fn decode_pdf_name_escapes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'#' && i + 2 < raw.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(raw[i + 1]), hex_nibble(raw[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_forbidden_pdf_name(name: &[u8]) -> bool {
    let decoded = decode_pdf_name_escapes(name);
    FORBIDDEN_PDF_KEYS
        .iter()
        .any(|forbidden| name.eq_ignore_ascii_case(forbidden) || decoded.eq_ignore_ascii_case(forbidden))
}

fn inspect_dict_recursive(
    dict: &lopdf::Dictionary,
    depth: usize,
    total_decompressed: &mut usize,
    trace_id: &str,
) -> Result<(), DomainError> {
    if depth > PDF_MAX_NESTING_DEPTH {
        return Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "pdf-sanitizer-worker",
            trace_id,
        )
        .with_detail("PDF nesting depth limit exceeded"));
    }
    for (key, val) in dict.iter() {
        if is_forbidden_pdf_name(key) {
            return Err(DomainError::new(
                ErrorCode::BlossomMimeRejected,
                "pdf-sanitizer-worker",
                trace_id,
            )
            .with_detail("forbidden active PDF dictionary key rejected"));
        }
        if (key.eq_ignore_ascii_case(b"S") || key.eq_ignore_ascii_case(b"Subtype"))
            && matches!(val, Object::Name(n) if is_forbidden_pdf_name(n))
        {
            return Err(DomainError::new(
                ErrorCode::BlossomMimeRejected,
                "pdf-sanitizer-worker",
                trace_id,
            )
            .with_detail("forbidden active PDF action subtype rejected"));
        }
        inspect_object_recursive(val, depth + 1, total_decompressed, trace_id)?;
    }
    Ok(())
}

/// Bounded streaming decompression check that NEVER allocates past `max_allowed_bytes + 1`!
fn check_flate_stream_bounded(
    compressed: &[u8],
    max_single_bytes: usize,
    remaining_budget: usize,
    trace_id: &str,
) -> Result<usize, DomainError> {
    let cap = max_single_bytes.min(remaining_budget);
    let mut decoder = ZlibDecoder::new(compressed).take((cap as u64).saturating_add(1));
    let mut buf = [0u8; 8192];
    let mut total = 0usize;
    loop {
        let n = decoder.read(&mut buf).map_err(|_| {
            DomainError::new(
                ErrorCode::BlossomMimeRejected,
                "pdf-sanitizer-worker",
                trace_id,
            )
            .with_detail("corrupt FlateDecode stream rejected")
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n);
        if total > cap {
            return Err(DomainError::new(
                ErrorCode::BlossomQuotaExceeded,
                "pdf-sanitizer-worker",
                trace_id,
            )
            .with_detail("PDF FlateDecode decompression-bomb limit exceeded"));
        }
    }
    Ok(total)
}

fn inspect_object_recursive(
    obj: &Object,
    depth: usize,
    total_decompressed: &mut usize,
    trace_id: &str,
) -> Result<(), DomainError> {
    if depth > PDF_MAX_NESTING_DEPTH {
        return Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            "pdf-sanitizer-worker",
            trace_id,
        )
        .with_detail("PDF nesting depth limit exceeded"));
    }

    match obj {
        Object::Name(name) => {
            if is_forbidden_pdf_name(name) {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    "pdf-sanitizer-worker",
                    trace_id,
                )
                .with_detail("forbidden active PDF name object rejected"));
            }
        }
        Object::Dictionary(dict) => {
            inspect_dict_recursive(dict, depth + 1, total_decompressed, trace_id)?;
        }
        Object::Array(items) => {
            for item in items {
                inspect_object_recursive(item, depth + 1, total_decompressed, trace_id)?;
            }
        }
        Object::Stream(stream) => {
            inspect_dict_recursive(&stream.dict, depth + 1, total_decompressed, trace_id)?;
            // Reject any residual unexpanded `/Type /ObjStm` stream fail-closed (valid referenced ObjStms
            // are already unpacked into `doc.objects` by `lopdf` during `load_mem`!).
            if stream
                .dict
                .get(b"Type")
                .ok()
                .and_then(|v| v.as_name().ok())
                .is_some_and(|n| n.eq_ignore_ascii_case(b"ObjStm"))
            {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    "pdf-sanitizer-worker",
                    trace_id,
                )
                .with_detail("forbidden active PDF unexpanded ObjStm stream rejected"));
            }
            if stream.is_compressed() {
                let compressed_len = stream.content.len().max(1);
                let max_single = compressed_len.saturating_mul(PDF_MAX_EXPANSION_RATIO);
                let remaining = PDF_MAX_DECOMPRESSED_BYTES.saturating_sub(*total_decompressed);
                let is_flate = stream
                    .dict
                    .get(b"Filter")
                    .ok()
                    .is_some_and(|f| match f {
                        Object::Name(n) => n.eq_ignore_ascii_case(b"FlateDecode"),
                        Object::Array(arr) => {
                            arr.len() == 1
                                && matches!(&arr[0], Object::Name(n) if n.eq_ignore_ascii_case(b"FlateDecode"))
                        }
                        _ => false,
                    });
                let decoded_len = if is_flate {
                    check_flate_stream_bounded(&stream.content, max_single, remaining, trace_id)?
                } else {
                    return Err(DomainError::new(
                        ErrorCode::BlossomMimeRejected,
                        "pdf-sanitizer-worker",
                        trace_id,
                    )
                    .with_detail("unsupported non-FlateDecode compressed PDF stream filter"));
                };
                *total_decompressed = total_decompressed.saturating_add(decoded_len);
                if *total_decompressed > PDF_MAX_DECOMPRESSED_BYTES {
                    return Err(DomainError::new(
                        ErrorCode::BlossomQuotaExceeded,
                        "pdf-sanitizer-worker",
                        trace_id,
                    )
                    .with_detail("PDF cumulative decompressed byte cap exceeded"));
                }
            }
        }
        _ => {}
    }
    Ok(())
}
