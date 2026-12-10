//! Adversarial Structural PDF Sanitizer Worker Tests
//! (`services/pdf-sanitizer-worker`, `SEC-P3-03`, `SEC-P4S1-06`, `SEC-P4S2-03`, `QA-P4S2-01`, `QA-P4S2-02`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use core_types::ErrorCode;
use flate2::{write::ZlibEncoder, Compression};
use lopdf::{dictionary, Document, Object, Stream};
use pdf_sanitizer_worker::{sanitize_pdf_strict, ByorPdfSanitizerQueue, PDF_MAX_PAGES};
use std::io::Write;
use std::sync::Arc;

fn build_minimal_pdf(num_pages: usize, with_metadata: bool) -> Document {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let mut kids = Vec::with_capacity(num_pages);

    for _ in 0..num_pages {
        let content_id = doc.add_object(Stream::new(dictionary! {}, b"BT ET".to_vec()));
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
            "Contents" => content_id,
        });
        kids.push(Object::Reference(page_id));
    }

    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => kids,
            "Count" => num_pages as i64,
        }),
    );

    let mut catalog = dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    };

    if with_metadata {
        let info_id = doc.add_object(dictionary! {
            "Author" => Object::string_literal("Educator Personal Laptop"),
            "Creator" => Object::string_literal("SensitiveWriter 1.0"),
        });
        doc.trailer.set("Info", Object::Reference(info_id));

        let meta_id = doc.add_object(Stream::new(
            dictionary! {
                "Type" => "Metadata",
                "Subtype" => "XML",
            },
            b"<x:xmpmeta>PersonalDeviceID=XYZ</x:xmpmeta>".to_vec(),
        ));
        catalog.set("Metadata", Object::Reference(meta_id));
    }

    let catalog_id = doc.add_object(catalog);
    doc.trailer.set("Root", catalog_id);
    doc
}

fn save_pdf_bytes(doc: &mut Document) -> Vec<u8> {
    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

/// Builds a 100% pure-ASCII, structurally valid PDF 1.4 with exact `xref` byte offsets & `startxref`,
/// allowing injection of literal raw `#XX` hex-escaped PDF tokens without corrupting binary offsets (`QA-P4S2-01`)!
fn build_exact_ascii_pdf(catalog_extra: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n");

    let obj1 = format!("1 0 obj\n<< /Type /Catalog /Pages 2 0 R {catalog_extra} >>\nendobj\n");
    let obj2 = "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n";
    let obj3 = "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>\nendobj\n";

    let off1 = out.len();
    out.extend_from_slice(obj1.as_bytes());
    let off2 = out.len();
    out.extend_from_slice(obj2.as_bytes());
    let off3 = out.len();
    out.extend_from_slice(obj3.as_bytes());

    let xref_offset = out.len();
    let xref = format!(
        "xref\n0 4\n0000000000 65535 f \n{off1:010} 00000 n \n{off2:010} 00000 n \n{off3:010} 00000 n \n\
         trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n"
    );
    out.extend_from_slice(xref.as_bytes());
    out
}

#[test]
fn clean_pdf_sanitizes_and_strips_info_and_xmp_metadata() {
    let mut doc = build_minimal_pdf(2, true);
    let raw = save_pdf_bytes(&mut doc);
    assert!(raw.windows(15).any(|w| w == b"Personal Laptop"));
    assert!(raw.windows(16).any(|w| w == b"PersonalDeviceID"));

    let res = sanitize_pdf_strict(&raw, "t-clean-pdf").unwrap();
    assert_eq!(res.page_count, 2);
    assert_eq!(res.sha256_hex.len(), 64);
    assert!(res.bytes.starts_with(b"%PDF-"));
    assert!(!res.bytes.windows(15).any(|w| w == b"Personal Laptop"));
    assert!(!res.bytes.windows(16).any(|w| w == b"PersonalDeviceID"));
}

#[test]
fn active_javascript_openaction_launch_acroform_uri_and_optional_type_ef_fs_bypass_rejected() {
    // 1. /OpenAction + /JavaScript
    let mut js_doc = build_minimal_pdf(1, false);
    let action_id = js_doc.add_object(dictionary! {
        "Type" => "Action",
        "S" => "JavaScript",
        "JS" => Object::string_literal("app.alert('pwned');"),
    });
    js_doc
        .catalog_mut()
        .unwrap()
        .set("OpenAction", Object::Reference(action_id));
    let err = sanitize_pdf_strict(&save_pdf_bytes(&mut js_doc), "t-js").unwrap_err();
    assert_eq!(err.code, ErrorCode::BlossomMimeRejected);
    assert!(err.safe_detail.as_deref().unwrap_or("").contains("forbidden active PDF"));

    // 2. /Launch action
    let mut launch_doc = build_minimal_pdf(1, false);
    let launch_id = launch_doc.add_object(dictionary! {
        "Type" => "Action",
        "S" => "Launch",
        "F" => Object::string_literal("/bin/sh"),
    });
    launch_doc
        .catalog_mut()
        .unwrap()
        .set("AA", dictionary! { "O" => Object::Reference(launch_id) });
    let err = sanitize_pdf_strict(&save_pdf_bytes(&mut launch_doc), "t-launch").unwrap_err();
    assert_eq!(err.code, ErrorCode::BlossomMimeRejected);
    assert!(err.safe_detail.as_deref().unwrap_or("").contains("forbidden active PDF"));

    // 3. /AcroForm
    let mut form_doc = build_minimal_pdf(1, false);
    form_doc
        .catalog_mut()
        .unwrap()
        .set("AcroForm", dictionary! { "Fields" => Vec::<Object>::new() });
    let err = sanitize_pdf_strict(&save_pdf_bytes(&mut form_doc), "t-form").unwrap_err();
    assert_eq!(err.code, ErrorCode::BlossomMimeRejected);
    assert!(err.safe_detail.as_deref().unwrap_or("").contains("forbidden active PDF"));

    // 4. /URI action
    let mut uri_doc = build_minimal_pdf(1, false);
    let _uri_obj = uri_doc.add_object(dictionary! {
        "S" => "URI",
        "URI" => Object::string_literal("https://tracker.evil.example/pixel"),
    });
    let err = sanitize_pdf_strict(&save_pdf_bytes(&mut uri_doc), "t-uri").unwrap_err();
    assert_eq!(err.code, ErrorCode::BlossomMimeRejected);
    assert!(err.safe_detail.as_deref().unwrap_or("").contains("forbidden active PDF"));

    // 5. SEC-P4S2-03: ISO 32000 optional-Type `/FileAttachment` + `/FS << /F (pwn.html) /EF << /F 9 0 R >> >>`
    // (contains ZERO `/Filespec` or `/EmbeddedFile` names!) MUST be rejected in AST inspector!
    let mut ef_doc = build_minimal_pdf(1, false);
    let payload_stream_id = ef_doc.add_object(Stream::new(dictionary! {}, b"<html>pwn</html>".to_vec()));
    let _annot_id = ef_doc.add_object(dictionary! {
        "Type" => "Annot",
        "Subtype" => "FileAttachment",
        "FS" => dictionary! {
            "F" => Object::string_literal("payload.html"),
            "EF" => dictionary! { "F" => Object::Reference(payload_stream_id) },
        },
    });
    let err = sanitize_pdf_strict(&save_pdf_bytes(&mut ef_doc), "t-ef-bypass").unwrap_err();
    assert_eq!(err.code, ErrorCode::BlossomMimeRejected);
    assert!(err.safe_detail.as_deref().unwrap_or("").contains("forbidden active PDF"));
}

#[test]
fn non_vacuous_hex_escaped_pdf_names_and_objstm_defeat_substring_bypass_sec_p4s1_06() {
    // 1. Verify our exact pure-ASCII PDF helper produces a clean valid PDF first!
    let clean_ascii = build_exact_ascii_pdf("");
    assert!(Document::load_mem(&clean_ascii).is_ok());
    assert_eq!(sanitize_pdf_strict(&clean_ascii, "t-ascii-ok").unwrap().page_count, 1);

    // 2. QA-P4S2-01 & SEC-P4S1-06: Non-vacuous structurally valid PDF containing literal
    //    `/Open#41ction << /S /J#61vaScript >>` with valid xref offsets!
    let poisoned = build_exact_ascii_pdf("/Open#41ction << /S /J#61vaScript >>");
    let poisoned_str = std::str::from_utf8(&poisoned).unwrap();
    assert!(poisoned_str.contains("/Open#41ction"));
    assert!(poisoned_str.contains("/J#61vaScript"));
    assert!(!poisoned_str.contains("/OpenAction"));
    assert!(!poisoned_str.contains("/JavaScript"));
    // MUST parse cleanly in `lopdf` so we prove rejection happens inside AST inspector, NOT parser!
    assert!(
        Document::load_mem(&poisoned).is_ok(),
        "poisoned hex-escaped PDF must be structurally parseable"
    );
    let err = sanitize_pdf_strict(&poisoned, "t-hex-escape").unwrap_err();
    assert_eq!(err.code, ErrorCode::BlossomMimeRejected);
    assert!(
        err.safe_detail
            .as_deref()
            .unwrap_or("")
            .contains("forbidden active PDF"),
        "expected AST active-key rejection, got: {:?}",
        err.safe_detail
    );

    // 3. QA-P4S2-02: Real compressed `/ObjStm` (created via `Document::save_modern`) hiding an active
    //    `/JavaScript` `/OpenAction` dictionary inside FlateDecode-compressed object streams MUST be
    //    structurally unpacked by `lopdf` and rejected inside our AST active-key inspector!
    let mut modern_js_doc = build_minimal_pdf(1, false);
    let act_id = modern_js_doc.add_object(dictionary! {
        "Type" => "Action",
        "S" => "JavaScript",
        "JS" => Object::string_literal("app.alert(1)"),
    });
    modern_js_doc
        .catalog_mut()
        .unwrap()
        .set("OpenAction", Object::Reference(act_id));
    let mut modern_bytes = Vec::new();
    modern_js_doc.save_modern(&mut modern_bytes).unwrap();
    // Prove the active payload is truly hidden inside a compressed `/ObjStm` (zero plaintext `JavaScript`)!
    assert!(modern_bytes.windows(7).any(|w| w == b"/ObjStm"));
    assert!(!modern_bytes.windows(10).any(|w| w == b"JavaScript"));
    assert!(Document::load_mem(&modern_bytes).is_ok());
    let err_modern = sanitize_pdf_strict(&modern_bytes, "t-objstm-modern").unwrap_err();
    assert_eq!(err_modern.code, ErrorCode::BlossomMimeRejected);
    assert!(err_modern
        .safe_detail
        .as_deref()
        .unwrap_or("")
        .contains("forbidden active PDF"));
}

#[test]
fn pdf_page_count_boundaries_200_vs_201_and_flatedecode_bomb_guard_enforced() {
    // 1. Exact ceiling `200` pages succeeds; `201` pages fails closed with BlossomQuotaExceeded!
    let mut exact_200 = build_minimal_pdf(PDF_MAX_PAGES, false);
    assert_eq!(
        sanitize_pdf_strict(&save_pdf_bytes(&mut exact_200), "t-200")
            .unwrap()
            .page_count,
        PDF_MAX_PAGES
    );

    let mut too_many = build_minimal_pdf(PDF_MAX_PAGES + 1, false);
    assert_eq!(
        sanitize_pdf_strict(&save_pdf_bytes(&mut too_many), "t-201")
            .unwrap_err()
            .code,
        ErrorCode::BlossomQuotaExceeded
    );

    // 2. Non-FlateDecode exotic stream filter rejected fail-closed!
    let mut exotic_doc = build_minimal_pdf(1, false);
    let _exotic_id = exotic_doc.add_object(Stream::new(
        dictionary! {
            "Filter" => "JBIG2Decode",
            "Length" => 4i64,
        },
        vec![0u8, 1, 2, 3],
    ));
    assert_eq!(
        sanitize_pdf_strict(&save_pdf_bytes(&mut exotic_doc), "t-jbig2")
            .unwrap_err()
            .code,
        ErrorCode::BlossomMimeRejected
    );

    // 3. FlateDecode high-ratio decompression bomb (> 100:1): 512 KB of zeros compresses to ~550 bytes (~930:1!)
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(&vec![0u8; 512 * 1024]).unwrap();
    let compressed = encoder.finish().unwrap();
    assert!(compressed.len() < 2048);

    let mut bomb_doc = build_minimal_pdf(1, false);
    let _bomb_id = bomb_doc.add_object(Stream::new(
        dictionary! {
            "Filter" => "FlateDecode",
            "Length" => compressed.len() as i64,
        },
        compressed,
    ));
    assert_eq!(
        sanitize_pdf_strict(&save_pdf_bytes(&mut bomb_doc), "t-bomb")
            .unwrap_err()
            .code,
        ErrorCode::BlossomQuotaExceeded
    );
}

#[tokio::test]
async fn byor_pdf_sanitizer_queue_clamps_zero_and_handles_concurrent_jobs() {
    // Clamping `0 -> 1` permit
    let queue = Arc::new(ByorPdfSanitizerQueue::new(0));
    assert_eq!(queue.available_permits(), 1);

    let mut doc = build_minimal_pdf(1, true);
    let raw = Arc::new(save_pdf_bytes(&mut doc));

    let q1 = queue.clone();
    let r1 = raw.clone();
    let q2 = queue.clone();
    let r2 = raw.clone();

    let (res1, res2) = tokio::join!(
        async move { q1.sanitize_bounded(&r1, "t-q1").await },
        async move { q2.sanitize_bounded(&r2, "t-q2").await },
    );
    assert_eq!(res1.unwrap().page_count, 1);
    assert_eq!(res2.unwrap().page_count, 1);
    assert_eq!(queue.available_permits(), 1);
}
