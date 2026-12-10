//! Structural EXIF/GPS/IPTC/XMP/Comment, Vendor-Chunk & Trailing-Byte Stripping Tests
//! (`crates/adapter-blossom-security`, `NEG-05`, `SEC-P4S1-FU3`, `SEC-P4S2-04`, `CR-P4S2-06`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use adapter_blossom_security::{assert_image_metadata_clean, strip_image_metadata_strict};
use bytes::Bytes;
use core_types::ErrorCode;
use img_parts::{
    jpeg::{markers, Jpeg, JpegSegment},
    png::{Png, PngChunk},
    riff::{RiffChunk, RiffContent},
    webp::WebP,
    ImageEXIF,
};

fn build_jpeg(inject_metadata: bool) -> Vec<u8> {
    let mut base: Vec<u8> = Vec::new();
    base.extend_from_slice(&[0xFF, 0xD8]);
    base.extend_from_slice(&[
        0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00,
    ]);
    base.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
    ]);
    base.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x00]);
    base.extend_from_slice(&[0xFF, 0xD9]);

    let mut jpeg = Jpeg::from_bytes(Bytes::from(base)).unwrap();
    if inject_metadata {
        jpeg.segments_mut().insert(
            1,
            JpegSegment::new_with_contents(
                markers::APP1,
                Bytes::from_static(b"Exif\0\0GPSLatitude=-1.3125,GPSLongitude=36.7875"),
            ),
        );
        jpeg.segments_mut().insert(
            2,
            JpegSegment::new_with_contents(
                markers::APP2,
                Bytes::from_static(b"MPF\0SecondaryUncroppedFrameWithGPS"),
            ),
        );
        jpeg.segments_mut().insert(
            3,
            JpegSegment::new_with_contents(
                markers::APP2,
                Bytes::from_static(b"ICC_PROFILE\0\x01\x01safe-srgb"),
            ),
        );
        jpeg.segments_mut().insert(
            4,
            JpegSegment::new_with_contents(
                markers::APP13,
                Bytes::from_static(b"Photoshop 3.0\0IPTC-Creator=SensitiveName"),
            ),
        );
        jpeg.segments_mut().insert(
            5,
            JpegSegment::new_with_contents(
                markers::COM,
                Bytes::from_static(b"CameraSerial=999888777"),
            ),
        );
    }
    let mut out = Vec::new();
    jpeg.encoder().write_to(&mut out).unwrap();
    out
}

fn build_png(inject_metadata: bool) -> Vec<u8> {
    let minimal_png: &[u8] = &[
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A,
        0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R',
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00,
        0x90, 0x77, 0x53, 0xDE,
        0x00, 0x00, 0x00, 0x0C, b'I', b'D', b'A', b'T',
        0x08, 0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00,
        0x18, 0xDD, 0x8D, 0xB0,
        0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D',
        0xAE, 0x42, 0x60, 0x82,
    ];
    let mut png = Png::from_bytes(Bytes::copy_from_slice(minimal_png)).unwrap();
    if inject_metadata {
        png.chunks_mut().insert(
            1,
            PngChunk::new(*b"eXIf", Bytes::from_static(b"MM\x00\x2AGPSInfo")),
        );
        png.chunks_mut().insert(
            2,
            PngChunk::new(*b"tEXt", Bytes::from_static(b"Author\0PrivateMember")),
        );
        png.chunks_mut().insert(
            3,
            PngChunk::new(*b"zTXt", Bytes::from_static(b"Comment\0\0compressed")),
        );
        png.chunks_mut().insert(
            4,
            PngChunk::new(*b"iTXt", Bytes::from_static(b"XML:com.adobe.xmp\0\0\0\0\0<xmp/>")),
        );
        png.chunks_mut().insert(
            5,
            PngChunk::new(*b"tIME", Bytes::from_static(&[0x07, 0xEA, 12, 10, 12, 0, 0])),
        );
    }
    let mut out = Vec::new();
    png.encoder().write_to(&mut out).unwrap();
    out
}

fn build_webp(inject_metadata: bool) -> Vec<u8> {
    let vp8_payload: &[u8] = &[0x30, 0x01, 0x00, 0x9D, 0x01, 0x2A, 0x01, 0x00, 0x01, 0x00];
    let vp8_len = vp8_payload.len() as u32;
    let riff_size = 4u32 + 8 + vp8_len;
    let mut raw = Vec::new();
    raw.extend_from_slice(b"RIFF");
    raw.extend_from_slice(&riff_size.to_le_bytes());
    raw.extend_from_slice(b"WEBP");
    raw.extend_from_slice(b"VP8 ");
    raw.extend_from_slice(&vp8_len.to_le_bytes());
    raw.extend_from_slice(vp8_payload);

    let mut webp = WebP::from_bytes(Bytes::from(raw)).unwrap();
    if inject_metadata {
        webp.set_exif(Some(Bytes::from_static(b"Exif\0\0GPS=-1.3125,36.7875")));
        webp.chunks_mut().push(RiffChunk::new(
            *b"XMP ",
            RiffContent::Data(Bytes::from_static(b"<x:xmpmeta>DeviceSerial=1234</x:xmpmeta>")),
        ));
        webp.chunks_mut().push(RiffChunk::new(
            *b"META",
            RiffContent::Data(Bytes::from_static(b"VendorGPS=PrivateLocation")),
        ));
    }
    let mut out = Vec::new();
    webp.encoder().write_to(&mut out).unwrap();
    out
}

#[test]
fn jpeg_exif_mpf_iptc_com_and_trailing_bytes_stripped_while_icc_preserved() {
    // Clean baseline passes directly
    let clean_base = build_jpeg(false);
    assert_image_metadata_clean(&clean_base, "image/jpeg", "t-jpg-base").unwrap();

    // Dirty JPEG with APP1 + APP2 MPF + APP2 ICC_PROFILE + APP13 + COM
    let dirty = build_jpeg(true);
    assert_eq!(
        assert_image_metadata_clean(&dirty, "image/jpeg", "t-jpg-dirty")
            .unwrap_err()
            .code,
        ErrorCode::BlossomExifStripFailed
    );

    let stripped = strip_image_metadata_strict(&dirty, "image/jpeg", "t-jpg-strip").unwrap();
    assert_eq!(stripped.stripped_segments, 4); // APP1, APP2 MPF, APP13, COM stripped; APP2 ICC_PROFILE preserved!
    assert!(!stripped.bytes.windows(4).any(|w| w == b"Exif"));
    assert!(!stripped.bytes.windows(4).any(|w| w == b"MPF\0"));
    assert!(!stripped.bytes.windows(12).any(|w| w == b"CameraSerial"));
    assert!(stripped.bytes.windows(12).any(|w| w == b"ICC_PROFILE\0"));
    assert_image_metadata_clean(&stripped.bytes, "image/jpeg", "t-jpg-clean").unwrap();

    // SEC-P4S2-04: Trailing post-EOI bytes (Android Motion Photo / polyglot) MUST fail assert_image_metadata_clean!
    let mut polyglot = clean_base;
    polyglot.extend_from_slice(b"MOTION_PHOTO_MP4_TRAILING_PAYLOAD_WITH_GPS");
    assert_eq!(
        assert_image_metadata_clean(&polyglot, "image/jpeg", "t-jpg-trail")
            .unwrap_err()
            .code,
        ErrorCode::BlossomExifStripFailed
    );
    let fixed = strip_image_metadata_strict(&polyglot, "image/jpeg", "t-jpg-trail-fix").unwrap();
    assert!(fixed.stripped_trailing_bytes > 0);
    assert!(!fixed.bytes.windows(12).any(|w| w == b"MOTION_PHOTO"));
    assert_image_metadata_clean(&fixed.bytes, "image/jpeg", "t-jpg-trail-ok").unwrap();
}

#[test]
fn png_exif_text_ztxt_itxt_time_and_trailing_bytes_stripped() {
    let clean_base = build_png(false);
    assert_image_metadata_clean(&clean_base, "image/png", "t-png-base").unwrap();

    let dirty = build_png(true);
    assert_eq!(
        assert_image_metadata_clean(&dirty, "image/png", "t-png-dirty")
            .unwrap_err()
            .code,
        ErrorCode::BlossomExifStripFailed
    );

    let stripped = strip_image_metadata_strict(&dirty, "image/png", "t-png-strip").unwrap();
    assert_eq!(stripped.stripped_segments, 5);
    assert!(!stripped.bytes.windows(13).any(|w| w == b"PrivateMember"));
    assert!(!stripped.bytes.windows(4).any(|w| w == b"zTXt"));
    assert_image_metadata_clean(&stripped.bytes, "image/png", "t-png-clean").unwrap();

    // SEC-P4S2-04: Post-IEND trailing bytes MUST fail assert_image_metadata_clean!
    let mut trailing = clean_base;
    trailing.extend_from_slice(b"PK\x03\x04ZIP_POLYGLOT_TRAILER");
    assert_eq!(
        assert_image_metadata_clean(&trailing, "image/png", "t-png-trail")
            .unwrap_err()
            .code,
        ErrorCode::BlossomExifStripFailed
    );
    let fixed = strip_image_metadata_strict(&trailing, "image/png", "t-png-trail-fix").unwrap();
    assert!(fixed.stripped_trailing_bytes > 0);
    assert_image_metadata_clean(&fixed.bytes, "image/png", "t-png-trail-ok").unwrap();
}

#[test]
fn webp_allowlist_strips_exif_xmp_vendor_chunks_and_trailing_bytes() {
    let clean_base = build_webp(false);
    assert_image_metadata_clean(&clean_base, "image/webp", "t-webp-base").unwrap();

    let dirty = build_webp(true);
    assert_eq!(
        assert_image_metadata_clean(&dirty, "image/webp", "t-webp-dirty")
            .unwrap_err()
            .code,
        ErrorCode::BlossomExifStripFailed
    );

    let stripped = strip_image_metadata_strict(&dirty, "image/webp", "t-webp-strip").unwrap();
    assert_eq!(stripped.stripped_segments, 3); // EXIF + XMP + vendor META chunk!
    assert!(!stripped.bytes.windows(12).any(|w| w == b"DeviceSerial"));
    assert!(!stripped.bytes.windows(9).any(|w| w == b"VendorGPS"));
    assert!(!stripped.bytes.windows(4).any(|w| w == b"EXIF"));
    assert!(!stripped.bytes.windows(4).any(|w| w == b"XMP "));
    assert_image_metadata_clean(&stripped.bytes, "image/webp", "t-webp-clean").unwrap();

    // SEC-P4S2-04: Post-RIFF trailing bytes MUST fail assert_image_metadata_clean!
    let mut trailing = clean_base;
    trailing.extend_from_slice(b"POST_RIFF_TRAILING_METADATA");
    assert_eq!(
        assert_image_metadata_clean(&trailing, "image/webp", "t-webp-trail")
            .unwrap_err()
            .code,
        ErrorCode::BlossomExifStripFailed
    );
    let fixed = strip_image_metadata_strict(&trailing, "image/webp", "t-webp-trail-fix").unwrap();
    assert!(fixed.stripped_trailing_bytes > 0);
    assert_image_metadata_clean(&fixed.bytes, "image/webp", "t-webp-trail-ok").unwrap();
}

#[test]
fn unsupported_mime_or_corrupt_jpeg_png_webp_bytes_fail_closed() {
    assert_eq!(
        strip_image_metadata_strict(b"%PDF-1.7", "application/pdf", "t-pdf")
            .unwrap_err()
            .code,
        ErrorCode::BlossomMimeRejected
    );
    assert_eq!(
        strip_image_metadata_strict(b"\xFF\xD8\xFF\xE1\xFF\xFFtruncated", "image/jpeg", "t-cjpg")
            .unwrap_err()
            .code,
        ErrorCode::BlossomExifStripFailed
    );
    assert_eq!(
        strip_image_metadata_strict(b"\x89PNG\r\n\x1a\n\x00\x00\xFF\xFFbad", "image/png", "t-cpng")
            .unwrap_err()
            .code,
        ErrorCode::BlossomExifStripFailed
    );
    assert_eq!(
        strip_image_metadata_strict(b"RIFF\xFF\xFF\xFF\xFFWEBPbad", "image/webp", "t-cwebp")
            .unwrap_err()
            .code,
        ErrorCode::BlossomExifStripFailed
    );
}
