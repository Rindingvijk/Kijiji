/// Comprehensive Phase 4 Finetune Round 2 Unit, Security & UX Test Suite
/// (`docs/design/FINETUNE_ROUND_2_UX_SPEC.md` + `docs/architecture/NOSTR_MARKET_LISTINGS_30402.md`
/// + `LOW-FT2-01` + `LOW-FT2-02` + `SEC-FT2-01`..`SEC-FT2-06`).
///
/// Covers:
/// 1. Pure-Dart FIPS 180-4 SHA-256 NIST vectors
/// 2. Pure-Dart BIP-173 Bech32 polymod encode/verify + canonical `decodeMainnetBolt11Sats`
/// 3. `formatDmPaymentRequest` (`LOW-FT2-01` 3-line) & fail-closed `parseDmPaymentRequest`
/// 4. Pure-Dart ISO/IEC 18004:2015 QR encoder (finder/timing/alignment/format/version +
///    GF(256) Reed-Solomon syndrome == 0 across every interleaved RS block for V1..V17 + fail-closed overflow)
/// 5. `BoundedListingPhotoCache` owned-copy isolation, FIFO eviction zeroization & strict `lud16` parity
/// 6. `WEATHER-STABLE-01`: 0.0px header title shift & flush centerStart alignment across crossfade + 5s auto-revert
/// 7. Market `kind: 30402` composer & cards: EXIF-strip + Remove zeroization, KES<->sats, optional category/discount,
///    reserved trust-word rejection, >1 BTC rejection, member vs verified badge exclusivity & Market Pay
/// 8. Townsquare 2-way switch (`Local Hub | International`) + standalone DM button + scope-matched filters
///    (`All·Following·Trending·24h`) + DMs hiding all filters + `+` FAB -> New Chat (`PrivateDmsSheet`)
/// 9. Wallet header polish: `"Self-Custody Bitcoin"` removed, eye aligned on same row as balance, `QR` -> Static LN QR
/// 10. Edit Profile 2 consistent upload buttons + Settings collapsed `Advanced Wallet Settings` below Preferences
///     (`toggle_dock_labels` above fold at `320×640`), Personal & Shop External Address Save + Switch Back
///     (`resetToCommunityLightningAddress` + Shop Spend PIN + 72h notice + PIN clear + Web `KEYSTORE_UNAVAILABLE`)
/// 11. Receive Static QR default (`QrCodeView`), `+ Note` `AlertDialog`, Created Invoice `QrCodeView`,
///     `Send Request via DM` picker, incoming verified & spoofed DM Payment Request Cards, `Pay Now` locked amount,
///     `Paid` badge, fail-closed multi-invoice/testnet/bad-checksum DMs, and DM thread preview
/// 12. `COPY-PLAIN-01` zero jargon + `320×640` zero-overflow sweep + `DAG-03` static import check

import 'dart:convert' show utf8;
import 'dart:io' show Directory, File, FileSystemEntity;
import 'dart:typed_data' show Uint8List;

import 'package:flutter/services.dart' show MethodCall, SystemChannels;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/l10n/app_strings.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/tabs/market_tab.dart';
import 'package:project_communty_app/presentation/tabs/settings_tab.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/qr_code_encoder.dart';
import 'package:project_communty_app/presentation/widgets/qr_code_view.dart';
import 'package:project_communty_app/presentation/widgets/stift_icon.dart';

/// Builds a valid minimal 1×1 PNG with an embedded `eXIf` chunk so image sanitizer
/// exercises real EXIF-stripping + header validation.
Uint8List _buildValid1x1PngWithExif() {
  final List<int> bytes = <int>[
    // PNG signature
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
    // IHDR (13 bytes: 1x1, 8-bit RGB)
    0x00, 0x00, 0x00, 0x0D,
    0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x01,
    0x08, 0x02, 0x00, 0x00, 0x00,
    0x90, 0x77, 0x53, 0xDE,
    // eXIf chunk (GPS marker to be stripped)
    0x00, 0x00, 0x00, 0x04,
    0x65, 0x58, 0x49, 0x66,
    0x47, 0x50, 0x53, 0x21,
    0x00, 0x00, 0x00, 0x00,
    // IDAT (1x1 black pixel zlib stream)
    0x00, 0x00, 0x00, 0x0C,
    0x49, 0x44, 0x41, 0x54,
    0x08, 0xD7, 0x63, 0x60, 0x60, 0x60, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01,
    0x27, 0x34, 0x27, 0x0A,
    // IEND
    0x00, 0x00, 0x00, 0x00,
    0x49, 0x45, 0x4E, 0x44,
    0xAE, 0x42, 0x60, 0x82,
  ];
  return Uint8List.fromList(bytes);
}

String _sampleValidMainnetInvoice(String hrp, {int seed = 1}) {
  final List<int> payload = List<int>.generate(
    24,
    (int i) => (i + seed) % 32,
  );
  return encodeBech32(hrp, payload);
}

bool _containsSubsequence(Uint8List haystack, List<int> needle) {
  if (needle.isEmpty || needle.length > haystack.length) return false;
  for (int i = 0; i <= haystack.length - needle.length; i++) {
    bool match = true;
    for (int j = 0; j < needle.length; j++) {
      if (haystack[i + j] != needle[j]) {
        match = false;
        break;
      }
    }
    if (match) return true;
  }
  return false;
}

QrMatrix _flipSingleQrModule(QrMatrix matrix, int row, int col) {
  final int n = matrix.size;
  final Uint8List copy = Uint8List(n * n);
  for (int r = 0; r < n; r++) {
    for (int c = 0; c < n; c++) {
      copy[r * n + c] = matrix.isDark(r, c) ? 1 : 0;
    }
  }
  copy[row * n + col] ^= 1;
  return QrMatrix(
    version: matrix.version,
    size: n,
    maskPattern: matrix.maskPattern,
    isAlphanumericMode: matrix.isAlphanumericMode,
    modules: copy,
  );
}

void _assertQrStructuralInvariants(QrMatrix matrix) {
  final int n = matrix.size;
  final int v = matrix.version;
  expect(n, equals(21 + (v - 1) * 4));

  // 1. All 3 finder patterns (7x7 outer ring dark, 5x5 ring light, 3x3 center dark)
  final List<(int, int)> finders = <(int, int)>[
    (0, 0),
    (0, n - 7),
    (n - 7, 0),
  ];
  for (final (int r0, int c0) in finders) {
    for (int dr = 0; dr < 7; dr++) {
      for (int dc = 0; dc < 7; dc++) {
        final bool expected = dr == 0 ||
            dr == 6 ||
            dc == 0 ||
            dc == 6 ||
            (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4);
        expect(
          matrix.isDark(r0 + dr, c0 + dc),
          equals(expected),
          reason: 'Finder ($r0,$c0) mismatch at ($dr,$dc)',
        );
      }
    }
  }

  // 2. Separators around finders are light
  for (int i = 0; i < 8; i++) {
    expect(matrix.isDark(7, i), isFalse);
    expect(matrix.isDark(i, 7), isFalse);
    expect(matrix.isDark(7, n - 8 + i), isFalse);
    expect(matrix.isDark(i, n - 8), isFalse);
    expect(matrix.isDark(n - 8, i), isFalse);
    expect(matrix.isDark(n - 8 + i, 7), isFalse);
  }

  // 3. Timing patterns along row 6 and col 6
  for (int i = 8; i < n - 8; i++) {
    expect(matrix.isDark(6, i), equals(i.isEven));
    expect(matrix.isDark(i, 6), equals(i.isEven));
  }

  // 4. Explicit 5x5 alignment patterns on V2..V17 (`QA-FT2-01`)
  final QrVersionSpec spec = QrCodeEncoder.levelMSpecs[v - 1];
  for (final int r in spec.alignmentCoords) {
    for (final int c in spec.alignmentCoords) {
      final bool overlapsTopLeft = r <= 8 && c <= 8;
      final bool overlapsTopRight = r <= 8 && c >= n - 9;
      final bool overlapsBottomLeft = r >= n - 9 && c <= 8;
      if (overlapsTopLeft || overlapsTopRight || overlapsBottomLeft) {
        continue;
      }
      for (int dy = -2; dy <= 2; dy++) {
        for (int dx = -2; dx <= 2; dx++) {
          final int dist = dy.abs() > dx.abs() ? dy.abs() : dx.abs();
          expect(
            matrix.isDark(r + dy, c + dx),
            equals(dist != 1),
            reason: 'V$v alignment ($r,$c) mismatch at ($dy,$dx)',
          );
        }
      }
    }
  }

  // 5. Mandatory dark module at (4*V + 9, 8)
  expect(matrix.isDark(4 * v + 9, 8), isTrue);

  // 6. Full GF(256) Reed-Solomon syndrome == 0 across EVERY interleaved RS block
  // decoded directly from the final masked matrix!
  expect(
    QrCodeEncoder.verifyMatrixReedSolomonSyndromes(matrix),
    isTrue,
    reason: 'RS syndromes MUST be zero for Version $v mask ${matrix.maskPattern}',
  );

  // 7. Negative 1-bit-flipped data module MUST fail RS syndrome verification (`QA-FT2-01`)
  final QrMatrix corrupted = _flipSingleQrModule(matrix, n - 1, n - 1);
  expect(
    QrCodeEncoder.verifyMatrixReedSolomonSyndromes(corrupted),
    isFalse,
    reason: '1-bit flip at (${n - 1},${n - 1}) MUST produce non-zero RS syndrome on V$v',
  );
}

void main() {
  group('Round 2 Pure-Dart Cryptography, Parsers, QR & Cache Unit Invariants', () {
    test('FIPS 180-4 sha256Hex matches official NIST test vectors', () {
      expect(
        sha256Hex(Uint8List(0)),
        equals(
          'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        ),
      );
      expect(
        sha256Hex(Uint8List.fromList(utf8.encode('abc'))),
        equals(
          'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
        ),
      );
      expect(
        sha256Hex(
          Uint8List.fromList(
            utf8.encode(
              'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq',
            ),
          ),
        ),
        equals(
          '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
        ),
      );
    });

    test(
        'BIP-173 Bech32 polymod & decodeMainnetBolt11Sats enforce strict mainnet, multipliers, bounds, case, and checksum (0 test bypasses)',
        () {
      // Valid multipliers (m, u, n, p, none)
      final String invM = _sampleValidMainnetInvoice('lnbc10m');
      final String invU = _sampleValidMainnetInvoice('lnbc35u');
      final String invN = _sampleValidMainnetInvoice('lnbc35000n');
      final String invP = _sampleValidMainnetInvoice('lnbc35000000p');
      final String inv1Btc = _sampleValidMainnetInvoice('lnbc1');
      // CR-FT2-05: 13-digit 1 BTC encoded in pico-BTC matches Rust validate_mainnet_bolt11!
      final String inv1BtcPico =
          _sampleValidMainnetInvoice('lnbc1000000000000p');

      expect(decodeMainnetBolt11Sats(invM), equals(1000000));
      expect(decodeMainnetBolt11Sats(invU), equals(3500));
      expect(decodeMainnetBolt11Sats(invN), equals(3500));
      expect(decodeMainnetBolt11Sats(invP), equals(3500));
      expect(decodeMainnetBolt11Sats(inv1Btc), equals(100000000));
      expect(decodeMainnetBolt11Sats(inv1BtcPico), equals(100000000));
      // Uniform uppercase allowed per BIP-173
      expect(decodeMainnetBolt11Sats(invN.toUpperCase()), equals(3500));

      // CR-FT2-05: >1 BTC in pico-BTC, < 12 data+checksum chars, and total length < 20 MUST fail closed
      expect(
        decodeMainnetBolt11Sats(
          _sampleValidMainnetInvoice('lnbc1000000010000p'),
        ),
        isNull,
      );
      expect(
        decodeMainnetBolt11Sats(
          encodeBech32('lnbc35000n', const <int>[1, 2, 3, 4, 5]),
        ),
        isNull,
      );
      final String shortInv18 = encodeBech32(
        'lnbc1',
        const <int>[1, 2, 3, 4, 5, 6],
      );
      expect(shortInv18.length, lessThan(20));
      expect(decodeMainnetBolt11Sats(shortInv18), isNull);

      // Mixed case rejected
      final String mixedCase =
          '${invN.substring(0, 4).toUpperCase()}${invN.substring(4)}';
      expect(decodeMainnetBolt11Sats(mixedCase), isNull);

      // Single bit/char corruption in checksum or data fails BIP-173 polymod
      final String flippedLast = invN.endsWith('q')
          ? '${invN.substring(0, invN.length - 1)}p'
          : '${invN.substring(0, invN.length - 1)}q';
      expect(decodeMainnetBolt11Sats(flippedLast), isNull);

      // Bech32m constant (0x2bc830a3) checksum MUST be rejected (BOLT11 uses BIP-173 constant 1!)
      expect(
        verifyBech32Checksum('bc', const <int>[
          1, 0, 14, 20, 15, 7, 13, 26, 0, 25, 18, 6, 11, 13, 8, 21, 4, 20, 3,
          17, 2, 29, 3, 12, 29, 3, 4, 15, 24, 20, 6, 14, 30, 22,
          // Bech32m checksum for a valid taproot address fails BIP-173 constant 1
          15, 19, 10, 4, 29, 14,
        ]),
        isFalse,
      );

      // Non-mainnet prefixes rejected
      expect(
        decodeMainnetBolt11Sats(_sampleValidMainnetInvoice('lntb35000n')),
        isNull,
      );
      expect(
        decodeMainnetBolt11Sats(_sampleValidMainnetInvoice('lnbcrt35000n')),
        isNull,
      );
      expect(
        decodeMainnetBolt11Sats(_sampleValidMainnetInvoice('lntbs35000n')),
        isNull,
      );

      // Amountless, leading zero, zero, sub-satoshi, > 1 BTC, > 2048 chars rejected
      expect(
        decodeMainnetBolt11Sats(_sampleValidMainnetInvoice('lnbc')),
        isNull,
      );
      expect(
        decodeMainnetBolt11Sats(_sampleValidMainnetInvoice('lnbc0500n')),
        isNull,
      );
      expect(
        decodeMainnetBolt11Sats(_sampleValidMainnetInvoice('lnbc0n')),
        isNull,
      );
      expect(
        decodeMainnetBolt11Sats(_sampleValidMainnetInvoice('lnbc3505n')),
        isNull,
      );
      expect(
        decodeMainnetBolt11Sats(_sampleValidMainnetInvoice('lnbc35005000p')),
        isNull,
      );
      expect(
        decodeMainnetBolt11Sats(_sampleValidMainnetInvoice('lnbc2')),
        isNull,
      );
      expect(
        decodeMainnetBolt11Sats(
          _sampleValidMainnetInvoice('lnbc1000000010n'),
        ),
        isNull,
      );
      final String oversized = encodeBech32(
        'lnbc35000n',
        List<int>.filled(2045, 1),
      );
      expect(oversized.length, greaterThan(2048));
      expect(decodeMainnetBolt11Sats(oversized), isNull);
    });

    test(
        'LOW-FT2-01 & SEC-FT2-01: formatDmPaymentRequest (3-line) & parseDmPaymentRequest anti-spoofing, BiDi, multi-invoice & dual-note parsing',
        () {
      final String inv3500 = _sampleValidMainnetInvoice('lnbc35000n', seed: 3);

      // 1. Clean 3-line format with fiat + note
      final String formatted = formatDmPaymentRequest(
        amountSats: 3500,
        bolt11Invoice: inv3500,
        fiatAmountDisplay: '350 KES',
        note: 'Fresh <mangoes> \u202E lightning:lnbc999n',
      );
      expect(
        formatted,
        equals(
          'Payment request: 350 KES (3,500 sats)\n'
          'Note: Fresh mangoes 999n\n'
          'lightning:$inv3500',
        ),
      );

      // Clean parse of 3-line format
      final ParsedDmPaymentRequest? parsedClean =
          parseDmPaymentRequest(formatted);
      expect(parsedClean, isNotNull);
      expect(parsedClean!.verifiedAmountSats, equals(3500));
      expect(parsedClean.normalizedInvoice, equals(inv3500));
      expect(parsedClean.sanitizedNote, equals('Fresh mangoes 999n'));
      expect(parsedClean.hasAmountMismatchWarning, isFalse);

      // 2. Omitting note & fiat (24h Sats-Only mode)
      final String satsOnlyFmt = formatDmPaymentRequest(
        amountSats: 3500,
        bolt11Invoice: inv3500,
      );
      expect(
        satsOnlyFmt,
        equals('Payment request: 3,500 sats\nlightning:$inv3500'),
      );
      final ParsedDmPaymentRequest? parsedSatsOnly =
          parseDmPaymentRequest(satsOnlyFmt);
      expect(parsedSatsOnly, isNotNull);
      expect(parsedSatsOnly!.sanitizedNote, isNull);
      expect(parsedSatsOnly.hasAmountMismatchWarning, isFalse);

      // 3. Interop em-dash note extraction (`— Fresh mangoes`)
      final ParsedDmPaymentRequest? parsedDash = parseDmPaymentRequest(
        'Payment request: 350 KES (3,500 sats) — Fresh mangoes\n\nlightning:$inv3500',
      );
      expect(parsedDash, isNotNull);
      expect(parsedDash!.sanitizedNote, equals('Fresh mangoes'));
      expect(parsedDash.hasAmountMismatchWarning, isFalse);

      // 4. Spoofed free-text sats amount -> verifiedAmountSats stays 3500 + hasAmountMismatchWarning == true
      final ParsedDmPaymentRequest? spoofSats = parseDmPaymentRequest(
        'Payment request: 10 sats\nNote: Cheap\nlightning:$inv3500',
      );
      expect(spoofSats, isNotNull);
      expect(spoofSats!.verifiedAmountSats, equals(3500));
      expect(spoofSats.hasAmountMismatchWarning, isTrue);

      // 5. Spoofed free-text BTC amount (including leading-dot `.00001 BTC` per LOW-SEC-FT2-01) -> hasAmountMismatchWarning == true
      final ParsedDmPaymentRequest? spoofBtc = parseDmPaymentRequest(
        'Only 0.00001 BTC!\nlightning:$inv3500',
      );
      expect(spoofBtc, isNotNull);
      expect(spoofBtc!.verifiedAmountSats, equals(3500));
      expect(spoofBtc.hasAmountMismatchWarning, isTrue);

      for (final String leadingDotSpoof in <String>[
        'Pay .00001 BTC\nlightning:$inv3500',
        '.00001 BTC\nlightning:$inv3500',
        'Payment (.00001 BTC)\nlightning:$inv3500',
      ]) {
        final ParsedDmPaymentRequest? parsedDotSpoof =
            parseDmPaymentRequest(leadingDotSpoof);
        expect(parsedDotSpoof, isNotNull);
        expect(parsedDotSpoof!.verifiedAmountSats, equals(3500));
        expect(
          parsedDotSpoof.hasAmountMismatchWarning,
          isTrue,
          reason: 'Leading-dot BTC claim MUST trigger mismatch warning: $leadingDotSpoof',
        );
      }

      // Matching leading-dot BTC claim (`.000035 BTC` == 3500 sats) stays clean
      final ParsedDmPaymentRequest? matchingDotBtc = parseDmPaymentRequest(
        'Pay .000035 BTC\nlightning:$inv3500',
      );
      expect(matchingDotBtc, isNotNull);
      expect(matchingDotBtc!.verifiedAmountSats, equals(3500));
      expect(matchingDotBtc.hasAmountMismatchWarning, isFalse);

      // 6. BiDi override/isolate in surrounding text -> hasAmountMismatchWarning == true
      final ParsedDmPaymentRequest? bidiSpoof = parseDmPaymentRequest(
        'Payment request: \u202E3,500 sats\nlightning:$inv3500',
      );
      expect(bidiSpoof, isNotNull);
      expect(bidiSpoof!.verifiedAmountSats, equals(3500));
      expect(bidiSpoof.hasAmountMismatchWarning, isTrue);

      // 7. Fail-closed rejections (return null -> plain text, NO Pay Now card!)
      final String inv500 = _sampleValidMainnetInvoice('lnbc5000n', seed: 9);
      // Multi-invoice DM (>1 lightning:/lnbc tokens)
      expect(
        parseDmPaymentRequest('lightning:$inv3500\nlightning:$inv500'),
        isNull,
      );
      expect(
        parseDmPaymentRequest('Pay lightning:$inv3500 or $inv500'),
        isNull,
      );
      // Testnet
      expect(
        parseDmPaymentRequest(
          'lightning:${_sampleValidMainnetInvoice('lntb35000n')}',
        ),
        isNull,
      );
      // Invalid checksum
      expect(
        parseDmPaymentRequest('lightning:lnbc35000n1pqpzry9x8gf2tvdw0s'),
        isNull,
      );
      // Zero / amountless / > 1 BTC
      expect(
        parseDmPaymentRequest(
          'lightning:${_sampleValidMainnetInvoice('lnbc')}',
        ),
        isNull,
      );
      expect(
        parseDmPaymentRequest(
          'lightning:${_sampleValidMainnetInvoice('lnbc2')}',
        ),
        isNull,
      );
    });

    test(
        'ISO/IEC 18004 QrCodeEncoder verifies finders/timing/dark-module & GF(256) RS syndrome == 0 across Alphanumeric, Byte & V17 boundary + fail-closed overflow',
        () {
      // 1. "HELLO WORLD" (Version 1-M Alphanumeric, 21x21)
      final QrMatrix? hello = QrCodeEncoder.tryEncode('HELLO WORLD');
      expect(hello, isNotNull);
      expect(hello!.version, equals(1));
      expect(hello.size, equals(21));
      expect(hello.isAlphanumericMode, isTrue);
      _assertQrStructuralInvariants(hello);

      // 2. Lowercase Static Lightning Address URI (Byte mode due to `@` and lowercase)
      final QrMatrix? staticLn = QrCodeEncoder.tryEncode(
        'lightning:mamagrace@rindingvijk.com',
      );
      expect(staticLn, isNotNull);
      expect(staticLn!.isAlphanumericMode, isFalse);
      _assertQrStructuralInvariants(staticLn);

      // 3. 350-char uppercase LIGHTNING:LNBC... invoice (Alphanumeric mode, V10-M or similar)
      final String bolt350 =
          'LIGHTNING:LNBC35000N1P${'QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L' * 10}ABCDEFGH';
      expect(bolt350.length, equals(350));
      final QrMatrix? invQr = QrCodeEncoder.tryEncode(bolt350);
      expect(invQr, isNotNull);
      expect(invQr!.isAlphanumericMode, isTrue);
      expect(invQr.version, greaterThanOrEqualTo(7)); // exercises Golay(18,6) version bits!
      _assertQrStructuralInvariants(invQr);

      // 4. 450-byte UTF-8 Byte mode payload (exercises multi-block RS interleaving on V16/V17)
      final String byte450 =
          'lightning:${'a' * 424}@rindingvijk.com';
      expect(utf8.encode(byte450).length, equals(450));
      final QrMatrix? byteQr = QrCodeEncoder.tryEncode(byte450);
      expect(byteQr, isNotNull);
      expect(byteQr!.isAlphanumericMode, isFalse);
      _assertQrStructuralInvariants(byteQr);

      // 5. Exact V1..V17 Alphanumeric sweep: verifies alignment patterns (V2..V17),
      //    RS syndromes == 0, and 1-bit-flipped RS syndrome == false (`QA-FT2-01`)
      for (final QrVersionSpec spec in QrCodeEncoder.levelMSpecs) {
        final int countBits = spec.version <= 9 ? 9 : 11;
        final int maxPayloadBits = spec.dataCodewords * 8 - 4 - countBits;
        final int pairs = maxPayloadBits ~/ 11;
        final int rem = maxPayloadBits % 11;
        final int maxAlnumLen = pairs * 2 + (rem >= 6 ? 1 : 0);
        final QrMatrix? m = QrCodeEncoder.tryEncode('A' * maxAlnumLen);
        expect(m, isNotNull, reason: 'V${spec.version} max len $maxAlnumLen');
        expect(m!.version, equals(spec.version));
        expect(m.size, equals(spec.size));
        _assertQrStructuralInvariants(m);
      }

      // 6. CR-FT2-01: Consistent .roundToDouble() grid boundaries on V17 (size=85, totalModules=93)
      //    at size=148, 152, 156, 168 preserve exact shared integer edges AND >= 1.0 px white gaps
      //    across finder pattern rings (`c=0` vs `c=2`, `r=0` vs `r=2`) and timing patterns!
      for (final double qrSide in const <double>[148.0, 152.0, 156.0, 168.0]) {
        final Size canvasSize = Size.square(qrSide);
        // Adjacent modules share exact integer edges (zero sub-pixel hairlines)
        for (int idx = 0; idx < 84; idx++) {
          final Rect a = QrCodeView.computeModuleRect(
            canvasSize: canvasSize,
            matrixSize: 85,
            quietZoneModules: 4,
            row: idx,
            col: idx,
          );
          final Rect b = QrCodeView.computeModuleRect(
            canvasSize: canvasSize,
            matrixSize: 85,
            quietZoneModules: 4,
            row: idx + 1,
            col: idx + 1,
          );
          expect(a.bottom, equals(b.top));
          expect(a.right, equals(b.left));
          expect(a.width, greaterThanOrEqualTo(1.0));
          expect(a.height, greaterThanOrEqualTo(1.0));
        }

        // Finder pattern ring 1-module white gaps (c=0 vs c=2, r=0 vs r=2, c=4 vs c=6, r=4 vs r=6)
        for (final (int rBase, int cBase) in const <(int, int)>[
          (0, 0),
          (0, 85 - 7),
          (85 - 7, 0),
        ]) {
          final Rect c0 = QrCodeView.computeModuleRect(
            canvasSize: canvasSize,
            matrixSize: 85,
            quietZoneModules: 4,
            row: rBase + 3,
            col: cBase + 0,
          );
          final Rect c2 = QrCodeView.computeModuleRect(
            canvasSize: canvasSize,
            matrixSize: 85,
            quietZoneModules: 4,
            row: rBase + 3,
            col: cBase + 2,
          );
          final Rect c4 = QrCodeView.computeModuleRect(
            canvasSize: canvasSize,
            matrixSize: 85,
            quietZoneModules: 4,
            row: rBase + 3,
            col: cBase + 4,
          );
          final Rect c6 = QrCodeView.computeModuleRect(
            canvasSize: canvasSize,
            matrixSize: 85,
            quietZoneModules: 4,
            row: rBase + 3,
            col: cBase + 6,
          );
          expect(
            c2.left - c0.right,
            greaterThanOrEqualTo(1.0),
            reason: 'Finder col 1 white gap collapsed at size=$qrSide',
          );
          expect(
            c6.left - c4.right,
            greaterThanOrEqualTo(1.0),
            reason: 'Finder col 5 white gap collapsed at size=$qrSide',
          );

          final Rect r0 = QrCodeView.computeModuleRect(
            canvasSize: canvasSize,
            matrixSize: 85,
            quietZoneModules: 4,
            row: rBase + 0,
            col: cBase + 3,
          );
          final Rect r2 = QrCodeView.computeModuleRect(
            canvasSize: canvasSize,
            matrixSize: 85,
            quietZoneModules: 4,
            row: rBase + 2,
            col: cBase + 3,
          );
          final Rect r4 = QrCodeView.computeModuleRect(
            canvasSize: canvasSize,
            matrixSize: 85,
            quietZoneModules: 4,
            row: rBase + 4,
            col: cBase + 3,
          );
          final Rect r6 = QrCodeView.computeModuleRect(
            canvasSize: canvasSize,
            matrixSize: 85,
            quietZoneModules: 4,
            row: rBase + 6,
            col: cBase + 3,
          );
          expect(
            r2.top - r0.bottom,
            greaterThanOrEqualTo(1.0),
            reason: 'Finder row 1 white gap collapsed at size=$qrSide',
          );
          expect(
            r6.top - r4.bottom,
            greaterThanOrEqualTo(1.0),
            reason: 'Finder row 5 white gap collapsed at size=$qrSide',
          );
        }

        // Timing patterns (row 6 and col 6, alternating even dark / odd light modules)
        for (int i = 8; i < 85 - 10; i += 2) {
          final Rect hDark0 = QrCodeView.computeModuleRect(
            canvasSize: canvasSize,
            matrixSize: 85,
            quietZoneModules: 4,
            row: 6,
            col: i,
          );
          final Rect hDark2 = QrCodeView.computeModuleRect(
            canvasSize: canvasSize,
            matrixSize: 85,
            quietZoneModules: 4,
            row: 6,
            col: i + 2,
          );
          expect(
            hDark2.left - hDark0.right,
            greaterThanOrEqualTo(1.0),
            reason: 'Horizontal timing gap collapsed at col=${i + 1}, size=$qrSide',
          );

          final Rect vDark0 = QrCodeView.computeModuleRect(
            canvasSize: canvasSize,
            matrixSize: 85,
            quietZoneModules: 4,
            row: i,
            col: 6,
          );
          final Rect vDark2 = QrCodeView.computeModuleRect(
            canvasSize: canvasSize,
            matrixSize: 85,
            quietZoneModules: 4,
            row: i + 2,
            col: 6,
          );
          expect(
            vDark2.top - vDark0.bottom,
            greaterThanOrEqualTo(1.0),
            reason: 'Vertical timing gap collapsed at row=${i + 1}, size=$qrSide',
          );
        }
      }

      // 7. Fail-closed empty and overflow
      expect(QrCodeEncoder.tryEncode(''), isNull);
      expect(QrCodeEncoder.tryEncode('A' * 735), isNull);
      expect(QrCodeEncoder.tryEncode('a' * 505), isNull);
    });

    test(
        'BoundedListingPhotoCache enforces owned-copy isolation, <=32 FIFO & <=16 MiB zeroization; validateLud16FormatStrict matches Rust rules',
        () {
      final BoundedListingPhotoCache cache = BoundedListingPhotoCache();
      // Empty and > maxTotalBytes rejected BEFORE copying or evicting
      expect(cache.putOwnedCopy('empty', Uint8List(0)), isNull);
      expect(
        cache.putOwnedCopy(
          'too_big',
          Uint8List(BoundedListingPhotoCache.maxTotalBytes + 1),
        ),
        isNull,
      );
      expect(cache.count, equals(0));
      expect(cache.totalBytes, equals(0));

      final Uint8List callerBuf = Uint8List.fromList(<int>[1, 2, 3, 4, 5]);
      final Uint8List stored = cache.putOwnedCopy('k0', callerBuf)!;
      // Mutating caller buffer does NOT mutate stored copy
      callerBuf.fillRange(0, callerBuf.length, 0xFF);
      expect(stored, equals(<int>[1, 2, 3, 4, 5]));

      // CR-FT2-02: Identical content-addressed re-put promotes to MRU WITHOUT zeroizing live buffer!
      final Uint8List stored2 = cache.putOwnedCopy(
        'k1',
        Uint8List.fromList(<int>[9, 8, 7]),
      )!;
      final Uint8List rePut = cache.putOwnedCopy(
        'k0',
        Uint8List.fromList(<int>[1, 2, 3, 4, 5]),
      )!;
      expect(identical(rePut, stored), isTrue);
      expect(stored, equals(<int>[1, 2, 3, 4, 5]));

      // Fill past 32 entries -> oldest key (`k1`, since `k0` was promoted to MRU) is evicted & zeroized!
      for (int i = 2; i <= 32; i++) {
        cache.putOwnedCopy('k$i', Uint8List.fromList(<int>[i, i + 1, i + 2]));
      }
      expect(cache.count, equals(32));
      expect(cache.get('k1'), isNull);
      expect(stored2.every((int b) => b == 0), isTrue);
      expect(cache.get('k0'), isNotNull);
      expect(stored, equals(<int>[1, 2, 3, 4, 5]));

      // clearAndZeroize wipes remaining buffers in-place
      final Uint8List kept = cache.get('k32')!;
      expect(kept.any((int b) => b != 0), isTrue);
      cache.clearAndZeroize();
      expect(cache.count, equals(0));
      expect(cache.totalBytes, equals(0));
      expect(kept.every((int b) => b == 0), isTrue);
      expect(stored.every((int b) => b == 0), isTrue);

      // CR-FT2-02: <= 16 MiB total-byte eviction boundary (8 x 2 MiB fits; 9th evicts & zeroizes oldest!)
      const int twoMiB = 2 * 1024 * 1024;
      final Uint8List big0 = Uint8List(twoMiB)..fillRange(0, twoMiB, 0xAA);
      final Uint8List storedBig0 = cache.putOwnedCopy('big0', big0)!;
      for (int i = 1; i < 8; i++) {
        final Uint8List chunk = Uint8List(twoMiB)..fillRange(0, twoMiB, i + 1);
        expect(cache.putOwnedCopy('big$i', chunk), isNotNull);
      }
      expect(cache.count, equals(8));
      expect(cache.totalBytes, equals(BoundedListingPhotoCache.maxTotalBytes));
      expect(storedBig0[0], equals(0xAA));

      final Uint8List big8 = Uint8List(twoMiB)..fillRange(0, twoMiB, 0xBB);
      final Uint8List storedBig8 = cache.putOwnedCopy('big8', big8)!;
      expect(cache.count, equals(8));
      expect(cache.totalBytes, equals(BoundedListingPhotoCache.maxTotalBytes));
      expect(cache.get('big0'), isNull);
      expect(storedBig0.every((int b) => b == 0), isTrue);
      expect(storedBig8[0], equals(0xBB));
      cache.clearAndZeroize();
      expect(storedBig8.every((int b) => b == 0), isTrue);

      // CR-FT2-02 & LOW-SEC-FT2-02: Duplicate photo on 2 listings keeps Listing 1's valid bytes,
      // and lockAndWipeWebSession() degrades both to null (NOT zeroed Uint8List!) and clears prior handles!
      final FakeAppRuntimeFacade dupFacade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
      );
      final Uint8List dupPng = _buildValid1x1PngWithExif();
      final MarketListingPublishResult pubA = dupFacade.publishMarketListing(
        title: 'Fresh Avocados Batch 1',
        description: 'Morning crate',
        priceSats: 2000,
        priceAmountStr: '200',
        currency: 'KES',
        category: 'Fresh Produce',
        photoBytes: dupPng,
      );
      final MarketListingPublishResult pubB = dupFacade.publishMarketListing(
        title: 'Fresh Avocados Batch 2',
        description: 'Afternoon crate',
        priceSats: 2200,
        priceAmountStr: '220',
        currency: 'KES',
        category: 'Fresh Produce',
        photoBytes: dupPng,
      );
      expect(pubA.success, isTrue);
      expect(pubB.success, isTrue);
      expect(dupFacade.cachedListingPhotoCount, equals(1));
      final List<MarketProductItem> loadedAfterDup =
          dupFacade.loadMarketListings();
      final MarketProductItem listingA = loadedAfterDup.firstWhere(
        (MarketProductItem p) => p.name == 'Fresh Avocados Batch 1',
      );
      final MarketProductItem listingB = loadedAfterDup.firstWhere(
        (MarketProductItem p) => p.name == 'Fresh Avocados Batch 2',
      );
      expect(listingA.photoBytes, isNotNull);
      expect(listingB.photoBytes, isNotNull);
      expect(listingA.photoBytes!.any((int b) => b != 0), isTrue);
      expect(listingB.photoBytes!.any((int b) => b != 0), isTrue);
      // QA-FT2-02: EXIF chunk & GPS marker strictly absent from stored listing bytes
      expect(
        _containsSubsequence(
          listingA.photoBytes!,
          const <int>[0x65, 0x58, 0x49, 0x66],
        ),
        isFalse,
      );
      expect(
        _containsSubsequence(
          listingA.photoBytes!,
          const <int>[0x47, 0x50, 0x53, 0x21],
        ),
        isFalse,
      );

      final Uint8List liveSharedBuf = listingA.photoBytes!;
      dupFacade.lockAndWipeWebSession();
      expect(liveSharedBuf.every((int b) => b == 0), isTrue);
      expect(dupFacade.cachedListingPhotoCount, equals(0));
      final List<MarketProductItem> loadedAfterWipe =
          dupFacade.loadMarketListings();
      expect(
        loadedAfterWipe
            .firstWhere(
              (MarketProductItem p) => p.name == 'Fresh Avocados Batch 1',
            )
            .photoBytes,
        isNull,
      );
      expect(
        loadedAfterWipe
            .firstWhere(
              (MarketProductItem p) => p.name == 'Fresh Avocados Batch 2',
            )
            .photoBytes,
        isNull,
      );
      // LOW-SEC-FT2-02: prior community handle cleared on lockAndWipeWebSession
      final ProfileOperationResult resetAfterWipe =
          dupFacade.resetToCommunityLightningAddress(isShop: false);
      expect(resetAfterWipe.success, isTrue);
      expect(resetAfterWipe.lud16, isNull);
      expect(resetAfterWipe.lud16State, equals(Lud16States.unclaimed));

      // Strict lud16 validator parity with Rust validate_lud16_format
      expect(
        AppRuntimeFacade.validateLud16FormatStrict('grace@rindingvijk.com'),
        equals('grace@rindingvijk.com'),
      );
      expect(
        AppRuntimeFacade.validateLud16FormatStrict(
          'mama.grace_1@wallet.example.org',
        ),
        equals('mama.grace_1@wallet.example.org'),
      );
      for (final String bad in const <String>[
        'alice@localhost',
        'alice@sub.localhost',
        'alice@printer.local',
        'alice@service.internal',
        'alice@host.arpa',
        'alice@box.lan',
        'alice@router.home',
        'alice@xn--punycode.com',
        'alice@127.0.0.1',
        'alice@[::1]',
        'alice@foo..bar.com',
        'alice@.leading.com',
        'alice@trailing-.com',
        'alice@-leading.com',
        'no-at-sign.com',
      ]) {
        expect(
          AppRuntimeFacade.validateLud16FormatStrict(bad),
          isNull,
          reason: '$bad MUST be rejected by validateLud16FormatStrict',
        );
      }
    });
  });

  group('Round 2 UX Workstreams & Security Integration Widget Tests', () {
    tearDown(() {
      ProfileImagePicker.testPickerOverride = null;
    });

    testWidgets(
        '1. WEATHER-STABLE-01: Header weather icon -> 23°C crossfade keeps 0.0px header_title shift, <=0.5px centerStart flush alignment, >=48x44 & 44x44 targets, and auto-reverts after 5s',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await tester.pumpWidget(
        SovereignCommunityApp(
          facade: FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
          ),
        ),
      );
      await tester.pumpAndSettle();

      final Rect titleBefore = tester.getRect(find.byKey(const Key('header_title')));
      final Rect iconRectBefore =
          tester.getRect(find.byKey(const Key('header_weather_icon')));
      final Size weatherBtnSize =
          tester.getSize(find.byKey(const Key('header_weather_btn')));
      final Size bellSize =
          tester.getSize(find.byKey(const Key('header_notifications_btn')));

      expect(weatherBtnSize.width, greaterThanOrEqualTo(48));
      expect(weatherBtnSize.height, greaterThanOrEqualTo(44));
      expect(bellSize.width, greaterThanOrEqualTo(44));
      expect(bellSize.height, greaterThanOrEqualTo(44));

      // Tap weather toggle -> check mid-crossfade (100ms) and settled (250ms)
      await tester.tap(find.byKey(const Key('header_weather_btn')));
      await tester.pump(const Duration(milliseconds: 100));
      final Rect titleMid = tester.getRect(find.byKey(const Key('header_title')));
      expect((titleMid.left - titleBefore.left).abs(), equals(0.0));
      expect((titleMid.top - titleBefore.top).abs(), equals(0.0));

      await tester.pump(const Duration(milliseconds: 250));
      final Rect titleAfter = tester.getRect(find.byKey(const Key('header_title')));
      expect((titleAfter.left - titleBefore.left).abs(), equals(0.0));
      expect((titleAfter.top - titleBefore.top).abs(), equals(0.0));

      expect(find.byKey(const Key('header_weather_temp_text')), findsOneWidget);
      final Rect tempRect =
          tester.getRect(find.byKey(const Key('header_weather_temp_text')));
      expect((tempRect.left - iconRectBefore.left).abs(), lessThanOrEqualTo(0.5));

      // Auto-reverts cleanly to vector icon after 5 seconds
      await tester.pump(const Duration(seconds: 5));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('header_weather_icon')), findsOneWidget);
      expect(find.byKey(const Key('header_weather_temp_text')), findsNothing);
      expect(tester.takeException(), isNull);
    });

    testWidgets(
        '2. MARKET-30402-01: Market composer EXIF-strip + Remove zeroization, KES<->sats preview, optional null category, reserved trust-word & >1 BTC rejection, member vs verified badge styling & Market Pay',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
      );
      final Uint8List validPng = _buildValid1x1PngWithExif();
      ProfileImagePicker.testPickerOverride = () async => validPng;

      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('dock_tab_market')));
      await tester.pumpAndSettle();

      // Open Market Add Listing sheet
      await tester.tap(find.byKey(const Key('primary_add_fab')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('market_add_product_sheet')), findsOneWidget);
      // Legacy scope badge pill removed in favor of clean top Post As switcher
      expect(find.byKey(const Key('market_compose_scope_badge')), findsNothing);
      // Old Round 1 switch removed
      expect(find.byKey(const Key('market_deal_switch')), findsNothing);

      // Upload photo -> Image.memory renders inside market_compose_photo_preview -> Remove zeroizes buffer in-place (`QA-FT2-02`)!
      final Finder photoImageFinder = find.descendant(
        of: find.byKey(const Key('market_compose_photo_preview')),
        matching: find.byType(Image),
      );
      expect(photoImageFinder, findsNothing);

      await tester.tap(find.byKey(const Key('market_upload_photo_btn')));
      await tester.pumpAndSettle();
      expect(photoImageFinder, findsOneWidget);
      expect(find.byKey(const Key('market_remove_photo_btn')), findsOneWidget);
      final Uint8List removedPreviewBuf =
          (tester.widget<Image>(photoImageFinder).image as MemoryImage).bytes;
      expect(removedPreviewBuf.any((int b) => b != 0), isTrue);
      expect(
        _containsSubsequence(
          removedPreviewBuf,
          const <int>[0x65, 0x58, 0x49, 0x66],
        ),
        isFalse,
      );

      await tester.tap(find.byKey(const Key('market_remove_photo_btn')));
      await tester.pumpAndSettle();
      expect(photoImageFinder, findsNothing);
      expect(removedPreviewBuf.every((int b) => b == 0), isTrue);

      // Re-upload photo -> dismissing composer without publishing zeroizes buffer on dispose() (`QA-FT2-02`)!
      await tester.tap(find.byKey(const Key('market_upload_photo_btn')));
      await tester.pumpAndSettle();
      expect(photoImageFinder, findsOneWidget);
      final Uint8List disposedPreviewBuf =
          (tester.widget<Image>(photoImageFinder).image as MemoryImage).bytes;
      expect(disposedPreviewBuf.any((int b) => b != 0), isTrue);
      Navigator.of(
        tester.element(find.byKey(const Key('market_add_product_sheet'))),
      ).pop();
      await tester.pumpAndSettle();
      expect(disposedPreviewBuf.every((int b) => b == 0), isTrue);

      // Re-open composer & upload photo for publish
      await tester.tap(find.byKey(const Key('primary_add_fab')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('market_upload_photo_btn')));
      await tester.pumpAndSettle();
      expect(photoImageFinder, findsOneWidget);

      // Name + Description + KES price shows live fixed-point sats preview + KES <-> sats toggle (`QA-FT2-03`)
      await tester.enterText(
        find.byKey(const Key('market_product_name_input')),
        'Organic Hibiscus Tea',
      );
      await tester.enterText(
        find.byKey(const Key('market_product_description_input')),
        'Sun-dried Kimbo petals, 250g kraft pouch.',
      );
      await tester.enterText(
        find.byKey(const Key('market_product_price_input')),
        '250',
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('market_price_live_preview')),
        findsOneWidget,
      );
      expect(
        tester
            .widget<Text>(find.byKey(const Key('market_price_live_preview')))
            .data,
        contains('2,500 sats'),
      );

      // QA-FT2-03: Toggle KES -> sats -> KES converts cleanly
      await tester.tap(find.byKey(const Key('market_price_unit_toggle_btn')));
      await tester.pumpAndSettle();
      expect(
        tester
            .widget<TextField>(
              find.byKey(const Key('market_product_price_input')),
            )
            .controller!
            .text,
        equals('2500'),
      );
      expect(
        tester
            .widget<Text>(find.byKey(const Key('market_price_live_preview')))
            .data,
        contains('250 KES'),
      );
      await tester.tap(find.byKey(const Key('market_price_unit_toggle_btn')));
      await tester.pumpAndSettle();
      expect(
        tester
            .widget<TextField>(
              find.byKey(const Key('market_product_price_input')),
            )
            .controller!
            .text,
        equals('250'),
      );

      // Mandatory Category check: starts unselected, blocks submit until selected, then selects cleanly!
      expect(
        tester
            .widget<ChoiceChip>(find.byKey(const Key('market_cat_goods')))
            .selected,
        isFalse,
      );
      await tester.ensureVisible(
        find.byKey(const Key('market_publish_product_btn')),
      );
      await tester.tap(find.byKey(const Key('market_publish_product_btn')));
      await tester.pumpAndSettle();
      expect(
        find.text('Please select a category for your listing.'),
        findsOneWidget,
      );

      await tester.ensureVisible(find.byKey(const Key('market_cat_goods')));
      await tester.tap(find.byKey(const Key('market_cat_goods')));
      await tester.pumpAndSettle();
      expect(
        tester
            .widget<ChoiceChip>(find.byKey(const Key('market_cat_goods')))
            .selected,
        isTrue,
      );

      // Reserved trust word in member discount badge MUST fail closed with inline error!
      await tester.ensureVisible(
        find.byKey(const Key('market_product_discount_input')),
      );
      await tester.enterText(
        find.byKey(const Key('market_product_discount_input')),
        'Verified Deal',
      );
      await tester.ensureVisible(
        find.byKey(const Key('market_publish_product_btn')),
      );
      await tester.tap(find.byKey(const Key('market_publish_product_btn')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('market_product_error_banner')),
        findsOneWidget,
      );

      // Replace with clean free-text member discount badge & publish with selected Goods category
      await tester.ensureVisible(
        find.byKey(const Key('market_product_discount_input')),
      );
      await tester.enterText(
        find.byKey(const Key('market_product_discount_input')),
        'Fresh harvest · 5% off',
      );
      await tester.pumpAndSettle();
      await tester.ensureVisible(
        find.byKey(const Key('market_publish_product_btn')),
      );
      await tester.tap(find.byKey(const Key('market_publish_product_btn')));
      await tester.pumpAndSettle();

      // Sheet closed and new listing appears in Market with photo + Goods category + member discount badge
      expect(find.byKey(const Key('market_add_product_sheet')), findsNothing);
      expect(find.text('Organic Hibiscus Tea'), findsOneWidget);
      expect(find.text('Fresh harvest · 5% off'), findsOneWidget);
      expect(facade.cachedListingPhotoCount, greaterThanOrEqualTo(1));

      final MarketProductItem published = facade
          .loadMarketListings()
          .firstWhere((MarketProductItem p) => p.name == 'Organic Hibiscus Tea');
      expect(published.category, equals('Goods'));
      expect(published.priceSats, equals(2500));
      expect(published.isVerifiedMerchantDiscount, isFalse);

      // Member discount pill uses Warm Paper + Bitcoin Orange outline (NEVER Sun-Gold!)
      final Container memberPill = tester.widget<Container>(
        find.byKey(Key('market_product_discount_${published.id}')),
      );
      final BoxDecoration memberDec = memberPill.decoration! as BoxDecoration;
      expect(memberDec.color, equals(KijijiTokens.surfacePaper));
      expect(memberDec.border, isNotNull);

      // Seeded verified merchant discount pill uses Sun-Gold exclusively
      final Container verifiedPill = tester.widget<Container>(
        find.byKey(const Key('market_product_discount_prod_1')),
      );
      final BoxDecoration verifiedDec =
          verifiedPill.decoration! as BoxDecoration;
      expect(verifiedDec.color, equals(KijijiTokens.surfaceSunGold));

      // CR-FT2-06: Fiat leading-zero ("050" -> "50" KES) and sub-1-unit ("0.50" -> "5" SAT) canonicalization
      await tester.tap(find.byKey(const Key('primary_add_fab')));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('market_product_name_input')),
        'Leading Zero Tomatoes',
      );
      await tester.enterText(
        find.byKey(const Key('market_product_price_input')),
        '050',
      );
      await tester.pumpAndSettle();
      await tester.ensureVisible(
        find.byKey(const Key('market_cat_fresh_produce')),
      );
      await tester.tap(find.byKey(const Key('market_cat_fresh_produce')));
      await tester.pumpAndSettle();
      await tester.ensureVisible(
        find.byKey(const Key('market_publish_product_btn')),
      );
      await tester.tap(find.byKey(const Key('market_publish_product_btn')));
      await tester.pumpAndSettle();
      final MarketProductItem leadingZeroItem = facade
          .loadMarketListings()
          .firstWhere((MarketProductItem p) => p.name == 'Leading Zero Tomatoes');
      expect(leadingZeroItem.currency, equals('KES'));
      expect(leadingZeroItem.priceAmountStr, equals('50'));
      expect(leadingZeroItem.priceSats, equals(500));

      await tester.tap(find.byKey(const Key('primary_add_fab')));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('market_product_name_input')),
        'Sub Unit Mint Leaf',
      );
      await tester.enterText(
        find.byKey(const Key('market_product_price_input')),
        '0.50',
      );
      await tester.pumpAndSettle();
      await tester.ensureVisible(
        find.byKey(const Key('market_cat_fresh_produce')),
      );
      await tester.tap(find.byKey(const Key('market_cat_fresh_produce')));
      await tester.pumpAndSettle();
      await tester.ensureVisible(
        find.byKey(const Key('market_publish_product_btn')),
      );
      await tester.tap(find.byKey(const Key('market_publish_product_btn')));
      await tester.pumpAndSettle();
      final MarketProductItem subUnitItem = facade
          .loadMarketListings()
          .firstWhere((MarketProductItem p) => p.name == 'Sub Unit Mint Leaf');
      expect(subUnitItem.currency, equals('SAT'));
      expect(subUnitItem.priceAmountStr, equals('5'));
      expect(subUnitItem.priceSats, equals(5));

      // Over 1 BTC (100_000_000 sats) rejected fail-closed in facade
      final MarketListingPublishResult overCap = facade.publishMarketListing(
        title: 'Over Cap House',
        description: 'Too expensive',
        priceSats: 100000001,
        priceAmountStr: '100000001',
        currency: 'SATS',
        category: 'Other',
      );
      expect(overCap.success, isFalse);
      expect(overCap.errorCode, equals('MARKETPLACE_LISTING_TYPE_INVALID'));

      // Tapping a merchant product card opens MarketProductDetailSheet -> Pay Now opens MarketPay staying on Market tab with green Paid!
      await tester.drag(
        find.byKey(const Key('market_products_scroll')),
        const Offset(0, -320),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('market_product_card_prod_2')));
      await tester.pumpAndSettle();
      await tester.ensureVisible(
        find.byKey(const Key('product_detail_pay_btn')),
      );
      await tester.tap(find.byKey(const Key('product_detail_pay_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('bitcoin_amount_sheet')), findsOneWidget);
      await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('amount_sheet_paid_view')), findsOneWidget);
      await tester.tap(find.byKey(const Key('amount_sheet_done_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('market_search_field')), findsOneWidget);
      expect(tester.takeException(), isNull);
    });

    testWidgets(
        '3. TOWNSQUARE-HEADER-01: 2-way switch + standalone DM btn + unread badge + International (All·Following·Trending·24h) filters + DMs hides all filters + FAB opens New Chat',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
      );
      facade.injectIncomingDmForTest(
        peerPubkey: FakeAppRuntimeFacade.aminaPubkey,
        peerName: 'Amina Otieno',
        body: 'Karibu Saturday market!',
      );
      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();

      // Community active: 2-way switch shows communityShortName | International + standalone DM button + unread badge
      expect(find.byKey(const Key('townsquare_scope_community')), findsOneWidget);
      expect(
        find.byKey(const Key('townsquare_scope_international')),
        findsOneWidget,
      );
      expect(find.byKey(const Key('townsquare_dms_btn')), findsOneWidget);
      expect(find.byKey(const Key('townsquare_dms_unread_badge')), findsOneWidget);

      // Community filters ONLY visible on Community
      expect(find.byKey(const Key('townsquare_community_filters')), findsOneWidget);
      expect(
        find.byKey(const Key('townsquare_international_filters')),
        findsNothing,
      );
      expect(find.byKey(const Key('townsquare_dms_inbox_bar')), findsNothing);

      // Switch to International -> International filters visible; Community filters gone!
      await tester.tap(find.byKey(const Key('townsquare_scope_international')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('townsquare_international_filters')),
        findsOneWidget,
      );
      expect(find.byKey(const Key('townsquare_community_filters')), findsNothing);
      expect(
        find.byKey(const Key('international_public_warning_banner')),
        findsOneWidget,
      );

      // All shows all 3 international posts (including 3d-old ts_intl_3)
      expect(
        find.byKey(const Key('townsquare_card_note_ts_intl_1')),
        findsOneWidget,
      );
      expect(
        find.byKey(const Key('townsquare_card_article_ts_intl_2')),
        findsOneWidget,
      );
      await tester.drag(find.byType(ListView).first, const Offset(0, -400));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('townsquare_card_note_ts_intl_3')),
        findsOneWidget,
      );

      // 24h filter (inside compact International Filter sheet per `R-08`) excludes 3d-old ts_intl_3!
      await tester.drag(find.byType(ListView).first, const Offset(0, 400));
      await tester.pumpAndSettle();
      await tester.ensureVisible(
        find.byKey(const Key('townsquare_intl_filter_sheet_btn')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('townsquare_intl_filter_sheet_btn')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('townsquare_intl_filter_24h')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('townsquare_card_note_ts_intl_1')),
        findsOneWidget,
      );
      expect(
        find.byKey(const Key('townsquare_card_article_ts_intl_2')),
        findsOneWidget,
      );
      expect(
        find.byKey(const Key('townsquare_card_note_ts_intl_3')),
        findsNothing,
      );

      // Following filter keeps only publicly followed International authors (`ADR-0006` §14.3 isolated graph: aminaPubkey -> ts_intl_2)
      facade.togglePublicFollowPubkey(FakeAppRuntimeFacade.aminaPubkey);
      await tester.ensureVisible(
        find.byKey(const Key('townsquare_intl_filter_following')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('townsquare_intl_filter_following')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('townsquare_card_article_ts_intl_2')),
        findsOneWidget,
      );
      expect(
        find.byKey(const Key('townsquare_card_note_ts_intl_1')),
        findsNothing,
      );

      // Trending sorts highest-engagement post (ts_intl_2) above ts_intl_1
      await tester.ensureVisible(
        find.byKey(const Key('townsquare_intl_filter_trending')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('townsquare_intl_filter_trending')));
      await tester.pumpAndSettle();
      final double yIntl2 = tester
          .getTopLeft(find.byKey(const Key('townsquare_card_article_ts_intl_2')))
          .dy;
      final double yIntl1 = tester
          .getTopLeft(find.byKey(const Key('townsquare_card_note_ts_intl_1')))
          .dy;
      expect(yIntl2, lessThan(yIntl1));

      // Tap standalone DM button -> ALL feed filter chips & legacy Back to Feed bar vanish
      await tester.tap(find.byKey(const Key('townsquare_dms_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('townsquare_community_filters')), findsNothing);
      expect(
        find.byKey(const Key('townsquare_international_filters')),
        findsNothing,
      );
      expect(find.byKey(const Key('townsquare_dms_inbox_bar')), findsNothing);
      expect(
        find.byKey(const Key('townsquare_dms_back_to_feed_btn')),
        findsNothing,
      );

      // Tapping `+` FAB while in Chats opens 2-option action sheet -> New 1-on-1 Chat opens PrivateDmsSheet, NEVER TownsquareComposeSheet!
      await tester.tap(find.byKey(const Key('primary_add_fab')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('chats_new_action_sheet')), findsOneWidget);
      await tester.tap(find.byKey(const Key('chats_action_new_dm')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('private_dms_sheet')), findsOneWidget);
      expect(find.byKey(const Key('dm_contact_picker_view')), findsOneWidget);
      expect(find.byKey(const Key('townsquare_compose_sheet')), findsNothing);
      await tester.tap(find.byKey(const Key('private_dms_close_btn')));
      await tester.pumpAndSettle();

      // Tapping International pill directly above returns to International feed!
      await tester.tap(find.byKey(const Key('townsquare_scope_international')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('townsquare_international_filters')),
        findsOneWidget,
      );
      expect(tester.takeException(), isNull);
    });

    testWidgets(
        '4. WALLET-HEADER-01: Self-Custody Bitcoin pill removed, eye toggle vertically aligned with balance on same row, and QR opens Static Lightning QR',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await tester.pumpWidget(
        SovereignCommunityApp(
          facade: FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
          ),
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('dock_tab_wallet')));
      await tester.pumpAndSettle();

      expect(find.text('Self-Custody Bitcoin'), findsNothing);
      expect(find.byKey(const Key('wallet_tab_balance_ltr')), findsOneWidget);
      expect(
        find.byKey(const Key('wallet_hide_balance_toggle')),
        findsOneWidget,
      );

      final Rect balRect =
          tester.getRect(find.byKey(const Key('wallet_tab_balance_ltr')));
      final Rect eyeRect =
          tester.getRect(find.byKey(const Key('wallet_hide_balance_toggle')));
      expect((balRect.center.dy - eyeRect.center.dy).abs(), lessThanOrEqualTo(4.0));
      expect(eyeRect.width, greaterThanOrEqualTo(44));
      expect(eyeRect.height, greaterThanOrEqualTo(44));

      // Tapping eye toggles balance privacy cleanly
      await tester.tap(find.byKey(const Key('wallet_hide_balance_toggle')));
      await tester.pumpAndSettle();
      expect(find.text('•••••• sats'), findsOneWidget);

      // P0-7: Tapping Receive opens default Static Lightning Address QR (NOT On-Chain directly!),
      // while Pay / Scan QR opens Send flow instead of duplicating Receive!
      await tester.tap(find.byKey(const Key('wallet_action_receive_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('receive_static_ln_view')), findsOneWidget);
      expect(find.byKey(const Key('receive_onchain_view')), findsNothing);
      await tester.tap(find.byKey(const Key('amount_sheet_close_btn')));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('wallet_action_qr_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('bitcoin_amount_sheet')), findsOneWidget);
      expect(find.byKey(const Key('receive_static_ln_view')), findsNothing);
      expect(tester.takeException(), isNull);
    });

    testWidgets(
        '5. PROFILE-SETTINGS-REL-01 & LOW-FT2-02: Edit Profile 2 consistent buttons, Settings collapsed Advanced Wallet Settings below Preferences (toggle_dock_labels above fold at 320x640), Shop PIN + Revert + Web KEYSTORE_UNAVAILABLE',
        (WidgetTester tester) async {
      // A. Verify toggle_dock_labels strictly above fold at 320x640
      tester.view.physicalSize = const Size(320, 640);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        isMerchantOrStaff: true,
      );
      final Uint8List validPng = _buildValid1x1PngWithExif();
      ProfileImagePicker.testPickerOverride = () async => validPng;

      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('dock_tab_settings')));
      await tester.pumpAndSettle();

      final Rect dockToggleRect =
          tester.getRect(find.byKey(const Key('toggle_dock_labels')));
      expect(dockToggleRect.bottom, lessThan(570)); // strictly above floating dock at 320x640!
      // Advanced Wallet Settings starts collapsed
      expect(find.byKey(const Key('settings_external_ln_warning')), findsNothing);

      // B. Edit Profile has 2 consistent 44dp buttons + conditional Remove links, ZERO camera badge or BYO drawer
      await tester.tap(find.byKey(const Key('settings_profiles_tile')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('profile_upload_avatar_btn')), findsOneWidget);
      expect(find.byKey(const Key('profile_upload_cover_btn')), findsOneWidget);
      expect(find.byKey(const Key('profile_remove_avatar_btn')), findsNothing);
      expect(find.byKey(const Key('profile_remove_cover_btn')), findsNothing);
      expect(find.byKey(const Key('profile_avatar_tap_target')), findsNothing);
      expect(find.byKey(const Key('profile_toggle_own_address_btn')), findsNothing);

      await tester.tap(find.byKey(const Key('profile_upload_avatar_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('profile_remove_avatar_btn')), findsOneWidget);
      await tester.tap(find.byKey(const Key('profile_remove_avatar_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('profile_remove_avatar_btn')), findsNothing);

      await tester.tap(find.byKey(const Key('profiles_sheet_close_btn')));
      await tester.pumpAndSettle();

      // C. Resize to 390x844 -> test Settings -> Wallet -> Advanced Wallet Settings Personal Save + Switch Back + Shop PIN guard
      tester.view.physicalSize = const Size(390, 844);
      await tester.pumpAndSettle();

      await tester.drag(find.byType(ListView).first, const Offset(0, -320));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings_wallet_tile')));
      await tester.pumpAndSettle();

      await tester.scrollUntilVisible(
        find.byKey(const Key('settings_advanced_wallet_toggle')),
        200,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.ensureVisible(
        find.byKey(const Key('settings_advanced_wallet_toggle')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings_advanced_wallet_toggle')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('settings_external_ln_warning')),
        findsOneWidget,
      );

      // Personal external save -> preserves prior community handle -> read-only notice in Edit Profile -> Switch Back restores!
      final String? priorPersonalHandle =
          facade.loadOwnProfile(isShop: false).lud16;
      await tester.scrollUntilVisible(
        find.byKey(const Key('settings_external_ln_switch')),
        200,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.ensureVisible(
        find.byKey(const Key('settings_external_ln_switch')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings_external_ln_switch')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('settings_external_ln_save_btn')),
        200,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.ensureVisible(
        find.byKey(const Key('settings_external_ln_save_btn')),
      );
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('settings_external_ln_input')),
        'grace@externalwallet.org',
      );
      await tester.tap(find.byKey(const Key('settings_external_ln_save_btn')));
      await tester.pumpAndSettle();
      expect(
        facade.loadOwnProfile(isShop: false).lud16State,
        equals(Lud16States.activeByoOverride),
      );
      expect(
        facade.loadOwnProfile(isShop: false).lud16,
        equals('grace@externalwallet.org'),
      );

      // Switch Back to App Wallet restores prior community handle!
      await tester.scrollUntilVisible(
        find.byKey(const Key('settings_external_ln_reset_btn')),
        200,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.ensureVisible(
        find.byKey(const Key('settings_external_ln_reset_btn')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings_external_ln_reset_btn')));
      await tester.pumpAndSettle();
      expect(
        facade.loadOwnProfile(isShop: false).lud16State,
        equals(Lud16States.activeSparkBound),
      );
      expect(
        facade.loadOwnProfile(isShop: false).lud16,
        equals(priorPersonalHandle),
      );

      // Shop slot: missing/wrong PIN MUST fail closed on BOTH Save AND Switch Back (`LOW-FT2-02`)!
      await tester.ensureVisible(
        find.byKey(const Key('settings_external_ln_slot_shop')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings_external_ln_slot_shop')));
      await tester.pumpAndSettle();
      await tester.ensureVisible(
        find.byKey(const Key('settings_external_ln_switch')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings_external_ln_switch')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('settings_external_ln_save_btn')),
        200,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.ensureVisible(
        find.byKey(const Key('settings_external_ln_save_btn')),
      );
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('settings_external_ln_input')),
        'shop@externalwallet.org',
      );
      await tester.tap(find.byKey(const Key('settings_external_ln_save_btn')));
      await tester.pumpAndSettle();
      expect(
        facade.loadOwnProfile(isShop: true).lud16State,
        isNot(equals(Lud16States.activeByoOverride)),
      );
      expect(
        find.byKey(const Key('settings_external_ln_status_banner')),
        findsOneWidget,
      );

      // Valid Shop PIN succeeds & clears PIN input immediately in finally!
      await tester.ensureVisible(
        find.byKey(const Key('settings_external_ln_shop_pin_input')),
      );
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('settings_external_ln_shop_pin_input')),
        '369258',
      );
      await tester.ensureVisible(
        find.byKey(const Key('settings_external_ln_save_btn')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings_external_ln_save_btn')));
      await tester.pumpAndSettle();
      expect(
        facade.loadOwnProfile(isShop: true).lud16State,
        equals(Lud16States.activeByoOverride),
      );
      expect(
        facade.loadOwnProfile(isShop: true).payoutTargetChangedRecently,
        isTrue,
      );
      final TextField pinFieldAfterSave = tester.widget<TextField>(
        find.byKey(const Key('settings_external_ln_shop_pin_input')),
      );
      expect(pinFieldAfterSave.controller?.text ?? '', isEmpty);

      // Shop Switch Back without PIN fails closed (`LOW-FT2-02`)!
      await tester.scrollUntilVisible(
        find.byKey(const Key('settings_external_ln_reset_btn')),
        200,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.ensureVisible(
        find.byKey(const Key('settings_external_ln_reset_btn')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings_external_ln_reset_btn')));
      await tester.pumpAndSettle();
      expect(
        facade.loadOwnProfile(isShop: true).lud16State,
        equals(Lud16States.activeByoOverride),
      );

      // Shop Switch Back WITH valid PIN succeeds & clears PIN input!
      await tester.ensureVisible(
        find.byKey(const Key('settings_external_ln_shop_pin_input')),
      );
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('settings_external_ln_shop_pin_input')),
        '369258',
      );
      await tester.ensureVisible(
        find.byKey(const Key('settings_external_ln_reset_btn')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings_external_ln_reset_btn')));
      await tester.pumpAndSettle();
      expect(
        facade.loadOwnProfile(isShop: true).lud16State,
        equals(Lud16States.activeSparkBound),
      );
      expect(
        facade.loadOwnProfile(isShop: true).payoutTargetChangedRecently,
        isTrue,
      );
      final TextField pinFieldAfterRevert = tester.widget<TextField>(
        find.byKey(const Key('settings_external_ln_shop_pin_input')),
      );
      expect(pinFieldAfterRevert.controller?.text ?? '', isEmpty);

      // D. Web hard-block (`KEYSTORE_UNAVAILABLE`) on direct facade call
      final FakeAppRuntimeFacade webFacade = FakeAppRuntimeFacade(
        isWebSurface: true,
        walletBackupState: WalletBackupState.active,
      );
      webFacade.pairWebViaNip46(encryptionScheme: 'nip44_v2');
      final ProfileOperationResult webReset =
          webFacade.resetToCommunityLightningAddress(isShop: false);
      expect(webReset.success, isFalse);
      expect(webReset.errorCode, equals('KEYSTORE_UNAVAILABLE'));
      expect(tester.takeException(), isNull);
    });

    testWidgets(
        '6. RECEIVE-DM-PAY-01: Static QR default (QrCodeView), + Note AlertDialog, Created Invoice QR -> Send Request via DM -> Incoming verified & spoofed DM Payment Request Card -> locked Pay Now -> Paid badge & thread preview',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      // Intercept clipboard via SystemChannels.platform (JSONMethodCodec!) to assert lowercase lightning: URI on Copy Request
      String? copiedClipboard;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
        SystemChannels.platform,
        (MethodCall call) async {
          if (call.method == 'Clipboard.setData') {
            copiedClipboard =
                (call.arguments as Map<dynamic, dynamic>)['text'] as String?;
          }
          return null;
        },
      );
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
          SystemChannels.platform,
          null,
        );
      });

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
      );

      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      // 1. Open Receive from Wallet -> Static Lightning QR default (`QrCodeView`, zero `Icons.qr_code_2`)
      await tester.tap(find.byKey(const Key('dock_tab_wallet')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('wallet_action_receive_btn')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('receive_static_ln_view')), findsOneWidget);
      expect(find.byKey(const Key('receive_static_qr_card')), findsOneWidget);
      expect(find.byType(QrCodeView), findsOneWidget);
      expect(find.byIcon(Icons.qr_code_2), findsNothing);

      // 2. Tap Set Amount -> keypad + slim `+ Note` chip opens keyboard-safe AlertDialog!
      await tester.tap(find.byKey(const Key('receive_set_amount_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('receive_amount_keypad_view')), findsOneWidget);
      expect(find.byKey(const Key('amount_sheet_note_input')), findsNothing);

      await tester.tap(find.byKey(const Key('amount_sheet_note_chip')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('amount_note_dialog')), findsOneWidget);
      await tester.enterText(
        find.byKey(const Key('amount_note_dialog_input')),
        'Fresh mangoes',
      );
      await tester.tap(find.byKey(const Key('amount_note_save_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('amount_note_dialog')), findsNothing);
      expect(find.text('Note: Fresh mangoes'), findsOneWidget);

      // Enter 350 KES (= 3,500 sats) & Create Request
      await tester.tap(find.byKey(const Key('keypad_digit_3')));
      await tester.tap(find.byKey(const Key('keypad_digit_5')));
      await tester.tap(find.byKey(const Key('keypad_digit_0')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
      await tester.pumpAndSettle();

      expect(
        find.byKey(const Key('amount_sheet_receive_qr_card')),
        findsOneWidget,
      );
      expect(find.byType(QrCodeView), findsOneWidget);
      // CR-FT2-09: QR payload uses uppercase LIGHTNING:<BOLT11> with zero double-prefix
      final String receiveQrData =
          tester.widget<QrCodeView>(find.byType(QrCodeView)).data;
      expect(receiveQrData, startsWith('LIGHTNING:LNBC35000N1'));
      expect(receiveQrData, isNot(contains('LIGHTNING:LIGHTNING:')));

      // Copy Request copies strictly lowercase `lightning:lnbc...`
      await tester.tap(find.byKey(const Key('receive_copy_invoice_btn')));
      await tester.pumpAndSettle();
      expect(copiedClipboard, isNotNull);
      expect(copiedClipboard!, startsWith('lightning:lnbc35000n1'));
      expect(copiedClipboard!, equals(copiedClipboard!.toLowerCase()));

      // Send Request via DM -> pick Amina Otieno -> inline sent confirmation!
      await tester.tap(find.byKey(const Key('receive_send_dm_request_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('dm_payment_request_picker')), findsOneWidget);
      await tester.tap(
        find.byKey(const Key('dm_request_peer_${FakeAppRuntimeFacade.aminaPubkey}')),
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('receive_dm_request_sent_banner')),
        findsOneWidget,
      );

      // Inject incoming spoofed DM (text says 10 sats, BOLT11 HRP is 3,500 sats!) AND a bad-checksum DM
      final String valid3500Inv =
          _sampleValidMainnetInvoice('lnbc35000n', seed: 11);
      facade.injectIncomingDmForTest(
        peerPubkey: FakeAppRuntimeFacade.aminaPubkey,
        peerName: 'Amina Otieno',
        body: 'Payment request: 10 sats\nNote: Cheap basket\nlightning:$valid3500Inv',
      );
      final String spoofDmId = facade.loadPrivateDms().last.id;
      facade.injectIncomingDmForTest(
        peerPubkey: FakeAppRuntimeFacade.aminaPubkey,
        peerName: 'Amina Otieno',
        body: 'Pay me lightning:lnbc35000n1pqpzry9x8gf2tvdw0s',
      );
      final String badChecksumDmId = facade.loadPrivateDms().last.id;

      // Tap Open Chat -> lands in PrivateDmsSheet for Amina Otieno
      await tester.tap(find.byKey(const Key('receive_open_dm_thread_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('private_dms_sheet')), findsOneWidget);

      // Bad-checksum DM failed closed -> NO Payment Request Card for badChecksumDmId!
      expect(
        find.byKey(Key('dm_payment_request_card_$badChecksumDmId')),
        findsNothing,
      );

      // Spoofed DM renders Payment Request Card with mandatory mismatch warning + verified 3,500 sats!
      await tester.ensureVisible(
        find.byKey(Key('dm_payment_request_card_$spoofDmId')),
      );
      expect(
        find.byKey(Key('dm_payment_request_mismatch_warning_$spoofDmId')),
        findsOneWidget,
      );
      expect(
        find.byKey(Key('dm_payment_request_verified_sats_$spoofDmId')),
        findsOneWidget,
      );
      expect(
        find.textContaining('3,500 sats · Verified from invoice'),
        findsWidgets,
      );

      // Tap Pay Now -> BitcoinAmountSheet opens with lockAmountToInvoice: true (no numeric keypad!)
      final int balanceBefore = facade.loadHomeSnapshot().balanceSats;
      await tester.ensureVisible(
        find.byKey(Key('dm_pay_request_btn_$spoofDmId')),
      );
      await tester.tap(
        find.byKey(Key('dm_pay_request_btn_$spoofDmId')),
      );
      await tester.pumpAndSettle();

      expect(
        find.byKey(const Key('amount_sheet_locked_invoice_banner')),
        findsOneWidget,
      );
      expect(find.byKey(const Key('keypad_digit_1')), findsNothing);

      // Confirm payment -> exact 3,500 sats debited -> Paid! -> returns to DM card showing Paid badge!
      await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('amount_sheet_paid_view')), findsOneWidget);
      await tester.tap(find.byKey(const Key('amount_sheet_done_btn')));
      await tester.pumpAndSettle();

      expect(facade.loadHomeSnapshot().balanceSats, equals(balanceBefore - 3500));
      expect(
        find.byKey(Key('dm_payment_request_paid_badge_$spoofDmId')),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('private_dms_close_btn')));
      await tester.pumpAndSettle();

      // Townsquare -> DMs thread list preview shows clean verified summary (NOT raw lightning:lnbc...)
      facade.injectIncomingDmForTest(
        peerPubkey: FakeAppRuntimeFacade.aminaPubkey,
        peerName: 'Amina Otieno',
        body: 'Payment request: 350 KES (3,500 sats)\nlightning:$valid3500Inv',
      );
      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('townsquare_dms_btn')));
      await tester.pumpAndSettle();
      expect(find.text('Payment request · 3,500 sats'), findsOneWidget);
      expect(find.textContaining('lightning:lnbc'), findsNothing);
      expect(tester.takeException(), isNull);
    });

    testWidgets(
        '7. COPY-PLAIN-01, 320x640 narrow-phone zero-overflow sweep & DAG-03 static import check',
        (WidgetTester tester) async {
      // Static DAG-03 check: ZERO import directives for dart:ffi, core/security, or rust_ffi_runtime_facade.dart in lib/presentation/**
      final Directory presentationDir = Directory('lib/presentation');
      expect(presentationDir.existsSync(), isTrue);
      final RegExp forbiddenImportRe = RegExp(
        r'''^\s*import\s+['"][^'"]*(dart:ffi|core/security|rust_ffi_runtime_facade\.dart)''',
        multiLine: true,
      );
      for (final FileSystemEntity entity
          in presentationDir.listSync(recursive: true)) {
        if (entity is File && entity.path.endsWith('.dart')) {
          final String src = entity.readAsStringSync();
          expect(
            forbiddenImportRe.hasMatch(src),
            isFalse,
            reason: 'DAG-03 violation in ${entity.path}: forbidden import',
          );
        }
      }

      // Narrow 320x640 sweep across upgraded tabs & modals + forbidden jargon check
      tester.view.physicalSize = const Size(320, 640);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        isMerchantOrStaff: true,
      );
      // QA-FT2-04: Populate unread > 0 so 320x640 Townsquare sweep renders unread badge with zero overflow!
      facade.injectIncomingDmForTest(
        peerPubkey: FakeAppRuntimeFacade.aminaPubkey,
        peerName: 'Amina Otieno',
        body: 'Karibu market morning!',
      );
      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      const List<String> forbiddenJargon = <String>[
        'Spark',
        'Set BYO',
        'BYO',
        'NIP-17',
        'NIP-99',
        'NIP-70',
        'NIP-42',
        'NIP-04',
        'LUD-16',
        'lud16',
        'kind: 30402',
        'kind: 0',
        'BOLT11',
        'EXIF',
        'Decision A1',
        'Decision A2',
        'Chunked L1',
      ];

      void assertZeroJargonAndOverflow(
        String surface, {
        bool allowSparkReceiveRail = false,
      }) {
        expect(
          tester.takeException(),
          isNull,
          reason: 'Zero overflow/exceptions expected on $surface at 320x640',
        );
        for (final Element el in find.byType(Text).evaluate()) {
          final Text widget = el.widget as Text;
          final String text = widget.data ?? '';
          for (final String term in forbiddenJargon) {
            if (allowSparkReceiveRail &&
                term == 'Spark' &&
                text.trim() == 'Spark') {
              continue;
            }
            expect(
              text.contains(term),
              isFalse,
              reason: 'Forbidden jargon "$term" found on $surface: "$text"',
            );
          }
        }
      }

      // Sweep Townsquare (Community + unread > 0 badge, International, DMs) at 320x640 (`QA-FT2-04`)
      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('townsquare_dms_unread_badge')), findsOneWidget);
      assertZeroJargonAndOverflow('Townsquare Community');

      await tester.tap(find.byKey(const Key('townsquare_scope_international')));
      await tester.pumpAndSettle();
      assertZeroJargonAndOverflow('Townsquare International');

      await tester.tap(find.byKey(const Key('townsquare_dms_btn')));
      await tester.pumpAndSettle();
      assertZeroJargonAndOverflow('Townsquare DMs');

      // Sweep Market + Add Listing sheet at 320x640
      await tester.tap(find.byKey(const Key('dock_tab_market')));
      await tester.pumpAndSettle();
      assertZeroJargonAndOverflow('Market');

      await tester.tap(find.byKey(const Key('primary_add_fab')));
      await tester.pumpAndSettle();
      assertZeroJargonAndOverflow('MarketAddProductSheet');
      Navigator.of(
        tester.element(find.byKey(const Key('market_add_product_sheet'))),
      ).pop();
      await tester.pumpAndSettle();

      // Sweep Wallet + Static Receive QR + Set Amount at 320x640
      await tester.tap(find.byKey(const Key('dock_tab_wallet')));
      await tester.pumpAndSettle();
      assertZeroJargonAndOverflow('Wallet');

      await tester.tap(find.byKey(const Key('wallet_action_receive_btn')));
      await tester.pumpAndSettle();
      assertZeroJargonAndOverflow(
        'Receive Static QR',
        allowSparkReceiveRail: true,
      );

      await tester.tap(find.byKey(const Key('receive_set_amount_btn')));
      await tester.pumpAndSettle();
      assertZeroJargonAndOverflow(
        'Receive Set Amount Keypad',
        allowSparkReceiveRail: true,
      );

      await tester.tap(find.byKey(const Key('amount_sheet_close_btn')));
      await tester.pumpAndSettle();

      // Sweep Settings (Wallet drawer -> expanded Advanced Wallet Settings) + EditProfilePage at 320x640
      await tester.tap(find.byKey(const Key('dock_tab_settings')));
      await tester.pumpAndSettle();
      assertZeroJargonAndOverflow('Settings');

      await tester.drag(find.byType(ListView).first, const Offset(0, -340));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings_wallet_tile')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('settings_advanced_wallet_toggle')),
        200,
        scrollable: find
            .descendant(
              of: find.byKey(const Key('settings_wallet_sheet')),
              matching: find.byType(Scrollable),
            )
            .first,
      );
      await tester.ensureVisible(
        find.byKey(const Key('settings_advanced_wallet_toggle')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings_advanced_wallet_toggle')));
      await tester.pumpAndSettle();
      assertZeroJargonAndOverflow('Settings Advanced Wallet Settings');
      await tester.tap(find.byKey(const Key('settings_wallet_close_btn')));
      await tester.pumpAndSettle();

      await tester.drag(find.byType(ListView).first, const Offset(0, 400));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings_profiles_tile')));
      await tester.pumpAndSettle();
      assertZeroJargonAndOverflow('EditProfilePage');

      // QA-FT2-04: Mounted SettingsTabBody(isWebSurface: true) calm Web notice & disabled external switch at 320x640
      final FakeAppRuntimeFacade webFacade = FakeAppRuntimeFacade(
        isWebSurface: true,
        walletBackupState: WalletBackupState.active,
        isMerchantOrStaff: true,
      );
      await tester.pumpWidget(
        MaterialApp(
          theme: buildKijijiTheme(),
          home: Scaffold(
            body: SettingsTabBody(
              snapshot: webFacade.loadHomeSnapshot(),
              showDockLabels: false,
              language: AppLanguage.en,
              onToggleDockLabels: (_) {},
              onCompleteBackupUnlock: () {},
              onOpenBackupQuiz: () {},
              onOpenMerchantPos: () {},
              onSelectLanguage: (_) {},
              facade: webFacade,
              isWebSurface: true,
              onLockAndWipeWebSession: webFacade.lockAndWipeWebSession,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.drag(find.byType(ListView).first, const Offset(0, -340));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings_wallet_tile')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('settings_advanced_wallet_toggle')),
        200,
        scrollable: find
            .descendant(
              of: find.byKey(const Key('settings_wallet_sheet')),
              matching: find.byType(Scrollable),
            )
            .first,
      );
      await tester.ensureVisible(
        find.byKey(const Key('settings_advanced_wallet_toggle')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings_advanced_wallet_toggle')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('settings_external_ln_switch')),
        200,
        scrollable: find
            .descendant(
              of: find.byKey(const Key('settings_wallet_sheet')),
              matching: find.byType(Scrollable),
            )
            .first,
      );
      await tester.ensureVisible(
        find.byKey(const Key('settings_external_ln_switch')),
      );
      await tester.pumpAndSettle();
      expect(
        find.text(
          'Lightning Address changes require your phone app where your wallet keys are stored.',
        ),
        findsOneWidget,
      );
      final SwitchListTile webSwitch = tester.widget<SwitchListTile>(
        find.byKey(const Key('settings_external_ln_switch')),
      );
      expect(webSwitch.onChanged, isNull);
      assertZeroJargonAndOverflow('SettingsTabBody(isWebSurface: true)');
      await tester.tap(find.byKey(const Key('settings_wallet_close_btn')));
      await tester.pumpAndSettle();

      // CR-FT2-02: MarketTabBody Image.memory defines defense-in-depth errorBuilder falling back cleanly to storefront icon
      final MarketProductItem corruptPhotoItem = MarketProductItem(
        id: 'prod_corrupt_test',
        name: 'Corrupt Photo Fallback Item',
        merchantName: 'Mama Grace',
        priceSats: 1000,
        photoBytes: Uint8List.fromList(const <int>[0, 0, 0, 0]),
      );
      await tester.pumpWidget(
        MaterialApp(
          theme: buildKijijiTheme(),
          home: Scaffold(
            body: MarketTabBody(
              section: MarketSection.products,
              searchQuery: '',
              snapshot: facade.loadHomeSnapshot(),
              products: <MarketProductItem>[corruptPhotoItem],
              merchants: const <MarketMerchantItem>[],
              onPayProduct: (_) {},
              onClearSearch: () {},
            ),
          ),
        ),
      );
      await tester.pump();
      final Image marketImg = tester.widget<Image>(
        find.byKey(const Key('market_product_photo_prod_corrupt_test')),
      );
      expect(marketImg.errorBuilder, isNotNull);
      final Widget fallbackWidget = marketImg.errorBuilder!(
        tester.element(
          find.byKey(const Key('market_product_photo_prod_corrupt_test')),
        ),
        Exception('invalid image'),
        null,
      );
      expect(fallbackWidget, isA<KijijiStiftIcon>());
      expect(
        (fallbackWidget as KijijiStiftIcon).icon,
        equals(StiftIconId.marketStall),
      );

      // CR-FT2-01: Render V17 QrCodeView at size=152 and 156 cleanly with CustomPaint and zero exceptions
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: Center(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  QrCodeView(data: 'A' * 734, size: 152),
                  const SizedBox(height: 8),
                  QrCodeView(data: 'A' * 734, size: 156),
                ],
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('qr_code_custom_paint')), findsNWidgets(2));
      expect(tester.takeException(), isNull);
    });
  });
}
