/// Tier-2 Pure-Dart BIP-173 Bech32 Polymod & Anti-Spoofing DM Payment Request Parser
/// (`SEC-FT2-01`, `LOW-FT2-01`, `DAG-03`).
///
/// Single source of truth for:
/// - BIP-173 Bech32 polymod `encodeBech32` & `verifyBech32Checksum` (original constant `1`, NOT Bech32m)
/// - Canonical mainnet `decodeMainnetBolt11Sats` (`<= 2048` chars, `1..=100_000_000` sats,
///   unconditional real BIP-173 Bech32 checksum — ZERO test bypasses!)
/// - Canonical 3-line outbound `formatDmPaymentRequest` (`LOW-FT2-01`)
/// - Fail-closed receiver `parseDmPaymentRequest` (rejects `> 1` invoices, non-mainnet, bad checksum,
///   zero/overflow amounts; flags free-text/BiDi spoofing via `hasAmountMismatchWarning`; extracts
///   optional notes from both `Note: <text>` and `— <text>` without trusting free-text amounts).

import 'community_models.dart';

/// Maximum accepted BOLT11 invoice string length (supports real-world route hints).
const int maxBolt11InvoiceLength = 2048;

/// Maximum accepted satoshi amount (`1 BTC` = `100,000,000` sats).
const int maxBolt11AmountSats = 100000000;

/// Maximum sanitized payment request note length (Unicode scalar chars).
const int maxPaymentRequestNoteLength = 120;

const String _bech32Charset = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';

const List<int> _bech32Generators = <int>[
  0x3b6a57b2,
  0x26508e6d,
  0x1ea119fa,
  0x3d4233dd,
  0x2a1462b3,
];

int _bech32Polymod(List<int> values) {
  int chk = 1;
  for (final int v in values) {
    final int top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (int i = 0; i < 5; i++) {
      if (((top >> i) & 1) != 0) {
        chk ^= _bech32Generators[i];
      }
    }
  }
  return chk;
}

List<int> _bech32HrpExpand(String hrp) {
  final List<int> ret = List<int>.filled(hrp.length * 2 + 1, 0);
  for (int i = 0; i < hrp.length; i++) {
    final int c = hrp.codeUnitAt(i);
    ret[i] = c >> 5;
    ret[i + hrp.length + 1] = c & 31;
  }
  return ret;
}

/// Encodes a lowercase BIP-173 Bech32 string with a real 6-char polymod checksum
/// (original BIP-173 checksum constant `1`, NOT Bech32m).
String encodeBech32(String hrp, List<int> data5Bit) {
  if (hrp.isEmpty) {
    throw ArgumentError.value(hrp, 'hrp', 'HRP must be non-empty');
  }
  final String lowerHrp = hrp.toLowerCase();
  for (int i = 0; i < lowerHrp.length; i++) {
    final int c = lowerHrp.codeUnitAt(i);
    if (c < 33 || c > 126) {
      throw ArgumentError.value(hrp, 'hrp', 'HRP contains non-printable ASCII');
    }
  }
  for (final int v in data5Bit) {
    if (v < 0 || v > 31) {
      throw ArgumentError.value(v, 'data5Bit', 'Each 5-bit value must be 0..31');
    }
  }

  final List<int> values = <int>[
    ..._bech32HrpExpand(lowerHrp),
    ...data5Bit,
    0,
    0,
    0,
    0,
    0,
    0,
  ];
  final int polymod = _bech32Polymod(values) ^ 1;
  final StringBuffer out = StringBuffer('${lowerHrp}1');
  for (final int v in data5Bit) {
    out.write(_bech32Charset[v]);
  }
  for (int i = 0; i < 6; i++) {
    out.write(_bech32Charset[(polymod >> (5 * (5 - i))) & 31]);
  }
  return out.toString();
}

/// Verifies a BIP-173 Bech32 polymod checksum (original BIP-173 constant `1`, NOT Bech32m).
///
/// [hrp] must be lowercase printable ASCII (`33..126`) and [data5Bit] must include the
/// 6 trailing checksum 5-bit words (`data5Bit.length >= 6`, each value `0..31`).
bool verifyBech32Checksum(String hrp, List<int> data5Bit) {
  if (hrp.isEmpty || data5Bit.length < 6) {
    return false;
  }
  for (int i = 0; i < hrp.length; i++) {
    final int c = hrp.codeUnitAt(i);
    if (c < 33 || c > 126 || (c >= 65 && c <= 90)) {
      return false;
    }
  }
  for (final int v in data5Bit) {
    if (v < 0 || v > 31) {
      return false;
    }
  }
  return _bech32Polymod(<int>[..._bech32HrpExpand(hrp), ...data5Bit]) == 1;
}

final RegExp _mainnetBolt11HrpPattern = RegExp(
  r'^lnbc([1-9][0-9]{0,14})([munp])?$',
);

/// Canonical pure-Dart decoder for Mainnet BOLT11 invoices (`SEC-FT2-01`, `CR-FT2-05`).
///
/// Enforces:
/// - Uniform ASCII case (all lowercase OR all uppercase; rejects mixed case `LnBc...`)
/// - Length `20..=2048` chars, printable ASCII only (no whitespace/control)
/// - Mainnet `lnbc` prefix ONLY (rejects `lntb`, `lnbcrt`, `lntbs`, amountless `lnbc1...`,
///   leading zeros, sub-satoshi fractions, `<= 0` or `> 100_000_000` sats)
/// - Strict Bech32 charset (`[02-9ac-hj-np-z]`, `>= 12` data+checksum chars, i.e. `>= 6` data chars)
/// - **Unconditional real BIP-173 Bech32 polymod checksum verification (`0` test bypasses!)**
int? decodeMainnetBolt11Sats(String raw) {
  if (raw.length < 20 || raw.length > maxBolt11InvoiceLength) {
    return null;
  }
  bool hasLower = false;
  bool hasUpper = false;
  for (int i = 0; i < raw.length; i++) {
    final int c = raw.codeUnitAt(i);
    if (c < 33 || c > 126) {
      return null;
    }
    if (c >= 97 && c <= 122) {
      hasLower = true;
    } else if (c >= 65 && c <= 90) {
      hasUpper = true;
    }
  }
  if (hasLower && hasUpper) {
    return null;
  }

  final String lower = raw.toLowerCase();
  if (!lower.startsWith('lnbc') || lower.startsWith('lnbcrt')) {
    return null;
  }
  final int sepIdx = lower.lastIndexOf('1');
  if (sepIdx <= 4 || lower.length - sepIdx - 1 < 12) {
    return null;
  }

  final String hrp = lower.substring(0, sepIdx);
  final Match? hrpMatch = _mainnetBolt11HrpPattern.firstMatch(hrp);
  if (hrpMatch == null) {
    return null;
  }

  final String dataStr = lower.substring(sepIdx + 1);
  final List<int> data5Bit = List<int>.filled(dataStr.length, 0);
  for (int i = 0; i < dataStr.length; i++) {
    final int idx = _bech32Charset.indexOf(dataStr[i]);
    if (idx < 0) {
      return null;
    }
    data5Bit[i] = idx;
  }

  // Unconditional real BIP-173 Bech32 polymod verification (0 test bypasses!)
  if (!verifyBech32Checksum(hrp, data5Bit)) {
    return null;
  }

  final String digitsStr = hrpMatch.group(1)!;
  final String? multiplier = hrpMatch.group(2);
  final BigInt? value = BigInt.tryParse(digitsStr);
  if (value == null || value <= BigInt.zero) {
    return null;
  }

  final BigInt sats;
  switch (multiplier) {
    case null:
      sats = value * BigInt.from(100000000);
      break;
    case 'm':
      sats = value * BigInt.from(100000);
      break;
    case 'u':
      sats = value * BigInt.from(100);
      break;
    case 'n':
      if (value % BigInt.from(10) != BigInt.zero) {
        return null;
      }
      sats = value ~/ BigInt.from(10);
      break;
    case 'p':
      if (value % BigInt.from(10000) != BigInt.zero) {
        return null;
      }
      sats = value ~/ BigInt.from(10000);
      break;
    default:
      return null;
  }

  if (sats <= BigInt.zero || sats > BigInt.from(maxBolt11AmountSats)) {
    return null;
  }
  return sats.toInt();
}

final RegExp _forbiddenNoteChars = RegExp(
  r'[\r\n<>]|[\u0000-\u001F\u007F]|[\u202A-\u202E\u2066-\u2069\u200B-\u200F\u061C\u2060\uFEFF\u00AD]',
);

final RegExp _forbiddenNoteInvoiceSubstrings = RegExp(
  r'lightning:|lnbcrt|lntbs|lnbc|lntb',
  caseSensitive: false,
);

/// Sanitizes an optional payment-request note (`<= 120` Unicode scalar chars),
/// stripping control chars, BiDi/zero-width chars, `<`/`>`, and any competing
/// `lightning:` / `lnbc` / `lntb` / `lnbcrt` / `lntbs` URI fragments.
String sanitizePaymentRequestNote(String raw) {
  String cleaned = raw.replaceAll(_forbiddenNoteChars, ' ');
  String prev;
  do {
    prev = cleaned;
    cleaned = cleaned.replaceAll(_forbiddenNoteInvoiceSubstrings, '');
  } while (cleaned != prev);
  cleaned = cleaned.replaceAll(RegExp(r'\s+'), ' ').trim();
  final List<int> runes = cleaned.runes.toList(growable: false);
  if (runes.length <= maxPaymentRequestNoteLength) {
    return cleaned;
  }
  return String.fromCharCodes(runes.take(maxPaymentRequestNoteLength)).trim();
}

/// Formats an interoperable NIP-17 DM payment request in the canonical clean 3-line format
/// (`LOW-FT2-01` & `NOSTR_MARKET_LISTINGS_30402.md` §3.1):
///
/// ```text
/// Payment request: 350 KES (3,500 sats)
/// Note: Fresh mangoes
/// lightning:lnbc35000n1p...
/// ```
///
/// Omits `Note:` when empty and omits fiat when [fiatAmountDisplay] is null/empty
/// (e.g. 24h Sats-Only safety mode). Always emits lowercase `lightning:<bolt11>`.
String formatDmPaymentRequest({
  required int amountSats,
  required String bolt11Invoice,
  String? fiatAmountDisplay,
  String? note,
}) {
  final String trimmedInv = bolt11Invoice.trim();
  final String strippedInv = trimmedInv.toLowerCase().startsWith('lightning:')
      ? trimmedInv.substring('lightning:'.length).trim()
      : trimmedInv;
  final String lowerInv = strippedInv.toLowerCase();

  final String cleanFiat = (fiatAmountDisplay ?? '').trim();
  final String satsGrouped = formatGroupedInt(amountSats);
  final String headerLine = cleanFiat.isNotEmpty
      ? 'Payment request: $cleanFiat ($satsGrouped sats)'
      : 'Payment request: $satsGrouped sats';

  final String cleanNote =
      note == null ? '' : sanitizePaymentRequestNote(note);

  final StringBuffer out = StringBuffer(headerLine);
  if (cleanNote.isNotEmpty) {
    out.write('\nNote: $cleanNote');
  }
  out.write('\nlightning:$lowerInv');
  return out.toString();
}

/// Verified, anti-spoofed DM payment request decoded strictly from a single mainnet
/// BIP-173-checksummed BOLT11 invoice (`SEC-FT2-01`).
class ParsedDmPaymentRequest {
  const ParsedDmPaymentRequest({
    required this.normalizedInvoice,
    required this.verifiedAmountSats,
    this.sanitizedNote,
    this.hasAmountMismatchWarning = false,
  });

  /// Lowercase mainnet BOLT11 string without `lightning:` prefix.
  final String normalizedInvoice;

  /// Cryptographically verified satoshi amount decoded strictly from the BOLT11 HRP.
  final int verifiedAmountSats;

  /// Optional sanitized sender note (clearly secondary; never trusted for amounts).
  final String? sanitizedNote;

  /// `true` whenever surrounding free-text sats/BTC claims disagree with [verifiedAmountSats]
  /// OR Unicode BiDi override/isolate characters appear anywhere in the DM body.
  final bool hasAmountMismatchWarning;
}

final RegExp _bidiOverrideOrIsolatePattern = RegExp(
  r'[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]',
);

final RegExp _lightningSchemeAnywherePattern = RegExp(
  r'lightning:',
  caseSensitive: false,
);

/// Matches a standalone `lightning:<non-whitespace>` or bare `lnbc/lntb/lnbcrt/lntbs`
/// token preceded by start-of-string or whitespace.
final RegExp _standaloneInvoiceTokenPattern = RegExp(
  r'(?:^|(?<=[\s]))((?:lightning:\S+)|(?:(?:lnbcrt|lntbs|lntb|lnbc)\S*))',
  caseSensitive: false,
);

/// Detects any competing bare `lnbc/lntb/lnbcrt/lntbs` token not attached to `lightning:`
/// even when separated by punctuation like commas or parentheses.
final RegExp _bareBolt11AnywherePattern = RegExp(
  r'(?<![a-z0-9:])(?:lnbcrt|lntbs|lntb|lnbc)[0-9a-zA-Z]*1[0-9a-zA-Z]+',
  caseSensitive: false,
);

final RegExp _freeTextSatsClaimPattern = RegExp(
  r'\b([0-9][0-9,_]*(?:\.[0-9]+)?)\s*(?:sats?|satoshis?)\b',
  caseSensitive: false,
);

final RegExp _freeTextBtcClaimPattern = RegExp(
  r'(?:\b([0-9][0-9,_]*(?:\.[0-9]+)?)|(?:^|(?<=[\s(\[\-:+~—]))(\.[0-9]+))\s*btc\b',
  caseSensitive: false,
);

bool _hasSpoofedFreeTextAmount(String surroundingText, int verifiedSats) {
  final BigInt expected = BigInt.from(verifiedSats);

  for (final RegExpMatch m in _freeTextSatsClaimPattern.allMatches(surroundingText)) {
    final String rawNum = m.group(1)!.replaceAll(RegExp(r'[,_]'), '');
    if (rawNum.contains('.')) {
      final List<String> parts = rawNum.split('.');
      final BigInt? whole = BigInt.tryParse(parts[0]);
      final String frac = parts[1].replaceAll('0', '');
      if (whole == null || frac.isNotEmpty || whole != expected) {
        return true;
      }
    } else {
      final BigInt? claimed = BigInt.tryParse(rawNum);
      if (claimed == null || claimed != expected) {
        return true;
      }
    }
  }

  for (final RegExpMatch m in _freeTextBtcClaimPattern.allMatches(surroundingText)) {
    final String rawNum =
        (m.group(1) ?? m.group(2)!).replaceAll(RegExp(r'[,_]'), '');
    final BigInt? btcSats = _parseDecimalBtcToExactSats(rawNum);
    if (btcSats == null || btcSats != expected) {
      return true;
    }
  }

  return false;
}

BigInt? _parseDecimalBtcToExactSats(String rawDecimal) {
  final List<String> parts = rawDecimal.split('.');
  if (parts.length > 2) return null;
  final BigInt? whole = BigInt.tryParse(parts[0].isEmpty ? '0' : parts[0]);
  if (whole == null) return null;
  if (parts.length == 1) {
    return whole * BigInt.from(100000000);
  }
  final String fracRaw = parts[1];
  if (fracRaw.length > 8) {
    // Sub-satoshi precision if any trailing digit past 8th is non-zero
    final String beyond = fracRaw.substring(8).replaceAll('0', '');
    if (beyond.isNotEmpty) return null;
  }
  final String padded =
      (fracRaw.length >= 8 ? fracRaw.substring(0, 8) : fracRaw.padRight(8, '0'));
  final BigInt? fracSats = BigInt.tryParse(padded);
  if (fracSats == null) return null;
  return whole * BigInt.from(100000000) + fracSats;
}

String? _extractOptionalNote(String surroundingText) {
  final List<String> lines = surroundingText
      .split(RegExp(r'\r?\n'))
      .map((String l) => l.trim())
      .where((String l) => l.isNotEmpty)
      .toList();

  // 1. Canonical 3-line `Note: <text>` line (`LOW-FT2-01`)
  for (final String line in lines) {
    if (line.toLowerCase().startsWith('note:')) {
      final String candidate = sanitizePaymentRequestNote(line.substring(5));
      if (candidate.isNotEmpty) {
        return candidate;
      }
    }
  }

  // 2. External-client `Payment request: ... — <text>` em-dash suffix (`LOW-FT2-01`)
  for (final String line in lines) {
    if (line.toLowerCase().startsWith('payment request:')) {
      final int dashIdx = line.indexOf('—');
      if (dashIdx >= 0 && dashIdx + 1 < line.length) {
        final String candidate =
            sanitizePaymentRequestNote(line.substring(dashIdx + 1));
        if (candidate.isNotEmpty) {
          return candidate;
        }
      }
    }
  }

  // 3. Fallback secondary line (excluding any `Payment request:` header line)
  final List<String> extraLines = lines
      .where((String l) => !l.toLowerCase().startsWith('payment request:'))
      .toList();
  if (extraLines.isNotEmpty) {
    final String candidate = sanitizePaymentRequestNote(extraLines.join(' '));
    if (candidate.isNotEmpty) {
      return candidate;
    }
  }
  return null;
}

/// Fail-closed parser for incoming/outgoing NIP-17 DM payment requests (`SEC-FT2-01`, `LOW-FT2-01`).
///
/// Returns `null` (causing the UI to render strictly as a plain text message with NO `Pay Now` card)
/// whenever:
/// - `0` OR `> 1` `lightning:` / `lnbc` (or non-mainnet) invoice tokens appear in [dmBody]
/// - Invoice prefix is non-mainnet (`lntb`, `lnbcrt`, `lntbs`), mixed-case, `> 2048` chars,
///   amountless, zero, leading-zero, sub-satoshi, `> 100_000_000` sats, invalid charset,
///   or fails unconditional BIP-173 Bech32 polymod checksum verification.
ParsedDmPaymentRequest? parseDmPaymentRequest(String dmBody) {
  if (dmBody.trim().isEmpty) {
    return null;
  }

  // Fail-closed multi-invoice scan: reject > 1 `lightning:` scheme occurrences anywhere
  final int schemeCount = _lightningSchemeAnywherePattern.allMatches(dmBody).length;
  if (schemeCount > 1) {
    return null;
  }

  final List<RegExpMatch> tokenMatches =
      _standaloneInvoiceTokenPattern.allMatches(dmBody).toList();
  if (tokenMatches.length != 1) {
    return null;
  }

  final RegExpMatch matched = tokenMatches.first;
  final String fullToken = matched.group(1)!;
  final String surroundingText =
      '${dmBody.substring(0, matched.start)} ${dmBody.substring(matched.end)}';

  // Fail-closed: reject if ANY competing bare BOLT11 invoice hides in surrounding punctuation
  if (_bareBolt11AnywherePattern.hasMatch(surroundingText)) {
    return null;
  }

  final String rawInvoice = fullToken.toLowerCase().startsWith('lightning:')
      ? fullToken.substring('lightning:'.length)
      : fullToken;

  final int? verifiedSats = decodeMainnetBolt11Sats(rawInvoice);
  if (verifiedSats == null) {
    return null;
  }

  final bool hasBidi = _bidiOverrideOrIsolatePattern.hasMatch(dmBody);
  final bool hasTextAmountMismatch =
      _hasSpoofedFreeTextAmount(surroundingText, verifiedSats);
  final String? note = _extractOptionalNote(surroundingText);

  return ParsedDmPaymentRequest(
    normalizedInvoice: rawInvoice.toLowerCase(),
    verifiedAmountSats: verifiedSats,
    sanitizedNote: note,
    hasAmountMismatchWarning: hasBidi || hasTextAmountMismatch,
  );
}
