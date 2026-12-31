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

import 'dart:convert' show jsonDecode, utf8;

import 'app_runtime_facade.dart';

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

/// Returns `true` when [rawBody] is a structured JSON Classroom progress receipt
/// (`{"type":"classroom_progress",...}`) that MUST be hidden from DM lists and
/// Home `UnreadDms` counts (`ADR-0006` §19.3 #4, `A-P0-2`, `SEC-SJ-10`).
bool isClassroomProgressEnvelope(String rawBody) {
  final String trimmed = rawBody.trim();
  if (trimmed.length < 24 || !trimmed.startsWith('{') || !trimmed.endsWith('}')) {
    return false;
  }
  try {
    final Object? decoded = jsonDecode(trimmed);
    if (decoded is Map<dynamic, dynamic>) {
      final Object? typeField = decoded['type'];
      return typeField is String &&
          typeField.trim().toLowerCase() == 'classroom_progress';
    }
  } on FormatException {
    return false;
  }
  return false;
}

/// Kind of payment request detected by [scanLinearChatPaymentRequest] (`R-04`, `SEC-SJ-10`).
enum ChatPaymentRequestKind {
  bolt11Invoice,
  sparkAddress,
  lnurl,
  lightningAddress,
}

/// Verified, fail-closed payment card extracted strictly by our linear `O(n)` scanner
/// (`ADR-0006` §19.2 #5, `R-04`, `SEC-SJ-10`, `DC-SJ-04`).
class ChatPaymentCardMatch {
  const ChatPaymentCardMatch({
    required this.kind,
    required this.paymentTarget,
    required this.displayTarget,
    this.verifiedAmountSats,
    this.sanitizedNote,
    this.hasAmountMismatchWarning = false,
  });

  final ChatPaymentRequestKind kind;

  /// Canonical payment target forwarded to `BitcoinAmountSheet` (never auto-paid!).
  final String paymentTarget;

  /// Short human-friendly target label for the inline Pay Card.
  final String displayTarget;

  /// Verified satoshi amount (non-null ONLY when cryptographically encoded in BOLT11 HRP).
  /// `null` means `"Any amount"` (amountless BOLT11, Spark address, LNURL, or `handle@domain`).
  final int? verifiedAmountSats;

  final String? sanitizedNote;
  final bool hasAmountMismatchWarning;
}

bool _isAsciiWhitespace(int c) =>
    c == 0x20 || c == 0x09 || c == 0x0A || c == 0x0D || c == 0x0B || c == 0x0C;

bool _isBidiOrControlUnsafe(int c) {
  if (c == 0x00 ||
      (c > 0x00 && c < 0x09) ||
      (c >= 0x0E && c <= 0x1F) ||
      (c >= 0x7F && c <= 0x9F)) {
    return true;
  }
  if ((c >= 0x202A && c <= 0x202E) ||
      (c >= 0x2066 && c <= 0x2069) ||
      c == 0x200E ||
      c == 0x200F ||
      c == 0x061C) {
    return true;
  }
  return false;
}

bool _isHtmlDangerousChar(int c) => c == 0x3C || c == 0x3E; // `<`, `>`

bool _isLeadingWrapperChar(int c) =>
    c == 0x28 || c == 0x5B || c == 0x7B || c == 0x22 || c == 0x27;

bool _isTrailingPunctChar(int c) =>
    c == 0x2E ||
    c == 0x2C ||
    c == 0x3B ||
    c == 0x21 ||
    c == 0x3F ||
    c == 0x29 ||
    c == 0x5D ||
    c == 0x7D ||
    c == 0x22 ||
    c == 0x27;

/// Linear `O(n)` BIP-173 Bech32 BOLT11 validator supporting mainnet (`lnbc`) AND
/// Spark Regtest (`lnbcrt`) invoices, returning:
/// - `(valid: true, sats: <1..100_000_000>)` for amount-bearing invoices
/// - `(valid: true, sats: null)` for valid amountless invoices (`lnbc1...` / `lnbcrt1...`)
/// - `(valid: false, sats: null)` on any invalid checksum/case/length/prefix.
({bool valid, int? sats}) _decodeBolt11Linear(String raw) {
  if (raw.length < 20 || raw.length > maxBolt11InvoiceLength) {
    return (valid: false, sats: null);
  }
  bool hasLower = false;
  bool hasUpper = false;
  for (int i = 0; i < raw.length; i++) {
    final int c = raw.codeUnitAt(i);
    if (c < 33 || c > 126) return (valid: false, sats: null);
    if (c >= 97 && c <= 122) {
      hasLower = true;
    } else if (c >= 65 && c <= 90) {
      hasUpper = true;
    }
  }
  if (hasLower && hasUpper) return (valid: false, sats: null);

  final String lower = raw.toLowerCase();
  final int prefixLen;
  if (lower.startsWith('lnbcrt')) {
    prefixLen = 6;
  } else if (lower.startsWith('lnbc')) {
    prefixLen = 4;
  } else {
    return (valid: false, sats: null);
  }

  final int sepIdx = lower.lastIndexOf('1');
  if (sepIdx < prefixLen || lower.length - sepIdx - 1 < 12) {
    return (valid: false, sats: null);
  }

  final String hrp = lower.substring(0, sepIdx);
  final String dataStr = lower.substring(sepIdx + 1);
  final List<int> data5Bit = List<int>.filled(dataStr.length, 0);
  for (int i = 0; i < dataStr.length; i++) {
    final int idx = _bech32Charset.indexOf(dataStr[i]);
    if (idx < 0) return (valid: false, sats: null);
    data5Bit[i] = idx;
  }
  if (!verifyBech32Checksum(hrp, data5Bit)) {
    return (valid: false, sats: null);
  }

  final String amountPart = hrp.substring(prefixLen);
  if (amountPart.isEmpty) {
    // Valid amountless BOLT11 (`lnbc1...` / `lnbcrt1...`)
    return (valid: true, sats: null);
  }

  // Parse digits + optional multiplier (`m`, `u`, `n`, `p`) linearly without regex.
  int endDigits = amountPart.length;
  String? mult;
  final int lastCode = amountPart.codeUnitAt(amountPart.length - 1);
  if (lastCode == 0x6D ||
      lastCode == 0x75 ||
      lastCode == 0x6E ||
      lastCode == 0x70) {
    mult = amountPart[amountPart.length - 1];
    endDigits = amountPart.length - 1;
  }
  if (endDigits <= 0 || endDigits > 15) return (valid: false, sats: null);
  if (amountPart.codeUnitAt(0) == 0x30) return (valid: false, sats: null);
  for (int i = 0; i < endDigits; i++) {
    final int c = amountPart.codeUnitAt(i);
    if (c < 0x30 || c > 0x39) return (valid: false, sats: null);
  }
  final BigInt? value = BigInt.tryParse(amountPart.substring(0, endDigits));
  if (value == null || value <= BigInt.zero) return (valid: false, sats: null);

  final BigInt sats;
  switch (mult) {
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
        return (valid: false, sats: null);
      }
      sats = value ~/ BigInt.from(10);
      break;
    case 'p':
      if (value % BigInt.from(10000) != BigInt.zero) {
        return (valid: false, sats: null);
      }
      sats = value ~/ BigInt.from(10000);
      break;
    default:
      return (valid: false, sats: null);
  }
  if (sats <= BigInt.zero || sats > BigInt.from(maxBolt11AmountSats)) {
    return (valid: false, sats: null);
  }
  return (valid: true, sats: sats.toInt());
}

bool _isValidBech32LikeToken(String lower, String expectedPrefix, int minLen) {
  if (!lower.startsWith(expectedPrefix) ||
      lower.length < minLen ||
      lower.length > maxBolt11InvoiceLength) {
    return false;
  }
  for (int i = expectedPrefix.length; i < lower.length; i++) {
    if (_bech32Charset.indexOf(lower[i]) < 0) {
      return false;
    }
  }
  return true;
}

String _shortenPaymentDisplayTarget(String target) {
  if (target.length <= 28) return target;
  return '${target.substring(0, 14)}…${target.substring(target.length - 8)}';
}

/// Strictly linear `O(n)` single-pass scanner for DM & Group Chat inline Payment Cards
/// (`ADR-0006` §19.2 #5, `R-04`, `SEC-SJ-10`, `DC-SJ-04`).
///
/// Zero backtracking regexes — safe against adversarial/ReDoS inputs in `< 5 ms`.
/// - Recognizes: `lnbc...` / `lnbcrt...` (with optional `lightning:`), `spark1...` /
///   `sparkrt1...` (with optional `spark:` / `sparkrt:`), `lnurl1...` (with optional
///   `lightning:`), and canonical `handle@public.fqdn` Lightning addresses.
/// - Fail-closed rejects: `nsec1`/`ncryptsec1`, `http://`/`https://`, HTML `<`/`>`,
///   BiDi overrides/isolates, control chars, `> 2048`-char tokens, and `> 1` payment
///   targets in the same message (anti-confusion / anti-spoofing).
ChatPaymentCardMatch? scanLinearChatPaymentRequest(String rawBody) {
  if (rawBody.isEmpty || rawBody.length > maxBolt11InvoiceLength) {
    return null;
  }
  if (isClassroomProgressEnvelope(rawBody)) {
    return null;
  }

  // Pass 1: single linear scan validating zero HTML `<`/`>`, zero BiDi/control chars,
  // and extracting whitespace-delimited tokens in strict O(n) time.
  bool sawNonWhitespace = false;
  final List<(int start, int end)> tokenSpans = <(int, int)>[];
  int tokenStart = -1;

  for (int i = 0; i < rawBody.length; i++) {
    final int c = rawBody.codeUnitAt(i);
    if (_isBidiOrControlUnsafe(c) || _isHtmlDangerousChar(c)) {
      return null;
    }
    if (_isAsciiWhitespace(c)) {
      if (tokenStart >= 0) {
        tokenSpans.add((tokenStart, i));
        tokenStart = -1;
      }
    } else {
      sawNonWhitespace = true;
      if (tokenStart < 0) {
        tokenStart = i;
      }
    }
  }
  if (tokenStart >= 0) {
    tokenSpans.add((tokenStart, rawBody.length));
  }
  if (!sawNonWhitespace || tokenSpans.isEmpty) {
    return null;
  }

  ChatPaymentCardMatch? found;
  int foundSpanIndex = -1;

  for (int idx = 0; idx < tokenSpans.length; idx++) {
    final (int rawStart, int rawEnd) = tokenSpans[idx];
    int s = rawStart;
    int e = rawEnd;
    while (s < e && _isLeadingWrapperChar(rawBody.codeUnitAt(s))) {
      s++;
    }
    while (e > s && _isTrailingPunctChar(rawBody.codeUnitAt(e - 1))) {
      e--;
    }
    if (s >= e) continue;

    final int len = e - s;
    final String token = rawBody.substring(s, e);
    final String lower = token.toLowerCase();

    // Fail-closed: NEVER render a Pay Card if private keys appear anywhere in message.
    if (lower.contains('nsec1') || lower.contains('ncryptsec1')) {
      return null;
    }

    if (len > maxBolt11InvoiceLength) {
      // Oversized candidate token fails closed if it looks like a payment scheme.
      if (lower.startsWith('lightning:') ||
          lower.startsWith('lnbc') ||
          lower.startsWith('spark') ||
          lower.startsWith('lnurl')) {
        return null;
      }
      continue;
    }

    // Explicitly reject web URLs (`http://`, `https://`) as payment requests.
    if (lower.startsWith('http://') || lower.startsWith('https://')) {
      continue;
    }

    // Strip optional allowed scheme prefixes (`lightning:`, `spark:`, `sparkrt:`).
    String stripped = token;
    String strippedLower = lower;
    bool hadPaymentScheme = false;
    if (strippedLower.startsWith('lightning:')) {
      hadPaymentScheme = true;
      stripped = token.substring('lightning:'.length);
      strippedLower = stripped.toLowerCase();
    } else if (strippedLower.startsWith('sparkrt:')) {
      hadPaymentScheme = true;
      stripped = token.substring('sparkrt:'.length);
      strippedLower = stripped.toLowerCase();
    } else if (strippedLower.startsWith('spark:')) {
      hadPaymentScheme = true;
      stripped = token.substring('spark:'.length);
      strippedLower = stripped.toLowerCase();
    }

    ChatPaymentCardMatch? candidate;

    if (strippedLower.startsWith('lnbcrt') || strippedLower.startsWith('lnbc')) {
      final ({bool valid, int? sats}) decoded = _decodeBolt11Linear(stripped);
      if (!decoded.valid) {
        // Malformed or bad-checksum BOLT11 fails closed immediately.
        return null;
      }
      candidate = ChatPaymentCardMatch(
        kind: ChatPaymentRequestKind.bolt11Invoice,
        paymentTarget: strippedLower,
        displayTarget: _shortenPaymentDisplayTarget(strippedLower),
        verifiedAmountSats: decoded.sats,
      );
    } else if (strippedLower.startsWith('lntb') ||
        strippedLower.startsWith('lntbs')) {
      // Non-supported testnet/signet invoice fails closed.
      return null;
    } else if (strippedLower.startsWith('sparkrt1') ||
        strippedLower.startsWith('spark1')) {
      final String prefix =
          strippedLower.startsWith('sparkrt1') ? 'sparkrt1' : 'spark1';
      if (!_isValidBech32LikeToken(strippedLower, prefix, prefix.length + 16)) {
        return null;
      }
      candidate = ChatPaymentCardMatch(
        kind: ChatPaymentRequestKind.sparkAddress,
        paymentTarget: strippedLower,
        displayTarget: _shortenPaymentDisplayTarget(strippedLower),
      );
    } else if (strippedLower.startsWith('lnurl1')) {
      if (!_isValidBech32LikeToken(strippedLower, 'lnurl1', 20)) {
        return null;
      }
      candidate = ChatPaymentCardMatch(
        kind: ChatPaymentRequestKind.lnurl,
        paymentTarget: strippedLower,
        displayTarget: _shortenPaymentDisplayTarget(strippedLower),
      );
    } else if (stripped.contains('@')) {
      final String? canonicalLud16 =
          AppRuntimeFacade.validateLud16FormatStrict(stripped);
      if (canonicalLud16 != null) {
        candidate = ChatPaymentCardMatch(
          kind: ChatPaymentRequestKind.lightningAddress,
          paymentTarget: canonicalLud16,
          displayTarget: canonicalLud16,
        );
      } else if (hadPaymentScheme) {
        return null;
      }
    } else if (hadPaymentScheme) {
      // Unknown payload after `lightning:`/`spark:` scheme fails closed.
      return null;
    }

    if (candidate != null) {
      if (found != null) {
        // Fail-closed: reject > 1 payment target in the same message.
        return null;
      }
      found = candidate;
      foundSpanIndex = idx;
    }
  }

  if (found == null) {
    return null;
  }

  final (int ms, int me) = tokenSpans[foundSpanIndex];
  final String surrounding =
      '${rawBody.substring(0, ms)} ${rawBody.substring(me)}';
  final bool mismatch = found.verifiedAmountSats != null &&
      _hasSpoofedFreeTextAmount(surrounding, found.verifiedAmountSats!);
  final String? note = _extractOptionalNote(surrounding);

  return ChatPaymentCardMatch(
    kind: found.kind,
    paymentTarget: found.paymentTarget,
    displayTarget: found.displayTarget,
    verifiedAmountSats: found.verifiedAmountSats,
    sanitizedNote: note,
    hasAmountMismatchWarning: mismatch,
  );
}

/// Converts between bit-widths (e.g., 5-bit Bech32 words <-> 8-bit bytes)
/// per BIP-173 (`pad: false` rejects trailing non-zero padding bits).
List<int>? _convertBech32Bits(
  List<int> data, {
  required int fromBits,
  required int toBits,
  required bool pad,
}) {
  int acc = 0;
  int bits = 0;
  final int maxv = (1 << toBits) - 1;
  final List<int> out = <int>[];
  for (final int value in data) {
    if (value < 0 || (value >> fromBits) != 0) {
      return null;
    }
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      out.add((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) {
      out.add((acc << (toBits - bits)) & maxv);
    }
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) != 0) {
    return null;
  }
  return out;
}

/// Encodes an `https://` LNURL endpoint into a canonical lowercase BIP-173
/// `lnurl1…` Bech32 string with a verified 6-character checksum (`Sprint O`).
String encodeLnurlBech32(String httpsUrl) {
  final List<int> bytes = utf8.encode(httpsUrl.trim());
  final List<int>? words = _convertBech32Bits(
    bytes,
    fromBits: 8,
    toBits: 5,
    pad: true,
  );
  if (words == null) {
    throw ArgumentError.value(httpsUrl, 'httpsUrl', 'Unable to encode LNURL');
  }
  return encodeBech32('lnurl', words);
}

/// Pure-Dart BIP-173 Bech32 decoder for `lnurl1…` payment strings (`Sprint O`).
///
/// Enforces uniform ASCII case, `<= 2048` length, valid BIP-173 checksum, strict
/// UTF-8 decoding, `https://` scheme, zero userinfo/control/BiDi characters, and
/// a valid public FQDN host (fails closed on private/loopback/IP literals).
String? decodeLnurlBech32ToHttpsUrl(String raw) {
  String trimmed = raw.trim();
  if (trimmed.toLowerCase().startsWith('lightning:')) {
    trimmed = trimmed.substring('lightning:'.length).trim();
  }
  if (trimmed.length < 14 || trimmed.length > maxBolt11InvoiceLength) {
    return null;
  }
  bool hasLower = false;
  bool hasUpper = false;
  for (int i = 0; i < trimmed.length; i++) {
    final int c = trimmed.codeUnitAt(i);
    if (c < 33 || c > 126) return null;
    if (c >= 97 && c <= 122) hasLower = true;
    if (c >= 65 && c <= 90) hasUpper = true;
  }
  if (hasLower && hasUpper) return null;

  final String lower = trimmed.toLowerCase();
  if (!lower.startsWith('lnurl1')) return null;
  final String dataPart = lower.substring('lnurl1'.length);
  if (dataPart.length < 12) return null;

  final List<int> data5Bit = <int>[];
  for (int i = 0; i < dataPart.length; i++) {
    final int idx = _bech32Charset.indexOf(dataPart[i]);
    if (idx < 0) return null;
    data5Bit.add(idx);
  }
  if (!verifyBech32Checksum('lnurl', data5Bit)) {
    return null;
  }
  final List<int>? bytes = _convertBech32Bits(
    data5Bit.sublist(0, data5Bit.length - 6),
    fromBits: 5,
    toBits: 8,
    pad: false,
  );
  if (bytes == null || bytes.isEmpty || bytes.length > maxBolt11InvoiceLength) {
    return null;
  }
  final String decoded;
  try {
    decoded = utf8.decode(bytes, allowMalformed: false).trim();
  } on FormatException {
    return null;
  }
  for (int i = 0; i < decoded.length; i++) {
    if (_isBidiOrControlUnsafe(decoded.codeUnitAt(i))) {
      return null;
    }
  }
  final Uri? uri = Uri.tryParse(decoded);
  if (uri == null ||
      uri.scheme.toLowerCase() != 'https' ||
      !uri.hasAuthority ||
      uri.userInfo.isNotEmpty ||
      (uri.hasPort && uri.port != 443)) {
    return null;
  }
  final String host = uri.host.toLowerCase();
  if (!AppRuntimeFacade.isValidPublicFqdn(host)) {
    return null;
  }
  return decoded;
}

/// Extracts a canonical lowercase `local@domain` Lightning Address from any of:
/// - `local@domain` (with optional `lightning:` prefix)
/// - `https://<domain>/.well-known/lnurlp/<local>`
/// - BIP-173 `lnurl1…` decoding to `https://<domain>/.well-known/lnurlp/<local>`
///
/// Fails closed (`null`) for invalid hosts, private IPs, or non-LNURLP paths.
String? extractLud16FromLnurlTarget(String raw) {
  String trimmed = raw.trim();
  if (trimmed.isEmpty || trimmed.length > maxBolt11InvoiceLength) {
    return null;
  }
  if (trimmed.toLowerCase().startsWith('lightning:')) {
    trimmed = trimmed.substring('lightning:'.length).trim();
  }
  final String? directLud16 =
      AppRuntimeFacade.validateLud16FormatStrict(trimmed);
  if (directLud16 != null) {
    return directLud16;
  }
  String? httpsUrl;
  if (trimmed.toLowerCase().startsWith('lnurl1')) {
    httpsUrl = decodeLnurlBech32ToHttpsUrl(trimmed);
  } else if (trimmed.toLowerCase().startsWith('https://')) {
    httpsUrl = trimmed;
  }
  if (httpsUrl == null) return null;
  final Uri? uri = Uri.tryParse(httpsUrl);
  if (uri == null ||
      uri.scheme.toLowerCase() != 'https' ||
      !uri.hasAuthority ||
      uri.userInfo.isNotEmpty ||
      (uri.hasPort && uri.port != 443)) {
    return null;
  }
  final String host = uri.host.toLowerCase();
  if (!AppRuntimeFacade.isValidPublicFqdn(host)) {
    return null;
  }
  final List<String> segs =
      uri.pathSegments.where((String s) => s.isNotEmpty).toList(growable: false);
  if (segs.length != 3 ||
      segs[0] != '.well-known' ||
      segs[1].toLowerCase() != 'lnurlp') {
    return null;
  }
  final String local = segs[2].trim().toLowerCase();
  return AppRuntimeFacade.validateLud16FormatStrict('$local@$host');
}
