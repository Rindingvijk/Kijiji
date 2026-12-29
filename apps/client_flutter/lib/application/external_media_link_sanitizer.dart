/// Tier-2 Pure-Dart Privacy-Safe External Media & Link Sanitizer (`ADR-0006` §10.3).
///
/// Extracts and strictly validates external `https://` URLs from International
/// Nostr post bodies WITHOUT ever initiating network requests or auto-fetching
/// images/media (preserving `/app/*` CSP `img-src 'self' data:` and preventing
/// third-party IP-tracking / web-beacon correlation).
///
/// Strictly Tier-2 pure Dart: zero Flutter UI, zero `dart:io`, zero `dart:ffi`.

import 'dart:convert' show jsonDecode;

import 'app_runtime_facade.dart';

/// Classification of a sanitized external `https://` URL.
enum ExternalUrlKind {
  image('Image link'),
  video('Video link'),
  link('External link');

  const ExternalUrlKind(this.label);
  final String label;
}

/// Sanitized, privacy-safe external URL descriptor (never auto-fetched).
class SanitizedExternalUrl {
  const SanitizedExternalUrl({
    required this.url,
    required this.host,
    required this.kind,
    required this.displayPath,
  });

  final String url;
  final String host;
  final ExternalUrlKind kind;
  final String displayPath;

  bool get isMediaLike =>
      kind == ExternalUrlKind.image || kind == ExternalUrlKind.video;

  String get mediaTypeLabel => kind.label;

  String get displayLabel =>
      displayPath.isEmpty ? host : '$host$displayPath';
}

/// Fail-closed external URL & `#hashtag` extractor for Townsquare & International posts.
class ExternalMediaLinkSanitizer {
  const ExternalMediaLinkSanitizer._();

  static const int maxUrlLength = 2048;

  static final RegExp _forbiddenChars = RegExp(
    r'[\s\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2066-\u2069\u061C\uFEFF<>\\]',
  );

  static final RegExp _ipv4Pattern = RegExp(r'^[0-9]{1,3}(\.[0-9]{1,3}){3}$');

  static final RegExp _trailingPunctuation = RegExp(r'''[.,;!?)\]}'"]+$''');
  static final RegExp _leadingWrappers = RegExp(r'''^[(\[{"'<]+''');

  static final RegExp _hashtagPattern = RegExp(
    r'(?:^|[\s(])#([a-zA-Z0-9_]{2,32})\b',
  );

  static final RegExp _nostrSigFieldPattern = RegExp(r'"sig"\s*:');
  static final RegExp _nostrPubkeyFieldPattern = RegExp(r'"pubkey"\s*:');
  static final RegExp _nip04CiphertextPattern = RegExp(
    r'(?:^|\s)[A-Za-z0-9+/=]{12,}\?iv=[A-Za-z0-9+/=]{12,}(?:\s|$)',
  );
  static final RegExp _lightningInvoicePattern = RegExp(
    r'^lnbc(?:[0-9]+[munp]?)?1[0-9a-z]{24,}$',
    caseSensitive: false,
  );
  static final RegExp _longHexDumpPattern = RegExp(r'^[0-9a-fA-F]{80,}$');
  static final RegExp _longBase64DumpPattern = RegExp(
    r'^[A-Za-z0-9+/=_-]{80,}$',
  );
  static final RegExp _inlineHttpsUrlPattern = RegExp(
    r'https://[^\s<>"\)\]]+',
    caseSensitive: false,
  );
  static final RegExp _nip27ProfileEntityPattern = RegExp(
    r'nostr:((?:npub1|nprofile1)[a-z0-9]{10,})',
    caseSensitive: false,
  );
  static final RegExp _nip27QuoteEntityPattern = RegExp(
    r'nostr:((?:nevent1|note1|naddr1)[a-z0-9]{10,})',
    caseSensitive: false,
  );

  static const Set<String> _imageExtensions = <String>{
    '.jpg',
    '.jpeg',
    '.png',
    '.webp',
    '.gif',
  };

  static const Set<String> _videoExtensions = <String>{
    '.mp4',
    '.mov',
  };

  /// Strictly validates a single candidate URL.
  ///
  /// Rejects `javascript:`, `data:`, `vbscript:`, `http://`, `file:`, `blob:`,
  /// credentials (`user:pass@`), explicit non-443 ports, IPv4/IPv6 literals,
  /// non-public FQDNs (via [AppRuntimeFacade.isValidPublicFqdn]), any host in
  /// [blockedHosts] (`SEC-S106-01`), and control/BiDi/whitespace/backslash characters.
  ///
  /// When [forceImageKind] is `true` (e.g., from an `imeta` `m image/...` MIME hint),
  /// classifies extensionless validated HTTPS URLs as [ExternalUrlKind.image].
  static SanitizedExternalUrl? sanitizeUrl(
    String? raw, {
    Set<String> blockedHosts = const <String>{},
    bool forceImageKind = false,
  }) {
    if (raw == null) return null;
    final String stripped = raw
        .trim()
        .replaceFirst(_leadingWrappers, '')
        .replaceFirst(_trailingPunctuation, '');
    if (stripped.isEmpty || stripped.length > maxUrlLength) {
      return null;
    }
    if (_forbiddenChars.hasMatch(stripped)) {
      return null;
    }
    final String lower = stripped.toLowerCase();
    if (lower.startsWith('javascript:') ||
        lower.startsWith('data:') ||
        lower.startsWith('vbscript:') ||
        lower.startsWith('http://') ||
        lower.startsWith('file:') ||
        lower.startsWith('blob:') ||
        !lower.startsWith('https://')) {
      return null;
    }

    // Reject authority-embedded credentials (`@`) or IPv6 brackets (`[`/`]`)
    final String afterScheme = stripped.substring('https://'.length);
    final int pathSep = afterScheme.indexOf(RegExp(r'[/?#]'));
    final String rawAuthority =
        pathSep >= 0 ? afterScheme.substring(0, pathSep) : afterScheme;
    if (rawAuthority.isEmpty ||
        rawAuthority.contains('@') ||
        rawAuthority.contains('[') ||
        rawAuthority.contains(']')) {
      return null;
    }

    final Uri? uri = Uri.tryParse(stripped);
    if (uri == null ||
        uri.scheme.toLowerCase() != 'https' ||
        !uri.hasAuthority ||
        uri.userInfo.isNotEmpty ||
        (uri.hasPort && uri.port != 443)) {
      return null;
    }

    final String host = uri.host.toLowerCase();
    if (host.isEmpty ||
        _ipv4Pattern.hasMatch(host) ||
        host.contains(':') ||
        !AppRuntimeFacade.isValidPublicFqdn(host)) {
      return null;
    }
    if (blockedHosts.isNotEmpty) {
      for (final String blocked in blockedHosts) {
        if (blocked.trim().toLowerCase() == host) {
          return null;
        }
      }
    }

    final String rawAuthorityLower = rawAuthority.toLowerCase();
    if (rawAuthorityLower != host && rawAuthorityLower != '$host:443') {
      return null;
    }

    final String canonicalPath = uri.path;
    final String lowerPath = canonicalPath.toLowerCase();
    ExternalUrlKind kind =
        forceImageKind ? ExternalUrlKind.image : ExternalUrlKind.link;
    if (kind == ExternalUrlKind.link) {
      for (final String ext in _imageExtensions) {
        if (lowerPath.endsWith(ext)) {
          kind = ExternalUrlKind.image;
          break;
        }
      }
    }
    if (kind == ExternalUrlKind.link) {
      for (final String ext in _videoExtensions) {
        if (lowerPath.endsWith(ext)) {
          kind = ExternalUrlKind.video;
          break;
        }
      }
    }

    final String suffix = pathSep >= 0 ? afterScheme.substring(pathSep) : '';
    final String canonicalUrl = 'https://$host$suffix';
    final String displayPath = canonicalPath == '/' || canonicalPath.isEmpty
        ? ''
        : (canonicalPath.length > 36
            ? '${canonicalPath.substring(0, 33)}…'
            : canonicalPath);

    return SanitizedExternalUrl(
      url: canonicalUrl,
      host: host,
      kind: kind,
      displayPath: displayPath,
    );
  }

  /// Extracts all sanitized `https://` external URLs from free-form post [text].
  static List<SanitizedExternalUrl> extractFromText(
    String text, {
    int maxUrls = 4,
    Set<String> blockedHosts = const <String>{},
  }) {
    if (text.trim().isEmpty || maxUrls <= 0) {
      return const <SanitizedExternalUrl>[];
    }
    final List<SanitizedExternalUrl> results = <SanitizedExternalUrl>[];
    final Set<String> seen = <String>{};
    for (final String token in text.split(RegExp(r'\s+'))) {
      if (token.isEmpty) continue;
      final SanitizedExternalUrl? sanitized = sanitizeUrl(
        token,
        blockedHosts: blockedHosts,
      );
      if (sanitized != null && seen.add(sanitized.url)) {
        results.add(sanitized);
        if (results.length >= maxUrls) break;
      }
    }
    return List<SanitizedExternalUrl>.unmodifiable(results);
  }

  /// Convenience helper returning strictly sanitized canonical `https://` URL strings.
  static List<String> extractSanitizedUrls(
    String text, {
    int maxUrls = 4,
    Set<String> blockedHosts = const <String>{},
  }) {
    return List<String>.unmodifiable(
      extractFromText(
        text,
        maxUrls: maxUrls,
        blockedHosts: blockedHosts,
      ).map((SanitizedExternalUrl u) => u.url),
    );
  }

  /// Extracts unique lowercase `#hashtag` tokens (without leading `#`) from [text].
  static List<String> extractHashtags(
    String text, {
    int maxTags = 8,
  }) {
    if (text.trim().isEmpty || maxTags <= 0) {
      return const <String>[];
    }
    final List<String> tags = <String>[];
    final Set<String> seen = <String>{};
    for (final RegExpMatch match in _hashtagPattern.allMatches(text)) {
      final String raw = (match.group(1) ?? '').trim().toLowerCase();
      if (raw.isEmpty || !seen.add(raw)) continue;
      tags.add(raw);
      if (tags.length >= maxTags) break;
    }
    return List<String>.unmodifiable(tags);
  }

  /// Validates and canonicalizes a user-configured public Blossom origin URL
  /// (`ADR-0006` §10.6 #5, e.g. `https://blossom.primal.net`).
  ///
  /// Strictly enforces `https://`, public FQDN via [AppRuntimeFacade.isValidPublicFqdn],
  /// port `443` only, zero credentials/query/fragment/path, and zero IP literals.
  static String? sanitizePublicBlossomOriginUrl(String? raw) {
    if (raw == null) return null;
    final String trimmed = raw.trim().replaceAll(RegExp(r'/+$'), '');
    if (trimmed.isEmpty ||
        trimmed.length > 256 ||
        _forbiddenChars.hasMatch(trimmed) ||
        !trimmed.toLowerCase().startsWith('https://')) {
      return null;
    }
    final SanitizedExternalUrl? parsed = sanitizeUrl(trimmed);
    if (parsed == null) return null;
    final Uri? uri = Uri.tryParse(parsed.url);
    if (uri == null ||
        uri.hasQuery ||
        uri.hasFragment ||
        (uri.path.isNotEmpty && uri.path != '/')) {
      return null;
    }
    return 'https://${parsed.host}';
  }

  // ---- Pure-Dart NIP-19 Bech32 TLV (`nevent1...`) & Scope-Safe Share Links (`ADR-0006` §10.6 #2) ----

  static const String _bech32Charset = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
  static final RegExp _hex64Pattern = RegExp(r'^[0-9a-fA-F]{64}$');

  static List<int>? _hexToBytes32(String hex) {
    final String clean = hex.trim();
    if (!_hex64Pattern.hasMatch(clean)) return null;
    final List<int> out = List<int>.filled(32, 0);
    for (int i = 0; i < 32; i++) {
      out[i] = int.parse(clean.substring(i * 2, i * 2 + 2), radix: 16);
    }
    return out;
  }

  static int _bech32Polymod(List<int> values) {
    const List<int> gen = <int>[
      0x3b6a57b2,
      0x26508e6d,
      0x1ea119fa,
      0x3d4233dd,
      0x2a1462b3,
    ];
    int chk = 1;
    for (final int v in values) {
      final int top = chk >> 25;
      chk = ((chk & 0x1ffffff) << 5) ^ v;
      for (int i = 0; i < 5; i++) {
        if (((top >> i) & 1) != 0) {
          chk ^= gen[i];
        }
      }
    }
    return chk;
  }

  static List<int> _bech32HrpExpand(String hrp) {
    final List<int> out = <int>[];
    for (int i = 0; i < hrp.length; i++) {
      out.add(hrp.codeUnitAt(i) >> 5);
    }
    out.add(0);
    for (int i = 0; i < hrp.length; i++) {
      out.add(hrp.codeUnitAt(i) & 31);
    }
    return out;
  }

  static List<int> _bech32CreateChecksum(String hrp, List<int> data5) {
    final List<int> values = <int>[
      ..._bech32HrpExpand(hrp),
      ...data5,
      0,
      0,
      0,
      0,
      0,
      0,
    ];
    final int mod = _bech32Polymod(values) ^ 1;
    return List<int>.generate(6, (int i) => (mod >> (5 * (5 - i))) & 31);
  }

  static List<int> _convert8To5Bits(List<int> bytes) {
    int acc = 0;
    int bits = 0;
    final List<int> ret = <int>[];
    for (final int value in bytes) {
      acc = (acc << 8) | (value & 0xff);
      bits += 8;
      while (bits >= 5) {
        bits -= 5;
        ret.add((acc >> bits) & 31);
      }
    }
    if (bits > 0) {
      ret.add((acc << (5 - bits)) & 31);
    }
    return ret;
  }

  static List<int>? _convert5To8Bits(List<int> data5) {
    int acc = 0;
    int bits = 0;
    final List<int> ret = <int>[];
    for (final int value in data5) {
      if (value < 0 || value > 31) return null;
      acc = (acc << 5) | value;
      bits += 5;
      while (bits >= 8) {
        bits -= 8;
        ret.add((acc >> bits) & 0xff);
      }
    }
    if (bits >= 5 || ((acc << (8 - bits)) & 0xff) != 0) {
      return null;
    }
    return ret;
  }

  static String _bytes32ToHex(List<int> bytes) {
    final StringBuffer sb = StringBuffer();
    for (final int b in bytes) {
      sb.write(b.toRadixString(16).padLeft(2, '0'));
    }
    return sb.toString();
  }

  static ({String hrp, List<int> payloadBytes})? _decodeBech32Strict(
    String raw,
  ) {
    final String trimmed = raw.trim();
    if (trimmed.length < 10 || trimmed.length > 1024) return null;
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
    final int sep = lower.lastIndexOf('1');
    if (sep <= 0 || lower.length - sep - 1 < 6) return null;
    final String hrp = lower.substring(0, sep);
    final String dataStr = lower.substring(sep + 1);
    final List<int> data5 = List<int>.filled(dataStr.length, 0);
    for (int i = 0; i < dataStr.length; i++) {
      final int idx = _bech32Charset.indexOf(dataStr[i]);
      if (idx < 0) return null;
      data5[i] = idx;
    }
    if (_bech32Polymod(<int>[..._bech32HrpExpand(hrp), ...data5]) != 1) {
      return null;
    }
    final List<int>? bytes =
        _convert5To8Bits(data5.sublist(0, data5.length - 6));
    if (bytes == null) return null;
    return (hrp: hrp, payloadBytes: bytes);
  }

  /// Pure-Dart NIP-19 `npub1...` (with optional `nostr:` prefix) -> lowercase 64-hex pubkey
  /// (`ADR-0006` §19.2 #4, `A-P0-5`, `A-P0-6`). Also accepts canonical 64-hex directly.
  static String? decodeNip19NpubOrHex64(String raw) {
    final String trimmed = raw.trim();
    if (trimmed.isEmpty) return null;
    if (_hex64Pattern.hasMatch(trimmed)) {
      return trimmed.toLowerCase();
    }
    final String stripped = trimmed.toLowerCase().startsWith('nostr:')
        ? trimmed.substring('nostr:'.length).trim()
        : trimmed;
    final ({String hrp, List<int> payloadBytes})? decoded =
        _decodeBech32Strict(stripped);
    if (decoded == null ||
        decoded.hrp != 'npub' ||
        decoded.payloadBytes.length != 32) {
      return null;
    }
    return _bytes32ToHex(decoded.payloadBytes);
  }

  /// Pure-Dart 64-hex pubkey -> canonical NIP-19 `npub1...` Bech32 string.
  static String? encodeHex64ToNip19Npub(String pubkeyHex64) {
    final List<int>? bytes = _hexToBytes32(pubkeyHex64);
    if (bytes == null) return null;
    final List<int> data5 = _convert8To5Bits(bytes);
    final List<int> checksum = _bech32CreateChecksum('npub', data5);
    final StringBuffer sb = StringBuffer('npub1');
    for (final int v in data5) {
      sb.write(_bech32Charset[v]);
    }
    for (final int v in checksum) {
      sb.write(_bech32Charset[v]);
    }
    return sb.toString();
  }

  /// Decodes a NIP-19 `note1...` or `nevent1...` entity (with optional `nostr:` prefix)
  /// to its lowercase 64-hex event ID (`ADR-0006` §19.3 #1, `R-14`).
  static String? decodeNip19QuoteEventIdHex64(String rawEntity) {
    final String trimmed = rawEntity.trim();
    if (trimmed.isEmpty) return null;
    if (_hex64Pattern.hasMatch(trimmed)) {
      return trimmed.toLowerCase();
    }
    final String stripped = trimmed.toLowerCase().startsWith('nostr:')
        ? trimmed.substring('nostr:'.length).trim()
        : trimmed;
    final ({String hrp, List<int> payloadBytes})? decoded =
        _decodeBech32Strict(stripped);
    if (decoded == null) return null;
    if (decoded.hrp == 'note' && decoded.payloadBytes.length == 32) {
      return _bytes32ToHex(decoded.payloadBytes);
    }
    if (decoded.hrp == 'nevent') {
      final List<int> tlv = decoded.payloadBytes;
      int i = 0;
      while (i + 2 <= tlv.length) {
        final int t = tlv[i];
        final int l = tlv[i + 1];
        i += 2;
        if (i + l > tlv.length) return null;
        if (t == 0x00 && l == 32) {
          return _bytes32ToHex(tlv.sublist(i, i + 32));
        }
        i += l;
      }
    }
    return null;
  }

  /// Extracts unique canonical 64-hex quoted event IDs from NIP-27 `nostr:nevent1...` /
  /// `nostr:note1...` mentions in [rawBody] plus optional [explicitQuotedIds] (`q` tags),
  /// capped to [maxQuoted] (`R-14`, `max_quote_depth = 1`).
  static List<String> extractQuotedEventIds(
    String rawBody, {
    List<String> explicitQuotedIds = const <String>[],
    int maxQuoted = 3,
  }) {
    final List<String> out = <String>[];
    final Set<String> seen = <String>{};
    for (final String explicit in explicitQuotedIds) {
      final String clean = explicit.trim().toLowerCase();
      if (_hex64Pattern.hasMatch(clean) && seen.add(clean)) {
        out.add(clean);
        if (out.length >= maxQuoted) return List<String>.unmodifiable(out);
      }
    }
    for (final RegExpMatch m in _nip27QuoteEntityPattern.allMatches(rawBody)) {
      final String entity = m.group(1) ?? '';
      final String? decoded = decodeNip19QuoteEventIdHex64(entity);
      if (decoded != null && seen.add(decoded)) {
        out.add(decoded);
        if (out.length >= maxQuoted) break;
      }
    }
    return List<String>.unmodifiable(out);
  }

  /// Returns `true` if [rawBody] contains at least one NIP-27 quote entity
  /// (`nostr:nevent1...`, `nostr:note1...`, `nostr:naddr1...`).
  static bool hasQuotedEntityToken(String rawBody) =>
      _nip27QuoteEntityPattern.hasMatch(rawBody);

  /// Pure-Dart NIP-19 `nevent1...` Bech32 TLV encoder (`type 0` event id + optional `type 2` author pubkey).
  /// Returns `null` if [eventIdHex64] is not a canonical 64-character hex string.
  static String? encodeNip19Nevent({
    required String eventIdHex64,
    String? authorPubkeyHex64,
  }) {
    final List<int>? eventBytes = _hexToBytes32(eventIdHex64);
    if (eventBytes == null) return null;
    final List<int> tlv = <int>[
      0x00, // TLV type 0: special (32-byte event id)
      32,
      ...eventBytes,
    ];
    if (authorPubkeyHex64 != null) {
      final List<int>? authorBytes = _hexToBytes32(authorPubkeyHex64);
      if (authorBytes != null) {
        tlv
          ..add(0x02) // TLV type 2: author (32-byte pubkey)
          ..add(32)
          ..addAll(authorBytes);
      }
    }
    final List<int> data5 = _convert8To5Bits(tlv);
    final List<int> checksum = _bech32CreateChecksum('nevent', data5);
    final StringBuffer sb = StringBuffer('nevent1');
    for (final int v in data5) {
      sb.write(_bech32Charset[v]);
    }
    for (final int v in checksum) {
      sb.write(_bech32Charset[v]);
    }
    return sb.toString();
  }

  /// Builds a scope-safe share link for a Townsquare post (`ADR-0006` §10.6 #2):
  /// - `International`: `https://njump.me/nevent1...` (real NIP-19 Bech32 TLV for 64-hex IDs,
  ///   or `https://njump.me/<encodedId>` for synthetic demo IDs).
  /// - `LocalCommunity`: `kijiji://community/post/<encodedId>` — NEVER emits `njump.me`,
  ///   private relay URLs, or `NIP-70` content!
  static String buildShareLinkForPost({
    required String postId,
    required bool isInternational,
    String? authorPubkey,
  }) {
    final String cleanId = postId.trim();
    if (!isInternational) {
      return 'kijiji://community/post/${Uri.encodeComponent(cleanId)}';
    }
    final String? nevent = encodeNip19Nevent(
      eventIdHex64: cleanId,
      authorPubkeyHex64: authorPubkey,
    );
    if (nevent != null) {
      return 'https://njump.me/$nevent';
    }
    return 'https://njump.me/${Uri.encodeComponent(cleanId)}';
  }

  /// Returns `true` when [raw] is an unreadable machine payload that should be
  /// hidden from human International Townsquare feeds:
  /// - Raw JSON objects/arrays (`{...}` / `[...]` successfully parsed via `jsonDecode`)
  /// - Embedded raw Nostr event JSON (`"sig":` + `"pubkey":`)
  /// - Legacy NIP-04 `?iv=` ciphertext
  /// - Single-token raw `cashuA...` / `cashuB...`, `lnbc1...` BOLT11 invoice, or
  ///   `>= 80`-char hex/base64 dumps
  /// - Corrupted text containing `>= 3` Unicode replacement characters (`\uFFFD`)
  ///
  /// Preserves normal multilingual human prose (Latin, Swahili, Arabic, CJK, etc.).
  static bool isUnreadableMachinePayload(String raw) {
    final String trimmed = raw.trim();
    if (trimmed.isEmpty) {
      return false;
    }

    int replacementCount = 0;
    for (int i = 0; i < trimmed.length; i++) {
      if (trimmed.codeUnitAt(i) == 0xFFFD) {
        replacementCount++;
        if (replacementCount >= 3) {
          return true;
        }
      }
    }

    if ((trimmed.startsWith('{') && trimmed.endsWith('}')) ||
        (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
      try {
        final Object? decoded = jsonDecode(trimmed);
        if (decoded is Map<dynamic, dynamic> || decoded is List<dynamic>) {
          return true;
        }
      } on FormatException {
        // Not valid JSON; continue checking other machine payload signatures.
      }
    }

    if (_nostrSigFieldPattern.hasMatch(trimmed) &&
        _nostrPubkeyFieldPattern.hasMatch(trimmed)) {
      return true;
    }

    if (_nip04CiphertextPattern.hasMatch(trimmed)) {
      return true;
    }

    if (!RegExp(r'\s').hasMatch(trimmed)) {
      if ((trimmed.startsWith('cashuA') || trimmed.startsWith('cashuB')) &&
          trimmed.length >= 20) {
        return true;
      }
      if (_lightningInvoicePattern.hasMatch(trimmed)) {
        return true;
      }
      final String lower = trimmed.toLowerCase();
      if (trimmed.length >= 80 &&
          !lower.startsWith('https://') &&
          !lower.startsWith('http://') &&
          !lower.startsWith('nostr:')) {
        if (_longHexDumpPattern.hasMatch(trimmed) ||
            _longBase64DumpPattern.hasMatch(trimmed)) {
          return true;
        }
      }
    }

    return false;
  }

  /// Formats an International Nostr note body for clean human reading:
  /// - Removes inline URLs already rendered in [renderedImageUrls] so image
  ///   posts display crisp prose + photo without raw 100-char image links.
  /// - Replaces raw NIP-27 Bech32 entities:
  ///   - `nostr:npub1...` / `nostr:nprofile1...` -> compact `@<first9>…<last4>`
  ///   - `nostr:nevent1...` / `nostr:note1...` / `nostr:naddr1...` -> `[Quoted post]`
  /// - Collapses 3+ consecutive newlines to `\n\n` and trims cleanly.
  static String formatReadablePostBody(
    String raw, {
    Set<String> renderedImageUrls = const <String>{},
    bool stripQuoteEntities = false,
  }) {
    if (raw.trim().isEmpty) {
      return '';
    }

    String text = raw.replaceAll('\r\n', '\n').replaceAll('\r', '\n');

    if (renderedImageUrls.isNotEmpty) {
      final Set<String> normalizedRendered = <String>{};
      for (final String url in renderedImageUrls) {
        final String clean = url.trim();
        if (clean.isEmpty) continue;
        normalizedRendered.add(clean);
        final SanitizedExternalUrl? canonical = sanitizeUrl(
          clean,
          forceImageKind: true,
        );
        if (canonical != null) {
          normalizedRendered.add(canonical.url);
        }
      }

      if (normalizedRendered.isNotEmpty) {
        text = text.replaceAllMapped(_inlineHttpsUrlPattern, (Match m) {
          final String full = m.group(0)!;
          final String stripped = full.replaceFirst(_trailingPunctuation, '');
          final SanitizedExternalUrl? canonical = sanitizeUrl(
            stripped,
            forceImageKind: true,
          );
          if (normalizedRendered.contains(full) ||
              normalizedRendered.contains(stripped) ||
              (canonical != null &&
                  normalizedRendered.contains(canonical.url))) {
            return '';
          }
          return full;
        });
      }
    }

    text = text.replaceAllMapped(_nip27ProfileEntityPattern, (Match m) {
      final String entity = (m.group(1) ?? '').toLowerCase();
      if (entity.length > 13) {
        return '@${entity.substring(0, 9)}…${entity.substring(entity.length - 4)}';
      }
      return '@$entity';
    });

    text = text.replaceAll(
      _nip27QuoteEntityPattern,
      stripQuoteEntities ? '' : '[Quoted post]',
    );

    final List<String> lines = text
        .split('\n')
        .map(
          (String line) => line.replaceAll(RegExp(r'[ \t]{2,}'), ' ').trim(),
        )
        .toList(growable: false);

    return lines
        .join('\n')
        .replaceAll(RegExp(r'\n{3,}'), '\n\n')
        .trim();
  }
}
