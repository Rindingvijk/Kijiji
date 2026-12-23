/// Tier-2 Pure-Dart Privacy-Safe External Media & Link Sanitizer (`ADR-0006` §10.3).
///
/// Extracts and strictly validates external `https://` URLs from International
/// Nostr post bodies WITHOUT ever initiating network requests or auto-fetching
/// images/media (preserving `/app/*` CSP `img-src 'self' data:` and preventing
/// third-party IP-tracking / web-beacon correlation).
///
/// Strictly Tier-2 pure Dart: zero Flutter UI, zero `dart:io`, zero `dart:ffi`.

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
  /// non-public FQDNs (via [AppRuntimeFacade.isValidPublicFqdn]), and
  /// control/BiDi/whitespace/backslash characters.
  static SanitizedExternalUrl? sanitizeUrl(String? raw) {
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

    final String rawAuthorityLower = rawAuthority.toLowerCase();
    if (rawAuthorityLower != host && rawAuthorityLower != '$host:443') {
      return null;
    }

    final String canonicalPath = uri.path;
    final String lowerPath = canonicalPath.toLowerCase();
    ExternalUrlKind kind = ExternalUrlKind.link;
    for (final String ext in _imageExtensions) {
      if (lowerPath.endsWith(ext)) {
        kind = ExternalUrlKind.image;
        break;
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
  }) {
    if (text.trim().isEmpty || maxUrls <= 0) {
      return const <SanitizedExternalUrl>[];
    }
    final List<SanitizedExternalUrl> results = <SanitizedExternalUrl>[];
    final Set<String> seen = <String>{};
    for (final String token in text.split(RegExp(r'\s+'))) {
      if (token.isEmpty) continue;
      final SanitizedExternalUrl? sanitized = sanitizeUrl(token);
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
  }) {
    return List<String>.unmodifiable(
      extractFromText(text, maxUrls: maxUrls)
          .map((SanitizedExternalUrl u) => u.url),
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
}
