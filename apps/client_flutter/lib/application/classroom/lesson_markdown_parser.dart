/// Pure-Dart Safe Classroom Lesson Markdown & Privacy-First Video/Media Parser (`ADR-0006` §9.2).
///
/// Security & Privacy invariants (`NEG-04A`, `SEC-B1-02`):
/// - ZERO raw HTML rendering (`<script>`, `<iframe>`, `<svg>`, `<img>`, `<video>`, `<audio>`,
///   `<object>`, `<embed>`, `javascript:`, `data:text/html`, `onerror=`, `onload=` are neutralized
///   into inert escaped plain text and NEVER turned into interactive embeds or images).
/// - Clean standalone YouTube URLs are validated strictly against the 4 allowlisted HTTPS hosts
///   and an exact 11-character `[A-Za-z0-9_-]{11}` video ID (`extractYoutubeVideoId`), emitting
///   a `LessonYoutubeVideoBlock` that performs ZERO network requests until the learner taps Play.
/// - Markdown images (`![alt](url)`) are strictly origin-pinned to `allowedBlossomOriginUrl`
///   (`/blossom/<64hex>`); any non-pinned external image URL is dropped silently for zero tracking.

import '../app_runtime_facade.dart' show AppRuntimeFacade;

final RegExp _youtubeVideoIdPattern = RegExp(r'^[A-Za-z0-9_-]{11}$');
final RegExp _forbiddenUrlCharsPattern = RegExp(
  r'[\s<>"'
  "'"
  r'\\\u0000-\u001F\u007F\u202A-\u202E\u2066-\u2069]',
);
final RegExp _markdownImageLinePattern = RegExp(r'^!\[([^\]]*)\]\(([^)]+)\)$');

const List<String> _rawHtmlForbiddenNeedles = <String>[
  '<script',
  '</script',
  '<svg',
  '</svg',
  '<iframe',
  '</iframe',
  '<object',
  '<embed',
  '<img',
  '<video',
  '<audio',
  '<html',
  '<body',
  '<style',
  '</style',
  '<form',
  '<meta',
  '<link',
  '<base',
  '<math',
  '<a ',
  'javascript:',
  'vbscript:',
  'data:text/html',
  'onerror=',
  'onload=',
];

final RegExp _dangerousDataUriPattern = RegExp(
  r'data\s*:\s*(?:text/|image/|application/|audio/|video/|[,;]|base64)',
  caseSensitive: false,
);
final RegExp _inlineEventHandlerPattern = RegExp(
  r'\bon[a-z]+\s*=',
  caseSensitive: false,
);

/// Returns `true` when [text] contains forbidden raw HTML, SVG, dangerous `data:` URI,
/// inline `on*=` handler, or script-scheme payloads (`NEG-04A`, `SEC-T3-06`).
bool containsRawHtmlOrScriptPayload(String text) {
  final String lower = text.toLowerCase();
  for (final String needle in _rawHtmlForbiddenNeedles) {
    if (lower.contains(needle)) {
      return true;
    }
  }
  if (_dangerousDataUriPattern.hasMatch(lower)) {
    return true;
  }
  if (_inlineEventHandlerPattern.hasMatch(lower)) {
    return true;
  }
  return false;
}

/// Neutralizes raw angle-bracket HTML tags and dangerous URI schemes into inert escaped plain text.
String neutralizeRawHtmlToSafePlainText(String raw) {
  String out = raw
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;');
  out = out.replaceAll(
    RegExp(r'(?:javascript|vbscript)\s*:', caseSensitive: false),
    '[blocked-scheme]:',
  );
  out = out.replaceAll(
    _dangerousDataUriPattern,
    '[blocked-data-uri]',
  );
  out = out.replaceAll(
    _inlineEventHandlerPattern,
    '[blocked-handler]=',
  );
  return out;
}

/// Strictly validates a clean YouTube URL and extracts its exact 11-char `[A-Za-z0-9_-]{11}` ID.
///
/// Allowlisted HTTPS forms ONLY (`ADR-0006` §9.2):
/// - `https://youtu.be/<ID>`
/// - `https://www.youtube.com/watch?v=<ID>`
/// - `https://m.youtube.com/watch?v=<ID>`
/// - `https://www.youtube-nocookie.com/embed/<ID>`
///
/// Returns `null` on any non-HTTPS scheme, unknown host, malformed port/userinfo,
/// fragment, HTML/control characters, or invalid ID length/charset.
String? extractYoutubeVideoId(String rawUrl) {
  final String trimmed = rawUrl.trim();
  if (trimmed.isEmpty ||
      trimmed.length > 512 ||
      !trimmed.toLowerCase().startsWith('https://') ||
      trimmed.contains('@') ||
      trimmed.contains('#') ||
      trimmed.contains('%') ||
      trimmed.contains('..') ||
      _forbiddenUrlCharsPattern.hasMatch(trimmed)) {
    return null;
  }
  final String lower = trimmed.toLowerCase();
  if (lower.contains('javascript:') || lower.contains('data:')) {
    return null;
  }

  final Uri? uri = Uri.tryParse(trimmed);
  if (uri == null ||
      uri.scheme.toLowerCase() != 'https' ||
      !uri.hasAuthority ||
      uri.userInfo.isNotEmpty ||
      uri.hasFragment ||
      (uri.hasPort && uri.port != 443)) {
    return null;
  }

  final String host = uri.host.toLowerCase();
  final List<String> segments =
      uri.pathSegments.where((String s) => s.isNotEmpty).toList(growable: false);

  String? candidate;
  if (host == 'youtu.be') {
    if (segments.length != 1) {
      return null;
    }
    candidate = segments.first;
  } else if (host == 'www.youtube.com' || host == 'm.youtube.com') {
    if (uri.path != '/watch') {
      return null;
    }
    final List<String>? vParams = uri.queryParametersAll['v'];
    if (vParams == null || vParams.length != 1) {
      return null;
    }
    candidate = vParams.first;
  } else if (host == 'www.youtube-nocookie.com') {
    if (segments.length != 2 || segments.first != 'embed') {
      return null;
    }
    candidate = segments[1];
  } else {
    return null;
  }

  if (!_youtubeVideoIdPattern.hasMatch(candidate)) {
    return null;
  }
  return candidate;
}

/// Builds the canonical privacy-enhanced `youtube-nocookie.com` embed URL for a validated [videoId].
///
/// Throws [ArgumentError] if [videoId] is not an exact 11-char `[A-Za-z0-9_-]{11}` ID.
String canonicalYoutubeNoCookieEmbedUrl(String videoId) {
  final String clean = videoId.trim();
  if (!_youtubeVideoIdPattern.hasMatch(clean)) {
    throw ArgumentError.value(
      videoId,
      'videoId',
      'YouTube video ID must strictly match ^[A-Za-z0-9_-]{11}\$',
    );
  }
  return 'https://www.youtube-nocookie.com/embed/$clean?rel=0&modestbranding=1';
}

/// Fail-closed pinned Blossom URL sanitizer for lesson images, audio, PDF, and local video.
String? sanitizePinnedBlossomAttachmentUrl(
  String? rawUrl, {
  required String? allowedBlossomOriginUrl,
}) {
  return AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
    rawUrl,
    allowedBlossomOriginUrl: allowedBlossomOriginUrl,
  );
}

/// Inline styled text span produced by the pure-Dart Markdown tokenizer.
class LessonInlineSpan {
  const LessonInlineSpan({
    required this.text,
    this.isBold = false,
    this.isItalic = false,
  });

  final String text;
  final bool isBold;
  final bool isItalic;
}

/// Base class for safe pure-Dart parsed Classroom Lesson blocks.
sealed class LessonMarkdownBlock {
  const LessonMarkdownBlock();
}

/// Markdown heading (`#`, `##`, `###`).
final class LessonHeadingBlock extends LessonMarkdownBlock {
  const LessonHeadingBlock({
    required this.level,
    required this.text,
  });

  final int level;
  final String text;
}

/// Plain or inline-styled (`**bold**`, `*italic*`) paragraph.
final class LessonParagraphBlock extends LessonMarkdownBlock {
  const LessonParagraphBlock({
    required this.spans,
  });

  final List<LessonInlineSpan> spans;

  String get plainText => spans.map((LessonInlineSpan s) => s.text).join();
}

/// Unordered bullet list item (`- ` or `* `).
final class LessonBulletBlock extends LessonMarkdownBlock {
  const LessonBulletBlock({
    required this.spans,
  });

  final List<LessonInlineSpan> spans;

  String get plainText => spans.map((LessonInlineSpan s) => s.text).join();
}

/// Highlighted Key Takeaway or blockquote callout (`> ...`).
final class LessonCalloutBlock extends LessonMarkdownBlock {
  const LessonCalloutBlock({
    required this.label,
    required this.spans,
  });

  final String label;
  final List<LessonInlineSpan> spans;

  String get plainText => spans.map((LessonInlineSpan s) => s.text).join();
}

/// Verified standalone YouTube video URL rendered as a zero-egress Click-to-Play card.
final class LessonYoutubeVideoBlock extends LessonMarkdownBlock {
  const LessonYoutubeVideoBlock({
    required this.videoId,
    required this.sourceUrl,
  });

  final String videoId;
  final String sourceUrl;

  String get canonicalEmbedUrl => canonicalYoutubeNoCookieEmbedUrl(videoId);
}

/// Verified origin-pinned community Blossom image block.
final class LessonBlossomImageBlock extends LessonMarkdownBlock {
  const LessonBlossomImageBlock({
    required this.altText,
    required this.imageUrl,
  });

  final String altText;
  final String imageUrl;
}

/// Complete parse output including security telemetry for tests.
class ParsedLessonMarkdown {
  const ParsedLessonMarkdown({
    required this.blocks,
    required this.containedBlockedRawHtml,
    required this.droppedUnpinnedExternalImages,
  });

  final List<LessonMarkdownBlock> blocks;
  final bool containedBlockedRawHtml;
  final int droppedUnpinnedExternalImages;
}

/// Parses inline `**bold**` and `*italic*` spans safely in pure Dart.
List<LessonInlineSpan> parseLessonInlineSpans(String input) {
  if (input.isEmpty) {
    return const <LessonInlineSpan>[];
  }
  final List<LessonInlineSpan> spans = <LessonInlineSpan>[];
  final StringBuffer plain = StringBuffer();

  void flushPlain() {
    if (plain.isNotEmpty) {
      spans.add(LessonInlineSpan(text: plain.toString()));
      plain.clear();
    }
  }

  int i = 0;
  while (i < input.length) {
    if (i + 1 < input.length && input[i] == '*' && input[i + 1] == '*') {
      final int end = input.indexOf('**', i + 2);
      if (end > i + 2) {
        flushPlain();
        spans.add(
          LessonInlineSpan(
            text: input.substring(i + 2, end),
            isBold: true,
          ),
        );
        i = end + 2;
        continue;
      }
    }
    if (input[i] == '*') {
      final int end = input.indexOf('*', i + 1);
      if (end > i + 1) {
        flushPlain();
        spans.add(
          LessonInlineSpan(
            text: input.substring(i + 1, end),
            isItalic: true,
          ),
        );
        i = end + 1;
        continue;
      }
    }
    plain.write(input[i]);
    i++;
  }
  flushPlain();
  return List<LessonInlineSpan>.unmodifiable(spans);
}

/// Parses [markdown] into safe pure-Dart [LessonMarkdownBlock]s (`NEG-04A`).
ParsedLessonMarkdown parseLessonMarkdown(
  String markdown, {
  String? allowedBlossomOriginUrl,
}) {
  final List<LessonMarkdownBlock> blocks = <LessonMarkdownBlock>[];
  bool containedBlockedRawHtml = false;
  int droppedUnpinnedImages = 0;

  final List<String> lines = markdown.replaceAll('\r\n', '\n').split('\n');
  final List<String> paragraphBuffer = <String>[];

  void flushParagraph() {
    if (paragraphBuffer.isEmpty) return;
    final String joined = paragraphBuffer.join(' ').trim();
    paragraphBuffer.clear();
    if (joined.isNotEmpty) {
      blocks.add(
        LessonParagraphBlock(spans: parseLessonInlineSpans(joined)),
      );
    }
  }

  for (final String rawLine in lines) {
    final String trimmed = rawLine.trim();
    if (trimmed.isEmpty) {
      flushParagraph();
      continue;
    }

    // NEG-04A: Any line carrying raw HTML/script payloads is strictly neutralized
    // into escaped plain text and NEVER parsed into interactive video/image embeds.
    if (containsRawHtmlOrScriptPayload(trimmed)) {
      flushParagraph();
      containedBlockedRawHtml = true;
      final String escaped = neutralizeRawHtmlToSafePlainText(trimmed);
      blocks.add(
        LessonParagraphBlock(
          spans: <LessonInlineSpan>[LessonInlineSpan(text: escaped)],
        ),
      );
      continue;
    }

    // Standalone clean YouTube URL line -> Click-to-Play video block
    final String? ytId = extractYoutubeVideoId(trimmed);
    if (ytId != null) {
      flushParagraph();
      blocks.add(
        LessonYoutubeVideoBlock(
          videoId: ytId,
          sourceUrl: trimmed,
        ),
      );
      continue;
    }

    // Standalone Markdown image line -> ONLY origin-pinned community Blossom images allowed
    final RegExpMatch? imgMatch = _markdownImageLinePattern.firstMatch(trimmed);
    if (imgMatch != null) {
      flushParagraph();
      final String alt = (imgMatch.group(1) ?? '').trim();
      final String rawUrl = (imgMatch.group(2) ?? '').trim();
      final String? pinnedUrl = sanitizePinnedBlossomAttachmentUrl(
        rawUrl,
        allowedBlossomOriginUrl: allowedBlossomOriginUrl,
      );
      if (pinnedUrl != null) {
        blocks.add(
          LessonBlossomImageBlock(
            altText: alt,
            imageUrl: pinnedUrl,
          ),
        );
      } else {
        droppedUnpinnedImages++;
      }
      continue;
    }

    // Headings (`### `, `## `, `# `)
    if (trimmed.startsWith('### ')) {
      flushParagraph();
      blocks.add(
        LessonHeadingBlock(level: 3, text: trimmed.substring(4).trim()),
      );
      continue;
    }
    if (trimmed.startsWith('## ')) {
      flushParagraph();
      blocks.add(
        LessonHeadingBlock(level: 2, text: trimmed.substring(3).trim()),
      );
      continue;
    }
    if (trimmed.startsWith('# ')) {
      flushParagraph();
      blocks.add(
        LessonHeadingBlock(level: 1, text: trimmed.substring(2).trim()),
      );
      continue;
    }

    // Key Takeaway / Blockquote callouts (`> ...`)
    if (trimmed.startsWith('> ')) {
      flushParagraph();
      final String body = trimmed.substring(2).trim();
      String label = 'KEY TAKEAWAY';
      String content = body;
      final RegExp keyTakeawayPrefix = RegExp(
        r'^key\s+takeaway\s*:\s*',
        caseSensitive: false,
      );
      if (keyTakeawayPrefix.hasMatch(body)) {
        content = body.replaceFirst(keyTakeawayPrefix, '').trim();
      } else {
        label = 'NOTE';
      }
      if (content.isNotEmpty) {
        blocks.add(
          LessonCalloutBlock(
            label: label,
            spans: parseLessonInlineSpans(content),
          ),
        );
      }
      continue;
    }

    // Unordered bullets (`- ` or `* `)
    if (trimmed.startsWith('- ') || trimmed.startsWith('* ')) {
      flushParagraph();
      final String itemText = trimmed.substring(2).trim();
      if (itemText.isNotEmpty) {
        blocks.add(
          LessonBulletBlock(spans: parseLessonInlineSpans(itemText)),
        );
      }
      continue;
    }

    paragraphBuffer.add(trimmed);
  }

  flushParagraph();

  return ParsedLessonMarkdown(
    blocks: List<LessonMarkdownBlock>.unmodifiable(blocks),
    containedBlockedRawHtml: containedBlockedRawHtml,
    droppedUnpinnedExternalImages: droppedUnpinnedImages,
  );
}

/// Convenience helper returning just the parsed [LessonMarkdownBlock] list.
List<LessonMarkdownBlock> parseLessonMarkdownBlocks(
  String markdown, {
  String? allowedBlossomOriginUrl,
}) {
  return parseLessonMarkdown(
    markdown,
    allowedBlossomOriginUrl: allowedBlossomOriginUrl,
  ).blocks;
}
