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

/// Single-pass `O(n)` zero-backtracking Markdown link reference definition detector
/// (`^[ ]{0,3}[label]: dest`, matching `validate_markdown_pinned_images_linear`, `SEC-FB-04`).
bool _isMarkdownLinkReferenceDefinitionLine(String rawLine) {
  int p = 0;
  final int len = rawLine.length;
  while (p < len && p < 3 && rawLine.codeUnitAt(p) == 0x20) {
    p++;
  }
  if (p >= len || rawLine.codeUnitAt(p) != 0x5B /* '[' */) {
    return false;
  }
  p++;
  final int labelStart = p;
  bool closed = false;
  while (p < len) {
    final int ch = rawLine.codeUnitAt(p);
    if (ch == 0x5C /* '\\' */ && p + 1 < len) {
      p += 2;
      continue;
    }
    if (ch == 0x5B /* '[' */) {
      return false;
    }
    if (ch == 0x5D /* ']' */) {
      closed = p > labelStart;
      p++;
      break;
    }
    p++;
  }
  return closed && p < len && rawLine.codeUnitAt(p) == 0x3A /* ':' */;
}

/// Linear single-pass `O(n)` Markdown image extractor matching Rust's
/// `validate_markdown_pinned_images_linear` (`SEC-FB-04`):
/// - Handles nested `[...]` alt text, `<...>` angle-bracketed destinations, and optional quoted titles.
/// - Emits `LessonBlossomImageBlock` strictly when the destination passes `sanitizePinnedBlossomAttachmentUrl`.
/// - Silently drops ANY unpinned external URL or ANY reference-style/shortcut image (`![alt][ref]`,
///   `![alt][]`, `![ref]`), incrementing `droppedCount` and emitting ZERO network image requests!
({
  List<LessonBlossomImageBlock> images,
  String remainingText,
  int droppedCount,
}) _extractLinearPinnedMarkdownImages(
  String line, {
  required String? allowedBlossomOriginUrl,
}) {
  final List<LessonBlossomImageBlock> images = <LessonBlossomImageBlock>[];
  final StringBuffer remainder = StringBuffer();
  int droppedCount = 0;
  final int len = line.length;
  int i = 0;

  while (i < len) {
    if (line.codeUnitAt(i) == 0x5C /* '\\' */ && i + 1 < len) {
      remainder.write(line.substring(i, i + 2));
      i += 2;
      continue;
    }
    if (line.codeUnitAt(i) == 0x21 /* '!' */ &&
        i + 1 < len &&
        line.codeUnitAt(i + 1) == 0x5B /* '[' */) {
      // Single-pass scan for matching closing `]` supporting nested `[...]` in alt text.
      int p = i + 2;
      int depth = 1;
      final int altStart = p;
      while (p < len && depth > 0) {
        final int ch = line.codeUnitAt(p);
        if (ch == 0x5C /* '\\' */ && p + 1 < len) {
          p += 2;
          continue;
        }
        if (ch == 0x5B /* '[' */) {
          depth++;
        } else if (ch == 0x5D /* ']' */) {
          depth--;
          if (depth == 0) break;
        }
        p++;
      }
      if (depth != 0 || p >= len) {
        // Unclosed `![...` -> drop silently as malformed image syntax.
        droppedCount++;
        break;
      }
      final String altText = line.substring(altStart, p).trim();
      final int afterBracket = p + 1;

      if (afterBracket >= len || line.codeUnitAt(afterBracket) != 0x28 /* '(' */) {
        // Reference-style (`![alt][ref]`, `![alt][]`) or shortcut (`![ref]`) image -> DROP silently!
        droppedCount++;
        int skip = afterBracket;
        if (skip < len && line.codeUnitAt(skip) == 0x5B /* '[' */) {
          skip++;
          while (skip < len && line.codeUnitAt(skip) != 0x5D /* ']' */) {
            if (line.codeUnitAt(skip) == 0x5C && skip + 1 < len) {
              skip += 2;
              continue;
            }
            skip++;
          }
          if (skip < len && line.codeUnitAt(skip) == 0x5D) {
            skip++;
          }
        }
        i = skip;
        continue;
      }

      // Inline image `![alt](dest "title")`
      int q = afterBracket + 1;
      while (q < len &&
          (line.codeUnitAt(q) == 0x20 || line.codeUnitAt(q) == 0x09)) {
        q++;
      }
      String? dest;
      bool validClose = false;
      if (q < len && line.codeUnitAt(q) == 0x3C /* '<' */) {
        q++;
        final int dStart = q;
        bool badAngle = false;
        while (q < len && line.codeUnitAt(q) != 0x3E /* '>' */) {
          final int ch = line.codeUnitAt(q);
          if (ch == 0x3C || ch == 0x5C || ch == 0x0A || ch == 0x0D) {
            badAngle = true;
            break;
          }
          q++;
        }
        if (!badAngle && q < len && line.codeUnitAt(q) == 0x3E) {
          dest = line.substring(dStart, q);
          q++; // consume '>'
        }
      } else {
        final int dStart = q;
        int parenDepth = 0;
        while (q < len) {
          final int ch = line.codeUnitAt(q);
          if (ch == 0x20 || ch == 0x09 || ch == 0x0A || ch == 0x0D) {
            break;
          }
          if (ch == 0x28 /* '(' */) {
            parenDepth++;
            q++;
          } else if (ch == 0x29 /* ')' */) {
            if (parenDepth == 0) break;
            parenDepth--;
            q++;
          } else {
            q++;
          }
        }
        dest = line.substring(dStart, q);
      }

      while (q < len &&
          (line.codeUnitAt(q) == 0x20 || line.codeUnitAt(q) == 0x09)) {
        q++;
      }
      // Optional title `"..."` / `'...'` / `(...)`
      if (q < len &&
          (line.codeUnitAt(q) == 0x22 ||
              line.codeUnitAt(q) == 0x27 ||
              line.codeUnitAt(q) == 0x28)) {
        final int closeCode =
            line.codeUnitAt(q) == 0x28 ? 0x29 : line.codeUnitAt(q);
        q++;
        bool closedTitle = false;
        while (q < len) {
          if (line.codeUnitAt(q) == 0x5C && q + 1 < len) {
            q += 2;
            continue;
          }
          if (line.codeUnitAt(q) == closeCode) {
            q++;
            closedTitle = true;
            break;
          }
          q++;
        }
        if (!closedTitle) {
          dest = null;
        }
        while (q < len &&
            (line.codeUnitAt(q) == 0x20 || line.codeUnitAt(q) == 0x09)) {
          q++;
        }
      }
      if (q < len && line.codeUnitAt(q) == 0x29 /* ')' */) {
        validClose = true;
        q++;
      }

      if (validClose && dest != null) {
        final String? pinnedUrl = sanitizePinnedBlossomAttachmentUrl(
          dest.trim(),
          allowedBlossomOriginUrl: allowedBlossomOriginUrl,
        );
        if (pinnedUrl != null) {
          images.add(
            LessonBlossomImageBlock(
              altText: altText,
              imageUrl: pinnedUrl,
            ),
          );
        } else {
          droppedCount++;
        }
        i = q;
      } else {
        droppedCount++;
        i = q < len ? q : len;
      }
      continue;
    }

    remainder.writeCharCode(line.codeUnitAt(i));
    i++;
  }

  return (
    images: images,
    remainingText: remainder.toString().trim(),
    droppedCount: droppedCount,
  );
}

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

    // SEC-FB-04: Drop Markdown link reference definitions (`[ref]: https://...`) silently
    // so reference-style external URLs never render or leak.
    if (_isMarkdownLinkReferenceDefinitionLine(rawLine)) {
      flushParagraph();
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

    // Linear zero-backtracking Markdown image scanner (`SEC-FB-04`):
    // supports nested `[...]` alt text, `<url>`, optional titles; drops unpinned external & ref-style images!
    if (trimmed.contains('![')) {
      final ({
        List<LessonBlossomImageBlock> images,
        String remainingText,
        int droppedCount,
      }) imgScan = _extractLinearPinnedMarkdownImages(
        trimmed,
        allowedBlossomOriginUrl: allowedBlossomOriginUrl,
      );
      droppedUnpinnedImages += imgScan.droppedCount;
      if (imgScan.images.isNotEmpty || imgScan.droppedCount > 0) {
        flushParagraph();
        if (imgScan.remainingText.isNotEmpty) {
          blocks.add(
            LessonParagraphBlock(
              spans: parseLessonInlineSpans(imgScan.remainingText),
            ),
          );
        }
        blocks.addAll(imgScan.images);
        continue;
      }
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
