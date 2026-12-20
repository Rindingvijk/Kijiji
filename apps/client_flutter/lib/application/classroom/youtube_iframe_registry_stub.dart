/// Non-Web / Offline VM Stub for Tier-2 Privacy-First Inline YouTube Player (`ADR-0006` §9.2).
///
/// Validates [videoId] strictly via [canonicalYoutubeNoCookieEmbedUrl] and renders a clean,
/// zero-network inline player surface for Android/VM tests (zero `Icons.*`, zero HTTP calls).

import 'package:flutter/widgets.dart';

import 'lesson_markdown_parser.dart' show canonicalYoutubeNoCookieEmbedUrl;

bool get isWebInlineYoutubeEmbedAvailable => false;

Widget buildInlineYoutubeEmbedWidget({
  required String videoId,
  Key? key,
}) {
  final String verifiedUrl = canonicalYoutubeNoCookieEmbedUrl(videoId);
  return ColoredBox(
    key: key,
    color: const Color(0xFF1E1512),
    child: Center(
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
              decoration: BoxDecoration(
                color: const Color(0xFF33251F),
                borderRadius: BorderRadius.circular(999),
              ),
              child: const Text(
                'YouTube Privacy-Enhanced Player',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  fontSize: 11,
                  fontWeight: FontWeight.w700,
                  color: Color(0xFFF9C53D),
                ),
              ),
            ),
            const SizedBox(height: 8),
            Text(
              'Playing inline · $videoId',
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w800,
                color: Color(0xFFF7F1E8),
              ),
            ),
            const SizedBox(height: 4),
            Text(
              verifiedUrl,
              key: Key('classroom_video_verified_url_$videoId'),
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(
                fontSize: 10.5,
                color: Color(0xFFCBBBAE),
              ),
            ),
          ],
        ),
      ),
    ),
  );
}
