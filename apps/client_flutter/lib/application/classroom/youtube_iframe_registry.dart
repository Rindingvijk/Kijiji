/// Tier-2 Privacy-First Click-to-Play YouTube No-Cookie Inline Embed Bridge (`ADR-0006` §9.2).
///
/// Keeps ALL `dart:js_interop` and `dart:ui_web` imports strictly inside Tier-2
/// `youtube_iframe_registry_web.dart` so Tier-3 `lib/presentation/**` satisfies `DAG-03`.
///
/// The embed widget MUST ONLY be mounted AFTER the learner explicitly taps Play on
/// `ClassroomVideoCard` — guaranteeing `0` bytes / `0` network requests to Google/YouTube
/// before user interaction.

import 'package:flutter/widgets.dart';

import 'youtube_iframe_registry_stub.dart'
    if (dart.library.js_interop) 'youtube_iframe_registry_web.dart'
    as platform_embed;

/// Returns `true` when running on Flutter Web with native `HtmlElementView` iframe support.
bool get isWebInlineYoutubeEmbedAvailable =>
    platform_embed.isWebInlineYoutubeEmbedAvailable;

/// Builds the inline privacy-enhanced `youtube-nocookie.com` player widget ONLY after Play tap.
///
/// Throws [ArgumentError] if [videoId] is not a strict 11-char `[A-Za-z0-9_-]{11}` ID.
Widget buildInlineYoutubeEmbedWidget({
  required String videoId,
  Key? key,
}) {
  return platform_embed.buildInlineYoutubeEmbedWidget(
    videoId: videoId,
    key: key,
  );
}
