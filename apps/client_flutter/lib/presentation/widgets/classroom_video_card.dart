/// Privacy-First Click-to-Play Classroom Video Cards (`ADR-0006` §9.2).
///
/// - `ClassroomVideoCard`: Renders a local 16:9 preview poster making ZERO Google/YouTube
///   requests before Play tap; only after tapping Play does it mount the Tier-2
///   `youtube-nocookie.com` inline player (`youtube_iframe_registry.dart`) with a
///   Fullscreen / Landscape overlay toggle.
/// - `ClassroomBlossomVideoCard`: Offline-first pinned community Blossom `.mp4` video card
///   with zero external tracking.
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, `dart:js_interop`, `dart:ui_web`,
/// or `lib/core/security/` imports. Strictly `KijijiStiftIcon` only.

import 'package:material_ui/material_ui.dart';

import '../../application/classroom/lesson_markdown_parser.dart'
    show canonicalYoutubeNoCookieEmbedUrl, sanitizePinnedBlossomAttachmentUrl;
import '../../application/classroom/youtube_iframe_registry.dart'
    show buildInlineYoutubeEmbedWidget, isWebInlineYoutubeEmbedAvailable;
import '../theme.dart';
import 'stift_icon.dart';

class ClassroomVideoCard extends StatefulWidget {
  const ClassroomVideoCard({
    super.key,
    required this.videoId,
    this.posterUrl,
    this.allowedBlossomOriginUrl,
    this.title,
    this.onOpenExternalUrl,
  });

  final String videoId;
  final String? posterUrl;
  final String? allowedBlossomOriginUrl;
  final String? title;
  final Future<bool> Function(String url)? onOpenExternalUrl;

  @override
  State<ClassroomVideoCard> createState() => _ClassroomVideoCardState();
}

class _ClassroomVideoCardState extends State<ClassroomVideoCard> {
  bool _isPlaying = false;
  bool _isFullscreen = false;
  NavigatorState? _fullscreenNavigator;
  DialogRoute<void>? _fullscreenRoute;

  void _scheduleDismissFullscreenRoute() {
    final NavigatorState? nav = _fullscreenNavigator;
    final DialogRoute<void>? route = _fullscreenRoute;
    _fullscreenNavigator = null;
    _fullscreenRoute = null;
    if (nav == null || route == null) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (route.isActive && nav.mounted) {
        nav.removeRoute(route);
      }
    });
  }

  @override
  void didUpdateWidget(covariant ClassroomVideoCard oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.videoId != widget.videoId) {
      _isPlaying = false;
      if (_isFullscreen) {
        _isFullscreen = false;
        _scheduleDismissFullscreenRoute();
      }
    }
  }

  @override
  void dispose() {
    if (_isFullscreen || _fullscreenRoute != null) {
      _isFullscreen = false;
      _scheduleDismissFullscreenRoute();
    }
    super.dispose();
  }

  Future<void> _openFullscreenOverlay(BuildContext context) {
    if (_isFullscreen) {
      return Future<void>.value();
    }
    // Snapshot immutable fields before opening the dialog so the overlay never
    // reads mutable `this.widget` after parent rebuilds (`CR-TAB3-01`).
    final String videoId = widget.videoId;
    final String? title = widget.title;
    final NavigatorState navigator = Navigator.of(context);
    final DialogRoute<void> route = DialogRoute<void>(
      context: context,
      barrierColor: const Color(0xEB1E1512),
      builder: (BuildContext dialogContext) {
        return Dialog.fullscreen(
          key: const Key('classroom_video_fullscreen_overlay'),
          backgroundColor: KijijiTokens.surfaceEspresso,
          child: SafeArea(
            child: Column(
              children: <Widget>[
                Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 8,
                  ),
                  child: Row(
                    children: <Widget>[
                      const KijijiStiftIcon(
                        StiftIconId.shield,
                        size: 16,
                        color: KijijiTokens.surfaceSunGold,
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          title?.trim().isNotEmpty == true
                              ? title!.trim()
                              : 'YouTube Privacy-Enhanced Mode',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 13.5,
                            fontWeight: FontWeight.w700,
                            color: KijijiTokens.inkOnEspresso,
                          ),
                        ),
                      ),
                      SizedBox(
                        width: 44,
                        height: 44,
                        child: IconButton(
                          key: const Key('classroom_video_fullscreen_close_btn'),
                          tooltip: 'Exit fullscreen',
                          onPressed: () => Navigator.of(dialogContext).pop(),
                          icon: const KijijiStiftIcon(
                            StiftIconId.collapse,
                            size: 20,
                            color: KijijiTokens.inkOnEspresso,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
                Expanded(
                  child: Center(
                    child: Padding(
                      padding: const EdgeInsets.all(12),
                      child: AspectRatio(
                        aspectRatio: 16 / 9,
                        child: ClipRRect(
                          borderRadius: BorderRadius.circular(14),
                          child: buildInlineYoutubeEmbedWidget(
                            videoId: videoId,
                            key: Key(
                              'classroom_video_fullscreen_embed_$videoId',
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ),
        );
      },
    );

    setState(() {
      _isFullscreen = true;
      _fullscreenNavigator = navigator;
      _fullscreenRoute = route;
    });

    return navigator.push<void>(route).whenComplete(() {
      if (_fullscreenRoute == route) {
        _fullscreenRoute = null;
        _fullscreenNavigator = null;
      }
      if (mounted) {
        setState(() => _isFullscreen = false);
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final String? safePosterUrl = sanitizePinnedBlossomAttachmentUrl(
      widget.posterUrl,
      allowedBlossomOriginUrl: widget.allowedBlossomOriginUrl,
    );

    if (!_isPlaying) {
      return ClipRRect(
        borderRadius: BorderRadius.circular(16),
        child: Material(
          color: KijijiTokens.surfaceEspresso,
          child: InkWell(
            key: Key('classroom_video_preview_${widget.videoId}'),
            onTap: () {
              setState(() => _isPlaying = true);
              if (!isWebInlineYoutubeEmbedAvailable &&
                  widget.onOpenExternalUrl != null) {
                try {
                  final String validatedUrl =
                      canonicalYoutubeNoCookieEmbedUrl(widget.videoId);
                  widget.onOpenExternalUrl!(validatedUrl).ignore();
                } on ArgumentError {
                  // Fail closed on invalid YouTube IDs.
                }
              }
            },
            child: AspectRatio(
              aspectRatio: 16 / 9,
              child: Stack(
                fit: StackFit.expand,
                children: <Widget>[
                  if (safePosterUrl != null)
                    Image.network(
                      safePosterUrl,
                      fit: BoxFit.cover,
                      errorBuilder: (_, __, ___) => _buildVectorPoster(),
                    )
                  else
                    _buildVectorPoster(),
                  Container(
                    color: const Color(0x521E1512),
                  ),
                  Center(
                    child: Container(
                      key: Key('classroom_video_play_btn_${widget.videoId}'),
                      width: 58,
                      height: 58,
                      decoration: const BoxDecoration(
                        color: KijijiTokens.surfaceSunGold,
                        shape: BoxShape.circle,
                        boxShadow: KijijiTokens.medallionShadow,
                      ),
                      alignment: Alignment.center,
                      child: const KijijiStiftIcon(
                        StiftIconId.play,
                        size: 26,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                    ),
                  ),
                  Positioned(
                    left: 10,
                    right: 10,
                    bottom: 10,
                    child: Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 10,
                        vertical: 6,
                      ),
                      decoration: BoxDecoration(
                        color: const Color(0xD91E1512),
                        borderRadius: BorderRadius.circular(10),
                      ),
                      child: const Row(
                        children: <Widget>[
                          KijijiStiftIcon(
                            StiftIconId.shield,
                            size: 14,
                            color: KijijiTokens.surfaceSunGold,
                          ),
                          SizedBox(width: 6),
                          Expanded(
                            child: Text(
                              'Tap to play · YouTube Privacy-Enhanced Mode',
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                fontSize: 11.5,
                                fontWeight: FontWeight.w700,
                                color: KijijiTokens.inkOnEspresso,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      );
    }

    return Container(
      key: Key('classroom_video_player_${widget.videoId}'),
      decoration: BoxDecoration(
        color: KijijiTokens.surfaceEspresso,
        borderRadius: BorderRadius.circular(16),
      ),
      clipBehavior: Clip.antiAlias,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          AspectRatio(
            aspectRatio: 16 / 9,
            child: _isFullscreen
                ? ColoredBox(
                    key: Key(
                      'classroom_video_fullscreen_placeholder_${widget.videoId}',
                    ),
                    color: KijijiTokens.surfaceEspresso,
                    child: const Center(
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: <Widget>[
                          KijijiStiftIcon(
                            StiftIconId.expand,
                            size: 24,
                            color: KijijiTokens.surfaceSunGold,
                          ),
                          SizedBox(height: 8),
                          Text(
                            'Playing in fullscreen…',
                            style: TextStyle(
                              fontSize: 13,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.inkOnEspresso,
                            ),
                          ),
                        ],
                      ),
                    ),
                  )
                : buildInlineYoutubeEmbedWidget(
                    videoId: widget.videoId,
                    key: Key('classroom_video_embed_${widget.videoId}'),
                  ),
          ),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
            child: Row(
              children: <Widget>[
                const KijijiStiftIcon(
                  StiftIconId.shield,
                  size: 14,
                  color: KijijiTokens.surfaceSunGold,
                ),
                const SizedBox(width: 6),
                const Expanded(
                  child: Text(
                    'youtube-nocookie.com · No referrer',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 11,
                      fontWeight: FontWeight.w600,
                      color: KijijiTokens.inkOnEspressoMuted,
                    ),
                  ),
                ),
                if (widget.onOpenExternalUrl != null)
                  IconButton(
                    key: Key(
                      'classroom_video_open_external_btn_${widget.videoId}',
                    ),
                    tooltip: 'Open video in browser',
                    constraints: const BoxConstraints(
                      minWidth: 44,
                      minHeight: 44,
                    ),
                    onPressed: () {
                      try {
                        final String validatedUrl =
                            canonicalYoutubeNoCookieEmbedUrl(widget.videoId);
                        widget.onOpenExternalUrl!(validatedUrl).ignore();
                      } on ArgumentError {
                        // Fail closed on invalid YouTube IDs.
                      }
                    },
                    icon: const KijijiStiftIcon(
                      StiftIconId.externalLink,
                      size: 16,
                      color: KijijiTokens.surfaceSunGold,
                    ),
                  ),
                TextButton.icon(
                  key: Key('classroom_video_fullscreen_btn_${widget.videoId}'),
                  style: TextButton.styleFrom(
                    foregroundColor: KijijiTokens.surfaceSunGold,
                    minimumSize: const Size(44, 44),
                    padding: const EdgeInsets.symmetric(horizontal: 10),
                  ),
                  onPressed: _isFullscreen
                      ? null
                      : () => _openFullscreenOverlay(context).ignore(),
                  icon: const KijijiStiftIcon(
                    StiftIconId.expand,
                    size: 15,
                    color: KijijiTokens.surfaceSunGold,
                  ),
                  label: const Text(
                    'Fullscreen',
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildVectorPoster() {
    return Container(
      decoration: const BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: <Color>[
            KijijiTokens.surfaceEspresso,
            KijijiTokens.surfaceEspressoElevated,
          ],
        ),
      ),
      child: Align(
        alignment: Alignment.topRight,
        child: Padding(
          padding: const EdgeInsets.all(14),
          child: Container(
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
            decoration: BoxDecoration(
              color: const Color(0x33F9C53D),
              borderRadius: BorderRadius.circular(999),
            ),
            child: const Row(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                KijijiStiftIcon(
                  StiftIconId.video,
                  size: 13,
                  color: KijijiTokens.surfaceSunGold,
                ),
                SizedBox(width: 4),
                Text(
                  'Video',
                  style: TextStyle(
                    fontSize: 10.5,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.surfaceSunGold,
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// Offline-first local community Blossom `.mp4` video card (zero external YouTube egress).
class ClassroomBlossomVideoCard extends StatefulWidget {
  const ClassroomBlossomVideoCard({
    super.key,
    required this.blossomVideoUrl,
    this.allowedBlossomOriginUrl,
    this.title,
    this.onOpenExternalUrl,
  });

  final String blossomVideoUrl;
  final String? allowedBlossomOriginUrl;
  final String? title;
  final Future<bool> Function(String url)? onOpenExternalUrl;

  @override
  State<ClassroomBlossomVideoCard> createState() =>
      _ClassroomBlossomVideoCardState();
}

class _ClassroomBlossomVideoCardState extends State<ClassroomBlossomVideoCard> {
  bool _isPlaying = false;

  @override
  void didUpdateWidget(covariant ClassroomBlossomVideoCard oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.blossomVideoUrl != widget.blossomVideoUrl) {
      _isPlaying = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    final String? pinnedUrl = sanitizePinnedBlossomAttachmentUrl(
      widget.blossomVideoUrl,
      allowedBlossomOriginUrl: widget.allowedBlossomOriginUrl,
    );

    return Container(
      key: const Key('classroom_blossom_video_card'),
      decoration: BoxDecoration(
        color: KijijiTokens.surfaceEspresso,
        borderRadius: BorderRadius.circular(16),
      ),
      clipBehavior: Clip.antiAlias,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          AspectRatio(
            aspectRatio: 16 / 9,
            child: InkWell(
              onTap: () {
                final bool nextPlaying = !_isPlaying;
                setState(() => _isPlaying = nextPlaying);
                if (nextPlaying &&
                    pinnedUrl != null &&
                    widget.onOpenExternalUrl != null) {
                  widget.onOpenExternalUrl!(pinnedUrl).ignore();
                }
              },
              child: Container(
                color: KijijiTokens.surfaceEspressoElevated,
                padding: const EdgeInsets.all(14),
                child: Column(
                  mainAxisAlignment: MainAxisAlignment.center,
                  children: <Widget>[
                    Container(
                      width: 54,
                      height: 54,
                      decoration: const BoxDecoration(
                        color: KijijiTokens.surfaceSunGold,
                        shape: BoxShape.circle,
                      ),
                      alignment: Alignment.center,
                      child: KijijiStiftIcon(
                        _isPlaying ? StiftIconId.pause : StiftIconId.play,
                        size: 24,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                    ),
                    const SizedBox(height: 10),
                    Text(
                      _isPlaying
                          ? 'Playing local community video'
                          : (widget.title?.trim().isNotEmpty == true
                              ? widget.title!.trim()
                              : 'Offline Community Video'),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      textAlign: TextAlign.center,
                      style: const TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkOnEspresso,
                      ),
                    ),
                    const SizedBox(height: 3),
                    Text(
                      pinnedUrl != null
                          ? 'Pinned Blossom MP4 · Offline-ready'
                          : 'Local community video · Zero external tracking',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 11,
                        color: KijijiTokens.inkOnEspressoMuted,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}
