/// Tier-2 Zero-Dependency Lesson Audio Player Service (`ADR-0006` §9.2).
///
/// Supports Play/Pause, Seek, `-15s`/`+15s`, Playback Speed (`1.0x` / `1.25x`),
/// and deterministic offline fallback for tests & non-network demo previews.
/// Strictly zero third-party packages; Web audio uses built-in `dart:js_interop`
/// strictly inside `lesson_audio_web.dart`.

import 'package:flutter/foundation.dart' show ValueNotifier;

import 'lesson_audio_stub.dart'
    if (dart.library.js_interop) 'lesson_audio_web.dart'
    if (dart.library.io) 'lesson_audio_io.dart' as platform_audio;
import 'lesson_markdown_parser.dart' show sanitizePinnedBlossomAttachmentUrl;

/// Internal platform audio transport contract implemented by `lesson_audio_stub.dart`
/// and `lesson_audio_web.dart`.
abstract class LessonAudioPlatformBackend {
  Future<void> play();
  Future<void> pause();
  Future<void> seek(Duration position);
  Future<void> setPlaybackRate(double rate);
  void dispose();
}

/// Parses human duration labels like `'6 min audio'` or `'04:30'` into a [Duration].
Duration parseLessonAudioDurationLabel(String? label) {
  if (label == null || label.trim().isEmpty) {
    return const Duration(minutes: 5);
  }
  final String clean = label.trim().toLowerCase();
  final RegExp mmss = RegExp(r'^(\d{1,2}):(\d{2})$');
  final RegExpMatch? colonMatch = mmss.firstMatch(clean);
  if (colonMatch != null) {
    final int m = int.tryParse(colonMatch.group(1) ?? '') ?? 5;
    final int s = int.tryParse(colonMatch.group(2) ?? '') ?? 0;
    return Duration(minutes: m, seconds: s.clamp(0, 59));
  }
  final RegExp minsMatch = RegExp(r'(\d+)\s*min');
  final RegExpMatch? mMatch = minsMatch.firstMatch(clean);
  if (mMatch != null) {
    final int m = int.tryParse(mMatch.group(1) ?? '') ?? 5;
    if (m > 0 && m <= 240) {
      return Duration(minutes: m);
    }
  }
  return const Duration(minutes: 5);
}

/// Formats a [Duration] as `mm:ss` for tabular numeric audio readouts.
String formatAudioTimestamp(Duration d) {
  final int totalSecs = d.inSeconds < 0 ? 0 : d.inSeconds;
  final int mins = totalSecs ~/ 60;
  final int secs = totalSecs % 60;
  return '${mins.toString().padLeft(2, '0')}:${secs.toString().padLeft(2, '0')}';
}

/// Replaceable Lesson Audio Controller used by `ClassroomLessonSheet`.
class LessonAudioPlayer {
  LessonAudioPlayer({
    String? audioUrl,
    String? allowedBlossomOriginUrl,
    String? durationLabel,
    int? durationSecs,
  })  : _allowedBlossomOriginUrl = _normalizeOriginUrl(allowedBlossomOriginUrl),
        _pinnedAudioUrl = sanitizePinnedBlossomAttachmentUrl(
          audioUrl,
          allowedBlossomOriginUrl: allowedBlossomOriginUrl,
        ) {
    final Duration initialDuration =
        (durationSecs != null && durationSecs > 0 && durationSecs <= 14400)
            ? Duration(seconds: durationSecs)
            : parseLessonAudioDurationLabel(durationLabel);
    duration = ValueNotifier<Duration>(initialDuration);
    position = ValueNotifier<Duration>(Duration.zero);
    isPlaying = ValueNotifier<bool>(false);
    playbackRate = ValueNotifier<double>(1.0);
    statusNote = ValueNotifier<String?>(
      _pinnedAudioUrl != null
          ? 'Pinned community audio'
          : 'Offline audio guide ready',
    );
    _backend = platform_audio.createLessonAudioBackend(
      pinnedAudioUrl: _pinnedAudioUrl,
      allowedBlossomOriginUrl: _allowedBlossomOriginUrl,
      initialDuration: initialDuration,
      onPositionChanged: (Duration nextPos) {
        if (_disposed) return;
        final Duration maxDur = duration.value;
        position.value = nextPos > maxDur ? maxDur : nextPos;
      },
      onDurationChanged: (Duration nextDur) {
        if (_disposed || nextDur <= Duration.zero) return;
        duration.value = nextDur;
      },
      onPlayingChanged: (bool playing) {
        if (_disposed) return;
        isPlaying.value = playing;
      },
      onError: (String note) {
        if (_disposed) return;
        isPlaying.value = false;
        statusNote.value = note;
      },
    );
  }

  static String? _normalizeOriginUrl(String? raw) {
    if (raw == null) return null;
    final String trimmed = raw.trim().replaceAll(RegExp(r'/+$'), '');
    return trimmed.isEmpty ? null : trimmed;
  }

  final String? _allowedBlossomOriginUrl;
  final String? _pinnedAudioUrl;
  late final LessonAudioPlatformBackend _backend;

  late final ValueNotifier<bool> isPlaying;
  late final ValueNotifier<Duration> position;
  late final ValueNotifier<Duration> duration;
  late final ValueNotifier<double> playbackRate;
  late final ValueNotifier<String?> statusNote;

  bool _disposed = false;

  String? get pinnedAudioUrl => _pinnedAudioUrl;

  String? get allowedBlossomOriginUrl => _allowedBlossomOriginUrl;

  String get playbackSpeedLabel =>
      playbackRate.value > 1.1 ? '1.25x' : '1.0x';

  Future<void> play() async {
    if (_disposed) return;
    if (position.value >= duration.value && duration.value > Duration.zero) {
      await seekTo(Duration.zero);
    }
    await _backend.play();
  }

  Future<void> pause() async {
    if (_disposed) return;
    await _backend.pause();
    if (!_disposed) {
      isPlaying.value = false;
    }
  }

  Future<void> togglePlayPause() async {
    if (_disposed) return;
    if (isPlaying.value) {
      await pause();
    } else {
      await play();
    }
  }

  Future<void> seekTo(Duration target) async {
    if (_disposed) return;
    final Duration maxDur = duration.value;
    Duration clamped = target;
    if (clamped < Duration.zero) {
      clamped = Duration.zero;
    } else if (clamped > maxDur) {
      clamped = maxDur;
    }
    position.value = clamped;
    await _backend.seek(clamped);
  }

  Future<void> seekRelative(Duration delta) async {
    await seekTo(position.value + delta);
  }

  Future<void> togglePlaybackSpeed() async {
    if (_disposed) return;
    final double nextRate = playbackRate.value > 1.1 ? 1.0 : 1.25;
    playbackRate.value = nextRate;
    await _backend.setPlaybackRate(nextRate);
  }

  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _backend.dispose();
    isPlaying.dispose();
    position.dispose();
    duration.dispose();
    playbackRate.dispose();
    statusNote.dispose();
  }
}
