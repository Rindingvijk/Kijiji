/// Non-Web / Offline VM Deterministic Stub Backend for `LessonAudioPlayer`.
///
/// Performs zero network requests and avoids perpetual background timers so
/// offline widget tests remain 100% deterministic.

import 'lesson_audio_service.dart' show LessonAudioPlatformBackend;

class _StubLessonAudioBackend implements LessonAudioPlatformBackend {
  _StubLessonAudioBackend({
    required this.onPlayingChanged,
    required this.onPositionChanged,
  });

  final void Function(bool playing) onPlayingChanged;
  final void Function(Duration position) onPositionChanged;

  @override
  Future<void> play() async {
    onPlayingChanged(true);
  }

  @override
  Future<void> pause() async {
    onPlayingChanged(false);
  }

  @override
  Future<void> seek(Duration position) async {
    onPositionChanged(position);
  }

  @override
  Future<void> setPlaybackRate(double rate) async {}

  @override
  void dispose() {}
}

LessonAudioPlatformBackend createLessonAudioBackend({
  required String? pinnedAudioUrl,
  String? allowedBlossomOriginUrl,
  required Duration initialDuration,
  required void Function(Duration position) onPositionChanged,
  required void Function(Duration duration) onDurationChanged,
  required void Function(bool playing) onPlayingChanged,
  required void Function(String note) onError,
}) {
  return _StubLessonAudioBackend(
    onPlayingChanged: onPlayingChanged,
    onPositionChanged: onPositionChanged,
  );
}
