/// Tier-2 Web Platform Backend for `LessonAudioPlayer` (`ADR-0006` §9.2).
///
/// Uses ONLY built-in `dart:js_interop` + `dart:js_interop_unsafe` (`HTMLAudioElement`):
/// ZERO `dart:html`, ZERO `package:web`, ZERO inline `style` attributes (`style-src 'self'`).
/// Accepts ONLY pre-validated pinned Blossom URLs; otherwise runs deterministically offline.

import 'dart:js_interop';
import 'dart:js_interop_unsafe';

import 'lesson_audio_service.dart' show LessonAudioPlatformBackend;

@JS('document')
external JSObject get _document;

class _WebLessonAudioBackend implements LessonAudioPlatformBackend {
  _WebLessonAudioBackend({
    required String? pinnedAudioUrl,
    required this.onPositionChanged,
    required this.onDurationChanged,
    required this.onPlayingChanged,
    required this.onError,
  }) {
    if (pinnedAudioUrl != null && pinnedAudioUrl.startsWith('https://')) {
      final JSObject el =
          _document.callMethod<JSObject>('createElement'.toJS, 'audio'.toJS);
      el.setProperty('preload'.toJS, 'none'.toJS);
      el.setProperty('src'.toJS, pinnedAudioUrl.toJS);

      _onTimeUpdate = ((JSAny? _) {
        if (_disposed) return;
        final double? secs =
            el.getProperty<JSNumber?>('currentTime'.toJS)?.toDartDouble;
        if (secs != null && secs.isFinite && secs >= 0) {
          onPositionChanged(Duration(milliseconds: (secs * 1000).round()));
        }
      }).toJS;

      _onLoadedMetadata = ((JSAny? _) {
        if (_disposed) return;
        final double? secs =
            el.getProperty<JSNumber?>('duration'.toJS)?.toDartDouble;
        if (secs != null && secs.isFinite && secs > 0) {
          onDurationChanged(Duration(milliseconds: (secs * 1000).round()));
        }
      }).toJS;

      _onEnded = ((JSAny? _) {
        if (_disposed) return;
        onPlayingChanged(false);
      }).toJS;

      _onError = ((JSAny? _) {
        if (_disposed) return;
        onError('Audio temporarily unavailable offline.');
      }).toJS;

      el.callMethod<JSAny?>(
        'addEventListener'.toJS,
        'timeupdate'.toJS,
        _onTimeUpdate,
      );
      el.callMethod<JSAny?>(
        'addEventListener'.toJS,
        'loadedmetadata'.toJS,
        _onLoadedMetadata,
      );
      el.callMethod<JSAny?>(
        'addEventListener'.toJS,
        'ended'.toJS,
        _onEnded,
      );
      el.callMethod<JSAny?>(
        'addEventListener'.toJS,
        'error'.toJS,
        _onError,
      );
      _audioEl = el;
    }
  }

  final void Function(Duration position) onPositionChanged;
  final void Function(Duration duration) onDurationChanged;
  final void Function(bool playing) onPlayingChanged;
  final void Function(String note) onError;

  JSObject? _audioEl;
  JSFunction? _onTimeUpdate;
  JSFunction? _onLoadedMetadata;
  JSFunction? _onEnded;
  JSFunction? _onError;
  bool _disposed = false;

  @override
  Future<void> play() async {
    if (_disposed) return;
    final JSObject? el = _audioEl;
    if (el == null) {
      onPlayingChanged(true);
      return;
    }
    try {
      final JSAny? maybePromise = el.callMethod<JSAny?>('play'.toJS);
      if (maybePromise != null && maybePromise.isA<JSPromise<JSAny?>>()) {
        await (maybePromise as JSPromise<JSAny?>).toDart;
      }
      if (!_disposed) {
        onPlayingChanged(true);
      }
    } catch (_) {
      if (!_disposed) {
        onError('Tap Play again to start audio playback.');
      }
    }
  }

  @override
  Future<void> pause() async {
    if (_disposed) return;
    try {
      _audioEl?.callMethod<JSAny?>('pause'.toJS);
    } catch (_) {
      // Ignore browser pause errors defensively.
    }
    onPlayingChanged(false);
  }

  @override
  Future<void> seek(Duration position) async {
    if (_disposed) return;
    final JSObject? el = _audioEl;
    if (el != null) {
      try {
        el.setProperty(
          'currentTime'.toJS,
          (position.inMilliseconds / 1000.0).toJS,
        );
      } catch (_) {
        // Ignore browser seek errors when metadata not yet loaded.
      }
    }
    onPositionChanged(position);
  }

  @override
  Future<void> setPlaybackRate(double rate) async {
    if (_disposed) return;
    try {
      _audioEl?.setProperty('playbackRate'.toJS, rate.toJS);
    } catch (_) {
      // Ignore browser playbackRate errors defensively.
    }
  }

  @override
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    final JSObject? el = _audioEl;
    _audioEl = null;
    if (el != null) {
      try {
        el.callMethod<JSAny?>('pause'.toJS);
        if (_onTimeUpdate != null) {
          el.callMethod<JSAny?>(
            'removeEventListener'.toJS,
            'timeupdate'.toJS,
            _onTimeUpdate,
          );
        }
        if (_onLoadedMetadata != null) {
          el.callMethod<JSAny?>(
            'removeEventListener'.toJS,
            'loadedmetadata'.toJS,
            _onLoadedMetadata,
          );
        }
        if (_onEnded != null) {
          el.callMethod<JSAny?>(
            'removeEventListener'.toJS,
            'ended'.toJS,
            _onEnded,
          );
        }
        if (_onError != null) {
          el.callMethod<JSAny?>(
            'removeEventListener'.toJS,
            'error'.toJS,
            _onError,
          );
        }
        el.setProperty('src'.toJS, ''.toJS);
        el.callMethod<JSAny?>('load'.toJS);
      } catch (_) {
        // Ignore teardown errors defensively.
      }
    }
  }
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
  return _WebLessonAudioBackend(
    pinnedAudioUrl: pinnedAudioUrl,
    onPositionChanged: onPositionChanged,
    onDurationChanged: onDurationChanged,
    onPlayingChanged: onPlayingChanged,
    onError: onError,
  );
}
