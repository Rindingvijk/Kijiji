/// Tier-2 Native IO Platform Implementation for `LessonAudioPlayer` (`ADR-0006` §9.2).
///
/// Uses Android's built-in `android.media.MediaPlayer` via
/// `MethodChannel('org.kijiji.community/classroom_media')` (`ClassroomMediaBridge.kt`) —
/// requiring ZERO third-party `pubspec.yaml` plugins.
///
/// Enforces:
/// - Strict native Blossom origin pinning (`allowedOrigin` + pinned `/blossom/<64hex>` URL, `SEC-SC-02`)
/// - Monotonic `_playGeneration` guards against stale/superseded prepare callbacks (`CR-SC-01`)
/// - Smooth deterministic offline fallback when the platform channel is absent (`MissingPluginException`)

import 'dart:async' show Timer;

import 'package:flutter/services.dart'
    show MethodChannel, MissingPluginException, PlatformException;

import 'lesson_audio_service.dart' show LessonAudioPlatformBackend;

const MethodChannel _classroomMediaChannel =
    MethodChannel('org.kijiji.community/classroom_media');

class _IoLessonAudioBackend implements LessonAudioPlatformBackend {
  _IoLessonAudioBackend({
    required String? pinnedAudioUrl,
    String? allowedBlossomOriginUrl,
    required Duration initialDuration,
    required this.onPositionChanged,
    required this.onDurationChanged,
    required this.onPlayingChanged,
    required this.onError,
  })  : _pinnedAudioUrl =
            (pinnedAudioUrl != null && pinnedAudioUrl.startsWith('https://'))
                ? pinnedAudioUrl
                : null,
        _allowedOrigin = _resolveAllowedOrigin(
          pinnedAudioUrl: pinnedAudioUrl,
          allowedBlossomOriginUrl: allowedBlossomOriginUrl,
        ),
        _duration = initialDuration;

  static String? _resolveAllowedOrigin({
    required String? pinnedAudioUrl,
    required String? allowedBlossomOriginUrl,
  }) {
    if (allowedBlossomOriginUrl != null &&
        allowedBlossomOriginUrl.trim().isNotEmpty) {
      return allowedBlossomOriginUrl.trim().replaceAll(RegExp(r'/+$'), '');
    }
    if (pinnedAudioUrl != null && pinnedAudioUrl.startsWith('https://')) {
      final Uri? parsed = Uri.tryParse(pinnedAudioUrl);
      if (parsed != null && parsed.host.isNotEmpty) {
        return 'https://${parsed.host.toLowerCase()}';
      }
    }
    return null;
  }

  final String? _pinnedAudioUrl;
  final String? _allowedOrigin;
  final void Function(Duration position) onPositionChanged;
  final void Function(Duration duration) onDurationChanged;
  final void Function(bool playing) onPlayingChanged;
  final void Function(String note) onError;

  Duration _duration;
  Duration _position = Duration.zero;
  double _rate = 1.0;
  bool _nativeAvailable = true;
  bool _nativeEngaged = false;
  bool _playing = false;
  bool _disposed = false;
  int _playGeneration = 0;
  Timer? _pollTimer;

  bool get _canUseNativeChannel =>
      _nativeAvailable && _pinnedAudioUrl != null && !_disposed;

  void _startPollTimer(int gen) {
    _pollTimer?.cancel();
    if (!_canUseNativeChannel || !_playing || gen != _playGeneration) return;
    _pollTimer = Timer.periodic(
      const Duration(milliseconds: 500),
      (_) => _pollNativePosition(gen),
    );
  }

  void _stopPollTimer() {
    _pollTimer?.cancel();
    _pollTimer = null;
  }

  Future<void> _pollNativePosition(int gen) async {
    if (_disposed ||
        !_playing ||
        !_canUseNativeChannel ||
        gen != _playGeneration) {
      _stopPollTimer();
      return;
    }
    try {
      final int? posMs =
          await _classroomMediaChannel.invokeMethod<int>('getPositionMs');
      if (_disposed || !_playing || gen != _playGeneration || posMs == null) {
        return;
      }
      final Duration nextPos = Duration(milliseconds: posMs < 0 ? 0 : posMs);
      _position = nextPos;
      onPositionChanged(nextPos);
      if (_duration > Duration.zero && nextPos >= _duration) {
        _playing = false;
        _stopPollTimer();
        onPlayingChanged(false);
      }
    } on MissingPluginException {
      _nativeAvailable = false;
      _stopPollTimer();
    } on PlatformException {
      _stopPollTimer();
    } catch (_) {
      _stopPollTimer();
    }
  }

  @override
  Future<void> play() async {
    if (_disposed) return;
    final int gen = ++_playGeneration;
    if (!_canUseNativeChannel) {
      _playing = true;
      onPlayingChanged(true);
      return;
    }
    try {
      final Map<String, Object> args = <String, Object>{
        'url': _pinnedAudioUrl!,
        'positionMs': _position.inMilliseconds,
        'rate': _rate,
        if (_allowedOrigin != null) 'allowedOrigin': _allowedOrigin,
      };
      final Object? raw = await _classroomMediaChannel.invokeMethod<Object?>(
        'play',
        args,
      );
      if (_disposed || gen != _playGeneration) return;
      _nativeEngaged = true;
      bool nativePlaying = true;
      if (raw is Map<Object?, Object?>) {
        final int? durMs = (raw['durationMs'] as num?)?.toInt();
        final int? posMs = (raw['positionMs'] as num?)?.toInt();
        final Object? playingFlag = raw['playing'];
        if (playingFlag is bool) {
          nativePlaying = playingFlag;
        }
        if (durMs != null && durMs > 0) {
          _duration = Duration(milliseconds: durMs);
          onDurationChanged(_duration);
        }
        if (posMs != null && posMs >= 0) {
          _position = Duration(milliseconds: posMs);
          onPositionChanged(_position);
        }
      }
      _playing = nativePlaying;
      onPlayingChanged(nativePlaying);
      if (nativePlaying) {
        _startPollTimer(gen);
      } else {
        _stopPollTimer();
      }
    } on MissingPluginException {
      _nativeAvailable = false;
      if (!_disposed && gen == _playGeneration) {
        _playing = true;
        onPlayingChanged(true);
      }
    } on PlatformException catch (e) {
      if (_disposed ||
          gen != _playGeneration ||
          e.code == 'PLAY_SUPERSEDED' ||
          e.code == 'PLAY_STOPPED') {
        return;
      }
      _playing = false;
      _stopPollTimer();
      onError('Audio temporarily unavailable offline.');
    } catch (_) {
      if (_disposed || gen != _playGeneration) {
        return;
      }
      _playing = false;
      _stopPollTimer();
      onError('Audio temporarily unavailable offline.');
    }
  }

  @override
  Future<void> pause() async {
    if (_disposed) return;
    _playGeneration++;
    _playing = false;
    _stopPollTimer();
    if (_canUseNativeChannel) {
      try {
        await _classroomMediaChannel.invokeMethod<Object?>('pause');
      } on MissingPluginException {
        _nativeAvailable = false;
      } catch (_) {
        // Ignore platform pause errors defensively.
      }
    }
    if (!_disposed) {
      onPlayingChanged(false);
    }
  }

  @override
  Future<void> seek(Duration position) async {
    if (_disposed) return;
    final Duration safePos = position < Duration.zero ? Duration.zero : position;
    _position = safePos;
    if (_canUseNativeChannel) {
      try {
        await _classroomMediaChannel.invokeMethod<Object?>(
          'seek',
          <String, Object>{'positionMs': safePos.inMilliseconds},
        );
      } on MissingPluginException {
        _nativeAvailable = false;
      } catch (_) {
        // Ignore platform seek errors defensively.
      }
    }
    if (!_disposed) {
      onPositionChanged(safePos);
    }
  }

  @override
  Future<void> setPlaybackRate(double rate) async {
    if (_disposed) return;
    final double clamped =
        rate.isFinite ? rate.clamp(0.5, 2.0).toDouble() : 1.0;
    _rate = clamped;
    if (_canUseNativeChannel) {
      try {
        await _classroomMediaChannel.invokeMethod<Object?>(
          'setPlaybackRate',
          <String, Object>{'rate': clamped},
        );
      } on MissingPluginException {
        _nativeAvailable = false;
      } catch (_) {
        // Ignore platform playbackRate errors defensively.
      }
    }
  }

  @override
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _playGeneration++;
    _playing = false;
    _stopPollTimer();
    if (_nativeAvailable && _nativeEngaged && _pinnedAudioUrl != null) {
      _classroomMediaChannel
          .invokeMethod<Object?>('stop')
          .catchError((Object _) => null);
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
  return _IoLessonAudioBackend(
    pinnedAudioUrl: pinnedAudioUrl,
    allowedBlossomOriginUrl: allowedBlossomOriginUrl,
    initialDuration: initialDuration,
    onPositionChanged: onPositionChanged,
    onDurationChanged: onDurationChanged,
    onPlayingChanged: onPlayingChanged,
    onError: onError,
  );
}
