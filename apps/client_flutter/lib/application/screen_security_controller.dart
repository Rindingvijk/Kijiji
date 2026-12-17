/// Tier-2 Ref-Counted Android `FLAG_SECURE` Controller & Scope (`ARCH-M2S1-001` §4 #2, `SEC-M21-06`).
///
/// Decouples Tier-3 `lib/presentation/**` (e.g. `SovereignBackupSheet`, Spend PIN,
/// and `NIP-49` reveal surfaces) from Tier-1 `lib/core/security/native_security_channels.dart`
/// so Presentation retains ZERO direct Tier-1 security imports (`DAG-03`).
///
/// Security invariant (`SEC-M21-06` / `QA-M21-05`): when [defaultSecure] is `true`
/// (the unconditional production default matching `MainActivity.onCreate`),
/// [releaseSensitiveLock] NEVER calls `setFlagSecure(false)` — app-wide
/// `FLAG_SECURE` protection stays permanently enabled.

import 'dart:async' show scheduleMicrotask;

import 'package:flutter/widgets.dart'
    show BuildContext, ChangeNotifier, InheritedNotifier;

import '../core/security/native_security_channels.dart';

/// Replaceable transport abstraction for Android `FLAG_SECURE` toggling.
abstract class ScreenSecurityTransport {
  Future<void> setFlagSecure(bool enabled);
}

class _ChannelScreenSecurityTransport implements ScreenSecurityTransport {
  const _ChannelScreenSecurityTransport();

  static const ScreenSecurityChannel _channel = ScreenSecurityChannel();

  @override
  Future<void> setFlagSecure(bool enabled) => _channel.setFlagSecure(enabled);
}

/// Ref-counted controller coordinating `FLAG_SECURE` locks across sensitive screens.
class ScreenSecurityController extends ChangeNotifier {
  ScreenSecurityController({
    ScreenSecurityTransport? transport,
    this.defaultSecure = true,
  }) : _transport = transport ?? const _ChannelScreenSecurityTransport();

  /// Default shared controller used when a sensitive widget is mounted standalone
  /// outside an explicit [ScreenSecurityScope] (for example, in unit widget tests).
  static final ScreenSecurityController shared = ScreenSecurityController();

  final ScreenSecurityTransport _transport;

  /// App-wide baseline protection. When `true`, `FLAG_SECURE` is never cleared.
  final bool defaultSecure;

  int _sensitiveLocks = 0;
  bool _isDisposed = false;
  bool _notifyScheduled = false;

  /// Current active nested lock count (always `>= 0`).
  int get activeSensitiveLocks => _sensitiveLocks;

  /// Whether `FLAG_SECURE` is expected to be active on the Android window.
  bool get isFlagSecureExpected => defaultSecure || _sensitiveLocks > 0;

  void _scheduleNotify() {
    if (_isDisposed || !hasListeners || _notifyScheduled) {
      return;
    }
    _notifyScheduled = true;
    scheduleMicrotask(() {
      _notifyScheduled = false;
      if (!_isDisposed && hasListeners) {
        notifyListeners();
      }
    });
  }

  /// Asserts baseline app-wide `FLAG_SECURE` protection during startup.
  Future<void> ensureDefaultProtection() async {
    if (defaultSecure) {
      await _transport.setFlagSecure(true);
    }
  }

  /// Acquires a ref-counted sensitive-screen lock and enforces `setFlagSecure(true)`.
  Future<void> acquireSensitiveLock() async {
    _sensitiveLocks++;
    _scheduleNotify();
    await _transport.setFlagSecure(true);
  }

  /// Releases one sensitive-screen lock (clamped at `0`).
  ///
  /// When [defaultSecure] is `true`, NEVER emits `setFlagSecure(false)` (`SEC-M21-06`).
  Future<void> releaseSensitiveLock() async {
    if (_sensitiveLocks <= 0) {
      _sensitiveLocks = 0;
      return;
    }
    _sensitiveLocks--;
    _scheduleNotify();
    if (defaultSecure) {
      return;
    }
    if (_sensitiveLocks == 0) {
      await _transport.setFlagSecure(false);
    }
  }

  @override
  void dispose() {
    _isDisposed = true;
    super.dispose();
  }
}

/// Inherited scope exposing [ScreenSecurityController] cleanly to Tier-3 Presentation widgets.
class ScreenSecurityScope extends InheritedNotifier<ScreenSecurityController> {
  const ScreenSecurityScope({
    super.key,
    required ScreenSecurityController controller,
    required super.child,
  }) : super(notifier: controller);

  /// Subscribes [context] to changes on the nearest [ScreenSecurityController].
  static ScreenSecurityController? maybeOf(BuildContext context) {
    return context
        .dependOnInheritedWidgetOfExactType<ScreenSecurityScope>()
        ?.notifier;
  }

  /// Reads the nearest [ScreenSecurityController] without registering a rebuild
  /// dependency (safe to invoke inside `State.initState` and `State.dispose`).
  static ScreenSecurityController? readOf(BuildContext context) {
    return context
        .getInheritedWidgetOfExactType<ScreenSecurityScope>()
        ?.notifier;
  }
}
