/// Tier-2 Ref-Counted Android `FLAG_SECURE` Controller & Scope (`ARCH-M2S1-001` §4 #2, `SEC-M21-06`).
///
/// Decouples Tier-3 `lib/presentation/**` (e.g. `SovereignBackupSheet`, Spend PIN,
/// and `NIP-49` reveal surfaces) from Tier-1 `lib/core/security/native_security_channels.dart`
/// so Presentation retains ZERO direct Tier-1 security imports (`DAG-03`).
///
/// Security invariant (`SEC-M21-06` / `QA-M21-05` / Human-approved per-screen `FLAG_SECURE`):
/// - `MainActivity.onCreate` starts fail-closed with `FLAG_SECURE = true` on cold launch.
/// - [ScreenSecurityController] defaults to `defaultSecure = true` for standalone/unit-test
///   safety (never emitting `setFlagSecure(false)` when `defaultSecure` is `true`).
/// - Production `main()` configures `defaultSecure: false` with explicit ref-counted locks
///   across cold-start bootstrap, error app, lock teardown, `KijijiLockedSessionScreen`,
///   `KijijiOnboardingFlow`, `SovereignBackupSheet`, `PrivateDmsSheet`, DM Inbox, `Wallet`
///   tab, Spend PIN, and Shop PIN surfaces so screenshots remain blocked on every sensitive
///   surface while normal public/community tabs allow screenshots cleanly.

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

  /// App-wide baseline protection. When `true` (default for standalone/unit tests),
  /// `FLAG_SECURE` is never cleared; when `false` (production per-screen mode),
  /// `FLAG_SECURE` is enforced whenever `_sensitiveLocks > 0`.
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

  /// Reconciles window `FLAG_SECURE` with [defaultSecure] and active sensitive locks
  /// during startup (keeping `FLAG_SECURE` active whenever `defaultSecure` is `true`
  /// or any sensitive surface currently holds a lock).
  Future<void> ensureDefaultProtection() async {
    await _transport.setFlagSecure(defaultSecure || _sensitiveLocks > 0);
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
  /// When [defaultSecure] is `false`, clears `FLAG_SECURE` only once all ref-counted
  /// sensitive locks have been released (`_sensitiveLocks == 0`).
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
