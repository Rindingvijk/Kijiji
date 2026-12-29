/// Tier-3 Iconic Full-Screen SunGold In-App Locked Session Re-Unlock Screen
/// (`ARCH-M2S2-001` §3, `CR-M21-N4(b)`, `Sprint K` Bugs #2, #3 & #7).
///
/// Shown after manual `Lock App`, foreground resume after `autoLockSeconds`,
/// or cold-start reopen after `>= autoLockSeconds` since `lastActiveAtUnix`.
/// Re-unlock invokes native storage bootstrap + Spend PIN or Hardware Biometric
/// verification (`SEC-SJ-01`) before restoring [SovereignCommunityApp].
///
/// Security & Layer Invariants:
/// - Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, or `lib/core/security/**` imports.
/// - Enforces Android `FLAG_SECURE` silently & continuously via Tier-2 `ScreenSecurityController`.
/// - Stores entered digits strictly as mutable ASCII codes wiped with zero on submit & `dispose()`.
/// - Full-bleed SunGold (`#F9C53D`) with `SystemUiOverlayStyle.dark` (`16.3:1` AAA warm-white keys + `#1E1512` ink).

import 'dart:typed_data';

import 'package:flutter/services.dart' show SystemUiOverlayStyle;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/screen_security_controller.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/kijiji_pin_numpad.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';

/// Callback invoked when the user submits their Spend PIN as a string.
typedef SpendPinUnlockCallback = Future<WalletOperationResult> Function(
  String spendPin,
);

/// Callback invoked when the user unlocks via wipeable ASCII UTF-8 [pinBytes]
/// (used by both Biometrics and zeroizable PIN numpad submission, `SEC-SJ-01`).
typedef SpendPinBytesUnlockCallback = Future<WalletOperationResult> Function(
  Uint8List pinBytes,
);

class KijijiLockedSessionScreen extends StatefulWidget {
  const KijijiLockedSessionScreen({
    super.key,
    required this.onUnlockWithPin,
    this.onUnlockWithPinBytes,
    this.screenSecurity,
    this.biometricBridge,
    this.isWebSurface = false,
  });

  final SpendPinUnlockCallback onUnlockWithPin;
  final SpendPinBytesUnlockCallback? onUnlockWithPinBytes;
  final ScreenSecurityController? screenSecurity;
  final BiometricAuthBridge? biometricBridge;
  final bool isWebSurface;

  @override
  State<KijijiLockedSessionScreen> createState() =>
      _KijijiLockedSessionScreenState();
}

class _KijijiLockedSessionScreenState extends State<KijijiLockedSessionScreen> {
  final List<int> _digitCodes = <int>[];
  ScreenSecurityController? _activeScreenSecurity;
  bool _unlocking = false;
  bool _biometricEnrolled = false;
  bool _biometricInvalidated = false;
  bool _autoBiometricTriggered = false;
  String? _errorMessage;

  BiometricAuthBridge get _biometrics =>
      widget.biometricBridge ?? BiometricAuthBridge.shared;

  @override
  void initState() {
    super.initState();
    _activeScreenSecurity =
        widget.screenSecurity ??
        ScreenSecurityScope.readOf(context) ??
        ScreenSecurityController.shared;
    _activeScreenSecurity!.acquireSensitiveLock().ignore();
    _biometricInvalidated =
        _biometrics.hasInvalidationNotice(ProfileSlot.personal);
    if (!widget.isWebSurface) {
      _probeAndAutoTriggerBiometrics().ignore();
    }
  }

  @override
  void didUpdateWidget(covariant KijijiLockedSessionScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!identical(oldWidget.screenSecurity, widget.screenSecurity)) {
      final ScreenSecurityController? previous = _activeScreenSecurity;
      final ScreenSecurityController next =
          widget.screenSecurity ??
          ScreenSecurityScope.readOf(context) ??
          ScreenSecurityController.shared;
      _activeScreenSecurity = next;
      if (!identical(previous, next)) {
        next.acquireSensitiveLock().ignore();
        previous?.releaseSensitiveLock().ignore();
      }
    }
  }

  void _wipeLocalDigits() {
    for (int i = 0; i < _digitCodes.length; i++) {
      _digitCodes[i] = 0;
    }
    _digitCodes.clear();
  }

  @override
  void dispose() {
    _activeScreenSecurity?.releaseSensitiveLock().ignore();
    _activeScreenSecurity = null;
    _wipeLocalDigits();
    super.dispose();
  }

  Future<void> _probeAndAutoTriggerBiometrics() async {
    final bool available = await _biometrics.isBiometricAvailable(
      isWebSurface: widget.isWebSurface,
    );
    if (!available || !mounted) return;
    final bool enrolled = await _biometrics.hasEnrolledBiometricPin(
      slot: ProfileSlot.personal,
      isWebSurface: widget.isWebSurface,
    );
    if (!mounted) return;
    setState(() {
      _biometricEnrolled = enrolled;
      _biometricInvalidated =
          _biometrics.hasInvalidationNotice(ProfileSlot.personal);
    });
    if (enrolled &&
        !_autoBiometricTriggered &&
        !_unlocking &&
        _digitCodes.isEmpty) {
      _autoBiometricTriggered = true;
      await _triggerBiometrics();
    }
  }

  Future<void> _triggerBiometrics() async {
    if (_unlocking || !_biometricEnrolled || widget.isWebSurface) return;
    final AppLanguage lang = resolveAppLanguage(context);
    setState(() {
      _unlocking = true;
      _errorMessage = null;
    });
    try {
      final BiometricActionResult bio =
          await _biometrics.unlockWithPinBytesCallback(
        slot: ProfileSlot.personal,
        isWebSurface: widget.isWebSurface,
        onUnlockPinBytes: (Uint8List pinBytes) async {
          if (widget.onUnlockWithPinBytes != null) {
            return widget.onUnlockWithPinBytes!(pinBytes);
          }
          // Fallback strictly when a legacy test passes only onUnlockWithPin.
          return widget.onUnlockWithPin(String.fromCharCodes(pinBytes));
        },
      );
      if (!mounted) return;
      if (bio.success) {
        _wipeLocalDigits();
        return;
      }
      setState(() {
        _unlocking = false;
        if (bio.invalidated) {
          _biometricEnrolled = false;
          _biometricInvalidated = true;
          _errorMessage = null;
        } else if (!bio.cancelled) {
          _errorMessage = friendlyWalletErrorMessage(
            lang,
            bio.errorCode,
            bio.message,
          );
        }
      });
    } on Object {
      if (!mounted) return;
      setState(() {
        _unlocking = false;
        _errorMessage = AppStrings.t(lang, 'err_pin_locked_cooldown');
      });
    }
  }

  Future<void> _submitUnlock() async {
    if (_unlocking) return;
    final AppLanguage lang = resolveAppLanguage(context);
    if (_digitCodes.length < 4 || _digitCodes.length > 12) {
      setState(() {
        _errorMessage = AppStrings.t(lang, 'unlock_enter_pin_error');
      });
      return;
    }

    final Uint8List pinBytes = Uint8List.fromList(_digitCodes);
    _wipeLocalDigits();

    setState(() {
      _unlocking = true;
      _errorMessage = null;
    });

    try {
      final WalletOperationResult res;
      if (widget.onUnlockWithPinBytes != null) {
        res = await widget.onUnlockWithPinBytes!(pinBytes);
      } else {
        res = await widget.onUnlockWithPin(String.fromCharCodes(pinBytes));
      }
      if (!mounted) return;
      if (!res.success) {
        setState(() {
          _unlocking = false;
          _errorMessage = friendlyWalletErrorMessage(
            lang,
            res.errorCode,
            res.message,
          );
        });
      }
    } on Object {
      if (!mounted) return;
      setState(() {
        _unlocking = false;
        _errorMessage = AppStrings.t(lang, 'unlock_storage_unavailable_error');
      });
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(pinBytes);
    }
  }

  void _appendDigit(int digit) {
    if (_unlocking || _digitCodes.length >= 12) return;
    setState(() {
      _digitCodes.add(0x30 + digit);
      _errorMessage = null;
    });
  }

  void _backspaceDigit() {
    if (_unlocking || _digitCodes.isEmpty) return;
    setState(() {
      _digitCodes[_digitCodes.length - 1] = 0;
      _digitCodes.removeLast();
      _errorMessage = null;
    });
  }

  @override
  Widget build(BuildContext context) {
    final AppLanguage lang = resolveAppLanguage(context);
    final bool disableAnim = MediaQuery.disableAnimationsOf(context);
    final double bottomSafe = effectiveBottomSafeInset(context);
    final int pinLen = _digitCodes.length;
    final bool canSubmit = !_unlocking && pinLen >= 4;

    return AnnotatedRegion<SystemUiOverlayStyle>(
      key: const Key('kijiji_locked_overlay_style_region'),
      value: SystemUiOverlayStyle.dark,
      child: Scaffold(
        key: const Key('kijiji_locked_session_screen'),
        backgroundColor: KijijiTokens.surfaceSunGold,
        resizeToAvoidBottomInset: false,
        body: SafeArea(
          bottom: false,
          child: LayoutBuilder(
            builder: (BuildContext context, BoxConstraints constraints) {
              return SingleChildScrollView(
                padding: EdgeInsets.fromLTRB(24, 24, 24, 24 + bottomSafe),
                child: ConstrainedBox(
                  constraints: BoxConstraints(
                    minHeight: (constraints.maxHeight - 48 - bottomSafe)
                        .clamp(0.0, double.infinity),
                  ),
                  child: Center(
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(maxWidth: 400),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: <Widget>[
                          Center(
                            child: Container(
                              key: const Key('kijiji_locked_k_emblem'),
                              width: 72,
                              height: 72,
                              decoration: const BoxDecoration(
                                color: Color(0x1A1E1512),
                                shape: BoxShape.circle,
                              ),
                              alignment: Alignment.center,
                              child: const KijijiStiftIcon(
                                StiftIconId.kijijiK,
                                size: 46,
                                color: KijijiTokens.surfaceEspresso,
                              ),
                            ),
                          ),
                          const SizedBox(height: 16),
                          Text(
                            AppStrings.t(lang, 'unlock_your_kijiji'),
                            key: const Key('kijiji_locked_title'),
                            textAlign: TextAlign.center,
                            style: const TextStyle(
                              fontSize: 24,
                              fontWeight: FontWeight.w800,
                              letterSpacing: -0.3,
                              color: KijijiTokens.surfaceEspresso,
                            ),
                          ),
                          const SizedBox(height: 12),
                          KijijiPinDotsRow(
                            pinLength: pinLen,
                            surface: KijijiNumpadSurface.onSunGold,
                            dotsRowKey: const Key('kijiji_unlock_pin_dots_row'),
                            language: lang,
                          ),
                          if (_biometricInvalidated) ...<Widget>[
                            const SizedBox(height: 10),
                            Semantics(
                              liveRegion: true,
                              child: Container(
                                key: const Key(
                                  'kijiji_unlock_biometric_invalidated_banner',
                                ),
                                padding: const EdgeInsets.all(12),
                                decoration: BoxDecoration(
                                  color: KijijiUnifiedPinNumpad.warmWhiteKeyColor,
                                  borderRadius: BorderRadius.circular(14),
                                ),
                                child: Row(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: <Widget>[
                                    const Padding(
                                      padding: EdgeInsets.only(top: 1),
                                      child: KijijiStiftIcon(
                                        StiftIconId.warning,
                                        size: 18,
                                        color: KijijiTokens.statusCaution,
                                      ),
                                    ),
                                    const SizedBox(width: 8),
                                    Expanded(
                                      child: Text(
                                        AppStrings.t(
                                          lang,
                                          'biometric_invalidated_banner',
                                        ),
                                        style: const TextStyle(
                                          fontSize: 12.5,
                                          fontWeight: FontWeight.w700,
                                          height: 1.35,
                                          color: KijijiTokens.surfaceEspresso,
                                        ),
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            ),
                          ],
                          if (_errorMessage != null) ...<Widget>[
                            const SizedBox(height: 10),
                            Semantics(
                              liveRegion: true,
                              child: Container(
                                key: const Key('kijiji_unlock_error_banner'),
                                padding: const EdgeInsets.all(12),
                                decoration: BoxDecoration(
                                  color: KijijiTokens.statusDangerTint,
                                  borderRadius: BorderRadius.circular(14),
                                ),
                                child: Row(
                                  children: <Widget>[
                                    const KijijiStiftIcon(
                                      StiftIconId.alertCircle,
                                      size: 18,
                                      color: KijijiTokens.statusDanger,
                                    ),
                                    const SizedBox(width: 8),
                                    Expanded(
                                      child: Text(
                                        _errorMessage!,
                                        style: const TextStyle(
                                          fontSize: 13,
                                          fontWeight: FontWeight.w700,
                                          color: KijijiTokens.inkPrimary,
                                        ),
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            ),
                          ],
                          const SizedBox(height: 16),
                          KijijiUnifiedPinNumpad(
                            language: lang,
                            pinLength: pinLen,
                            surface: KijijiNumpadSurface.onSunGold,
                            disabled: _unlocking,
                            showBiometricKey: _biometricEnrolled,
                            onBiometricPressed: () =>
                                _triggerBiometrics().ignore(),
                            onDigitPressed: _appendDigit,
                            onBackspacePressed: _backspaceDigit,
                          ),
                          const SizedBox(height: 20),
                          FilledButton(
                            key: const Key('kijiji_unlock_submit_btn'),
                            style: FilledButton.styleFrom(
                              backgroundColor: KijijiTokens.surfaceEspresso,
                              foregroundColor: const Color(0xFFFFFFFF),
                              disabledBackgroundColor: const Color(0x261E1512),
                              disabledForegroundColor: const Color(0xB31E1512),
                              minimumSize: const Size(double.infinity, 54),
                              shape: RoundedRectangleBorder(
                                borderRadius: BorderRadius.circular(999),
                              ),
                            ),
                            onPressed: canSubmit
                                ? () => _submitUnlock().ignore()
                                : null,
                            child: _unlocking
                                ? (disableAnim
                                    ? Text(
                                        AppStrings.t(lang, 'unlocking_cta'),
                                        style: const TextStyle(
                                          fontSize: 16,
                                          fontWeight: FontWeight.w800,
                                        ),
                                      )
                                    : const SizedBox(
                                        width: 20,
                                        height: 20,
                                        child: CircularProgressIndicator(
                                          strokeWidth: 2.2,
                                          color: Color(0xFFFFFFFF),
                                        ),
                                      ))
                                : Text(
                                    AppStrings.t(lang, 'unlock_cta'),
                                    style: const TextStyle(
                                      fontSize: 16,
                                      fontWeight: FontWeight.w800,
                                    ),
                                  ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
              );
            },
          ),
        ),
      ),
    );
  }
}
