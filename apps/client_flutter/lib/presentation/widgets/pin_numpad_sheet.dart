/// Tier-3 Full-Width Inline `0–9` Spend PIN Numpad Bottom Sheet + Hardware
/// `BIOMETRIC_STRONG` Unlock (`ADR-0006` §19.2 #5, `R-05`, `DC-SJ-01`, `SEC-SJ-01`).
///
/// Key invariants:
/// - Acquires `FLAG_SECURE` via [ScreenSecurityController] on mount and releases cleanly on dispose.
/// - Supports `4..=12` ASCII digits (`isValidSpendPinFormat`), displaying 6 dots by default
///   expanding smoothly up to 12 digits.
/// - Explicit `>= 48dp` `Unlock` / `Confirm` CTA enabled at `>= 4` digits — NEVER auto-submits
///   prematurely at 6 digits so 7–12 digit PINs always work!
/// - Unconditional `Directionality(textDirection: TextDirection.ltr)` on keypad & dot strip.
/// - `>= 48×48dp` keys, `KijijiTokens.tabularFigures`, localized TalkBack labels, `StiftIconId.backspace`.
/// - Stores entered digits strictly as mutable ASCII codes wiped with zero in `dispose()` & submit.

import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/screen_security_controller.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import 'kijiji_pin_numpad.dart';
import 'rounded_sheet.dart' show RoundedSheetFrame, effectiveBottomSafeInset;
import 'stift_icon.dart';

/// Result returned by [showSpendPinNumpadSheet].
class SpendPinNumpadResult {
  const SpendPinNumpadResult({
    required this.unlocked,
    this.usedBiometrics = false,
  });

  final bool unlocked;
  final bool usedBiometrics;
}

/// Callback invoked when the user taps `Unlock` / `Confirm` with mutable ASCII UTF-8 [pinBytes].
/// The callee (or sheet `finally`) MUST wipe [pinBytes] via [AppRuntimeFacade.zeroizeByteBuffer].
typedef SpendPinBytesSubmitCallback = Future<WalletOperationResult> Function(
  Uint8List pinBytes,
);

/// Opens the `FLAG_SECURE`-protected full-width inline `0–9` Spend PIN Numpad sheet.
Future<SpendPinNumpadResult?> showSpendPinNumpadSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  ProfileSlot slot = ProfileSlot.personal,
  String? title,
  String? subtitle,
  String? confirmLabel,
  bool allowBiometrics = true,
  SpendPinBytesSubmitCallback? onSubmitPinBytes,
  ScreenSecurityController? screenSecurity,
}) {
  final ScreenSecurityController sec = screenSecurity ??
      ScreenSecurityScope.readOf(context) ??
      ScreenSecurityController.shared;
  return showModalBottomSheet<SpendPinNumpadResult>(
    context: context,
    isScrollControlled: true,
    backgroundColor: Colors.transparent,
    builder: (BuildContext sheetContext) {
      return SpendPinNumpadSheet(
        facade: facade,
        slot: slot,
        title: title,
        subtitle: subtitle,
        confirmLabel: confirmLabel,
        allowBiometrics: allowBiometrics,
        onSubmitPinBytes: onSubmitPinBytes,
        screenSecurity: sec,
      );
    },
  );
}

class SpendPinNumpadSheet extends StatefulWidget {
  const SpendPinNumpadSheet({
    super.key,
    required this.facade,
    this.slot = ProfileSlot.personal,
    this.title,
    this.subtitle,
    this.confirmLabel,
    this.allowBiometrics = true,
    this.onSubmitPinBytes,
    this.screenSecurity,
  });

  final AppRuntimeFacade facade;
  final ProfileSlot slot;
  final String? title;
  final String? subtitle;
  final String? confirmLabel;
  final bool allowBiometrics;
  final SpendPinBytesSubmitCallback? onSubmitPinBytes;
  final ScreenSecurityController? screenSecurity;

  @override
  State<SpendPinNumpadSheet> createState() => _SpendPinNumpadSheetState();
}

class _SpendPinNumpadSheetState extends State<SpendPinNumpadSheet> {
  final List<int> _digitCodes = <int>[];
  ScreenSecurityController? _security;
  bool _submitting = false;
  bool _biometricEnrolled = false;
  bool _biometricInvalidated = false;
  String? _errorText;

  @override
  void initState() {
    super.initState();
    _biometricInvalidated =
        BiometricAuthBridge.shared.hasInvalidationNotice(widget.slot);
    if (widget.allowBiometrics && !widget.facade.isWebSurface) {
      _probeBiometrics().ignore();
    }
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (_security == null) {
      _security = widget.screenSecurity ??
          ScreenSecurityScope.readOf(context) ??
          ScreenSecurityController.shared;
      _security!.acquireSensitiveLock().ignore();
    }
  }

  Future<void> _probeBiometrics() async {
    final bool avail = await BiometricAuthBridge.shared
        .isBiometricAvailable(isWebSurface: widget.facade.isWebSurface);
    if (!avail || !mounted) return;
    final bool enrolled = await BiometricAuthBridge.shared
        .hasEnrolledBiometricPin(
      slot: widget.slot,
      isWebSurface: widget.facade.isWebSurface,
    );
    if (!mounted) return;
    setState(() {
      _biometricEnrolled = enrolled;
      _biometricInvalidated =
          BiometricAuthBridge.shared.hasInvalidationNotice(widget.slot);
    });
  }

  void _wipeLocalDigits() {
    for (int i = 0; i < _digitCodes.length; i++) {
      _digitCodes[i] = 0;
    }
    _digitCodes.clear();
  }

  @override
  void dispose() {
    _wipeLocalDigits();
    _security?.releaseSensitiveLock().ignore();
    _security = null;
    super.dispose();
  }

  void _appendDigit(int digit) {
    if (_submitting || _digitCodes.length >= 12) return;
    setState(() {
      _digitCodes.add(0x30 + digit);
      _errorText = null;
    });
  }

  void _backspace() {
    if (_submitting || _digitCodes.isEmpty) return;
    setState(() {
      _digitCodes[_digitCodes.length - 1] = 0;
      _digitCodes.removeLast();
      _errorText = null;
    });
  }

  Future<void> _submitPin() async {
    if (_submitting || _digitCodes.length < 4 || _digitCodes.length > 12) {
      return;
    }
    final AppLanguage lang = resolveAppLanguage(context);
    final Uint8List pinBytes = Uint8List.fromList(_digitCodes);
    setState(() {
      _submitting = true;
      _errorText = null;
    });
    try {
      final WalletOperationResult res;
      if (widget.onSubmitPinBytes != null) {
        res = await widget.onSubmitPinBytes!(pinBytes);
      } else {
        res = widget.facade.unlockSpendPinBytes(
          pinBytes,
          slot: widget.slot,
        );
      }
      if (!mounted) return;
      if (res.success) {
        _wipeLocalDigits();
        Navigator.of(context).pop(
          const SpendPinNumpadResult(unlocked: true, usedBiometrics: false),
        );
        return;
      }
      final String errCode = (res.errorCode ?? '').trim().toUpperCase();
      if (errCode == 'BIOMETRIC_CANCELED' || errCode == 'BIOMETRIC_CANCELLED') {
        // CR-SJ-B1: User dismissed the hardware biometric prompt cleanly — close without red error banner!
        _wipeLocalDigits();
        Navigator.of(context).pop(
          const SpendPinNumpadResult(unlocked: false, usedBiometrics: false),
        );
        return;
      }
      _wipeLocalDigits();
      setState(() {
        _submitting = false;
        _errorText = friendlyWalletErrorMessage(
          lang,
          res.errorCode,
          res.message,
        );
      });
    } on Object {
      if (!mounted) return;
      _wipeLocalDigits();
      setState(() {
        _submitting = false;
        _errorText = AppStrings.t(lang, 'err_pin_locked_cooldown');
      });
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(pinBytes);
    }
  }

  Future<void> _triggerBiometrics() async {
    if (_submitting || !_biometricEnrolled) return;
    final AppLanguage lang = resolveAppLanguage(context);
    setState(() {
      _submitting = true;
      _errorText = null;
    });
    final BiometricActionResult bio = await BiometricAuthBridge.shared
        .unlockSlotWithBiometrics(
      facade: widget.facade,
      slot: widget.slot,
    );
    if (!mounted) return;
    if (bio.success) {
      _wipeLocalDigits();
      Navigator.of(context).pop(
        const SpendPinNumpadResult(unlocked: true, usedBiometrics: true),
      );
      return;
    }
    setState(() {
      _submitting = false;
      if (bio.invalidated) {
        _biometricEnrolled = false;
        _biometricInvalidated = true;
        _errorText = null;
      } else if (!bio.cancelled) {
        _errorText = friendlyWalletErrorMessage(
          lang,
          bio.errorCode,
          bio.message,
        );
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final AppLanguage lang = resolveAppLanguage(context);
    final bool disableAnim = MediaQuery.disableAnimationsOf(context);
    final String resolvedTitle = widget.title ??
        AppStrings.t(
          lang,
          widget.slot == ProfileSlot.shop
              ? 'pin_numpad_shop_title'
              : 'pin_numpad_title',
        );
    final String resolvedConfirm = widget.confirmLabel ??
        AppStrings.t(lang, 'pin_numpad_confirm');
    final bool canConfirm = !_submitting && _digitCodes.length >= 4;
    final double bottomSafe = effectiveBottomSafeInset(context);

    return RoundedSheetFrame(
      key: const Key('spend_pin_numpad_sheet'),
      title: resolvedTitle,
      closeButtonKey: const Key('pin_numpad_close_btn'),
      onClose: _submitting ? () {} : () => Navigator.of(context).pop(),
      scrollable: false,
      bodyPadding: EdgeInsets.zero,
      child: SingleChildScrollView(
        padding: EdgeInsets.fromLTRB(20, 8, 20, 16 + bottomSafe),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            if (widget.subtitle != null && widget.subtitle!.trim().isNotEmpty) ...<Widget>[
              Text(
                widget.subtitle!,
                textAlign: TextAlign.center,
                style: const TextStyle(
                  fontSize: 13.5,
                  height: 1.4,
                  color: KijijiTokens.inkSecondary,
                ),
              ),
              const SizedBox(height: 10),
            ],
            if (_biometricInvalidated) ...<Widget>[
              Semantics(
                liveRegion: true,
                child: Container(
                  key: const Key('pin_numpad_biometric_invalidated_banner'),
                  padding: const EdgeInsets.all(12),
                  margin: const EdgeInsets.only(bottom: 12),
                  decoration: BoxDecoration(
                    color: KijijiTokens.statusCautionTint,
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
                          AppStrings.t(lang, 'biometric_invalidated_banner'),
                          style: const TextStyle(
                            fontSize: 12.5,
                            fontWeight: FontWeight.w600,
                            height: 1.35,
                            color: KijijiTokens.inkPrimary,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ],
            // Unified LTR PIN indicator strip (`Sprint K` Bugs #3 & #7)
            KijijiPinDotsRow(
              pinLength: _digitCodes.length,
              surface: KijijiNumpadSurface.onLightSheet,
              dotsRowKey: const Key('pin_numpad_dots_row'),
              language: lang,
            ),
            Text(
              AppStrings.t(lang, 'pin_numpad_hint'),
              textAlign: TextAlign.center,
              style: const TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w600,
                color: KijijiTokens.inkMuted,
              ),
            ),
            if (_errorText != null) ...<Widget>[
              const SizedBox(height: 10),
              Semantics(
                liveRegion: true,
                child: Container(
                  key: const Key('pin_numpad_error_banner'),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 10,
                  ),
                  decoration: BoxDecoration(
                    color: KijijiTokens.statusDangerTint,
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Text(
                    _errorText!,
                    textAlign: TextAlign.center,
                    style: const TextStyle(
                      fontSize: 12.5,
                      fontWeight: FontWeight.w700,
                      color: KijijiTokens.statusDanger,
                    ),
                  ),
                ),
              ),
            ],
            const SizedBox(height: 14),
            // Unified Big Kijiji SunGold `0–9` numpad grid (`Sprint K` Bugs #3 & #7)
            KijijiUnifiedPinNumpad(
              language: lang,
              pinLength: _digitCodes.length,
              surface: KijijiNumpadSurface.onLightSheet,
              disabled: _submitting,
              showBiometricKey: _biometricEnrolled,
              onBiometricPressed: _triggerBiometrics,
              onDigitPressed: _appendDigit,
              onBackspacePressed: _backspace,
            ),
            const SizedBox(height: 16),
            // Explicit `>= 48dp` Confirm / Unlock CTA enabled at `>= 4` digits (NO 6-digit auto-submit!)
            FilledButton(
              key: const Key('pin_numpad_confirm_btn'),
              style: FilledButton.styleFrom(
                minimumSize: const Size.fromHeight(48),
                backgroundColor: KijijiTokens.surfaceEspresso,
                foregroundColor: Colors.white,
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(16),
                ),
              ),
              onPressed: canConfirm ? _submitPin : null,
              child: _submitting
                  ? (disableAnim
                      ? Text(
                          AppStrings.t(lang, 'unlocking_cta'),
                          style: const TextStyle(
                            fontSize: 15,
                            fontWeight: FontWeight.w800,
                          ),
                        )
                      : const SizedBox(
                          width: 20,
                          height: 20,
                          child: CircularProgressIndicator(
                            strokeWidth: 2.2,
                            color: Colors.white,
                          ),
                        ))
                  : Text(
                      resolvedConfirm,
                      style: const TextStyle(
                        fontSize: 15,
                        fontWeight: FontWeight.w800,
                      ),
                    ),
            ),
            if (_biometricEnrolled) ...<Widget>[
              const SizedBox(height: 8),
              Center(
                child: TextButton(
                  key: const Key('pin_numpad_use_pin_fallback_btn'),
                  style: TextButton.styleFrom(
                    minimumSize: const Size(44, 44),
                    foregroundColor: KijijiTokens.inkSecondary,
                  ),
                  onPressed: () {
                    setState(() => _errorText = null);
                  },
                  child: Text(AppStrings.t(lang, 'pin_numpad_use_pin')),
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}
