/// Unified Big Kijiji `0–9` PIN Numpad & PIN Dots Strip (`Sprint K` Bugs #3 & #7).
///
/// Reused identically across ALL 3 Spend PIN surfaces in the app:
/// 1. `KijijiLockedSessionScreen` ([KijijiNumpadSurface.onSunGold]: warm-white `#FFFDF8` keys + `#1E1512` digits — `16.3:1` AAA)
/// 2. `SpendPinNumpadSheet` ([KijijiNumpadSurface.onLightSheet]: SunGold `#F9C53D` keys + `#1E1512` digits — `11.2:1` AAA)
/// 3. Inline Spend PIN step inside `BitcoinAmountSheet` ([KijijiNumpadSurface.onLightSheet])
///
/// Invariants:
/// - Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, `lib/core/security/`, or `Icons.*`.
/// - Unconditional `Directionality(textDirection: TextDirection.ltr)` (`1-2-3 / 4-5-6 / 7-8-9 / [Bio|empty]-0-[Backspace]`).
/// - Generous key geometry (`minHeight: 64`, `minWidth: 56`, `borderRadius: 18`, `24sp` `FontWeight.w800`, `tabularFigures`).
/// - Honors `MediaQuery.disableAnimationsOf(context)` and exposes localized TalkBack labels.

import 'package:flutter/services.dart' show HapticFeedback;
import 'package:material_ui/material_ui.dart';

import '../../l10n/app_strings.dart';
import '../theme.dart';
import 'stift_icon.dart';

/// Surface context determining WCAG AAA key fills for [KijijiUnifiedPinNumpad].
enum KijijiNumpadSurface {
  /// Full-screen SunGold (`#F9C53D`) Lock Screen: warm-white `#FFFDF8` keys + `#1E1512` ink (`16.3:1` AAA).
  onSunGold,

  /// Light Warm-Paper / White bottom sheets: bold SunGold `#F9C53D` keys + `#1E1512` ink (`11.2:1` AAA).
  onLightSheet,
}

/// Unconditional LTR PIN dots indicator row (`6` dots expanding smoothly up to `12`).
class KijijiPinDotsRow extends StatelessWidget {
  const KijijiPinDotsRow({
    super.key,
    required this.pinLength,
    this.surface = KijijiNumpadSurface.onLightSheet,
    this.dotsRowKey,
    this.language,
  });

  final int pinLength;
  final KijijiNumpadSurface surface;
  final Key? dotsRowKey;
  final AppLanguage? language;

  @override
  Widget build(BuildContext context) {
    final int clampedLen = pinLength.clamp(0, 12);
    final int dotCount = clampedLen <= 6 ? 6 : clampedLen;
    final bool disableAnim = MediaQuery.disableAnimationsOf(context);
    final AppLanguage lang = resolveAppLanguage(context, language);
    final Color emptyColor = surface == KijijiNumpadSurface.onSunGold
        ? const Color(0x381E1512)
        : KijijiTokens.surfaceCappuccino;

    return Semantics(
      label: AppStrings.t(lang, 'pin_digits_entered')
          .replaceAll('{n}', '$clampedLen'),
      child: Directionality(
        textDirection: TextDirection.ltr,
        child: Padding(
          padding: const EdgeInsets.symmetric(vertical: 10),
          child: Wrap(
            key: dotsRowKey ?? const Key('pin_numpad_dots_row'),
            alignment: WrapAlignment.center,
            spacing: 10,
            runSpacing: 8,
            children: List<Widget>.generate(dotCount, (int i) {
              final bool filled = i < clampedLen;
              return AnimatedContainer(
                duration: disableAnim
                    ? Duration.zero
                    : const Duration(milliseconds: 120),
                width: 14,
                height: 14,
                decoration: BoxDecoration(
                  shape: BoxShape.circle,
                  color: filled ? KijijiTokens.surfaceEspresso : emptyColor,
                ),
              );
            }),
          ),
        ),
      ),
    );
  }
}

/// Unified bold `0–9` PIN keypad shared identically across Lock Screen, Settings/Reveal sheet, and Send PIN step.
class KijijiUnifiedPinNumpad extends StatelessWidget {
  const KijijiUnifiedPinNumpad({
    super.key,
    required this.language,
    required this.pinLength,
    required this.onDigitPressed,
    required this.onBackspacePressed,
    this.surface = KijijiNumpadSurface.onLightSheet,
    this.disabled = false,
    this.showBiometricKey = false,
    this.onBiometricPressed,
  });

  static const Color warmWhiteKeyColor = Color(0xFFFFFDF8);
  static const double keyMinHeight = 64.0;
  static const double keyMinWidth = 56.0;
  static const double keyBorderRadius = 18.0;

  final AppLanguage language;
  final int pinLength;
  final ValueChanged<int> onDigitPressed;
  final VoidCallback onBackspacePressed;
  final KijijiNumpadSurface surface;
  final bool disabled;
  final bool showBiometricKey;
  final VoidCallback? onBiometricPressed;

  Color get _keyFillColor => surface == KijijiNumpadSurface.onSunGold
      ? warmWhiteKeyColor
      : KijijiTokens.surfaceSunGold;

  Color get _disabledIconColor => surface == KijijiNumpadSurface.onSunGold
      ? const Color(0x661E1512)
      : KijijiTokens.inkMuted;

  Widget _buildKey({
    required Key key,
    required String semanticLabel,
    required VoidCallback? onTap,
    Widget? child,
  }) {
    return Expanded(
      child: Padding(
        padding: const EdgeInsets.all(5),
        child: Semantics(
          button: true,
          label: semanticLabel,
          child: Material(
            color: _keyFillColor,
            borderRadius: BorderRadius.circular(keyBorderRadius),
            clipBehavior: Clip.antiAlias,
            child: InkWell(
              key: key,
              onTap: onTap == null
                  ? null
                  : () {
                      HapticFeedback.selectionClick().ignore();
                      onTap();
                    },
              child: ConstrainedBox(
                constraints: const BoxConstraints(
                  minHeight: keyMinHeight,
                  minWidth: keyMinWidth,
                ),
                child: Center(
                  child: child ??
                      Text(
                        semanticLabel,
                        style: const TextStyle(
                          fontSize: 24,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.surfaceEspresso,
                          fontFeatures: KijijiTokens.tabularFigures,
                        ),
                      ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final bool canAppend = !disabled && pinLength < 12;
    final bool canBackspace = !disabled && pinLength > 0;
    final bool canBio =
        showBiometricKey && !disabled && onBiometricPressed != null;

    return Directionality(
      key: const Key('kijiji_unified_pin_numpad'),
      textDirection: TextDirection.ltr,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Row(
            children: <Widget>[
              _buildKey(
                key: const Key('pin_numpad_key_1'),
                semanticLabel: '1',
                onTap: canAppend ? () => onDigitPressed(1) : null,
              ),
              _buildKey(
                key: const Key('pin_numpad_key_2'),
                semanticLabel: '2',
                onTap: canAppend ? () => onDigitPressed(2) : null,
              ),
              _buildKey(
                key: const Key('pin_numpad_key_3'),
                semanticLabel: '3',
                onTap: canAppend ? () => onDigitPressed(3) : null,
              ),
            ],
          ),
          Row(
            children: <Widget>[
              _buildKey(
                key: const Key('pin_numpad_key_4'),
                semanticLabel: '4',
                onTap: canAppend ? () => onDigitPressed(4) : null,
              ),
              _buildKey(
                key: const Key('pin_numpad_key_5'),
                semanticLabel: '5',
                onTap: canAppend ? () => onDigitPressed(5) : null,
              ),
              _buildKey(
                key: const Key('pin_numpad_key_6'),
                semanticLabel: '6',
                onTap: canAppend ? () => onDigitPressed(6) : null,
              ),
            ],
          ),
          Row(
            children: <Widget>[
              _buildKey(
                key: const Key('pin_numpad_key_7'),
                semanticLabel: '7',
                onTap: canAppend ? () => onDigitPressed(7) : null,
              ),
              _buildKey(
                key: const Key('pin_numpad_key_8'),
                semanticLabel: '8',
                onTap: canAppend ? () => onDigitPressed(8) : null,
              ),
              _buildKey(
                key: const Key('pin_numpad_key_9'),
                semanticLabel: '9',
                onTap: canAppend ? () => onDigitPressed(9) : null,
              ),
            ],
          ),
          Row(
            children: <Widget>[
              if (showBiometricKey)
                _buildKey(
                  key: const Key('pin_numpad_biometric_btn'),
                  semanticLabel: AppStrings.t(
                    language,
                    'pin_numpad_use_biometrics',
                  ),
                  onTap: canBio ? onBiometricPressed : null,
                  child: const KijijiStiftIcon(
                    StiftIconId.fingerprint,
                    size: 26,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                )
              else
                const Expanded(child: SizedBox(height: keyMinHeight)),
              _buildKey(
                key: const Key('pin_numpad_key_0'),
                semanticLabel: '0',
                onTap: canAppend ? () => onDigitPressed(0) : null,
              ),
              _buildKey(
                key: const Key('pin_numpad_backspace_btn'),
                semanticLabel: AppStrings.t(language, 'pin_numpad_backspace'),
                onTap: canBackspace ? onBackspacePressed : null,
                child: KijijiStiftIcon(
                  StiftIconId.backspace,
                  size: 24,
                  color: canBackspace
                      ? KijijiTokens.surfaceEspresso
                      : _disabledIconColor,
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}
