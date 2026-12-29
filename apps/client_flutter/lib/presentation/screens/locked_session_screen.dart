/// Tier-3 In-App Locked Session Re-Unlock Screen (`ARCH-M2S2-001` §3, `CR-M21-N4(b)`).
///
/// Shown after the member taps Settings -> `Lock App` (`lockAndWipeWebSession()` ->
/// `await disposeAndDrain()`). Re-unlock invokes native storage bootstrap + Spend PIN
/// verification before restoring [SovereignCommunityApp].
///
/// Security & Layer Invariants:
/// - Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, or `lib/core/security/**` imports.
/// - Strictly Neutral (`NEG-19`): ZERO pilot strings; ZERO banned technical jargon.
/// - Enforces Android `FLAG_SECURE` continuously via Tier-2 `ScreenSecurityController`.
/// - Clears Spend PIN `TextEditingController` immediately on submit and on `dispose()`.

import 'package:flutter/services.dart' show HapticFeedback, SystemUiOverlayStyle;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/screen_security_controller.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';

/// Callback invoked when the user submits their Spend PIN to unlock the wiped session.
typedef SpendPinUnlockCallback = Future<WalletOperationResult> Function(
  String spendPin,
);

class KijijiLockedSessionScreen extends StatefulWidget {
  const KijijiLockedSessionScreen({
    super.key,
    required this.onUnlockWithPin,
    this.screenSecurity,
  });

  final SpendPinUnlockCallback onUnlockWithPin;
  final ScreenSecurityController? screenSecurity;

  @override
  State<KijijiLockedSessionScreen> createState() =>
      _KijijiLockedSessionScreenState();
}

class _KijijiLockedSessionScreenState extends State<KijijiLockedSessionScreen> {
  final TextEditingController _pinController = TextEditingController();
  ScreenSecurityController? _activeScreenSecurity;
  bool _unlocking = false;
  String? _errorMessage;

  @override
  void initState() {
    super.initState();
    _activeScreenSecurity =
        widget.screenSecurity ??
        ScreenSecurityScope.readOf(context) ??
        ScreenSecurityController.shared;
    _activeScreenSecurity!.acquireSensitiveLock().ignore();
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

  @override
  void dispose() {
    _activeScreenSecurity?.releaseSensitiveLock().ignore();
    _activeScreenSecurity = null;
    _pinController.clear();
    _pinController.dispose();
    super.dispose();
  }

  Future<void> _submitUnlock() async {
    if (_unlocking) return;
    final String enteredPin = _pinController.text.trim();
    _pinController.clear();

    if (!isValidSpendPinFormat(enteredPin)) {
      setState(() {
        _errorMessage = 'Enter your 4 to 12 digit Spend PIN to unlock.';
      });
      return;
    }

    setState(() {
      _unlocking = true;
      _errorMessage = null;
    });

    try {
      final WalletOperationResult res =
          await widget.onUnlockWithPin(enteredPin);
      if (!mounted) return;
      if (!res.success) {
        setState(() {
          _unlocking = false;
          _errorMessage = res.message.isNotEmpty
              ? res.message
              : 'Unable to unlock. Check your Spend PIN and try again.';
        });
      }
    } on Object {
      if (!mounted) return;
      setState(() {
        _unlocking = false;
        _errorMessage =
            'Secure device storage could not be unlocked. Please try again.';
      });
    }
  }

  void _appendDigit(int digit) {
    if (_unlocking || _pinController.text.length >= 12) return;
    HapticFeedback.selectionClick().ignore();
    setState(() {
      _pinController.text = '${_pinController.text}$digit';
      _errorMessage = null;
    });
  }

  void _backspaceDigit() {
    if (_unlocking || _pinController.text.isEmpty) return;
    HapticFeedback.selectionClick().ignore();
    setState(() {
      _pinController.text =
          _pinController.text.substring(0, _pinController.text.length - 1);
      _errorMessage = null;
    });
  }

  Widget _buildPinKey({
    required Key key,
    required String label,
    required VoidCallback? onTap,
    Widget? child,
  }) {
    return Expanded(
      child: Padding(
        padding: const EdgeInsets.all(3),
        child: Semantics(
          button: true,
          label: label,
          child: Material(
            color: KijijiTokens.surfacePaper,
            borderRadius: BorderRadius.circular(14),
            clipBehavior: Clip.antiAlias,
            child: InkWell(
              key: key,
              onTap: onTap,
              child: ConstrainedBox(
                constraints: const BoxConstraints(minHeight: 48, minWidth: 48),
                child: Center(
                  child: child ??
                      Text(
                        label,
                        style: const TextStyle(
                          fontSize: 20,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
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
    final AppLanguage lang = resolveAppLanguage(context);
    final double bottomSafe = effectiveBottomSafeInset(context);
    final int pinLen = _pinController.text.length;
    final int dotCount = pinLen <= 6 ? 6 : pinLen;
    return AnnotatedRegion<SystemUiOverlayStyle>(
      value: KijijiTokens.darkHeaderOverlayStyle,
      child: Scaffold(
      key: const Key('kijiji_locked_session_screen'),
      backgroundColor: KijijiTokens.surfaceEspresso,
      resizeToAvoidBottomInset: true,
      body: Column(
        children: <Widget>[
          const SafeArea(
            bottom: false,
            child: Padding(
              padding: EdgeInsets.fromLTRB(20, 14, 20, 16),
              child: Align(
                alignment: AlignmentDirectional.centerStart,
                child: Text(
                  'Kijiji',
                  style: TextStyle(
                    fontSize: 22,
                    fontWeight: FontWeight.w800,
                    color: Color(0xFFFFFFFF),
                  ),
                ),
              ),
            ),
          ),
          Expanded(
            child: ClipRRect(
              borderRadius: const BorderRadius.vertical(
                top: Radius.circular(KijijiTokens.sheetTopRadius),
              ),
              child: ColoredBox(
                color: KijijiTokens.surfacePaper,
                child: SingleChildScrollView(
                  padding: EdgeInsets.fromLTRB(20, 24, 20, 32 + bottomSafe),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      Container(
                        key: const Key('kijiji_locked_flag_secure_badge'),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 8,
                        ),
                        decoration: BoxDecoration(
                          color: KijijiTokens.statusPositiveTint,
                          borderRadius: BorderRadius.circular(14),
                        ),
                        child: const Row(
                          children: <Widget>[
                            KijijiStiftIcon(
                              StiftIconId.shield,
                              size: 18,
                              color: KijijiTokens.statusPositive,
                            ),
                            SizedBox(width: 8),
                            Expanded(
                              child: Text(
                                'Screenshots paused for your privacy',
                                style: TextStyle(
                                  fontSize: 12.5,
                                  fontWeight: FontWeight.w700,
                                  color: KijijiTokens.inkPrimary,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                      const SizedBox(height: 20),
                      Center(
                        child: Container(
                          width: 60,
                          height: 60,
                          decoration: BoxDecoration(
                            color: KijijiTokens.surfaceSunGold,
                            borderRadius: BorderRadius.circular(20),
                          ),
                          child: const KijijiStiftIcon(
                            StiftIconId.padlock,
                            size: 28,
                            color: KijijiTokens.inkPrimary,
                          ),
                        ),
                      ),
                      const SizedBox(height: 16),
                      const Text(
                        'Kijiji is Locked',
                        textAlign: TextAlign.center,
                        style: TextStyle(
                          fontSize: 22,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                      const SizedBox(height: 8),
                      const Text(
                        'Your temporary session was cleared. Enter your Spend PIN to reopen your account and wallet.',
                        textAlign: TextAlign.center,
                        style: TextStyle(
                          fontSize: 14,
                          height: 1.45,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                      const SizedBox(height: 20),
                      Container(
                        padding: const EdgeInsets.all(16),
                        decoration: BoxDecoration(
                          color: KijijiTokens.surfaceCardWhite,
                          borderRadius:
                              BorderRadius.circular(KijijiTokens.cardRadius),
                          boxShadow: KijijiTokens.cardShadow,
                        ),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          children: <Widget>[
                            // Unconditional LTR PIN dots (6 expanding up to 12, `DC-SJ-01`)
                            Directionality(
                              textDirection: TextDirection.ltr,
                              child: Padding(
                                padding: const EdgeInsets.only(bottom: 10),
                                child: Wrap(
                                  key: const Key('kijiji_unlock_pin_dots_row'),
                                  alignment: WrapAlignment.center,
                                  spacing: 8,
                                  runSpacing: 6,
                                  children:
                                      List<Widget>.generate(dotCount, (int i) {
                                    return Container(
                                      width: 13,
                                      height: 13,
                                      decoration: BoxDecoration(
                                        shape: BoxShape.circle,
                                        color: i < pinLen
                                            ? KijijiTokens.surfaceEspresso
                                            : KijijiTokens.surfaceCappuccino,
                                      ),
                                    );
                                  }),
                                ),
                              ),
                            ),
                            Directionality(
                              textDirection: TextDirection.ltr,
                              child: TextField(
                                key: const Key('kijiji_unlock_pin_input'),
                                controller: _pinController,
                                readOnly: true,
                                showCursor: false,
                                obscureText: true,
                                keyboardType: TextInputType.none,
                                autocorrect: false,
                                enableSuggestions: false,
                                maxLength: 12,
                                onChanged: (_) => setState(() {}),
                                onSubmitted: (_) => _submitUnlock().ignore(),
                                decoration: InputDecoration(
                                  counterText: '',
                                  hintText: AppStrings.t(lang, 'pin_numpad_hint'),
                                  filled: true,
                                  fillColor: KijijiTokens.surfaceEditorialTint,
                                  border: OutlineInputBorder(
                                    borderRadius: BorderRadius.circular(14),
                                    borderSide: BorderSide.none,
                                  ),
                                ),
                              ),
                            ),
                            const SizedBox(height: 10),
                            // Full-width unconditional LTR `0–9` numpad (`DC-SJ-01`)
                            Directionality(
                              textDirection: TextDirection.ltr,
                              child: Column(
                                mainAxisSize: MainAxisSize.min,
                                children: <Widget>[
                                  Row(
                                    children: <Widget>[
                                      _buildPinKey(
                                        key: const Key('pin_numpad_key_1'),
                                        label: '1',
                                        onTap: _unlocking
                                            ? null
                                            : () => _appendDigit(1),
                                      ),
                                      _buildPinKey(
                                        key: const Key('pin_numpad_key_2'),
                                        label: '2',
                                        onTap: _unlocking
                                            ? null
                                            : () => _appendDigit(2),
                                      ),
                                      _buildPinKey(
                                        key: const Key('pin_numpad_key_3'),
                                        label: '3',
                                        onTap: _unlocking
                                            ? null
                                            : () => _appendDigit(3),
                                      ),
                                    ],
                                  ),
                                  Row(
                                    children: <Widget>[
                                      _buildPinKey(
                                        key: const Key('pin_numpad_key_4'),
                                        label: '4',
                                        onTap: _unlocking
                                            ? null
                                            : () => _appendDigit(4),
                                      ),
                                      _buildPinKey(
                                        key: const Key('pin_numpad_key_5'),
                                        label: '5',
                                        onTap: _unlocking
                                            ? null
                                            : () => _appendDigit(5),
                                      ),
                                      _buildPinKey(
                                        key: const Key('pin_numpad_key_6'),
                                        label: '6',
                                        onTap: _unlocking
                                            ? null
                                            : () => _appendDigit(6),
                                      ),
                                    ],
                                  ),
                                  Row(
                                    children: <Widget>[
                                      _buildPinKey(
                                        key: const Key('pin_numpad_key_7'),
                                        label: '7',
                                        onTap: _unlocking
                                            ? null
                                            : () => _appendDigit(7),
                                      ),
                                      _buildPinKey(
                                        key: const Key('pin_numpad_key_8'),
                                        label: '8',
                                        onTap: _unlocking
                                            ? null
                                            : () => _appendDigit(8),
                                      ),
                                      _buildPinKey(
                                        key: const Key('pin_numpad_key_9'),
                                        label: '9',
                                        onTap: _unlocking
                                            ? null
                                            : () => _appendDigit(9),
                                      ),
                                    ],
                                  ),
                                  Row(
                                    children: <Widget>[
                                      const Expanded(child: SizedBox(height: 48)),
                                      _buildPinKey(
                                        key: const Key('pin_numpad_key_0'),
                                        label: '0',
                                        onTap: _unlocking
                                            ? null
                                            : () => _appendDigit(0),
                                      ),
                                      _buildPinKey(
                                        key: const Key(
                                          'pin_numpad_backspace_btn',
                                        ),
                                        label: AppStrings.t(
                                          lang,
                                          'pin_numpad_backspace',
                                        ),
                                        onTap: _unlocking || pinLen == 0
                                            ? null
                                            : _backspaceDigit,
                                        child: KijijiStiftIcon(
                                          StiftIconId.backspace,
                                          size: 20,
                                          color: pinLen == 0
                                              ? KijijiTokens.inkMuted
                                              : KijijiTokens.inkPrimary,
                                        ),
                                      ),
                                    ],
                                  ),
                                ],
                              ),
                            ),
                            if (_errorMessage != null) ...<Widget>[
                              const SizedBox(height: 12),
                              Container(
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
                            ],
                            const SizedBox(height: 16),
                            FilledButton(
                              key: const Key('kijiji_unlock_submit_btn'),
                              style: FilledButton.styleFrom(
                                backgroundColor: KijijiTokens.accentBitcoin,
                                foregroundColor: KijijiTokens.inkPrimary,
                                minimumSize: const Size(double.infinity, 52),
                                shape: RoundedRectangleBorder(
                                  borderRadius: BorderRadius.circular(999),
                                ),
                              ),
                              onPressed: (_unlocking || pinLen < 4)
                                  ? null
                                  : () => _submitUnlock().ignore(),
                              child: Text(
                                _unlocking ? 'Unlocking...' : 'Unlock Kijiji',
                                style: const TextStyle(
                                  fontSize: 15,
                                  fontWeight: FontWeight.w800,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        ],
      ),
    ),
    );
  }
}
