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

import 'package:flutter/services.dart' show SystemUiOverlayStyle;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/screen_security_controller.dart';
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

  @override
  Widget build(BuildContext context) {
    final double bottomSafe = effectiveBottomSafeInset(context);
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
                            Directionality(
                              textDirection: TextDirection.ltr,
                              child: TextField(
                                key: const Key('kijiji_unlock_pin_input'),
                                controller: _pinController,
                                obscureText: true,
                                keyboardType: TextInputType.number,
                                autocorrect: false,
                                enableSuggestions: false,
                                onSubmitted: (_) => _submitUnlock().ignore(),
                                decoration: InputDecoration(
                                  labelText: 'Spend PIN',
                                  filled: true,
                                  fillColor: KijijiTokens.surfaceEditorialTint,
                                  border: OutlineInputBorder(
                                    borderRadius: BorderRadius.circular(14),
                                    borderSide: BorderSide.none,
                                  ),
                                ),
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
                              onPressed: _unlocking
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
