/// Tier-3 PIN-Gated `FLAG_SECURE` 12-Word Recovery Mnemonic Reveal Sheet
/// (`ADR-0006` §19.2 #3, `A-P0-4`, `SEC-SJ-05`, `DC-SJ-07`).
///
/// Security & UX invariants:
/// - Acquires `FLAG_SECURE` via [ScreenSecurityController] immediately on mount.
/// - Requires fresh Spend PIN verification via [SpendPinNumpadSheet] -> `revealRecoveryMnemonic`
///   (NEVER reuses an active 300s PIN session!).
/// - Displays 2-column numbered `1..12` words inside unconditional LTR with `tabular-nums`.
/// - STRICTLY ZERO Copy or Share buttons!
/// - `60 s` countdown pill announcing `Semantics(liveRegion: true)` strictly at `<= 15 s`.
/// - Auto-wipes words and closes instantaneously on `60 s` expiry, `AppLifecycleState.paused`/
///   `inactive`/`hidden`, or `dispose()`.

import 'dart:async';
import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/screen_security_controller.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import 'pin_numpad_sheet.dart';
import 'rounded_sheet.dart' show RoundedSheetFrame, effectiveBottomSafeInset;
import 'stift_icon.dart';

Future<void> showRecoveryMnemonicRevealSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  ProfileSlot slot = ProfileSlot.personal,
  ScreenSecurityController? screenSecurity,
}) async {
  final ScreenSecurityController sec = screenSecurity ??
      ScreenSecurityScope.readOf(context) ??
      ScreenSecurityController.shared;

  // Step 1: Unconditional fresh Spend PIN verification (`SEC-SJ-05`)
  RecoveryMnemonicRevealResult? revealed;
  final SpendPinNumpadResult? pinOutcome = await showSpendPinNumpadSheet(
    context: context,
    facade: facade,
    slot: slot,
    allowBiometrics: false, // Fresh manual Spend PIN required (`SEC-SJ-05`)
    screenSecurity: sec,
    onSubmitPinBytes: (Uint8List pinBytes) async {
      final RecoveryMnemonicRevealResult res = await facade
          .revealRecoveryMnemonic(slot: slot, spendPinBytes: pinBytes);
      if (res.success && res.words.length == 12) {
        revealed = res;
        return const WalletOperationResult(
          success: true,
          message: 'Verified.',
        );
      }
      return WalletOperationResult(
        success: false,
        errorCode: res.errorCode ?? 'PIN_LOCKED_COOLDOWN',
        message: res.message,
      );
    },
  );

  if (pinOutcome == null || !pinOutcome.unlocked || revealed == null) {
    revealed?.wipeWords();
    return;
  }
  if (!context.mounted) {
    revealed?.wipeWords();
    return;
  }

  try {
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      backgroundColor: Colors.transparent,
      builder: (BuildContext sheetContext) {
        return RecoveryMnemonicRevealSheet(
          revealResult: revealed!,
          screenSecurity: sec,
        );
      },
    );
  } finally {
    revealed?.wipeWords();
  }
}

class RecoveryMnemonicRevealSheet extends StatefulWidget {
  const RecoveryMnemonicRevealSheet({
    super.key,
    required this.revealResult,
    this.screenSecurity,
    this.initialCountdownSeconds = 60,
  });

  final RecoveryMnemonicRevealResult revealResult;
  final ScreenSecurityController? screenSecurity;
  final int initialCountdownSeconds;

  @override
  State<RecoveryMnemonicRevealSheet> createState() =>
      _RecoveryMnemonicRevealSheetState();
}

class _RecoveryMnemonicRevealSheetState
    extends State<RecoveryMnemonicRevealSheet> with WidgetsBindingObserver {
  ScreenSecurityController? _security;
  late List<String> _words;
  late int _secondsRemaining;
  Timer? _countdownTimer;
  bool _dismissed = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _words = List<String>.of(widget.revealResult.words);
    _secondsRemaining = widget.initialCountdownSeconds.clamp(5, 60);
    _countdownTimer = Timer.periodic(const Duration(seconds: 1), (_) {
      if (!mounted) return;
      if (_secondsRemaining <= 1) {
        _wipeAndClose();
      } else {
        setState(() {
          _secondsRemaining--;
        });
      }
    });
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

  void _wipeLocalWords() {
    for (int i = 0; i < _words.length; i++) {
      _words[i] = '';
    }
    _words.clear();
    widget.revealResult.wipeWords();
  }

  void _wipeAndClose() {
    if (_dismissed) return;
    _dismissed = true;
    _countdownTimer?.cancel();
    _countdownTimer = null;
    _wipeLocalWords();
    if (mounted) {
      setState(() {});
      final NavigatorState nav = Navigator.of(context);
      if (nav.canPop()) {
        nav.pop();
      }
    }
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.paused ||
        state == AppLifecycleState.inactive ||
        state == AppLifecycleState.hidden) {
      _wipeAndClose();
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _countdownTimer?.cancel();
    _countdownTimer = null;
    _wipeLocalWords();
    _security?.releaseSensitiveLock().ignore();
    _security = null;
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final AppLanguage lang = resolveAppLanguage(context);
    final double bottomSafe = effectiveBottomSafeInset(context);
    final bool urgentCountdown = _secondsRemaining <= 15;
    final String countdownLabel = AppStrings.t(lang, 'reveal_words_countdown')
        .replaceAll('{s}', '$_secondsRemaining');

    return RoundedSheetFrame(
      key: const Key('recovery_mnemonic_reveal_sheet'),
      title: AppStrings.t(lang, 'reveal_words_title'),
      closeButtonKey: const Key('reveal_words_close_btn'),
      onClose: _wipeAndClose,
      scrollable: false,
      bodyPadding: EdgeInsets.zero,
      child: SingleChildScrollView(
        padding: EdgeInsets.fromLTRB(20, 8, 20, 20 + bottomSafe),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            // Countdown pill (`liveRegion` announced at initial 60 s & urgent 15 s, `DC-SJ-07`)
            Center(
              child: Semantics(
                liveRegion: _secondsRemaining == 60 || _secondsRemaining == 15,
                child: Container(
                  key: const Key('reveal_words_countdown_pill'),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 14,
                    vertical: 7,
                  ),
                  decoration: BoxDecoration(
                    color: urgentCountdown
                        ? KijijiTokens.statusDangerTint
                        : KijijiTokens.statusCautionTint,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      KijijiStiftIcon(
                        StiftIconId.clock,
                        size: 16,
                        color: urgentCountdown
                            ? KijijiTokens.statusDanger
                            : KijijiTokens.statusCaution,
                      ),
                      const SizedBox(width: 6),
                      Directionality(
                        textDirection: TextDirection.ltr,
                        child: Text(
                          countdownLabel,
                          style: TextStyle(
                            fontSize: 13,
                            fontWeight: FontWeight.w800,
                            fontFeatures: KijijiTokens.tabularFigures,
                            color: urgentCountdown
                                ? KijijiTokens.statusDanger
                                : KijijiTokens.statusCaution,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
            const SizedBox(height: 12),
            Text(
              AppStrings.t(lang, 'reveal_words_subtitle'),
              textAlign: TextAlign.center,
              style: const TextStyle(
                fontSize: 13,
                height: 1.4,
                color: KijijiTokens.inkSecondary,
              ),
            ),
            const SizedBox(height: 16),
            // 2-column numbered 1..12 grid strictly LTR + tabular-nums; ZERO Copy/Share buttons!
            Directionality(
              textDirection: TextDirection.ltr,
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Expanded(
                    child: Column(
                      children: List<Widget>.generate(
                        _words.length >= 6 ? 6 : _words.length,
                        (int i) => _WordRowTile(index: i + 1, word: _words[i]),
                      ),
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Column(
                      children: List<Widget>.generate(
                        _words.length > 6 ? _words.length - 6 : 0,
                        (int i) =>
                            _WordRowTile(index: i + 7, word: _words[i + 6]),
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 18),
            FilledButton(
              key: const Key('reveal_words_done_btn'),
              style: FilledButton.styleFrom(
                minimumSize: const Size.fromHeight(48),
                backgroundColor: KijijiTokens.surfaceEspresso,
                foregroundColor: Colors.white,
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(16),
                ),
              ),
              onPressed: _wipeAndClose,
              child: Text(
                AppStrings.t(lang, 'payment_received_done'),
                style: const TextStyle(
                  fontSize: 15,
                  fontWeight: FontWeight.w800,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _WordRowTile extends StatelessWidget {
  const _WordRowTile({required this.index, required this.word});

  final int index;
  final String word;

  @override
  Widget build(BuildContext context) {
    return Container(
      key: Key('reveal_word_item_$index'),
      margin: const EdgeInsets.only(bottom: 8),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: KijijiTokens.surfaceCardWhite,
        borderRadius: BorderRadius.circular(14),
        boxShadow: KijijiTokens.cardShadow,
      ),
      child: Row(
        children: <Widget>[
          SizedBox(
            width: 24,
            child: Text(
              '$index.',
              style: const TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w700,
                color: KijijiTokens.inkMuted,
                fontFeatures: KijijiTokens.tabularFigures,
              ),
            ),
          ),
          Expanded(
            child: Text(
              word,
              style: const TextStyle(
                fontSize: 14.5,
                fontWeight: FontWeight.w800,
                color: KijijiTokens.inkPrimary,
              ),
            ),
          ),
        ],
      ),
    );
  }
}
