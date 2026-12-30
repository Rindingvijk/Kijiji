/// Tier-3 Full-Screen Kijiji SunGold (`#F9C53D`) `"Received!"` Celebration Overlay
/// (`ADR-0006` §19.2 #5, `R-12`, `DC-SJ-03`).
///
/// Strict WCAG AAA invariants (`DC-SJ-03`):
/// - Canvas: `KijijiTokens.surfaceSunGold` (`#F9C53D`).
/// - ALL text & icons directly on SunGold strictly use `KijijiTokens.surfaceEspresso`
///   (`#1E1512`, `11.2:1` AAA) — NEVER `#FFFFFF` or raw `#0F9F8F` directly on SunGold!
/// - LTR + `tabular-nums` amount (`+<N> sats`); fiat estimate strictly suppressed when
///   `snapshot.fiatMajorForSats(amountSats) == null` (`SATS_ONLY` or `> 24h` stale).
/// - Single `>= 48dp` `surfaceEspresso` `Done` CTA above `effectiveBottomSafeInset`.
/// - `HapticFeedback.heavyImpact()`, `Semantics(liveRegion: true)`, reduced-motion safe!

import 'package:flutter/services.dart'
    show HapticFeedback, SystemUiOverlayStyle;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/screen_security_controller.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import 'rounded_sheet.dart' show effectiveBottomSafeInset;
import 'stift_icon.dart';
import 'wallet_counterparty_resolver.dart' show isGenericWalletCounterpartyLabel;

/// Shows the full-screen Kijiji SunGold `"Received!"` celebration dialog.
Future<void> showPaymentReceivedCelebration({
  required BuildContext context,
  required int amountSats,
  required HomeSnapshot snapshot,
  String? senderLabel,
  String? senderMemo,
  ScreenSecurityController? screenSecurity,
}) {
  HapticFeedback.heavyImpact().ignore();
  final ScreenSecurityController? resolvedSecurity =
      screenSecurity ?? ScreenSecurityScope.readOf(context);
  return showGeneralDialog<void>(
    context: context,
    barrierDismissible: true,
    barrierLabel: 'Payment received',
    barrierColor: KijijiTokens.surfaceSunGold,
    transitionDuration: MediaQuery.disableAnimationsOf(context)
        ? Duration.zero
        : const Duration(milliseconds: 220),
    pageBuilder: (
      BuildContext dialogContext,
      Animation<double> animation,
      Animation<double> secondaryAnimation,
    ) {
      return PaymentReceivedCelebrationOverlay(
        amountSats: amountSats,
        snapshot: snapshot,
        senderLabel: senderLabel,
        senderMemo: senderMemo,
        screenSecurity: resolvedSecurity,
        onDone: () => Navigator.of(dialogContext).pop(),
      );
    },
  );
}

class PaymentReceivedCelebrationOverlay extends StatefulWidget {
  const PaymentReceivedCelebrationOverlay({
    super.key,
    required this.amountSats,
    required this.snapshot,
    this.senderLabel,
    this.senderMemo,
    this.screenSecurity,
    required this.onDone,
  });

  final int amountSats;
  final HomeSnapshot snapshot;
  final String? senderLabel;
  final String? senderMemo;
  final ScreenSecurityController? screenSecurity;
  final VoidCallback onDone;

  @override
  State<PaymentReceivedCelebrationOverlay> createState() =>
      _PaymentReceivedCelebrationOverlayState();
}

class _PaymentReceivedCelebrationOverlayState
    extends State<PaymentReceivedCelebrationOverlay> {
  ScreenSecurityController? _securityController;

  ScreenSecurityController _resolveScreenSecurity() =>
      widget.screenSecurity ??
      ScreenSecurityScope.readOf(context) ??
      ScreenSecurityController.shared;

  @override
  void initState() {
    super.initState();
    // MED-SM-02 (`SEC-M23-02`): Protect received amount, sender, & memo with FLAG_SECURE.
    _securityController = _resolveScreenSecurity();
    _securityController!.acquireSensitiveLock().ignore();
  }

  @override
  void didUpdateWidget(covariant PaymentReceivedCelebrationOverlay oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!identical(oldWidget.screenSecurity, widget.screenSecurity)) {
      _securityController?.releaseSensitiveLock().ignore();
      _securityController = _resolveScreenSecurity();
      _securityController!.acquireSensitiveLock().ignore();
    }
  }

  @override
  void dispose() {
    _securityController?.releaseSensitiveLock().ignore();
    _securityController = null;
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final AppLanguage lang = resolveAppLanguage(context);
    final int? fiatMajor = widget.snapshot.fiatMajorForSats(widget.amountSats);
    final String satsLabel = '+${formatGroupedInt(widget.amountSats)} sats';
    final String? fiatLabel = fiatMajor != null
        ? '≈ ${formatGroupedInt(fiatMajor)} ${widget.snapshot.fiatCurrency}'
        : null;
    final double bottomSafe = effectiveBottomSafeInset(context);

    return AnnotatedRegion<SystemUiOverlayStyle>(
      key: const Key('payment_received_overlay_style_region'),
      value: SystemUiOverlayStyle.dark,
      child: Scaffold(
        key: const Key('payment_received_celebration_overlay'),
        backgroundColor: KijijiTokens.surfaceSunGold,
        body: SafeArea(
          bottom: false,
          child: Padding(
            padding: EdgeInsets.fromLTRB(24, 32, 24, 24 + bottomSafe),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Expanded(
                  child: Center(
                    child: SingleChildScrollView(
                      child: Semantics(
                        liveRegion: true,
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            Container(
                              width: 88,
                              height: 88,
                              decoration: BoxDecoration(
                                color:
                                    KijijiTokens.surfaceEspresso.withAlpha(22),
                                shape: BoxShape.circle,
                              ),
                              child: const Center(
                                child: KijijiStiftIcon(
                                  StiftIconId.checkCircle,
                                  size: 52,
                                  color: KijijiTokens.surfaceEspresso,
                                ),
                              ),
                            ),
                            const SizedBox(height: 20),
                            Text(
                              AppStrings.t(lang, 'payment_received_title'),
                              key: const Key('payment_received_title_text'),
                              textAlign: TextAlign.center,
                              style: const TextStyle(
                                fontSize: 32,
                                fontWeight: FontWeight.w800,
                                letterSpacing: -0.4,
                                color: KijijiTokens.surfaceEspresso,
                              ),
                            ),
                            const SizedBox(height: 12),
                            Directionality(
                              textDirection: TextDirection.ltr,
                              child: Text(
                                satsLabel,
                                key: const Key('payment_received_sats_text'),
                                textAlign: TextAlign.center,
                                style: const TextStyle(
                                  fontSize: 36,
                                  fontWeight: FontWeight.w800,
                                  color: KijijiTokens.surfaceEspresso,
                                  fontFeatures: KijijiTokens.tabularFigures,
                                ),
                              ),
                            ),
                            if (fiatLabel != null) ...<Widget>[
                              const SizedBox(height: 6),
                              Directionality(
                                textDirection: TextDirection.ltr,
                                child: Text(
                                  fiatLabel,
                                  key: const Key('payment_received_fiat_text'),
                                  textAlign: TextAlign.center,
                                  style: const TextStyle(
                                    fontSize: 16,
                                    fontWeight: FontWeight.w700,
                                    color: KijijiTokens.surfaceEspresso,
                                    fontFeatures: KijijiTokens.tabularFigures,
                                  ),
                                ),
                              ),
                            ],
                            if (!isGenericWalletCounterpartyLabel(
                              widget.senderLabel,
                            )) ...<Widget>[
                              const SizedBox(height: 10),
                              Text(
                                AppStrings.t(lang, 'payment_received_from')
                                    .replaceAll(
                                  '{sender}',
                                  widget.senderLabel!.trim(),
                                ),
                                key: const Key('payment_received_sender_text'),
                                textAlign: TextAlign.center,
                                maxLines: 2,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                  fontSize: 15,
                                  fontWeight: FontWeight.w700,
                                  color: KijijiTokens.surfaceEspresso,
                                ),
                              ),
                            ],
                            if (widget.senderMemo != null &&
                                widget.senderMemo!.trim().isNotEmpty) ...<Widget>[
                              const SizedBox(height: 6),
                              Text(
                                '“${widget.senderMemo!.trim()}”',
                                key: const Key('payment_received_memo_text'),
                                textAlign: TextAlign.center,
                                maxLines: 3,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                  fontSize: 13.5,
                                  fontStyle: FontStyle.italic,
                                  fontWeight: FontWeight.w600,
                                  color: KijijiTokens.surfaceEspresso,
                                ),
                              ),
                            ],
                          ],
                        ),
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 16),
                FilledButton(
                  key: const Key('payment_received_done_btn'),
                  style: FilledButton.styleFrom(
                    minimumSize: const Size.fromHeight(52),
                    backgroundColor: KijijiTokens.surfaceEspresso,
                    foregroundColor: Colors.white,
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(18),
                    ),
                  ),
                  onPressed: widget.onDone,
                  child: Text(
                    AppStrings.t(lang, 'payment_received_done'),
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
  }
}
