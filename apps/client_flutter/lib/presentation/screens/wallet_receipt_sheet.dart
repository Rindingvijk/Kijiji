/// Paper-Style Digital Receipt Sheet (`ARCH-M2S3-001` §4.3, `ADR-0006` §4.5 #2).
///
/// Features:
/// - Warm paper surface (`#FBF9F5`) with custom serrated zig-zag top & bottom edge.
/// - Strictly non-secret receipt fields (Wallet label, Community name, status,
///   tabular sats + fiat, counterparty, timestamp, short copyable payment ref).
/// - `Print Receipt` button (`Key('wallet_receipt_print_btn')`) wired to the isolated
///   zero-GPS Tier-2 [ReceiptPrinterService] showing calm inline status on print
///   success or unpaired/Web fallback (NEVER fails or rolls back settled payments!).
///
/// Strictly Tier 3 (`DAG-03`): ZERO imports of `dart:ffi`, `dart:io`, or `lib/core/security/`.
/// Strictly Stift icons only (`test/stift_icon_set_test.dart`).

import 'package:flutter/services.dart' show Clipboard, ClipboardData;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/receipt_printer/receipt_printer_service.dart';
import '../../application/screen_security_controller.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';

/// Helper constructing a strictly non-secret [ReceiptDocumentModel] from a
/// [WalletActivityItem] and active [HomeSnapshot].
ReceiptDocumentModel buildReceiptDocumentFromActivity({
  required WalletActivityItem activity,
  required HomeSnapshot snapshot,
  String? publicMerchantQrText,
}) {
  final bool isShop = activity.walletSlot == ProfileSlot.shop;
  final String walletLabel = isShop
      ? 'Shop · ${snapshot.shopName}'
      : 'Personal Wallet';
  final int? fiatMajor = snapshot.fiatMajorForSats(activity.amountSats);
  final String? fiatLabel =
      (fiatMajor != null && !snapshot.fiatDisplaySuppressedByUser)
          ? formatGroupedInt(fiatMajor)
          : null;
  final String statusNormalized = activity.status.trim().toUpperCase();
  final String statusLabel;
  switch (statusNormalized) {
    case 'SETTLED':
    case 'CONFIRMED':
      statusLabel = 'Settled';
      break;
    case 'DEFINITELY_FAILED':
    case 'FAILED':
      statusLabel = 'Failed';
      break;
    default:
      statusLabel = 'Pending Verification';
      break;
  }

  return ReceiptDocumentModel(
    shopOrWalletLabel: walletLabel,
    communityName: snapshot.communityName,
    receiptRefShort: activity.safeReceiptRefShort,
    settledAtUtcBucket: activity.timestampLabel,
    amountSats: activity.amountSats,
    isIncoming: activity.isIncoming,
    statusLabel: statusLabel,
    counterpartyLabel: activity.counterparty.trim().isNotEmpty
        ? activity.counterparty.trim()
        : activity.title,
    fiatCurrency: fiatLabel != null ? snapshot.fiatCurrency : null,
    fiatMajorLabel: fiatLabel,
    paymentMethodLabel: activity.paymentMethodLabel,
    publicMerchantQrText: publicMerchantQrText,
  );
}

/// Opens the paper-style [WalletReceiptSheet] inside a `MODAL-CLIP-01` clipped rounded sheet.
Future<void> showWalletReceiptSheet({
  required BuildContext context,
  required ReceiptDocumentModel receipt,
  required AppRuntimeFacade facade,
  ReceiptPrinterService? printerService,
  ScreenSecurityController? screenSecurity,
  UserProfileModel? matchedProfile,
  String? counterpartyDisplayName,
  String? counterpartyAddress,
  String? memo,
  VoidCallback? onViewProfile,
}) {
  return showRoundedCommunitySheet<void>(
    context: context,
    builder: (BuildContext sheetContext) {
      return WalletReceiptSheet(
        receipt: receipt,
        facade: facade,
        printerService: printerService,
        screenSecurity: screenSecurity,
        matchedProfile: matchedProfile,
        counterpartyDisplayName: counterpartyDisplayName,
        counterpartyAddress: counterpartyAddress,
        memo: memo,
        onViewProfile: onViewProfile == null
            ? null
            : () {
                final NavigatorState nav = Navigator.of(sheetContext);
                if (nav.canPop()) {
                  nav.pop();
                }
                onViewProfile();
              },
      );
    },
  );
}

/// Standalone modal sheet hosting [WalletReceiptCard] + `Done` button.
///
/// Acquires a sensitive `FLAG_SECURE` lock (`SEC-M23-02`) on mount and releases
/// it cleanly on dispose so payment amounts and counterparties cannot be captured
/// by screenshots or OS app-switcher thumbnails.
class WalletReceiptSheet extends StatefulWidget {
  const WalletReceiptSheet({
    super.key,
    required this.receipt,
    required this.facade,
    this.printerService,
    this.screenSecurity,
    this.matchedProfile,
    this.counterpartyDisplayName,
    this.counterpartyAddress,
    this.memo,
    this.onViewProfile,
  });

  final ReceiptDocumentModel receipt;
  final AppRuntimeFacade facade;
  final ReceiptPrinterService? printerService;
  final ScreenSecurityController? screenSecurity;
  final UserProfileModel? matchedProfile;
  final String? counterpartyDisplayName;
  final String? counterpartyAddress;
  final String? memo;
  final VoidCallback? onViewProfile;

  @override
  State<WalletReceiptSheet> createState() => _WalletReceiptSheetState();
}

class _WalletReceiptSheetState extends State<WalletReceiptSheet> {
  ScreenSecurityController? _securityController;

  ScreenSecurityController _resolveScreenSecurity() =>
      widget.screenSecurity ??
      ScreenSecurityScope.readOf(context) ??
      ScreenSecurityController.shared;

  @override
  void initState() {
    super.initState();
    _securityController = _resolveScreenSecurity();
    _securityController!.acquireSensitiveLock().ignore();
  }

  @override
  void didUpdateWidget(covariant WalletReceiptSheet oldWidget) {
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
    return RoundedSheetFrame(
      key: const Key('wallet_receipt_sheet'),
      headerContent: Align(
        alignment: AlignmentDirectional.centerStart,
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 7),
          decoration: BoxDecoration(
            color: KijijiTokens.surfacePaper,
            borderRadius: BorderRadius.circular(999),
          ),
          child: const Row(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              KijijiStiftIcon(
                StiftIconId.receipt,
                size: 16,
                color: KijijiTokens.surfaceEspresso,
              ),
              SizedBox(width: 6),
              Text(
                'Payment Receipt',
                style: TextStyle(
                  fontSize: 13.5,
                  fontWeight: FontWeight.w800,
                  color: KijijiTokens.inkPrimary,
                ),
              ),
            ],
          ),
        ),
      ),
      closeButtonKey: const Key('wallet_receipt_close_btn'),
      onClose: () => Navigator.of(context).pop(),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          WalletReceiptCard(
            receipt: widget.receipt,
            facade: widget.facade,
            printerService: widget.printerService,
            matchedProfile: widget.matchedProfile,
            counterpartyDisplayName: widget.counterpartyDisplayName,
            counterpartyAddress: widget.counterpartyAddress,
            memo: widget.memo,
            onViewProfile: widget.onViewProfile,
          ),
          const SizedBox(height: 16),
          FilledButton(
            key: const Key('wallet_receipt_done_btn'),
            onPressed: () => Navigator.of(context).pop(),
            style: FilledButton.styleFrom(
              minimumSize: const Size(double.infinity, 48),
            ),
            child: const Text('Done'),
          ),
        ],
      ),
    );
  }
}

/// Reusable serrated warm-paper (`#FBF9F5`) receipt card embeddable both in
/// [WalletReceiptSheet] and directly inside completed payment views.
class WalletReceiptCard extends StatefulWidget {
  const WalletReceiptCard({
    super.key,
    required this.receipt,
    required this.facade,
    this.printerService,
    this.showSignPrefix = true,
    this.matchedProfile,
    this.counterpartyDisplayName,
    this.counterpartyAddress,
    this.memo,
    this.onViewProfile,
  });

  final ReceiptDocumentModel receipt;
  final AppRuntimeFacade facade;
  final ReceiptPrinterService? printerService;
  final bool showSignPrefix;
  final UserProfileModel? matchedProfile;
  final String? counterpartyDisplayName;
  final String? counterpartyAddress;
  final String? memo;
  final VoidCallback? onViewProfile;

  @override
  State<WalletReceiptCard> createState() => _WalletReceiptCardState();
}

class _WalletReceiptCardState extends State<WalletReceiptCard> {
  static const Color _warmReceiptPaper = Color(0xFFFBF9F5);

  bool _copiedRef = false;
  bool _copiedAddress = false;
  bool _printing = false;
  ReceiptPrintOutcome? _printOutcome;

  Future<void> _handlePrint() async {
    if (_printing) return;
    setState(() => _printing = true);
    final ReceiptPrinterService service =
        widget.printerService ?? ReceiptPrinterService(facade: widget.facade);
    final ReceiptPrintOutcome outcome =
        await service.printReceipt(widget.receipt);
    if (!mounted) return;
    setState(() {
      _printing = false;
      _printOutcome = outcome;
    });
  }

  @override
  Widget build(BuildContext context) {
    final ReceiptDocumentModel doc = widget.receipt;
    final String statusUpper = doc.statusLabel.trim().toUpperCase();
    final bool isFailed = statusUpper.contains('FAIL');
    final bool isPending = statusUpper.contains('PENDING');
    final Color statusFg = isFailed
        ? KijijiTokens.statusDanger
        : (isPending
            ? KijijiTokens.statusCaution
            : KijijiTokens.statusPositive);
    final Color statusBg = isFailed
        ? KijijiTokens.statusDangerTint
        : (isPending
            ? KijijiTokens.statusCautionTint
            : KijijiTokens.statusPositiveTint);
    final StiftIconId statusIcon = isFailed
        ? StiftIconId.alertCircle
        : (isPending ? StiftIconId.clock : StiftIconId.checkCircle);

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        PhysicalShape(
          clipper: const _SerratedReceiptClipper(),
          color: _warmReceiptPaper,
          elevation: 2,
          shadowColor: const Color(0x1F1E1512),
          child: Padding(
            key: const Key('wallet_receipt_paper_card'),
            padding: const EdgeInsets.fromLTRB(18, 24, 18, 24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                // Header: Wallet label + Community name
                Text(
                  doc.shopOrWalletLabel,
                  key: const Key('wallet_receipt_wallet_label'),
                  textAlign: TextAlign.center,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 15,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  doc.communityName,
                  textAlign: TextAlign.center,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
                const SizedBox(height: 10),

                // Status badge
                Center(
                  child: Container(
                    key: const Key('wallet_receipt_status_badge'),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 10,
                      vertical: 4,
                    ),
                    decoration: BoxDecoration(
                      color: statusBg,
                      borderRadius: BorderRadius.circular(999),
                    ),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        KijijiStiftIcon(statusIcon, size: 13, color: statusFg),
                        const SizedBox(width: 5),
                        Text(
                          doc.statusLabel,
                          style: TextStyle(
                            fontSize: 11.5,
                            fontWeight: FontWeight.w800,
                            color: statusFg,
                          ),
                        ),
                      ],
                    ),
                  ),
                ),

                const SizedBox(height: 14),

                // Tabular Sats + Optional Fiat equivalent
                Directionality(
                  textDirection: TextDirection.ltr,
                  child: Text(
                    '${widget.showSignPrefix ? (doc.isIncoming ? '+' : '-') : ''}${formatGroupedInt(doc.amountSats)} sats',
                    key: const Key('wallet_receipt_amount_sats'),
                    textAlign: TextAlign.center,
                    style: TextStyle(
                      fontSize: 24,
                      fontWeight: FontWeight.w800,
                      color: isFailed
                          ? KijijiTokens.statusDanger
                          : KijijiTokens.inkPrimary,
                      decoration: isFailed ? TextDecoration.lineThrough : null,
                      fontFeatures: KijijiTokens.tabularFigures,
                    ),
                  ),
                ),
                if (doc.fiatMajorLabel != null &&
                    doc.fiatMajorLabel!.isNotEmpty &&
                    doc.fiatCurrency != null) ...<Widget>[
                  const SizedBox(height: 3),
                  Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      '${doc.fiatMajorLabel} ${doc.fiatCurrency}',
                      key: const Key('wallet_receipt_amount_fiat'),
                      textAlign: TextAlign.center,
                      style: const TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w700,
                        color: KijijiTokens.inkSecondary,
                        fontFeatures: KijijiTokens.tabularFigures,
                      ),
                    ),
                  ),
                ],

                const Padding(
                  padding: EdgeInsets.symmetric(vertical: 14),
                  child: Divider(
                    height: 1,
                    thickness: 1,
                    color: KijijiTokens.hairlineWarm,
                  ),
                ),

                Builder(
                  builder: (BuildContext ctx) {
                    final AppLanguage lang = resolveAppLanguage(ctx);
                    final String displayCounterparty =
                        (widget.counterpartyDisplayName ?? '').trim().isNotEmpty
                            ? widget.counterpartyDisplayName!.trim()
                            : (widget.matchedProfile != null &&
                                    widget.matchedProfile!.displayName
                                        .trim()
                                        .isNotEmpty
                                ? widget.matchedProfile!.displayName.trim()
                                : doc.counterpartyLabel);
                    final String? cleanAddr =
                        (widget.counterpartyAddress ?? '').trim().isNotEmpty
                            ? widget.counterpartyAddress!.trim()
                            : null;
                    final String? cleanMemo =
                        (widget.memo ?? '').trim().isNotEmpty
                            ? widget.memo!.trim()
                            : null;

                    return Column(
                      mainAxisSize: MainAxisSize.min,
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: <Widget>[
                        if (displayCounterparty.isNotEmpty)
                          _buildDetailRow(
                            label: doc.isIncoming ? 'From' : 'To',
                            value: displayCounterparty,
                          ),
                        if (widget.matchedProfile != null &&
                            widget.onViewProfile != null) ...<Widget>[
                          const SizedBox(height: 6),
                          Align(
                            alignment: AlignmentDirectional.centerEnd,
                            child: FilledButton.tonalIcon(
                              key: const Key('wallet_receipt_view_profile_btn'),
                              onPressed: widget.onViewProfile,
                              style: FilledButton.styleFrom(
                                backgroundColor: KijijiTokens.surfacePaper,
                                foregroundColor: KijijiTokens.surfaceEspresso,
                                minimumSize: const Size(44, 44),
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 14,
                                  vertical: 8,
                                ),
                                shape: RoundedRectangleBorder(
                                  borderRadius: BorderRadius.circular(999),
                                ),
                              ),
                              icon: const KijijiStiftIcon(
                                StiftIconId.person,
                                size: 15,
                                color: KijijiTokens.surfaceEspresso,
                              ),
                              label: Text(
                                AppStrings.t(
                                  lang,
                                  'wallet_receipt_view_profile',
                                ),
                                style: const TextStyle(
                                  fontSize: 12.5,
                                  fontWeight: FontWeight.w800,
                                ),
                              ),
                            ),
                          ),
                          const SizedBox(height: 4),
                        ],
                        if (cleanAddr != null)
                          Row(
                            crossAxisAlignment: CrossAxisAlignment.center,
                            children: <Widget>[
                              Text(
                                AppStrings.t(lang, 'wallet_receipt_address'),
                                style: const TextStyle(
                                  fontSize: 12,
                                  fontWeight: FontWeight.w600,
                                  color: KijijiTokens.inkMuted,
                                ),
                              ),
                              const SizedBox(width: 8),
                              Expanded(
                                child: Directionality(
                                  textDirection: TextDirection.ltr,
                                  child: Text(
                                    cleanAddr,
                                    key: const Key(
                                      'wallet_receipt_counterparty_address',
                                    ),
                                    textAlign: TextAlign.end,
                                    maxLines: 2,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(
                                      fontSize: 12,
                                      fontFamily: 'monospace',
                                      fontWeight: FontWeight.w700,
                                      color: KijijiTokens.inkPrimary,
                                    ),
                                  ),
                                ),
                              ),
                              const SizedBox(width: 4),
                              IconButton(
                                key: const Key(
                                  'wallet_receipt_copy_address_btn',
                                ),
                                tooltip: AppStrings.t(
                                  lang,
                                  _copiedAddress
                                      ? 'wallet_receipt_address_copied'
                                      : 'wallet_receipt_copy_address',
                                ),
                                constraints: const BoxConstraints(
                                  minWidth: 44,
                                  minHeight: 44,
                                ),
                                padding: EdgeInsets.zero,
                                icon: KijijiStiftIcon(
                                  _copiedAddress
                                      ? StiftIconId.check
                                      : StiftIconId.copy,
                                  size: 16,
                                  color: _copiedAddress
                                      ? KijijiTokens.statusPositiveInk
                                      : KijijiTokens.inkSecondary,
                                ),
                                onPressed: () {
                                  Clipboard.setData(
                                    ClipboardData(text: cleanAddr),
                                  ).ignore();
                                  setState(() => _copiedAddress = true);
                                },
                              ),
                            ],
                          ),
                        if (cleanMemo != null)
                          Padding(
                            padding: const EdgeInsets.symmetric(vertical: 4),
                            child: Row(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: <Widget>[
                                Text(
                                  AppStrings.t(lang, 'wallet_receipt_note'),
                                  style: const TextStyle(
                                    fontSize: 12,
                                    fontWeight: FontWeight.w600,
                                    color: KijijiTokens.inkMuted,
                                  ),
                                ),
                                const SizedBox(width: 12),
                                Expanded(
                                  child: Text(
                                    cleanMemo,
                                    key: const Key('wallet_receipt_memo_text'),
                                    textAlign: TextAlign.end,
                                    maxLines: 3,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(
                                      fontSize: 12.5,
                                      fontStyle: FontStyle.italic,
                                      fontWeight: FontWeight.w600,
                                      color: KijijiTokens.inkPrimary,
                                    ),
                                  ),
                                ),
                              ],
                            ),
                          ),
                      ],
                    );
                  },
                ),
                _buildDetailRow(
                  label: 'Method',
                  value: doc.paymentMethodLabel,
                ),
                _buildDetailRow(
                  label: 'Time',
                  value: doc.settledAtUtcBucket,
                ),
                const SizedBox(height: 6),
                Row(
                  children: <Widget>[
                    const Text(
                      'Reference',
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                        color: KijijiTokens.inkMuted,
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Directionality(
                        textDirection: TextDirection.ltr,
                        child: Text(
                          doc.receiptRefShort,
                          key: const Key('wallet_receipt_ref_text'),
                          textAlign: TextAlign.end,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 12,
                            fontFamily: 'monospace',
                            fontWeight: FontWeight.w700,
                            color: KijijiTokens.inkPrimary,
                          ),
                        ),
                      ),
                    ),
                    const SizedBox(width: 4),
                    IconButton(
                      key: const Key('wallet_receipt_copy_ref_btn'),
                      tooltip: _copiedRef ? 'Reference copied' : 'Copy reference',
                      constraints: const BoxConstraints(
                        minWidth: 44,
                        minHeight: 44,
                      ),
                      padding: EdgeInsets.zero,
                      icon: KijijiStiftIcon(
                        _copiedRef ? StiftIconId.check : StiftIconId.copy,
                        size: 16,
                        color: _copiedRef
                            ? KijijiTokens.statusPositive
                            : KijijiTokens.inkSecondary,
                      ),
                      onPressed: () {
                        Clipboard.setData(
                          ClipboardData(text: doc.receiptRefShort),
                        ).ignore();
                        setState(() => _copiedRef = true);
                      },
                    ),
                  ],
                ),

                const SizedBox(height: 8),
                Text(
                  doc.thankYouLine,
                  textAlign: TextAlign.center,
                  style: const TextStyle(
                    fontSize: 11.5,
                    fontStyle: FontStyle.italic,
                    color: KijijiTokens.inkMuted,
                  ),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        OutlinedButton.icon(
          key: const Key('wallet_receipt_print_btn'),
          onPressed: _printing ? null : _handlePrint,
          style: OutlinedButton.styleFrom(
            minimumSize: const Size(double.infinity, 46),
          ),
          icon: const KijijiStiftIcon(
            StiftIconId.printer,
            size: 18,
            color: KijijiTokens.surfaceEspresso,
          ),
          label: Text(_printing ? 'Preparing Receipt…' : 'Print Receipt'),
        ),
        if (_printOutcome != null) ...<Widget>[
          const SizedBox(height: 8),
          Container(
            key: const Key('wallet_receipt_print_status'),
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            decoration: BoxDecoration(
              color: _printOutcome!.succeeded
                  ? KijijiTokens.statusPositiveTint
                  : KijijiTokens.surfacePaper,
              borderRadius: BorderRadius.circular(12),
            ),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                KijijiStiftIcon(
                  _printOutcome!.succeeded
                      ? StiftIconId.checkCircle
                      : StiftIconId.info,
                  size: 16,
                  color: _printOutcome!.succeeded
                      ? KijijiTokens.statusPositive
                      : KijijiTokens.inkSecondary,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    _printOutcome!.message,
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                      color: _printOutcome!.succeeded
                          ? KijijiTokens.statusPositive
                          : KijijiTokens.inkSecondary,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ],
      ],
    );
  }

  Widget _buildDetailRow({required String label, required String value}) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            label,
            style: const TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w600,
              color: KijijiTokens.inkMuted,
            ),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Text(
              value,
              textAlign: TextAlign.end,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w700,
                color: KijijiTokens.inkPrimary,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

/// Custom serrated zig-zag top and bottom paper receipt edge clipper.
class _SerratedReceiptClipper extends CustomClipper<Path> {
  const _SerratedReceiptClipper();

  static const double _toothWidth = 12.0;
  static const double _toothHeight = 6.0;

  @override
  Path getClip(Size size) {
    final Path path = Path();
    if (size.width <= 0 || size.height <= _toothHeight * 2) {
      return path..addRect(Offset.zero & size);
    }

    final int teethCount =
        (size.width / _toothWidth).floor().clamp(4, 60);
    final double step = size.width / teethCount;

    // Top serrated zig-zag edge
    path.moveTo(0, _toothHeight);
    for (int i = 0; i < teethCount; i++) {
      final double midX = (i + 0.5) * step;
      final double endX = (i + 1) * step;
      path.lineTo(midX, 0);
      path.lineTo(endX, _toothHeight);
    }

    // Right edge down to bottom zig-zag start
    path.lineTo(size.width, size.height - _toothHeight);

    // Bottom serrated zig-zag edge (right to left)
    for (int i = teethCount - 1; i >= 0; i--) {
      final double midX = (i + 0.5) * step;
      final double startX = i * step;
      path.lineTo(midX, size.height);
      path.lineTo(startX, size.height - _toothHeight);
    }

    path.close();
    return path;
  }

  @override
  bool shouldReclip(covariant _SerratedReceiptClipper oldClipper) => false;
}
