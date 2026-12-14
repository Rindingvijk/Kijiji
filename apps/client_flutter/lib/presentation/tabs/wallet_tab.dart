/// Decluttered Wallet Tab Body (`FINETUNE_ROUND_1_UX_SPEC.md` §7 & §8).
///
/// Features:
/// - Friendly Backup Lock Banner when wallet backup is incomplete
/// - Full-width Lightning Address card (`wallet_lud16_card`) with plain human status
/// - Equal-width quick actions: `Contacts` + Sun-Gold `Shop POS` (for merchants/staff)
/// - Recent Activity list with explicit non-color status badges (`Settled`, `Pending Verification`, `Failed`)
/// - Raw On-Chain Bitcoin Address preview removed from main Wallet body (lives inside Receive -> On-Chain Bitcoin!)
///
/// Strictly Tier 3 (`DAG-03`): ZERO imports of `lib/core/security/` or `dart:ffi`.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/empty_state_sticker.dart';

class WalletTabBody extends StatelessWidget {
  const WalletTabBody({
    super.key,
    required this.snapshot,
    required this.language,
    required this.lockCode,
    this.chunkedL1Address = '',
    required this.activities,
    required this.lastOperation,
    required this.onGoToBackupKit,
    required this.onOpenReceive,
    this.personalProfile,
    this.onOpenContacts,
    this.onOpenProfiles,
    this.onOpenShopPos,
  });

  final HomeSnapshot snapshot;
  final AppLanguage language;
  final String? lockCode;

  /// Retained optional parameter for backward compatibility; On-Chain Bitcoin address
  /// now lives cleanly inside `BitcoinAmountSheet(mode: receive)` -> `Bitcoin Address (On-Chain)`.
  final String chunkedL1Address;
  final List<WalletActivityItem> activities;
  final WalletOperationResult? lastOperation;
  final VoidCallback onGoToBackupKit;
  final VoidCallback onOpenReceive;
  final UserProfileModel? personalProfile;
  final VoidCallback? onOpenContacts;
  final VoidCallback? onOpenProfiles;
  final VoidCallback? onOpenShopPos;

  @override
  Widget build(BuildContext context) {
    final bool showShopPos = snapshot.isMerchantOrStaff && onOpenShopPos != null;

    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 116),
      children: <Widget>[
        // Friendly Wallet Backup Banner (when lockedUnbacked)
        if (lockCode != null) ...<Widget>[
          BorderlessCard(
            key: const Key('wallet_tab_a2_lock'),
            color: BitcoinBabiesTokens.surfaceSunGold,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Row(
                  children: <Widget>[
                    const Icon(
                      Icons.lock_outline,
                      color: BitcoinBabiesTokens.surfaceEspresso,
                      size: 20,
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        AppStrings.tabLabel(language, 'wallet_locked'),
                        style: const TextStyle(
                          fontSize: 14.5,
                          fontWeight: FontWeight.w800,
                          color: BitcoinBabiesTokens.inkPrimary,
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 6),
                const Text(
                  'Back up your 12 recovery words to unlock sending and receiving Bitcoin.',
                  style: TextStyle(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w600,
                    color: BitcoinBabiesTokens.inkSecondary,
                  ),
                ),
                const SizedBox(height: 10),
                FilledButton(
                  key: const Key('wallet_unlock_go_settings_btn'),
                  onPressed: onGoToBackupKit,
                  style: FilledButton.styleFrom(
                    minimumSize: const Size(44, 40),
                  ),
                  child: const Text(
                    'Start Backup Check',
                    maxLines: 1,
                    softWrap: false,
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),
        ],

        // Last interactive Send / Receive receipt banner
        if (lastOperation != null) ...<Widget>[
          BorderlessCard(
            key: const Key('wallet_operation_status_card'),
            color: lastOperation!.success
                ? BitcoinBabiesTokens.statusPositiveTint
                : BitcoinBabiesTokens.statusDangerTint,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  lastOperation!.message,
                  style: TextStyle(
                    fontSize: 13.5,
                    fontWeight: FontWeight.w800,
                    color: lastOperation!.success
                        ? BitcoinBabiesTokens.statusPositive
                        : BitcoinBabiesTokens.statusDanger,
                  ),
                ),
                if (lastOperation!.invoiceOrReceipt != null) ...<Widget>[
                  const SizedBox(height: 4),
                  Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      lastOperation!.invoiceOrReceipt!,
                      key: const Key('wallet_operation_receipt_text'),
                      style: const TextStyle(
                        fontSize: 11.5,
                        fontFamily: 'monospace',
                        color: BitcoinBabiesTokens.inkPrimary,
                      ),
                    ),
                  ),
                ],
                if (lastOperation!.traceId != null) ...<Widget>[
                  const SizedBox(height: 4),
                  Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      'trace_id: ${lastOperation!.traceId!}',
                      key: const Key('wallet_operation_trace_id_text'),
                      style: const TextStyle(
                        fontSize: 11,
                        fontFamily: 'monospace',
                        color: BitcoinBabiesTokens.inkSecondary,
                      ),
                    ),
                  ),
                ],
              ],
            ),
          ),
          const SizedBox(height: 12),
        ],

        // Row 1: Wallet-Linked Lightning Address Card (plain human status!)
        if (onOpenProfiles != null) ...<Widget>[
          BorderlessCard(
            padding: EdgeInsets.zero,
            child: InkWell(
              key: const Key('wallet_lud16_card'),
              onTap: onOpenProfiles,
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 14,
                  vertical: 12,
                ),
                child: Row(
                  children: <Widget>[
                    Container(
                      width: 36,
                      height: 36,
                      decoration: BoxDecoration(
                        color: BitcoinBabiesTokens.surfacePaper,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: const Icon(
                        Icons.bolt_outlined,
                        size: 19,
                        color: BitcoinBabiesTokens.accentBitcoin,
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Directionality(
                            textDirection: TextDirection.ltr,
                            child: Text(
                              personalProfile?.lud16 ??
                                  'Claim Lightning Address',
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 13,
                                fontWeight: FontWeight.w800,
                                fontFamily: 'monospace',
                                color: BitcoinBabiesTokens.inkPrimary,
                              ),
                            ),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            personalProfile == null
                                ? 'Tap to set up your Lightning Address'
                                : (personalProfile!.isLud16ReservedPendingBackup
                                    ? 'Reserved · Backup to activate'
                                    : (personalProfile!.isLud16Active
                                        ? 'Active'
                                        : 'Tap to claim your Lightning Address')),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 11.5,
                              fontWeight: FontWeight.w700,
                              color: personalProfile
                                          ?.isLud16ReservedPendingBackup ==
                                      true
                                  ? BitcoinBabiesTokens.statusCaution
                                  : BitcoinBabiesTokens.statusPositive,
                            ),
                          ),
                        ],
                      ),
                    ),
                    const Icon(
                      Icons.chevron_right,
                      size: 18,
                      color: BitcoinBabiesTokens.inkMuted,
                    ),
                  ],
                ),
              ),
            ),
          ),
          const SizedBox(height: 10),
        ],

        // Row 2: Equal-Width Quick Actions (Contacts + Sun-Gold Shop POS for merchants/staff)
        if (onOpenContacts != null || showShopPos) ...<Widget>[
          Row(
            children: <Widget>[
              if (onOpenContacts != null)
                Expanded(
                  child: BorderlessCard(
                    padding: EdgeInsets.zero,
                    child: InkWell(
                      key: const Key('wallet_open_contacts_btn'),
                      onTap: onOpenContacts,
                      child: const Padding(
                        padding: EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 13,
                        ),
                        child: Row(
                          mainAxisAlignment: MainAxisAlignment.center,
                          children: <Widget>[
                            Icon(
                              Icons.contacts_outlined,
                              size: 18,
                              color: BitcoinBabiesTokens.surfaceEspresso,
                            ),
                            SizedBox(width: 7),
                            Flexible(
                              child: Text(
                                'Contacts',
                                maxLines: 1,
                                softWrap: false,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(
                                  fontSize: 13,
                                  fontWeight: FontWeight.w800,
                                  color: BitcoinBabiesTokens.inkPrimary,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                  ),
                ),
              if (onOpenContacts != null && showShopPos)
                const SizedBox(width: 10),
              if (showShopPos)
                Expanded(
                  child: BorderlessCard(
                    color: BitcoinBabiesTokens.surfaceSunGold,
                    padding: EdgeInsets.zero,
                    child: InkWell(
                      key: const Key('wallet_open_shop_pos_btn'),
                      onTap: onOpenShopPos,
                      child: const Padding(
                        padding: EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 13,
                        ),
                        child: Row(
                          mainAxisAlignment: MainAxisAlignment.center,
                          children: <Widget>[
                            Icon(
                              Icons.point_of_sale_outlined,
                              size: 18,
                              color: BitcoinBabiesTokens.surfaceEspresso,
                            ),
                            SizedBox(width: 7),
                            Flexible(
                              child: Text(
                                'Shop POS',
                                maxLines: 1,
                                softWrap: false,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(
                                  fontSize: 13,
                                  fontWeight: FontWeight.w800,
                                  color: BitcoinBabiesTokens.inkPrimary,
                                ),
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
          const SizedBox(height: 14),
        ],

        const Text(
          'RECENT ACTIVITY',
          style: TextStyle(
            fontSize: 11,
            fontWeight: FontWeight.w800,
            letterSpacing: 0.7,
            color: BitcoinBabiesTokens.inkMuted,
          ),
        ),
        const SizedBox(height: 8),

        if (activities.isEmpty)
          EmptyStateStickerView(
            key: const Key('wallet_empty_activity'),
            assetPath: 'assets/stickers/wallet_empty.png',
            title: 'No Bitcoin activity yet',
            subtitle: snapshot.isWalletUnlocked
                ? 'Receive your first Bitcoin payment or pay a local merchant.'
                : 'Back up your 12 recovery words to unlock sending and receiving Bitcoin.',
            ctaLabel: snapshot.isWalletUnlocked
                ? 'Receive Bitcoin'
                : 'Start Backup Check',
            onCtaPressed: snapshot.isWalletUnlocked
                ? onOpenReceive
                : onGoToBackupKit,
            imageSize: 152,
          )
        else
          ...activities.map((WalletActivityItem tx) {
            final ({
              String label,
              IconData icon,
              Color fg,
              Color bg,
              bool isSettled,
              bool isFailed,
            }) badge = _activityStatusBadge(tx.status);

            final Color leadingBg = !badge.isSettled
                ? badge.bg
                : (tx.isIncoming
                    ? BitcoinBabiesTokens.statusPositiveTint
                    : BitcoinBabiesTokens.surfacePaper);
            final IconData leadingIcon = !badge.isSettled
                ? badge.icon
                : (tx.isIncoming ? Icons.arrow_downward : Icons.arrow_upward);
            final Color leadingFg = !badge.isSettled
                ? badge.fg
                : (tx.isIncoming
                    ? BitcoinBabiesTokens.statusPositive
                    : BitcoinBabiesTokens.inkPrimary);
            final Color amountColor = !badge.isSettled
                ? badge.fg
                : (tx.isIncoming
                    ? BitcoinBabiesTokens.statusPositive
                    : BitcoinBabiesTokens.inkPrimary);

            return Padding(
              padding: const EdgeInsets.only(bottom: 10),
              child: BorderlessCard(
                key: Key('wallet_activity_${tx.id}'),
                padding: const EdgeInsets.symmetric(
                  horizontal: 14,
                  vertical: 12,
                ),
                child: Row(
                  children: <Widget>[
                    Container(
                      width: 38,
                      height: 38,
                      decoration: BoxDecoration(
                        color: leadingBg,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: Icon(
                        leadingIcon,
                        size: 18,
                        color: leadingFg,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            tx.title,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontSize: 14,
                              fontWeight: FontWeight.w800,
                              color: BitcoinBabiesTokens.inkPrimary,
                            ),
                          ),
                          Text(
                            '${tx.counterparty} · ${tx.timestampLabel}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontSize: 12,
                              color: BitcoinBabiesTokens.inkSecondary,
                            ),
                          ),
                          const SizedBox(height: 5),
                          Container(
                            key: Key('wallet_activity_status_${tx.id}'),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 8,
                              vertical: 3,
                            ),
                            decoration: BoxDecoration(
                              color: badge.bg,
                              borderRadius: BorderRadius.circular(999),
                            ),
                            child: Row(
                              mainAxisSize: MainAxisSize.min,
                              children: <Widget>[
                                Icon(badge.icon, size: 12, color: badge.fg),
                                const SizedBox(width: 4),
                                Flexible(
                                  child: Text(
                                    badge.label,
                                    maxLines: 1,
                                    softWrap: false,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(
                                      fontSize: 11,
                                      fontWeight: FontWeight.w800,
                                      color: badge.fg,
                                    ),
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 8),
                    Directionality(
                      textDirection: TextDirection.ltr,
                      child: Text(
                        '${tx.isIncoming ? '+' : '-'}${formatGroupedInt(tx.amountSats)} sats',
                        style: TextStyle(
                          fontSize: 13.5,
                          fontWeight: FontWeight.w800,
                          color: amountColor,
                          decoration: badge.isFailed
                              ? TextDecoration.lineThrough
                              : null,
                          fontFeatures: BitcoinBabiesTokens.tabularFigures,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            );
          }),
      ],
    );
  }

  static ({
    String label,
    IconData icon,
    Color fg,
    Color bg,
    bool isSettled,
    bool isFailed,
  }) _activityStatusBadge(String rawStatus) {
    final String normalized = rawStatus.trim().toUpperCase();
    switch (normalized) {
      case 'SETTLED':
      case 'CONFIRMED':
        return (
          label: 'Settled',
          icon: Icons.check_circle_outline,
          fg: BitcoinBabiesTokens.statusPositive,
          bg: BitcoinBabiesTokens.statusPositiveTint,
          isSettled: true,
          isFailed: false,
        );
      case 'DEFINITELY_FAILED':
      case 'FAILED':
        return (
          label: 'Failed',
          icon: Icons.error_outline,
          fg: BitcoinBabiesTokens.statusDanger,
          bg: BitcoinBabiesTokens.statusDangerTint,
          isSettled: false,
          isFailed: true,
        );
      case 'PENDING_VERIFICATION':
      default:
        return (
          label: 'Pending Verification',
          icon: Icons.schedule_outlined,
          fg: BitcoinBabiesTokens.statusCaution,
          bg: BitcoinBabiesTokens.statusCautionTint,
          isSettled: false,
          isFailed: false,
        );
    }
  }
}
