/// Wallet Tab Body (ALL members, NOT merchant-only!).
///
/// Decision A2 lock banner (`wallet_tab_a2_lock`), Chunked L1 Address (`chunked_l1_address_ltr`),
/// interactive Receive/Send feedback & Activity List (or `wallet_empty.png` sticker when empty!).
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
    required this.chunkedL1Address,
    required this.activities,
    required this.lastOperation,
    required this.onGoToBackupKit,
    required this.onOpenReceive,
    this.personalProfile,
    this.onOpenContacts,
    this.onOpenProfiles,
  });

  final HomeSnapshot snapshot;
  final AppLanguage language;
  final String? lockCode;
  final String chunkedL1Address;
  final List<WalletActivityItem> activities;
  final WalletOperationResult? lastOperation;
  final VoidCallback onGoToBackupKit;
  final VoidCallback onOpenReceive;
  final UserProfileModel? personalProfile;
  final VoidCallback? onOpenContacts;
  final VoidCallback? onOpenProfiles;

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 116),
      children: <Widget>[
        // Decision A2 Wallet Lock Banner (when lockedUnbacked)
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
                Text(
                  'Blocked Receive & Send ($lockCode)',
                  style: const TextStyle(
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
                    'Open Sovereign Backup Kit',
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

        // Wallet-bound Lightning Address (lud16) chip + compact Contacts button
        if (onOpenProfiles != null || onOpenContacts != null) ...<Widget>[
          Row(
            children: <Widget>[
              if (onOpenProfiles != null)
                Expanded(
                  child: BorderlessCard(
                    padding: EdgeInsets.zero,
                    child: InkWell(
                      key: const Key('wallet_lud16_card'),
                      onTap: onOpenProfiles,
                      child: Padding(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 10,
                        ),
                        child: Row(
                          children: <Widget>[
                            const Icon(
                              Icons.bolt_outlined,
                              size: 18,
                              color: BitcoinBabiesTokens.accentBitcoin,
                            ),
                            const SizedBox(width: 8),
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
                                        fontSize: 12.5,
                                        fontWeight: FontWeight.w800,
                                        fontFamily: 'monospace',
                                        color: BitcoinBabiesTokens.inkPrimary,
                                      ),
                                    ),
                                  ),
                                  Text(
                                    personalProfile == null
                                        ? 'Tap to manage handle'
                                        : (personalProfile!
                                                .isLud16ReservedPendingBackup
                                            ? 'Reserved · Quiz to activate'
                                            : (personalProfile!.isLud16Active
                                                ? 'Active · Spark bound'
                                                : 'Unclaimed · Tap to claim')),
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(
                                      fontSize: 11,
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
                          ],
                        ),
                      ),
                    ),
                  ),
                ),
              if (onOpenProfiles != null && onOpenContacts != null)
                const SizedBox(width: 8),
              if (onOpenContacts != null)
                BorderlessCard(
                  padding: EdgeInsets.zero,
                  child: InkWell(
                    key: const Key('wallet_open_contacts_btn'),
                    onTap: onOpenContacts,
                    child: const Padding(
                      padding: EdgeInsets.symmetric(
                        horizontal: 12,
                        vertical: 14,
                      ),
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: <Widget>[
                          Icon(
                            Icons.contacts_outlined,
                            size: 17,
                            color: BitcoinBabiesTokens.surfaceEspresso,
                          ),
                          SizedBox(width: 6),
                          Text(
                            'Contacts',
                            maxLines: 1,
                            softWrap: false,
                            style: TextStyle(
                              fontSize: 12.5,
                              fontWeight: FontWeight.w800,
                              color: BitcoinBabiesTokens.inkPrimary,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
            ],
          ),
          const SizedBox(height: 12),
        ],

        // Chunked L1 Address Preview (LTR Isolated — SEC-EXP-05)
        BorderlessCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              const Text(
                'Chunked L1 Address Preview (LTR Isolated)',
                style: TextStyle(
                  fontSize: 13,
                  fontWeight: FontWeight.w800,
                  color: BitcoinBabiesTokens.inkPrimary,
                ),
              ),
              const SizedBox(height: 6),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: BitcoinBabiesTokens.surfaceEditorialTint,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Directionality(
                  textDirection: TextDirection.ltr,
                  child: Text(
                    chunkedL1Address,
                    key: const Key('chunked_l1_address_ltr'),
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 12.5,
                      color: BitcoinBabiesTokens.inkPrimary,
                    ),
                  ),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 14),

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
            title: 'No sats activity yet',
            subtitle: snapshot.isWalletUnlocked
                ? 'Receive your first Spark payment or pay a verified Kimbo merchant.'
                : 'Complete your Sovereign Backup Kit to unlock instant Spark Receive & Send.',
            ctaLabel: snapshot.isWalletUnlocked
                ? 'Receive Sats'
                : 'Complete Backup Kit',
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
