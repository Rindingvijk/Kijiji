/// Decluttered Wallet Tab Body (`ARCH-M2S3-001` §4.2, `FINETUNE_ROUND_1_UX_SPEC.md` §7 & §8).
///
/// Features:
/// - Friendly Backup Lock Banner when wallet backup is incomplete
/// - Clean confirmation outcomes moved to auto-dismissing toast + Paper Receipt (ZERO raw `trace_id` / invoice card!)
/// - Full-width Lightning Address card (`wallet_lud16_card`) with tap-to-manage + explicit `>= 44x44` Copy & QR quick actions
/// - Equal-width quick actions: `Contacts` + Sun-Gold `Shop POS` (for merchants/staff)
/// - Recent Activity list with clean rows: omits noisy `Settled` pill, keeps crisp non-color icon+text badges ONLY
///   for `Pending Verification` and `Failed`, and opens `WalletReceiptSheet` on tapping any row
///
/// Strictly Tier 3 (`DAG-03`): ZERO imports of `lib/core/security/`, `dart:ffi`, or `dart:io`.
/// Strictly Stift icons only (`test/stift_icon_set_test.dart`).

import 'package:flutter/services.dart' show Clipboard, ClipboardData;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/blossom_image.dart';
import '../widgets/empty_state_sticker.dart';
import '../widgets/spark_network_badge.dart';
import '../widgets/stift_icon.dart';
import '../widgets/wallet_counterparty_resolver.dart';

class WalletTabBody extends StatelessWidget {
  const WalletTabBody({
    super.key,
    required this.snapshot,
    required this.language,
    required this.lockCode,
    this.chunkedL1Address = '',
    required this.activities,
    this.lastOperation,
    required this.onGoToBackupKit,
    required this.onOpenReceive,
    this.facade,
    this.personalProfile,
    this.knownProfiles = const <UserProfileModel>[],
    this.walletContacts = const <WalletContactItem>[],
    this.onOpenContacts,
    this.onOpenProfiles,
    this.onOpenShopPos,
    this.onSelectActivity,
    this.onCopyLud16,
    this.fallbackNotice,
    this.onDismissFallbackNotice,
    this.onRefreshWalletBalance,
  });

  final HomeSnapshot snapshot;
  final AppLanguage language;
  final String? lockCode;

  /// Retained optional parameter for backward compatibility; On-Chain Bitcoin address
  /// lives cleanly inside `BitcoinAmountSheet(mode: receive)` -> `On-Chain`.
  final String chunkedL1Address;
  final List<WalletActivityItem> activities;

  /// Retained optional parameter for backward compatibility; Slice M2.3 surfaces
  /// send/receive outcomes via calm auto-dismissing toast + Paper Receipt sheet.
  final WalletOperationResult? lastOperation;
  final VoidCallback onGoToBackupKit;
  final VoidCallback onOpenReceive;
  final AppRuntimeFacade? facade;
  final UserProfileModel? personalProfile;
  final List<UserProfileModel> knownProfiles;
  final List<WalletContactItem> walletContacts;
  final VoidCallback? onOpenContacts;
  final VoidCallback? onOpenProfiles;
  final VoidCallback? onOpenShopPos;
  final ValueChanged<WalletActivityItem>? onSelectActivity;
  final ValueChanged<String>? onCopyLud16;
  final String? fallbackNotice;
  final VoidCallback? onDismissFallbackNotice;
  final Future<void> Function()? onRefreshWalletBalance;

  static final RegExp _lud16TokenPattern = RegExp(
    r'[A-Za-z0-9._-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}',
  );

  Widget _buildFallbackNoticeBody(String notice) {
    final RegExpMatch? match = _lud16TokenPattern.firstMatch(notice);
    if (match == null) {
      return Text(
        notice,
        style: const TextStyle(
          fontSize: 12,
          fontWeight: FontWeight.w700,
          color: KijijiTokens.statusCaution,
        ),
      );
    }
    final String before = notice.substring(0, match.start);
    final String handle = match.group(0)!;
    final String after = notice.substring(match.end);
    return Text.rich(
      TextSpan(
        style: const TextStyle(
          fontSize: 12,
          fontWeight: FontWeight.w700,
          color: KijijiTokens.statusCaution,
        ),
        children: <InlineSpan>[
          if (before.isNotEmpty) TextSpan(text: before),
          WidgetSpan(
            alignment: PlaceholderAlignment.baseline,
            baseline: TextBaseline.alphabetic,
            child: Directionality(
              textDirection: TextDirection.ltr,
              child: Text(
                handle,
                key: const Key('wallet_fallback_notice_handle_ltr'),
                style: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w800,
                  fontFamily: 'monospace',
                  color: KijijiTokens.statusCaution,
                ),
              ),
            ),
          ),
          if (after.isNotEmpty) TextSpan(text: after),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final bool showShopPos = snapshot.isMerchantOrStaff && onOpenShopPos != null;
    final String? activeLud16 = personalProfile?.lud16?.trim();
    final bool hasLud16 = activeLud16 != null && activeLud16.isNotEmpty;
    final bool isExternalLud16 =
        hasLud16 &&
            personalProfile?.lud16State == Lud16States.activeByoOverride;
    final bool showOutageBanner =
        lockCode == null && snapshot.isLiveSparkOutage;
    final bool isRtl =
        language.isRtl || Directionality.of(context) == TextDirection.rtl;

    return RefreshIndicator(
      key: const Key('wallet_refresh_indicator'),
      onRefresh: () async {
        if (lockCode == null &&
            snapshot.isWalletUnlocked &&
            onRefreshWalletBalance != null) {
          await onRefreshWalletBalance!();
        }
      },
      child: ListView(
        physics: const AlwaysScrollableScrollPhysics(),
        padding: const EdgeInsetsDirectional.fromSTEB(16, 10, 16, 116),
        children: <Widget>[
          // Non-Color-Dependent Wallet Network Badge strictly on non-mainnet modes (`Sprint M` M3 / `A-P0-7`)
          if (SparkNetworkBadge.shouldDisplay(
            snapshot.walletBackendMode,
          )) ...<Widget>[
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: SparkNetworkBadge(
                key: const Key('wallet_backend_mode_pill'),
                walletBackendMode: snapshot.walletBackendMode,
                language: language,
              ),
            ),
            const SizedBox(height: 6),
          ],

          // Honest Amber SSP Outage Banner (`DC-FC3-02` — strictly gated on unlocked live Spark!)
          if (showOutageBanner) ...<Widget>[
            _SparkOutageBanner(
              language: language,
              onRetry: onRefreshWalletBalance,
            ),
            const SizedBox(height: 12),
          ],

        // Friendly Wallet Backup Banner (when lockedUnbacked)
        if (lockCode != null) ...<Widget>[
          BorderlessCard(
            key: const Key('wallet_tab_a2_lock'),
            color: KijijiTokens.surfaceSunGold,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Row(
                  children: <Widget>[
                    const KijijiStiftIcon(
                      StiftIconId.padlock,
                      color: KijijiTokens.surfaceEspresso,
                      size: 20,
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        AppStrings.tabLabel(language, 'wallet_locked'),
                        style: const TextStyle(
                          fontSize: 14.5,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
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
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
                const SizedBox(height: 10),
                FilledButton(
                  key: const Key('wallet_unlock_go_settings_btn'),
                  onPressed: onGoToBackupKit,
                  style: FilledButton.styleFrom(
                    minimumSize: const Size(44, 44),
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

        // Calm one-time Automatic Safe Fallback notice (when alias fell back to permanent address)
        if (fallbackNotice != null && fallbackNotice!.trim().isNotEmpty) ...<Widget>[
          Semantics(
            liveRegion: true,
            child: BorderlessCard(
              key: const Key('wallet_fallback_notice_card'),
              color: KijijiTokens.statusCautionTint,
              padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
              child: Row(
                children: <Widget>[
                  const KijijiStiftIcon(
                    StiftIconId.info,
                    size: 18,
                    color: KijijiTokens.statusCaution,
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: _buildFallbackNoticeBody(fallbackNotice!.trim()),
                  ),
                  if (onDismissFallbackNotice != null)
                    IconButton(
                      key: const Key('wallet_fallback_notice_dismiss_btn'),
                      tooltip: AppStrings.t(language, 'dismiss_notice'),
                      constraints: const BoxConstraints(
                        minWidth: 44,
                        minHeight: 44,
                      ),
                      padding: EdgeInsets.zero,
                      icon: const KijijiStiftIcon(
                        StiftIconId.close,
                        size: 16,
                        color: KijijiTokens.statusCaution,
                      ),
                      onPressed: onDismissFallbackNotice,
                    ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 12),
        ],

        // Row 1: Wallet-Linked Lightning Address Card with >= 44x44 Copy & QR quick buttons
        if (onOpenProfiles != null) ...<Widget>[
          BorderlessCard(
            padding: EdgeInsets.zero,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Row(
                  children: <Widget>[
                    Expanded(
                      child: InkWell(
                        key: const Key('wallet_lud16_card'),
                        onTap: onOpenProfiles,
                        borderRadius:
                            BorderRadius.circular(KijijiTokens.cardRadius),
                        child: Padding(
                          padding: const EdgeInsetsDirectional.fromSTEB(
                            14,
                            12,
                            6,
                            12,
                          ),
                          child: Row(
                            children: <Widget>[
                              Container(
                                width: 36,
                                height: 36,
                                decoration: BoxDecoration(
                                  color: KijijiTokens.surfacePaper,
                                  borderRadius: BorderRadius.circular(12),
                                ),
                                child: const KijijiStiftIcon(
                                  StiftIconId.bolt,
                                  size: 19,
                                  color: KijijiTokens.accentBitcoinInk,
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
                                        hasLud16
                                            ? activeLud16
                                            : 'Claim Lightning Address',
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                        style: const TextStyle(
                                          fontSize: 13,
                                          fontWeight: FontWeight.w800,
                                          fontFamily: 'monospace',
                                          color: KijijiTokens.inkPrimary,
                                        ),
                                      ),
                                    ),
                                    const SizedBox(height: 2),
                                    Text(
                                      personalProfile == null
                                          ? 'Tap to set up your Lightning Address'
                                          : (personalProfile!
                                                  .isLud16ReservedPendingBackup
                                              ? 'Reserved · Backup to activate'
                                              : (isExternalLud16
                                                  ? 'Active · External Address'
                                                  : (personalProfile!
                                                          .isLud16Active
                                                      ? 'Active'
                                                      : 'Tap to claim your Lightning Address'))),
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: TextStyle(
                                        fontSize: 11.5,
                                        fontWeight: FontWeight.w700,
                                        color: personalProfile
                                                    ?.isLud16ReservedPendingBackup ==
                                                true
                                            ? KijijiTokens.statusCaution
                                            : KijijiTokens.statusPositiveInk,
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                              if (!hasLud16)
                                Transform.flip(
                                  flipX: isRtl,
                                  child: const KijijiStiftIcon(
                                    StiftIconId.chevronRight,
                                    size: 18,
                                    color: KijijiTokens.inkMuted,
                                  ),
                                ),
                            ],
                          ),
                        ),
                      ),
                    ),
                    if (hasLud16) ...<Widget>[
                      IconButton(
                        key: const Key('wallet_lud16_copy_btn'),
                        tooltip: 'Copy Lightning Address',
                        constraints: const BoxConstraints(
                          minWidth: 44,
                          minHeight: 44,
                        ),
                        padding: EdgeInsets.zero,
                        icon: const KijijiStiftIcon(
                          StiftIconId.copy,
                          size: 18,
                          color: KijijiTokens.surfaceEspresso,
                        ),
                        onPressed: () {
                          Clipboard.setData(ClipboardData(text: activeLud16))
                              .ignore();
                          onCopyLud16?.call(activeLud16);
                        },
                      ),
                      IconButton(
                        key: const Key('wallet_lud16_qr_btn'),
                        tooltip: 'Show Lightning QR',
                        constraints: const BoxConstraints(
                          minWidth: 44,
                          minHeight: 44,
                        ),
                        padding: EdgeInsets.zero,
                        icon: const KijijiStiftIcon(
                          StiftIconId.qrCode,
                          size: 18,
                          color: KijijiTokens.surfaceEspresso,
                        ),
                        onPressed: onOpenReceive,
                      ),
                      const SizedBox(width: 4),
                    ],
                  ],
                ),
                if (isExternalLud16)
                  Padding(
                    padding: const EdgeInsetsDirectional.fromSTEB(
                      14,
                      0,
                      14,
                      11,
                    ),
                    child: Container(
                      key: const Key('wallet_external_lud16_note'),
                      padding: const EdgeInsets.symmetric(
                        horizontal: 10,
                        vertical: 7,
                      ),
                      decoration: BoxDecoration(
                        color: KijijiTokens.surfacePaper,
                        borderRadius: BorderRadius.circular(10),
                      ),
                      child: const Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          KijijiStiftIcon(
                            StiftIconId.externalLink,
                            size: 14,
                            color: KijijiTokens.inkSecondary,
                          ),
                          SizedBox(width: 6),
                          Expanded(
                            child: Text(
                              'Zaps and payments to your external address arrive in your external wallet.',
                              style: TextStyle(
                                fontSize: 11.5,
                                height: 1.32,
                                fontWeight: FontWeight.w600,
                                color: KijijiTokens.inkSecondary,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
              ],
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
                      child: ConstrainedBox(
                        constraints: const BoxConstraints(
                          minWidth: 44,
                          minHeight: 44,
                        ),
                        child: Padding(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 12,
                          ),
                          child: Row(
                            mainAxisAlignment: MainAxisAlignment.center,
                            children: <Widget>[
                              const KijijiStiftIcon(
                                StiftIconId.contacts,
                                size: 18,
                                color: KijijiTokens.surfaceEspresso,
                              ),
                              const SizedBox(width: 7),
                              Flexible(
                                child: Text(
                                  AppStrings.t(language, 'wallet_contacts'),
                                  maxLines: 1,
                                  softWrap: false,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontSize: 13,
                                    fontWeight: FontWeight.w800,
                                    color: KijijiTokens.inkPrimary,
                                  ),
                                ),
                              ),
                            ],
                          ),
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
                    color: KijijiTokens.surfaceSunGold,
                    padding: EdgeInsets.zero,
                    child: InkWell(
                      key: const Key('wallet_open_shop_pos_btn'),
                      onTap: onOpenShopPos,
                      child: ConstrainedBox(
                        constraints: const BoxConstraints(
                          minWidth: 44,
                          minHeight: 44,
                        ),
                        child: Padding(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 12,
                          ),
                          child: Row(
                            mainAxisAlignment: MainAxisAlignment.center,
                            children: <Widget>[
                              const KijijiStiftIcon(
                                StiftIconId.pos,
                                size: 18,
                                color: KijijiTokens.surfaceEspresso,
                              ),
                              const SizedBox(width: 7),
                              Flexible(
                                child: Text(
                                  AppStrings.t(language, 'shop_pos'),
                                  maxLines: 1,
                                  softWrap: false,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontSize: 13,
                                    fontWeight: FontWeight.w800,
                                    color: KijijiTokens.inkPrimary,
                                  ),
                                ),
                              ),
                            ],
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
            ],
          ),
          const SizedBox(height: 8),
        ],

        Text(
          AppStrings.t(language, 'recent_activity'),
          style: const TextStyle(
            fontSize: 11,
            fontWeight: FontWeight.w800,
            letterSpacing: 0.7,
            color: KijijiTokens.inkMuted,
          ),
        ),
        const SizedBox(height: 2),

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
            imageSize: 108,
            compact: true,
          )
        else
          ...activities.map((WalletActivityItem tx) {
            final ({
              String label,
              StiftIconId icon,
              Color fg,
              Color bg,
              bool isSettled,
              bool isFailed,
            }) badge = _activityStatusBadge(tx.status);

            final ResolvedWalletCounterparty resolved =
                resolveWalletCounterparty(
              tx,
              knownProfiles: knownProfiles,
              walletContacts: walletContacts,
            );
            final UserProfileModel? matchedProfile = resolved.matchedProfile;

            final Color leadingBg = !badge.isSettled
                ? badge.bg
                : (tx.isIncoming
                    ? KijijiTokens.statusPositiveTint
                    : KijijiTokens.surfacePaper);
            final StiftIconId leadingIcon = !badge.isSettled
                ? badge.icon
                : (tx.isIncoming
                    ? StiftIconId.arrowDown
                    : StiftIconId.arrowUp);
            final Color leadingFg = !badge.isSettled
                ? badge.fg
                : (tx.isIncoming
                    ? KijijiTokens.statusPositiveInk
                    : KijijiTokens.inkPrimary);
            final Color amountColor = !badge.isSettled
                ? badge.fg
                : (tx.isIncoming
                    ? KijijiTokens.statusPositiveInk
                    : KijijiTokens.inkPrimary);

            final String rowTitle = (matchedProfile != null ||
                    resolved.matchedContact != null)
                ? resolved.displayName
                : tx.title;
            final String subtitlePrimary = (matchedProfile != null ||
                    resolved.matchedContact != null)
                ? (resolved.formattedAddress ?? tx.paymentMethodLabel)
                : (resolved.formattedAddress ?? tx.counterparty);

            Widget leadingWidget;
            if (matchedProfile != null) {
              final String initial = matchedProfile.displayName.trim().isNotEmpty
                  ? matchedProfile.displayName.trim().substring(0, 1).toUpperCase()
                  : '?';
              final Widget initialFallback = Center(
                child: Text(
                  initial,
                  style: const TextStyle(
                    fontSize: 15,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                ),
              );
              final bool allowPublicAvatar =
                  matchedProfile.syncProfileToPublicNostr ||
                      (facade?.showInternationalImages ?? false);
              final String rawAvatarUrl =
                  (matchedProfile.pictureUrl ?? '').trim();
              final Widget avatarCore = matchedProfile.pictureBytes != null
                  ? Image.memory(
                      matchedProfile.pictureBytes!,
                      width: 38,
                      height: 38,
                      fit: BoxFit.cover,
                      gaplessPlayback: true,
                    )
                  : (matchedProfile.pictureAssetPath != null &&
                          matchedProfile.pictureAssetPath!.trim().isNotEmpty)
                      ? Image.asset(
                          matchedProfile.pictureAssetPath!,
                          width: 38,
                          height: 38,
                          fit: BoxFit.cover,
                          errorBuilder: (_, __, ___) => initialFallback,
                        )
                      : (facade != null && rawAvatarUrl.isNotEmpty
                          ? KijijiBlossomImage(
                              key: Key('wallet_activity_network_avatar_${tx.id}'),
                              facade: facade!,
                              imageUrl: rawAvatarUrl,
                              allowPublicHttps: allowPublicAvatar,
                              allowedBlossomOriginUrl:
                                  facade!.activeBlossomOriginUrl,
                              privateCommunityHosts:
                                  facade!.privateCommunityHosts,
                              width: 38,
                              height: 38,
                              fit: BoxFit.cover,
                              fallbackBuilder: (_) => initialFallback,
                            )
                          : initialFallback);

              leadingWidget = SizedBox(
                key: Key('wallet_activity_avatar_${tx.id}'),
                width: 40,
                height: 40,
                child: Stack(
                  clipBehavior: Clip.none,
                  children: <Widget>[
                    ClipOval(
                      child: Container(
                        width: 38,
                        height: 38,
                        color: KijijiTokens.surfaceSunGold,
                        child: avatarCore,
                      ),
                    ),
                    PositionedDirectional(
                      end: -1,
                      bottom: -1,
                      child: Container(
                        width: 16,
                        height: 16,
                        decoration: BoxDecoration(
                          color: leadingBg,
                          shape: BoxShape.circle,
                          border: Border.all(
                            color: KijijiTokens.surfaceCardWhite,
                            width: 1.5,
                          ),
                        ),
                        child: Center(
                          child: KijijiStiftIcon(
                            leadingIcon,
                            size: 10,
                            color: leadingFg,
                          ),
                        ),
                      ),
                    ),
                  ],
                ),
              );
            } else {
              leadingWidget = Container(
                width: 38,
                height: 38,
                decoration: BoxDecoration(
                  color: leadingBg,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: KijijiStiftIcon(
                  leadingIcon,
                  size: 18,
                  color: leadingFg,
                ),
              );
            }

            return Padding(
              padding: const EdgeInsets.only(bottom: 10),
              child: BorderlessCard(
                padding: EdgeInsets.zero,
                child: InkWell(
                  key: Key('wallet_activity_${tx.id}'),
                  onTap: onSelectActivity != null
                      ? () => onSelectActivity!(tx)
                      : null,
                  borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 14,
                      vertical: 12,
                    ),
                    child: Row(
                      children: <Widget>[
                        leadingWidget,
                        const SizedBox(width: 12),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              Text(
                                rowTitle,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                  fontSize: 14,
                                  fontWeight: FontWeight.w800,
                                  color: KijijiTokens.inkPrimary,
                                ),
                              ),
                              Text(
                                '$subtitlePrimary · ${tx.timestampLabel}',
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                  fontSize: 12,
                                  color: KijijiTokens.inkSecondary,
                                ),
                              ),
                              if (resolved.memo != null) ...<Widget>[
                                const SizedBox(height: 2),
                                Text(
                                  '“${resolved.memo!}”',
                                  key: Key('wallet_activity_memo_${tx.id}'),
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontSize: 11.5,
                                    fontStyle: FontStyle.italic,
                                    color: KijijiTokens.inkMuted,
                                  ),
                                ),
                              ],
                              // Minimal Activity Badges (`ARCH-M2S3-001` §4.2):
                              // Omit noisy `Settled` pill; render crisp badges ONLY for Pending Verification & Failed!
                              if (!badge.isSettled) ...<Widget>[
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
                                      KijijiStiftIcon(
                                        badge.icon,
                                        size: 12,
                                        color: badge.fg,
                                      ),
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
                              fontFeatures: KijijiTokens.tabularFigures,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            );
          }),
        ],
      ),
    );
  }

  static ({
    String label,
    StiftIconId icon,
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
          icon: StiftIconId.checkCircle,
          fg: KijijiTokens.statusPositiveInk,
          bg: KijijiTokens.statusPositiveTint,
          isSettled: true,
          isFailed: false,
        );
      case 'DEFINITELY_FAILED':
      case 'FAILED':
        return (
          label: 'Failed',
          icon: StiftIconId.alertCircle,
          fg: KijijiTokens.statusDanger,
          bg: KijijiTokens.statusDangerTint,
          isSettled: false,
          isFailed: true,
        );
      case 'PENDING_VERIFICATION':
      default:
        return (
          label: 'Pending Verification',
          icon: StiftIconId.clock,
          fg: KijijiTokens.statusCaution,
          bg: KijijiTokens.statusCautionTint,
          isSettled: false,
          isFailed: false,
        );
    }
  }
}

class _SparkOutageBanner extends StatefulWidget {
  const _SparkOutageBanner({
    required this.language,
    this.onRetry,
  });

  final AppLanguage language;
  final Future<void> Function()? onRetry;

  @override
  State<_SparkOutageBanner> createState() => _SparkOutageBannerState();
}

class _SparkOutageBannerState extends State<_SparkOutageBanner> {
  bool _retrying = false;

  Future<void> _handleRetry() async {
    if (_retrying || widget.onRetry == null) return;
    setState(() => _retrying = true);
    try {
      await widget.onRetry!();
    } finally {
      if (mounted) {
        setState(() => _retrying = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final bool reduceMotion = MediaQuery.disableAnimationsOf(context);
    return Semantics(
      liveRegion: true,
      child: BorderlessCard(
        key: const Key('wallet_ssp_outage_banner'),
        color: KijijiTokens.statusCautionTint,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                const Padding(
                  padding: EdgeInsets.only(top: 1),
                  child: KijijiStiftIcon(
                    StiftIconId.cloudOff,
                    size: 20,
                    color: KijijiTokens.statusCaution,
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    AppStrings.t(widget.language, 'wallet_outage_title'),
                    style: const TextStyle(
                      fontSize: 14,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.statusCaution,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 6),
            Text(
              AppStrings.t(widget.language, 'wallet_outage_body'),
              style: const TextStyle(
                fontSize: 12.5,
                height: 1.38,
                fontWeight: FontWeight.w600,
                color: KijijiTokens.inkPrimary,
              ),
            ),
            const SizedBox(height: 10),
            FilledButton.icon(
              key: const Key('wallet_ssp_outage_retry_btn'),
              onPressed:
                  (_retrying || widget.onRetry == null) ? null : _handleRetry,
              style: FilledButton.styleFrom(
                backgroundColor: KijijiTokens.surfaceEspresso,
                foregroundColor: const Color(0xFFFFFFFF),
                disabledBackgroundColor:
                    KijijiTokens.surfaceEspresso.withValues(alpha: 0.7),
                disabledForegroundColor: const Color(0xFFFFFFFF),
                minimumSize: const Size(44, 44),
              ),
              icon: (_retrying && !reduceMotion)
                  ? const SizedBox(
                      width: 15,
                      height: 15,
                      child: CircularProgressIndicator(
                        strokeWidth: 2,
                        color: Color(0xFFFFFFFF),
                      ),
                    )
                  : const KijijiStiftIcon(
                      StiftIconId.refresh,
                      size: 16,
                      color: Color(0xFFFFFFFF),
                    ),
              label: Text(
                AppStrings.t(
                  widget.language,
                  _retrying ? 'retrying' : 'retry',
                ),
                maxLines: 1,
                softWrap: false,
              ),
            ),
          ],
        ),
      ),
    );
  }
}
