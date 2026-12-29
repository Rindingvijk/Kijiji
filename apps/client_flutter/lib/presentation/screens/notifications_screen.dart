/// Master-Shell v2 Live Notifications Screen (`docs/design/DESIGN.md` §1.A & §4).
///
/// Shares the exact Deep Espresso (`#1E1512`) header curving into `#F7F1E8` Warm Paper.
/// Renders warm borderless notification cards backed by `AppRuntimeFacade.loadNotifications()`
/// when populated, or the transparent die-cut `assets/stickers/notifications_empty.png`
/// empty state when caught up.
///
/// Strictly Tier 3 (`DAG-03`): zero `dart:ffi`, `dart:io`, `lib/core/security/`,
/// or `rust_ffi_runtime_facade.dart`; strictly Stift icons only.

import 'package:flutter/services.dart' show SystemUiOverlayStyle;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/empty_state_sticker.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';

class NotificationsScreen extends StatelessWidget {
  const NotificationsScreen({
    super.key,
    required this.language,
    required this.communityShortName,
    required this.onExploreTownsquare,
    this.notifications = const <AppNotificationItem>[],
    this.onSelectNotification,
    this.onPayNotificationPaymentRequest,
    this.nowUnix,
  });

  final AppLanguage language;
  final String communityShortName;
  final VoidCallback onExploreTownsquare;
  final List<AppNotificationItem> notifications;
  final ValueChanged<AppNotificationItem>? onSelectNotification;
  final ValueChanged<AppNotificationItem>? onPayNotificationPaymentRequest;
  final int? nowUnix;

  static StiftIconId _iconForKind(AppNotificationKind kind) {
    switch (kind) {
      case AppNotificationKind.dm:
        return StiftIconId.chatBubble;
      case AppNotificationKind.groupMessage:
        return StiftIconId.people;
      case AppNotificationKind.townsquarePost:
        return StiftIconId.megaphone;
      case AppNotificationKind.eventRsvp:
        return StiftIconId.calendarCheck;
      case AppNotificationKind.merchantClaim:
        return StiftIconId.marketStall;
      case AppNotificationKind.classroom:
        return StiftIconId.graduationCap;
      case AppNotificationKind.walletPayment:
        return StiftIconId.bitcoin;
      case AppNotificationKind.moderationReport:
        return StiftIconId.shieldAlert;
    }
  }

  static Color _badgeBgForKind(AppNotificationKind kind) {
    switch (kind) {
      case AppNotificationKind.dm:
      case AppNotificationKind.groupMessage:
      case AppNotificationKind.townsquarePost:
        return KijijiTokens.surfacePaper;
      case AppNotificationKind.eventRsvp:
      case AppNotificationKind.classroom:
        return KijijiTokens.surfaceSunGold;
      case AppNotificationKind.merchantClaim:
      case AppNotificationKind.walletPayment:
        return KijijiTokens.statusPositiveTint;
      case AppNotificationKind.moderationReport:
        return KijijiTokens.statusCautionTint;
    }
  }

  static Color _badgeFgForKind(AppNotificationKind kind) {
    switch (kind) {
      case AppNotificationKind.dm:
      case AppNotificationKind.groupMessage:
      case AppNotificationKind.townsquarePost:
        return KijijiTokens.surfaceEspresso;
      case AppNotificationKind.eventRsvp:
      case AppNotificationKind.classroom:
        return KijijiTokens.surfaceEspresso;
      case AppNotificationKind.merchantClaim:
      case AppNotificationKind.walletPayment:
        return KijijiTokens.statusPositiveInk;
      case AppNotificationKind.moderationReport:
        return KijijiTokens.statusCaution;
    }
  }

  Widget _buildNotificationCard(
    BuildContext context,
    AppNotificationItem item,
  ) {
    final String relativeTime = formatFeedTimestamp(
      item.timestampUnix,
      nowUnix: nowUnix,
    );
    return BorderlessCard(
      padding: EdgeInsets.zero,
      child: InkWell(
        key: Key('notification_item_${item.id}'),
        borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
        onTap: () {
          final NavigatorState nav = Navigator.of(context);
          if (nav.canPop()) {
            nav.pop();
          }
          onSelectNotification?.call(item);
        },
        child: ConstrainedBox(
          constraints: const BoxConstraints(minHeight: 60),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.center,
              children: <Widget>[
                Container(
                  width: 40,
                  height: 40,
                  decoration: BoxDecoration(
                    color: _badgeBgForKind(item.kind),
                    borderRadius: BorderRadius.circular(14),
                  ),
                  child: Center(
                    child: KijijiStiftIcon(
                      _iconForKind(item.kind),
                      size: 20,
                      color: _badgeFgForKind(item.kind),
                    ),
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      Row(
                        children: <Widget>[
                          if (item.unread) ...<Widget>[
                            Container(
                              key: Key('notification_unread_dot_${item.id}'),
                              width: 7,
                              height: 7,
                              decoration: const BoxDecoration(
                                color: KijijiTokens.accentBitcoinInk,
                                shape: BoxShape.circle,
                              ),
                            ),
                            const SizedBox(width: 6),
                          ],
                          Expanded(
                            child: Text(
                              item.title,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 14,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.inkPrimary,
                              ),
                            ),
                          ),
                          const SizedBox(width: 8),
                          Text(
                            relativeTime,
                            style: const TextStyle(
                              fontSize: 11,
                              fontWeight: FontWeight.w600,
                              color: KijijiTokens.inkMuted,
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 3),
                      Text(
                        item.subtitle,
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 12.5,
                          height: 1.3,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                      if (item.hasPaymentRequest &&
                          onPayNotificationPaymentRequest != null) ...<Widget>[
                        const SizedBox(height: 8),
                        Align(
                          alignment: AlignmentDirectional.centerStart,
                          child: FilledButton.icon(
                            key: Key('notif_pay_btn_${item.id}'),
                            onPressed: () {
                              final NavigatorState nav = Navigator.of(context);
                              if (nav.canPop()) {
                                nav.pop();
                              }
                              onPayNotificationPaymentRequest!(item);
                            },
                            style: FilledButton.styleFrom(
                              backgroundColor: KijijiTokens.surfaceEspresso,
                              foregroundColor: const Color(0xFFFFFFFF),
                              minimumSize: const Size(44, 44),
                              padding: const EdgeInsets.symmetric(
                                horizontal: 14,
                                vertical: 8,
                              ),
                              shape: RoundedRectangleBorder(
                                borderRadius: BorderRadius.circular(12),
                              ),
                            ),
                            icon: const KijijiStiftIcon(
                              StiftIconId.bolt,
                              size: 15,
                              color: KijijiTokens.surfaceSunGold,
                            ),
                            label: Text(
                              item.paymentRequestSats != null
                                  ? '${AppStrings.t(language, 'pay_cta')} · ${formatGroupedInt(item.paymentRequestSats!)} sats'
                                  : AppStrings.t(language, 'pay_cta'),
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 12,
                                fontWeight: FontWeight.w800,
                                fontFeatures: KijijiTokens.tabularFigures,
                              ),
                            ),
                          ),
                        ),
                      ],
                    ],
                  ),
                ),
                const SizedBox(width: 8),
                const KijijiStiftIcon(
                  StiftIconId.chevronRight,
                  size: 16,
                  color: KijijiTokens.inkMuted,
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final double bottomSafe = effectiveBottomSafeInset(context);
    return Directionality(
      textDirection: language.textDirection,
      child: AnnotatedRegion<SystemUiOverlayStyle>(
        value: KijijiTokens.darkHeaderOverlayStyle,
        child: Scaffold(
          key: const Key('notifications_screen'),
          backgroundColor: KijijiTokens.surfaceEspresso,
          body: Column(
            children: <Widget>[
              SafeArea(
                bottom: false,
                child: Padding(
                  padding: const EdgeInsetsDirectional.fromSTEB(8, 8, 16, 16),
                  child: Row(
                    children: <Widget>[
                      IconButton(
                        key: const Key('notifications_back_btn'),
                        tooltip: AppStrings.t(language, 'back'),
                        constraints: const BoxConstraints(
                          minWidth: 44,
                          minHeight: 44,
                        ),
                        icon: const KijijiStiftIcon(
                          StiftIconId.arrowLeft,
                          color: Color(0xFFFFFFFF),
                        ),
                        onPressed: () => Navigator.of(context).pop(),
                      ),
                      const SizedBox(width: 4),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            Text(
                              AppStrings.tabLabel(language, 'notifications'),
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 18,
                                fontWeight: FontWeight.w800,
                                color: Color(0xFFFFFFFF),
                              ),
                            ),
                            const SizedBox(height: 2),
                            Text(
                              '$communityShortName · Private notifications',
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 12,
                                color: KijijiTokens.inkOnEspressoMuted,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ],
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
                    child: notifications.isEmpty
                        ? Center(
                            child: SingleChildScrollView(
                              padding: EdgeInsetsDirectional.fromSTEB(
                                0,
                                24,
                                0,
                                24 + bottomSafe,
                              ),
                              child: EmptyStateStickerView(
                                key: const Key(
                                  'notifications_empty_sticker_view',
                                ),
                                assetPath:
                                    'assets/stickers/notifications_empty.png',
                                title: AppStrings.t(language, 'all_caught_up'),
                                subtitle:
                                    'Private alerts for Bitcoin payments, local deals, and community events appear here — no message text ever leaves your community.',
                                ctaLabel: AppStrings.t(
                                  language,
                                  'explore_townsquare',
                                ),
                                ctaKey: const Key(
                                  'notifications_explore_townsquare_btn',
                                ),
                                onCtaPressed: () {
                                  Navigator.of(context).pop();
                                  onExploreTownsquare();
                                },
                              ),
                            ),
                          )
                        : ListView.separated(
                            key: const Key('notifications_list'),
                            padding: EdgeInsetsDirectional.fromSTEB(
                              16,
                              16,
                              16,
                              24 + bottomSafe,
                            ),
                            itemCount: notifications.length,
                            separatorBuilder: (BuildContext _, int __) =>
                                const SizedBox(height: 10),
                            itemBuilder: (BuildContext ctx, int idx) =>
                                _buildNotificationCard(
                              ctx,
                              notifications[idx],
                            ),
                          ),
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
