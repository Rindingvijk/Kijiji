/// Tab 6 Samsung-Style Settings Expandable Drawers (`ADR-0006` §11.2):
/// - `SettingsWalletSheet`: Currency, Quick-Zap & Advanced External Lightning Address
/// - `SettingsNotificationsSheet`: Master toggle, 5 categories, lockscreen privacy & Quiet Hours
/// - `SettingsPrivacySafetySheet`: Muted Users Unmute, International Media, Auto-Lock,
///   `FLAG_SECURE` Change Spend PIN, Lock App / Wipe Web Session, Leave Community &
///   double-confirmed Reset Device
/// - `SettingsAppAboutSheet`: Language switcher, version info & PII-free Copy Diagnostics
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, `dart:js_interop`,
/// `lib/core/security/`, or `rust_ffi_runtime_facade.dart` imports. Strictly Stift icons only.

import 'dart:typed_data';

import 'package:flutter/foundation.dart' show defaultTargetPlatform;
import 'package:flutter/services.dart' show Clipboard, ClipboardData;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/screen_security_controller.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/empty_state_sticker.dart';
import '../widgets/pin_numpad_sheet.dart';
import '../widgets/qr_code_view.dart';
import '../widgets/recovery_mnemonic_reveal_sheet.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';

/// Fixed `12px` field label positioned cleanly above settings text inputs (`P1-4`).
Widget _settingsFieldLabel(String text) {
  return Padding(
    padding: const EdgeInsets.only(bottom: 6),
    child: Text(
      text,
      style: const TextStyle(
        fontSize: 12,
        fontWeight: FontWeight.w700,
        color: KijijiTokens.inkSecondary,
      ),
    ),
  );
}

/// Modal dialog showing the user's public Kijiji ID (QR + canonical `npub1…` + Copy) (`P1-6`).
Future<void> showMyKijijiIdDialog({
  required BuildContext context,
  required AppRuntimeFacade facade,
  AppLanguage? language,
}) {
  final AppLanguage lang = resolveAppLanguage(context, language);
  final UserProfileModel own = facade.loadOwnProfile(isShop: false);
  final String canonicalNpub =
      ExternalMediaLinkSanitizer.encodeHex64ToNip19Npub(own.pubkey) ??
          own.pubkey;
  return showDialog<void>(
    context: context,
    builder: (BuildContext dialogContext) {
      return AlertDialog(
        key: const Key('my_kijiji_id_dialog'),
        backgroundColor: KijijiTokens.surfaceCardWhite,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(20)),
        title: Row(
          children: <Widget>[
            const KijijiStiftIcon(
              StiftIconId.idCard,
              size: 20,
              color: KijijiTokens.surfaceEspresso,
            ),
            const SizedBox(width: 8),
            Expanded(
              child: Text(
                AppStrings.t(lang, 'my_kijiji_id_title'),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(
                  fontSize: 16,
                  fontWeight: FontWeight.w800,
                  color: KijijiTokens.inkPrimary,
                ),
              ),
            ),
          ],
        ),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Text(
                AppStrings.t(lang, 'my_kijiji_id_subtitle'),
                style: const TextStyle(
                  fontSize: 12.5,
                  height: 1.4,
                  color: KijijiTokens.inkSecondary,
                ),
              ),
              const SizedBox(height: 14),
              Center(
                child: Container(
                  padding: const EdgeInsets.all(14),
                  decoration: BoxDecoration(
                    color: const Color(0xFFFFFFFF),
                    borderRadius: BorderRadius.circular(16),
                    border: Border.all(color: KijijiTokens.hairlineWarm),
                  ),
                  child: QrCodeView(
                    key: const Key('my_kijiji_id_qr'),
                    data: canonicalNpub,
                    size: 184,
                  ),
                ),
              ),
              const SizedBox(height: 12),
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: KijijiTokens.surfacePaper,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Directionality(
                  textDirection: TextDirection.ltr,
                  child: SelectableText(
                    canonicalNpub,
                    key: const Key('my_kijiji_id_npub_text'),
                    style: const TextStyle(
                      fontSize: 11.5,
                      fontFamily: 'monospace',
                      fontWeight: FontWeight.w700,
                      color: KijijiTokens.inkPrimary,
                    ),
                  ),
                ),
              ),
              const SizedBox(height: 14),
              FilledButton.icon(
                key: const Key('my_kijiji_id_copy_btn'),
                style: FilledButton.styleFrom(
                  minimumSize: const Size(double.infinity, 44),
                ),
                onPressed: () {
                  Clipboard.setData(ClipboardData(text: canonicalNpub))
                      .ignore();
                  ScaffoldMessenger.maybeOf(dialogContext)
                    ?..hideCurrentSnackBar()
                    ..showSnackBar(
                      SnackBar(
                        key: const Key('my_kijiji_id_copied_snackbar'),
                        content: Text(AppStrings.t(lang, 'id_copied_toast')),
                        behavior: SnackBarBehavior.floating,
                        duration: const Duration(seconds: 2),
                      ),
                    );
                },
                icon: const KijijiStiftIcon(
                  StiftIconId.copy,
                  size: 16,
                  color: Color(0xFFFFFFFF),
                ),
                label: Text(AppStrings.t(lang, 'copy_id_btn')),
              ),
            ],
          ),
        ),
        actions: <Widget>[
          TextButton(
            key: const Key('my_kijiji_id_close_btn'),
            style: TextButton.styleFrom(minimumSize: const Size(44, 44)),
            onPressed: () => Navigator.of(dialogContext).pop(),
            child: const Text('Close'),
          ),
        ],
      );
    },
  );
}

/// Inspectable non-secret Outbox Queue bottom sheet triggered from the top sync pill (`P1-7`).
Future<void> showOutboxQueueInspectorSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  VoidCallback? onChanged,
}) {
  return showExpandableCommunitySheet<void>(
    context: context,
    builder: (BuildContext _) => _OutboxQueueInspectorSheet(
      facade: facade,
      onChanged: onChanged,
    ),
  );
}

class _OutboxQueueInspectorSheet extends StatefulWidget {
  const _OutboxQueueInspectorSheet({
    required this.facade,
    this.onChanged,
  });

  final AppRuntimeFacade facade;
  final VoidCallback? onChanged;

  @override
  State<_OutboxQueueInspectorSheet> createState() =>
      _OutboxQueueInspectorSheetState();
}

class _OutboxQueueInspectorSheetState
    extends State<_OutboxQueueInspectorSheet> {
  bool _loading = true;
  List<OutboxQueueItem> _items = const <OutboxQueueItem>[];
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _load().ignore();
  }

  Future<void> _load() async {
    setState(() => _loading = true);
    try {
      final OutboxInspectResult res = await widget.facade.inspectOutboxQueue();
      if (!mounted) return;
      setState(() {
        _loading = false;
        _items = res.items;
      });
    } on Object {
      if (!mounted) return;
      setState(() {
        _loading = false;
        _items = const <OutboxQueueItem>[];
      });
    }
  }

  Future<void> _clearItem(String outboxId) async {
    final SimpleActionResult res = await widget.facade.clearOutboxItem(outboxId);
    if (!mounted) return;
    if (res.success) {
      widget.onChanged?.call();
      await _load();
    } else {
      setState(() {
        _statusMessage = friendlyWalletErrorMessage(
          resolveAppLanguage(context),
          res.errorCode,
        );
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final AppLanguage lang = resolveAppLanguage(context);
    return _ExpandableSettingsSheetFrame(
      sheetKey: const Key('outbox_queue_inspector_sheet'),
      closeButtonKey: const Key('outbox_queue_inspector_close_btn'),
      icon: StiftIconId.refresh,
      title: AppStrings.t(lang, 'outbox_queue_title'),
      subtitle: 'Pending relay publishes (zero message content shown)',
      initialExtent: 0.68,
      children: <Widget>[
        if (_statusMessage != null) ...<Widget>[
          Container(
            margin: const EdgeInsets.only(bottom: 10),
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: KijijiTokens.statusDangerTint,
              borderRadius: BorderRadius.circular(12),
            ),
            child: Text(
              _statusMessage!,
              style: const TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w700,
                color: KijijiTokens.statusDanger,
              ),
            ),
          ),
        ],
        if (_loading)
          const Padding(
            padding: EdgeInsets.symmetric(vertical: 28),
            child: Center(
              child: CircularProgressIndicator(
                strokeWidth: 2.2,
                color: KijijiTokens.surfaceEspresso,
              ),
            ),
          )
        else if (_items.isEmpty)
          BorderlessCard(
            key: const Key('outbox_queue_empty_card'),
            child: Row(
              children: <Widget>[
                const KijijiStiftIcon(
                  StiftIconId.verified,
                  size: 18,
                  color: KijijiTokens.statusPositiveInk,
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Text(
                    AppStrings.t(lang, 'outbox_queue_empty'),
                    style: const TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w700,
                      color: KijijiTokens.inkPrimary,
                    ),
                  ),
                ),
              ],
            ),
          )
        else
          ..._items.map((OutboxQueueItem item) {
            final bool isPublic =
                item.scope.toLowerCase().contains('public') ||
                    item.scope.toLowerCase().contains('international');
            final String scopeLabel = isPublic
                ? AppStrings.t(lang, 'outbox_public_label')
                : AppStrings.t(lang, 'outbox_local_label');
            return Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: BorderlessCard(
                key: Key('outbox_inspector_item_${item.outboxId}'),
                padding: const EdgeInsets.all(12),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.center,
                  children: <Widget>[
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            '$scopeLabel · kind:${item.kind} · ${item.attempts}x',
                            style: const TextStyle(
                              fontSize: 13,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.inkPrimary,
                              fontFeatures: KijijiTokens.tabularFigures,
                            ),
                          ),
                          if (item.relayHost.isNotEmpty) ...<Widget>[
                            const SizedBox(height: 2),
                            Directionality(
                              textDirection: TextDirection.ltr,
                              child: Text(
                                item.relayHost,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                  fontSize: 11.5,
                                  fontFamily: 'monospace',
                                  color: KijijiTokens.inkSecondary,
                                ),
                              ),
                            ),
                          ],
                          if (item.lastErrorCode != null &&
                              item.lastErrorCode!.trim().isNotEmpty) ...<Widget>[
                            const SizedBox(height: 3),
                            Text(
                              friendlyWalletErrorMessage(
                                lang,
                                item.lastErrorCode,
                              ),
                              style: const TextStyle(
                                fontSize: 11.5,
                                color: KijijiTokens.statusCaution,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                          ],
                        ],
                      ),
                    ),
                    const SizedBox(width: 8),
                    TextButton(
                      key: Key('outbox_inspector_clear_${item.outboxId}'),
                      style: TextButton.styleFrom(
                        minimumSize: const Size(44, 44),
                        foregroundColor: KijijiTokens.statusDanger,
                      ),
                      onPressed: () => _clearItem(item.outboxId).ignore(),
                      child: Text(AppStrings.t(lang, 'outbox_clear_item')),
                    ),
                  ],
                ),
              ),
            );
          }),
      ],
    );
  }
}

// =============================================================================
// Shared Expandable Samsung-Style Settings Sheet Frame
// =============================================================================

class _ExpandableSettingsSheetFrame extends StatefulWidget {
  const _ExpandableSettingsSheetFrame({
    required this.sheetKey,
    required this.closeButtonKey,
    required this.icon,
    required this.title,
    required this.subtitle,
    required this.children,
    this.initialExtent = 0.85,
  });

  final Key sheetKey;
  final Key closeButtonKey;
  final StiftIconId icon;
  final String title;
  final String subtitle;
  final List<Widget> children;
  final double initialExtent;

  @override
  State<_ExpandableSettingsSheetFrame> createState() =>
      _ExpandableSettingsSheetFrameState();
}

class _ExpandableSettingsSheetFrameState
    extends State<_ExpandableSettingsSheetFrame> {
  static const double _kMaxExtent = 1.0;
  late final ValueNotifier<double> _sheetExtentNotifier =
      ValueNotifier<double>(widget.initialExtent);

  @override
  void dispose() {
    _sheetExtentNotifier.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final double denom = (_kMaxExtent - widget.initialExtent).clamp(0.05, 1.0);
    final double padTop = MediaQuery.paddingOf(context).top;
    final double viewPadTop = MediaQuery.viewPaddingOf(context).top;
    final double topSafe = viewPadTop > padTop ? viewPadTop : padTop;
    final double bottomInset = MediaQuery.viewInsetsOf(context).bottom;
    final double bottomSafe = effectiveBottomSafeInset(context);

    return DraggableScrollableSheet(
      expand: false,
      initialChildSize: widget.initialExtent,
      minChildSize: 0.45,
      maxChildSize: _kMaxExtent,
      snap: false,
      builder: (BuildContext context, ScrollController scrollController) {
        final Widget listView = ListView(
          controller: scrollController,
          physics: const AlwaysScrollableScrollPhysics(),
          keyboardDismissBehavior: ScrollViewKeyboardDismissBehavior.onDrag,
          padding: EdgeInsets.fromLTRB(
            16,
            14,
            16,
            32 + bottomInset,
          ),
          children: widget.children,
        );

        return NotificationListener<DraggableScrollableNotification>(
          onNotification: (DraggableScrollableNotification n) {
            if ((n.extent - _sheetExtentNotifier.value).abs() > 0.004) {
              _sheetExtentNotifier.value = n.extent;
            }
            return false;
          },
          child: ValueListenableBuilder<double>(
            valueListenable: _sheetExtentNotifier,
            child: listView,
            builder: (BuildContext context, double extent, Widget? body) {
              final double expandProgress =
                  ((extent - widget.initialExtent) / denom).clamp(0.0, 1.0);
              final double topRadius =
                  KijijiTokens.sheetTopRadius * (1.0 - expandProgress);

              return Container(
                key: widget.sheetKey,
                decoration: BoxDecoration(
                  color: KijijiTokens.surfacePaper,
                  borderRadius: BorderRadius.vertical(
                    top: Radius.circular(topRadius),
                  ),
                  boxShadow: KijijiTokens.cardShadow,
                ),
                child: ClipRRect(
                  borderRadius: BorderRadius.vertical(
                    top: Radius.circular(topRadius),
                  ),
                  child: Column(
                    children: <Widget>[
                      Container(
                        color: KijijiTokens.surfaceCardWhite,
                        padding: EdgeInsets.fromLTRB(
                          16,
                          (topSafe * expandProgress) + 10,
                          12,
                          12,
                        ),
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            Container(
                              width: 40,
                              height: 4,
                              margin: const EdgeInsets.only(bottom: 10),
                              decoration: BoxDecoration(
                                color: KijijiTokens.inkMuted.withValues(
                                  alpha: 0.35,
                                ),
                                borderRadius: BorderRadius.circular(999),
                              ),
                            ),
                            Row(
                              children: <Widget>[
                                Container(
                                  width: 38,
                                  height: 38,
                                  decoration: BoxDecoration(
                                    color: KijijiTokens.surfacePaper,
                                    borderRadius: BorderRadius.circular(12),
                                  ),
                                  child: Center(
                                    child: KijijiStiftIcon(
                                      widget.icon,
                                      size: 20,
                                      color: KijijiTokens.surfaceEspresso,
                                    ),
                                  ),
                                ),
                                const SizedBox(width: 10),
                                Expanded(
                                  child: Column(
                                    crossAxisAlignment:
                                        CrossAxisAlignment.start,
                                    children: <Widget>[
                                      Text(
                                        widget.title,
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                        style: const TextStyle(
                                          fontSize: 16.5,
                                          fontWeight: FontWeight.w800,
                                          color: KijijiTokens.inkPrimary,
                                        ),
                                      ),
                                      const SizedBox(height: 1),
                                      Text(
                                        widget.subtitle,
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                        style: const TextStyle(
                                          fontSize: 12,
                                          color: KijijiTokens.inkSecondary,
                                        ),
                                      ),
                                    ],
                                  ),
                                ),
                                IconButton(
                                  key: widget.closeButtonKey,
                                  tooltip: 'Close',
                                  onPressed: () => Navigator.of(context).pop(),
                                  icon: const KijijiStiftIcon(
                                    StiftIconId.close,
                                    size: 20,
                                    color: KijijiTokens.inkSecondary,
                                  ),
                                ),
                              ],
                            ),
                          ],
                        ),
                      ),
                      const Divider(
                        height: 1,
                        color: KijijiTokens.surfaceCappuccino,
                      ),
                      Expanded(child: body!),
                      if (bottomSafe > 0)
                        SizedBox(
                          key: const Key('settings_sheet_bottom_safe_inset'),
                          height: bottomSafe,
                        ),
                    ],
                  ),
                ),
              );
            },
          ),
        );
      },
    );
  }
}

// =============================================================================
// 1. Settings -> Wallet Drawer
// =============================================================================

Future<void> showSettingsWalletSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required HomeSnapshot snapshot,
  required String activeCommunityCurrency,
  required bool isWebSurface,
  VoidCallback? onStateChanged,
  ScreenSecurityController? screenSecurity,
  AppLanguage? language,
}) {
  return showExpandableCommunitySheet<void>(
    context: context,
    builder: (BuildContext _) => SettingsWalletSheet(
      facade: facade,
      snapshot: snapshot,
      activeCommunityCurrency: activeCommunityCurrency,
      isWebSurface: isWebSurface,
      onStateChanged: onStateChanged,
      screenSecurity: screenSecurity,
      language: language,
    ),
  );
}

class SettingsWalletSheet extends StatelessWidget {
  const SettingsWalletSheet({
    super.key,
    required this.facade,
    required this.snapshot,
    required this.activeCommunityCurrency,
    required this.isWebSurface,
    this.onStateChanged,
    this.screenSecurity,
    this.language,
  });

  final AppRuntimeFacade facade;
  final HomeSnapshot snapshot;
  final String activeCommunityCurrency;
  final bool isWebSurface;
  final VoidCallback? onStateChanged;
  final ScreenSecurityController? screenSecurity;
  final AppLanguage? language;

  @override
  Widget build(BuildContext context) {
    return _ExpandableSettingsSheetFrame(
      sheetKey: const Key('settings_wallet_sheet'),
      closeButtonKey: const Key('settings_wallet_close_btn'),
      icon: StiftIconId.wallet,
      title: 'Wallet',
      subtitle: 'Display currency, Quick-Zap & external Lightning Address',
      children: <Widget>[
        _WalletPreferencesCard(
          facade: facade,
          snapshot: snapshot,
          activeCommunityCurrency: activeCommunityCurrency,
          initiallyExpanded: true,
          onStateChanged: onStateChanged,
        ),
        const SizedBox(height: 12),
        _AdvancedWalletSettingsCard(
          facade: facade,
          snapshot: snapshot,
          isWebSurface: isWebSurface,
          onStateChanged: onStateChanged,
          screenSecurity: screenSecurity,
          language: language,
        ),
      ],
    );
  }
}

// =============================================================================
// 2. Settings -> Notifications Drawer
// =============================================================================

Future<void> showSettingsNotificationsSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  VoidCallback? onStateChanged,
}) {
  return showExpandableCommunitySheet<void>(
    context: context,
    builder: (BuildContext _) => SettingsNotificationsSheet(
      facade: facade,
      onStateChanged: onStateChanged,
    ),
  );
}

class SettingsNotificationsSheet extends StatefulWidget {
  const SettingsNotificationsSheet({
    super.key,
    required this.facade,
    this.onStateChanged,
  });

  final AppRuntimeFacade facade;
  final VoidCallback? onStateChanged;

  @override
  State<SettingsNotificationsSheet> createState() =>
      _SettingsNotificationsSheetState();
}

class _SettingsNotificationsSheetState
    extends State<SettingsNotificationsSheet> {
  late SettingsPreferencesModel _prefs;

  @override
  void initState() {
    super.initState();
    _prefs = widget.facade.loadSettingsPreferences();
  }

  void _update({
    bool? notificationsEnabled,
    bool? notifyChats,
    bool? notifyPayments,
    bool? notifyAnnouncements,
    bool? notifyMarket,
    bool? notifyClassroom,
    bool? hideLockscreenPreview,
    bool? quietHoursEnabled,
    int? quietStartHour,
    int? quietEndHour,
  }) {
    final SettingsPreferencesModel updated =
        widget.facade.updateSettingsPreferences(
      notificationsEnabled: notificationsEnabled,
      notifyChats: notifyChats,
      notifyPayments: notifyPayments,
      notifyAnnouncements: notifyAnnouncements,
      notifyMarket: notifyMarket,
      notifyClassroom: notifyClassroom,
      hideLockscreenPreview: hideLockscreenPreview,
      quietHoursEnabled: quietHoursEnabled,
      quietStartHour: quietStartHour,
      quietEndHour: quietEndHour,
    );
    setState(() => _prefs = updated);
    widget.onStateChanged?.call();
  }

  String _formatHour(int h) => '${(h % 24).toString().padLeft(2, '0')}:00';

  @override
  Widget build(BuildContext context) {
    final bool masterOn = _prefs.notificationsEnabled;
    return _ExpandableSettingsSheetFrame(
      sheetKey: const Key('settings_notifications_sheet'),
      closeButtonKey: const Key('settings_notifications_close_btn'),
      icon: StiftIconId.bell,
      title: 'Notifications',
      subtitle: 'Categories, lockscreen privacy & Quiet Hours',
      children: <Widget>[
        BorderlessCard(
          padding: const EdgeInsets.symmetric(vertical: 4),
          child: SwitchListTile(
            key: const Key('settings_notif_master_switch'),
            title: const Text(
              'Allow Notifications',
              style: TextStyle(
                fontSize: 14,
                fontWeight: FontWeight.w800,
                color: KijijiTokens.inkPrimary,
              ),
            ),
            subtitle: Text(
              masterOn
                  ? 'Receive local alerts for selected categories'
                  : 'All notifications paused',
              style: const TextStyle(
                fontSize: 12,
                color: KijijiTokens.inkSecondary,
              ),
            ),
            value: masterOn,
            onChanged: (bool v) => _update(notificationsEnabled: v),
          ),
        ),
        const SizedBox(height: 12),
        const Padding(
          padding: EdgeInsets.only(left: 4, bottom: 6),
          child: Text(
            'CATEGORIES',
            style: TextStyle(
              fontSize: 11,
              fontWeight: FontWeight.w800,
              letterSpacing: 0.7,
              color: KijijiTokens.inkMuted,
            ),
          ),
        ),
        BorderlessCard(
          padding: const EdgeInsets.symmetric(vertical: 2),
          child: Column(
            children: <Widget>[
              _buildCategoryToggle(
                key: const Key('settings_notif_chats'),
                icon: StiftIconId.chatBubble,
                title: 'Chats & Direct Messages',
                subtitle: 'Private E2EE DMs and joined group messages',
                value: _prefs.notifyChats,
                enabled: masterOn,
                onChanged: (bool v) => _update(notifyChats: v),
              ),
              const Divider(height: 1, indent: 16, endIndent: 16),
              _buildCategoryToggle(
                key: const Key('settings_notif_payments'),
                icon: StiftIconId.bitcoin,
                title: 'Bitcoin Payments & Zaps',
                subtitle: 'Incoming payments, zaps & shop receipts',
                value: _prefs.notifyPayments,
                enabled: masterOn,
                onChanged: (bool v) => _update(notifyPayments: v),
              ),
              const Divider(height: 1, indent: 16, endIndent: 16),
              _buildCategoryToggle(
                key: const Key('settings_notif_announcements'),
                icon: StiftIconId.megaphone,
                title: 'Announcements & Events',
                subtitle: 'Pinned community notices and RSVP reminders',
                value: _prefs.notifyAnnouncements,
                enabled: masterOn,
                onChanged: (bool v) => _update(notifyAnnouncements: v),
              ),
              const Divider(height: 1, indent: 16, endIndent: 16),
              _buildCategoryToggle(
                key: const Key('settings_notif_market'),
                icon: StiftIconId.marketStall,
                title: 'Market & Shop Inquiries',
                subtitle: 'Questions about listings and local deals',
                value: _prefs.notifyMarket,
                enabled: masterOn,
                onChanged: (bool v) => _update(notifyMarket: v),
              ),
              const Divider(height: 1, indent: 16, endIndent: 16),
              _buildCategoryToggle(
                key: const Key('settings_notif_classroom'),
                icon: StiftIconId.graduationCap,
                title: 'Classroom & Certificates',
                subtitle: 'New lessons and quiz certificates',
                value: _prefs.notifyClassroom,
                enabled: masterOn,
                onChanged: (bool v) => _update(notifyClassroom: v),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        const Padding(
          padding: EdgeInsets.only(left: 4, bottom: 6),
          child: Text(
            'LOCKSCREEN & QUIET HOURS',
            style: TextStyle(
              fontSize: 11,
              fontWeight: FontWeight.w800,
              letterSpacing: 0.7,
              color: KijijiTokens.inkMuted,
            ),
          ),
        ),
        BorderlessCard(
          padding: const EdgeInsets.symmetric(vertical: 2),
          child: Column(
            children: <Widget>[
              SwitchListTile(
                key: const Key('settings_notif_hide_preview'),
                secondary: const KijijiStiftIcon(
                  StiftIconId.eyeOff,
                  size: 19,
                  color: KijijiTokens.surfaceEspresso,
                ),
                title: const Text(
                  'Hide Lockscreen Preview',
                  style: TextStyle(
                    fontSize: 13.5,
                    fontWeight: FontWeight.w700,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                subtitle: const Text(
                  'Hide sender names, message text & sat amounts on lockscreen',
                  style: TextStyle(
                    fontSize: 11.5,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
                value: _prefs.hideLockscreenPreview,
                onChanged: (bool v) => _update(hideLockscreenPreview: v),
              ),
              const Divider(height: 1, indent: 16, endIndent: 16),
              SwitchListTile(
                key: const Key('settings_notif_quiet_hours'),
                secondary: const KijijiStiftIcon(
                  StiftIconId.moon,
                  size: 19,
                  color: KijijiTokens.surfaceEspresso,
                ),
                title: const Text(
                  'Quiet Hours',
                  style: TextStyle(
                    fontSize: 13.5,
                    fontWeight: FontWeight.w700,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                subtitle: Text(
                  _prefs.quietHoursEnabled
                      ? 'Silent from ${_formatHour(_prefs.quietStartHour)} to ${_formatHour(_prefs.quietEndHour)}'
                      : 'Mute non-urgent alerts overnight',
                  style: const TextStyle(
                    fontSize: 11.5,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
                value: _prefs.quietHoursEnabled,
                onChanged: masterOn
                    ? (bool v) => _update(quietHoursEnabled: v)
                    : null,
              ),
              if (_prefs.quietHoursEnabled) ...<Widget>[
                const Divider(height: 1, indent: 16, endIndent: 16),
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 10, 16, 14),
                  child: Row(
                    children: <Widget>[
                      Expanded(
                        child: _HourStepperTile(
                          tileKey: const Key('settings_notif_quiet_start'),
                          label: 'Start',
                          valueLabel: _formatHour(_prefs.quietStartHour),
                          onStepBackward: () => _update(
                            quietStartHour: (_prefs.quietStartHour + 23) % 24,
                          ),
                          onStepForward: () => _update(
                            quietStartHour: (_prefs.quietStartHour + 1) % 24,
                          ),
                        ),
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: _HourStepperTile(
                          tileKey: const Key('settings_notif_quiet_end'),
                          label: 'End',
                          valueLabel: _formatHour(_prefs.quietEndHour),
                          onStepBackward: () => _update(
                            quietEndHour: (_prefs.quietEndHour + 23) % 24,
                          ),
                          onStepForward: () => _update(
                            quietEndHour: (_prefs.quietEndHour + 1) % 24,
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
      ],
    );
  }

  Widget _buildCategoryToggle({
    required Key key,
    required StiftIconId icon,
    required String title,
    required String subtitle,
    required bool value,
    required bool enabled,
    required ValueChanged<bool> onChanged,
  }) {
    return SwitchListTile(
      key: key,
      secondary: KijijiStiftIcon(
        icon,
        size: 19,
        color: enabled ? KijijiTokens.surfaceEspresso : KijijiTokens.inkMuted,
      ),
      title: Text(
        title,
        style: TextStyle(
          fontSize: 13.5,
          fontWeight: FontWeight.w700,
          color: enabled ? KijijiTokens.inkPrimary : KijijiTokens.inkMuted,
        ),
      ),
      subtitle: Text(
        subtitle,
        style: const TextStyle(
          fontSize: 11.5,
          color: KijijiTokens.inkSecondary,
        ),
      ),
      value: value,
      onChanged: enabled ? onChanged : null,
    );
  }
}

class _HourStepperTile extends StatelessWidget {
  const _HourStepperTile({
    required this.tileKey,
    required this.label,
    required this.valueLabel,
    required this.onStepBackward,
    required this.onStepForward,
  });

  final Key tileKey;
  final String label;
  final String valueLabel;
  final VoidCallback onStepBackward;
  final VoidCallback onStepForward;

  @override
  Widget build(BuildContext context) {
    return Container(
      key: tileKey,
      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 6),
      decoration: BoxDecoration(
        color: KijijiTokens.surfacePaper,
        borderRadius: BorderRadius.circular(14),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 4),
            child: Text(
              label,
              style: const TextStyle(
                fontSize: 11,
                fontWeight: FontWeight.w700,
                color: KijijiTokens.inkMuted,
              ),
            ),
          ),
          const SizedBox(height: 2),
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: <Widget>[
              SizedBox(
                width: 44,
                height: 44,
                child: Material(
                  color: Colors.transparent,
                  child: InkWell(
                    onTap: onStepBackward,
                    customBorder: const CircleBorder(),
                    child: const Center(
                      child: KijijiStiftIcon(
                        StiftIconId.chevronLeft,
                        size: 16,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                    ),
                  ),
                ),
              ),
              Flexible(
                child: Text(
                  valueLabel,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 14,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                    fontFeatures: <FontFeature>[FontFeature.tabularFigures()],
                  ),
                ),
              ),
              SizedBox(
                width: 44,
                height: 44,
                child: Material(
                  color: Colors.transparent,
                  child: InkWell(
                    onTap: onStepForward,
                    customBorder: const CircleBorder(),
                    child: const Center(
                      child: KijijiStiftIcon(
                        StiftIconId.chevronRight,
                        size: 16,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                    ),
                  ),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

// =============================================================================
// 3. Settings -> Privacy & Safety Drawer
// =============================================================================

Future<void> showSettingsPrivacySafetySheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required HomeSnapshot snapshot,
  required bool isWebSurface,
  CommunitySummaryModel? activeCommunity,
  VoidCallback? onStateChanged,
  VoidCallback? onOpenBackupQuiz,
  VoidCallback? onLockAppRequested,
  VoidCallback? onLockAndWipeWebSession,
  VoidCallback? onCommunityLeft,
  Future<void> Function()? onResetToOnboarding,
}) {
  return showExpandableCommunitySheet<void>(
    context: context,
    builder: (BuildContext _) => SettingsPrivacySafetySheet(
      facade: facade,
      snapshot: snapshot,
      isWebSurface: isWebSurface,
      activeCommunity: activeCommunity,
      onStateChanged: onStateChanged,
      onOpenBackupQuiz: onOpenBackupQuiz,
      onLockAppRequested: onLockAppRequested,
      onLockAndWipeWebSession: onLockAndWipeWebSession,
      onCommunityLeft: onCommunityLeft,
      onResetToOnboarding: onResetToOnboarding,
    ),
  );
}

class SettingsPrivacySafetySheet extends StatefulWidget {
  const SettingsPrivacySafetySheet({
    super.key,
    required this.facade,
    required this.snapshot,
    required this.isWebSurface,
    this.activeCommunity,
    this.onStateChanged,
    this.onOpenBackupQuiz,
    this.onLockAppRequested,
    this.onLockAndWipeWebSession,
    this.onCommunityLeft,
    this.onResetToOnboarding,
  });

  final AppRuntimeFacade facade;
  final HomeSnapshot snapshot;
  final bool isWebSurface;
  final CommunitySummaryModel? activeCommunity;
  final VoidCallback? onStateChanged;
  final VoidCallback? onOpenBackupQuiz;
  final VoidCallback? onLockAppRequested;
  final VoidCallback? onLockAndWipeWebSession;
  final VoidCallback? onCommunityLeft;
  final Future<void> Function()? onResetToOnboarding;

  @override
  State<SettingsPrivacySafetySheet> createState() =>
      _SettingsPrivacySafetySheetState();
}

class _SettingsPrivacySafetySheetState
    extends State<SettingsPrivacySafetySheet> {
  static const List<({int seconds, String label})> _autoLockOptions =
      <({int seconds, String label})>[
    (seconds: 60, label: '1 min'),
    (seconds: 300, label: '5 min'),
    (seconds: 900, label: '15 min'),
  ];

  late SettingsPreferencesModel _prefs;
  List<String> _mutedPubkeys = const <String>[];
  Map<String, String> _mutedLabels = const <String, String>{};
  bool _isResetting = false;
  String? _statusMessage;
  bool _statusIsError = false;
  bool _biometricAvailable = false;
  bool _biometricEnrolled = false;
  bool _biometricInvalidated = false;
  bool _biometricBusy = false;
  List<OutboxQueueItem> _outboxItems = const <OutboxQueueItem>[];
  bool _outboxExpanded = false;
  bool _outboxLoading = false;

  @override
  void initState() {
    super.initState();
    try {
      _prefs = widget.facade.loadSettingsPreferences();
    } on StateError {
      _prefs = SettingsPreferencesModel.defaults;
    }
    _biometricInvalidated =
        BiometricAuthBridge.shared.hasInvalidationNotice(ProfileSlot.personal);
    if (!widget.isWebSurface) {
      _loadBiometricState().ignore();
    }
    _refreshMutedUsers();
  }

  Future<void> _loadBiometricState() async {
    final bool avail = await BiometricAuthBridge.shared
        .isBiometricAvailable(isWebSurface: widget.isWebSurface);
    if (!mounted) return;
    bool enrolled = false;
    if (avail) {
      enrolled = await BiometricAuthBridge.shared.hasEnrolledBiometricPin(
        slot: ProfileSlot.personal,
        isWebSurface: widget.isWebSurface,
      );
    }
    if (!mounted) return;
    setState(() {
      _biometricAvailable = avail;
      _biometricEnrolled = enrolled;
      _biometricInvalidated = BiometricAuthBridge.shared
          .hasInvalidationNotice(ProfileSlot.personal);
    });
  }

  Future<void> _toggleBiometricUnlock(bool enable) async {
    if (_biometricBusy || widget.isWebSurface) return;
    final AppLanguage lang = resolveAppLanguage(context);
    if (!enable) {
      setState(() => _biometricBusy = true);
      await BiometricAuthBridge.shared.wipeBiometricPin(ProfileSlot.personal);
      if (!mounted) return;
      setState(() {
        _biometricEnrolled = false;
        _biometricInvalidated = false;
        _biometricBusy = false;
        _statusMessage = 'Biometric unlock turned off.';
        _statusIsError = false;
      });
      return;
    }

    // SEC-SJ-01: Require live Rust Spend PIN verification BEFORE biometric enrollment!
    setState(() => _biometricBusy = true);
    bool enrolledOk = false;
    String? failMsg;
    try {
      final SpendPinNumpadResult? pinOutcome = await showSpendPinNumpadSheet(
        context: context,
        facade: widget.facade,
        slot: ProfileSlot.personal,
        title: AppStrings.t(lang, 'biometric_unlock_title'),
        subtitle: 'Confirm your Spend PIN to enable hardware biometric unlock.',
        allowBiometrics: false,
        onSubmitPinBytes: (Uint8List pinBytes) async {
          final BiometricActionResult bioRes = await BiometricAuthBridge.shared
              .enrollWithLivePinVerification(
            facade: widget.facade,
            slot: ProfileSlot.personal,
            pinBytes: pinBytes,
          );
          if (bioRes.success) {
            enrolledOk = true;
            return const WalletOperationResult(
              success: true,
              message: 'Biometric unlock enabled.',
            );
          }
          failMsg = bioRes.cancelled ? null : bioRes.message;
          return WalletOperationResult(
            success: false,
            errorCode: bioRes.cancelled
                ? 'BIOMETRIC_CANCELED'
                : (bioRes.errorCode ?? 'PIN_LOCKED_COOLDOWN'),
            message: bioRes.message,
          );
        },
      );
      if (pinOutcome != null && pinOutcome.unlocked) {
        enrolledOk = true;
      }
    } finally {
      if (mounted) {
        setState(() {
          _biometricBusy = false;
          if (enrolledOk) {
            _biometricEnrolled = true;
            _biometricInvalidated = false;
            _statusMessage = 'Biometric unlock enabled.';
            _statusIsError = false;
          } else if (failMsg != null) {
            _statusMessage = failMsg;
            _statusIsError = true;
          }
        });
      }
    }
  }

  Future<void> _loadOutboxQueue() async {
    if (_outboxLoading) return;
    setState(() => _outboxLoading = true);
    try {
      final OutboxInspectResult res = await widget.facade.inspectOutboxQueue();
      if (!mounted) return;
      setState(() {
        _outboxItems = res.items;
        _outboxLoading = false;
      });
    } on Object {
      if (!mounted) return;
      setState(() => _outboxLoading = false);
    }
  }

  Future<void> _clearOutboxItem(String outboxId) async {
    final SimpleActionResult res = await widget.facade.clearOutboxItem(outboxId);
    if (!mounted) return;
    setState(() {
      if (res.success) {
        _outboxItems = _outboxItems
            .where((OutboxQueueItem it) => it.outboxId != outboxId)
            .toList(growable: false);
      }
      _statusMessage = res.message;
      _statusIsError = !res.success;
    });
    widget.onStateChanged?.call();
  }

  void _refreshMutedUsers() {
    if (_isResetting) return;
    try {
      final List<String> sorted = widget.facade.loadMutedPubkeys().toList()
        ..sort();
      final Map<String, String> labels = <String, String>{};
      for (final String pk in sorted) {
        try {
          final UserProfileModel? prof = widget.facade.loadPublicProfile(pk);
          labels[pk] = (prof != null && prof.displayName.trim().isNotEmpty)
              ? prof.displayName.trim()
              : _shortPubkey(pk);
        } on StateError {
          labels[pk] = _shortPubkey(pk);
        }
      }
      _mutedPubkeys = List<String>.unmodifiable(sorted);
      _mutedLabels = Map<String, String>.unmodifiable(labels);
    } on StateError {
      // Facade has been disposed during Reset Device modal-close animation.
    }
  }

  void _setAutoLock(int seconds) {
    if (_isResetting) return;
    final SettingsPreferencesModel updated =
        widget.facade.updateSettingsPreferences(autoLockSeconds: seconds);
    setState(() {
      _prefs = updated;
      _statusMessage = 'Auto-Lock set to ${seconds ~/ 60} min.';
      _statusIsError = false;
    });
    widget.onStateChanged?.call();
  }

  void _toggleLockScreenQuickPay(bool enabled) {
    if (_isResetting || widget.isWebSurface) return;
    final SettingsPreferencesModel updated = widget.facade
        .updateSettingsPreferences(lockScreenQuickPayEnabled: enabled);
    setState(() {
      _prefs = updated;
      _statusMessage = null;
      _statusIsError = false;
    });
    widget.onStateChanged?.call();
  }

  void _unmutePubkey(String pubkey) {
    if (_isResetting) return;
    widget.facade.toggleMutePubkey(pubkey: pubkey, muted: false);
    setState(() {
      _refreshMutedUsers();
      _statusMessage = 'Account unmuted.';
      _statusIsError = false;
    });
    widget.onStateChanged?.call();
  }

  Future<void> _openChangeSpendPinDialog() async {
    final SimpleActionResult? res = await showDialog<SimpleActionResult>(
      context: context,
      builder: (BuildContext _) => _ChangeSpendPinDialog(
        facade: widget.facade,
        hasShopVault: widget.snapshot.hasShopVault,
      ),
    );
    if (!mounted || res == null) return;
    setState(() {
      _statusMessage = res.message;
      _statusIsError = !res.success;
      if (res.success) {
        // LOW-SJ-W1-03: Reflect wiped biometric credentials immediately in the Settings toggle!
        _biometricEnrolled = false;
        _biometricInvalidated = false;
      }
    });
    if (res.success) {
      widget.onStateChanged?.call();
    }
  }

  Future<void> _confirmLeaveCommunity() async {
    final String communityName =
        widget.activeCommunity?.shortName ?? widget.snapshot.communityShortName;
    final bool? confirmed = await showDialog<bool>(
      context: context,
      builder: (BuildContext dialogContext) {
        return AlertDialog(
          key: const Key('settings_leave_community_dialog'),
          backgroundColor: KijijiTokens.surfaceCardWhite,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(20),
          ),
          title: Text(
            'Leave $communityName?',
            style: const TextStyle(
              fontSize: 16,
              fontWeight: FontWeight.w800,
              color: KijijiTokens.inkPrimary,
            ),
          ),
          content: const Text(
            'Your local community chats, feed cache, and membership for this community will be cleared. Your Bitcoin wallet and Permanent Kijiji Lightning Address remain 100% yours.',
            style: TextStyle(
              fontSize: 13,
              height: 1.4,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(false),
              child: const Text('Cancel'),
            ),
            FilledButton(
              key: const Key('settings_leave_community_confirm_btn'),
              style: FilledButton.styleFrom(
                backgroundColor: KijijiTokens.statusCaution,
                foregroundColor: const Color(0xFFFFFFFF),
              ),
              onPressed: () => Navigator.of(dialogContext).pop(true),
              child: const Text('Leave Community'),
            ),
          ],
        );
      },
    );
    if (!mounted || confirmed != true) return;
    final SimpleActionResult res = widget.facade.leaveActiveCommunity();
    if (!res.success) {
      setState(() {
        _statusMessage = friendlyWalletErrorMessage(
          resolveAppLanguage(context),
          res.errorCode,
        );
        _statusIsError = true;
      });
      return;
    }
    Navigator.of(context).pop();
    widget.onStateChanged?.call();
    widget.onCommunityLeft?.call();
  }

  Future<void> _confirmResetDevice() async {
    if (_isResetting) return;
    final SimpleActionResult? res = await showDialog<SimpleActionResult>(
      context: context,
      builder: (BuildContext _) => _ResetDeviceDialog(facade: widget.facade),
    );
    if (!mounted || res == null) return;
    if (!res.success) {
      setState(() {
        _statusMessage = friendlyWalletErrorMessage(
          resolveAppLanguage(context),
          res.errorCode,
        );
        _statusIsError = true;
      });
      return;
    }
    _isResetting = true;
    final Future<void> Function()? resetCallback = widget.onResetToOnboarding;
    final VoidCallback? onChanged = widget.onStateChanged;
    final NavigatorState nav = Navigator.of(context);
    if (nav.canPop()) {
      nav.pop();
    }
    if (resetCallback != null) {
      await resetCallback();
    } else {
      onChanged?.call();
    }
  }

  String _shortPubkey(String pubkey) {
    final String clean = pubkey.trim();
    if (clean.length <= 16) return clean;
    return '${clean.substring(0, 8)}...${clean.substring(clean.length - 6)}';
  }

  @override
  Widget build(BuildContext context) {
    final List<String> mutedPubkeys = _mutedPubkeys;

    return _ExpandableSettingsSheetFrame(
      sheetKey: const Key('settings_privacy_safety_sheet'),
      closeButtonKey: const Key('settings_privacy_safety_close_btn'),
      icon: StiftIconId.shield,
      title: 'Privacy & Safety',
      subtitle: 'Muted users, International media, PIN & Danger Zone',
      initialExtent: 0.86,
      children: <Widget>[
        // Compact Verified Sovereign Backup Card inside Privacy & Safety (`P1-6`)
        if (widget.snapshot.isWalletUnlocked &&
            widget.onOpenBackupQuiz != null) ...<Widget>[
          BorderlessCard(
            key: const Key('settings_sovereign_backup_card'),
            color: KijijiTokens.statusPositiveTint,
            padding: const EdgeInsets.all(12),
            child: Row(
              children: <Widget>[
                const KijijiStiftIcon(
                  StiftIconId.verified,
                  size: 20,
                  color: KijijiTokens.statusPositiveInk,
                ),
                const SizedBox(width: 10),
                const Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        'Sovereign Backup Verified',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 13.5,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.statusPositiveInk,
                        ),
                      ),
                      SizedBox(height: 2),
                      Text(
                        'Self-custody active · Recovery card ready.',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 11.5,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 8),
                OutlinedButton(
                  key: const Key('open_backup_quiz_btn'),
                  onPressed: () {
                    Navigator.of(context).pop();
                    widget.onOpenBackupQuiz!();
                  },
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(44, 44),
                    backgroundColor: KijijiTokens.surfaceCardWhite,
                    side: BorderSide.none,
                    padding: const EdgeInsets.symmetric(
                      horizontal: 10,
                      vertical: 8,
                    ),
                  ),
                  child: const Text(
                    'Recovery Card',
                    style: TextStyle(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w800,
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),
        ],
        if (_statusMessage != null) ...<Widget>[
          Container(
            key: const Key('settings_privacy_status_banner'),
            margin: const EdgeInsets.only(bottom: 12),
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: _statusIsError
                  ? KijijiTokens.statusDangerTint
                  : KijijiTokens.statusPositiveTint,
              borderRadius: BorderRadius.circular(12),
            ),
            child: Text(
              _statusMessage!,
              style: TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w700,
                color: _statusIsError
                    ? KijijiTokens.statusDanger
                    : KijijiTokens.statusPositiveInk,
              ),
            ),
          ),
        ],

        // 1. Muted Users
        BorderlessCard(
          key: const Key('settings_muted_users_section'),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Row(
                children: <Widget>[
                  const KijijiStiftIcon(
                    StiftIconId.volumeOff,
                    size: 18,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'Muted Users (${mutedPubkeys.length})',
                      style: const TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              if (mutedPubkeys.isEmpty)
                const Text(
                  'No muted accounts. Mute someone from any post or profile menu to hide their posts and replies.',
                  style: TextStyle(
                    fontSize: 12,
                    height: 1.38,
                    color: KijijiTokens.inkSecondary,
                  ),
                )
              else
                Column(
                  children: mutedPubkeys.map((String pk) {
                    final String label = _mutedLabels[pk] ?? _shortPubkey(pk);
                    return Padding(
                      padding: const EdgeInsets.only(top: 6),
                      child: Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 10,
                          vertical: 8,
                        ),
                        decoration: BoxDecoration(
                          color: KijijiTokens.surfacePaper,
                          borderRadius: BorderRadius.circular(12),
                        ),
                        child: Row(
                          children: <Widget>[
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: <Widget>[
                                  Text(
                                    label,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(
                                      fontSize: 13,
                                      fontWeight: FontWeight.w700,
                                      color: KijijiTokens.inkPrimary,
                                    ),
                                  ),
                                  Text(
                                    _shortPubkey(pk),
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(
                                      fontSize: 11,
                                      fontFamily: 'monospace',
                                      color: KijijiTokens.inkMuted,
                                    ),
                                  ),
                                ],
                              ),
                            ),
                            const SizedBox(width: 8),
                            OutlinedButton(
                              key: Key('settings_unmute_$pk'),
                              onPressed: () => _unmutePubkey(pk),
                              style: OutlinedButton.styleFrom(
                                minimumSize: const Size(44, 34),
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 12,
                                ),
                              ),
                              child: const Text(
                                'Unmute',
                                style: TextStyle(
                                  fontSize: 12,
                                  fontWeight: FontWeight.w700,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    );
                  }).toList(),
                ),
            ],
          ),
        ),
        const SizedBox(height: 12),

        // 2. International Media & BUD-03 Public Blossom Server
        _InternationalMediaSettingsCard(
          facade: widget.facade,
          initiallyExpanded: true,
          onStateChanged: () {
            setState(() {});
            widget.onStateChanged?.call();
          },
        ),
        const SizedBox(height: 12),

        // 3. Security, Auto-Lock & Change Spend PIN
        BorderlessCard(
          key: const Key('settings_security_autolock_card'),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              const Row(
                children: <Widget>[
                  KijijiStiftIcon(
                    StiftIconId.padlock,
                    size: 18,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                  SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'Security & Auto-Lock',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              const Text(
                'Auto-Lock Timeout',
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: KijijiTokens.inkSecondary,
                ),
              ),
              const SizedBox(height: 6),
              Wrap(
                spacing: 8,
                runSpacing: 6,
                children: _autoLockOptions.map((opt) {
                  return ChoiceChip(
                    key: Key('settings_autolock_${opt.seconds}'),
                    label: Text(opt.label),
                    selected: _prefs.autoLockSeconds == opt.seconds,
                    selectedColor: KijijiTokens.surfaceSunGold,
                    backgroundColor: KijijiTokens.surfacePaper,
                    side: BorderSide.none,
                    onSelected: (_) => _setAutoLock(opt.seconds),
                  );
                }).toList(),
              ),
              const SizedBox(height: 12),
              SizedBox(
                width: double.infinity,
                child: OutlinedButton.icon(
                  key: const Key('settings_change_pin_btn'),
                  onPressed: widget.isWebSurface
                      ? null
                      : () => _openChangeSpendPinDialog(),
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(double.infinity, 44),
                  ),
                  icon: const KijijiStiftIcon(StiftIconId.key, size: 17),
                  label: Text(
                    widget.isWebSurface
                        ? 'Change Spend PIN (Phone app only)'
                        : 'Change Spend PIN',
                  ),
                ),
              ),
              // A-P0-4 (`SEC-SJ-05`, `DC-SJ-07`): PIN-gated `FLAG_SECURE` 12-word reveal
              const SizedBox(height: 10),
              SizedBox(
                width: double.infinity,
                child: OutlinedButton.icon(
                  key: const Key('settings_reveal_words_btn'),
                  onPressed: widget.isWebSurface
                      ? null
                      : () => showRecoveryMnemonicRevealSheet(
                            context: context,
                            facade: widget.facade,
                          ).ignore(),
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(double.infinity, 44),
                  ),
                  icon: const KijijiStiftIcon(StiftIconId.eye, size: 17),
                  label: Text(
                    widget.isWebSurface
                        ? '${AppStrings.t(resolveAppLanguage(context), 'reveal_words_title')} (Phone app only)'
                        : AppStrings.t(
                            resolveAppLanguage(context),
                            'reveal_words_title',
                          ),
                  ),
                ),
              ),
              // R-05 (`SEC-SJ-01`, `DC-SJ-01`): Hardware BIOMETRIC_STRONG opt-in toggle
              if (!widget.isWebSurface && _biometricAvailable) ...<Widget>[
                const SizedBox(height: 10),
                if (_biometricInvalidated) ...<Widget>[
                  Semantics(
                    liveRegion: true,
                    child: Container(
                      key: const Key('settings_biometric_invalidated_banner'),
                      margin: const EdgeInsets.only(bottom: 8),
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: KijijiTokens.statusCautionTint,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: Text(
                        AppStrings.t(
                          resolveAppLanguage(context),
                          'biometric_invalidated_banner',
                        ),
                        style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w700,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                    ),
                  ),
                ],
                Material(
                  color: KijijiTokens.surfacePaper,
                  borderRadius: BorderRadius.circular(14),
                  clipBehavior: Clip.antiAlias,
                  child: SwitchListTile(
                    key: const Key('settings_biometric_unlock_switch'),
                    secondary: const KijijiStiftIcon(
                      StiftIconId.fingerprint,
                      size: 20,
                      color: KijijiTokens.surfaceEspresso,
                    ),
                    title: Text(
                      AppStrings.t(
                        resolveAppLanguage(context),
                        'biometric_unlock_title',
                      ),
                      style: const TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                    subtitle: Text(
                      AppStrings.t(
                        resolveAppLanguage(context),
                        'biometric_unlock_subtitle',
                      ),
                      style: const TextStyle(
                        fontSize: 11.5,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                    value: _biometricEnrolled,
                    onChanged: _biometricBusy
                        ? null
                        : (bool next) => _toggleBiometricUnlock(next).ignore(),
                  ),
                ),
              ],
              // Sprint N: Opt-in Lock-Screen Quick Pay toggle (default OFF, native-only).
              if (!widget.isWebSurface) ...<Widget>[
                const SizedBox(height: 10),
                Material(
                  color: KijijiTokens.surfacePaper,
                  borderRadius: BorderRadius.circular(14),
                  clipBehavior: Clip.antiAlias,
                  child: SwitchListTile(
                    key: const Key('settings_lock_screen_quick_pay_switch'),
                    secondary: const KijijiStiftIcon(
                      StiftIconId.qrCode,
                      size: 20,
                      color: KijijiTokens.surfaceEspresso,
                    ),
                    title: Text(
                      AppStrings.t(
                        resolveAppLanguage(context),
                        'settings_quick_pay_title',
                      ),
                      style: const TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                    subtitle: Text(
                      AppStrings.t(
                        resolveAppLanguage(context),
                        'settings_quick_pay_subtitle',
                      ),
                      style: const TextStyle(
                        fontSize: 11.5,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                    value: _prefs.lockScreenQuickPayEnabled,
                    onChanged: _isResetting ? null : _toggleLockScreenQuickPay,
                  ),
                ),
              ],
              if (!widget.isWebSurface &&
                  widget.onLockAppRequested != null) ...<Widget>[
                const SizedBox(height: 10),
                SizedBox(
                  width: double.infinity,
                  child: FilledButton.tonalIcon(
                    key: const Key('settings_lock_app_btn'),
                    onPressed: () {
                      Navigator.of(context).pop();
                      widget.onLockAppRequested?.call();
                    },
                    style: FilledButton.styleFrom(
                      backgroundColor: KijijiTokens.statusDangerTint,
                      foregroundColor: KijijiTokens.statusDanger,
                      minimumSize: const Size(double.infinity, 46),
                    ),
                    icon: const KijijiStiftIcon(StiftIconId.padlock, size: 18),
                    label: const Text(
                      'Lock App',
                      style: TextStyle(fontWeight: FontWeight.w800),
                    ),
                  ),
                ),
              ],
              if (widget.isWebSurface &&
                  widget.onLockAndWipeWebSession != null) ...<Widget>[
                const SizedBox(height: 10),
                SizedBox(
                  width: double.infinity,
                  child: OutlinedButton.icon(
                    key: const Key('lock_and_wipe_web_session'),
                    onPressed: () {
                      Navigator.of(context).pop();
                      widget.onLockAndWipeWebSession?.call();
                    },
                    style: OutlinedButton.styleFrom(
                      foregroundColor: KijijiTokens.statusDanger,
                      side: const BorderSide(
                        color: KijijiTokens.statusDanger,
                      ),
                      minimumSize: const Size(double.infinity, 44),
                    ),
                    icon: const KijijiStiftIcon(StiftIconId.padlock, size: 17),
                    label: const Text('Lock & Wipe Session'),
                  ),
                ),
              ],
            ],
          ),
        ),
        const SizedBox(height: 12),

        // 3b. P1-7 (`SEC-SJ-09`): Authenticated Non-Secret Pending Outbox Queue Inspector
        BorderlessCard(
          key: const Key('settings_outbox_inspector_card'),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              InkWell(
                key: const Key('settings_outbox_inspector_toggle'),
                borderRadius: BorderRadius.circular(12),
                onTap: () {
                  final bool next = !_outboxExpanded;
                  setState(() => _outboxExpanded = next);
                  if (next) _loadOutboxQueue().ignore();
                },
                child: Padding(
                  padding: const EdgeInsets.symmetric(vertical: 4),
                  child: Row(
                    children: <Widget>[
                      const KijijiStiftIcon(
                        StiftIconId.sync,
                        size: 18,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          AppStrings.t(
                            resolveAppLanguage(context),
                            'outbox_queue_title',
                          ),
                          style: const TextStyle(
                            fontSize: 14,
                            fontWeight: FontWeight.w800,
                            color: KijijiTokens.inkPrimary,
                          ),
                        ),
                      ),
                      KijijiStiftIcon(
                        _outboxExpanded
                            ? StiftIconId.chevronUp
                            : StiftIconId.chevronDown,
                        size: 18,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ],
                  ),
                ),
              ),
              if (_outboxExpanded) ...<Widget>[
                const SizedBox(height: 8),
                if (_outboxLoading)
                  const Center(
                    child: Padding(
                      padding: EdgeInsets.all(8),
                      child: CircularProgressIndicator(strokeWidth: 2),
                    ),
                  )
                else if (_outboxItems.isEmpty)
                  const Text(
                    'All community updates are synced.',
                    key: Key('settings_outbox_empty_text'),
                    style: TextStyle(
                      fontSize: 12.5,
                      color: KijijiTokens.inkSecondary,
                    ),
                  )
                else
                  ..._outboxItems.map((OutboxQueueItem item) {
                    return Container(
                      key: Key('settings_outbox_item_${item.outboxId}'),
                      margin: const EdgeInsets.only(bottom: 6),
                      padding: const EdgeInsets.symmetric(
                        horizontal: 10,
                        vertical: 8,
                      ),
                      decoration: BoxDecoration(
                        color: KijijiTokens.surfacePaper,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: Row(
                        children: <Widget>[
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: <Widget>[
                                Text(
                                  '${item.scope} · kind ${item.kind} (${item.attempts} tries)',
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontSize: 12,
                                    fontWeight: FontWeight.w800,
                                    color: KijijiTokens.inkPrimary,
                                  ),
                                ),
                                if (item.relayHost.isNotEmpty)
                                  Directionality(
                                    textDirection: TextDirection.ltr,
                                    child: Text(
                                      item.relayHost,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: const TextStyle(
                                        fontSize: 11,
                                        fontFamily: 'monospace',
                                        color: KijijiTokens.inkSecondary,
                                      ),
                                    ),
                                  ),
                              ],
                            ),
                          ),
                          TextButton(
                            key: Key('settings_outbox_clear_${item.outboxId}'),
                            style: TextButton.styleFrom(
                              minimumSize: const Size(44, 44),
                              foregroundColor: KijijiTokens.statusDanger,
                            ),
                            onPressed: () =>
                                _clearOutboxItem(item.outboxId).ignore(),
                            child: Text(
                              AppStrings.t(
                                resolveAppLanguage(context),
                                'outbox_clear_item',
                              ),
                            ),
                          ),
                        ],
                      ),
                    );
                  }),
              ],
            ],
          ),
        ),
        const SizedBox(height: 12),

        // 4. Community & Danger Zone
        BorderlessCard(
          key: const Key('settings_danger_zone_card'),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              const Row(
                children: <Widget>[
                  KijijiStiftIcon(
                    StiftIconId.shieldAlert,
                    size: 18,
                    color: KijijiTokens.statusDanger,
                  ),
                  SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'Community & Danger Zone',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.statusDanger,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              const Text(
                'Leaving a community never touches your Bitcoin wallet or Permanent Kijiji Lightning Address. Resetting the device wipes all keys and local data.',
                style: TextStyle(
                  fontSize: 12,
                  height: 1.38,
                  color: KijijiTokens.inkSecondary,
                ),
              ),
              const SizedBox(height: 12),
              SizedBox(
                width: double.infinity,
                child: OutlinedButton.icon(
                  key: const Key('settings_leave_community_btn'),
                  onPressed: () => _confirmLeaveCommunity(),
                  style: OutlinedButton.styleFrom(
                    foregroundColor: KijijiTokens.statusCaution,
                    side: const BorderSide(color: KijijiTokens.statusCaution),
                    minimumSize: const Size(double.infinity, 44),
                  ),
                  icon: const KijijiStiftIcon(StiftIconId.logout, size: 17),
                  label: const Text('Leave Community'),
                ),
              ),
              const SizedBox(height: 8),
              SizedBox(
                width: double.infinity,
                child: FilledButton.icon(
                  key: const Key('settings_reset_device_btn'),
                  onPressed: () => _confirmResetDevice(),
                  style: FilledButton.styleFrom(
                    backgroundColor: KijijiTokens.statusDanger,
                    foregroundColor: const Color(0xFFFFFFFF),
                    minimumSize: const Size(double.infinity, 46),
                  ),
                  icon: const KijijiStiftIcon(
                    StiftIconId.trash,
                    size: 17,
                    color: Color(0xFFFFFFFF),
                  ),
                  label: const Text(
                    'Reset Device / Return to Onboarding',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(fontWeight: FontWeight.w800),
                  ),
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }
}

// =============================================================================
// 4. Settings -> App & About Drawer
// =============================================================================

Future<void> showSettingsAppAboutSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required AppLanguage language,
  required ValueChanged<AppLanguage> onSelectLanguage,
  required bool isWebSurface,
  bool showDockLabels = false,
  ValueChanged<bool>? onToggleDockLabels,
}) {
  return showExpandableCommunitySheet<void>(
    context: context,
    builder: (BuildContext _) => SettingsAppAboutSheet(
      facade: facade,
      initialLanguage: language,
      onSelectLanguage: onSelectLanguage,
      isWebSurface: isWebSurface,
      initialShowDockLabels: showDockLabels,
      onToggleDockLabels: onToggleDockLabels,
    ),
  );
}

class SettingsAppAboutSheet extends StatefulWidget {
  const SettingsAppAboutSheet({
    super.key,
    required this.facade,
    required this.initialLanguage,
    required this.onSelectLanguage,
    required this.isWebSurface,
    this.initialShowDockLabels = false,
    this.onToggleDockLabels,
  });

  final AppRuntimeFacade facade;
  final AppLanguage initialLanguage;
  final ValueChanged<AppLanguage> onSelectLanguage;
  final bool isWebSurface;
  final bool initialShowDockLabels;
  final ValueChanged<bool>? onToggleDockLabels;

  @override
  State<SettingsAppAboutSheet> createState() => _SettingsAppAboutSheetState();
}

class _SettingsAppAboutSheetState extends State<SettingsAppAboutSheet> {
  static const String _kAppVersion = '0.5.0-beta';
  late AppLanguage _language = widget.initialLanguage;
  late bool _showDockLabels = widget.initialShowDockLabels;
  String? _diagnosticsStatus;
  bool _diagnosticsIsError = false;

  Future<void> _copySafeDiagnostics() async {
    final SafeDiagnosticsResult res = widget.facade.buildSafeDiagnostics(
      appVersion: _kAppVersion,
      platform:
          widget.isWebSurface ? 'web_companion' : defaultTargetPlatform.name,
    );
    if (!res.success || res.diagnosticsText.trim().isEmpty) {
      setState(() {
        _diagnosticsStatus = friendlyWalletErrorMessage(
          _language,
          res.errorCode,
        );
        _diagnosticsIsError = true;
      });
      return;
    }
    await Clipboard.setData(ClipboardData(text: res.diagnosticsText));
    if (!mounted) return;
    setState(() {
      _diagnosticsStatus =
          'Redacted diagnostics copied (zero keys, npubs, balances, or PII).';
      _diagnosticsIsError = false;
    });
    ScaffoldMessenger.maybeOf(context)
      ?..hideCurrentSnackBar()
      ..showSnackBar(
        const SnackBar(
          key: Key('settings_diagnostics_copied_snackbar'),
          content: Text('Redacted diagnostics copied'),
        ),
      );
  }

  @override
  Widget build(BuildContext context) {
    return _ExpandableSettingsSheetFrame(
      sheetKey: const Key('settings_app_about_sheet'),
      closeButtonKey: const Key('settings_app_about_close_btn'),
      icon: StiftIconId.info,
      title: 'App & About',
      subtitle: 'Language, build version & privacy-safe diagnostics',
      initialExtent: 0.78,
      children: <Widget>[
        BorderlessCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Row(
                children: <Widget>[
                  const KijijiStiftIcon(
                    StiftIconId.translate,
                    size: 18,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      AppStrings.t(_language, 'language'),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              Wrap(
                key: const Key('language_switcher'),
                spacing: 8,
                runSpacing: 6,
                children: AppLanguage.values.map((AppLanguage lang) {
                  final bool selected = lang == _language;
                  return ChoiceChip(
                    key: Key('lang_chip_${lang.code}'),
                    label: Text(AppStrings.languagePickerLabel(lang)),
                    selected: selected,
                    selectedColor: KijijiTokens.surfaceSunGold,
                    backgroundColor: KijijiTokens.surfacePaper,
                    side: BorderSide.none,
                    onSelected: (_) {
                      setState(() => _language = lang);
                      widget.onSelectLanguage(lang);
                    },
                  );
                }).toList(),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        if (widget.onToggleDockLabels != null) ...<Widget>[
          BorderlessCard(
            padding: const EdgeInsets.symmetric(vertical: 2),
            child: SwitchListTile(
              key: const Key('toggle_dock_labels'),
              title: Text(
                AppStrings.t(_language, 'show_dock_labels'),
                style: const TextStyle(
                  fontWeight: FontWeight.w700,
                  color: KijijiTokens.inkPrimary,
                ),
              ),
              subtitle: const Text(
                'Display tab titles beneath the 7 dock icons',
                style: TextStyle(
                  fontSize: 12,
                  color: KijijiTokens.inkSecondary,
                ),
              ),
              value: _showDockLabels,
              onChanged: (bool next) {
                setState(() => _showDockLabels = next);
                widget.onToggleDockLabels!(next);
              },
            ),
          ),
          const SizedBox(height: 12),
        ],
        BorderlessCard(
          key: const Key('settings_about_version_card'),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              const Row(
                children: <Widget>[
                  KijijiStiftIcon(
                    StiftIconId.kijijiK,
                    size: 20,
                    color: KijijiTokens.accentBitcoinInk,
                  ),
                  SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'Kijiji v$_kAppVersion',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 14.5,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 6),
              Text(
                widget.isWebSurface
                    ? 'Web Companion · Open-source circular economy community client.'
                    : 'Self-custody Bitcoin & Nostr community client. Your keys never leave your device.',
                style: const TextStyle(
                  fontSize: 12.5,
                  height: 1.4,
                  color: KijijiTokens.inkSecondary,
                ),
              ),
              const SizedBox(height: 12),
              SizedBox(
                width: double.infinity,
                child: OutlinedButton.icon(
                  key: const Key('settings_copy_diagnostics_btn'),
                  onPressed: () => _copySafeDiagnostics(),
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(double.infinity, 44),
                  ),
                  icon: const KijijiStiftIcon(StiftIconId.copy, size: 17),
                  label: const Text('Copy Diagnostics'),
                ),
              ),
              if (_diagnosticsStatus != null) ...<Widget>[
                const SizedBox(height: 8),
                Container(
                  key: const Key('settings_diagnostics_copied_banner'),
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: _diagnosticsIsError
                        ? KijijiTokens.statusDangerTint
                        : KijijiTokens.statusPositiveTint,
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Text(
                    _diagnosticsStatus!,
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w700,
                      color: _diagnosticsIsError
                          ? KijijiTokens.statusDanger
                          : KijijiTokens.statusPositiveInk,
                    ),
                  ),
                ),
              ],
            ],
          ),
        ),
      ],
    );
  }
}

// =============================================================================
// Safe Stateful Dialogs: Change Spend PIN (FLAG_SECURE) & Double-Confirm Reset
// =============================================================================

class _ChangeSpendPinDialog extends StatefulWidget {
  const _ChangeSpendPinDialog({
    required this.facade,
    required this.hasShopVault,
  });

  final AppRuntimeFacade facade;
  final bool hasShopVault;

  @override
  State<_ChangeSpendPinDialog> createState() => _ChangeSpendPinDialogState();
}

class _ChangeSpendPinDialogState extends State<_ChangeSpendPinDialog> {
  final TextEditingController _currentPinCtrl = TextEditingController();
  final TextEditingController _newPinCtrl = TextEditingController();
  final TextEditingController _confirmPinCtrl = TextEditingController();

  bool _isShopSlot = false;
  bool _securityLockHeld = false;
  ScreenSecurityController? _securityController;
  String? _errorText;

  @override
  void initState() {
    super.initState();
    _securityController =
        ScreenSecurityScope.readOf(context) ?? ScreenSecurityController.shared;
    _securityLockHeld = true;
    _securityController!.acquireSensitiveLock().ignore();
  }

  @override
  void dispose() {
    if (_securityLockHeld) {
      _securityLockHeld = false;
      final ScreenSecurityController? c = _securityController;
      _securityController = null;
      c?.releaseSensitiveLock().ignore();
    }
    _currentPinCtrl.clear();
    _newPinCtrl.clear();
    _confirmPinCtrl.clear();
    _currentPinCtrl.dispose();
    _newPinCtrl.dispose();
    _confirmPinCtrl.dispose();
    super.dispose();
  }

  void _submit() {
    final String current = _currentPinCtrl.text.trim();
    final String next = _newPinCtrl.text.trim();
    final String confirm = _confirmPinCtrl.text.trim();
    try {
      if (current.isEmpty) {
        setState(() {
          _errorText = 'Enter your current Spend PIN.';
        });
        return;
      }
      if (!RegExp(r'^\d{4,12}$').hasMatch(next)) {
        setState(() {
          _errorText = 'New Spend PIN must be 4 to 12 digits.';
        });
        return;
      }
      if (next != confirm) {
        setState(() {
          _errorText = 'New PIN and confirmation do not match.';
        });
        return;
      }
      final ProfileSlot changedSlot =
          _isShopSlot ? ProfileSlot.shop : ProfileSlot.personal;
      final SimpleActionResult res = widget.facade.changeSpendPin(
        currentPin: current,
        newPin: next,
        slot: changedSlot,
      );
      if (res.success) {
        // SEC-SJ-01: Immediately wipe enrolled biometric PIN blob on PIN change!
        BiometricAuthBridge.shared.wipeBiometricPin(changedSlot).ignore();
        Navigator.of(context).pop(res);
        return;
      }
      setState(() {
        _errorText = friendlyWalletErrorMessage(
          resolveAppLanguage(context),
          res.errorCode,
          res.message,
        );
      });
    } finally {
      _currentPinCtrl.clear();
      _newPinCtrl.clear();
      _confirmPinCtrl.clear();
    }
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      key: const Key('settings_change_pin_dialog'),
      backgroundColor: KijijiTokens.surfaceCardWhite,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(20)),
      title: const Text(
        'Change Spend PIN',
        style: TextStyle(
          fontSize: 16,
          fontWeight: FontWeight.w800,
          color: KijijiTokens.inkPrimary,
        ),
      ),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            if (widget.hasShopVault) ...<Widget>[
              Wrap(
                spacing: 8,
                children: <Widget>[
                  ChoiceChip(
                    key: const Key('settings_change_pin_slot_personal'),
                    label: const Text('Personal'),
                    selected: !_isShopSlot,
                    selectedColor: KijijiTokens.surfaceSunGold,
                    backgroundColor: KijijiTokens.surfacePaper,
                    side: BorderSide.none,
                    onSelected: (_) => setState(() {
                      _isShopSlot = false;
                      _errorText = null;
                    }),
                  ),
                  ChoiceChip(
                    key: const Key('settings_change_pin_slot_shop'),
                    label: const Text('Shop'),
                    selected: _isShopSlot,
                    selectedColor: KijijiTokens.surfaceSunGold,
                    backgroundColor: KijijiTokens.surfacePaper,
                    side: BorderSide.none,
                    onSelected: (_) => setState(() {
                      _isShopSlot = true;
                      _errorText = null;
                    }),
                  ),
                ],
              ),
              const SizedBox(height: 10),
            ],
            _settingsFieldLabel('Current PIN'),
            TextField(
              key: const Key('settings_change_pin_current_input'),
              controller: _currentPinCtrl,
              obscureText: true,
              autocorrect: false,
              enableSuggestions: false,
              keyboardType: TextInputType.number,
              decoration: InputDecoration(
                hintText: 'Enter current PIN',
                isDense: true,
                filled: true,
                fillColor: KijijiTokens.surfacePaper,
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(14),
                  borderSide: BorderSide.none,
                ),
              ),
            ),
            const SizedBox(height: 10),
            _settingsFieldLabel('New PIN (4–12 digits)'),
            TextField(
              key: const Key('settings_change_pin_new_input'),
              controller: _newPinCtrl,
              obscureText: true,
              autocorrect: false,
              enableSuggestions: false,
              keyboardType: TextInputType.number,
              decoration: InputDecoration(
                hintText: '4–12 digits',
                isDense: true,
                filled: true,
                fillColor: KijijiTokens.surfacePaper,
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(14),
                  borderSide: BorderSide.none,
                ),
              ),
            ),
            const SizedBox(height: 10),
            _settingsFieldLabel('Confirm New PIN'),
            TextField(
              key: const Key('settings_change_pin_confirm_input'),
              controller: _confirmPinCtrl,
              obscureText: true,
              autocorrect: false,
              enableSuggestions: false,
              keyboardType: TextInputType.number,
              decoration: InputDecoration(
                hintText: 'Re-enter new PIN',
                isDense: true,
                filled: true,
                fillColor: KijijiTokens.surfacePaper,
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(14),
                  borderSide: BorderSide.none,
                ),
              ),
              onSubmitted: (_) => _submit(),
            ),
            if (_errorText != null) ...<Widget>[
              const SizedBox(height: 8),
              Text(
                _errorText!,
                key: const Key('settings_change_pin_error'),
                style: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: KijijiTokens.statusDanger,
                ),
              ),
            ],
          ],
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('settings_change_pin_submit_btn'),
          onPressed: _submit,
          child: const Text('Update PIN'),
        ),
      ],
    );
  }
}

class _ResetDeviceDialog extends StatefulWidget {
  const _ResetDeviceDialog({required this.facade});

  final AppRuntimeFacade facade;

  @override
  State<_ResetDeviceDialog> createState() => _ResetDeviceDialogState();
}

class _ResetDeviceDialogState extends State<_ResetDeviceDialog> {
  final TextEditingController _phraseCtrl = TextEditingController();
  final TextEditingController _spendPinCtrl = TextEditingController();
  bool _backupChecked = false;
  bool _securityLockHeld = false;
  ScreenSecurityController? _securityController;
  late final bool _requiresSpendPin;
  String? _errorText;

  bool _hasLoadedPersonalVault() {
    if (widget.facade.isWebSurface) return false;
    try {
      return widget.facade
          .loadOwnProfile(isShop: false)
          .pubkey
          .trim()
          .isNotEmpty;
    } on Object {
      return false;
    }
  }

  @override
  void initState() {
    super.initState();
    _requiresSpendPin = _hasLoadedPersonalVault();
    _securityController =
        ScreenSecurityScope.readOf(context) ?? ScreenSecurityController.shared;
    _securityLockHeld = true;
    _securityController!.acquireSensitiveLock().ignore();
  }

  @override
  void dispose() {
    if (_securityLockHeld) {
      _securityLockHeld = false;
      final ScreenSecurityController? controller = _securityController;
      _securityController = null;
      controller?.releaseSensitiveLock().ignore();
    }
    _spendPinCtrl.clear();
    _spendPinCtrl.dispose();
    _phraseCtrl.dispose();
    super.dispose();
  }

  void _confirm() {
    final String? enteredPin =
        _requiresSpendPin ? _spendPinCtrl.text.trim() : null;
    if (_requiresSpendPin &&
        (enteredPin == null || !RegExp(r'^\d{4,12}$').hasMatch(enteredPin))) {
      setState(() {
        _errorText = 'Enter your 4 to 12 digit Spend PIN to wipe this device.';
      });
      return;
    }
    late final SimpleActionResult res;
    try {
      res = widget.facade.resetDeviceToOnboarding(
        confirmBackupAcknowledged: _backupChecked,
        confirmWipePhrase: _phraseCtrl.text.trim(),
        spendPin: enteredPin,
      );
    } finally {
      _spendPinCtrl.clear();
    }
    if (res.success) {
      Navigator.of(context).pop(res);
      return;
    }
    setState(() {
      _errorText = friendlyWalletErrorMessage(
        resolveAppLanguage(context),
        res.errorCode,
      );
    });
  }

  @override
  Widget build(BuildContext context) {
    final bool pinReady = !_requiresSpendPin ||
        RegExp(r'^\d{4,12}$').hasMatch(_spendPinCtrl.text.trim());
    final bool canConfirm =
        _backupChecked && _phraseCtrl.text.trim() == 'RESET' && pinReady;

    return AlertDialog(
      key: const Key('settings_reset_device_dialog'),
      backgroundColor: KijijiTokens.surfaceCardWhite,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(20)),
      title: const Row(
        children: <Widget>[
          KijijiStiftIcon(
            StiftIconId.warning,
            size: 20,
            color: KijijiTokens.statusDanger,
          ),
          SizedBox(width: 8),
          Expanded(
            child: Text(
              'Reset Device?',
              style: TextStyle(
                fontSize: 16,
                fontWeight: FontWeight.w800,
                color: KijijiTokens.statusDanger,
              ),
            ),
          ),
        ],
      ),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            const Text(
              'This permanently wipes your keys, Bitcoin wallet vault, chats, and local data from this device. Without your 12 recovery words, your funds cannot be recovered.',
              style: TextStyle(
                fontSize: 12.5,
                height: 1.4,
                color: KijijiTokens.inkSecondary,
              ),
            ),
            const SizedBox(height: 10),
            CheckboxListTile(
              key: const Key('settings_reset_backup_checkbox'),
              contentPadding: EdgeInsets.zero,
              controlAffinity: ListTileControlAffinity.leading,
              activeColor: KijijiTokens.statusDanger,
              title: const Text(
                'I have written down my 12 recovery words',
                style: TextStyle(
                  fontSize: 12.5,
                  fontWeight: FontWeight.w700,
                  color: KijijiTokens.inkPrimary,
                ),
              ),
              value: _backupChecked,
              onChanged: (bool? v) => setState(() {
                _backupChecked = v ?? false;
                _errorText = null;
              }),
            ),
            const SizedBox(height: 6),
            _settingsFieldLabel('Type RESET to confirm'),
            TextField(
              key: const Key('settings_reset_phrase_input'),
              controller: _phraseCtrl,
              autocorrect: false,
              enableSuggestions: false,
              onChanged: (_) => setState(() => _errorText = null),
              decoration: InputDecoration(
                hintText: 'RESET',
                isDense: true,
                filled: true,
                fillColor: KijijiTokens.surfacePaper,
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(14),
                  borderSide: BorderSide.none,
                ),
              ),
            ),
            if (_requiresSpendPin) ...<Widget>[
              const SizedBox(height: 10),
              _settingsFieldLabel('Spend PIN (4–12 digits)'),
              TextField(
                key: const Key('reset_device_spend_pin_input'),
                controller: _spendPinCtrl,
                obscureText: true,
                autocorrect: false,
                enableSuggestions: false,
                keyboardType: TextInputType.number,
                onChanged: (_) => setState(() => _errorText = null),
                onSubmitted: (_) {
                  if (canConfirm) _confirm();
                },
                decoration: InputDecoration(
                  hintText: 'Enter your Spend PIN',
                  isDense: true,
                  filled: true,
                  fillColor: KijijiTokens.surfacePaper,
                  border: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(14),
                    borderSide: BorderSide.none,
                  ),
                ),
              ),
            ],
            if (_errorText != null) ...<Widget>[
              const SizedBox(height: 8),
              Text(
                _errorText!,
                key: const Key('settings_reset_device_error'),
                style: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: KijijiTokens.statusDanger,
                ),
              ),
            ],
          ],
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('settings_reset_confirm_btn'),
          style: FilledButton.styleFrom(
            backgroundColor: KijijiTokens.statusDanger,
            foregroundColor: const Color(0xFFFFFFFF),
          ),
          onPressed: canConfirm ? _confirm : null,
          child: const Text('Wipe & Reset'),
        ),
      ],
    );
  }
}

// =============================================================================
// Migrated Modular Settings Cards (Wallet Preferences, Advanced Wallet, Intl Media)
// =============================================================================

class _AdvancedWalletSettingsCard extends StatefulWidget {
  const _AdvancedWalletSettingsCard({
    required this.facade,
    required this.snapshot,
    required this.isWebSurface,
    this.onStateChanged,
    this.screenSecurity,
    this.language,
  });

  final AppRuntimeFacade facade;
  final HomeSnapshot snapshot;
  final bool isWebSurface;
  final VoidCallback? onStateChanged;
  final ScreenSecurityController? screenSecurity;
  final AppLanguage? language;

  @override
  State<_AdvancedWalletSettingsCard> createState() =>
      _AdvancedWalletSettingsCardState();
}

class _AdvancedWalletSettingsCardState
    extends State<_AdvancedWalletSettingsCard> {
  final TextEditingController _externalAddressController =
      TextEditingController();
  final TextEditingController _shopPinController = TextEditingController();

  bool _expanded = false;
  bool _isShopSlot = false;
  bool _externalSwitchOn = false;
  bool _advancedSecurityLockHeld = false;
  ScreenSecurityController? _pinSecurityController;
  String? _statusMessage;
  String? _statusTraceId;
  bool _statusIsError = false;

  @override
  void initState() {
    super.initState();
    _syncSlotState();
  }

  @override
  void didUpdateWidget(covariant _AdvancedWalletSettingsCard oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.facade != widget.facade ||
        !identical(oldWidget.screenSecurity, widget.screenSecurity)) {
      _shopPinController.clear();
      _syncSlotState();
      if (!identical(oldWidget.screenSecurity, widget.screenSecurity) &&
          _advancedSecurityLockHeld) {
        final ScreenSecurityController? previous = _pinSecurityController;
        final ScreenSecurityController next = _resolveSecurityController();
        if (!identical(previous, next)) {
          _pinSecurityController = next;
          next.acquireSensitiveLock().ignore();
          previous?.releaseSensitiveLock().ignore();
        }
      } else {
        _syncAdvancedSecurityLock();
      }
    }
  }

  ScreenSecurityController _resolveSecurityController() =>
      widget.screenSecurity ??
      ScreenSecurityScope.readOf(context) ??
      ScreenSecurityController.shared;

  /// Holds Android `FLAG_SECURE` unconditionally on BOTH Personal AND Shop slots
  /// whenever Advanced Wallet Settings is expanded (`DC-FC3-06` — protects both
  /// Spark API Key Override on Personal/Shop AND Shop Spend PIN!).
  void _syncAdvancedSecurityLock() {
    final bool shouldHold = _expanded;
    if (shouldHold && !_advancedSecurityLockHeld) {
      _pinSecurityController = _resolveSecurityController();
      _advancedSecurityLockHeld = true;
      _pinSecurityController!.acquireSensitiveLock().ignore();
    } else if (!shouldHold && _advancedSecurityLockHeld) {
      _releaseAdvancedSecurityLock();
    }
  }

  void _releaseAdvancedSecurityLock() {
    if (!_advancedSecurityLockHeld) return;
    _advancedSecurityLockHeld = false;
    final ScreenSecurityController? controller = _pinSecurityController;
    _pinSecurityController = null;
    controller?.releaseSensitiveLock().ignore();
  }

  @override
  void dispose() {
    _releaseAdvancedSecurityLock();
    _shopPinController.clear();
    _shopPinController.dispose();
    _externalAddressController.dispose();
    super.dispose();
  }

  Future<void> _openSparkApiKeyDialog(BuildContext context) async {
    final AppLanguage lang = resolveAppLanguage(context, widget.language);
    final bool? updated = await showDialog<bool>(
      context: context,
      builder: (BuildContext _) => _SparkApiKeyOverrideDialog(
        facade: widget.facade,
        isWebSurface: widget.isWebSurface,
        language: lang,
        screenSecurity: _resolveSecurityController(),
      ),
    );
    if (!mounted) return;
    if (updated == true) {
      setState(() {});
      widget.onStateChanged?.call();
    }
  }

  UserProfileModel? _safeLoadSlotProfile(bool isShop) {
    try {
      return widget.facade.loadOwnProfile(isShop: isShop);
    } on StateError {
      return null;
    }
  }

  void _syncSlotState() {
    final UserProfileModel? profile = _safeLoadSlotProfile(_isShopSlot);
    final bool isExternal =
        profile?.lud16State == Lud16States.activeByoOverride;
    _externalSwitchOn = isExternal;
    _externalAddressController.text = isExternal ? (profile?.lud16 ?? '') : '';
  }

  void _selectSlot(bool isShop) {
    if (_isShopSlot == isShop) return;
    _shopPinController.clear();
    setState(() {
      _isShopSlot = isShop;
      _statusMessage = null;
      _statusTraceId = null;
      _statusIsError = false;
      _syncSlotState();
    });
    _syncAdvancedSecurityLock();
  }

  bool _verifyAndUnlockShopPinIfNeeded() {
    if (!_isShopSlot) {
      return true;
    }
    final String enteredPin = _shopPinController.text.trim();
    if (enteredPin.isEmpty) {
      setState(() {
        _statusMessage = friendlyWalletErrorMessage(
          resolveAppLanguage(context),
          'PIN_LOCKED_COOLDOWN',
        );
        _statusTraceId = 'settings-shop-pin-required';
        _statusIsError = true;
      });
      return false;
    }
    final WalletOperationResult pinRes =
        widget.facade.unlockShopSpendPin(enteredPin);
    if (!pinRes.success) {
      setState(() {
        _statusMessage = friendlyWalletErrorMessage(
          resolveAppLanguage(context),
          pinRes.errorCode,
        );
        _statusTraceId = pinRes.traceId ?? 'settings-shop-pin-failed';
        _statusIsError = true;
      });
      return false;
    }
    return true;
  }

  void _saveExternalAddress() {
    try {
      final AppLanguage lang = resolveAppLanguage(context);
      if (widget.isWebSurface) {
        setState(() {
          _statusMessage = friendlyWalletErrorMessage(
            lang,
            'KEYSTORE_UNAVAILABLE',
          );
          _statusTraceId = 'web-external-ln-blocked';
          _statusIsError = true;
        });
        return;
      }
      if (!_verifyAndUnlockShopPinIfNeeded()) {
        return;
      }
      final ProfileOperationResult res =
          widget.facade.setCustomByoLightningAddress(
        isShop: _isShopSlot,
        lud16: _externalAddressController.text,
      );
      setState(() {
        if (res.success) {
          _syncSlotState();
          _statusMessage = res.message;
          _statusTraceId = null;
          _statusIsError = false;
        } else {
          _statusMessage = friendlyWalletErrorMessage(lang, res.errorCode);
          _statusTraceId = res.traceId ?? 'external-ln-error';
          _statusIsError = true;
        }
      });
      if (res.success) {
        widget.onStateChanged?.call();
      }
    } finally {
      _shopPinController.clear();
    }
  }

  void _switchBackToAppWallet() {
    try {
      final AppLanguage lang = resolveAppLanguage(context);
      if (widget.isWebSurface) {
        setState(() {
          _statusMessage = friendlyWalletErrorMessage(
            lang,
            'KEYSTORE_UNAVAILABLE',
          );
          _statusTraceId = 'web-external-ln-blocked';
          _statusIsError = true;
        });
        return;
      }
      if (!_verifyAndUnlockShopPinIfNeeded()) {
        return;
      }
      final ProfileOperationResult res =
          widget.facade.resetToCommunityLightningAddress(
        isShop: _isShopSlot,
      );
      setState(() {
        if (res.success) {
          _syncSlotState();
          _statusMessage = res.message;
          _statusTraceId = null;
          _statusIsError = false;
        } else {
          _statusMessage = friendlyWalletErrorMessage(lang, res.errorCode);
          _statusTraceId = res.traceId ?? 'external-ln-reset-error';
          _statusIsError = true;
        }
      });
      if (res.success) {
        widget.onStateChanged?.call();
      }
    } finally {
      _shopPinController.clear();
    }
  }

  void _onExternalSwitchChanged(bool nextValue) {
    if (widget.isWebSurface) {
      setState(() {
        _statusMessage = friendlyWalletErrorMessage(
          resolveAppLanguage(context),
          'KEYSTORE_UNAVAILABLE',
        );
        _statusTraceId = 'web-external-ln-blocked';
        _statusIsError = true;
      });
      return;
    }
    final UserProfileModel? profile = _safeLoadSlotProfile(_isShopSlot);
    final bool isCurrentlyExternal =
        profile?.lud16State == Lud16States.activeByoOverride;
    if (!nextValue && isCurrentlyExternal) {
      _switchBackToAppWallet();
      return;
    }
    setState(() {
      _externalSwitchOn = nextValue;
      _statusMessage = null;
      _statusTraceId = null;
      _statusIsError = false;
    });
  }

  @override
  Widget build(BuildContext context) {
    final UserProfileModel? personalProfile = _safeLoadSlotProfile(false);
    final UserProfileModel? shopProfile = _safeLoadSlotProfile(true);
    final UserProfileModel? activeProfile =
        _isShopSlot ? shopProfile : personalProfile;
    final bool anyExternalActive =
        personalProfile?.lud16State == Lud16States.activeByoOverride ||
            (widget.snapshot.isMerchantOrStaff &&
                shopProfile?.lud16State == Lud16States.activeByoOverride);
    final bool isCurrentlyExternal =
        activeProfile?.lud16State == Lud16States.activeByoOverride;

    return BorderlessCard(
      key: const Key('settings_advanced_wallet_card'),
      padding: EdgeInsets.zero,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          InkWell(
            key: const Key('settings_advanced_wallet_toggle'),
            onTap: () {
              setState(() {
                _expanded = !_expanded;
                if (_expanded) {
                  _syncSlotState();
                } else {
                  _shopPinController.clear();
                }
              });
              _syncAdvancedSecurityLock();
            },
            borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
            child: ConstrainedBox(
              constraints: const BoxConstraints(minHeight: 52),
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 16,
                  vertical: 12,
                ),
                child: Row(
                  children: <Widget>[
                    const CircleAvatar(
                      radius: 18,
                      backgroundColor: KijijiTokens.surfacePaper,
                      child: KijijiStiftIcon(
                        StiftIconId.filter,
                        size: 18,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          const Text(
                            'Advanced Wallet Settings',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 13.5,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            anyExternalActive
                                ? 'External address active'
                                : 'Use a Lightning Address from another wallet',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: anyExternalActive
                                  ? FontWeight.w700
                                  : FontWeight.w500,
                              color: anyExternalActive
                                  ? KijijiTokens.statusCaution
                                  : KijijiTokens.inkSecondary,
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 6),
                    KijijiStiftIcon(
                      _expanded
                          ? StiftIconId.chevronUp
                          : StiftIconId.chevronDown,
                      color: KijijiTokens.inkMuted,
                    ),
                  ],
                ),
              ),
            ),
          ),
          if (_expanded) ...<Widget>[
            const Divider(height: 1, indent: 16, endIndent: 16),
            Padding(
              key: const Key('settings_advanced_wallet_body'),
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  Semantics(
                    header: true,
                    child: Container(
                      key: const Key('settings_external_ln_warning'),
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: KijijiTokens.statusCautionTint,
                        borderRadius: BorderRadius.circular(14),
                      ),
                      child: const Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          KijijiStiftIcon(
                            StiftIconId.warning,
                            size: 18,
                            color: KijijiTokens.statusCaution,
                          ),
                          SizedBox(width: 8),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: <Widget>[
                                Text(
                                  'Payments will go to your other wallet',
                                  style: TextStyle(
                                    fontSize: 12.5,
                                    fontWeight: FontWeight.w800,
                                    color: KijijiTokens.statusCaution,
                                  ),
                                ),
                                SizedBox(height: 3),
                                Text(
                                  'Bitcoin payments and zaps sent to an external Lightning Address go directly to that other wallet — not to your wallet in this app.',
                                  style: TextStyle(
                                    fontSize: 12,
                                    height: 1.35,
                                    color: KijijiTokens.statusCaution,
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                  const SizedBox(height: 10),
                  if (widget.isWebSurface) ...<Widget>[
                    Container(
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: KijijiTokens.surfacePaper,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: const Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          KijijiStiftIcon(
                            StiftIconId.phone,
                            size: 16,
                            color: KijijiTokens.inkSecondary,
                          ),
                          SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              'Lightning Address changes require your phone app where your wallet keys are stored.',
                              style: TextStyle(
                                fontSize: 12,
                                fontWeight: FontWeight.w600,
                                color: KijijiTokens.inkSecondary,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 10),
                  ],
                  if (widget.snapshot.isMerchantOrStaff) ...<Widget>[
                    Container(
                      padding: const EdgeInsets.all(3),
                      decoration: BoxDecoration(
                        color: KijijiTokens.surfacePaper,
                        borderRadius: BorderRadius.circular(999),
                      ),
                      child: Row(
                        children: <Widget>[
                          _buildSlotPill(
                            key: const Key('settings_external_ln_slot_personal'),
                            label: 'Personal',
                            selected: !_isShopSlot,
                            onTap: () => _selectSlot(false),
                          ),
                          _buildSlotPill(
                            key: const Key('settings_external_ln_slot_shop'),
                            label: 'Shop',
                            selected: _isShopSlot,
                            onTap: () => _selectSlot(true),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 10),
                  ],
                  SwitchListTile(
                    key: const Key('settings_external_ln_switch'),
                    contentPadding: EdgeInsets.zero,
                    title: const Text(
                      'Use External Lightning Address',
                      style: TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w700,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                    subtitle: Text(
                      isCurrentlyExternal
                          ? 'Active: ${activeProfile?.lud16 ?? ''}'
                          : 'Off · Receiving directly into this app\'s wallet',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 11.5,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                    value: _externalSwitchOn || isCurrentlyExternal,
                    onChanged:
                        widget.isWebSurface ? null : _onExternalSwitchChanged,
                  ),
                  if (_isShopSlot) ...<Widget>[
                    const SizedBox(height: 6),
                    Container(
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: KijijiTokens.statusCautionTint,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: Text(
                        activeProfile?.payoutTargetChangedRecently == true
                            ? '72-Hour Safety Notice active: Customers see a verification notice for 72 hours after any shop payment address change or revert.'
                            : 'Shop owner check: Saving or switching back your shop\'s payment address requires your Shop PIN and triggers a 72-hour customer safety notice.',
                        style: const TextStyle(
                          fontSize: 11.5,
                          fontWeight: FontWeight.w600,
                          color: KijijiTokens.statusCaution,
                        ),
                      ),
                    ),
                    const SizedBox(height: 10),
                    _settingsFieldLabel('Shop Spend PIN (required)'),
                    TextField(
                      key: const Key('settings_external_ln_shop_pin_input'),
                      controller: _shopPinController,
                      enabled: !widget.isWebSurface,
                      obscureText: true,
                      autocorrect: false,
                      enableSuggestions: false,
                      keyboardType: TextInputType.number,
                      decoration: InputDecoration(
                        hintText: 'Enter owner PIN',
                        isDense: true,
                        filled: true,
                        fillColor: KijijiTokens.surfacePaper,
                        border: OutlineInputBorder(
                          borderRadius: BorderRadius.circular(14),
                          borderSide: BorderSide.none,
                        ),
                      ),
                    ),
                  ],
                  if (_externalSwitchOn || isCurrentlyExternal) ...<Widget>[
                    const SizedBox(height: 10),
                    _settingsFieldLabel('External Lightning Address'),
                    Directionality(
                      textDirection: TextDirection.ltr,
                      child: TextField(
                        key: const Key('settings_external_ln_input'),
                        controller: _externalAddressController,
                        enabled: !widget.isWebSurface,
                        autocorrect: false,
                        enableSuggestions: false,
                        keyboardType: TextInputType.emailAddress,
                        decoration: InputDecoration(
                          hintText: 'you@yourwallet.com',
                          isDense: true,
                          filled: true,
                          fillColor: KijijiTokens.surfacePaper,
                          border: OutlineInputBorder(
                            borderRadius: BorderRadius.circular(14),
                            borderSide: BorderSide.none,
                          ),
                        ),
                      ),
                    ),
                    const SizedBox(height: 10),
                    FilledButton(
                      key: const Key('settings_external_ln_save_btn'),
                      onPressed:
                          widget.isWebSurface ? null : _saveExternalAddress,
                      style: FilledButton.styleFrom(
                        minimumSize: const Size(double.infinity, 44),
                      ),
                      child: const Text('Save External Address'),
                    ),
                  ],
                  if (isCurrentlyExternal) ...<Widget>[
                    const SizedBox(height: 8),
                    OutlinedButton(
                      key: const Key('settings_external_ln_reset_btn'),
                      onPressed:
                          widget.isWebSurface ? null : _switchBackToAppWallet,
                      style: OutlinedButton.styleFrom(
                        minimumSize: const Size(double.infinity, 44),
                      ),
                      child: const Text('Switch Back to App Wallet'),
                    ),
                  ],
                  if (_statusMessage != null) ...<Widget>[
                    const SizedBox(height: 10),
                    Container(
                      key: const Key('settings_external_ln_status_banner'),
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: _statusIsError
                            ? KijijiTokens.statusDangerTint
                            : KijijiTokens.statusPositiveTint,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            _statusMessage!,
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w700,
                              color: _statusIsError
                                  ? KijijiTokens.statusDanger
                                  : KijijiTokens.statusPositiveInk,
                            ),
                          ),
                          if (_statusIsError &&
                              _statusTraceId != null &&
                              _statusTraceId!.isNotEmpty) ...<Widget>[
                            const SizedBox(height: 4),
                            Directionality(
                              textDirection: TextDirection.ltr,
                              child: Text(
                                'trace_id: ${_statusTraceId!}',
                                key: const Key(
                                  'settings_external_ln_error_trace_id',
                                ),
                                style: const TextStyle(
                                  fontSize: 11,
                                  fontFamily: 'monospace',
                                  color: KijijiTokens.inkSecondary,
                                ),
                              ),
                            ),
                          ],
                        ],
                      ),
                    ),
                  ],
                  // Spark API Key Override (Optional, RAM-Only, Dual-Slot FLAG_SECURE — `DC-FC3-06`)
                  const Padding(
                    padding: EdgeInsets.symmetric(vertical: 14),
                    child: Divider(height: 1),
                  ),
                  _buildSparkApiKeySection(
                    resolveAppLanguage(context, widget.language),
                  ),
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildSparkApiKeySection(AppLanguage lang) {
    final bool hasCustomKey = widget.facade.hasCustomSparkApiKeyOverride;
    final bool isRtl = Directionality.of(context) == TextDirection.rtl;
    return Material(
      key: const Key('settings_spark_api_key_section'),
      color: KijijiTokens.surfacePaper,
      borderRadius: BorderRadius.circular(14),
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        key: const Key('settings_spark_api_key_row'),
        onTap: () => _openSparkApiKeyDialog(context),
        child: ConstrainedBox(
          constraints: const BoxConstraints(minHeight: 52),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            child: Row(
              children: <Widget>[
                const KijijiStiftIcon(
                  StiftIconId.key,
                  size: 17,
                  color: KijijiTokens.surfaceEspresso,
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        AppStrings.t(lang, 'wallet_network_api_key_row_title'),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 13,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                      const SizedBox(height: 3),
                      Container(
                        key: const Key('settings_spark_api_key_status_badge'),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 8,
                          vertical: 2,
                        ),
                        decoration: BoxDecoration(
                          color: hasCustomKey
                              ? KijijiTokens.statusPositiveTint
                              : KijijiTokens.surfaceCardWhite,
                          borderRadius: BorderRadius.circular(999),
                        ),
                        child: Text(
                          AppStrings.t(
                            lang,
                            hasCustomKey
                                ? 'spark_api_key_status_active'
                                : 'spark_api_key_status_unset',
                          ),
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.w800,
                            color: hasCustomKey
                                ? KijijiTokens.statusPositiveInk
                                : KijijiTokens.inkSecondary,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 6),
                Transform.flip(
                  flipX: isRtl,
                  child: const KijijiStiftIcon(
                    StiftIconId.chevronRight,
                    size: 16,
                    color: KijijiTokens.inkMuted,
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildSlotPill({
    required Key key,
    required String label,
    required bool selected,
    required VoidCallback onTap,
  }) {
    return Expanded(
      child: Material(
        color:
            selected ? KijijiTokens.surfaceEspresso : Colors.transparent,
        borderRadius: BorderRadius.circular(999),
        child: InkWell(
          key: key,
          onTap: onTap,
          borderRadius: BorderRadius.circular(999),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
            child: Text(
              label,
              textAlign: TextAlign.center,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w800,
                color: selected
                    ? const Color(0xFFFFFFFF)
                    : KijijiTokens.inkSecondary,
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _WalletPreferencesCard extends StatefulWidget {
  const _WalletPreferencesCard({
    required this.facade,
    required this.snapshot,
    required this.activeCommunityCurrency,
    this.initiallyExpanded = true,
    this.onStateChanged,
  });

  final AppRuntimeFacade facade;
  final HomeSnapshot snapshot;
  final String activeCommunityCurrency;
  final bool initiallyExpanded;
  final VoidCallback? onStateChanged;

  @override
  State<_WalletPreferencesCard> createState() => _WalletPreferencesCardState();
}

class _WalletPreferencesCardState extends State<_WalletPreferencesCard> {
  static const List<int> _quickZapPresets = <int>[21, 50, 100, 500];

  late final TextEditingController _customZapController;
  String? _statusMessage;
  bool _statusIsError = false;

  @override
  void initState() {
    super.initState();
    _customZapController = TextEditingController(
      text: '${widget.facade.quickZapDefaultSats}',
    );
  }

  @override
  void didUpdateWidget(covariant _WalletPreferencesCard oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.facade != widget.facade) {
      _customZapController.text = '${widget.facade.quickZapDefaultSats}';
    }
  }

  @override
  void dispose() {
    _customZapController.dispose();
    super.dispose();
  }

  void _selectCurrency(String? currency) {
    final WalletOperationResult res =
        widget.facade.configureFiatPreferences(currency);
    setState(() {
      _statusMessage = res.message;
      _statusIsError = !res.success;
    });
    if (res.success) {
      widget.onStateChanged?.call();
    }
  }

  void _applyQuickZap(int sats) {
    final WalletOperationResult res =
        widget.facade.configureQuickZapDefault(sats);
    setState(() {
      if (res.success) {
        _customZapController.text = '$sats';
      }
      _statusMessage = res.message;
      _statusIsError = !res.success;
    });
    if (res.success) {
      widget.onStateChanged?.call();
    }
  }

  @override
  Widget build(BuildContext context) {
    final String? currentOverride = widget.facade.preferredCurrencyOverride;
    final int currentZap = widget.facade.quickZapDefaultSats;
    final int? typedZap = int.tryParse(_customZapController.text.trim());
    final bool showPinNote =
        currentZap > quickZapPinlessCapSats ||
        (typedZap != null && typedZap > quickZapPinlessCapSats);
    final String normalizedActiveCcy =
        widget.activeCommunityCurrency.trim().toUpperCase();
    final bool defaultSelected = currentOverride == null ||
        currentOverride.isEmpty ||
        currentOverride.trim().toUpperCase() == normalizedActiveCcy;

    // Flat, directly-visible Wallet Preferences card (`P1-6`: zero redundant nested accordion
    // inside the Wallet drawer, zero duplicate active currency chip).
    return BorderlessCard(
      key: const Key('settings_wallet_preferences_card'),
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          const Text(
            'Fiat Currency',
            style: TextStyle(
              fontSize: 12.5,
              fontWeight: FontWeight.w800,
              color: KijijiTokens.inkPrimary,
            ),
          ),
          const SizedBox(height: 8),
          Wrap(
            key: const Key('settings_fiat_currency_selector'),
            spacing: 6,
            runSpacing: 6,
            children: <Widget>[
              ChoiceChip(
                key: const Key('settings_fiat_chip_default'),
                label: Text('Default (${widget.activeCommunityCurrency})'),
                selected: defaultSelected,
                selectedColor: KijijiTokens.surfaceSunGold,
                backgroundColor: KijijiTokens.surfacePaper,
                side: BorderSide.none,
                onSelected: (_) => _selectCurrency(null),
              ),
              ...allowedFiatPreferences
                  .where(
                    (String code) =>
                        code.trim().toUpperCase() != normalizedActiveCcy,
                  )
                  .map((String code) {
                final bool isSatsOnly = code == 'SATS_ONLY';
                final bool selected =
                    currentOverride?.trim().toUpperCase() == code;
                return ChoiceChip(
                  key: Key('settings_fiat_chip_$code'),
                  label: Text(isSatsOnly ? 'Sats only' : code),
                  selected: selected,
                  selectedColor: KijijiTokens.surfaceSunGold,
                  backgroundColor: KijijiTokens.surfacePaper,
                  side: BorderSide.none,
                  onSelected: (_) => _selectCurrency(code),
                );
              }),
            ],
          ),
          const Padding(
            padding: EdgeInsets.symmetric(vertical: 14),
            child: Divider(height: 1),
          ),
          const Text(
            'Quick-Zap Default (sats)',
            style: TextStyle(
              fontSize: 12.5,
              fontWeight: FontWeight.w800,
              color: KijijiTokens.inkPrimary,
            ),
          ),
          const SizedBox(height: 8),
          Wrap(
            key: const Key('settings_quick_zap_selector'),
            spacing: 6,
            runSpacing: 6,
            children: _quickZapPresets.map((int preset) {
              return ChoiceChip(
                key: Key('settings_quick_zap_chip_$preset'),
                label: Text('$preset sats'),
                selected: currentZap == preset,
                selectedColor: KijijiTokens.surfaceSunGold,
                backgroundColor: KijijiTokens.surfacePaper,
                side: BorderSide.none,
                onSelected: (_) => _applyQuickZap(preset),
              );
            }).toList(),
          ),
          const SizedBox(height: 10),
          _settingsFieldLabel('Custom (1–5,000 sats)'),
          Row(
            children: <Widget>[
              Expanded(
                child: TextField(
                  key: const Key('settings_quick_zap_custom_input'),
                  controller: _customZapController,
                  keyboardType: TextInputType.number,
                  onChanged: (_) => setState(() {}),
                  decoration: InputDecoration(
                    hintText: '1–5,000 sats',
                    isDense: true,
                    filled: true,
                    fillColor: KijijiTokens.surfacePaper,
                    border: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(12),
                      borderSide: BorderSide.none,
                    ),
                  ),
                ),
              ),
              const SizedBox(width: 8),
              FilledButton(
                key: const Key('settings_quick_zap_save_btn'),
                onPressed: () {
                  final int? parsed =
                      int.tryParse(_customZapController.text.trim());
                  if (parsed == null) {
                    setState(() {
                      _statusMessage =
                          'Enter a whole number between 1 and 5,000 sats.';
                      _statusIsError = true;
                    });
                    return;
                  }
                  _applyQuickZap(parsed);
                },
                style: FilledButton.styleFrom(
                  minimumSize: const Size(64, 44),
                  padding: const EdgeInsets.symmetric(horizontal: 14),
                ),
                child: const Text('Save'),
              ),
            ],
          ),
          if (showPinNote) ...<Widget>[
            const SizedBox(height: 8),
            Container(
              key: const Key('settings_quick_zap_pin_note'),
              padding: const EdgeInsets.symmetric(
                horizontal: 10,
                vertical: 7,
              ),
              decoration: BoxDecoration(
                color: KijijiTokens.statusCautionTint,
                borderRadius: BorderRadius.circular(10),
              ),
              child: const Row(
                children: <Widget>[
                  KijijiStiftIcon(
                    StiftIconId.padlock,
                    size: 14,
                    color: KijijiTokens.statusCaution,
                  ),
                  SizedBox(width: 6),
                  Expanded(
                    child: Text(
                      'Amounts above 1,000 sats require Spend PIN.',
                      style: TextStyle(
                        fontSize: 11.5,
                        fontWeight: FontWeight.w700,
                        color: KijijiTokens.statusCaution,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],
          if (_statusMessage != null) ...<Widget>[
            const SizedBox(height: 8),
            Text(
              _statusMessage!,
              key: const Key('settings_wallet_prefs_status'),
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w700,
                color: _statusIsError
                    ? KijijiTokens.statusDanger
                    : KijijiTokens.statusPositiveInk,
              ),
            ),
          ],
        ],
      ),
    );
  }
}

class _InternationalMediaSettingsCard extends StatefulWidget {
  const _InternationalMediaSettingsCard({
    required this.facade,
    this.initiallyExpanded = true,
    this.onStateChanged,
  });

  final AppRuntimeFacade facade;
  final bool initiallyExpanded;
  final VoidCallback? onStateChanged;

  @override
  State<_InternationalMediaSettingsCard> createState() =>
      _InternationalMediaSettingsCardState();
}

class _InternationalMediaSettingsCardState
    extends State<_InternationalMediaSettingsCard> {
  late bool _expanded = widget.initiallyExpanded;
  bool _showImages = true;
  String _blossomServer = AppRuntimeFacade.defaultPublicBlossomServerUrl;

  @override
  void initState() {
    super.initState();
    _syncFromFacade();
  }

  @override
  void didUpdateWidget(covariant _InternationalMediaSettingsCard oldWidget) {
    super.didUpdateWidget(oldWidget);
    _syncFromFacade();
  }

  void _syncFromFacade() {
    try {
      _showImages = widget.facade.showInternationalImages;
      _blossomServer = widget.facade.publicBlossomServerUrl;
    } on StateError {
      // Preserve last cached values if facade was disposed during Reset Device close.
    }
  }

  Future<void> _openPublicBlossomDialog(BuildContext context) async {
    final bool? updated = await showDialog<bool>(
      context: context,
      builder: (BuildContext _) => _PublicBlossomServerDialog(
        facade: widget.facade,
        initialUrl: _blossomServer,
      ),
    );
    if (!mounted || updated != true) return;
    setState(_syncFromFacade);
    widget.onStateChanged?.call();
  }

  @override
  Widget build(BuildContext context) {
    final bool showImages = _showImages;
    final String blossomServer = _blossomServer;
    final String hostShort =
        Uri.tryParse(blossomServer)?.host ?? blossomServer;
    return BorderlessCard(
      key: const Key('settings_international_media_card'),
      padding: EdgeInsets.zero,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          InkWell(
            key: const Key('settings_international_media_toggle'),
            onTap: () => setState(() => _expanded = !_expanded),
            borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
            child: ConstrainedBox(
              constraints: const BoxConstraints(minHeight: 52),
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 16,
                  vertical: 12,
                ),
                child: Row(
                  children: <Widget>[
                    const CircleAvatar(
                      radius: 18,
                      backgroundColor: KijijiTokens.surfacePaper,
                      child: KijijiStiftIcon(
                        StiftIconId.globe,
                        size: 18,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          const Text(
                            'International Media',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 13.5,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            '${showImages ? 'Photos On' : 'Photos Off'} · $hostShort',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontSize: 11.5,
                              color: KijijiTokens.inkSecondary,
                            ),
                          ),
                        ],
                      ),
                    ),
                    KijijiStiftIcon(
                      _expanded
                          ? StiftIconId.chevronUp
                          : StiftIconId.chevronDown,
                      size: 18,
                      color: KijijiTokens.inkMuted,
                    ),
                  ],
                ),
              ),
            ),
          ),
          if (_expanded) ...<Widget>[
            const Divider(height: 1, color: KijijiTokens.surfacePaper),
            SwitchListTile(
              key: const Key('settings_intl_images_switch'),
              title: const Text(
                'Show photos on International',
                style: TextStyle(
                  fontSize: 13.5,
                  fontWeight: FontWeight.w700,
                  color: KijijiTokens.inkPrimary,
                ),
              ),
              subtitle: const Text(
                'Display validated HTTPS photos directly in the public worldwide feed.',
                style: TextStyle(
                  fontSize: 11.5,
                  color: KijijiTokens.inkSecondary,
                ),
              ),
              value: showImages,
              onChanged: (bool next) {
                widget.facade.configureInternationalMedia(
                  showInternationalImages: next,
                );
                setState(_syncFromFacade);
                widget.onStateChanged?.call();
              },
            ),
            const Divider(height: 1, color: KijijiTokens.surfacePaper),
            InkWell(
              key: const Key('settings_public_blossom_row'),
              onTap: () => _openPublicBlossomDialog(context),
              borderRadius: const BorderRadius.vertical(
                bottom: Radius.circular(22),
              ),
              child: Padding(
                padding: const EdgeInsets.fromLTRB(16, 12, 14, 14),
                child: Row(
                  children: <Widget>[
                    const KijijiStiftIcon(
                      StiftIconId.image,
                      size: 18,
                      color: KijijiTokens.inkSecondary,
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          const Text(
                            'Public Blossom Server',
                            style: TextStyle(
                              fontSize: 13.5,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Directionality(
                            textDirection: TextDirection.ltr,
                            child: Text(
                              blossomServer,
                              key: const Key('settings_public_blossom_value'),
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 12,
                                fontFamily: 'monospace',
                                color: KijijiTokens.inkSecondary,
                              ),
                            ),
                          ),
                          Builder(
                            builder: (_) {
                              final List<String> chain = AppRuntimeFacade
                                  .publicBlossomFallbackChainFor(
                                blossomServer,
                                blockedHosts:
                                    widget.facade.privateCommunityHosts,
                              );
                              final List<String> fallbacks = chain.length > 1
                                  ? chain
                                      .skip(1)
                                      .map(
                                        (String u) =>
                                            Uri.tryParse(u)?.host ?? u,
                                      )
                                      .toList(growable: false)
                                  : const <String>[];
                              if (fallbacks.isEmpty) {
                                return const SizedBox.shrink();
                              }
                              return Padding(
                                padding: const EdgeInsets.only(top: 3),
                                child: Text(
                                  'Auto-fallback: ${fallbacks.join(' · ')}',
                                  key: const Key(
                                    'settings_public_blossom_fallbacks',
                                  ),
                                  maxLines: 2,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontSize: 11,
                                    color: KijijiTokens.inkMuted,
                                  ),
                                ),
                              );
                            },
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 8),
                    Transform.flip(
                      flipX: Directionality.of(context) == TextDirection.rtl,
                      child: const KijijiStiftIcon(
                        StiftIconId.chevronRight,
                        size: 16,
                        color: KijijiTokens.inkMuted,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }
}

class _PublicBlossomServerDialog extends StatefulWidget {
  const _PublicBlossomServerDialog({
    required this.facade,
    required this.initialUrl,
  });

  final AppRuntimeFacade facade;
  final String initialUrl;

  @override
  State<_PublicBlossomServerDialog> createState() =>
      _PublicBlossomServerDialogState();
}

class _PublicBlossomServerDialogState
    extends State<_PublicBlossomServerDialog> {
  late final TextEditingController _controller;
  String? _errorText;

  @override
  void initState() {
    super.initState();
    _controller = TextEditingController(text: widget.initialUrl);
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  void _save() {
    final TownsquareActionResult res = widget.facade.configureInternationalMedia(
      publicBlossomServerUrl: _controller.text.trim(),
    );
    if (res.success) {
      Navigator.of(context).pop(true);
      return;
    }
    setState(() {
      _errorText = friendlyWalletErrorMessage(
        resolveAppLanguage(context),
        res.errorCode,
      );
    });
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      key: const Key('settings_public_blossom_dialog'),
      backgroundColor: KijijiTokens.surfaceCardWhite,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(20)),
      title: const Text(
        'Public Blossom Server',
        style: TextStyle(
          fontSize: 16,
          fontWeight: FontWeight.w800,
          color: KijijiTokens.inkPrimary,
        ),
      ),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          const Text(
            'HTTPS host used when uploading photos to the public International feed. If your primary server is unavailable, Kijiji tries up to 3 public fallbacks automatically. Private community servers are never used.',
            style: TextStyle(
              fontSize: 12.5,
              height: 1.38,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          const SizedBox(height: 6),
          Text(
            'Automatic fallbacks: ${AppRuntimeFacade.publicBlossomFallbackUrls.map((String u) => Uri.tryParse(u)?.host ?? u).join(' → ')}',
            key: const Key('settings_public_blossom_dialog_fallbacks'),
            style: const TextStyle(
              fontSize: 11.5,
              color: KijijiTokens.inkMuted,
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            key: const Key('settings_public_blossom_input'),
            controller: _controller,
            keyboardType: TextInputType.url,
            autocorrect: false,
            decoration: InputDecoration(
              hintText: AppRuntimeFacade.defaultPublicBlossomServerUrl,
              filled: true,
              fillColor: KijijiTokens.surfacePaper,
              border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(14),
                borderSide: BorderSide.none,
              ),
              contentPadding: const EdgeInsets.symmetric(
                horizontal: 12,
                vertical: 10,
              ),
            ),
            onSubmitted: (_) => _save(),
          ),
          if (_errorText != null) ...<Widget>[
            const SizedBox(height: 8),
            Text(
              _errorText!,
              key: const Key('settings_public_blossom_error'),
              style: const TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w700,
                color: KijijiTokens.statusDanger,
              ),
            ),
          ],
        ],
      ),
      actions: <Widget>[
        TextButton(
          key: const Key('settings_public_blossom_reset_btn'),
          onPressed: () {
            _controller.text = AppRuntimeFacade.defaultPublicBlossomServerUrl;
            setState(() => _errorText = null);
          },
          child: const Text('Default'),
        ),
        TextButton(
          onPressed: () => Navigator.of(context).pop(false),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('settings_public_blossom_save_btn'),
          onPressed: _save,
          child: const Text('Save'),
        ),
      ],
    );
  }
}

/// Dedicated `FLAG_SECURE` modal dialog for optional RAM-only Spark API key
/// override (`DC-FC3-06`, `SEC-FC-04`, `CR-P3-07`).
///
/// Acquires `ScreenSecurityController.acquireSensitiveLock()` unconditionally
/// on BOTH Personal and Shop slots, never echoes any existing key, wipes its
/// `TextEditingController` in `try/finally` and `dispose()`, and renders a
/// calm disabled informational card on web surfaces.
class _SparkApiKeyOverrideDialog extends StatefulWidget {
  const _SparkApiKeyOverrideDialog({
    required this.facade,
    required this.isWebSurface,
    required this.language,
    required this.screenSecurity,
  });

  final AppRuntimeFacade facade;
  final bool isWebSurface;
  final AppLanguage language;
  final ScreenSecurityController screenSecurity;

  @override
  State<_SparkApiKeyOverrideDialog> createState() =>
      _SparkApiKeyOverrideDialogState();
}

class _SparkApiKeyOverrideDialogState
    extends State<_SparkApiKeyOverrideDialog> {
  final TextEditingController _apiKeyController = TextEditingController();
  bool _securityLockHeld = false;
  bool _updated = false;
  String? _statusMessage;
  bool _statusIsError = false;

  @override
  void initState() {
    super.initState();
    _securityLockHeld = true;
    widget.screenSecurity.acquireSensitiveLock().ignore();
  }

  @override
  void dispose() {
    if (_securityLockHeld) {
      _securityLockHeld = false;
      widget.screenSecurity.releaseSensitiveLock().ignore();
    }
    _apiKeyController.clear();
    _apiKeyController.dispose();
    super.dispose();
  }

  void _saveKey() {
    final String candidate = _apiKeyController.text.trim();
    try {
      if (widget.isWebSurface) {
        setState(() {
          _statusMessage =
              AppStrings.t(widget.language, 'spark_api_key_web_disabled');
          _statusIsError = true;
        });
        return;
      }
      if (candidate.isEmpty) {
        setState(() {
          _statusMessage =
              AppStrings.t(widget.language, 'spark_api_key_empty_error');
          _statusIsError = true;
        });
        return;
      }
      final WalletOperationResult res =
          widget.facade.configureSparkApiKey(candidate);
      setState(() {
        if (res.success) {
          _updated = true;
          _statusMessage =
              AppStrings.t(widget.language, 'spark_api_key_status_active');
          _statusIsError = false;
        } else {
          _statusMessage = friendlyWalletErrorMessage(
            widget.language,
            res.errorCode,
            res.message,
          );
          _statusIsError = true;
        }
      });
    } finally {
      _apiKeyController.clear();
    }
  }

  void _clearKey() {
    try {
      if (widget.isWebSurface) return;
      final WalletOperationResult res = widget.facade.configureSparkApiKey('');
      setState(() {
        if (res.success) {
          _updated = true;
          _statusMessage =
              AppStrings.t(widget.language, 'spark_api_key_status_unset');
          _statusIsError = false;
        } else {
          _statusMessage = friendlyWalletErrorMessage(
            widget.language,
            res.errorCode,
            res.message,
          );
          _statusIsError = true;
        }
      });
    } finally {
      _apiKeyController.clear();
    }
  }

  @override
  Widget build(BuildContext context) {
    final bool hasCustomKey = widget.facade.hasCustomSparkApiKeyOverride;
    final AppLanguage lang = widget.language;
    return AlertDialog(
      key: const Key('settings_spark_api_key_dialog'),
      backgroundColor: KijijiTokens.surfaceCardWhite,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(20)),
      title: Row(
        children: <Widget>[
          const KijijiStiftIcon(
            StiftIconId.key,
            size: 18,
            color: KijijiTokens.surfaceEspresso,
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              AppStrings.t(lang, 'spark_api_key_title'),
              style: const TextStyle(
                fontSize: 16,
                fontWeight: FontWeight.w800,
                color: KijijiTokens.inkPrimary,
              ),
            ),
          ),
        ],
      ),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: Container(
                key: const Key('spark_api_key_dialog_status_badge'),
                padding:
                    const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                decoration: BoxDecoration(
                  color: hasCustomKey
                      ? KijijiTokens.statusPositiveTint
                      : KijijiTokens.surfacePaper,
                  borderRadius: BorderRadius.circular(999),
                ),
                child: Text(
                  AppStrings.t(
                    lang,
                    hasCustomKey
                        ? 'spark_api_key_status_active'
                        : 'spark_api_key_status_unset',
                  ),
                  style: TextStyle(
                    fontSize: 11.5,
                    fontWeight: FontWeight.w800,
                    color: hasCustomKey
                        ? KijijiTokens.statusPositiveInk
                        : KijijiTokens.inkSecondary,
                  ),
                ),
              ),
            ),
            const SizedBox(height: 10),
            Text(
              AppStrings.t(lang, 'spark_api_key_guidance'),
              style: const TextStyle(
                fontSize: 12,
                height: 1.4,
                color: KijijiTokens.inkSecondary,
              ),
            ),
            const SizedBox(height: 12),
            if (widget.isWebSurface)
              Container(
                key: const Key('settings_spark_api_key_web_disabled'),
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: KijijiTokens.surfacePaper,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    const KijijiStiftIcon(
                      StiftIconId.phone,
                      size: 16,
                      color: KijijiTokens.inkSecondary,
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        AppStrings.t(lang, 'spark_api_key_web_disabled'),
                        style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w600,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                    ),
                  ],
                ),
              )
            else ...<Widget>[
              _settingsFieldLabel(
                AppStrings.t(lang, 'spark_api_key_input_label'),
              ),
              Directionality(
                textDirection: TextDirection.ltr,
                child: TextField(
                  key: const Key('settings_spark_api_key_input'),
                  controller: _apiKeyController,
                  obscureText: true,
                  autocorrect: false,
                  enableSuggestions: false,
                  textInputAction: TextInputAction.done,
                  onSubmitted: (_) => _saveKey(),
                  decoration: InputDecoration(
                    hintText: 'Paste key…',
                    isDense: true,
                    filled: true,
                    fillColor: KijijiTokens.surfacePaper,
                    border: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(14),
                      borderSide: BorderSide.none,
                    ),
                  ),
                ),
              ),
              const SizedBox(height: 12),
              Row(
                children: <Widget>[
                  Expanded(
                    child: FilledButton(
                      key: const Key('settings_spark_api_key_save_btn'),
                      onPressed: _saveKey,
                      style: FilledButton.styleFrom(
                        minimumSize: const Size(44, 44),
                      ),
                      child: Text(
                        AppStrings.t(lang, 'save_key'),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: OutlinedButton(
                      key: const Key('settings_spark_api_key_clear_btn'),
                      onPressed: _clearKey,
                      style: OutlinedButton.styleFrom(
                        minimumSize: const Size(44, 44),
                      ),
                      child: Text(
                        AppStrings.t(lang, 'clear_key'),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                  ),
                ],
              ),
            ],
            if (_statusMessage != null) ...<Widget>[
              const SizedBox(height: 10),
              Semantics(
                liveRegion: true,
                child: Text(
                  _statusMessage!,
                  key: const Key('settings_spark_api_key_status_msg'),
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                    color: _statusIsError
                        ? KijijiTokens.statusDanger
                        : KijijiTokens.statusPositiveInk,
                  ),
                ),
              ),
            ],
          ],
        ),
      ),
      actions: <Widget>[
        TextButton(
          key: const Key('settings_spark_api_key_close_btn'),
          style: TextButton.styleFrom(minimumSize: const Size(44, 44)),
          onPressed: () => Navigator.of(context).pop(_updated),
          child: Text(AppStrings.t(lang, 'close')),
        ),
      ],
    );
  }
}
