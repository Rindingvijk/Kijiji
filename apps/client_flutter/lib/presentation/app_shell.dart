/// Tier-3 Master-Shell v2 App Shell (`docs/design/DESIGN.md` v2):
/// Uniform Adaptive Deep Espresso Header (`#1E1512`) curving into Warm Paper (`#F7F1E8`),
/// 7-Tab Outlined Floating Cappuccino Dock (`#E2D2BE`), Desktop Sidebar, Notifications Screen,
/// & `OQ-EXP-04` Fail-Closed Web Companion Gate.
///
/// Strictly Tier 3 (`CR-S0-02` / `DAG-03`): ZERO imports of `lib/core/security/` or `dart:ffi`.
/// Routes 100% of domain, wallet, backup, and Web Companion operations through `AppRuntimeFacade`.

import 'dart:async' show StreamSubscription;
import 'dart:typed_data' show Uint8List;

import 'package:cupertino_ui/cupertino_ui.dart'
    show GlobalCupertinoLocalizations;
import 'package:flutter/services.dart'
    show Clipboard, ClipboardData, SystemUiOverlayStyle;
import 'package:flutter_localizations/flutter_localizations.dart'
    show GlobalWidgetsLocalizations;
import 'package:material_ui/material_ui.dart';

import '../application/app_runtime_facade.dart';
import '../application/screen_security_controller.dart';
import '../features/workshop/workshop_local_ai_sheet.dart';
import '../l10n/app_strings.dart';
import 'screens/bitcoin_amount_sheet.dart';
import 'screens/classroom_certificate_sheet.dart';
import 'screens/classroom_course_detail_sheet.dart';
import 'screens/classroom_lesson_sheet.dart';
import 'screens/communities_relays_sheet.dart';
import 'screens/compose_sheets.dart';
import 'screens/create_group_chat_sheet.dart';
import 'screens/customer_pos_display_screen.dart';
import 'screens/group_chat_sheet.dart';
import 'screens/international_profile_search_sheet.dart';
import 'screens/local_merchant_map_sheet.dart';
import 'screens/market_product_detail_sheet.dart';
import 'screens/merchant_claim_sheet.dart';
import 'screens/merchant_pos_sheet.dart';
import 'screens/notifications_screen.dart';
import 'screens/private_dms_sheet.dart';
import 'screens/profiles_settings_sheet.dart';
import 'screens/public_profile_sheet.dart';
import 'screens/report_content_sheet.dart';
import 'screens/settings_sheets.dart';
import 'screens/sovereign_backup_sheet.dart';
import 'screens/townsquare_thread_sheet.dart';
import 'screens/wallet_contacts_sheet.dart';
import 'screens/wallet_receipt_sheet.dart';
import 'screens/workshop_admin_login_sheet.dart';
import 'screens/workshop_drawers.dart';
import 'screens/zap_sheet.dart';
import 'theme.dart';
import 'widgets/blossom_image.dart';
import 'widgets/empty_state_sticker.dart';
import 'widgets/master_chrome.dart';
import 'widgets/payment_received_celebration_overlay.dart';
import 'widgets/rounded_sheet.dart';
import 'widgets/stift_icon.dart';
import 'widgets/tab_views.dart';
import 'widgets/wallet_counterparty_resolver.dart';

class SovereignCommunityApp extends StatefulWidget {
  const SovereignCommunityApp({
    super.key,
    required this.facade,
    this.initialLanguage = AppLanguage.en,
    this.initialViewState = ViewState.normal,
    this.initialConnectivity = ConnectivityState.online,
    this.onLockRequested,
    this.onCommunityLeft,
    this.onResetToOnboarding,
    this.textPolishService = TextPolishService.disabled,
    this.adminLoginDeepLinkBridge,
    this.appDeepLinkBridge,
    this.nowProvider,
    this.initialPaymentTarget,
    this.onInitialPaymentTargetConsumed,
  });

  final AppRuntimeFacade facade;
  final AppLanguage initialLanguage;
  final ViewState initialViewState;
  final ConnectivityState initialConnectivity;
  final Future<void> Function()? onLockRequested;
  final VoidCallback? onCommunityLeft;
  final Future<void> Function()? onResetToOnboarding;
  final TextPolishService textPolishService;
  final AdminLoginDeepLinkBridge? adminLoginDeepLinkBridge;
  final AppDeepLinkBridge? appDeepLinkBridge;
  final DateTime Function()? nowProvider;

  /// Sprint N: Optional one-shot payment target scanned while locked and
  /// handed off immediately after PIN/biometric unlock to open pre-filled Send.
  final String? initialPaymentTarget;
  final VoidCallback? onInitialPaymentTargetConsumed;

  @override
  State<SovereignCommunityApp> createState() => _SovereignCommunityAppState();
}

class _SovereignCommunityAppState extends State<SovereignCommunityApp>
    with SingleTickerProviderStateMixin, WidgetsBindingObserver {
  late AppLanguage _language = widget.initialLanguage;
  AppTab _activeTab = AppTab.home;
  TownsquareScope _townsquareScope = TownsquareScope.community;
  TownsquareFilter _townsquareFilter = TownsquareFilter.all;
  InternationalFilter _internationalFilter = InternationalFilter.all;
  List<TownsquarePostItem>? _internationalTrendingPosts;
  bool _loadingInternationalTrending = false;
  MarketSection _marketSection = MarketSection.products;
  String _marketQuery = '';
  bool _hideBalance = false;
  bool _showDockLabels = false;
  WalletOperationResult? _lastWalletOperation;
  SyncStatusDto? _syncStatus;
  bool _isSyncing = false;
  bool _syncPendingAgain = false;
  bool _isRefreshingRates = false;
  bool _townsquareSearchOpen = false;
  String _townsquareQuery = '';
  final TextEditingController _townsquareSearchController =
      TextEditingController();
  final TextEditingController _marketSearchController = TextEditingController();
  final GlobalKey<NavigatorState> _navigatorKey = GlobalKey<NavigatorState>();
  final GlobalKey _townsquareHeaderBodyKey = GlobalKey();
  late final AnimationController _townsquareHeaderController =
      AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 160),
    value: 0.0,
  );
  bool _sensitiveTabLockHeld = false;
  ScreenSecurityController? _tabSecurityController;
  StreamSubscription<String>? _adminLoginDeepLinkSub;
  StreamSubscription<ParsedAppDeepLink>? _appDeepLinkSub;
  bool _adminLoginSheetOpen = false;
  bool _appDeepLinkDialogOpen = false;
  final Set<String> _zappingPostIds = <String>{};
  AppUpdateCheckResult? _availableUpdate;
  bool _updateBannerDismissed = false;
  final Map<String, TownsquareNoteEngagement> _hydratedEngagement =
      <String, TownsquareNoteEngagement>{};
  final Map<String, QuotedNotePreview> _hydratedQuotedNotes =
      <String, QuotedNotePreview>{};
  String _lastHydratedFeedSig = '';
  bool _hydratingEngagement = false;
  final Set<String> _seenIncomingActivityIds = <String>{};
  int _acknowledgedIncomingWatermarkUnix = 0;
  late final int _sessionStartedAtUnix = _now().millisecondsSinceEpoch ~/ 1000;
  bool _celebrationDialogOpen = false;
  bool _syncingWalletBalance = false;
  DateTime? _lastWalletSyncAt;
  static const Duration _walletAutoSyncCooldown = Duration(seconds: 15);
  String? _consumedInitialPaymentTarget;
  bool _delegatedShopTabSelected = false;

  bool _isDelegatedShopStaff(HomeSnapshot snapshot) {
    if (snapshot.hasShopVault) return false;
    try {
      final List<String> roles = widget.facade.loadActiveMemberRoles();
      return roles.any((String r) {
        final String norm = r.trim().toLowerCase();
        return norm == 'cashier_pos' ||
            norm == 'shop_manager' ||
            norm == 'merchant_staff';
      });
    } on Object {
      return false;
    }
  }

  /// Resolves explicit POS delegation context (`CR-SO-B2` / `Decision A1`):
  /// Delegated staff NEVER pass `actorRole: 'merchant_owner'` and NEVER fall back
  /// to their own Personal pubkey when no merchant shop delegation is bound.
  ({String actorRole, String? shopPubkey, String? staffPubkey})
      _resolvePosDelegationContext(HomeSnapshot snapshot) {
    if (!_isDelegatedShopStaff(snapshot)) {
      return (
        actorRole: 'merchant_owner',
        shopPubkey: widget.facade.activeShopPubkey,
        staffPubkey: null,
      );
    }
    String ownPk = '';
    try {
      ownPk = widget.facade.loadOwnProfile(isShop: false).pubkey.trim();
    } on Object {
      ownPk = '';
    }
    final String ownPkLower = ownPk.toLowerCase();
    MerchantStaffMember? binding;
    try {
      final List<MerchantStaffMember> staffList =
          widget.facade.loadMerchantStaff();
      for (final MerchantStaffMember m in staffList) {
        if (m.isRevoked) continue;
        final String staffPk = m.staffPubkey.trim().toLowerCase();
        final String merchantPk = m.shopPubkey.trim();
        if (merchantPk.isEmpty) continue;
        if (ownPkLower.isNotEmpty && merchantPk.toLowerCase() == ownPkLower) {
          continue;
        }
        if (ownPkLower.isNotEmpty && staffPk == ownPkLower) {
          binding = m;
          break;
        }
      }
    } on Object {
      binding = null;
    }
    String delegatedRole = 'cashier_pos';
    final String? bindingRole = binding?.role.trim().toLowerCase();
    if (bindingRole == 'shop_manager' || bindingRole == 'cashier_pos') {
      delegatedRole = bindingRole!;
    } else {
      try {
        final List<String> roles = widget.facade.loadActiveMemberRoles();
        if (roles.any((String r) => r.trim().toLowerCase() == 'shop_manager')) {
          delegatedRole = 'shop_manager';
        }
      } on Object {
        delegatedRole = 'cashier_pos';
      }
    }
    return (
      actorRole: delegatedRole,
      shopPubkey: binding?.shopPubkey.trim(),
      staffPubkey: ownPk.isNotEmpty ? ownPk : null,
    );
  }

  void _openCustomerDisplayPreview(BuildContext context) {
    Navigator.of(context)
        .push<void>(
          MaterialPageRoute<void>(
            builder: (BuildContext routeContext) => CustomerPosDisplayScreen(
              facade: widget.facade,
              isPreviewMode: true,
            ),
          ),
        )
        .ignore();
  }

  DateTime _now() => (widget.nowProvider ?? DateTime.now)();

  AdminLoginDeepLinkBridge get _deepLinkBridge =>
      widget.adminLoginDeepLinkBridge ?? AdminLoginDeepLinkBridge.shared;

  AppDeepLinkBridge get _appDeepLinkBridge =>
      widget.appDeepLinkBridge ?? AppDeepLinkBridge.shared;

  void _attachAdminLoginDeepLinkBridge() {
    _adminLoginDeepLinkSub?.cancel();
    _deepLinkBridge.startListening();
    _adminLoginDeepLinkSub = _deepLinkBridge.uriStream.listen(
      _handleIncomingAdminLoginUri,
    );
  }

  void _attachAppDeepLinkBridge() {
    _appDeepLinkSub?.cancel();
    _appDeepLinkBridge.updateSessionGuard(
      isSessionUnlocked: true,
      isDeviceProvisioned: true,
    );
    _appDeepLinkBridge.startListening();
    _appDeepLinkSub = _appDeepLinkBridge.uriStream.listen(
      _handleIncomingAppDeepLink,
    );
  }

  Future<void> _consumePendingAppDeepLink() async {
    if (widget.facade.isWebSurface) return;
    try {
      final ParsedAppDeepLink? pending =
          await _appDeepLinkBridge.consumePendingUri(
        isSessionUnlocked: true,
        isDeviceProvisioned: true,
      );
      if (!mounted || pending == null) return;
      _handleIncomingAppDeepLink(pending);
    } on Object {
      // Fail-closed: never crash shell if native channel is absent.
    }
  }

  void _handleIncomingAppDeepLink(ParsedAppDeepLink link) {
    if (!mounted || _appDeepLinkDialogOpen) return;
    if (widget.facade.isWebSurface &&
        widget.facade.webAuthMode == WebAuthMode.unauthenticatedGate) {
      return;
    }
    final BuildContext? navContext =
        _navigatorKey.currentState?.overlay?.context ??
            _navigatorKey.currentContext;
    if (navContext == null || !navContext.mounted) return;
    if (link.isCommunityInvite) {
      // SEC-SJ-03: NEVER auto-join a community from an external URI — require explicit confirmation!
      _appDeepLinkDialogOpen = true;
      final String hostLabel = (link.relayHost ?? '').trim();
      showDialog<bool>(
        context: navContext,
        builder: (BuildContext dialogContext) => AlertDialog(
          key: const Key('deeplink_join_confirm_dialog'),
          backgroundColor: KijijiTokens.surfaceCardWhite,
          title: Text(AppStrings.t(_language, 'deeplink_confirm_join_title')),
          content: Text(
            AppStrings.t(_language, 'deeplink_confirm_join_body')
                .replaceAll('{host}', hostLabel),
          ),
          actions: <Widget>[
            TextButton(
              key: const Key('deeplink_join_cancel_btn'),
              onPressed: () => Navigator.of(dialogContext).pop(false),
              child: Text(AppStrings.t(_language, 'cancel')),
            ),
            FilledButton(
              key: const Key('deeplink_join_continue_btn'),
              onPressed: () => Navigator.of(dialogContext).pop(true),
              style: FilledButton.styleFrom(
                backgroundColor: KijijiTokens.surfaceEspresso,
                foregroundColor: const Color(0xFFFFFFFF),
              ),
              child: Text(AppStrings.t(_language, 'continue_cta')),
            ),
          ],
        ),
      ).then((bool? confirmed) {
        _appDeepLinkDialogOpen = false;
        if (!mounted || confirmed != true) return;
        final BuildContext? ctx =
            _navigatorKey.currentState?.overlay?.context ??
                _navigatorKey.currentContext;
        if (ctx == null || !ctx.mounted) return;
        _openCommunitiesRelaysSheet(
          ctx,
          initialInviteCode: link.inviteCode,
          initialRelayUrl: link.canonicalRelayWssUrl,
        );
      });
      return;
    }
    if (link.isPayment && (link.paymentTarget ?? '').trim().isNotEmpty) {
      // SEC-SJ-03: NEVER auto-pay from a deep link — prefill Send sheet for explicit quote & PIN!
      _openAmountSheet(
        navContext,
        snapshot: widget.facade.loadHomeSnapshot(),
        mode: BitcoinAmountSheetMode.send,
        recipientTarget: link.paymentTarget!.trim(),
      );
    }
  }

  static bool _isSettledWalletStatus(String raw) {
    final String norm = raw.trim().toUpperCase();
    return norm == 'SETTLED' || norm == 'CONFIRMED';
  }

  void _seedIncomingWalletActivityBaseline() {
    _seenIncomingActivityIds.clear();
    try {
      _seenIncomingActivityIds.addAll(
        widget.facade.loadAcknowledgedIncomingPaymentIds(),
      );
      _acknowledgedIncomingWatermarkUnix =
          widget.facade.loadAcknowledgedIncomingWatermarkUnix();
      for (final WalletActivityItem item
          in widget.facade.loadWalletActivities()) {
        final String cleanId = item.id.trim();
        if (item.isIncoming &&
            cleanId.isNotEmpty &&
            _isSettledWalletStatus(item.status)) {
          _seenIncomingActivityIds.add(cleanId);
        }
      }
    } on Object {
      // Ignore if vault is locked or disposed in a test double.
    }
  }

  void _checkAndCelebrateNewIncomingPayments(BuildContext context) {
    if (!mounted || _celebrationDialogOpen) return;
    List<WalletActivityItem> activities;
    Set<String> persistedAckIds;
    int persistedWatermark;
    try {
      persistedAckIds = widget.facade.loadAcknowledgedIncomingPaymentIds();
      persistedWatermark =
          widget.facade.loadAcknowledgedIncomingWatermarkUnix();
      _seenIncomingActivityIds.addAll(persistedAckIds);
      if (persistedWatermark > _acknowledgedIncomingWatermarkUnix) {
        _acknowledgedIncomingWatermarkUnix = persistedWatermark;
      }
      activities = widget.facade.loadWalletActivities();
    } on Object {
      return;
    }

    final List<String> allNewlySeenIds = <String>[];
    int maxSeenTimestampUnix = _acknowledgedIncomingWatermarkUnix;
    WalletActivityItem? newlyArrived;

    for (final WalletActivityItem item in activities) {
      final String cleanId = item.id.trim();
      if (!item.isIncoming ||
          cleanId.isEmpty ||
          !_isSettledWalletStatus(item.status)) {
        continue;
      }
      if (_seenIncomingActivityIds.contains(cleanId)) continue;

      _seenIncomingActivityIds.add(cleanId);
      allNewlySeenIds.add(cleanId);

      final int ts = item.timestampUnix ?? 0;
      if (ts > maxSeenTimestampUnix) {
        maxSeenTimestampUnix = ts;
      }

      // First-upgrade / historical-sync guard (`Sprint M` M2):
      // Never celebrate historical payments already <= durable watermark OR
      // pre-existing historical payments (> 120s before session start) on initial
      // un-watermarked upgrade / wallet recovery sync!
      final bool isHistoricalByWatermark = ts > 0 &&
          _acknowledgedIncomingWatermarkUnix > 0 &&
          ts <= _acknowledgedIncomingWatermarkUnix;
      final bool isHistoricalPreSessionBaseline = ts > 0 &&
          _acknowledgedIncomingWatermarkUnix == 0 &&
          persistedAckIds.isEmpty &&
          ts < (_sessionStartedAtUnix - 120);

      if (!isHistoricalByWatermark &&
          !isHistoricalPreSessionBaseline &&
          newlyArrived == null &&
          item.amountSats > 0) {
        newlyArrived = item;
      }
    }

    // Persist acknowledgments + watermark durably BEFORE displaying the overlay
    // (and silently for historical baselines) so force-kill/restarts NEVER replay!
    if (allNewlySeenIds.isNotEmpty) {
      _acknowledgedIncomingWatermarkUnix = maxSeenTimestampUnix;
      try {
        widget.facade.acknowledgeIncomingPayments(
          paymentIds: allNewlySeenIds,
          watermarkUnix: maxSeenTimestampUnix,
        );
      } on Object {
        // Best-effort durable persistence; RAM set still blocks same-session replay.
      }
    }

    if (newlyArrived == null) return;
    final BuildContext? navContext =
        _navigatorKey.currentState?.overlay?.context ??
            (context.mounted ? context : _navigatorKey.currentContext);
    if (navContext == null || !navContext.mounted) return;

    List<UserProfileModel> knownProfiles = const <UserProfileModel>[];
    List<WalletContactItem> walletContacts = const <WalletContactItem>[];
    try {
      knownProfiles = widget.facade.loadKnownProfiles();
      walletContacts = widget.facade.loadWalletContacts();
    } on Object {
      // Fall back cleanly if unavailable.
    }
    final ResolvedWalletCounterparty resolved = resolveWalletCounterparty(
      newlyArrived,
      knownProfiles: knownProfiles,
      walletContacts: walletContacts,
    );

    _celebrationDialogOpen = true;
    showPaymentReceivedCelebration(
      context: navContext,
      amountSats: newlyArrived.amountSats,
      snapshot: widget.facade.loadHomeSnapshot(),
      senderLabel: resolved.hasRealCounterparty ? resolved.displayName : null,
      senderMemo: resolved.memo,
      screenSecurity:
          ScreenSecurityScope.readOf(context) ?? ScreenSecurityController.shared,
    ).whenComplete(() {
      _celebrationDialogOpen = false;
    });
  }

  Future<void> _checkForAppUpdateSilently() async {
    if (!mounted || widget.initialConnectivity == ConnectivityState.offline) {
      return;
    }
    try {
      final AppUpdateCheckResult res = await widget.facade.checkAppUpdate(
        currentVersion: '1.0.0',
        currentBuildNumber: 1,
      );
      if (!mounted) return;
      if (res.success &&
          res.updateAvailable &&
          res.preferredDownloadUrl().trim().isNotEmpty) {
        setState(() {
          _availableUpdate = res;
        });
      }
    } on Object {
      // Passive update check fails silently when offline or unavailable.
    }
  }

  void _scheduleTownsquareEngagementHydration(
    List<TownsquarePostItem> feedPosts,
  ) {
    if (_hydratingEngagement ||
        feedPosts.isEmpty ||
        _townsquareScope == TownsquareScope.dms) {
      return;
    }
    final List<String> eventIds = <String>[];
    final Set<String> seenEventIds = <String>{};
    final List<String> quotedIds = <String>[];
    final Set<String> seenQuotedIds = <String>{};
    for (final TownsquarePostItem p in feedPosts) {
      if (eventIds.length >= 40) break;
      final String id = p.id.trim();
      if (id.isNotEmpty && seenEventIds.add(id)) {
        eventIds.add(id);
      }
      for (final String q in <String>[
        ...p.quotedEventIds,
        ...ExternalMediaLinkSanitizer.extractQuotedEventIds(p.body),
      ]) {
        final String norm = q.trim().toLowerCase();
        if (norm.isNotEmpty &&
            quotedIds.length < 20 &&
            seenQuotedIds.add(norm)) {
          quotedIds.add(norm);
        }
      }
    }
    if (eventIds.isEmpty && quotedIds.isEmpty) return;
    final String sig =
        '${_townsquareScope.name}:${eventIds.join(",")}|${quotedIds.join(",")}';
    if (sig == _lastHydratedFeedSig) return;
    _lastHydratedFeedSig = sig;
    _hydratingEngagement = true;
    widget.facade
        .hydrateTownsquareEngagement(
          scope: _townsquareScope,
          eventIds: eventIds,
          quotedEventIds: quotedIds,
        )
        .then((TownsquareEngagementHydrationResult res) {
      if (!mounted) return;
      _hydratingEngagement = false;
      if (!res.success) return;
      bool changed = false;
      for (final MapEntry<String, TownsquareNoteEngagement> e
          in res.engagement.entries) {
        _hydratedEngagement[e.key] = e.value;
        changed = true;
      }
      for (final MapEntry<String, QuotedNotePreview> e
          in res.quotedNotes.entries) {
        _hydratedQuotedNotes[e.key.trim().toLowerCase()] = e.value;
        changed = true;
      }
      if (changed) {
        setState(() {});
      }
    }).catchError((Object _) {
      _hydratingEngagement = false;
    });
  }

  Future<void> _handleWalletScanAndPay(
    BuildContext context,
    HomeSnapshot snapshot,
  ) async {
    // On Web or offline demo facades with no test scanner override installed,
    // immediately open Send manual fallback (`R-02`) without awaiting an
    // unavailable Android camera MethodChannel.
    if (!QrScannerBridge.shared.hasCustomScannerOverride &&
        (widget.facade.isWebSurface || widget.facade.supportsDemoBackupUnlock)) {
      _openAmountSheet(
        context,
        snapshot: snapshot,
        mode: BitcoinAmountSheetMode.send,
        walletSlot: snapshot.activeWalletSlot,
      );
      return;
    }

    final QrScanResult scan =
        await QrScannerBridge.shared.scanQr(QrScanMode.payment);
    if (!mounted) return;
    if (scan.isCancelled) return;
    final BuildContext? overlayCtx =
        _navigatorKey.currentState?.overlay?.context;
    final BuildContext activeCtx = context.mounted
        ? context
        : (overlayCtx != null && overlayCtx.mounted
            ? overlayCtx
            : context);
    if (!activeCtx.mounted) return;
    if (scan.isSuccess && (scan.payload ?? '').trim().isNotEmpty) {
      _openAmountSheet(
        activeCtx,
        snapshot: widget.facade.loadHomeSnapshot(),
        mode: BitcoinAmountSheetMode.send,
        walletSlot: snapshot.activeWalletSlot,
        recipientTarget: scan.payload!.trim(),
      );
      return;
    }
    if (scan.status == QrScanStatus.cameraUnavailable) {
      // Seamless 1-tap manual fallback on desktop/web/camera-less devices (`R-02`).
      _openAmountSheet(
        activeCtx,
        snapshot: widget.facade.loadHomeSnapshot(),
        mode: BitcoinAmountSheetMode.send,
        walletSlot: snapshot.activeWalletSlot,
      );
      return;
    }
    final String friendly = friendlyWalletErrorMessage(
      _language,
      scan.errorCode,
      null,
    );
    final ScaffoldMessengerState? messenger =
        ScaffoldMessenger.maybeOf(activeCtx);
    messenger?.showSnackBar(
      SnackBar(
        content: Text(friendly),
        action: scan.status == QrScanStatus.permissionDenied
            ? SnackBarAction(
                label: AppStrings.t(_language, 'manual_fallback_paste'),
                onPressed: () {
                  if (!mounted) return;
                  final BuildContext? ctx =
                      _navigatorKey.currentState?.overlay?.context ??
                          (context.mounted ? context : null);
                  if (ctx == null || !ctx.mounted) return;
                  _openAmountSheet(
                    ctx,
                    snapshot: widget.facade.loadHomeSnapshot(),
                    mode: BitcoinAmountSheetMode.send,
                    walletSlot: snapshot.activeWalletSlot,
                  );
                },
              )
            : null,
      ),
    );
  }

  Future<void> _consumePendingAdminLoginDeepLink() async {
    final String? pendingUri = await _deepLinkBridge.consumePendingUri();
    if (!mounted || pendingUri == null) return;
    _handleIncomingAdminLoginUri(pendingUri);
  }

  void _handleIncomingAdminLoginUri(String rawUri) {
    if (!mounted || _adminLoginSheetOpen) return;
    if (widget.facade.isWebSurface &&
        widget.facade.webAuthMode == WebAuthMode.unauthenticatedGate) {
      return;
    }
    final String? sanitized =
        AdminLoginDeepLinkBridge.sanitizeAdminLoginUri(rawUri);
    if (sanitized == null) return;
    final BuildContext? navContext = _navigatorKey.currentContext;
    if (navContext == null || !navContext.mounted) return;
    _openAdminDashboardLoginSheet(navContext, initialInput: sanitized);
  }

  void _openAdminDashboardLoginSheet(
    BuildContext context, {
    String? initialInput,
  }) {
    if (_adminLoginSheetOpen) return;
    _adminLoginSheetOpen = true;
    showWorkshopAdminLoginSheet(
      context: context,
      facade: widget.facade,
      initialInput: initialInput,
      onClassroomEventSigned: () {
        if (!mounted) return;
        setState(() {});
        _triggerPostPublishSync();
      },
    ).whenComplete(() {
      _adminLoginSheetOpen = false;
    });
  }

  bool get _isSensitiveTabActive =>
      !(widget.facade.isWebSurface &&
          widget.facade.webAuthMode == WebAuthMode.unauthenticatedGate) &&
      (_activeTab == AppTab.wallet ||
          (_activeTab == AppTab.townsquare &&
              _townsquareScope == TownsquareScope.dms));

  void _syncSensitiveTabSecurityLock() {
    final bool shouldLock = _isSensitiveTabActive;
    if (shouldLock && !_sensitiveTabLockHeld) {
      _tabSecurityController =
          ScreenSecurityScope.readOf(context) ?? ScreenSecurityController.shared;
      _sensitiveTabLockHeld = true;
      _tabSecurityController!.acquireSensitiveLock().ignore();
    } else if (!shouldLock && _sensitiveTabLockHeld) {
      _releaseSensitiveTabSecurityLock();
    }
  }

  void _releaseSensitiveTabSecurityLock() {
    if (!_sensitiveTabLockHeld) return;
    _sensitiveTabLockHeld = false;
    final ScreenSecurityController? controller = _tabSecurityController;
    _tabSecurityController = null;
    controller?.releaseSensitiveLock().ignore();
  }

  bool get _isTownsquareHeaderCollapsible =>
      _activeTab == AppTab.townsquare &&
      (_townsquareScope == TownsquareScope.community ||
          _townsquareScope == TownsquareScope.international);

  double _measuredTownsquareHeaderHeight() {
    final RenderObject? ro =
        _townsquareHeaderBodyKey.currentContext?.findRenderObject();
    if (ro is RenderBox && ro.hasSize && ro.size.height > 24.0) {
      return ro.size.height;
    }
    return 156.0;
  }

  bool _shouldDisableAnimations() {
    if (!mounted) return true;
    final BuildContext effectiveContext =
        _navigatorKey.currentContext ?? context;
    return MediaQuery.maybeDisableAnimationsOf(effectiveContext) ??
        WidgetsBinding
            .instance.platformDispatcher.accessibilityFeatures.disableAnimations;
  }

  void _resetTownsquareHeader({bool animate = true}) {
    if (_townsquareHeaderController.value <= 0.0 &&
        !_townsquareHeaderController.isAnimating) {
      return;
    }
    final bool disableAnimations = _shouldDisableAnimations();
    if (!animate || disableAnimations) {
      _townsquareHeaderController.value = 0.0;
    } else {
      _townsquareHeaderController.animateTo(
        0.0,
        duration: const Duration(milliseconds: 160),
        curve: Curves.easeOutCubic,
      );
    }
  }

  bool _handleTownsquareScrollNotification(ScrollNotification notification) {
    if (!_isTownsquareHeaderCollapsible) return false;
    if (notification.metrics.axis != Axis.vertical) return false;
    if (notification.depth != 0) return false;

    final double pixels = notification.metrics.pixels;
    final double maxExtent = notification.metrics.maxScrollExtent;

    if (notification is ScrollStartNotification) {
      if (_townsquareHeaderController.isAnimating) {
        _townsquareHeaderController.stop();
      }
      return false;
    }

    if (notification is ScrollUpdateNotification) {
      final double delta = notification.scrollDelta ?? 0.0;
      if (delta == 0.0) return false;
      if (pixels <= 0.0) {
        if (_townsquareHeaderController.value != 0.0) {
          _townsquareHeaderController.value = 0.0;
        }
        return false;
      }
      if (pixels > maxExtent && delta < 0.0) {
        return false;
      }
      if (maxExtent <= 0.0) {
        return false;
      }
      final double headerHeight = _measuredTownsquareHeaderHeight();
      final double next =
          (_townsquareHeaderController.value + (delta / headerHeight))
              .clamp(0.0, 1.0);
      if ((next - _townsquareHeaderController.value).abs() > 0.0001) {
        _townsquareHeaderController.value = next;
      }
      return false;
    }

    if (notification is ScrollEndNotification) {
      final double current = _townsquareHeaderController.value;
      final double target =
          pixels <= 8.0 ? 0.0 : (current >= 0.5 ? 1.0 : 0.0);
      if ((current - target).abs() > 0.001) {
        final bool disableAnimations = _shouldDisableAnimations();
        if (disableAnimations) {
          _townsquareHeaderController.value = target;
        } else {
          _townsquareHeaderController.animateTo(
            target,
            duration: const Duration(milliseconds: 160),
            curve: Curves.easeOutCubic,
          );
        }
      }
      return false;
    }

    return false;
  }

  void _selectTab(AppTab tab) {
    final bool reselectedTownsquare =
        tab == AppTab.townsquare && _activeTab == AppTab.townsquare;
    final bool switchedTab = tab != _activeTab;
    if (switchedTab) {
      _resetTownsquareHeader(animate: false);
      setState(() => _activeTab = tab);
    } else if (reselectedTownsquare) {
      _resetTownsquareHeader(animate: true);
    }
    _syncSensitiveTabSecurityLock();
    if (tab == AppTab.wallet) {
      _maybeRefreshWalletFiatRate();
    }
  }

  bool _shouldAutoRefreshFiatRate() {
    try {
      final HomeSnapshot snap = widget.facade.loadHomeSnapshot();
      return snap.rateFreshness != RateFreshnessBand.fresh ||
          snap.rateFetchedAtUnix <= 0 ||
          snap.rateHistory.isEmpty ||
          (snap.nowUnix - snap.rateFetchedAtUnix) > 300;
    } on Object {
      return false;
    }
  }

  void _maybeRefreshWalletFiatRate() {
    if (!mounted ||
        !widget.facade.isLiveNetworkEnabled ||
        widget.initialConnectivity == ConnectivityState.offline) {
      return;
    }
    if (_shouldAutoRefreshFiatRate()) {
      _refreshFiatRatesSilently(onlyIfStale: true).ignore();
    }
  }

  Future<void> _refreshFiatRatesSilently({
    bool force = false,
    bool onlyIfStale = false,
  }) async {
    if (!mounted || _isRefreshingRates) return;
    if (widget.initialConnectivity == ConnectivityState.offline) return;
    if (!force && !widget.facade.isLiveNetworkEnabled) return;
    if (!force && onlyIfStale && !_shouldAutoRefreshFiatRate()) return;
    _isRefreshingRates = true;
    try {
      final FiatRateRefreshResult res =
          await widget.facade.refreshFiatRatesAsync();
      if (mounted && res.success) {
        setState(() {});
      }
    } on Object {
      // Calmly preserve cached/fallback rate when offline, locked, or disposed.
    } finally {
      _isRefreshingRates = false;
    }
  }

  void _selectTownsquareScope(TownsquareScope scope) {
    final bool enteringInternational =
        scope == TownsquareScope.international &&
            _townsquareScope != TownsquareScope.international;
    _resetTownsquareHeader(animate: scope != TownsquareScope.dms);
    setState(() {
      _townsquareScope = scope;
      if (enteringInternational) {
        final bool hasPublicFollows =
            widget.facade.loadPublicFollowedPubkeys().isNotEmpty;
        _internationalFilter = hasPublicFollows
            ? InternationalFilter.following
            : InternationalFilter.all;
      }
    });
    _syncSensitiveTabSecurityLock();
    if (scope == TownsquareScope.international &&
        widget.facade.isLiveNetworkEnabled &&
        widget.initialConnectivity != ConnectivityState.offline &&
        !_isSyncing &&
        widget.facade
            .loadTownsquareFeed(scope: TownsquareScope.international)
            .isEmpty) {
      _handleSyncRefresh().ignore();
    }
  }

  Future<void> _loadInternationalTrending48h({
    bool forceRefresh = false,
  }) async {
    if (_loadingInternationalTrending) return;
    setState(() => _loadingInternationalTrending = true);
    try {
      final InternationalTrendingResult res =
          await widget.facade.loadInternationalTrending48h(
        forceRefresh: forceRefresh,
      );
      if (!mounted) return;
      if (res.success && res.posts.isNotEmpty) {
        setState(() {
          _internationalTrendingPosts = res.posts;
        });
      }
    } on Object {
      // Calmly keep local fallback feed if public trending fetch fails.
    } finally {
      if (mounted) {
        setState(() => _loadingInternationalTrending = false);
      }
    }
  }

  void _triggerPublicOutboxFlush() {
    if (!mounted ||
        !widget.facade.isLiveNetworkEnabled ||
        widget.initialConnectivity == ConnectivityState.offline) {
      return;
    }
    widget.facade.flushOutbox().ignore();
  }

  void _openInternationalProfileSearchSheet(BuildContext context) {
    showInternationalProfileSearchSheet(
      context: context,
      facade: widget.facade,
      onOpenProfile: (String pubkey) => _openPublicProfileSheet(
        context,
        pubkey,
        scope: TownsquareScope.international,
        zapScope: 'PUBLIC_INTERNATIONAL',
      ),
      onFollowChanged: () {
        if (mounted) {
          setState(() {});
          _triggerPublicOutboxFlush();
        }
      },
    );
  }

  static AppLanguage _languageFromCode(String code) {
    switch (code.trim().toLowerCase()) {
      case 'fr':
        return AppLanguage.fr;
      case 'sw':
        return AppLanguage.sw;
      case 'ur':
        return AppLanguage.ur;
      case 'en':
      default:
        return AppLanguage.en;
    }
  }

  void _hydratePreferencesFromFacade({bool allowInitialLanguageOverride = false}) {
    try {
      final SettingsPreferencesModel prefs =
          widget.facade.loadSettingsPreferences();
      _showDockLabels = prefs.showDockLabels;
      final AppLanguage persistedLang = _languageFromCode(prefs.languageCode);
      if (allowInitialLanguageOverride &&
          widget.initialLanguage != AppLanguage.en &&
          persistedLang == AppLanguage.en) {
        _language = widget.initialLanguage;
      } else {
        _language = persistedLang;
      }
    } on Object {
      // Keep safe defaults if facade is locked or disposed in a test double.
    }
  }

  void _persistDockLabels(bool value) {
    setState(() {
      _showDockLabels = value;
    });
    try {
      widget.facade.updateSettingsPreferences(showDockLabels: value);
    } on Object {
      // Non-fatal if vault is locked in a test double.
    }
  }

  void _persistLanguage(AppLanguage lang) {
    setState(() => _language = lang);
    try {
      widget.facade.updateSettingsPreferences(languageCode: lang.code);
    } on Object {
      // Non-fatal if vault is locked in a test double.
    }
  }

  Future<void> _syncWalletBalanceSilently({bool force = false}) async {
    if (!mounted || _syncingWalletBalance) return;
    if (!force) {
      if (!widget.facade.isLiveNetworkEnabled ||
          widget.facade.isWebSurface ||
          widget.initialConnectivity == ConnectivityState.offline ||
          _syncStatus?.connectivity == SyncConnectivityState.offline) {
        return;
      }
      final DateTime? last = _lastWalletSyncAt;
      if (last != null &&
          _now().difference(last) < _walletAutoSyncCooldown) {
        return;
      }
    }
    _syncingWalletBalance = true;
    try {
      final HomeSnapshot current = widget.facade.loadHomeSnapshot();
      if (!force && !current.isWalletUnlocked) {
        _lastWalletSyncAt = _now();
        return;
      }
      final HomeSnapshot synced = await widget.facade.syncWalletBalance(
        slot: current.activeWalletSlot,
      );
      _lastWalletSyncAt = _now();
      if (!mounted) return;
      if (synced.sparkSyncError == 'WALLET_BACKUP_REQUIRED') {
        return;
      }
      setState(() {});
      _checkAndCelebrateNewIncomingPayments(context);
    } on RuntimeCommandException catch (err) {
      if (err.errorCode == 'WALLET_BACKUP_REQUIRED') {
        _lastWalletSyncAt = _now();
      }
    } on Object {
      // Fail silently on transient wallet/network errors; UI stays calm.
    } finally {
      _syncingWalletBalance = false;
    }
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) {
      _syncWalletBalanceSilently().ignore();
    }
  }

  void _maybeConsumeInitialPaymentTarget() {
    if (!mounted) return;
    final String? raw = widget.initialPaymentTarget?.trim();
    if (raw == null || raw.isEmpty) {
      _consumedInitialPaymentTarget = null;
      return;
    }
    if (raw == _consumedInitialPaymentTarget) return;
    if (widget.facade.isWebSurface &&
        widget.facade.webAuthMode == WebAuthMode.unauthenticatedGate) {
      return;
    }
    final BuildContext? navContext =
        _navigatorKey.currentState?.overlay?.context ??
            _navigatorKey.currentContext;
    if (navContext == null || !navContext.mounted) return;
    _consumedInitialPaymentTarget = raw;
    widget.onInitialPaymentTargetConsumed?.call();
    _openAmountSheet(
      navContext,
      snapshot: widget.facade.loadHomeSnapshot(),
      mode: BitcoinAmountSheetMode.send,
      recipientTarget: raw,
    );
  }

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _hydratePreferencesFromFacade(allowInitialLanguageOverride: true);
    _seedIncomingWalletActivityBaseline();
    _syncSensitiveTabSecurityLock();
    _attachAdminLoginDeepLinkBridge();
    _attachAppDeepLinkBridge();
    _loadInitialSyncStatus().ignore();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) {
        _syncWalletBalanceSilently().ignore();
        _refreshFiatRatesSilently(onlyIfStale: true).ignore();
        _consumePendingAdminLoginDeepLink().ignore();
        _consumePendingAppDeepLink().ignore();
        _maybeConsumeInitialPaymentTarget();
        _checkForAppUpdateSilently().ignore();
      }
    });
  }

  @override
  void didUpdateWidget(covariant SovereignCommunityApp oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.initialPaymentTarget == null) {
      _consumedInitialPaymentTarget = null;
    } else if (widget.initialPaymentTarget != oldWidget.initialPaymentTarget) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) {
          _maybeConsumeInitialPaymentTarget();
        }
      });
    }
    if (!identical(
      oldWidget.adminLoginDeepLinkBridge,
      widget.adminLoginDeepLinkBridge,
    )) {
      _attachAdminLoginDeepLinkBridge();
    }
    if (!identical(
      oldWidget.appDeepLinkBridge,
      widget.appDeepLinkBridge,
    )) {
      _attachAppDeepLinkBridge();
    }
    if (!identical(oldWidget.facade, widget.facade)) {
      _delegatedShopTabSelected = false;
      _hydratePreferencesFromFacade(allowInitialLanguageOverride: true);
      _seedIncomingWalletActivityBaseline();
      _lastWalletSyncAt = null;
      _lastHydratedFeedSig = '';
      _hydratedEngagement.clear();
      _hydratedQuotedNotes.clear();
      _loadInitialSyncStatus().ignore();
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) {
          _syncWalletBalanceSilently().ignore();
          _refreshFiatRatesSilently(onlyIfStale: true).ignore();
          _checkForAppUpdateSilently().ignore();
        }
      });
    }
    _syncSensitiveTabSecurityLock();
  }

  bool _hasSyncableLiveRelay(String activeRelayUrl) {
    final String trimmedRelay = activeRelayUrl.trim();
    final bool hasLiveRelay = trimmedRelay.isNotEmpty &&
        !AppRuntimeFacade.isPlaceholderRelayUrl(trimmedRelay);
    final bool isExplicitPlaceholderRelay =
        trimmedRelay.isNotEmpty &&
        AppRuntimeFacade.isPlaceholderRelayUrl(trimmedRelay);
    final bool hasLivePublicRelays =
        !isExplicitPlaceholderRelay &&
        widget.facade.loadPublicRelays().any(
          (String r) =>
              r.trim().isNotEmpty &&
              !AppRuntimeFacade.isPlaceholderRelayUrl(r),
        );
    return hasLiveRelay || hasLivePublicRelays;
  }

  Future<void> _loadInitialSyncStatus() async {
    try {
      final SyncStatusDto status = await widget.facade.querySyncStatus();
      if (!mounted) return;
      setState(() => _syncStatus = status);
      if (widget.facade.isLiveNetworkEnabled &&
          widget.initialConnectivity != ConnectivityState.offline &&
          _hasSyncableLiveRelay(status.activeRelayUrl)) {
        _handleSyncRefresh(automatic: true).ignore();
      }
    } on Object {
      // Ignore if facade is locked, uninitialized, or disposed in a test double.
    }
  }

  void _triggerPostPublishSync() {
    if (!mounted ||
        !widget.facade.isLiveNetworkEnabled ||
        widget.initialConnectivity == ConnectivityState.offline) {
      return;
    }
    final String activeRelay =
        (_syncStatus?.activeRelayUrl ?? '').trim().isNotEmpty
            ? _syncStatus!.activeRelayUrl
            : widget.facade.loadActiveCommunity().relayUrl;
    if (!_hasSyncableLiveRelay(activeRelay)) {
      return;
    }
    if (_isSyncing) {
      _syncPendingAgain = true;
      return;
    }
    _handleSyncRefresh().ignore();
  }

  SyncStatusDto? _effectiveSyncStatus() {
    final SyncStatusDto? current = _syncStatus;
    if (current == null) {
      return null;
    }
    if (_isSyncing) {
      return current.copyWith(connectivity: SyncConnectivityState.syncing);
    }
    if (widget.initialConnectivity == ConnectivityState.offline &&
        current.connectivity == SyncConnectivityState.online) {
      return current.copyWith(connectivity: SyncConnectivityState.offline);
    }
    return current;
  }

  Future<void> _handleSyncRefresh({bool automatic = false}) async {
    if (_isSyncing) {
      _syncPendingAgain = true;
      return;
    }
    setState(() => _isSyncing = true);
    try {
      final SyncActiveCommunityResultDto res =
          await widget.facade.syncActiveCommunity(
        includePublicInternational: true,
        flushOutboxFirst: true,
      );
      if (!mounted) return;
      setState(() {
        _syncStatus = res.status;
        _isSyncing = false;
      });
      _checkAndCelebrateNewIncomingPayments(context);
      _refreshFiatRatesSilently(
        force: !automatic,
        onlyIfStale: automatic,
      ).ignore();
    } on RuntimeCommandException catch (err) {
      if (!mounted) return;
      SyncStatusDto base = _syncStatus ??
          const SyncStatusDto(
            connectivity: SyncConnectivityState.offline,
            activeRelayUrl: '',
            activeBlossomUrl: '',
            pendingOutboxCount: 0,
            revokedOrClosed: false,
            isLiveNetworkEnabled: false,
          );
      SyncStatusDto? authoritative;
      try {
        authoritative = await widget.facade.querySyncStatus();
      } on Object {
        // Fall back safely to cached base status if facade is locked/disposed.
      }
      if (!mounted) return;
      if (authoritative != null) {
        base = authoritative;
      }
      final bool hasJoinedRelay = base.activeRelayUrl.trim().isNotEmpty;
      final bool revoked = hasJoinedRelay &&
          ((authoritative?.revokedOrClosed ?? false) ||
              err.errorCode == 'RELAY_MEMBERSHIP_DENIED');
      setState(() {
        _syncStatus = base.copyWith(
          connectivity: revoked
              ? SyncConnectivityState.disconnected
              : SyncConnectivityState.offline,
          revokedOrClosed: revoked
              ? true
              : (hasJoinedRelay ? base.revokedOrClosed : false),
          lastErrorCode: err.errorCode,
        );
        _isSyncing = false;
      });
    } on Object {
      if (!mounted) return;
      setState(() => _isSyncing = false);
    } finally {
      if (mounted && !_isSyncing && _syncPendingAgain) {
        _syncPendingAgain = false;
        _handleSyncRefresh().ignore();
      }
    }
  }

  Future<void> _handleNativeLockRequested() async {
    final Future<void> Function()? lockCallback = widget.onLockRequested;
    if (lockCallback == null) return;
    _appDeepLinkBridge.clearPendingUri().ignore();
    _lastWalletOperation = null;
    _marketQuery = '';
    _marketSearchController.clear();
    _townsquareSearchOpen = false;
    _townsquareQuery = '';
    _townsquareSearchController.clear();
    _internationalTrendingPosts = null;
    _hydratedEngagement.clear();
    _hydratedQuotedNotes.clear();
    _lastHydratedFeedSig = '';
    _resetTownsquareHeader(animate: false);
    await lockCallback();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _adminLoginDeepLinkSub?.cancel();
    _adminLoginDeepLinkSub = null;
    _appDeepLinkSub?.cancel();
    _appDeepLinkSub = null;
    _releaseSensitiveTabSecurityLock();
    _townsquareHeaderController.dispose();
    _townsquareSearchController.dispose();
    _marketSearchController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      navigatorKey: _navigatorKey,
      title: 'Kijiji',
      debugShowCheckedModeBanner: false,
      theme: buildKijijiTheme(),
      locale: _language.locale,
      supportedLocales: AppLanguage.values
          .map((AppLanguage l) => l.locale)
          .toList(),
      localizationsDelegates: const <LocalizationsDelegate<dynamic>>[
        GlobalMaterialLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
      ],
      home: Builder(
        builder: (BuildContext innerContext) {
          return Directionality(
            key: const Key('app_root_directionality'),
            textDirection: _language.textDirection,
            child: _buildRootShell(innerContext),
          );
        },
      ),
    );
  }

  Widget _buildRootShell(BuildContext context) {
    // OQ-EXP-04: First-time unauthenticated Web users land on fail-closed Web Companion Gate
    if (widget.facade.isWebSurface &&
        widget.facade.webAuthMode == WebAuthMode.unauthenticatedGate) {
      return _buildWebOnboardingGate();
    }

    final HomeSnapshot snapshot = widget.facade.loadHomeSnapshot();

    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final bool isDesktop = constraints.maxWidth >= 900;
        final bool hideTownsquareFabForTourist =
            _activeTab == AppTab.townsquare &&
                widget.facade.isActiveMemberTourist &&
                ((_townsquareScope == TownsquareScope.community &&
                        !widget.facade.touristCanPostGeneral) ||
                    _townsquareScope == TownsquareScope.international);
        final bool showFab = widget.initialViewState == ViewState.normal &&
            ((_activeTab == AppTab.market &&
                    _marketSection == MarketSection.products) ||
                (_activeTab == AppTab.townsquare &&
                    !hideTownsquareFabForTourist));
        // Sprint K Bug #1: Dock labels default OFF (`false`) and strictly obey persisted SQLite preference.
        final bool effectiveShowDockLabels = _showDockLabels;

        final bool isDelegatedStaff = _isDelegatedShopStaff(snapshot);
        if (!isDelegatedStaff && _delegatedShopTabSelected) {
          WidgetsBinding.instance.addPostFrameCallback((_) {
            if (mounted && _delegatedShopTabSelected) {
              setState(() => _delegatedShopTabSelected = false);
            }
          });
        }
        final bool isShopWalletHeader = _activeTab == AppTab.wallet &&
            ((snapshot.hasShopVault &&
                    snapshot.activeWalletSlot == ProfileSlot.shop) ||
                (isDelegatedStaff && _delegatedShopTabSelected));
        final double systemNavBarBottom =
            isDesktop ? 0.0 : effectiveBottomSafeInset(context);
        int unreadNotificationsCount = 0;
        try {
          unreadNotificationsCount = widget.facade
              .loadNotifications()
              .where((AppNotificationItem n) => n.unread)
              .length;
        } on Object {
          unreadNotificationsCount = 0;
        }

        final Widget? adaptiveHeaderContent =
            _buildAdaptiveHeaderContent(context, snapshot);
        final SyncStatusDto? effectiveSync = _effectiveSyncStatus();
        final Color baseHeaderBg = isShopWalletHeader
            ? KijijiTokens.surfaceSunGold
            : KijijiTokens.surfaceEspresso;
        final Widget bodySheetInner = ColoredBox(
          color: KijijiTokens.surfacePaper,
          child: Padding(
            key: const Key('app_shell_body_nav_safe_inset'),
            padding: EdgeInsets.only(bottom: systemNavBarBottom),
            child: _buildBodyContent(context, snapshot),
          ),
        );
        final Widget? desktopSidebar = isDesktop
            ? DesktopMasterSidebar(
                activeTab: _activeTab,
                language: _language,
                communityShortName: snapshot.communityShortName,
                onSelectTab: _selectTab,
              )
            : null;
        final Widget? fabWidget = showFab
            ? FloatingActionButton(
                key: const Key('primary_add_fab'),
                backgroundColor: KijijiTokens.accentBitcoin,
                foregroundColor: KijijiTokens.surfaceEspresso,
                elevation: 4,
                shape: const CircleBorder(),
                tooltip: _activeTab == AppTab.market
                    ? 'Add Listing'
                    : (_townsquareScope == TownsquareScope.dms
                          ? 'New Chat'
                          : 'New Post'),
                onPressed: () {
                  if (_activeTab == AppTab.market) {
                    _openMarketAddProductSheet(context, snapshot);
                  } else if (_activeTab == AppTab.townsquare) {
                    if (_townsquareScope == TownsquareScope.dms) {
                      _openChatsNewActionSheet(context);
                    } else {
                      _openTownsquareComposeSheet(context, snapshot);
                    }
                  }
                },
                child: const KijijiStiftIcon(StiftIconId.plus, size: 26),
              )
            : null;
        final Widget? bottomNavWidget = isDesktop
            ? null
            : FloatingCappuccinoDock(
                activeTab: _activeTab,
                language: _language,
                showLabels: effectiveShowDockLabels,
                onSelectTab: _selectTab,
              );

        return AnimatedBuilder(
          animation: _townsquareHeaderController,
          child: bodySheetInner,
          builder: (BuildContext _, Widget? cachedBodySheetInner) {
            final double collapse = _isTownsquareHeaderCollapsible
                ? _townsquareHeaderController.value.clamp(0.0, 1.0)
                : 0.0;
            final Color chromeBg = _isTownsquareHeaderCollapsible
                ? Color.lerp(
                    baseHeaderBg,
                    KijijiTokens.surfacePaper,
                    collapse,
                  )!
                : baseHeaderBg;
            final double sheetTopRadius = _isTownsquareHeaderCollapsible
                ? KijijiTokens.sheetTopRadius * (1.0 - collapse)
                : KijijiTokens.sheetTopRadius;
            final BorderRadius sheetBorderRadius = sheetTopRadius <= 0.001
                ? BorderRadius.zero
                : BorderRadius.vertical(
                    top: Radius.circular(sheetTopRadius),
                  );
            final SystemUiOverlayStyle overlayStyle = isShopWalletHeader
                ? KijijiTokens.lightSurfaceOverlayStyle
                : (_isTownsquareHeaderCollapsible && collapse >= 0.5
                      ? KijijiTokens.lightSurfaceOverlayStyle
                      : KijijiTokens.darkHeaderOverlayStyle);

            final Widget mainColumn = ColoredBox(
              key: const Key('app_shell_chrome_backdrop'),
              color: chromeBg,
              child: Column(
                children: <Widget>[
                  EspressoMasterHeader(
                    activeTab: _activeTab,
                    snapshot: snapshot,
                    language: _language,
                    isShopWalletTheme: isShopWalletHeader,
                    unreadNotificationsCount: unreadNotificationsCount,
                    syncStatus: effectiveSync,
                    collapseProgress: collapse,
                    collapsibleBodyKey: _isTownsquareHeaderCollapsible
                        ? _townsquareHeaderBodyKey
                        : null,
                    onTapSyncStatus: () {
                      _handleSyncRefresh().ignore();
                      _openCommunitiesRelaysSheet(context);
                    },
                    onNotificationsPressed: () =>
                        _openNotificationsScreen(context, snapshot),
                    adaptiveContent: adaptiveHeaderContent,
                  ),
                  Expanded(
                    child: ClipRRect(
                      key: const Key('app_shell_content_sheet_clip'),
                      borderRadius: sheetBorderRadius,
                      child: cachedBodySheetInner,
                    ),
                  ),
                ],
              ),
            );

            return AnnotatedRegion<SystemUiOverlayStyle>(
              key: const Key('app_shell_system_ui_overlay_region'),
              value: overlayStyle,
              child: Scaffold(
                backgroundColor: KijijiTokens.surfacePaper,
                extendBody: !isDesktop,
                body: isDesktop
                    ? Row(
                        children: <Widget>[
                          desktopSidebar!,
                          Expanded(child: mainColumn),
                        ],
                      )
                    : mainColumn,
                floatingActionButton: fabWidget,
                bottomNavigationBar: bottomNavWidget,
              ),
            );
          },
        );
      },
    );
  }

  void _openNotificationsScreen(BuildContext context, HomeSnapshot snapshot) {
    List<AppNotificationItem> items = const <AppNotificationItem>[];
    try {
      items = widget.facade.loadNotifications();
    } on Object {
      items = const <AppNotificationItem>[];
    }
    final Future<void> navFuture = Navigator.of(context).push<void>(
      MaterialPageRoute<void>(
        builder: (BuildContext routeContext) => NotificationsScreen(
          language: _language,
          communityShortName: snapshot.communityShortName,
          notifications: items,
          nowUnix: snapshot.nowUnix,
          onExploreTownsquare: () => _selectTab(AppTab.townsquare),
          onSelectNotification: (AppNotificationItem item) =>
              _handleNotificationSelected(context, item),
          onPayNotificationPaymentRequest: (AppNotificationItem item) {
            final String target = (item.paymentRequestTarget ?? '').trim();
            if (target.isEmpty) return;
            widget.facade.markNotificationRead(item.id);
            showBitcoinAmountSheet(
              context: context,
              mode: BitcoinAmountSheetMode.send,
              facade: widget.facade,
              snapshot: widget.facade.loadHomeSnapshot(),
              recipientTarget: target,
              recipientDisplayName: item.title,
              initialAmountSats: item.paymentRequestSats,
              lockAmountToInvoice: item.paymentRequestSats != null,
              language: _language,
              onStateChanged: () => setState(() {}),
              onOpenBackupKit: () => _openSovereignBackupSheet(
                context,
                widget.facade.loadHomeSnapshot(),
              ),
            ).ignore();
          },
        ),
      ),
    );
    navFuture.whenComplete(() {
      if (mounted) {
        setState(() {});
      }
    });
  }

  void _handleNotificationSelected(
    BuildContext context,
    AppNotificationItem item,
  ) {
    widget.facade.markNotificationRead(item.id);
    switch (item.kind) {
      case AppNotificationKind.dm:
        final String? peerPk = item.peerPubkey?.trim();
        if (peerPk != null && peerPk.isNotEmpty) {
          widget.facade.markChatThreadRead(peerPk);
        }
        _resetTownsquareHeader(animate: false);
        setState(() {
          _activeTab = AppTab.townsquare;
          _townsquareScope = TownsquareScope.dms;
        });
        _syncSensitiveTabSecurityLock();
        if (peerPk != null && peerPk.isNotEmpty) {
          _openPrivateDmsSheet(context, initialPeerPubkey: peerPk);
        }
      case AppNotificationKind.groupMessage:
        final String? gid = item.groupId?.trim();
        if (gid != null && gid.isNotEmpty) {
          widget.facade.markChatThreadRead(gid);
        }
        _resetTownsquareHeader(animate: false);
        setState(() {
          _activeTab = AppTab.townsquare;
          _townsquareScope = TownsquareScope.dms;
        });
        _syncSensitiveTabSecurityLock();
        if (gid != null && gid.isNotEmpty) {
          for (final ChatGroupModel grp in widget.facade.loadChatGroups()) {
            if (grp.id == gid) {
              _openGroupChatSheet(context, grp);
              break;
            }
          }
        }
      case AppNotificationKind.townsquarePost:
        _resetTownsquareHeader(animate: false);
        setState(() {
          _activeTab = AppTab.townsquare;
          _townsquareScope = TownsquareScope.community;
          _townsquareFilter = TownsquareFilter.all;
        });
        _syncSensitiveTabSecurityLock();
        final String? targetPostId = item.postId?.trim();
        if (targetPostId != null && targetPostId.isNotEmpty) {
          for (final TownsquarePostItem post
              in widget.facade.loadTownsquareFeed(
            scope: TownsquareScope.community,
          )) {
            if (post.id == targetPostId) {
              _openTownsquareThreadSheet(
                context,
                widget.facade.loadHomeSnapshot(),
                post,
              );
              break;
            }
          }
        }
      case AppNotificationKind.eventRsvp:
        _resetTownsquareHeader(animate: false);
        setState(() {
          _activeTab = AppTab.townsquare;
          _townsquareScope = TownsquareScope.community;
          _townsquareFilter = TownsquareFilter.events;
        });
        _syncSensitiveTabSecurityLock();
        final String? eventPostId = item.postId?.trim();
        if (eventPostId != null && eventPostId.isNotEmpty) {
          for (final TownsquarePostItem post
              in widget.facade.loadTownsquareFeed(
            scope: TownsquareScope.community,
          )) {
            if (post.id == eventPostId) {
              _openTownsquareThreadSheet(
                context,
                widget.facade.loadHomeSnapshot(),
                post,
              );
              break;
            }
          }
        }
      case AppNotificationKind.merchantClaim:
        _resetTownsquareHeader(animate: false);
        setState(() {
          _activeTab = AppTab.market;
          _marketSection = MarketSection.merchants;
        });
        _syncSensitiveTabSecurityLock();
      case AppNotificationKind.classroom:
        if (item.id.startsWith('notif_classroom_sign_')) {
          setState(() {});
          _openAdminDashboardLoginSheet(context);
          break;
        }
        _resetTownsquareHeader(animate: false);
        setState(() {
          _activeTab = AppTab.classroom;
        });
        _syncSensitiveTabSecurityLock();
        final String? courseId = item.courseId?.trim();
        if (courseId != null && courseId.isNotEmpty) {
          for (final ClassroomCourseModel course
              in widget.facade.loadClassroomCourses()) {
            if (course.id == courseId) {
              _openClassroomCourseDetailSheet(context, course);
              break;
            }
          }
        }
      case AppNotificationKind.walletPayment:
        _selectTab(AppTab.wallet);
      case AppNotificationKind.moderationReport:
        _selectTab(AppTab.workshop);
        if (widget.facade.isActiveMemberSteward) {
          showWorkshopConfidentialReportsSheet(
            context: context,
            facade: widget.facade,
          ).ignore();
        }
    }
  }

  /// Builds the exact adaptive Deep Espresso (`#1E1512`) header body per tab (`DESIGN.md` v2 §1.A).
  Widget? _buildAdaptiveHeaderContent(
    BuildContext context,
    HomeSnapshot snapshot,
  ) {
    switch (_activeTab) {
      case AppTab.home:
        return _buildHomeHeaderContent(context, snapshot);
      case AppTab.market:
        return _buildMarketHeaderContent();
      case AppTab.classroom:
        return _buildClassroomHeaderContent(snapshot);
      case AppTab.townsquare:
        return _buildTownsquareHeaderContent(context, snapshot);
      case AppTab.workshop:
        return _buildWorkshopHeaderContent();
      case AppTab.wallet:
        return _buildWalletHeaderContent(context, snapshot);
      case AppTab.settings:
        return _buildSettingsHeaderContent(context, snapshot);
    }
  }

  Widget _buildHomeHeaderContent(BuildContext context, HomeSnapshot snapshot) {
    final bool locked = !snapshot.isWalletUnlocked;
    final bool outagePaused = !locked && snapshot.isLiveSparkOutage;
    final int? balanceFiat = snapshot.balanceFiatMajor;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Row(
          crossAxisAlignment: CrossAxisAlignment.center,
          children: <Widget>[
            Expanded(
              child: locked
                  ? Material(
                      color: KijijiTokens.surfaceEspressoElevated,
                      borderRadius: BorderRadius.circular(14),
                      child: InkWell(
                        key: const Key('wallet_locked_a2_banner'),
                        onTap: () => _openSovereignBackupSheet(context, snapshot),
                        borderRadius: BorderRadius.circular(14),
                        child: Padding(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 10,
                          ),
                          child: Row(
                            children: <Widget>[
                              const KijijiStiftIcon(
                                StiftIconId.padlock,
                                size: 18,
                                color: KijijiTokens.accentBitcoin,
                              ),
                              const SizedBox(width: 8),
                              Expanded(
                                child: Text(
                                  AppStrings.tabLabel(_language, 'wallet_locked'),
                                  style: const TextStyle(
                                    fontSize: 12.5,
                                    fontWeight: FontWeight.w700,
                                    color: KijijiTokens.inkOnEspresso,
                                  ),
                                ),
                              ),
                              const KijijiStiftIcon(
                                StiftIconId.chevronRight,
                                size: 18,
                                color: KijijiTokens.inkOnEspressoMuted,
                              ),
                            ],
                          ),
                        ),
                      ),
                    )
                  : Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Directionality(
                          textDirection: TextDirection.ltr,
                          child: Text(
                            outagePaused
                                ? '— sats'
                                : (_hideBalance
                                    ? '•••••• sats'
                                    : '${formatGroupedInt(snapshot.balanceSats)} sats'),
                            key: const Key('wallet_balance_ltr'),
                            style: const TextStyle(
                              fontSize: 26,
                              fontWeight: FontWeight.w800,
                              color: Color(0xFFFFFFFF),
                              letterSpacing: -0.4,
                              fontFeatures: KijijiTokens.tabularFigures,
                            ),
                          ),
                        ),
                        if (outagePaused)
                          Text(
                            AppStrings.t(_language, 'balance_paused'),
                            key: const Key('home_header_balance_paused_label'),
                            style: const TextStyle(
                              fontSize: 13,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.inkOnEspressoMuted,
                            ),
                          )
                        else if (balanceFiat != null)
                          Directionality(
                            textDirection: TextDirection.ltr,
                            child: Text(
                              _hideBalance
                                  ? '≈ ••••• ${snapshot.fiatCurrency}'
                                  : '≈ ${formatGroupedInt(balanceFiat)} ${snapshot.fiatCurrency}',
                              style: const TextStyle(
                                fontSize: 13,
                                fontWeight: FontWeight.w600,
                                color: KijijiTokens.inkOnEspressoMuted,
                                fontFeatures:
                                    KijijiTokens.tabularFigures,
                              ),
                            ),
                          ),
                      ],
                    ),
            ),
            if (!locked)
              IconButton(
                key: const Key('hide_balance_toggle'),
                tooltip: 'Toggle Hide Balance',
                icon: KijijiStiftIcon(
                  _hideBalance ? StiftIconId.eyeOff : StiftIconId.eye,
                  color: KijijiTokens.inkOnEspresso,
                  size: 21,
                ),
                onPressed: () => setState(() => _hideBalance = !_hideBalance),
              ),
          ],
        ),
        const SizedBox(height: 12),
        Row(
          children: <Widget>[
            Expanded(
              child: EspressoActionPill(
                key: const Key('home_header_send_btn'),
                icon: StiftIconId.arrowUp,
                label: 'Send',
                isPrimary: true,
                onPressed: () => _openAmountSheet(
                  context,
                  snapshot: snapshot,
                  mode: BitcoinAmountSheetMode.send,
                ),
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: EspressoActionPill(
                key: const Key('home_header_receive_btn'),
                icon: StiftIconId.arrowDown,
                label: 'Receive',
                onPressed: () => _openAmountSheet(
                  context,
                  snapshot: snapshot,
                  mode: BitcoinAmountSheetMode.receive,
                ),
              ),
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildMarketHeaderContent() {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Container(
          height: 42,
          padding: const EdgeInsets.symmetric(horizontal: 14),
          decoration: BoxDecoration(
            color: KijijiTokens.surfaceEspressoElevated,
            borderRadius: BorderRadius.circular(999),
          ),
          child: Row(
            children: <Widget>[
              const KijijiStiftIcon(
                StiftIconId.search,
                size: 18,
                color: KijijiTokens.inkOnEspressoMuted,
              ),
              const SizedBox(width: 8),
              Expanded(
                child: TextField(
                  key: const Key('market_search_field'),
                  controller: _marketSearchController,
                  onChanged: (String v) => setState(() => _marketQuery = v),
                  style: const TextStyle(
                    fontSize: 13.5,
                    color: Color(0xFFFFFFFF),
                  ),
                  decoration: const InputDecoration(
                    hintText: 'Search community products & stalls…',
                    hintStyle: TextStyle(
                      fontSize: 13,
                      color: KijijiTokens.inkOnEspressoMuted,
                    ),
                    border: InputBorder.none,
                    isDense: true,
                    contentPadding: EdgeInsets.zero,
                  ),
                ),
              ),
              if (_marketQuery.isNotEmpty)
                SizedBox(
                  width: 36,
                  height: 36,
                  child: IconButton(
                    key: const Key('market_search_clear_btn'),
                    tooltip: 'Clear search',
                    padding: EdgeInsets.zero,
                    icon: const KijijiStiftIcon(
                      StiftIconId.close,
                      size: 16,
                      color: KijijiTokens.inkOnEspressoMuted,
                    ),
                    onPressed: () {
                      _marketSearchController.clear();
                      setState(() => _marketQuery = '');
                    },
                  ),
                ),
            ],
          ),
        ),
        const SizedBox(height: 10),
        Container(
          padding: const EdgeInsets.all(3),
          decoration: BoxDecoration(
            color: KijijiTokens.surfaceEspressoElevated,
            borderRadius: BorderRadius.circular(999),
          ),
          child: Row(
            children: <Widget>[
              _buildDarkSegmentPill(
                key: const Key('market_section_products'),
                label: 'Products',
                selected: _marketSection == MarketSection.products,
                onTap: () =>
                    setState(() => _marketSection = MarketSection.products),
              ),
              _buildDarkSegmentPill(
                key: const Key('market_section_merchants'),
                label: 'Merchants',
                selected: _marketSection == MarketSection.merchants,
                onTap: () =>
                    setState(() => _marketSection = MarketSection.merchants),
              ),
            ],
          ),
        ),
      ],
    );
  }

  static String _safeCommunityLabel(String raw) {
    final String clean = raw.trim();
    return clean.isNotEmpty ? clean : 'No Community';
  }

  Widget _buildClassroomHeaderContent(HomeSnapshot snapshot) {
    final String commLabel = _safeCommunityLabel(snapshot.communityShortName);
    final List<ClassroomCourseModel> courses =
        widget.facade.loadClassroomCourses();
    final int completedCount = courses.fold<int>(
      0,
      (int acc, ClassroomCourseModel c) => acc + c.completedLessonsCount,
    );
    final int totalCount = courses.fold<int>(
      0,
      (int acc, ClassroomCourseModel c) => acc + c.totalLessonsCount,
    );
    final double progress =
        totalCount <= 0 ? 0.0 : (completedCount / totalCount).clamp(0.0, 1.0);
    final int pct = (progress * 100).round();

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          courses.isEmpty
              ? '$commLabel · Classroom'
              : '$commLabel · ${courses.length} ${courses.length == 1 ? 'Course' : 'Courses'}',
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: const TextStyle(
            fontSize: 12.5,
            fontWeight: FontWeight.w600,
            color: KijijiTokens.inkOnEspressoMuted,
          ),
        ),
        const SizedBox(height: 4),
        Text(
          totalCount == 0
              ? 'No courses published yet'
              : '$completedCount of $totalCount lessons completed · $pct%',
          key: const Key('classroom_progress_label'),
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(
            fontSize: 12,
            fontWeight: FontWeight.w800,
            color: totalCount == 0
                ? KijijiTokens.inkOnEspressoMuted
                : KijijiTokens.accentBitcoin,
            fontFeatures: KijijiTokens.tabularFigures,
          ),
        ),
        if (totalCount > 0) ...<Widget>[
          const SizedBox(height: 8),
          ClipRRect(
            borderRadius: BorderRadius.circular(999),
            child: LinearProgressIndicator(
              key: const Key('classroom_progress_bar'),
              minHeight: 8,
              value: progress,
              backgroundColor: KijijiTokens.surfaceEspressoElevated,
              valueColor: const AlwaysStoppedAnimation<Color>(
                KijijiTokens.accentBitcoin,
              ),
            ),
          ),
        ],
      ],
    );
  }

  Widget _buildTownsquareHeaderContent(
    BuildContext context,
    HomeSnapshot snapshot,
  ) {
    final double screenWidth = MediaQuery.sizeOf(context).width;
    final bool compact = screenWidth < 356;
    final bool isDmsActive = _townsquareScope == TownsquareScope.dms;
    final int unreadCount = widget.facade.totalUnreadChatsCount;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Row(
          children: <Widget>[
            Expanded(
              child: Container(
                key: const Key('townsquare_scope_switcher'),
                padding: const EdgeInsets.all(3),
                decoration: BoxDecoration(
                  color: KijijiTokens.surfaceEspressoElevated,
                  borderRadius: BorderRadius.circular(999),
                ),
                child: Row(
                  children: <Widget>[
                    _buildDarkSegmentPill(
                      key: const Key('townsquare_scope_community'),
                      label: _safeCommunityLabel(snapshot.communityShortName),
                      selected: _townsquareScope == TownsquareScope.community,
                      fontSize: compact ? 11.5 : 12.0,
                      minHeight: 38,
                      onTap: () =>
                          _selectTownsquareScope(TownsquareScope.community),
                    ),
                    _buildDarkSegmentPill(
                      key: const Key('townsquare_scope_international'),
                      label: 'International',
                      selected:
                          _townsquareScope == TownsquareScope.international,
                      fontSize: compact ? 11.5 : 12.0,
                      minHeight: 38,
                      onTap: () =>
                          _selectTownsquareScope(TownsquareScope.international),
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(width: 8),
            Semantics(
              button: true,
              selected: isDmsActive,
              label: unreadCount > 0 ? 'Chats, $unreadCount unread' : 'Chats',
              child: Tooltip(
                message: 'Chats',
                child: Material(
                  key: const Key('townsquare_dms_btn'),
                  color: isDmsActive
                      ? KijijiTokens.accentBitcoin
                      : KijijiTokens.surfaceEspressoElevated,
                  borderRadius: BorderRadius.circular(999),
                  child: InkWell(
                    key: const Key('townsquare_chats_pill'),
                    onTap: () => _selectTownsquareScope(TownsquareScope.dms),
                    borderRadius: BorderRadius.circular(999),
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(
                        minWidth: 44,
                        minHeight: 44,
                      ),
                      child: Padding(
                        padding: EdgeInsets.symmetric(
                          horizontal: compact ? 10 : 12,
                          vertical: 10,
                        ),
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            KijijiStiftIcon(
                              StiftIconId.chatBubble,
                              size: compact ? 18 : 17,
                              color: isDmsActive
                                  ? KijijiTokens.surfaceEspresso
                                  : KijijiTokens.inkOnEspresso,
                            ),
                            if (!compact) ...<Widget>[
                              const SizedBox(width: 5),
                              Text(
                                'Chats',
                                maxLines: 1,
                                softWrap: false,
                                style: TextStyle(
                                  fontSize: 12,
                                  fontWeight: FontWeight.w800,
                                  color: isDmsActive
                                      ? KijijiTokens.surfaceEspresso
                                      : KijijiTokens.inkOnEspresso,
                                ),
                              ),
                            ],
                            if (unreadCount > 0) ...<Widget>[
                              const SizedBox(width: 4),
                              Container(
                                key: const Key('townsquare_dms_unread_badge'),
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 5,
                                  vertical: 1,
                                ),
                                decoration: BoxDecoration(
                                  color: isDmsActive
                                      ? KijijiTokens.surfaceEspresso
                                      : KijijiTokens.accentBitcoin,
                                  borderRadius: BorderRadius.circular(999),
                                ),
                                child: Text(
                                  '$unreadCount',
                                  style: TextStyle(
                                    fontSize: 10,
                                    fontWeight: FontWeight.w800,
                                    color: isDmsActive
                                        ? const Color(0xFFFFFFFF)
                                        : KijijiTokens.surfaceEspresso,
                                    fontFeatures: KijijiTokens.tabularFigures,
                                  ),
                                ),
                              ),
                            ],
                          ],
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ],
        ),
        if (_townsquareScope != TownsquareScope.dms) const SizedBox(height: 10),
        if (_townsquareScope == TownsquareScope.community)
          Row(
            children: <Widget>[
              Expanded(
                child: SingleChildScrollView(
                  key: const Key('townsquare_community_filters'),
                  scrollDirection: Axis.horizontal,
                  child: Row(
                    children: <Widget>[
                      _buildTownsquareFilterChip(
                        key: const Key('townsquare_filter_all'),
                        label: 'All',
                        selected: _townsquareFilter == TownsquareFilter.all,
                        onTap: () => setState(
                          () => _townsquareFilter = TownsquareFilter.all,
                        ),
                      ),
                      _buildTownsquareFilterSheetTrigger(
                        context,
                        key: const Key('townsquare_filter_sheet_btn'),
                        isInternational: false,
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(width: 6),
              _buildTownsquareSearchToggleButton(),
            ],
          )
        else if (_townsquareScope == TownsquareScope.international)
          Wrap(
            key: const Key('townsquare_international_filters'),
            spacing: 6,
            runSpacing: 6,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: <Widget>[
              _buildTownsquareFilterChip(
                key: const Key('townsquare_intl_filter_following'),
                label: AppStrings.t(_language, 'intl_filter_following'),
                compact: true,
                includeTrailingGap: false,
                selected:
                    _internationalFilter == InternationalFilter.following,
                onTap: () => setState(
                  () => _internationalFilter = InternationalFilter.following,
                ),
              ),
              _buildTownsquareFilterChip(
                key: const Key('townsquare_intl_filter_all'),
                label: AppStrings.t(_language, 'intl_filter_discover'),
                compact: true,
                includeTrailingGap: false,
                selected: _internationalFilter == InternationalFilter.all,
                onTap: () => setState(
                  () => _internationalFilter = InternationalFilter.all,
                ),
              ),
              _buildTownsquareFilterChip(
                key: const Key('townsquare_intl_filter_trending'),
                label: AppStrings.t(_language, 'intl_filter_trending'),
                compact: true,
                includeTrailingGap: false,
                selected:
                    _internationalFilter == InternationalFilter.trending,
                onTap: () {
                  setState(
                    () =>
                        _internationalFilter = InternationalFilter.trending,
                  );
                  _loadInternationalTrending48h().ignore();
                },
              ),
              _buildTownsquareFilterSheetTrigger(
                context,
                key: const Key('townsquare_intl_filter_sheet_btn'),
                isInternational: true,
                includeTrailingGap: false,
              ),
              Material(
                color: KijijiTokens.surfaceEspressoElevated,
                borderRadius: BorderRadius.circular(999),
                child: Tooltip(
                  message: 'Find npub or name',
                  child: InkWell(
                    key: const Key('international_profile_search_btn'),
                    onTap: () => _openInternationalProfileSearchSheet(context),
                    borderRadius: BorderRadius.circular(999),
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(
                        minWidth: 44,
                        minHeight: 44,
                      ),
                      child: const SizedBox(
                        width: 44,
                        height: 44,
                        child: Center(
                          child: KijijiStiftIcon(
                            StiftIconId.personPlus,
                            size: 18,
                            color: KijijiTokens.inkOnEspresso,
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ],
          ),
        if (_townsquareScope != TownsquareScope.dms &&
            (_townsquareSearchOpen || _townsquareQuery.isNotEmpty)) ...<Widget>[
          const SizedBox(height: 8),
          Container(
            height: 38,
            padding: const EdgeInsets.symmetric(horizontal: 12),
            decoration: BoxDecoration(
              color: KijijiTokens.surfaceEspressoElevated,
              borderRadius: BorderRadius.circular(999),
            ),
            child: Row(
              children: <Widget>[
                const KijijiStiftIcon(
                  StiftIconId.search,
                  size: 16,
                  color: KijijiTokens.inkOnEspressoMuted,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: TextField(
                    key: const Key('townsquare_search_input'),
                    controller: _townsquareSearchController,
                    onChanged: (String v) =>
                        setState(() => _townsquareQuery = v),
                    style: const TextStyle(
                      fontSize: 13,
                      color: Color(0xFFFFFFFF),
                    ),
                    decoration: const InputDecoration(
                      hintText: 'Search posts or #hashtag…',
                      hintStyle: TextStyle(
                        fontSize: 12.5,
                        color: KijijiTokens.inkOnEspressoMuted,
                      ),
                      border: InputBorder.none,
                      isDense: true,
                      contentPadding: EdgeInsets.zero,
                    ),
                  ),
                ),
                if (_townsquareQuery.isNotEmpty)
                  InkWell(
                    key: const Key('townsquare_search_clear_btn'),
                    onTap: () {
                      _townsquareSearchController.clear();
                      setState(() {
                        _townsquareQuery = '';
                        _townsquareSearchOpen = false;
                      });
                    },
                    child: const Padding(
                      padding: EdgeInsets.all(4),
                      child: KijijiStiftIcon(
                        StiftIconId.close,
                        size: 15,
                        color: KijijiTokens.inkOnEspressoMuted,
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

  Widget _buildTownsquareSearchToggleButton() {
    final bool active = _townsquareSearchOpen || _townsquareQuery.isNotEmpty;
    return Material(
      color: active
          ? KijijiTokens.accentBitcoin
          : KijijiTokens.surfaceEspressoElevated,
      borderRadius: BorderRadius.circular(999),
      child: InkWell(
        key: const Key('townsquare_search_toggle'),
        onTap: () {
          setState(() {
            if (_townsquareSearchOpen && _townsquareQuery.isEmpty) {
              _townsquareSearchOpen = false;
            } else if (_townsquareSearchOpen && _townsquareQuery.isNotEmpty) {
              _townsquareSearchController.clear();
              _townsquareQuery = '';
              _townsquareSearchOpen = false;
            } else {
              _townsquareSearchOpen = true;
            }
          });
        },
        borderRadius: BorderRadius.circular(999),
        child: ConstrainedBox(
          constraints: const BoxConstraints(minWidth: 44, minHeight: 44),
          child: Center(
            child: KijijiStiftIcon(
              StiftIconId.search,
              size: 17,
              color: active
                  ? KijijiTokens.surfaceEspresso
                  : KijijiTokens.inkOnEspresso,
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildTownsquareFilterSheetTrigger(
    BuildContext context, {
    required Key key,
    required bool isInternational,
    bool includeTrailingGap = true,
  }) {
    final bool hasFilterActive = isInternational
        ? (_internationalFilter == InternationalFilter.last24h ||
            _internationalFilter == InternationalFilter.saved ||
            _townsquareQuery.trim().isNotEmpty)
        : (_townsquareFilter != TownsquareFilter.all ||
            _townsquareQuery.trim().isNotEmpty);
    final String activeSuffix = !isInternational
        ? switch (_townsquareFilter) {
            TownsquareFilter.all => '',
            TownsquareFilter.discounts => ' · Discounts',
            TownsquareFilter.photos => ' · Photos',
            TownsquareFilter.events => ' · Events',
            TownsquareFilter.saved => ' · Saved',
          }
        : switch (_internationalFilter) {
            InternationalFilter.last24h => ' · 24h',
            InternationalFilter.saved => ' · Saved',
            _ => '',
          };
    final String label =
        '${AppStrings.t(_language, 'filter_button')}$activeSuffix';

    return Padding(
      padding: EdgeInsetsDirectional.only(end: includeTrailingGap ? 6 : 0),
      child: Material(
        color: hasFilterActive
            ? KijijiTokens.accentBitcoin
            : KijijiTokens.surfaceEspressoElevated,
        borderRadius: BorderRadius.circular(999),
        child: InkWell(
          key: key,
          onTap: () => _openTownsquareFilterSheet(
            context,
            isInternational: isInternational,
          ),
          borderRadius: BorderRadius.circular(999),
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 44, minWidth: 44),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  KijijiStiftIcon(
                    StiftIconId.filter,
                    size: 15,
                    color: hasFilterActive
                        ? KijijiTokens.surfaceEspresso
                        : KijijiTokens.inkOnEspresso,
                  ),
                  const SizedBox(width: 5),
                  Text(
                    label,
                    maxLines: 1,
                    softWrap: false,
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w800,
                      color: hasFilterActive
                          ? KijijiTokens.surfaceEspresso
                          : KijijiTokens.inkOnEspresso,
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }

  void _openTownsquareFilterSheet(
    BuildContext context, {
    required bool isInternational,
  }) {
    final double bottomSafe = effectiveBottomSafeInset(context);
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      backgroundColor: KijijiTokens.surfaceCardWhite,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(
          top: Radius.circular(KijijiTokens.sheetTopRadius),
        ),
      ),
      builder: (BuildContext sheetContext) {
        return StatefulBuilder(
          builder: (BuildContext ctx, StateSetter setSheetState) {
            return SafeArea(
              top: false,
              bottom: false,
              child: Padding(
                key: const Key('townsquare_filter_sheet'),
                padding: EdgeInsets.fromLTRB(
                  16,
                  14,
                  16,
                  16 + bottomSafe + MediaQuery.viewInsetsOf(ctx).bottom,
                ),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: <Widget>[
                    Row(
                      children: <Widget>[
                        const KijijiStiftIcon(
                          StiftIconId.filter,
                          size: 18,
                          color: KijijiTokens.surfaceEspresso,
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            AppStrings.t(_language, 'filter_sheet_title'),
                            style: const TextStyle(
                              fontSize: 16,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                        ),
                        TextButton(
                          key: const Key('townsquare_clear_filters_btn'),
                          onPressed: () {
                            _townsquareSearchController.clear();
                            setState(() {
                              _townsquareQuery = '';
                              _townsquareSearchOpen = false;
                              if (isInternational) {
                                _internationalFilter = InternationalFilter.all;
                              } else {
                                _townsquareFilter = TownsquareFilter.all;
                              }
                            });
                            Navigator.of(sheetContext).pop();
                          },
                          style: TextButton.styleFrom(
                            minimumSize: const Size(44, 44),
                            foregroundColor: KijijiTokens.accentBitcoinInk,
                          ),
                          child: Text(
                            AppStrings.t(_language, 'clear_filters'),
                            style: const TextStyle(fontWeight: FontWeight.w800),
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 10),
                    if (!isInternational)
                      Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        children: <Widget>[
                          for (final TownsquareFilter f in const <TownsquareFilter>[
                            TownsquareFilter.all,
                            TownsquareFilter.discounts,
                            TownsquareFilter.photos,
                            TownsquareFilter.events,
                            TownsquareFilter.saved,
                          ])
                            ChoiceChip(
                              key: f == TownsquareFilter.all
                                  ? const Key('townsquare_sheet_filter_all')
                                  : Key('townsquare_filter_${f.name}'),
                              selected: _townsquareFilter == f,
                              selectedColor: KijijiTokens.surfaceSunGold,
                              backgroundColor: KijijiTokens.surfacePaper,
                              labelStyle: const TextStyle(
                                fontSize: 12.5,
                                fontWeight: FontWeight.w700,
                                color: KijijiTokens.surfaceEspresso,
                              ),
                              label: Text(
                                switch (f) {
                                  TownsquareFilter.all =>
                                    AppStrings.t(_language, 'filter_all'),
                                  TownsquareFilter.discounts =>
                                    AppStrings.t(_language, 'filter_discounts'),
                                  TownsquareFilter.photos =>
                                    AppStrings.t(_language, 'filter_photos'),
                                  TownsquareFilter.events =>
                                    AppStrings.t(_language, 'filter_events'),
                                  TownsquareFilter.saved =>
                                    AppStrings.t(_language, 'filter_saved'),
                                },
                              ),
                              onSelected: (_) {
                                setState(() => _townsquareFilter = f);
                                Navigator.of(sheetContext).pop();
                              },
                            ),
                        ],
                      )
                    else
                      Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        children: <Widget>[
                          ChoiceChip(
                            key: const Key('townsquare_intl_filter_24h'),
                            selected: _internationalFilter ==
                                InternationalFilter.last24h,
                            selectedColor: KijijiTokens.surfaceSunGold,
                            backgroundColor: KijijiTokens.surfacePaper,
                            labelStyle: const TextStyle(
                              fontSize: 12.5,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.surfaceEspresso,
                            ),
                            label: Text(AppStrings.t(_language, 'filter_24h')),
                            onSelected: (_) {
                              setState(
                                () => _internationalFilter =
                                    InternationalFilter.last24h,
                              );
                              Navigator.of(sheetContext).pop();
                            },
                          ),
                          ChoiceChip(
                            key: const Key('townsquare_intl_filter_saved'),
                            selected: _internationalFilter ==
                                InternationalFilter.saved,
                            selectedColor: KijijiTokens.surfaceSunGold,
                            backgroundColor: KijijiTokens.surfacePaper,
                            labelStyle: const TextStyle(
                              fontSize: 12.5,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.surfaceEspresso,
                            ),
                            label: Text(
                              AppStrings.t(_language, 'filter_saved'),
                            ),
                            onSelected: (_) {
                              setState(
                                () => _internationalFilter =
                                    InternationalFilter.saved,
                              );
                              Navigator.of(sheetContext).pop();
                            },
                          ),
                        ],
                      ),
                    const SizedBox(height: 12),
                    TextField(
                      key: const Key('townsquare_sheet_search_input'),
                      controller: _townsquareSearchController,
                      onChanged: (String v) {
                        setState(() => _townsquareQuery = v);
                        setSheetState(() {});
                      },
                      decoration: InputDecoration(
                        hintText:
                            AppStrings.t(_language, 'filter_search_hint'),
                        filled: true,
                        fillColor: KijijiTokens.surfacePaper,
                        border: const OutlineInputBorder(
                          borderRadius: BorderRadius.all(Radius.circular(14)),
                          borderSide: BorderSide.none,
                        ),
                        prefixIcon: const Padding(
                          padding: EdgeInsets.all(12),
                          child: KijijiStiftIcon(
                            StiftIconId.search,
                            size: 16,
                            color: KijijiTokens.inkMuted,
                          ),
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            );
          },
        );
      },
    );
  }

  Widget _buildTownsquareFilterChip({
    required Key key,
    required String label,
    required bool selected,
    required VoidCallback onTap,
    bool compact = false,
    bool includeTrailingGap = true,
  }) {
    return Padding(
      padding: EdgeInsetsDirectional.only(
        end: includeTrailingGap ? (compact ? 6 : 8) : 0,
      ),
      child: Material(
        color: selected
            ? KijijiTokens.accentBitcoin
            : KijijiTokens.surfaceEspressoElevated,
        borderRadius: BorderRadius.circular(999),
        child: InkWell(
          key: key,
          onTap: onTap,
          borderRadius: BorderRadius.circular(999),
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 44, minWidth: 44),
            child: Padding(
              padding: EdgeInsets.symmetric(
                horizontal: compact ? 10 : 14,
                vertical: 10,
              ),
              child: Center(
                widthFactor: 1.0,
                heightFactor: 1.0,
                child: Text(
                  label,
                  maxLines: 1,
                  softWrap: false,
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w800,
                    color: selected
                        ? KijijiTokens.surfaceEspresso
                        : KijijiTokens.inkOnEspresso,
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildWorkshopHeaderContent() {
    return const Padding(
      key: Key('workshop_header_banner'),
      padding: EdgeInsets.symmetric(vertical: 4),
      child: Row(
        children: <Widget>[
          KijijiStiftIcon(
            StiftIconId.wrench,
            size: 16,
            color: KijijiTokens.accentBitcoin,
          ),
          SizedBox(width: 8),
          Expanded(
            child: Text(
              'Community Tools · Role-scoped & private',
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w600,
                color: KijijiTokens.inkOnEspressoMuted,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildWalletHeaderContent(
    BuildContext context,
    HomeSnapshot snapshot,
  ) {
    final bool isDelegatedStaff = _isDelegatedShopStaff(snapshot);
    final bool isDelegatedCashierActive =
        isDelegatedStaff && _delegatedShopTabSelected;
    final bool isShopVaultActive =
        snapshot.hasShopVault && snapshot.activeWalletSlot == ProfileSlot.shop;
    final bool isShopActive = isShopVaultActive || isDelegatedCashierActive;
    final bool showWalletSwitcher = snapshot.hasShopVault || isDelegatedStaff;
    final bool activeSlotLocked = isShopVaultActive
        ? widget.facade.shopBackupState != WalletBackupState.active
        : !snapshot.isWalletUnlocked;
    final int activeSats = snapshot.activeBalanceSats;
    final int? balanceFiat = snapshot.activeBalanceFiatMajor;
    final Color primaryInk =
        isShopActive ? KijijiTokens.surfaceEspresso : const Color(0xFFFFFFFF);
    final Color mutedInk = isShopActive
        ? KijijiTokens.surfaceEspressoElevated
        : KijijiTokens.inkOnEspressoMuted;
    final Color toggleIconInk = isShopActive
        ? KijijiTokens.surfaceEspresso
        : KijijiTokens.inkOnEspresso;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        // Personal vs. Shop Wallet Switcher (`Sprint O` Pillar 2):
        // Visible strictly for Owners with a Shop Vault OR delegated CashierPos/ShopManager staff!
        if (showWalletSwitcher) ...<Widget>[
          Row(
            children: <Widget>[
              Flexible(
                child: FittedBox(
                  fit: BoxFit.scaleDown,
                  alignment: AlignmentDirectional.centerStart,
                  child: Container(
                    key: const Key('wallet_slot_switcher'),
                    padding: const EdgeInsets.all(3),
                    decoration: BoxDecoration(
                      color: isShopActive
                          ? const Color(0x241E1512)
                          : KijijiTokens.surfaceEspressoElevated,
                      borderRadius: BorderRadius.circular(999),
                    ),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        _buildWalletSlotPill(
                          key: const Key('wallet_slot_personal_btn'),
                          label: AppStrings.t(
                            _language,
                            'quick_pay_slot_personal',
                          ),
                          selected: !isShopActive,
                          onSunGold: isShopActive,
                          onTap: () {
                            if (!isShopActive) return;
                            if (snapshot.hasShopVault) {
                              widget.facade
                                  .setActiveWalletSlot(ProfileSlot.personal);
                            }
                            setState(() => _delegatedShopTabSelected = false);
                          },
                        ),
                        const SizedBox(width: 2),
                        _buildWalletSlotPill(
                          key: const Key('wallet_slot_shop_btn'),
                          label: AppStrings.t(_language, 'quick_pay_slot_shop'),
                          selected: isShopActive,
                          onSunGold: isShopActive,
                          onTap: () {
                            if (isShopActive) return;
                            if (snapshot.hasShopVault) {
                              widget.facade
                                  .setActiveWalletSlot(ProfileSlot.shop);
                              setState(() => _delegatedShopTabSelected = false);
                            } else {
                              setState(() => _delegatedShopTabSelected = true);
                            }
                          },
                        ),
                      ],
                    ),
                  ),
                ),
              ),
              if (isShopActive) ...<Widget>[
                const SizedBox(width: 8),
                Flexible(
                  child: Container(
                    key: const Key('wallet_active_shop_badge'),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 9,
                      vertical: 5,
                    ),
                    decoration: BoxDecoration(
                      color: KijijiTokens.surfaceEspresso,
                      borderRadius: BorderRadius.circular(999),
                    ),
                    child: Text(
                      isDelegatedCashierActive
                          ? 'SHOP POS · ${snapshot.shopName}'
                          : 'SHOP WALLET · ${snapshot.shopName}',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 10.5,
                        fontWeight: FontWeight.w800,
                        letterSpacing: 0.3,
                        color: KijijiTokens.surfaceSunGold,
                      ),
                    ),
                  ),
                ),
              ],
            ],
          ),
          const SizedBox(height: 10),
        ],
        if (isDelegatedCashierActive) ...<Widget>[
          // Sprint O Pillar 2 (`Decision A1`): Strict receive-only Cashier header (NO total shop balance, NO Send!)
          Text(
            snapshot.shopName,
            key: const Key('wallet_cashier_shop_title'),
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(
              fontSize: 22,
              fontWeight: FontWeight.w800,
              color: primaryInk,
              letterSpacing: -0.3,
            ),
          ),
          const SizedBox(height: 2),
          Text(
            AppStrings.t(_language, 'wallet_cashier_mode_subtitle'),
            key: const Key('wallet_cashier_mode_subtitle'),
            style: TextStyle(
              fontSize: 13,
              fontWeight: FontWeight.w700,
              color: mutedInk,
            ),
          ),
          const SizedBox(height: 12),
          Row(
            children: <Widget>[
              Expanded(
                child: EspressoActionPill(
                  key: const Key('wallet_cashier_charge_btn'),
                  icon: StiftIconId.pos,
                  label: AppStrings.t(_language, 'wallet_cashier_charge_cta'),
                  isPrimary: true,
                  onSunGold: true,
                  onPressed: () => _openAmountSheet(
                    context,
                    snapshot: snapshot,
                    mode: BitcoinAmountSheetMode.shopPos,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: EspressoActionPill(
                  key: const Key('wallet_cashier_display_btn'),
                  icon: StiftIconId.display,
                  label: AppStrings.t(_language, 'wallet_cashier_display_cta'),
                  onSunGold: true,
                  onPressed: () => _openCustomerDisplayPreview(context),
                ),
              ),
            ],
          ),
        ] else if (activeSlotLocked) ...<Widget>[
          Container(
            key: const Key('wallet_header_locked_banner'),
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            decoration: BoxDecoration(
              color: isShopActive
                  ? const Color(0x201E1512)
                  : KijijiTokens.surfaceEspressoElevated,
              borderRadius: BorderRadius.circular(14),
            ),
            child: Row(
              children: <Widget>[
                KijijiStiftIcon(
                  StiftIconId.padlock,
                  size: 20,
                  color: isShopActive
                      ? KijijiTokens.surfaceEspresso
                      : KijijiTokens.accentBitcoin,
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        'Wallet Locked',
                        key: const Key('wallet_header_locked_title'),
                        style: TextStyle(
                          fontSize: 17,
                          fontWeight: FontWeight.w800,
                          color: primaryInk,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        'Complete your 12-word Backup Check to unlock Bitcoin.',
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w600,
                          color: mutedInk,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 10),
          SizedBox(
            width: double.infinity,
            child: EspressoActionPill(
              key: const Key('wallet_header_unlock_backup_btn'),
              icon: StiftIconId.shield,
              label: 'Start Backup Check',
              isPrimary: true,
              onSunGold: isShopActive,
              onPressed: () => _openSovereignBackupSheet(context, snapshot),
            ),
          ),
        ] else ...<Widget>[
          Builder(
            builder: (BuildContext headerCtx) {
              final bool outagePaused = snapshot.isLiveSparkOutage;
              final bool canSwapUnit =
                  balanceFiat != null && !outagePaused && !_hideBalance;
              final bool leadWithFiat =
                  snapshot.balanceDisplayInFiat && balanceFiat != null;
              final String primaryBalanceLabel = outagePaused
                  ? '— sats'
                  : (_hideBalance
                      ? (leadWithFiat
                          ? '•••••• ${snapshot.fiatCurrency}'
                          : '•••••• sats')
                      : (leadWithFiat
                          ? '${formatGroupedInt(balanceFiat)} ${snapshot.fiatCurrency}'
                          : '${formatGroupedInt(activeSats)} sats'));
              final String? secondaryBalanceLabel =
                  (balanceFiat != null && !_hideBalance)
                      ? (leadWithFiat
                          ? '≈ ${formatGroupedInt(activeSats)} sats'
                          : '≈ ${formatGroupedInt(balanceFiat)} ${snapshot.fiatCurrency}')
                      : null;

              return Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.center,
                    children: <Widget>[
                      Expanded(
                        child: InkWell(
                          key: const Key('wallet_balance_privacy_toggle'),
                          onTap: () =>
                              setState(() => _hideBalance = !_hideBalance),
                          borderRadius: BorderRadius.circular(10),
                          child: Padding(
                            padding: const EdgeInsets.symmetric(vertical: 2),
                            child: Directionality(
                              textDirection: TextDirection.ltr,
                              child: FittedBox(
                                fit: BoxFit.scaleDown,
                                alignment: AlignmentDirectional.centerStart,
                                child: Text(
                                  primaryBalanceLabel,
                                  key: const Key('wallet_tab_balance_ltr'),
                                  style: TextStyle(
                                    fontSize: 26,
                                    fontWeight: FontWeight.w800,
                                    color: primaryInk,
                                    letterSpacing: -0.4,
                                    fontFeatures: KijijiTokens.tabularFigures,
                                  ),
                                ),
                              ),
                            ),
                          ),
                        ),
                      ),
                      if (canSwapUnit)
                        IconButton(
                          key: const Key('wallet_balance_unit_toggle'),
                          tooltip: AppStrings.t(
                            _language,
                            'wallet_balance_unit_toggle_tooltip',
                          ),
                          constraints: const BoxConstraints(
                            minWidth: 44,
                            minHeight: 44,
                          ),
                          padding: EdgeInsets.zero,
                          icon: KijijiStiftIcon(
                            StiftIconId.swap,
                            color: toggleIconInk,
                            size: 20,
                          ),
                          onPressed: () {
                            widget.facade.setBalanceDisplayInFiat(
                              !snapshot.balanceDisplayInFiat,
                            );
                            setState(() {});
                          },
                        ),
                      IconButton(
                        key: const Key('wallet_hide_balance_toggle'),
                        tooltip: _hideBalance ? 'Show balance' : 'Hide balance',
                        constraints:
                            const BoxConstraints(minWidth: 44, minHeight: 44),
                        padding: EdgeInsets.zero,
                        icon: KijijiStiftIcon(
                          _hideBalance ? StiftIconId.eyeOff : StiftIconId.eye,
                          color: toggleIconInk,
                          size: 21,
                        ),
                        onPressed: () =>
                            setState(() => _hideBalance = !_hideBalance),
                      ),
                    ],
                  ),
                  if (outagePaused)
                    Text(
                      AppStrings.t(_language, 'balance_paused'),
                      key: const Key('wallet_tab_balance_paused_label'),
                      style: TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w700,
                        color: mutedInk,
                      ),
                    )
                  else if (secondaryBalanceLabel != null)
                    Directionality(
                      textDirection: TextDirection.ltr,
                      child: Text(
                        secondaryBalanceLabel,
                        key: const Key('wallet_tab_fiat_ltr'),
                        style: TextStyle(
                          fontSize: 13,
                          fontWeight: FontWeight.w600,
                          color: mutedInk,
                          fontFeatures: KijijiTokens.tabularFigures,
                        ),
                      ),
                    ),
                ],
              );
            },
          ),
          const SizedBox(height: 12),
          // Sprint O Pillar 1: 3 Equal-Width Primary Buttons (`Send` · `Pay` · `Receive`)
          Row(
            children: <Widget>[
              Expanded(
                child: EspressoActionPill(
                  key: const Key('wallet_action_send_btn'),
                  icon: StiftIconId.arrowUp,
                  label: AppStrings.t(_language, 'send'),
                  isPrimary: true,
                  onSunGold: isShopActive,
                  onPressed: () => _openAmountSheet(
                    context,
                    snapshot: snapshot,
                    mode: BitcoinAmountSheetMode.send,
                    walletSlot: snapshot.activeWalletSlot,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: EspressoActionPill(
                  key: const Key('wallet_action_qr_btn'),
                  icon: StiftIconId.qrScan,
                  label: AppStrings.t(_language, 'wallet_action_pay'),
                  onSunGold: isShopActive,
                  onPressed: () =>
                      _handleWalletScanAndPay(context, snapshot).ignore(),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: EspressoActionPill(
                  key: const Key('wallet_action_receive_btn'),
                  icon: StiftIconId.arrowDown,
                  label: AppStrings.t(_language, 'receive'),
                  onSunGold: isShopActive,
                  onPressed: () => _openAmountSheet(
                    context,
                    snapshot: snapshot,
                    mode: BitcoinAmountSheetMode.receive,
                    walletSlot: snapshot.activeWalletSlot,
                  ),
                ),
              ),
            ],
          ),
        ],
      ],
    );
  }

  Widget _buildWalletSlotPill({
    required Key key,
    required String label,
    required bool selected,
    required bool onSunGold,
    required VoidCallback onTap,
  }) {
    final Color bg = selected
        ? (onSunGold ? KijijiTokens.surfaceEspresso : KijijiTokens.accentBitcoin)
        : Colors.transparent;
    final Color fg = selected
        ? (onSunGold ? KijijiTokens.surfaceSunGold : KijijiTokens.surfaceEspresso)
        : (onSunGold
            ? KijijiTokens.surfaceEspresso
            : KijijiTokens.inkOnEspresso);
    return Material(
      color: bg,
      borderRadius: BorderRadius.circular(999),
      child: InkWell(
        key: key,
        onTap: onTap,
        borderRadius: BorderRadius.circular(999),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 6),
          child: Text(
            label,
            maxLines: 1,
            softWrap: false,
            style: TextStyle(
              fontSize: 11.5,
              fontWeight: FontWeight.w800,
              color: fg,
            ),
          ),
        ),
      ),
    );
  }

  void _showWalletConfirmationToast(BuildContext context, String message) {
    final String clean = message.trim();
    if (clean.isEmpty) return;
    ScaffoldMessenger.maybeOf(context)
      ?..hideCurrentSnackBar()
      ..showSnackBar(
        SnackBar(
          key: const Key('wallet_confirmation_toast'),
          behavior: SnackBarBehavior.floating,
          duration: const Duration(seconds: 3),
          content: Text(clean),
        ),
      );
  }

  static String _initialsForName(String displayName) {
    final List<String> parts = displayName
        .trim()
        .split(RegExp(r'\s+'))
        .where((String p) => p.isNotEmpty)
        .toList();
    if (parts.isEmpty) return 'CM';
    if (parts.length == 1) {
      final String word = parts.first;
      return word.length >= 2
          ? word.substring(0, 2).toUpperCase()
          : word.toUpperCase();
    }
    return '${parts.first[0]}${parts[1][0]}'.toUpperCase();
  }

  Widget _buildSettingsHeaderContent(
    BuildContext context,
    HomeSnapshot snapshot,
  ) {
    final UserProfileModel ownPersonal =
        widget.facade.loadOwnProfile(isShop: false);
    final String displayName = ownPersonal.displayName.trim().isNotEmpty
        ? ownPersonal.displayName
        : snapshot.memberDisplayName;
    final String initials = _initialsForName(displayName);
    final String? resolvedOwnPictureUrl = ownPersonal.pictureBytes == null
        ? AppRuntimeFacade.resolveDisplayImageUrl(
            ownPersonal.pictureUrl,
            isInternational: false,
            showInternationalImages: false,
            allowedBlossomOriginUrl: widget.facade.activeBlossomOriginUrl,
            privateCommunityHosts: widget.facade.privateCommunityHosts,
            allowPublicHttps: true,
          )
        : null;
    return Row(
      children: <Widget>[
        CircleAvatar(
          key: const Key('settings_header_avatar'),
          radius: 20,
          backgroundColor: KijijiTokens.surfaceSunGold,
          child: ownPersonal.pictureBytes != null
              ? ClipOval(
                  child: Image.memory(
                    ownPersonal.pictureBytes!,
                    key: const Key('settings_header_avatar_image'),
                    width: 40,
                    height: 40,
                    fit: BoxFit.cover,
                    gaplessPlayback: true,
                  ),
                )
              : (resolvedOwnPictureUrl != null
                  ? ClipOval(
                      child: KijijiBlossomImage(
                        key: const Key('settings_header_avatar_network_image'),
                        facade: widget.facade,
                        imageUrl: resolvedOwnPictureUrl,
                        allowPublicHttps: true,
                        allowedBlossomOriginUrl:
                            widget.facade.activeBlossomOriginUrl,
                        width: 40,
                        height: 40,
                        fit: BoxFit.cover,
                        fallbackBuilder: (BuildContext _) => Text(
                          initials,
                          key: const Key('settings_header_initials'),
                          style: const TextStyle(
                            fontSize: 13,
                            fontWeight: FontWeight.w800,
                            color: KijijiTokens.surfaceEspresso,
                          ),
                        ),
                      ),
                    )
                  : Text(
                      initials,
                      key: const Key('settings_header_initials'),
                      style: const TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                    )),
        ),
        const SizedBox(width: 10),
        Expanded(
          child: InkWell(
            key: const Key('settings_header_profile_tap'),
            onTap: () => showMyKijijiIdDialog(
              context: context,
              facade: widget.facade,
              language: _language,
            ).ignore(),
            borderRadius: BorderRadius.circular(10),
            child: Padding(
              padding: const EdgeInsets.symmetric(vertical: 4),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    displayName,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 14.5,
                      fontWeight: FontWeight.w800,
                      color: Color(0xFFFFFFFF),
                    ),
                  ),
                  Text(
                    AppStrings.t(_language, 'tap_to_view_id'),
                    key: const Key('settings_header_id_hint'),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                      color: KijijiTokens.inkOnEspressoMuted,
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
        const SizedBox(width: 6),
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
          decoration: BoxDecoration(
            color: KijijiTokens.surfaceEspressoElevated,
            borderRadius: BorderRadius.circular(999),
          ),
          child: Text(
            _safeCommunityLabel(snapshot.communityShortName),
            maxLines: 1,
            softWrap: false,
            style: const TextStyle(
              fontSize: 11,
              fontWeight: FontWeight.w700,
              color: KijijiTokens.accentBitcoin,
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildDarkSegmentPill({
    Key? key,
    required String label,
    required bool selected,
    required VoidCallback onTap,
    double fontSize = 12,
    double minHeight = 0,
  }) {
    return Expanded(
      child: Material(
        color: selected ? KijijiTokens.accentBitcoin : Colors.transparent,
        borderRadius: BorderRadius.circular(999),
        child: InkWell(
          key: key,
          onTap: onTap,
          borderRadius: BorderRadius.circular(999),
          child: ConstrainedBox(
            constraints: BoxConstraints(minHeight: minHeight),
            child: Center(
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 7),
                child: Text(
                  label,
                  textAlign: TextAlign.center,
                  maxLines: 1,
                  softWrap: false,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: fontSize,
                    fontWeight: FontWeight.w800,
                    color: selected
                        ? KijijiTokens.surfaceEspresso
                        : KijijiTokens.inkOnEspresso,
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildBodyContent(BuildContext context, HomeSnapshot snapshot) {
    switch (widget.initialViewState) {
      case ViewState.loading:
        return const Center(
          key: Key('view_state_loading'),
          child: CircularProgressIndicator(
            color: KijijiTokens.accentBitcoin,
          ),
        );
      case ViewState.empty:
        return Center(
          key: const Key('view_state_empty'),
          child: SingleChildScrollView(
            padding: const EdgeInsets.only(bottom: 96),
            child: EmptyStateStickerView(
              assetPath: 'assets/stickers/townsquare_empty.png',
              title: 'Nothing here yet.',
              subtitle:
                  'Your ${_safeCommunityLabel(snapshot.communityShortName)} feed is quiet right now — check back shortly or share an update.',
              ctaLabel: 'Refresh Relay',
              onCtaPressed: () => _handleSyncRefresh().ignore(),
            ),
          ),
        );
      case ViewState.error:
        return Center(
          key: const Key('view_state_error'),
          child: SingleChildScrollView(
            padding: const EdgeInsets.only(bottom: 96),
            child: EmptyStateStickerView(
              assetPath: 'assets/stickers/nostr_relay_sync.png',
              title: 'Relay sync interrupted',
              subtitle: 'Something went wrong — please try again.',
              ctaLabel: 'Retry Sync',
              onCtaPressed: () => _handleSyncRefresh().ignore(),
            ),
          ),
        );
      case ViewState.permissionDenied:
        return const Center(
          key: Key('view_state_permission_denied'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Text(
              'Sign in or join this community to view this space.',
              textAlign: TextAlign.center,
            ),
          ),
        );
      case ViewState.rateLimited:
        return const Center(
          key: Key('view_state_rate_limited'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Text(
              'Too many requests — please wait a moment. Your draft is safe.',
              textAlign: TextAlign.center,
            ),
          ),
        );
      case ViewState.pendingVerification:
        return const Center(
          key: Key('view_state_pending_verification'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Text(
              'Payment pending verification — do not pay again until reconciled.',
              textAlign: TextAlign.center,
            ),
          ),
        );
      case ViewState.normal:
        break;
    }

    switch (_activeTab) {
      case AppTab.home:
        return RefreshIndicator(
          key: const Key('kijiji_pull_to_refresh'),
          color: KijijiTokens.accentBitcoin,
          onRefresh: _handleSyncRefresh,
          child: HomeTabBody(
            snapshot: snapshot,
            language: _language,
            connectivity: widget.initialConnectivity,
            homeTiles: widget.facade.loadHomeTiles(),
            facade: widget.facade,
            activeBlossomOriginUrl: widget.facade.activeBlossomOriginUrl,
            availableUpdate: _updateBannerDismissed ? null : _availableUpdate,
            onDownloadUpdate: () {
              final String? url = _availableUpdate?.preferredDownloadUrl();
              if (url == null || url.trim().isEmpty) return;
              widget.facade
                  .openExternalHttpsUrl(
                    url,
                    blockedHosts: widget.facade.privateCommunityHosts,
                  )
                  .ignore();
            },
            onDismissUpdate: () =>
                setState(() => _updateBannerDismissed = true),
            onOpenBackupKit: () => _openSovereignBackupSheet(context, snapshot),
            onRefreshFiatRate: () =>
                _refreshFiatRatesSilently(force: true).ignore(),
            onOpenDms: () {
              _resetTownsquareHeader(animate: false);
              setState(() {
                _activeTab = AppTab.townsquare;
                _townsquareScope = TownsquareScope.dms;
              });
              _syncSensitiveTabSecurityLock();
            },
            onOpenPos: () => _openAmountSheet(
              context,
              snapshot: snapshot,
              mode: BitcoinAmountSheetMode.shopPos,
            ),
            onOpenClassroomLesson: (String lessonId) {
              final ({
                ClassroomCourseModel course,
                ClassroomLessonModel lesson,
              })? resolved = _findCourseAndLessonById(lessonId);
              if (resolved != null) {
                _openRichClassroomLessonSheet(
                  context,
                  course: resolved.course,
                  lesson: resolved.lesson,
                ).ignore();
                return;
              }
              _selectTab(AppTab.classroom);
            },
            onOpenClassroom: () {
              final ({
                ClassroomCourseModel course,
                ClassroomLessonModel lesson,
              })? next = _findFirstActiveCourseLesson();
              if (next != null) {
                _openRichClassroomLessonSheet(
                  context,
                  course: next.course,
                  lesson: next.lesson,
                ).ignore();
                return;
              }
              _selectTab(AppTab.classroom);
            },
            onOpenTownsquare: () => _selectTab(AppTab.townsquare),
            onOpenTownsquareEvents: () {
              _resetTownsquareHeader(animate: false);
              setState(() {
                _activeTab = AppTab.townsquare;
                _townsquareScope = TownsquareScope.community;
                _townsquareFilter = TownsquareFilter.events;
              });
              _syncSensitiveTabSecurityLock();
            },
          ),
        );
      case AppTab.market:
        final List<MarketProductItem> marketListings =
            widget.facade.loadMarketListings();
        final List<MarketMerchantItem> marketMerchants =
            widget.facade.loadAllMapMerchants();
        if (widget.facade.isLiveCommunityMode &&
            _marketSection == MarketSection.products &&
            marketListings.isEmpty) {
          return RefreshIndicator(
            key: const Key('kijiji_pull_to_refresh'),
            color: KijijiTokens.accentBitcoin,
            onRefresh: _handleSyncRefresh,
            child: ListView(
              physics: const AlwaysScrollableScrollPhysics(),
              padding: const EdgeInsets.fromLTRB(16, 24, 16, 116),
              children: <Widget>[
                EmptyStateStickerView(
                  key: const Key('market_products_live_empty_state'),
                  assetPath: 'assets/stickers/discounts_empty.png',
                  title: 'No market listings yet',
                  subtitle:
                      'Local products and neighbor offers will appear here once published. Tap + to add the first listing.',
                  ctaLabel: 'Refresh',
                  onCtaPressed: () => _handleSyncRefresh().ignore(),
                ),
              ],
            ),
          );
        }
        return RefreshIndicator(
          key: const Key('kijiji_pull_to_refresh'),
          color: KijijiTokens.accentBitcoin,
          onRefresh: _handleSyncRefresh,
          child: MarketTabBody(
            section: _marketSection,
            searchQuery: _marketQuery,
            snapshot: snapshot,
            facade: widget.facade,
            products: marketListings,
            merchants: marketMerchants,
            regionalMapMerchants: widget.facade.loadRegionalMapMerchants(),
            mapConfig: widget.facade.loadCommunityMapConfig(),
            activeRelayHost: widget.facade.activeRelayHost,
            platformLnurlDomain: widget.facade.platformLnurlDomain,
            allowedBlossomOriginUrl: widget.facade.activeBlossomOriginUrl,
            isLiveCommunityMode: widget.facade.isLiveCommunityMode,
            isLiveNetworkEnabled: widget.facade.isLiveNetworkEnabled,
            onRefreshMerchants: () => _handleSyncRefresh().ignore(),
            onSelectProduct: (MarketProductItem item) =>
                _openMarketProductDetailSheet(context, item, snapshot),
            onPayProduct: (MarketProductItem item) =>
                _payMarketProduct(context, item, snapshot),
            onOpenMerchantMap: (MarketMerchantItem? focused) =>
                _openLocalMerchantMapSheet(
              context,
              snapshot,
              focusedMerchant: focused,
            ),
            onPayMerchant: (MarketMerchantItem merchant) =>
                _payMappedMerchant(context, merchant, snapshot),
            onClaimOsmShop: widget.facade.canClaimMerchantShop
                ? (MarketMerchantItem merchant) =>
                    _openMerchantClaimSheet(context, osmMerchant: merchant)
                : null,
            onRequestNewShop: widget.facade.canClaimMerchantShop
                ? () => _openMerchantClaimSheet(context)
                : null,
            onClearSearch: () {
              _marketSearchController.clear();
              setState(() => _marketQuery = '');
            },
            onOpenProfile: (String pubkey) => _openPublicProfileSheet(
              context,
              pubkey,
              zapScope: 'LOCAL_COMMUNITY',
              zapOriginScope: 'LOCAL_COMMUNITY',
            ),
          ),
        );
      case AppTab.classroom:
        final List<ClassroomCourseModel> courses =
            widget.facade.loadClassroomCourses();
        final List<ClassroomCertificateModel> certificates =
            widget.facade.loadClassroomCertificates();
        return RefreshIndicator(
          key: const Key('kijiji_pull_to_refresh'),
          color: KijijiTokens.accentBitcoin,
          onRefresh: _handleSyncRefresh,
          child: ClassroomTabBody(
            courses: courses,
            certificatesCount: certificates.length,
            facade: widget.facade,
            allowedBlossomOriginUrl: widget.facade.activeBlossomOriginUrl,
            onRefresh: () => _handleSyncRefresh().ignore(),
            onOpenCourse: (ClassroomCourseModel course) =>
                _openClassroomCourseDetailSheet(context, course),
            onContinueLesson: (
              ClassroomCourseModel course,
              ClassroomLessonModel lesson,
            ) =>
                _openRichClassroomLessonSheet(
              context,
              course: course,
              lesson: lesson,
            ).ignore(),
            onOpenCertificates: () =>
                _openClassroomCertificatesSheet(context),
          ),
        );
      case AppTab.townsquare:
        final List<TownsquarePostItem> feedPosts =
            (_townsquareScope == TownsquareScope.international &&
                    _internationalFilter == InternationalFilter.trending &&
                    _internationalTrendingPosts != null &&
                    _internationalTrendingPosts!.isNotEmpty)
                ? _internationalTrendingPosts!
                : widget.facade.loadTownsquareFeed(scope: _townsquareScope);
        final Set<String> persistedSaved =
            widget.facade.loadSavedTownsquarePostIds();
        final Set<String> activeRsvpIds = feedPosts
            .where((TownsquarePostItem p) => p.isGoing)
            .map((TownsquarePostItem p) => p.id)
            .toSet();
        if (_townsquareScope != TownsquareScope.dms && feedPosts.isNotEmpty) {
          WidgetsBinding.instance.addPostFrameCallback((_) {
            if (mounted) {
              _scheduleTownsquareEngagementHydration(feedPosts);
            }
          });
        }
        return NotificationListener<ScrollNotification>(
          onNotification: _handleTownsquareScrollNotification,
          child: RefreshIndicator(
            key: const Key('kijiji_pull_to_refresh'),
            color: KijijiTokens.accentBitcoin,
            onRefresh: () async {
              _lastHydratedFeedSig = '';
              if (_townsquareScope == TownsquareScope.international &&
                  _internationalFilter == InternationalFilter.trending) {
                await _loadInternationalTrending48h(forceRefresh: true);
              }
              await _handleSyncRefresh();
            },
            child: TownsquareTabBody(
            scope: _townsquareScope,
            filter: _townsquareFilter,
            internationalFilter: _internationalFilter,
            language: _language,
            facade: widget.facade,
            posts: feedPosts,
            hydratedEngagement: _hydratedEngagement,
            hydratedQuotedNotes: _hydratedQuotedNotes,
            onOpenQuotedNote: (QuotedNotePreview quote) {
              if (quote.pubkey.trim().isNotEmpty) {
                _openPublicProfileSheet(
                  context,
                  quote.pubkey.trim(),
                  scope: _townsquareScope,
                  zapScope: _townsquareScope == TownsquareScope.international
                      ? 'PUBLIC_INTERNATIONAL'
                      : 'LOCAL_COMMUNITY',
                );
              }
            },
            savedPostIds: persistedSaved,
            rsvpEventIds: activeRsvpIds,
            nowUnix: snapshot.nowUnix,
            isFollowingPubkey:
                _townsquareScope == TownsquareScope.international
                    ? widget.facade.isFollowingPublicPubkey
                    : widget.facade.isFollowingPubkey,
            onShowAllInternational: () => setState(
              () => _internationalFilter = InternationalFilter.all,
            ),
            onRefreshFeed: () => _handleSyncRefresh().ignore(),
            privateDms: _townsquareScope == TownsquareScope.dms
                ? widget.facade.loadPrivateDms()
                : const <PrivateDmMessage>[],
            chatGroups: _townsquareScope == TownsquareScope.dms
                ? widget.facade.loadChatGroups()
                : const <ChatGroupModel>[],
            unreadCountForThread: widget.facade.getUnreadCountForThread,
            searchQuery: _townsquareQuery,
            onTapHashtag: (String tag) {
              setState(() {
                _townsquareSearchOpen = true;
                _townsquareQuery = tag;
                _townsquareSearchController.text = tag;
              });
            },
            onClearSearch: () {
              _townsquareSearchController.clear();
              setState(() {
                _townsquareQuery = '';
                _townsquareSearchOpen = false;
              });
            },
            mutedPubkeys: widget.facade.loadMutedPubkeys(),
            isTouristReadOnly: widget.facade.isActiveMemberTourist &&
                !widget.facade.touristCanPostGeneral,
            isActiveMemberTourist: widget.facade.isActiveMemberTourist,
            isActiveMemberSteward: widget.facade.isActiveMemberSteward,
            onOpenThread: (TownsquarePostItem post) =>
                _openTownsquareThreadSheet(context, snapshot, post),
            onRepostPost: (TownsquarePostItem post) =>
                _handleTownsquareRepost(context, post),
            onLikePost: (TownsquarePostItem post) =>
                _handleTownsquareLike(context, post),
            onSharePost: (TownsquarePostItem post) =>
                _handleShareTownsquarePost(context, post),
            onDeletePost: (TownsquarePostItem post) =>
                _confirmAndDeleteTownsquarePost(context, post).ignore(),
            onModeratePost: (TownsquarePostItem post, String action) =>
                _handleTownsquareModeration(context, post, action).ignore(),
            onMuteAuthor: (TownsquarePostItem post) =>
                _handleMutePostAuthor(context, post),
            onOpenGroupChat: (ChatGroupModel grp) =>
                _openGroupChatSheet(context, grp),
            onJoinGroup: (ChatGroupModel grp) =>
                _handleJoinCommunityGroup(context, grp),
            zappingPostIds: _zappingPostIds,
            onZapPost: (String postId) {
              _handleTownsquarePostZap(context, postId).ignore();
            },
            onLongPressZapPost: (TownsquarePostItem post) {
              _openTownsquarePostZapSheet(context, snapshot, post).ignore();
            },
            onToggleSave: (String postId) {
              final bool currentlySaved = persistedSaved.contains(postId);
              widget.facade.toggleSaveTownsquarePost(
                postId: postId,
                saved: !currentlySaved,
              );
              setState(() {});
            },
            onToggleRsvp: (String postId) {
              final List<TownsquarePostItem> feed = widget.facade
                  .loadTownsquareFeed(scope: TownsquareScope.community);
              final TownsquarePostItem? match =
                  feed.cast<TownsquarePostItem?>().firstWhere(
                        (TownsquarePostItem? p) => p != null && p.id == postId,
                        orElse: () => null,
                      );
              final bool currentlyGoing = match?.isGoing ?? false;
              final TownsquareActionResult res = widget.facade.toggleEventRsvp(
                eventPostId: postId,
                going: !currentlyGoing,
              );
              if (res.success) {
                setState(() {});
                _triggerPostPublishSync();
              } else {
                _showTownsquareNoticeSnackBar(context, res.message);
              }
            },
            onClaimDeal: (TownsquarePostItem post) =>
                _handleMerchantDealCta(context, post, snapshot),
            onBackToCommunity: () {
              _resetTownsquareHeader(animate: true);
              setState(() {
                _townsquareScope = TownsquareScope.community;
                _townsquareFilter = TownsquareFilter.all;
                _townsquareQuery = '';
                _townsquareSearchOpen = false;
                _townsquareSearchController.clear();
              });
              _syncSensitiveTabSecurityLock();
            },
            onOpenProfile: (String pubkey) {
              final bool isIntl =
                  _townsquareScope == TownsquareScope.international;
              final String activeScopeWire =
                  isIntl ? 'PUBLIC_INTERNATIONAL' : 'LOCAL_COMMUNITY';
              _openPublicProfileSheet(
                context,
                pubkey,
                scope: isIntl
                    ? TownsquareScope.international
                    : TownsquareScope.community,
                zapScope: activeScopeWire,
                zapOriginScope: activeScopeWire,
              );
            },
            onReportPost: (TownsquarePostItem post) => _openReportContentSheet(
              context,
              targetRef: post.id,
              targetLabel: '${post.authorName}: ${post.body}',
              isTownsquarePost: !post.isInternational,
            ),
            onOpenPrivateDm: (String? peerPubkey) =>
                _openPrivateDmsSheet(context, initialPeerPubkey: peerPubkey),
            activeBlossomOriginUrl:
                _townsquareScope == TownsquareScope.international
                    ? null
                    : widget.facade.activeBlossomOriginUrl,
            showInternationalImages: widget.facade.showInternationalImages,
            privateCommunityHosts: widget.facade.privateCommunityHosts,
          ),
        ),
        );
      case AppTab.workshop:
        final WorkshopSnapshot workshopSnapshot =
            widget.facade.loadWorkshopTools();
        return WorkshopTabBody(
          snapshot: workshopSnapshot,
          canIssueAdminRemoteInvites: widget.facade.canIssueAdminRemoteInvites,
          onOpenAdminInvite: () => showWorkshopAdminInviteCodeSheet(
            context: context,
            facade: widget.facade,
          ).ignore(),
          canReviewConfidentialReports: widget.facade.isActiveMemberSteward,
          onOpenConfidentialReports: () => showWorkshopConfidentialReportsSheet(
            context: context,
            facade: widget.facade,
          ).ignore(),
          onOpenTool: (WorkshopToolItem tool) =>
              _openWorkshopTool(context, tool, workshopSnapshot),
        );
      case AppTab.wallet:
        final bool isDelegatedStaff = _isDelegatedShopStaff(snapshot);
        final bool isDelegatedCashierActive =
            isDelegatedStaff && _delegatedShopTabSelected;
        final bool isShopSlot =
            snapshot.hasShopVault && snapshot.activeWalletSlot == ProfileSlot.shop;
        final String? lockCode = isShopSlot
            ? (widget.facade.shopBackupState == WalletBackupState.active
                ? null
                : 'WALLET_BACKUP_REQUIRED')
            : widget.facade.tryRequestReceiveInvoice(1000);
        final UserProfileModel slotProfile =
            widget.facade.loadOwnProfile(isShop: isShopSlot);
        final List<UserProfileModel> knownProfiles =
            widget.facade.loadKnownProfiles();
        final List<WalletContactItem> walletContacts =
            widget.facade.loadWalletContacts();
        return WalletTabBody(
          snapshot: snapshot,
          language: _language,
          lockCode: lockCode,
          facade: widget.facade,
          activities: widget.facade.loadWalletActivities(),
          lastOperation: _lastWalletOperation,
          personalProfile: slotProfile,
          knownProfiles: knownProfiles,
          walletContacts: walletContacts,
          isShopWalletActive: isShopSlot,
          isDelegatedCashierMode: isDelegatedCashierActive,
          fallbackNotice: widget.facade.fallbackNotice,
          onDismissFallbackNotice: () => setState(() {
            widget.facade.clearFallbackNotice();
          }),
          onRefreshWalletBalance: () =>
              _syncWalletBalanceSilently(force: true),
          onCopyLud16: (_) =>
              _showWalletConfirmationToast(context, 'Address copied'),
          onSelectActivity: (WalletActivityItem tx) {
            final ReceiptDocumentModel doc = buildReceiptDocumentFromActivity(
              activity: tx,
              snapshot: snapshot,
              publicMerchantQrText: isShopSlot ? slotProfile.lud16 : null,
            );
            final ResolvedWalletCounterparty resolved =
                resolveWalletCounterparty(
              tx,
              knownProfiles: knownProfiles,
              walletContacts: walletContacts,
            );
            showWalletReceiptSheet(
              context: context,
              receipt: doc,
              facade: widget.facade,
              matchedProfile: resolved.matchedProfile,
              counterpartyDisplayName:
                  resolved.hasRealCounterparty ? resolved.displayName : null,
              counterpartyAddress: resolved.rawAddress,
              memo: resolved.memo,
              onViewProfile: resolved.matchedProfile == null
                  ? null
                  : () => _openPublicProfileSheet(
                        context,
                        resolved.matchedProfile!.pubkey,
                      ),
            ).ignore();
          },
          onGoToBackupKit: () => _openSovereignBackupSheet(context, snapshot),
          onOpenReceive: () => _openAmountSheet(
            context,
            snapshot: snapshot,
            mode: BitcoinAmountSheetMode.receive,
            walletSlot: snapshot.activeWalletSlot,
          ),
          onOpenContacts: () => _openWalletContactsSheet(context),
          onOpenProfiles: () => _openProfilesSettingsSheet(
            context,
            initialShopTab: isShopSlot,
          ),
          onOpenShopPos: (isShopSlot || isDelegatedCashierActive)
              ? () => _openAmountSheet(
                    context,
                    snapshot: snapshot,
                    mode: BitcoinAmountSheetMode.shopPos,
                  )
              : null,
          onOpenShopManagement: isShopSlot
              ? () => _openShopManagementSheet(context, snapshot)
              : null,
          onOpenCustomerDisplay: isDelegatedCashierActive
              ? () => _openCustomerDisplayPreview(context)
              : null,
          onQuickPayPerson: ({
            required String target,
            required String displayName,
            UserProfileModel? profile,
          }) =>
              _openAmountSheet(
                context,
                snapshot: snapshot,
                mode: BitcoinAmountSheetMode.send,
                walletSlot: snapshot.activeWalletSlot,
                recipientTarget: target,
                recipientDisplayName: displayName,
                recipientPubkey: profile?.pubkey,
                relayPayoutTargetUpdatedAtUnix:
                    profile?.payoutTargetUpdatedAtUnix,
              ),
        );
      case AppTab.settings:
        return SettingsTabBody(
          snapshot: snapshot,
          showDockLabels: _showDockLabels,
          showDemoUnlock: widget.facade.supportsDemoBackupUnlock,
          language: _language,
          facade: widget.facade,
          onStateChanged: () => setState(() {}),
          activeCommunity: widget.facade.loadActiveCommunity(),
          isWebSurface: widget.facade.isWebSurface,
          onLockAppRequested:
              (!widget.facade.isWebSurface && widget.onLockRequested != null)
                  ? () => _handleNativeLockRequested().ignore()
                  : null,
          onLockAndWipeWebSession: widget.facade.isWebSurface
              ? () {
                  _resetTownsquareHeader(animate: false);
                  setState(() {
                    widget.facade.lockAndWipeWebSession();
                    _seenIncomingActivityIds.clear();
                    _acknowledgedIncomingWatermarkUnix = 0;
                    _delegatedShopTabSelected = false;
                    _lastWalletOperation = null;
                    _marketQuery = '';
                    _marketSearchController.clear();
                    _townsquareQuery = '';
                    _townsquareSearchOpen = false;
                    _townsquareSearchController.clear();
                    _activeTab = AppTab.home;
                    _townsquareScope = TownsquareScope.community;
                    _townsquareFilter = TownsquareFilter.all;
                    _internationalFilter = InternationalFilter.all;
                    _internationalTrendingPosts = null;
                    _hideBalance = false;
                  });
                  _syncSensitiveTabSecurityLock();
                }
              : null,
          onCommunityLeft: () {
            _resetTownsquareHeader(animate: false);
            setState(() {
              _delegatedShopTabSelected = false;
              _lastWalletOperation = null;
              _marketQuery = '';
              _marketSearchController.clear();
              _townsquareQuery = '';
              _townsquareSearchOpen = false;
              _townsquareSearchController.clear();
              _townsquareScope = TownsquareScope.community;
              _townsquareFilter = TownsquareFilter.all;
              _internationalFilter = InternationalFilter.all;
              _internationalTrendingPosts = null;
            });
            widget.onCommunityLeft?.call();
            if (widget.facade.loadActiveCommunity().isJoined ||
                widget.onCommunityLeft == null) {
              _openCommunitiesRelaysSheet(context);
            }
          },
          onResetToOnboarding: () async {
            _resetTownsquareHeader(animate: false);
            _lastWalletOperation = null;
            _marketQuery = '';
            _marketSearchController.clear();
            _townsquareQuery = '';
            _townsquareSearchOpen = false;
            _townsquareSearchController.clear();
            if (widget.onResetToOnboarding != null) {
              await widget.onResetToOnboarding!();
            } else if (mounted) {
              setState(() {
                _activeTab = AppTab.home;
                _townsquareScope = TownsquareScope.community;
                _townsquareFilter = TownsquareFilter.all;
                _internationalFilter = InternationalFilter.all;
                _internationalTrendingPosts = null;
                _hideBalance = false;
              });
              _syncSensitiveTabSecurityLock();
            }
          },
          onToggleDockLabels: _persistDockLabels,
          onOpenBackupQuiz: () => _openSovereignBackupSheet(context, snapshot),
          onOpenMerchantPos: () => _openShopManagementSheet(context, snapshot),
          onOpenProfiles: () => _openProfilesSettingsSheet(context),
          onOpenCommunitiesRelays: () => _openCommunitiesRelaysSheet(context),
          onCompleteBackupUnlock: () {
            if (widget.facade.supportsDemoBackupUnlock) {
              setState(() {
                widget.facade.completeDemoBackupUnlock();
                _lastWalletOperation = null;
              });
              return;
            }
            ScaffoldMessenger.maybeOf(context)
              ?..hideCurrentSnackBar()
              ..showSnackBar(
                const SnackBar(
                  key: Key('settings_backup_quiz_required_snackbar'),
                  content: Text(
                    'Complete your 3-word Backup Quiz to unlock your Bitcoin wallet.',
                  ),
                ),
              );
          },
          onSelectLanguage: _persistLanguage,
        );
    }
  }

  void _openWorkshopTool(
    BuildContext context,
    WorkshopToolItem tool,
    WorkshopSnapshot workshopSnapshot,
  ) {
    if (tool.kind == WorkshopToolKind.externalLink) {
      showWorkshopExternalLinkConfirmSheet(
        context: context,
        tool: tool,
        blockedHosts: widget.facade.privateCommunityHosts,
        onOpenExternalHttpsUrl: (String url) => widget.facade
            .openExternalHttpsUrl(
              url,
              blockedHosts: widget.facade.privateCommunityHosts,
            ),
      ).ignore();
      return;
    }
    if (tool.id == 'builtin_admin_dashboard_login' ||
        tool.drawerType == 'admin_dashboard_login') {
      _openAdminDashboardLoginSheet(context);
      return;
    }
    switch (tool.drawerType) {
      case 'invite_neighbor_qr':
      case 'neighbor_invite':
        showWorkshopNeighborInviteSheet(
          context: context,
          facade: widget.facade,
        ).ignore();
        return;
      case 'local_ai_assistant':
      case 'local_ai':
        showWorkshopLocalAiSheet(
          context: context,
          onAskPrompt: (String prompt) {
            final LocalAiHelperResult res =
                widget.facade.askLocalAiHelper(prompt);
            return (
              success: res.success,
              answerPlainText: res.answerPlainText,
              disclaimer: res.disclaimer,
            );
          },
        ).ignore();
        return;
      case 'community_info_stewards':
      case 'community_info':
        showWorkshopCommunityInfoSheet(
          context: context,
          communityInfo: workshopSnapshot.communityInfo,
          onMessageSteward: (String pubkey) =>
              _openPrivateDmsSheet(context, initialPeerPubkey: pubkey),
        ).ignore();
        return;
      default:
        return;
    }
  }

  void _openProfilesSettingsSheet(
    BuildContext context, {
    bool initialShopTab = false,
  }) {
    showProfilesSettingsSheet(
      context: context,
      facade: widget.facade,
      initialShopTab: initialShopTab,
      onStateChanged: () {
        if (!mounted) return;
        setState(() {});
        _triggerPostPublishSync();
      },
    ).ignore();
  }

  Future<void> _openTownsquarePostZapSheet(
    BuildContext context,
    HomeSnapshot snapshot,
    TownsquarePostItem post,
  ) async {
    final UserProfileModel? authorProfile = post.authorPubkey != null
        ? widget.facade.loadPublicProfile(post.authorPubkey!)
        : null;
    final ({int amountSats, String comment})? picked = await showNip57ZapSheet(
      context: context,
      snapshot: snapshot,
      facade: widget.facade,
      recipientName: authorProfile?.displayName ?? post.authorName,
      recipientInitials: post.authorInitials,
      recipientPictureBytes: authorProfile?.pictureBytes,
      recipientPictureUrl: authorProfile?.pictureUrl ?? post.authorPictureUrl,
      isInternational: post.isInternational,
      showInternationalImages: widget.facade.showInternationalImages,
      privateCommunityHosts: widget.facade.privateCommunityHosts,
      allowedBlossomOriginUrl:
          post.isInternational ? null : widget.facade.activeBlossomOriginUrl,
      targetPreview: post.body,
      channelScope: post.channelScope,
      initialAmountSats: snapshot.quickZapDefaultSats,
      language: _language,
    );
    if (!mounted || picked == null) {
      return;
    }
    await _handleTownsquarePostZap(
      context,
      post.id,
      amountSats: picked.amountSats,
      comment: picked.comment,
    );
  }

  Future<void> _handleTownsquarePostZap(
    BuildContext context,
    String postId, {
    int? amountSats,
    String comment = '',
  }) async {
    if (_zappingPostIds.contains(postId)) {
      return;
    }
    setState(() => _zappingPostIds.add(postId));
    try {
      final int effectiveAmountSats =
          amountSats ?? widget.facade.quickZapDefaultSats;
      final List<TownsquarePostItem> feed =
          widget.facade.loadTownsquareFeed(scope: _townsquareScope);
      final TownsquarePostItem? post = feed.cast<TownsquarePostItem?>().firstWhere(
            (TownsquarePostItem? p) => p != null && p.id == postId,
            orElse: () => null,
          );
      final UserProfileModel? authorProfile =
          (post != null && post.authorPubkey != null)
              ? widget.facade.loadPublicProfile(post.authorPubkey!)
              : null;
      final String postScope = (post?.isInternational ?? false)
          ? 'PUBLIC_INTERNATIONAL'
          : 'LOCAL_COMMUNITY';

      WalletOperationResult res;
      if (post != null &&
          post.authorPubkey != null &&
          authorProfile?.lud16 != null &&
          authorProfile!.lud16!.isNotEmpty) {
        res = widget.facade.sendNip57Zap(
          recipientPubkey: post.authorPubkey!,
          recipientLud16: authorProfile.lud16!,
          amountSats: effectiveAmountSats,
          comment: comment,
          scope: postScope,
          originScope: postScope,
          targetEventId: post.id,
          channelScope: post.channelScope,
          relayPayoutTargetUpdatedAtUnix: authorProfile.payoutTargetUpdatedAtUnix,
        );
      } else {
        res = widget.facade.zapTownsquarePost(
          postId,
          effectiveAmountSats,
          relayPayoutTargetUpdatedAtUnix: authorProfile?.payoutTargetUpdatedAtUnix,
        );
      }

      if (res.success) {
        if (mounted) {
          setState(() => _lastWalletOperation = res);
          _showPostZapSuccessSnackBar(context, effectiveAmountSats);
        }
        return;
      }

      if (res.requiresPayoutTargetChangeConfirmation &&
          res.pendingConfirmTargetSha256 != null) {
        final String pendingHash = res.pendingConfirmTargetSha256!;
        final String recipientLabel =
            authorProfile?.displayName ?? post?.authorName ?? 'this recipient';
        // Clear in-flight spinner while awaiting modal user confirmation so no
        // background spinner animates underneath the confirmation dialog.
        if (mounted) {
          setState(() => _zappingPostIds.remove(postId));
        } else {
          _zappingPostIds.remove(postId);
        }
        final bool? confirmed = await showDialog<bool>(
          context: context,
          builder: (BuildContext dialogContext) {
            return AlertDialog(
              key: const Key('post_zap_payout_change_dialog'),
              backgroundColor: KijijiTokens.surfaceCardWhite,
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(22),
              ),
              title: const Text(
                'Payment address changed recently',
                style: TextStyle(
                  fontSize: 16,
                  fontWeight: FontWeight.w800,
                  color: KijijiTokens.inkPrimary,
                ),
              ),
              content: Text(
                'The payment address for $recipientLabel changed within the last 72 hours. Verify directly with them before sending $effectiveAmountSats sats.',
                style: const TextStyle(
                  fontSize: 13.5,
                  height: 1.4,
                  color: KijijiTokens.inkSecondary,
                ),
              ),
              actions: <Widget>[
                TextButton(
                  key: const Key('post_zap_payout_change_cancel_btn'),
                  style: TextButton.styleFrom(minimumSize: const Size(44, 44)),
                  onPressed: () => Navigator.of(dialogContext).pop(false),
                  child: const Text('Cancel'),
                ),
                FilledButton(
                  key: const Key('post_zap_payout_change_confirm_btn'),
                  style: FilledButton.styleFrom(
                    backgroundColor: KijijiTokens.statusCaution,
                    foregroundColor: const Color(0xFFFFFFFF),
                    minimumSize: const Size(44, 44),
                  ),
                  onPressed: () => Navigator.of(dialogContext).pop(true),
                  child: const Text('Confirm & Zap'),
                ),
              ],
            );
          },
        );
        if (!mounted || confirmed != true) {
          return;
        }
        setState(() => _zappingPostIds.add(postId));
        final WalletOperationResult retryRes = (post != null &&
                post.authorPubkey != null &&
                authorProfile?.lud16 != null &&
                authorProfile!.lud16!.isNotEmpty)
            ? widget.facade.sendNip57Zap(
                recipientPubkey: post.authorPubkey!,
                recipientLud16: authorProfile.lud16!,
                amountSats: effectiveAmountSats,
                comment: comment,
                scope: postScope,
                originScope: postScope,
                targetEventId: post.id,
                channelScope: post.channelScope,
                relayPayoutTargetUpdatedAtUnix:
                    authorProfile.payoutTargetUpdatedAtUnix,
                confirmedTargetSha256: pendingHash,
              )
            : widget.facade.zapTownsquarePost(
                postId,
                effectiveAmountSats,
                relayPayoutTargetUpdatedAtUnix:
                    authorProfile?.payoutTargetUpdatedAtUnix,
                confirmedTargetSha256: pendingHash,
              );
        if (mounted) {
          setState(() => _lastWalletOperation = retryRes);
          if (retryRes.success) {
            _showPostZapSuccessSnackBar(context, effectiveAmountSats);
          } else {
            _showPostZapErrorSnackBar(context, retryRes);
          }
        }
        return;
      }

      if (mounted) {
        _showPostZapErrorSnackBar(context, res);
      }
    } finally {
      if (mounted) {
        setState(() => _zappingPostIds.remove(postId));
      } else {
        _zappingPostIds.remove(postId);
      }
    }
  }

  void _showPostZapSuccessSnackBar(BuildContext context, int amountSats) {
    final String label = AppStrings.t(_language, 'zapped_n_sats')
        .replaceAll('{sats}', formatGroupedInt(amountSats));
    ScaffoldMessenger.maybeOf(context)
      ?..hideCurrentSnackBar()
      ..showSnackBar(
        SnackBar(
          key: const Key('post_zap_success_snackbar'),
          content: Text(label),
          behavior: SnackBarBehavior.floating,
          duration: const Duration(seconds: 2),
        ),
      );
  }

  String _friendlyPostZapErrorMessage(WalletOperationResult res) =>
      friendlyWalletErrorMessage(
        _language,
        res.errorCode,
        res.message,
        true,
      );

  void _showPostZapErrorSnackBar(
    BuildContext context,
    WalletOperationResult res,
  ) {
    final String friendly = _friendlyPostZapErrorMessage(res);
    final String? traceId = res.traceId?.trim();
    ScaffoldMessenger.maybeOf(context)
      ?..hideCurrentSnackBar()
      ..showSnackBar(
        SnackBar(
          key: const Key('post_zap_error_snackbar'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(friendly),
              if (traceId != null && traceId.isNotEmpty) ...<Widget>[
                const SizedBox(height: 2),
                Directionality(
                  textDirection: TextDirection.ltr,
                  child: Text(
                    'trace_id: $traceId',
                    key: const Key('post_zap_error_trace_id'),
                    style: const TextStyle(
                      fontSize: 11,
                      fontFamily: 'monospace',
                    ),
                  ),
                ),
              ],
            ],
          ),
        ),
      );
  }

  void _openLocalMerchantMapSheet(
    BuildContext context,
    HomeSnapshot snapshot, {
    MarketMerchantItem? focusedMerchant,
  }) {
    final bool isLive = widget.facade.isLiveCommunityMode;
    showLocalMerchantMapSheet(
      context: context,
      communityShortName: snapshot.communityShortName,
      merchants: widget.facade.loadAllMapMerchants(),
      facade: widget.facade,
      focusedMerchant: focusedMerchant,
      mapConfig: widget.facade.loadCommunityMapConfig(),
      activeRelayHost: widget.facade.activeRelayHost,
      platformLnurlDomain: widget.facade.platformLnurlDomain,
      allowedBlossomOriginUrl: widget.facade.activeBlossomOriginUrl,
      isLiveNetworkEnabled: widget.facade.isLiveNetworkEnabled,
      autoRefreshOnOpen: isLive,
      onRefreshMap: isLive
          ? () async {
              final bool ok =
                  await widget.facade.refreshCommunityMapMerchants();
              if (mounted) {
                setState(() {});
              }
              return ok;
            }
          : null,
      onOpenMerchantProfile: (String pubkey) => _openPublicProfileSheet(
        context,
        pubkey,
        zapScope: 'LOCAL_COMMUNITY',
        zapOriginScope: 'LOCAL_COMMUNITY',
      ),
      onPayMerchant: (MarketMerchantItem merchant) =>
          _payMappedMerchant(context, merchant, snapshot),
      onClaimOsmShop: widget.facade.canClaimMerchantShop
          ? (MarketMerchantItem merchant) =>
              _openMerchantClaimSheet(context, osmMerchant: merchant)
          : null,
    ).ignore();
  }

  void _openMerchantClaimSheet(
    BuildContext context, {
    MarketMerchantItem? osmMerchant,
  }) {
    showMerchantClaimSheet(
      context: context,
      facade: widget.facade,
      osmMerchant: osmMerchant,
      onClaimChanged: () {
        if (mounted) setState(() {});
      },
    ).ignore();
  }

  void _payMappedMerchant(
    BuildContext context,
    MarketMerchantItem merchant,
    HomeSnapshot snapshot,
  ) {
    final String? pubkey = merchant.merchantPubkey;
    final UserProfileModel? profile =
        pubkey != null ? widget.facade.loadPublicProfile(pubkey) : null;
    _openAmountSheet(
      context,
      snapshot: snapshot,
      mode: BitcoinAmountSheetMode.profileZap,
      recipientTarget: profile?.lud16 ?? merchant.name,
      recipientDisplayName: merchant.name,
      recipientPubkey: pubkey,
      zapScope: 'LOCAL_COMMUNITY',
      zapOriginScope: 'LOCAL_COMMUNITY',
      initialAmountSats: 1500,
      payoutTargetChangedRecently: profile?.payoutTargetChangedRecently ?? false,
      relayPayoutTargetUpdatedAtUnix: profile?.payoutTargetUpdatedAtUnix,
    );
  }

  void _openPublicProfileSheet(
    BuildContext context,
    String pubkey, {
    TownsquareScope scope = TownsquareScope.community,
    String zapScope = 'LOCAL_COMMUNITY',
    String? zapOriginScope,
    int? initialTabIndex,
  }) {
    final String effectiveOrigin = zapOriginScope ?? zapScope;
    showPublicProfileSheet(
      context: context,
      facade: widget.facade,
      initialPubkey: pubkey,
      scope: scope,
      zapScope: zapScope,
      zapOriginScope: effectiveOrigin,
      initialTabIndex: initialTabIndex,
      onMessageProfile: (UserProfileModel profile) {
        _openPrivateDmsSheet(context, initialPeerPubkey: profile.pubkey);
      },
      onPayProfile: (UserProfileModel profile) {
        // Stay cleanly on current tab — inline green Paid! view!
        _openAmountSheet(
          context,
          snapshot: widget.facade.loadHomeSnapshot(),
          mode: BitcoinAmountSheetMode.profileZap,
          recipientTarget: profile.lud16 ?? profile.displayName,
          recipientDisplayName: profile.displayName,
          recipientPubkey: profile.pubkey,
          zapScope: zapScope,
          zapOriginScope: effectiveOrigin,
          initialAmountSats: 1500,
          payoutTargetChangedRecently: profile.payoutTargetChangedRecently,
          relayPayoutTargetUpdatedAtUnix: profile.payoutTargetUpdatedAtUnix,
        );
      },
      onReportProfile: (UserProfileModel profile) {
        _openReportContentSheet(
          context,
          targetRef: profile.pubkey,
          targetLabel: 'Profile · ${profile.displayName}',
        );
      },
      onOpenPost: (TownsquarePostItem post) {
        _openTownsquareThreadSheet(
          context,
          widget.facade.loadHomeSnapshot(),
          post,
        );
      },
      onOpenListing: (MarketProductItem listing) {
        _openMarketProductDetailSheet(
          context,
          listing,
          widget.facade.loadHomeSnapshot(),
        );
      },
      onFollowChanged: () {
        if (!mounted) return;
        setState(() {});
        if (scope == TownsquareScope.international) {
          _triggerPublicOutboxFlush();
        } else {
          _triggerPostPublishSync();
        }
      },
    ).ignore();
  }

  void _openCommunitiesRelaysSheet(
    BuildContext context, {
    String? initialInviteCode,
    String? initialRelayUrl,
    String? suggestedCommunityName,
  }) {
    openCommunityRelaysPage(
      context: context,
      facade: widget.facade,
      onCommunityChanged: () {
        if (!mounted) return;
        _townsquareSearchController.clear();
        setState(() {
          _delegatedShopTabSelected = false;
          _townsquareQuery = '';
          _townsquareSearchOpen = false;
        });
        _loadInitialSyncStatus().ignore();
        _refreshFiatRatesSilently(force: true).ignore();
      },
      initialInviteCode: initialInviteCode,
      initialRelayUrl: initialRelayUrl,
      suggestedCommunityName: suggestedCommunityName,
    ).ignore();
  }

  void _openPrivateDmsSheet(
    BuildContext context, {
    String? initialPeerPubkey,
    MarketProductItem? initialProductContext,
  }) {
    showPrivateDmsSheet(
      context: context,
      facade: widget.facade,
      initialPeerPubkey: initialPeerPubkey,
      initialProductContext: initialProductContext,
      onOpenPeerProfile: (String peerPubkey) =>
          _openPublicProfileSheet(context, peerPubkey),
      onThreadRead: () {
        if (!mounted) return;
        setState(() {});
      },
      onMessageSent: () {
        if (!mounted) return;
        setState(() {});
        _triggerPostPublishSync();
      },
      onOpenBackupKit: () =>
          _openSovereignBackupSheet(context, widget.facade.loadHomeSnapshot()),
      onPayPaymentRequest: ({
        required String invoice,
        required int verifiedAmountSats,
        required String peerDisplayName,
        String? note,
      }) {
        return showBitcoinAmountSheet(
          context: context,
          mode: BitcoinAmountSheetMode.send,
          facade: widget.facade,
          snapshot: widget.facade.loadHomeSnapshot(),
          recipientTarget: invoice,
          recipientDisplayName: peerDisplayName,
          itemTitle: note,
          initialAmountSats: verifiedAmountSats,
          lockAmountToInvoice: true,
          onStateChanged: () => setState(() {}),
          onOpenBackupKit: () => _openSovereignBackupSheet(
            context,
            widget.facade.loadHomeSnapshot(),
          ),
        ).then((WalletOperationResult? result) {
          if (mounted && result != null) {
            setState(() => _lastWalletOperation = result);
          }
          return result;
        });
      },
    ).ignore();
  }

  void _openWalletContactsSheet(BuildContext context) {
    showWalletContactsSheet(
      context: context,
      facade: widget.facade,
      onPayContact: (WalletContactItem contact) {
        final UserProfileModel? contactProfile = contact.pubkey != null
            ? widget.facade.loadPublicProfile(contact.pubkey!)
            : null;
        _openAmountSheet(
          context,
          snapshot: widget.facade.loadHomeSnapshot(),
          mode: BitcoinAmountSheetMode.profileZap,
          recipientTarget: contact.lud16,
          recipientDisplayName: contact.displayName,
          recipientPubkey: contact.pubkey,
          zapScope: 'LOCAL_COMMUNITY',
          zapOriginScope: 'LOCAL_COMMUNITY',
          initialAmountSats: 1500,
          payoutTargetChangedRecently:
              contactProfile?.payoutTargetChangedRecently ?? false,
          relayPayoutTargetUpdatedAtUnix:
              contactProfile?.payoutTargetUpdatedAtUnix,
        );
      },
      onOpenProfile: (String pubkey) =>
          _openPublicProfileSheet(context, pubkey),
      onContactsChanged: () => setState(() {}),
    ).ignore();
  }

  void _openReportContentSheet(
    BuildContext context, {
    required String targetRef,
    required String targetLabel,
    bool isTownsquarePost = false,
  }) {
    showReportContentSheet(
      context: context,
      facade: widget.facade,
      targetRef: targetRef,
      targetLabel: targetLabel,
      isTownsquarePost: isTownsquarePost,
    ).ignore();
  }

  void _openSovereignBackupSheet(BuildContext context, HomeSnapshot snapshot) {
    showSovereignBackupSheet(
      context: context,
      facade: widget.facade,
      initiallyUnlocked: snapshot.isWalletUnlocked,
      onWalletUnlocked: () {
        setState(() {
          _lastWalletOperation = null;
        });
      },
    ).ignore();
  }

  void _openShopManagementSheet(BuildContext context, HomeSnapshot snapshot) {
    showMerchantPosSheet(
      context: context,
      facade: widget.facade,
      snapshot: snapshot,
      onStateChanged: () {
        setState(() {});
        _checkAndCelebrateNewIncomingPayments(context);
      },
      onEditShopProfile: () =>
          _openProfilesSettingsSheet(context, initialShopTab: true),
    ).ignore();
  }

  void _openAmountSheet(
    BuildContext context, {
    required HomeSnapshot snapshot,
    required BitcoinAmountSheetMode mode,
    ProfileSlot walletSlot = ProfileSlot.personal,
    String? posActorRole,
    String? posShopPubkey,
    String? posStaffPubkey,
    String? recipientTarget,
    String? recipientDisplayName,
    String? recipientPubkey,
    String? zapScope,
    String? zapOriginScope,
    String? zapTargetEventId,
    String? zapTargetAddress,
    String? zapChannelScope,
    int? relayPayoutTargetUpdatedAtUnix,
    String? itemTitle,
    int? initialAmountSats,
    bool initialOnChainTab = false,
    bool payoutTargetChangedRecently = false,
  }) {
    final ({String actorRole, String? shopPubkey, String? staffPubkey})?
        posCtx = mode == BitcoinAmountSheetMode.shopPos
            ? _resolvePosDelegationContext(snapshot)
            : null;
    showBitcoinAmountSheet(
      context: context,
      mode: mode,
      facade: widget.facade,
      snapshot: snapshot,
      walletSlot: walletSlot,
      posActorRole: posActorRole ?? posCtx?.actorRole,
      posShopPubkey: posShopPubkey ?? posCtx?.shopPubkey,
      posStaffPubkey: posStaffPubkey ?? posCtx?.staffPubkey,
      recipientTarget: recipientTarget,
      recipientDisplayName: recipientDisplayName,
      recipientPubkey: recipientPubkey,
      zapScope: zapScope,
      zapOriginScope: zapOriginScope,
      zapTargetEventId: zapTargetEventId,
      zapTargetAddress: zapTargetAddress,
      zapChannelScope: zapChannelScope,
      relayPayoutTargetUpdatedAtUnix: relayPayoutTargetUpdatedAtUnix,
      itemTitle: itemTitle,
      initialAmountSats: initialAmountSats,
      initialOnChainTab: initialOnChainTab,
      payoutTargetChangedRecently: payoutTargetChangedRecently,
      language: _language,
      onStateChanged: () => setState(() {}),
      onOpenBackupKit: () =>
          _openSovereignBackupSheet(context, widget.facade.loadHomeSnapshot()),
      onOpenProfiles: () => _openProfilesSettingsSheet(context),
      onOpenDmThread: (String peerPubkey) =>
          _openPrivateDmsSheet(context, initialPeerPubkey: peerPubkey),
      onRequestCommunitySwitch: (CrossCommunitySwitchHint hint) {
        _openCommunitiesRelaysSheet(
          context,
          initialInviteCode: widget.facade.supportsDemoBackupUnlock
              ? hint.demoInviteCode
              : null,
          initialRelayUrl: hint.relayUrl,
          suggestedCommunityName: hint.communityName,
        );
      },
    ).then((WalletOperationResult? result) {
      if (mounted && result != null) {
        setState(() => _lastWalletOperation = result);
        if (result.success) {
          _showWalletConfirmationToast(context, result.message);
        }
      }
    }).ignore();
  }

  void _showTownsquareNoticeSnackBar(
    BuildContext context,
    String message, {
    SnackBarAction? action,
    Key? key,
  }) {
    final ScaffoldMessengerState? messenger =
        ScaffoldMessenger.maybeOf(context);
    if (messenger == null) return;
    messenger
      ..hideCurrentSnackBar()
      ..showSnackBar(
        SnackBar(
          key: key,
          behavior: SnackBarBehavior.floating,
          content: Text(message),
          action: action,
        ),
      );
  }

  /// Merchant Deal CTA (`ADR-0006` §10.1): NEVER opens a hardcoded payment sheet!
  /// Routes strictly to the linked Market product detail sheet, or the Merchant's
  /// Shop & Deals profile tab / Market Merchants section.
  void _handleMerchantDealCta(
    BuildContext context,
    TownsquarePostItem post,
    HomeSnapshot snapshot,
  ) {
    final String? linkedId = post.linkedListingId?.trim();
    if (linkedId != null && linkedId.isNotEmpty) {
      final List<MarketProductItem> listings =
          widget.facade.loadMarketListings();
      for (final MarketProductItem item in listings) {
        if (item.listingId == linkedId || item.id == linkedId) {
          _openMarketProductDetailSheet(context, item, snapshot);
          return;
        }
      }
    }
    final String? merchantPk = post.authorPubkey?.trim();
    if (merchantPk != null && merchantPk.isNotEmpty) {
      _openPublicProfileSheet(
        context,
        merchantPk,
        zapScope: 'LOCAL_COMMUNITY',
        zapOriginScope: 'LOCAL_COMMUNITY',
        initialTabIndex: 2,
      );
      return;
    }
    _resetTownsquareHeader(animate: false);
    setState(() {
      _activeTab = AppTab.market;
      _marketSection = MarketSection.merchants;
    });
    _syncSensitiveTabSecurityLock();
  }

  void _openTownsquareThreadSheet(
    BuildContext context,
    HomeSnapshot snapshot,
    TownsquarePostItem post,
  ) {
    final TownsquareScope activeScope =
        post.isInternational ? TownsquareScope.international : _townsquareScope;
    showTownsquareThreadSheet(
      context: context,
      facade: widget.facade,
      initialPost: post,
      scope: activeScope == TownsquareScope.dms
          ? TownsquareScope.community
          : activeScope,
      onStateChanged: () {
        if (!mounted) return;
        setState(() {});
        _triggerPostPublishSync();
      },
      onLocalStateChanged: () {
        if (!mounted) return;
        setState(() {});
      },
      onOpenProfile: (String pubkey) {
        final String scopeWire = post.isInternational
            ? 'PUBLIC_INTERNATIONAL'
            : 'LOCAL_COMMUNITY';
        _openPublicProfileSheet(
          context,
          pubkey,
          scope: post.isInternational
              ? TownsquareScope.international
              : TownsquareScope.community,
          zapScope: scopeWire,
          zapOriginScope: scopeWire,
        );
      },
      onClaimDeal: (TownsquarePostItem dealPost) =>
          _handleMerchantDealCta(context, dealPost, snapshot),
      onZapPost: (String postId) =>
          _handleTownsquarePostZap(context, postId).ignore(),
      onTapHashtag: (String tag) {
        setState(() {
          _townsquareSearchOpen = true;
          _townsquareQuery = tag;
          _townsquareSearchController.text = tag;
        });
      },
    ).ignore();
  }

  void _handleTownsquareRepost(BuildContext context, TownsquarePostItem post) {
    final TownsquareScope postScope = post.isInternational
        ? TownsquareScope.international
        : TownsquareScope.community;
    final TownsquareActionResult res = widget.facade.repostTownsquarePost(
      postId: post.id,
      scope: postScope,
    );
    if (res.success) {
      setState(() {});
      _triggerPostPublishSync();
    }
    _showTownsquareNoticeSnackBar(context, res.message);
  }

  void _handleTownsquareLike(BuildContext context, TownsquarePostItem post) {
    final TownsquareScope postScope = post.isInternational
        ? TownsquareScope.international
        : TownsquareScope.community;
    final TownsquareActionResult res = widget.facade.toggleLikeTownsquarePost(
      postId: post.id,
      scope: postScope,
    );
    if (res.success) {
      setState(() {
        if (post.isInternational && _internationalTrendingPosts != null) {
          _internationalTrendingPosts = _internationalTrendingPosts!
              .map((TownsquarePostItem item) {
                if (item.id != post.id) return item;
                final bool nextLiked = res.active ?? !item.isLikedByMe;
                final int optimisticCount = nextLiked
                    ? item.likesCount + 1
                    : (item.likesCount > 0 ? item.likesCount - 1 : 0);
                final int nextCount = res.count ?? optimisticCount;
                return item.copyWith(
                  isLikedByMe: nextLiked,
                  likesCount: nextCount,
                );
              })
              .toList(growable: false);
        }
      });
      _triggerPostPublishSync();
    } else {
      _showTownsquareNoticeSnackBar(context, res.message);
    }
  }

  void _handleShareTownsquarePost(
    BuildContext context,
    TownsquarePostItem post,
  ) {
    final String shareLink = ExternalMediaLinkSanitizer.buildShareLinkForPost(
      postId: post.id,
      isInternational: post.isInternational,
      authorPubkey: post.authorPubkey,
    );
    Clipboard.setData(ClipboardData(text: shareLink)).ignore();
    _showTownsquareNoticeSnackBar(
      context,
      post.isInternational ? 'Link copied' : 'Community post link copied',
      key: const Key('share_post_copied_snackbar'),
    );
  }

  Future<void> _confirmAndDeleteTownsquarePost(
    BuildContext context,
    TownsquarePostItem post,
  ) async {
    final bool isIntl = post.isInternational;
    final bool? confirmed = await showDialog<bool>(
      context: context,
      builder: (BuildContext dialogCtx) {
        return AlertDialog(
          key: const Key('delete_post_confirm_dialog'),
          backgroundColor: KijijiTokens.surfaceCardWhite,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(20),
          ),
          title: const Text(
            'Delete Post?',
            style: TextStyle(
              fontSize: 16,
              fontWeight: FontWeight.w800,
              color: KijijiTokens.inkPrimary,
            ),
          ),
          content: Text(
            isIntl
                ? 'This sends a deletion request to public relays. Third-party public relays cannot guarantee permanent erasure.'
                : 'This removes your post from your community Townsquare.',
            style: const TextStyle(
              fontSize: 13.5,
              height: 1.4,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(dialogCtx).pop(false),
              child: const Text('Cancel'),
            ),
            FilledButton(
              key: const Key('delete_post_confirm_btn'),
              style: FilledButton.styleFrom(
                backgroundColor: KijijiTokens.statusDanger,
                foregroundColor: const Color(0xFFFFFFFF),
              ),
              onPressed: () => Navigator.of(dialogCtx).pop(true),
              child: const Text('Delete'),
            ),
          ],
        );
      },
    );
    if (!mounted || confirmed != true) return;
    final TownsquareActionResult res = widget.facade.deleteTownsquarePost(
      postId: post.id,
      scope: isIntl ? TownsquareScope.international : TownsquareScope.community,
    );
    if (res.success) {
      setState(() {});
      _triggerPostPublishSync();
    }
    _showTownsquareNoticeSnackBar(context, res.message);
  }

  Future<void> _handleTownsquareModeration(
    BuildContext context,
    TownsquarePostItem post,
    String action,
  ) async {
    String? reason;
    if (action == 'hide') {
      reason = await showDialog<String>(
        context: context,
        builder: (BuildContext _) => const _ModerationReasonDialog(),
      );
      if (!mounted || reason == null || reason.isEmpty) return;
    }

    final TownsquareActionResult res = widget.facade.moderateTownsquarePost(
      postId: post.id,
      action: action,
      reason: reason,
    );
    if (res.success) {
      setState(() {});
      _triggerPostPublishSync();
    }
    _showTownsquareNoticeSnackBar(context, res.message);
  }

  void _handleMutePostAuthor(BuildContext context, TownsquarePostItem post) {
    final String? pk = post.authorPubkey?.trim();
    if (pk == null || pk.isEmpty) return;
    widget.facade.toggleMutePubkey(pubkey: pk, muted: true);
    setState(() {});
    _showTownsquareNoticeSnackBar(
      context,
      'Muted ${post.authorName}',
      key: const Key('mute_user_undo_snackbar'),
      action: SnackBarAction(
        label: 'Undo',
        onPressed: () {
          widget.facade.toggleMutePubkey(pubkey: pk, muted: false);
          if (mounted) setState(() {});
        },
      ),
    );
  }

  void _openChatsNewActionSheet(BuildContext context) {
    final bool isTourist = widget.facade.isActiveMemberTourist;
    showRoundedCommunitySheet<void>(
      context: context,
      builder: (BuildContext sheetCtx) {
        return RoundedSheetFrame(
          key: const Key('chats_new_action_sheet'),
          title: 'Start a Chat',
          maxHeightFraction: 0.48,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              ListTile(
                key: const Key('chats_action_new_dm'),
                contentPadding: const EdgeInsets.symmetric(horizontal: 6),
                leading: Container(
                  width: 40,
                  height: 40,
                  decoration: const BoxDecoration(
                    color: KijijiTokens.surfacePaper,
                    shape: BoxShape.circle,
                  ),
                  child: const KijijiStiftIcon(
                    StiftIconId.chatBubble,
                    size: 19,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                ),
                title: const Text(
                  'New 1-on-1 Chat',
                  style: TextStyle(
                    fontSize: 14.5,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                subtitle: const Text(
                  'Direct message with a neighbor',
                  style: TextStyle(
                    fontSize: 12,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
                onTap: () {
                  Navigator.of(sheetCtx).pop();
                  _openPrivateDmsSheet(context, initialPeerPubkey: null);
                },
              ),
              if (!isTourist) ...<Widget>[
                const Divider(height: 1, color: KijijiTokens.surfacePaper),
                ListTile(
                  key: const Key('chats_action_new_group'),
                  contentPadding: const EdgeInsets.symmetric(horizontal: 6),
                  leading: Container(
                    width: 40,
                    height: 40,
                    decoration: const BoxDecoration(
                      color: KijijiTokens.surfaceSunGold,
                      shape: BoxShape.circle,
                    ),
                    child: const KijijiStiftIcon(
                      StiftIconId.people,
                      size: 19,
                      color: KijijiTokens.surfaceEspresso,
                    ),
                  ),
                  title: const Text(
                    'New Group Chat',
                    style: TextStyle(
                      fontSize: 14.5,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.inkPrimary,
                    ),
                  ),
                  subtitle: const Text(
                    'Private encrypted group (3–25) or local community group',
                    style: TextStyle(
                      fontSize: 12,
                      color: KijijiTokens.inkSecondary,
                    ),
                  ),
                  onTap: () {
                    Navigator.of(sheetCtx).pop();
                    _openCreateGroupChatSheet(context).ignore();
                  },
                ),
              ],
            ],
          ),
        );
      },
    ).ignore();
  }

  Future<void> _openCreateGroupChatSheet(BuildContext context) async {
    final ChatGroupModel? created = await showCreateGroupChatSheet(
      context: context,
      facade: widget.facade,
    );
    if (!mounted || created == null) return;
    setState(() {});
    _triggerPostPublishSync();
    _openGroupChatSheet(context, created);
  }

  void _openGroupChatSheet(BuildContext context, ChatGroupModel group) {
    showGroupChatSheet(
      context: context,
      facade: widget.facade,
      initialGroup: group,
      onOpenProfile: (String pubkey) => _openPublicProfileSheet(
        context,
        pubkey,
        zapScope: 'LOCAL_COMMUNITY',
        zapOriginScope: 'LOCAL_COMMUNITY',
      ),
      onThreadRead: () {
        if (!mounted) return;
        setState(() {});
      },
      onStateChanged: () {
        if (!mounted) return;
        setState(() {});
        _triggerPostPublishSync();
      },
    ).ignore();
  }

  void _handleJoinCommunityGroup(BuildContext context, ChatGroupModel group) {
    final ChatGroupOperationResult res = widget.facade.joinOrLeaveChatGroup(
      groupId: group.id,
      join: true,
    );
    if (res.success) {
      setState(() {});
      _triggerPostPublishSync();
      _openGroupChatSheet(context, res.group ?? group);
    } else {
      _showTownsquareNoticeSnackBar(context, res.message);
    }
  }

  void _openTownsquareComposeSheet(
    BuildContext context,
    HomeSnapshot snapshot,
  ) {
    final TownsquareScope targetScope = _townsquareScope == TownsquareScope.dms
        ? TownsquareScope.community
        : _townsquareScope;
    final UserProfileModel ownPersonal =
        widget.facade.loadOwnProfile(isShop: false);
    final UserProfileModel ownShop = widget.facade.loadOwnProfile(isShop: true);
    showTownsquareComposeSheet(
      context: context,
      scope: targetScope,
      communityShortName: snapshot.communityShortName,
      canPublishMerchantDeals: widget.facade.canPublishMerchantDeals,
      canPublishAnnouncements: widget.facade.canPublishAnnouncements,
      isSteward: widget.facade.isActiveMemberSteward,
      isWebSurface: widget.facade.isWebSurface,
      isLiveNetworkEnabled: widget.facade.isLiveNetworkEnabled,
      onUploadInternationalPhotos: widget.facade.uploadInternationalPostPhotos,
      personalLabel: ownPersonal.displayName,
      shopLabel: ownShop.displayName.trim().isNotEmpty
          ? ownShop.displayName
          : snapshot.shopName,
      marketListings: widget.facade.loadMarketListings(),
      nowUnix: snapshot.nowUnix,
      textPolishService: widget.textPolishService,
      onPublishRich: ({
        required String content,
        required TownsquarePostKind postKind,
        required ProfileSlot authorSlot,
        int? discountPercent,
        List<Uint8List>? photoBytesList,
        List<String>? imageRefs,
        String? linkedListingId,
        int? discountExpiresAtUnix,
        String? eventTitle,
        int? eventStartUnix,
        String? eventLocationLabel,
        bool pinAnnouncement = false,
      }) async {
        final TownsquarePublishResult res =
            await widget.facade.publishTownsquarePostWithPhotos(
          scope: targetScope,
          originScope: targetScope,
          content: content,
          postKind: postKind,
          authorSlot: authorSlot,
          discountPercent: discountPercent,
          photoBytesList: photoBytesList,
          imageRefs: imageRefs,
          linkedListingId: linkedListingId,
          discountExpiresAtUnix: discountExpiresAtUnix,
          eventTitle: eventTitle,
          eventStartUnix: eventStartUnix,
          eventLocationLabel: eventLocationLabel,
          pinAnnouncement: pinAnnouncement,
        );
        if (res.success && mounted) {
          setState(() {
            _townsquareScope = targetScope;
            _townsquareFilter = TownsquareFilter.all;
          });
          _syncSensitiveTabSecurityLock();
          _triggerPostPublishSync();
        }
        return res;
      },
    ).ignore();
  }

  void _payMarketProduct(
    BuildContext context,
    MarketProductItem item,
    HomeSnapshot snapshot,
  ) {
    if (item.status != MarketListingStatus.available) {
      return;
    }
    final UserProfileModel? merchantProfile = item.merchantPubkey != null
        ? widget.facade.loadPublicProfile(item.merchantPubkey!)
        : null;
    final String target = merchantProfile?.lud16 ?? item.merchantName;
    final int liveSats = item.resolveDisplaySats(snapshot);
    // CRITICAL (#8): Stay cleanly on Market tab — inline green Paid! view!
    _openAmountSheet(
      context,
      snapshot: snapshot,
      mode: BitcoinAmountSheetMode.marketPay,
      recipientTarget: target,
      recipientDisplayName: item.merchantName,
      recipientPubkey: item.merchantPubkey,
      itemTitle: item.name,
      initialAmountSats: liveSats,
      payoutTargetChangedRecently:
          merchantProfile?.payoutTargetChangedRecently ?? false,
      relayPayoutTargetUpdatedAtUnix:
          merchantProfile?.payoutTargetUpdatedAtUnix,
    );
  }

  void _openMarketProductDetailSheet(
    BuildContext context,
    MarketProductItem item,
    HomeSnapshot snapshot,
  ) {
    showMarketProductDetailSheet(
      context: context,
      item: item,
      snapshot: snapshot,
      facade: widget.facade,
      allowedBlossomOriginUrl: widget.facade.activeBlossomOriginUrl,
      onPayProduct: (MarketProductItem selected) =>
          _payMarketProduct(context, selected, widget.facade.loadHomeSnapshot()),
      onMessageSeller: (MarketProductItem selected) {
        _openPrivateDmsSheet(
          context,
          initialPeerPubkey: selected.merchantPubkey,
          initialProductContext: selected,
        );
      },
      onOpenSellerProfile: (String pubkey) => _openPublicProfileSheet(
        context,
        pubkey,
        zapScope: 'LOCAL_COMMUNITY',
        zapOriginScope: 'LOCAL_COMMUNITY',
      ),
      onUpdateStatus: (
        MarketProductItem selected,
        MarketListingStatus status,
      ) {
        final String targetId = selected.listingId ?? selected.id;
        final MarketListingPublishResult res =
            widget.facade.updateMarketListingStatus(targetId, status);
        if (res.success && mounted) {
          setState(() {});
          _triggerPostPublishSync();
        }
        return res;
      },
      onEditListing: (MarketProductItem selected) {
        _openMarketAddProductSheet(
          context,
          widget.facade.loadHomeSnapshot(),
          initialListing: selected,
        );
      },
      onRenewListing: (MarketProductItem selected) {
        final String targetId = selected.listingId ?? selected.id;
        final MarketListingPublishResult res =
            widget.facade.renewMarketListing(targetId);
        if (res.success && mounted) {
          setState(() {});
          _triggerPostPublishSync();
        }
        return res;
      },
      onDeleteListing: (MarketProductItem selected) {
        final String targetId = selected.listingId ?? selected.id;
        final MarketListingPublishResult res =
            widget.facade.deleteMarketListing(targetId);
        if (res.success && mounted) {
          setState(() {});
          _triggerPostPublishSync();
        }
        return res;
      },
    ).ignore();
  }

  void _openMarketAddProductSheet(
    BuildContext context,
    HomeSnapshot snapshot, {
    MarketProductItem? initialListing,
  }) {
    showMarketAddProductSheet(
      context: context,
      snapshot: snapshot,
      facade: widget.facade,
      initialListing: initialListing,
      textPolishService: widget.textPolishService,
      onPublishListing: ({
        required String title,
        required String description,
        required int priceSats,
        required String priceAmountStr,
        required String currency,
        String? category,
        String? discountLabel,
        Uint8List? photoBytes,
        List<Uint8List>? photoBytesList,
        List<String>? retainedImageRefs,
        List<String>? tags,
        MarketStockMode stockMode = MarketStockMode.singleItem,
        MarketFulfillmentMode fulfillmentMode = MarketFulfillmentMode.pickup,
        MarketPaymentPreference paymentPreference =
            MarketPaymentPreference.payAtPickup,
        String? pickupArea,
        ProfileSlot? authorSlot,
        String? listingId,
      }) async {
        final MarketListingPublishResult res =
            await widget.facade.publishMarketListingWithPhotos(
          title: title,
          description: description,
          priceSats: priceSats,
          priceAmountStr: priceAmountStr,
          currency: currency,
          category: category,
          discountLabel: discountLabel,
          photoBytes: photoBytes,
          photoBytesList: photoBytesList,
          retainedImageRefs: retainedImageRefs,
          tags: tags,
          stockMode: stockMode,
          fulfillmentMode: fulfillmentMode,
          paymentPreference: paymentPreference,
          pickupArea: pickupArea,
          authorSlot: authorSlot,
          listingId: listingId,
        );
        if (res.success && mounted) {
          setState(() {
            _marketSection = MarketSection.products;
            _marketQuery = '';
            _marketSearchController.clear();
          });
          _triggerPostPublishSync();
        }
        return res;
      },
    ).ignore();
  }

  ({ClassroomCourseModel course, ClassroomLessonModel lesson})?
      _findCourseAndLessonById(String lessonId) {
    final List<ClassroomCourseModel> courses =
        widget.facade.loadClassroomCourses();
    for (final ClassroomCourseModel course in courses) {
      for (final ClassroomLessonModel lesson in course.lessons) {
        if (lesson.id == lessonId) {
          return (course: course, lesson: lesson);
        }
      }
    }
    return null;
  }

  ({ClassroomCourseModel course, ClassroomLessonModel lesson})?
      _findFirstActiveCourseLesson() {
    final List<ClassroomCourseModel> courses =
        widget.facade.loadClassroomCourses();
    for (final ClassroomCourseModel course in courses) {
      final ClassroomLessonModel? active = course.nextActiveLesson;
      if (active != null) {
        return (course: course, lesson: active);
      }
    }
    for (final ClassroomCourseModel course in courses) {
      if (course.lessons.isNotEmpty) {
        return (course: course, lesson: course.lessons.first);
      }
    }
    return null;
  }

  ClassroomCourseModel? _findLatestCourseById(String courseId) {
    for (final ClassroomCourseModel course
        in widget.facade.loadClassroomCourses()) {
      if (course.id == courseId) {
        return course;
      }
    }
    return null;
  }

  ClassroomCertificateModel? _findCertificateForCourse(String courseId) {
    for (final ClassroomCertificateModel cert
        in widget.facade.loadClassroomCertificates()) {
      if (cert.courseId == courseId) {
        return cert;
      }
    }
    return null;
  }

  void _openClassroomCourseDetailSheet(
    BuildContext context,
    ClassroomCourseModel course,
  ) {
    showClassroomCourseDetailSheet(
      context: context,
      initialCourse: course,
      loadLatestCourse: _findLatestCourseById,
      facade: widget.facade,
      allowedBlossomOriginUrl: widget.facade.activeBlossomOriginUrl,
      onToggleSaveOffline: (String courseId, bool savedOffline) {
        final bool ok = widget.facade.toggleCourseOfflineSaved(
          courseId: courseId,
          savedOffline: savedOffline,
        );
        if (ok) {
          setState(() {});
        }
        return ok;
      },
      onOpenLesson: (
        ClassroomCourseModel latestCourse,
        ClassroomLessonModel lesson,
      ) =>
          _openRichClassroomLessonSheet(
        context,
        course: latestCourse,
        lesson: lesson,
      ),
      onViewCertificate: () async {
        final ClassroomCertificateModel? cert =
            _findCertificateForCourse(course.id);
        if (cert != null) {
          await _openClassroomCelebrationSheet(context, cert);
        }
      },
    ).ignore();
  }

  Future<void> _openRichClassroomLessonSheet(
    BuildContext context, {
    required ClassroomCourseModel course,
    required ClassroomLessonModel lesson,
  }) async {
    ClassroomCourseModel currentCourse = course;
    ClassroomLessonModel? nextLesson = lesson;
    ClassroomCertificateModel? pendingCert;
    while (context.mounted) {
      final ClassroomLessonModel? activeLesson = nextLesson;
      if (activeLesson == null) break;
      nextLesson = null;
      await showClassroomLessonSheet(
        context: context,
        course: currentCourse,
        loadLatestCourse: _findLatestCourseById,
        richLesson: activeLesson,
        facade: widget.facade,
        allowedBlossomOriginUrl: widget.facade.activeBlossomOriginUrl,
        onCompleteLesson: (
          String courseId,
          String lessonId,
          Map<String, String> quizAnswers,
        ) {
          final ClassroomLessonCompletionResult result =
              widget.facade.completeClassroomLesson(
            courseId: courseId,
            lessonId: lessonId,
            quizAnswers: quizAnswers,
          );
          if (result.completed) {
            setState(() {});
            _triggerPostPublishSync();
          }
          return result;
        },
        onSubmitHomework: (
          String courseId,
          String lessonId,
          String messagePlainText,
          String? attachmentSha256,
        ) {
          final ClassroomHomeworkResult result =
              widget.facade.submitClassroomHomework(
            courseId: courseId,
            lessonId: lessonId,
            messagePlainText: messagePlainText,
            attachmentSha256: attachmentSha256,
          );
          if (result.success) {
            setState(() {});
            _triggerPostPublishSync();
          }
          return result;
        },
        onOpenNextLesson: (ClassroomLessonModel targetLesson) {
          currentCourse =
              _findLatestCourseById(currentCourse.id) ?? currentCourse;
          nextLesson = targetLesson;
        },
        onOpenCertificate: (ClassroomCertificateModel cert) {
          pendingCert = cert;
        },
      );
    }
    if (pendingCert != null && context.mounted) {
      await _openClassroomCelebrationSheet(context, pendingCert!);
    }
  }

  Future<void> _openClassroomCelebrationSheet(
    BuildContext context,
    ClassroomCertificateModel certificate,
  ) {
    return showClassroomCompletionCelebrationSheet(
      context: context,
      certificate: certificate,
      onToggleShowOnProfile: (String certificateId, bool showOnProfile) {
        final bool ok = widget.facade.toggleCertificateOnProfile(
          certificateId: certificateId,
          showOnProfile: showOnProfile,
        );
        if (ok) {
          setState(() {});
          _triggerPostPublishSync();
        }
        return ok;
      },
      onShareToTownsquare: (ClassroomCertificateModel cert) =>
          _shareCertificateToTownsquare(context, cert),
    );
  }

  void _openClassroomCertificatesSheet(BuildContext context) {
    showClassroomCertificatesGallerySheet(
      context: context,
      loadCertificates: widget.facade.loadClassroomCertificates,
      onToggleShowOnProfile: (String certificateId, bool showOnProfile) {
        final bool ok = widget.facade.toggleCertificateOnProfile(
          certificateId: certificateId,
          showOnProfile: showOnProfile,
        );
        if (ok) {
          setState(() {});
          _triggerPostPublishSync();
        }
        return ok;
      },
      onShareToTownsquare: (ClassroomCertificateModel cert) =>
          _shareCertificateToTownsquare(context, cert),
    ).ignore();
  }

  void _shareCertificateToTownsquare(
    BuildContext context,
    ClassroomCertificateModel cert,
  ) {
    final TownsquarePublishResult res = widget.facade.publishTownsquarePost(
      scope: TownsquareScope.community,
      originScope: TownsquareScope.community,
      content:
          'Completed "${cert.courseTitle}" in ${cert.communityName} Classroom!',
    );
    if (res.success) {
      setState(() {});
      _triggerPostPublishSync();
    }
    final ScaffoldMessengerState? messenger =
        ScaffoldMessenger.maybeOf(context);
    if (messenger != null) {
      messenger
        ..hideCurrentSnackBar()
        ..showSnackBar(
          SnackBar(
            key: const Key('certificate_shared_snackbar'),
            content: Text(
              res.success
                  ? 'Shared your certificate in Townsquare!'
                  : res.message,
            ),
            behavior: SnackBarBehavior.floating,
          ),
        );
    }
  }

  Widget _buildWebOnboardingGate() {
    final List<DirectoryCard7Fields> cards =
        widget.facade.loadPublicDirectory();
    return AnnotatedRegion<SystemUiOverlayStyle>(
      value: KijijiTokens.darkHeaderOverlayStyle,
      child: Scaffold(
        key: const Key('web_oq_exp_04_gate'),
      backgroundColor: KijijiTokens.surfaceEspresso,
      body: Column(
        children: <Widget>[
          SafeArea(
            bottom: false,
            child: Padding(
              padding: const EdgeInsets.fromLTRB(16, 12, 12, 16),
              child: Row(
                children: <Widget>[
                  const KijijiStiftIcon(
                    StiftIconId.shield,
                    size: 20,
                    color: KijijiTokens.accentBitcoin,
                  ),
                  const SizedBox(width: 8),
                  const Expanded(
                    child: Text(
                      'Sovereign Web Companion',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 16,
                        fontWeight: FontWeight.w800,
                        color: Color(0xFFFFFFFF),
                      ),
                    ),
                  ),
                  PopupMenuButton<AppLanguage>(
                    key: const Key('language_switcher'),
                    tooltip: 'Language',
                    onSelected: _persistLanguage,
                    itemBuilder: (BuildContext context) => AppLanguage.values
                        .map(
                          (AppLanguage lang) => PopupMenuItem<AppLanguage>(
                            value: lang,
                            child: Text(lang.code.toUpperCase()),
                          ),
                        )
                        .toList(),
                    child: Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 10,
                        vertical: 6,
                      ),
                      decoration: BoxDecoration(
                        color: KijijiTokens.surfaceEspressoElevated,
                        borderRadius: BorderRadius.circular(999),
                      ),
                      child: Text(
                        _language.code.toUpperCase(),
                        style: const TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.accentBitcoin,
                        ),
                      ),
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
                child: ListView(
                  padding: const EdgeInsets.all(16),
                  children: <Widget>[
                    const Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      children: <Widget>[
                        Chip(
                          backgroundColor: KijijiTokens.surfaceCardWhite,
                          side: BorderSide.none,
                          avatar: KijijiStiftIcon(
                            StiftIconId.locationOff,
                            size: 16,
                          ),
                          label: Text('Location Never Tracked'),
                        ),
                        Chip(
                          backgroundColor: KijijiTokens.surfaceCardWhite,
                          side: BorderSide.none,
                          avatar: KijijiStiftIcon(
                            StiftIconId.shield,
                            size: 16,
                          ),
                          label: Text('Zero Browser Wallet Seeds'),
                        ),
                      ],
                    ),
                    const SizedBox(height: 12),
                    BorderlessCard(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          const Text(
                            'Install Sovereign Mobile App (Recommended)',
                            style: TextStyle(
                              fontSize: 16,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                          const SizedBox(height: 8),
                          const Text(
                            'Your Bitcoin & ID stay inside your phone hardware chip — never in browser IndexedDB.',
                            style: TextStyle(
                              fontSize: 13.5,
                              color: KijijiTokens.inkSecondary,
                            ),
                          ),
                          const SizedBox(height: 14),
                          Wrap(
                            spacing: 12,
                            runSpacing: 8,
                            children: <Widget>[
                              FilledButton(
                                key: const Key('web_pair_nip46_btn'),
                                onPressed: () {
                                  setState(() {
                                    widget.facade.pairWebViaNip46(
                                      encryptionScheme: 'nip44_v2',
                                    );
                                  });
                                },
                                child: const Text('Pair Mobile App (QR Code)'),
                              ),
                              OutlinedButton(
                                key: const Key('web_connect_nip07_btn'),
                                onPressed: () {
                                  setState(() {
                                    widget.facade.connectWebNip07(
                                      extensionPresent: false,
                                    );
                                  });
                                },
                                child: const Text(
                                  'Connect Browser Signer Extension',
                                ),
                              ),
                            ],
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 12),
                    ...cards.map(
                      (DirectoryCard7Fields c) => Padding(
                        padding: const EdgeInsets.only(bottom: 10),
                        child: BorderlessCard(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              Text(
                                c.name,
                                style: const TextStyle(
                                  fontSize: 15,
                                  fontWeight: FontWeight.w800,
                                  color: KijijiTokens.inkPrimary,
                                ),
                              ),
                              const SizedBox(height: 4),
                              Text(
                                '${c.welcomeSummary} · ~${c.approxMemberCount} members · ${c.verifiedMerchantCount} verified merchants · ${c.localCurrency}',
                                style: const TextStyle(
                                  fontSize: 12.5,
                                  color: KijijiTokens.inkSecondary,
                                ),
                              ),
                            ],
                          ),
                        ),
                      ),
                    ),
                  ],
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

class _ModerationReasonDialog extends StatefulWidget {
  const _ModerationReasonDialog();

  @override
  State<_ModerationReasonDialog> createState() =>
      _ModerationReasonDialogState();
}

class _ModerationReasonDialogState extends State<_ModerationReasonDialog> {
  final TextEditingController _controller = TextEditingController();

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      key: const Key('hide_post_reason_dialog'),
      backgroundColor: KijijiTokens.surfaceCardWhite,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(20),
      ),
      title: const Text(
        'Hide / Remove Post',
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
            'Enter a short moderation reason (recorded for community stewards).',
            style: TextStyle(
              fontSize: 13,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            key: const Key('hide_post_reason_input'),
            controller: _controller,
            decoration: InputDecoration(
              hintText: 'e.g. Spam or off-topic promotion',
              filled: true,
              fillColor: KijijiTokens.surfacePaper,
              isDense: true,
              border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(12),
                borderSide: BorderSide.none,
              ),
            ),
          ),
        ],
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('hide_post_confirm_btn'),
          style: FilledButton.styleFrom(
            backgroundColor: KijijiTokens.statusDanger,
            foregroundColor: const Color(0xFFFFFFFF),
          ),
          onPressed: () => Navigator.of(context).pop(_controller.text.trim()),
          child: const Text('Hide Post'),
        ),
      ],
    );
  }
}
