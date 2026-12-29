/// Unified Calm Public Profile Viewer (`docs/design/FINETUNE_ROUND_3_PUBLIC_PROFILE_SPEC.md`).
///
/// Features:
/// - Slide-to-full-screen `DraggableScrollableSheet` (`0.82` rounded slide -> `1.0` full-screen)
///   with smooth `28px -> 0px` corner interpolation, safe-area cover bleed, and `_profileHistory` back stack.
/// - Hit-test-safe Cover-to-White inline 4-control action strip: `Follow/Following`,
///   circular `Message`, prominent `#F7931A` `Pay`/`Zap`, and `⋯` overflow (`Copy Profile ID (npub)`, `Report Profile`).
/// - Decluttered 4-row identity/meta hierarchy (Display Name + inline role badge, coarse zero-GPS
///   neighborhood + tap-to-copy Lightning address, concise bio, slim 4-way reciprocal Shop<->Owner card).
/// - Context tabs (`Posts`, `Listings`, `Shop & Deals`) immediately visible above the fold.
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, `dart:js_interop`,
/// `lib/core/security/`, or `rust_ffi_runtime_facade.dart`.

import 'dart:async' show Timer;

import 'package:flutter/services.dart' show Clipboard, ClipboardData;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/blossom_image.dart';
import '../widgets/photo_lightbox.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';
import 'bitcoin_amount_sheet.dart';
import 'local_merchant_map_sheet.dart';
import 'zap_sheet.dart';

enum _ProfileOverflowAction {
  copyProfileId,
  muteToggle,
  reportProfile,
}

Future<void> showPublicProfileSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required String initialPubkey,
  required ValueChanged<UserProfileModel> onMessageProfile,
  ValueChanged<UserProfileModel>? onPayProfile,
  required ValueChanged<UserProfileModel> onReportProfile,
  required VoidCallback onFollowChanged,
  ValueChanged<TownsquarePostItem>? onOpenPost,
  ValueChanged<MarketProductItem>? onOpenListing,
  TownsquareScope scope = TownsquareScope.community,
  String zapScope = 'LOCAL_COMMUNITY',
  String? zapOriginScope,
  int? initialTabIndex,
}) {
  return showExpandableCommunitySheet<void>(
    context: context,
    builder: (BuildContext sheetContext) {
      return PublicProfileSheet(
        facade: facade,
        initialPubkey: initialPubkey,
        onMessageProfile: onMessageProfile,
        onPayProfile: onPayProfile,
        onReportProfile: onReportProfile,
        onFollowChanged: onFollowChanged,
        onOpenPost: onOpenPost,
        onOpenListing: onOpenListing,
        scope: scope,
        zapScope: zapScope,
        zapOriginScope: zapOriginScope,
        initialTabIndex: initialTabIndex,
      );
    },
  );
}

class PublicProfileSheet extends StatefulWidget {
  const PublicProfileSheet({
    super.key,
    required this.facade,
    required this.initialPubkey,
    required this.onMessageProfile,
    this.onPayProfile,
    required this.onReportProfile,
    required this.onFollowChanged,
    this.onOpenPost,
    this.onOpenListing,
    this.scope = TownsquareScope.community,
    this.zapScope = 'LOCAL_COMMUNITY',
    this.zapOriginScope,
    this.initialTabIndex,
  });

  final AppRuntimeFacade facade;
  final String initialPubkey;
  final ValueChanged<UserProfileModel> onMessageProfile;
  final ValueChanged<UserProfileModel>? onPayProfile;
  final ValueChanged<UserProfileModel> onReportProfile;
  final VoidCallback onFollowChanged;
  final ValueChanged<TownsquarePostItem>? onOpenPost;
  final ValueChanged<MarketProductItem>? onOpenListing;
  final TownsquareScope scope;
  final String zapScope;
  final String? zapOriginScope;
  final int? initialTabIndex;

  @override
  State<PublicProfileSheet> createState() => _PublicProfileSheetState();
}

class _PublicProfileSheetState extends State<PublicProfileSheet> {
  static const double _initialExtent = 0.82;
  static const double _minExtent = 0.50;
  static const double _maxExtent = 1.0;
  static const double _fullScreenThreshold = 0.94;
  static const int _maxHistoryDepth = 16;
  static const int _followBurstLimit = 8;
  static const Duration _followBurstWindow = Duration(seconds: 2);
  static final RegExp _canonicalPubkey64Hex = RegExp(r'^[0-9a-f]{64}$');

  static bool _matchesCanonicalPubkey(String? candidate, String targetPubkey) {
    if (candidate == null) return false;
    final String left = candidate.trim().toLowerCase();
    final String right = targetPubkey.trim().toLowerCase();
    if (!_canonicalPubkey64Hex.hasMatch(left) ||
        !_canonicalPubkey64Hex.hasMatch(right)) {
      return false;
    }
    return left == right;
  }

  bool get _isInternationalViewScope =>
      widget.scope == TownsquareScope.international ||
      widget.zapScope == 'PUBLIC_INTERNATIONAL';

  String get _effectiveZapScope =>
      widget.scope == TownsquareScope.international
          ? 'PUBLIC_INTERNATIONAL'
          : widget.zapScope;

  final DraggableScrollableController _sheetController =
      DraggableScrollableController();
  final List<String> _profileHistory = <String>[];
  final List<DateTime> _recentFollowTaps = <DateTime>[];

  late String _currentPubkey = widget.initialPubkey;
  int _activeTab = 0; // 0 = Posts, 1 = Listings, 2 = Shop & Deals
  final ValueNotifier<double> _sheetExtentNotifier =
      ValueNotifier<double>(_initialExtent);
  bool _copiedLud16 = false;
  Timer? _copiedLud16Timer;
  bool _rateLimitedNotice = false;
  String? _errorMessage;
  String? _errorTraceId;

  @override
  void initState() {
    super.initState();
    _sheetController.addListener(_onSheetControllerChanged);
    final UserProfileModel initial = _resolveProfile();
    if (_isInternationalViewScope) {
      _activeTab = 0;
    } else if (widget.initialTabIndex != null) {
      final int requested = widget.initialTabIndex!.clamp(0, 2);
      _activeTab = (!initial.isShopProfile && requested == 2) ? 0 : requested;
    } else if (initial.isShopProfile) {
      _activeTab = 2;
    }
  }

  @override
  void didUpdateWidget(covariant PublicProfileSheet oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.initialPubkey != widget.initialPubkey ||
        oldWidget.scope != widget.scope ||
        oldWidget.zapScope != widget.zapScope) {
      _cancelCopiedTimer();
      _profileHistory.clear();
      _currentPubkey = widget.initialPubkey;
      final UserProfileModel next = _resolveProfile();
      _activeTab =
          _isInternationalViewScope ? 0 : (next.isShopProfile ? 2 : 0);
      _copiedLud16 = false;
      _rateLimitedNotice = false;
      _errorMessage = null;
      _errorTraceId = null;
    }
  }

  @override
  void dispose() {
    _cancelCopiedTimer();
    _sheetController.removeListener(_onSheetControllerChanged);
    _sheetController.dispose();
    _sheetExtentNotifier.dispose();
    super.dispose();
  }

  void _cancelCopiedTimer() {
    _copiedLud16Timer?.cancel();
    _copiedLud16Timer = null;
  }

  void _onSheetControllerChanged() {
    if (!mounted || !_sheetController.isAttached) return;
    _updateSheetExtent(_sheetController.size);
  }

  void _updateSheetExtent(double nextExtent) {
    final double clamped = nextExtent.clamp(_minExtent, _maxExtent);
    if ((clamped - _sheetExtentNotifier.value).abs() > 0.001) {
      _sheetExtentNotifier.value = clamped;
    }
  }

  void _animateOrJumpExtent(BuildContext context, double target) {
    if (!_sheetController.isAttached) return;
    final double clamped = target.clamp(_minExtent, _maxExtent);
    final bool disableAnimations = MediaQuery.disableAnimationsOf(context);
    if (disableAnimations) {
      _sheetController.jumpTo(clamped);
      _updateSheetExtent(clamped);
    } else {
      _sheetController
          .animateTo(
            clamped,
            duration: const Duration(milliseconds: 240),
            curve: Curves.easeOutCubic,
          )
          .ignore();
    }
  }

  void _toggleFullScreen(BuildContext context) {
    final bool isFullScreen =
        _sheetExtentNotifier.value >= _fullScreenThreshold;
    _animateOrJumpExtent(context, isFullScreen ? _initialExtent : _maxExtent);
  }

  void _handleDragHandleUpdate(
    BuildContext context,
    DragUpdateDetails details,
  ) {
    if (!_sheetController.isAttached) return;
    final double screenHeight = MediaQuery.sizeOf(context).height;
    if (screenHeight <= 0) return;
    final double deltaFraction = -details.delta.dy / screenHeight;
    final double next = (_sheetController.size + deltaFraction)
        .clamp(_minExtent, _maxExtent);
    _sheetController.jumpTo(next);
    _updateSheetExtent(next);
  }

  void _handleDragHandleEnd(BuildContext context, DragEndDetails details) {
    final double currentExtent = _sheetExtentNotifier.value;
    final double velocity = details.primaryVelocity ?? 0.0;
    if (velocity < -250.0) {
      _animateOrJumpExtent(context, _maxExtent);
      return;
    }
    if (velocity > 250.0) {
      if (currentExtent < 0.72) {
        final NavigatorState nav = Navigator.of(context);
        if (nav.canPop()) {
          nav.pop();
        } else {
          _animateOrJumpExtent(context, _initialExtent);
        }
      } else {
        _animateOrJumpExtent(context, _initialExtent);
      }
      return;
    }
    if (currentExtent >= 0.91) {
      _animateOrJumpExtent(context, _maxExtent);
    } else if (currentExtent <= 0.56) {
      final NavigatorState nav = Navigator.of(context);
      if (nav.canPop()) {
        nav.pop();
      } else {
        _animateOrJumpExtent(context, _initialExtent);
      }
    } else {
      _animateOrJumpExtent(context, _initialExtent);
    }
  }

  TownsquareScope get _effectiveViewScope =>
      _isInternationalViewScope ? TownsquareScope.international : widget.scope;

  UserProfileModel _resolveProfile() {
    final UserProfileModel? found = widget.facade.loadPublicProfile(
      _currentPubkey,
      scope: _effectiveViewScope,
    );
    if (found != null) return found;
    final String shortKey = _currentPubkey.length >= 8
        ? '${_currentPubkey.substring(0, 8)}…'
        : _currentPubkey;
    return UserProfileModel(
      pubkey: _currentPubkey,
      isShopProfile: false,
      displayName: 'Member $shortKey',
      about: _isInternationalViewScope
          ? 'Public Nostr profile.'
          : 'Member of your local Bitcoin community.',
      isFollowing: _isInternationalViewScope
          ? widget.facade.isFollowingPublicPubkey(_currentPubkey)
          : widget.facade.isFollowingPubkey(_currentPubkey),
    );
  }

  void _jumpToProfile(String targetPubkey) {
    _cancelCopiedTimer();
    setState(() {
      if (_currentPubkey != targetPubkey) {
        _profileHistory.add(_currentPubkey);
        if (_profileHistory.length > _maxHistoryDepth) {
          _profileHistory.removeAt(0);
        }
      }
      _currentPubkey = targetPubkey;
      final UserProfileModel next = _resolveProfile();
      _activeTab =
          _isInternationalViewScope ? 0 : (next.isShopProfile ? 2 : 0);
      _copiedLud16 = false;
      _rateLimitedNotice = false;
      _errorMessage = null;
      _errorTraceId = null;
    });
  }

  void _popProfileHistory() {
    if (_profileHistory.isEmpty) return;
    _cancelCopiedTimer();
    setState(() {
      _currentPubkey = _profileHistory.removeLast();
      final UserProfileModel previous = _resolveProfile();
      _activeTab =
          _isInternationalViewScope ? 0 : (previous.isShopProfile ? 2 : 0);
      _copiedLud16 = false;
      _rateLimitedNotice = false;
      _errorMessage = null;
      _errorTraceId = null;
    });
  }

  void _handleBackPressed(BuildContext context) {
    if (_profileHistory.isNotEmpty) {
      _popProfileHistory();
      return;
    }
    final NavigatorState nav = Navigator.of(context);
    if (nav.canPop()) {
      nav.pop();
    }
  }

  void _handleFollowPressed(UserProfileModel profile) {
    final DateTime now = DateTime.now();
    _recentFollowTaps.removeWhere(
      (DateTime t) => now.difference(t) > _followBurstWindow,
    );
    if (_recentFollowTaps.length >= _followBurstLimit) {
      setState(() => _rateLimitedNotice = true);
      return;
    }
    _recentFollowTaps.add(now);
    try {
      setState(() {
        _rateLimitedNotice = false;
        _errorMessage = null;
        _errorTraceId = null;
        if (_isInternationalViewScope) {
          widget.facade.togglePublicFollowPubkey(profile.pubkey);
        } else {
          widget.facade.toggleFollowPubkey(profile.pubkey);
        }
      });
      widget.onFollowChanged();
    } on Object {
      setState(() {
        _errorMessage =
            'Unable to update follow status right now. Please try again.';
        _errorTraceId = null;
      });
    }
  }

  void _copyLightningAddress(String address) {
    Clipboard.setData(ClipboardData(text: address)).ignore();
    _cancelCopiedTimer();
    setState(() => _copiedLud16 = true);
    _copiedLud16Timer = Timer(const Duration(milliseconds: 2500), () {
      if (!mounted) return;
      setState(() => _copiedLud16 = false);
    });
  }

  void _handleOverflowAction(
    BuildContext context,
    UserProfileModel profile,
    _ProfileOverflowAction action,
  ) {
    switch (action) {
      case _ProfileOverflowAction.copyProfileId:
        final String canonicalNpub =
            ExternalMediaLinkSanitizer.encodeHex64ToNip19Npub(profile.pubkey) ??
                profile.pubkey;
        Clipboard.setData(ClipboardData(text: canonicalNpub)).ignore();
        final ScaffoldMessengerState? messenger =
            ScaffoldMessenger.maybeOf(context);
        if (messenger != null) {
          messenger.hideCurrentSnackBar();
          messenger.showSnackBar(
            const SnackBar(
              key: Key('public_profile_copied_snackbar'),
              content: Text('Profile ID copied'),
              behavior: SnackBarBehavior.floating,
              duration: Duration(seconds: 2),
            ),
          );
        }
        return;
      case _ProfileOverflowAction.muteToggle:
        final bool currentlyMuted = widget.facade
            .loadMutedPubkeys()
            .contains(profile.pubkey.trim().toLowerCase());
        final bool nextMuted = !currentlyMuted;
        widget.facade.toggleMutePubkey(
          pubkey: profile.pubkey,
          muted: nextMuted,
        );
        setState(() {});
        widget.onFollowChanged();
        final ScaffoldMessengerState? messenger =
            ScaffoldMessenger.maybeOf(context);
        if (messenger != null) {
          messenger.hideCurrentSnackBar();
          messenger.showSnackBar(
            SnackBar(
              key: const Key('public_profile_muted_snackbar'),
              content: Text(
                nextMuted
                    ? 'Muted ${profile.displayName}'
                    : 'Unmuted ${profile.displayName}',
              ),
              behavior: SnackBarBehavior.floating,
              duration: const Duration(seconds: 2),
            ),
          );
        }
        return;
      case _ProfileOverflowAction.reportProfile:
        final NavigatorState nav = Navigator.of(context);
        if (nav.canPop()) {
          nav.pop();
        }
        widget.onReportProfile(profile);
        return;
    }
  }

  void _openProfilePayOrZap(BuildContext context, UserProfileModel profile) {
    final NavigatorState nav = Navigator.of(context);
    final BuildContext rootContext = nav.context;
    if (nav.canPop()) {
      nav.pop();
    }
    if (widget.onPayProfile != null) {
      widget.onPayProfile!(profile);
      return;
    }
    if (!profile.isShopProfile) {
      _runCompactProfileZap(rootContext, profile).ignore();
      return;
    }
    showBitcoinAmountSheet(
      context: rootContext,
      mode: BitcoinAmountSheetMode.profileZap,
      facade: widget.facade,
      snapshot: widget.facade.loadHomeSnapshot(),
      recipientTarget: profile.lud16 ?? profile.displayName,
      recipientDisplayName: profile.displayName,
      recipientPubkey: profile.pubkey,
      zapScope: _effectiveZapScope,
      zapOriginScope: widget.zapOriginScope ?? _effectiveZapScope,
      initialAmountSats: 1500,
      payoutTargetChangedRecently: profile.payoutTargetChangedRecently,
      relayPayoutTargetUpdatedAtUnix: profile.payoutTargetUpdatedAtUnix,
      onStateChanged: widget.onFollowChanged,
    ).ignore();
  }

  void _openCompactProfileZapFromSheet(
    BuildContext context,
    UserProfileModel profile,
  ) {
    final NavigatorState nav = Navigator.of(context);
    final BuildContext rootContext = nav.context;
    if (nav.canPop()) {
      nav.pop();
    }
    _runCompactProfileZap(rootContext, profile).ignore();
  }

  Future<void> _runCompactProfileZap(
    BuildContext rootContext,
    UserProfileModel profile,
  ) async {
    final ({int amountSats, String comment})? picked = await showNip57ZapSheet(
      context: rootContext,
      facade: widget.facade,
      snapshot: widget.facade.loadHomeSnapshot(),
      recipientName: profile.displayName,
      recipientInitials: profile.initials,
      recipientPictureBytes: profile.pictureBytes,
      recipientPictureUrl: profile.pictureUrl,
      allowedBlossomOriginUrl: _allowedBlossomOrigin,
      isInternational: _isInternationalViewScope ||
          widget.facade.isInternationalProfile(profile.pubkey),
      showInternationalImages: widget.facade.showInternationalImages,
      privateCommunityHosts: widget.facade.privateCommunityHosts,
      targetPreview: profile.lud16 ?? profile.handle,
      isRestrictedPrivateChannel: false,
    );
    if (picked == null) {
      return;
    }
    final String effectiveOrigin = widget.zapOriginScope ?? _effectiveZapScope;
    WalletOperationResult res = widget.facade.sendNip57Zap(
      recipientPubkey: profile.pubkey,
      recipientLud16: profile.lud16 ?? profile.displayName,
      amountSats: picked.amountSats,
      comment: picked.comment,
      scope: _effectiveZapScope,
      originScope: effectiveOrigin,
      relayPayoutTargetUpdatedAtUnix: profile.payoutTargetUpdatedAtUnix,
    );
    if (!res.success &&
        res.requiresPayoutTargetChangeConfirmation &&
        res.pendingConfirmTargetSha256 != null &&
        rootContext.mounted) {
      final String pendingHash = res.pendingConfirmTargetSha256!;
      final bool? confirmed = await showDialog<bool>(
        context: rootContext,
        builder: (BuildContext dialogContext) {
          return AlertDialog(
            key: const Key('profile_zap_payout_change_dialog'),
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
              'The payment address for ${profile.displayName} changed within the last 72 hours. Verify directly with them before sending ${formatGroupedInt(picked.amountSats)} sats.',
              style: const TextStyle(
                fontSize: 13.5,
                height: 1.4,
                color: KijijiTokens.inkSecondary,
              ),
            ),
            actions: <Widget>[
              TextButton(
                key: const Key('profile_zap_payout_change_cancel_btn'),
                style: TextButton.styleFrom(minimumSize: const Size(44, 44)),
                onPressed: () => Navigator.of(dialogContext).pop(false),
                child: const Text('Cancel'),
              ),
              FilledButton(
                key: const Key('profile_zap_payout_change_confirm_btn'),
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
      if (confirmed != true) {
        return;
      }
      res = widget.facade.sendNip57Zap(
        recipientPubkey: profile.pubkey,
        recipientLud16: profile.lud16 ?? profile.displayName,
        amountSats: picked.amountSats,
        comment: picked.comment,
        scope: _effectiveZapScope,
        originScope: effectiveOrigin,
        relayPayoutTargetUpdatedAtUnix: profile.payoutTargetUpdatedAtUnix,
        confirmedTargetSha256: pendingHash,
      );
    }
    if (!rootContext.mounted) {
      return;
    }
    if (res.success) {
      widget.onFollowChanged();
    }
    final ScaffoldMessengerState? messenger =
        ScaffoldMessenger.maybeOf(rootContext);
    if (messenger != null) {
      final AppLanguage lang = resolveAppLanguage(rootContext);
      messenger
        ..hideCurrentSnackBar()
        ..showSnackBar(
          SnackBar(
            key: Key(
              res.success
                  ? 'profile_zap_success_snackbar'
                  : 'profile_zap_error_snackbar',
            ),
            content: Text(
              res.success
                  ? AppStrings.t(lang, 'zapped_n_sats').replaceAll(
                      '{sats}',
                      formatGroupedInt(picked.amountSats),
                    )
                  : friendlyWalletErrorMessage(
                      lang,
                      res.errorCode,
                      res.message,
                      true,
                    ),
            ),
          ),
        );
    }
  }

  String? get _allowedBlossomOrigin =>
      _isInternationalViewScope ? null : widget.facade.activeBlossomOriginUrl;

  String? _resolveProfileImageUrl(
    String? rawUrl, {
    required bool isInternational,
    required bool allowPublicHttps,
  }) =>
      AppRuntimeFacade.resolveDisplayImageUrl(
        rawUrl,
        isInternational: isInternational,
        showInternationalImages: widget.facade.showInternationalImages,
        allowedBlossomOriginUrl: _allowedBlossomOrigin,
        privateCommunityHosts: widget.facade.privateCommunityHosts,
        allowPublicHttps: allowPublicHttps,
      );

  @override
  Widget build(BuildContext context) {
    final UserProfileModel profile = _resolveProfile();
    final bool isInternationalScope = _isInternationalViewScope ||
        widget.facade.isInternationalProfile(profile.pubkey);
    final bool isFollowing = _isInternationalViewScope
        ? widget.facade.isFollowingPublicPubkey(profile.pubkey)
        : widget.facade.isFollowingPubkey(profile.pubkey);
    final UserProfileModel? linkedProfile = _isInternationalViewScope
        ? null
        : widget.facade.loadVerifiedLinkedProfile(profile);
    final List<ClassroomCertificateModel> visibleCertificates =
        _isInternationalViewScope
            ? const <ClassroomCertificateModel>[]
            : widget.facade.loadProfileVisibleCertificates(profile.pubkey);

    final List<TownsquarePostItem> allPosts = _isInternationalViewScope
        ? widget.facade.loadTownsquareFeed(scope: TownsquareScope.international)
        : <TownsquarePostItem>[
            ...widget.facade.loadTownsquareFeed(
              scope: TownsquareScope.community,
            ),
            ...widget.facade.loadTownsquareFeed(
              scope: TownsquareScope.international,
            ),
          ];
    final List<TownsquarePostItem> authorPosts = allPosts
        .where(
          (TownsquarePostItem p) =>
              !(p.isInternational &&
                  ExternalMediaLinkSanitizer.isUnreadableMachinePayload(
                    p.body,
                  )) &&
              _matchesCanonicalPubkey(p.authorPubkey, profile.pubkey),
        )
        .toList();

    final List<MarketProductItem> listings = _isInternationalViewScope
        ? const <MarketProductItem>[]
        : widget.facade
            .loadMarketProducts()
            .where(
              (MarketProductItem item) =>
                  _matchesCanonicalPubkey(item.merchantPubkey, profile.pubkey),
            )
            .toList();

    final Color bannerBg = profile.isShopProfile
        ? KijijiTokens.surfaceSunGold
        : (profile.bannerColorHex ==
                KijijiTokens.surfaceSunGold.toARGB32()
            ? KijijiTokens.surfaceEspresso
            : Color(profile.bannerColorHex));
    final bool allowPublicProfileMedia = !profile.isShopProfile;
    final String? resolvedBannerUrl = _resolveProfileImageUrl(
      profile.bannerUrl,
      isInternational: isInternationalScope,
      allowPublicHttps: allowPublicProfileMedia,
    );
    final String? resolvedAvatarUrl = _resolveProfileImageUrl(
      profile.pictureUrl,
      isInternational: isInternationalScope,
      allowPublicHttps: allowPublicProfileMedia,
    );
    final bool hasCustomBannerImage = profile.bannerBytes != null ||
        resolvedBannerUrl != null ||
        (profile.bannerAssetPath != null &&
            profile.bannerAssetPath!.startsWith('assets/'));
    final bool isLightCover = profile.isShopProfile && !hasCustomBannerImage;

    final double padTop = MediaQuery.paddingOf(context).top;
    final double viewPadTop = MediaQuery.viewPaddingOf(context).top;
    final double topSafe = viewPadTop > padTop ? viewPadTop : padTop;
    final bool largeText = MediaQuery.textScalerOf(context).scale(12.0) > 15.0;

    return PopScope(
      canPop: _profileHistory.isEmpty,
      onPopInvokedWithResult: (bool didPop, Object? _) {
        if (!didPop && _profileHistory.isNotEmpty) {
          _popProfileHistory();
        }
      },
      child: NotificationListener<DraggableScrollableNotification>(
        onNotification: (DraggableScrollableNotification notification) {
          _updateSheetExtent(notification.extent);
          return false;
        },
        child: DraggableScrollableSheet(
          controller: _sheetController,
          initialChildSize: _initialExtent,
          minChildSize: _minExtent,
          maxChildSize: _maxExtent,
          snap: false,
          expand: false,
          builder: (BuildContext sheetContext, ScrollController scrollController) {
            return LayoutBuilder(
              builder: (BuildContext layoutContext, BoxConstraints constraints) {
                final double viewportWidth = constraints.maxWidth.isFinite
                    ? constraints.maxWidth
                    : MediaQuery.sizeOf(layoutContext).width;
                final bool compact = viewportWidth < 360.0;
                final double avatarSize = compact ? 64.0 : 68.0;
                final double avatarGap = compact ? 8.0 : 10.0;

                final Widget profileDetailsBody = Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    if (largeText)
                      Padding(
                        padding: const EdgeInsetsDirectional.fromSTEB(
                          16,
                          4,
                          16,
                          0,
                        ),
                        child: Align(
                          alignment: AlignmentDirectional.centerEnd,
                          child: Wrap(
                            spacing: 6,
                            runSpacing: 6,
                            alignment: WrapAlignment.end,
                            crossAxisAlignment: WrapCrossAlignment.center,
                            children: <Widget>[
                              _buildFollowButton(
                                profile: profile,
                                isFollowing: isFollowing,
                                compact: compact,
                                allowFlex: false,
                              ),
                              if (_canMessageProfile(profile))
                                _buildMessageButton(
                                  context: layoutContext,
                                  profile: profile,
                                  compact: compact,
                                ),
                              _buildPayOrZapButton(
                                context: layoutContext,
                                profile: profile,
                                compact: compact,
                              ),
                              _buildMoreOverflowButton(
                                context: layoutContext,
                                profile: profile,
                                compact: compact,
                              ),
                            ],
                          ),
                        ),
                      ),
                    Padding(
                      padding: EdgeInsetsDirectional.fromSTEB(
                        16,
                        10,
                        16,
                        MediaQuery.viewInsetsOf(layoutContext).bottom +
                            effectiveBottomSafeInset(layoutContext) +
                            32,
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          _buildIdentityRow(profile),
                          if (_hasMetaRow(profile)) ...<Widget>[
                            const SizedBox(height: 6),
                            _buildCalmMetaRow(profile),
                          ],
                          if (profile.isShopProfile &&
                              profile.payoutTargetChangedRecently) ...<Widget>[
                            const SizedBox(height: 8),
                            _buildPayoutGuardBanner(),
                          ],
                          if (_errorMessage != null) ...<Widget>[
                            const SizedBox(height: 8),
                            _buildErrorBanner(),
                          ],
                          if (_rateLimitedNotice) ...<Widget>[
                            const SizedBox(height: 8),
                            _buildRateLimitedBanner(),
                          ],
                          if (profile.about.trim().isNotEmpty) ...<Widget>[
                            const SizedBox(height: 8),
                            Text(
                              profile.about,
                              style: const TextStyle(
                                fontSize: 13.5,
                                height: 1.4,
                                color: KijijiTokens.inkSecondary,
                              ),
                            ),
                          ],
                          if (visibleCertificates.isNotEmpty) ...<Widget>[
                            const SizedBox(height: 10),
                            _buildCourseBadgeChips(visibleCertificates),
                          ],
                          if (linkedProfile != null) ...<Widget>[
                            const SizedBox(height: 10),
                            _buildVerifiedLinkedRow(linkedProfile),
                          ],
                          const SizedBox(height: 12),
                          _buildContextTabs(profile),
                          const SizedBox(height: 12),
                          if (_isInternationalViewScope)
                            _buildPostsSection(authorPosts)
                          else if (!profile.isShopProfile && _activeTab == 2)
                            _buildPostsSection(authorPosts)
                          else if (_activeTab == 0)
                            _buildPostsSection(authorPosts)
                          else if (_activeTab == 1)
                            _buildListingsSection(listings, profile)
                          else if (_activeTab == 2 && profile.isShopProfile)
                            _buildShopDealsSection(
                              listings,
                              authorPosts,
                              profile,
                            )
                          else
                            _buildPostsSection(authorPosts),
                        ],
                      ),
                    ),
                  ],
                );

                return ValueListenableBuilder<double>(
                  valueListenable: _sheetExtentNotifier,
                  child: profileDetailsBody,
                  builder: (
                    BuildContext animContext,
                    double sheetExtent,
                    Widget? staticBody,
                  ) {
                    final double expandProgress =
                        ((sheetExtent - _initialExtent) /
                                (_maxExtent - _initialExtent))
                            .clamp(0.0, 1.0);
                    final double dynamicTopRadius =
                        KijijiTokens.sheetTopRadius * (1.0 - expandProgress);
                    final bool isFullScreen =
                        sheetExtent >= _fullScreenThreshold;
                    final double effectiveTopSafe = topSafe * expandProgress;
                    final double coverHeight = 96.0 + effectiveTopSafe;

                    return RoundedSheetFrame(
                      key: const Key('public_profile_sheet'),
                      topRadius: dynamicTopRadius,
                      maxHeightFraction: 1.0,
                      expandBody: true,
                      showDragHandle: false,
                      showCloseButton: false,
                      showHeaderDivider: false,
                      scrollable: false,
                      child: Stack(
                        children: <Widget>[
                          SingleChildScrollView(
                            controller: scrollController,
                            physics: const AlwaysScrollableScrollPhysics(),
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: <Widget>[
                                _buildHeroTransitionHeader(
                                  context: layoutContext,
                                  profile: profile,
                                  isFollowing: isFollowing,
                                  bannerBg: bannerBg,
                                  resolvedBannerUrl: resolvedBannerUrl,
                                  resolvedAvatarUrl: resolvedAvatarUrl,
                                  isInternationalScope: isInternationalScope,
                                  isLightCover: isLightCover,
                                  coverHeight: coverHeight,
                                  effectiveTopSafe: effectiveTopSafe,
                                  avatarSize: avatarSize,
                                  avatarGap: avatarGap,
                                  compact: compact,
                                  largeText: largeText,
                                ),
                                staticBody!,
                              ],
                            ),
                          ),
                          Positioned(
                            top: effectiveTopSafe + 6.0,
                            left: 8.0,
                            right: 8.0,
                            child: _buildTopOverlayControls(
                              context: layoutContext,
                              isFullScreen: isFullScreen,
                              isLightCover: isLightCover,
                            ),
                          ),
                        ],
                      ),
                    );
                  },
                );
              },
            );
          },
        ),
      ),
    );
  }

  Widget _buildCourseBadgeChips(
    List<ClassroomCertificateModel> certificates,
  ) {
    return Wrap(
      key: const Key('public_profile_course_badges'),
      spacing: 6,
      runSpacing: 6,
      children: certificates.map((ClassroomCertificateModel cert) {
        return Container(
          key: Key('public_profile_badge_${cert.certificateId}'),
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
          decoration: BoxDecoration(
            color: KijijiTokens.surfaceSunGold,
            borderRadius: BorderRadius.circular(999),
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              const KijijiStiftIcon(
                StiftIconId.certificate,
                size: 13,
                color: KijijiTokens.surfaceEspresso,
              ),
              const SizedBox(width: 5),
              Flexible(
                child: Text(
                  cert.courseTitle,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 11.5,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                ),
              ),
            ],
          ),
        );
      }).toList(growable: false),
    );
  }

  Widget _buildTopOverlayControls({
    required BuildContext context,
    required bool isFullScreen,
    required bool isLightCover,
  }) {
    final bool showBackButton = isFullScreen || _profileHistory.isNotEmpty;
    final bool showCloseButton = !isFullScreen;
    final String backLabel = _profileHistory.isNotEmpty
        ? 'Back to previous profile'
        : 'Back';
    final String expandLabel = isFullScreen
        ? 'Restore profile sheet size'
        : 'Expand profile to full screen';
    final Color handleColor = isLightCover
        ? KijijiTokens.surfaceEspresso.withValues(alpha: 0.38)
        : KijijiTokens.surfaceCardWhite.withValues(alpha: 0.88);

    return SizedBox(
      height: 44.0,
      child: Stack(
        alignment: Alignment.center,
        children: <Widget>[
          if (showBackButton)
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: _buildOverlayCircleButton(
                key: const Key('public_profile_back_btn'),
                icon: StiftIconId.arrowLeft,
                tooltip: backLabel,
                semanticLabel: backLabel,
                onPressed: () => _handleBackPressed(context),
              ),
            ),
          Align(
            alignment: Alignment.center,
            child: Semantics(
              button: true,
              label: expandLabel,
              excludeSemantics: true,
              child: GestureDetector(
                key: const Key('public_profile_drag_handle'),
                behavior: HitTestBehavior.opaque,
                onTap: () => _toggleFullScreen(context),
                onVerticalDragUpdate: (DragUpdateDetails details) =>
                    _handleDragHandleUpdate(context, details),
                onVerticalDragEnd: (DragEndDetails details) =>
                    _handleDragHandleEnd(context, details),
                child: SizedBox(
                  width: 64.0,
                  height: 44.0,
                  child: Center(
                    child: Container(
                      width: 36.0,
                      height: 4.0,
                      decoration: BoxDecoration(
                        color: handleColor,
                        borderRadius: BorderRadius.circular(999),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
          Align(
            alignment: AlignmentDirectional.centerEnd,
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                _buildOverlayCircleButton(
                  key: const Key('public_profile_expand_btn'),
                  icon: isFullScreen
                      ? StiftIconId.collapse
                      : StiftIconId.expand,
                  tooltip: expandLabel,
                  semanticLabel: expandLabel,
                  onPressed: () => _toggleFullScreen(context),
                ),
                if (showCloseButton) ...<Widget>[
                  const SizedBox(width: 4),
                  _buildOverlayCircleButton(
                    key: const Key('public_profile_close_btn'),
                    icon: StiftIconId.close,
                    iconSize: 19.0,
                    tooltip: 'Close',
                    semanticLabel: 'Close',
                    onPressed: () {
                      final NavigatorState nav = Navigator.of(context);
                      if (nav.canPop()) {
                        nav.pop();
                      }
                    },
                  ),
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildOverlayCircleButton({
    required Key key,
    required StiftIconId icon,
    required String tooltip,
    required String semanticLabel,
    required VoidCallback onPressed,
    double iconSize = 18.0,
  }) {
    return Tooltip(
      message: tooltip,
      child: Semantics(
        button: true,
        label: semanticLabel,
        excludeSemantics: true,
        child: SizedBox(
          width: 44.0,
          height: 44.0,
          child: Material(
            color: Colors.transparent,
            child: InkWell(
              key: key,
              customBorder: const CircleBorder(),
              onTap: onPressed,
              child: Center(
                child: Container(
                  width: 36.0,
                  height: 36.0,
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfaceCardWhite
                        .withValues(alpha: 0.90),
                    shape: BoxShape.circle,
                    boxShadow: KijijiTokens.cardShadow,
                  ),
                  child: KijijiStiftIcon(
                    icon,
                    size: iconSize,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildHeroTransitionHeader({
    required BuildContext context,
    required UserProfileModel profile,
    required bool isFollowing,
    required Color bannerBg,
    required String? resolvedBannerUrl,
    required String? resolvedAvatarUrl,
    required bool isInternationalScope,
    required bool isLightCover,
    required double coverHeight,
    required double effectiveTopSafe,
    required double avatarSize,
    required double avatarGap,
    required bool compact,
    required bool largeText,
  }) {
    final double transitionBandHeight = largeText ? (avatarSize - 24.0) : 48.0;
    final double totalHeaderHeight = coverHeight + transitionBandHeight;
    final String? pinnedBannerUrl = resolvedBannerUrl;
    final String? pinnedAvatarUrl = resolvedAvatarUrl;

    return SizedBox(
      height: totalHeaderHeight,
      width: double.infinity,
      child: Stack(
        children: <Widget>[
          Column(
            children: <Widget>[
              SizedBox(
                height: coverHeight,
                width: double.infinity,
                child: Stack(
                  fit: StackFit.expand,
                  children: <Widget>[
                    ColoredBox(
                      color: bannerBg,
                      child: profile.bannerBytes != null
                          ? Image.memory(
                              profile.bannerBytes!,
                              key: const Key(
                                'public_profile_banner_memory_image',
                              ),
                              fit: BoxFit.cover,
                              gaplessPlayback: true,
                            )
                          : (pinnedBannerUrl != null
                              ? KijijiBlossomImage(
                                  key: const Key(
                                    'public_profile_banner_network_image',
                                  ),
                                  facade: widget.facade,
                                  imageUrl: pinnedBannerUrl,
                                  isInternational: isInternationalScope,
                                  showInternationalImages:
                                      widget.facade.showInternationalImages,
                                  privateCommunityHosts:
                                      widget.facade.privateCommunityHosts,
                                  allowedBlossomOriginUrl:
                                      _allowedBlossomOrigin,
                                  allowPublicHttps: !profile.isShopProfile,
                                  fit: BoxFit.cover,
                                  fallbackBuilder: (_) =>
                                      const SizedBox.shrink(),
                                )
                              : (profile.bannerAssetPath != null &&
                                      profile.bannerAssetPath!
                                          .startsWith('assets/')
                                  ? Opacity(
                                      opacity: 0.25,
                                      child: Image.asset(
                                        profile.bannerAssetPath!,
                                        fit: BoxFit.cover,
                                      ),
                                    )
                                  : const SizedBox.shrink())),
                    ),
                    if (!isLightCover)
                      Positioned(
                        top: 0,
                        left: 0,
                        right: 0,
                        height: effectiveTopSafe + 40.0,
                        child: IgnorePointer(
                          child: DecoratedBox(
                            decoration: BoxDecoration(
                              gradient: LinearGradient(
                                begin: Alignment.topCenter,
                                end: Alignment.bottomCenter,
                                colors: <Color>[
                                  KijijiTokens.surfaceEspresso
                                      .withValues(alpha: 0.22),
                                  KijijiTokens.surfaceEspresso
                                      .withValues(alpha: 0.0),
                                ],
                              ),
                            ),
                          ),
                        ),
                      ),
                  ],
                ),
              ),
              Container(
                height: transitionBandHeight,
                width: double.infinity,
                color: KijijiTokens.surfaceCardWhite,
              ),
            ],
          ),
          PositionedDirectional(
            start: 16.0,
            top: coverHeight - 28.0,
            child: GestureDetector(
              key: const Key('public_profile_avatar_lightbox_tap'),
              onTap: (profile.pictureBytes != null || pinnedAvatarUrl != null)
                  ? () => showKijijiPhotoLightbox(
                        context: context,
                        facade: widget.facade,
                        imageUrl: pinnedAvatarUrl,
                        localBytes: profile.pictureBytes,
                        isInternational: isInternationalScope,
                        showInternationalImages:
                            widget.facade.showInternationalImages,
                        privateCommunityHosts:
                            widget.facade.privateCommunityHosts,
                        allowedBlossomOriginUrl: _allowedBlossomOrigin,
                        allowPublicHttps: !profile.isShopProfile,
                        caption: profile.displayName,
                      )
                  : null,
              child: Container(
                width: avatarSize,
                height: avatarSize,
                padding: const EdgeInsets.all(3),
                decoration: const BoxDecoration(
                  color: KijijiTokens.surfaceCardWhite,
                  shape: BoxShape.circle,
                  boxShadow: KijijiTokens.cardShadow,
                ),
                child: ClipOval(
                  child: Container(
                    color: KijijiTokens.surfacePaper,
                    child: profile.pictureBytes != null
                        ? Image.memory(
                            profile.pictureBytes!,
                            key: const Key('public_profile_avatar_memory_image'),
                            fit: BoxFit.cover,
                            gaplessPlayback: true,
                          )
                        : (pinnedAvatarUrl != null
                            ? KijijiBlossomImage(
                                key: const Key(
                                  'public_profile_avatar_network_image',
                                ),
                                facade: widget.facade,
                                imageUrl: pinnedAvatarUrl,
                                isInternational: isInternationalScope,
                                showInternationalImages:
                                    widget.facade.showInternationalImages,
                                privateCommunityHosts:
                                    widget.facade.privateCommunityHosts,
                                allowedBlossomOriginUrl: _allowedBlossomOrigin,
                                allowPublicHttps: !profile.isShopProfile,
                                fit: BoxFit.cover,
                                fallbackBuilder: (_) => Center(
                                  child: Text(
                                    profile.initials,
                                    style: const TextStyle(
                                      fontSize: 18,
                                      fontWeight: FontWeight.w800,
                                      color: KijijiTokens.inkPrimary,
                                    ),
                                  ),
                                ),
                              )
                            : (profile.pictureAssetPath != null &&
                                    profile.pictureAssetPath!
                                        .startsWith('assets/')
                                ? Image.asset(
                                    profile.pictureAssetPath!,
                                    fit: BoxFit.cover,
                                  )
                                : Center(
                                    child: Text(
                                      profile.initials,
                                      style: const TextStyle(
                                        fontSize: 18,
                                        fontWeight: FontWeight.w800,
                                        color: KijijiTokens.inkPrimary,
                                      ),
                                    ),
                                  ))),
                  ),
                ),
              ),
            ),
          ),
          if (!largeText)
            PositionedDirectional(
              start: 16.0 + avatarSize + avatarGap,
              end: 16.0,
              top: coverHeight + 2.0,
              height: 44.0,
              child: Row(
                mainAxisAlignment: MainAxisAlignment.end,
                crossAxisAlignment: CrossAxisAlignment.center,
                children: <Widget>[
                  _buildFollowButton(
                    profile: profile,
                    isFollowing: isFollowing,
                    compact: compact,
                    allowFlex: true,
                  ),
                  if (_canMessageProfile(profile)) ...<Widget>[
                    SizedBox(width: compact ? 4.0 : 6.0),
                    _buildMessageButton(
                      context: context,
                      profile: profile,
                      compact: compact,
                    ),
                  ],
                  SizedBox(width: compact ? 4.0 : 6.0),
                  _buildPayOrZapButton(
                    context: context,
                    profile: profile,
                    compact: compact,
                  ),
                  SizedBox(width: compact ? 4.0 : 6.0),
                  _buildMoreOverflowButton(
                    context: context,
                    profile: profile,
                    compact: compact,
                  ),
                ],
              ),
            ),
        ],
      ),
    );
  }

  Widget _buildFollowButton({
    required UserProfileModel profile,
    required bool isFollowing,
    required bool compact,
    required bool allowFlex,
  }) {
    final String label = isFollowing ? 'Following' : 'Follow';
    final Widget button = Semantics(
      button: true,
      toggled: isFollowing,
      label: isFollowing
          ? 'Following ${profile.displayName}'
          : 'Follow ${profile.displayName}',
      excludeSemantics: true,
      child: Material(
        color: Colors.transparent,
        child: InkWell(
          key: const Key('public_profile_follow_btn'),
          borderRadius: BorderRadius.circular(999),
          onTap: () => _handleFollowPressed(profile),
          child: SizedBox(
            height: 44.0,
            child: Center(
              widthFactor: 1.0,
              child: Container(
                height: 36.0,
                padding: EdgeInsets.symmetric(horizontal: compact ? 8.0 : 12.0),
                decoration: BoxDecoration(
                  color: isFollowing
                      ? KijijiTokens.statusPositiveTint
                      : KijijiTokens.surfaceCardWhite,
                  borderRadius: BorderRadius.circular(999),
                  border: Border.all(
                    color: isFollowing
                        ? KijijiTokens.statusPositive
                            .withValues(alpha: 0.35)
                        : KijijiTokens.surfaceCappuccino,
                    width: 1.0,
                  ),
                ),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    if (!compact && isFollowing) ...<Widget>[
                      const KijijiStiftIcon(
                        StiftIconId.check,
                        size: 13,
                        color: KijijiTokens.statusPositiveInk,
                      ),
                      const SizedBox(width: 4),
                    ],
                    Flexible(
                      child: Text(
                        label,
                        maxLines: 1,
                        softWrap: false,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: compact ? 11.5 : 12.5,
                          fontWeight: FontWeight.w700,
                          color: isFollowing
                              ? KijijiTokens.statusPositiveInk
                              : KijijiTokens.inkPrimary,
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
    );
    return allowFlex ? Flexible(child: button) : button;
  }

  bool _canMessageProfile(UserProfileModel profile) =>
      !(widget.facade.isActiveMemberTourist &&
          !widget.facade.isAuthoritativeMerchantOrSteward(profile));

  Widget _buildMessageButton({
    required BuildContext context,
    required UserProfileModel profile,
    required bool compact,
  }) {
    if (!_canMessageProfile(profile)) {
      return const SizedBox.shrink();
    }
    final double slotWidth = compact ? 40.0 : 44.0;
    final double circleSize = compact ? 36.0 : 40.0;
    return Tooltip(
      message: 'Message',
      child: Semantics(
        button: true,
        label: 'Message ${profile.displayName}',
        excludeSemantics: true,
        child: Material(
          color: Colors.transparent,
          child: InkWell(
            key: const Key('public_profile_message_btn'),
            customBorder: const CircleBorder(),
            onTap: () {
              final NavigatorState nav = Navigator.of(context);
              if (nav.canPop()) {
                nav.pop();
              }
              widget.onMessageProfile(profile);
            },
            child: SizedBox(
              width: slotWidth,
              height: 44.0,
              child: Center(
                child: Container(
                  width: circleSize,
                  height: circleSize,
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfaceCardWhite,
                    shape: BoxShape.circle,
                    border: Border.all(
                      color: KijijiTokens.surfaceCappuccino,
                      width: 1.0,
                    ),
                  ),
                  child: KijijiStiftIcon(
                    StiftIconId.mail,
                    size: compact ? 17.0 : 18.0,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildPayOrZapButton({
    required BuildContext context,
    required UserProfileModel profile,
    required bool compact,
  }) {
    final String label = profile.isShopProfile ? 'Pay' : 'Zap';
    final String semanticLabel = profile.isShopProfile
        ? 'Pay ${profile.displayName}'
        : 'Zap ${profile.displayName}';

    return Semantics(
      button: true,
      label: semanticLabel,
      excludeSemantics: true,
      child: Material(
        color: Colors.transparent,
        child: InkWell(
          key: const Key('public_profile_pay_btn'),
          borderRadius: BorderRadius.circular(999),
          onTap: () => _openProfilePayOrZap(context, profile),
          onLongPress: !profile.isShopProfile
              ? () => _openCompactProfileZapFromSheet(context, profile)
              : null,
          child: SizedBox(
            height: 44.0,
            child: Center(
              widthFactor: 1.0,
              child: Container(
                height: 36.0,
                constraints: BoxConstraints(
                  minWidth: compact ? 52.0 : 62.0,
                  maxWidth: compact ? 66.0 : 88.0,
                ),
                padding: EdgeInsets.symmetric(horizontal: compact ? 9.0 : 12.0),
                decoration: BoxDecoration(
                  color: KijijiTokens.accentBitcoin,
                  borderRadius: BorderRadius.circular(999),
                ),
                alignment: Alignment.center,
                child: FittedBox(
                  fit: BoxFit.scaleDown,
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      KijijiStiftIcon(
                        StiftIconId.bolt,
                        size: compact ? 14.0 : 15.0,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                      const SizedBox(width: 2),
                      Text(
                        label,
                        maxLines: 1,
                        softWrap: false,
                        style: TextStyle(
                          fontSize: compact ? 11.5 : 12.5,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.surfaceEspresso,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildMoreOverflowButton({
    required BuildContext context,
    required UserProfileModel profile,
    required bool compact,
  }) {
    final double slotWidth = compact ? 40.0 : 44.0;
    final double circleSize = compact ? 36.0 : 40.0;

    return Semantics(
      button: true,
      label: 'More profile options',
      child: PopupMenuButton<_ProfileOverflowAction>(
        key: const Key('public_profile_more_btn'),
        tooltip: 'More options',
        padding: EdgeInsets.zero,
        color: KijijiTokens.surfaceCardWhite,
        elevation: 4,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(16),
          side: const BorderSide(
            color: KijijiTokens.hairlineWarm,
            width: 1.0,
          ),
        ),
        onSelected: (_ProfileOverflowAction action) =>
            _handleOverflowAction(context, profile, action),
        itemBuilder: (BuildContext menuContext) {
          final bool isMuted = widget.facade
              .loadMutedPubkeys()
              .contains(profile.pubkey.trim().toLowerCase());
          return <PopupMenuEntry<_ProfileOverflowAction>>[
            const PopupMenuItem<_ProfileOverflowAction>(
              key: Key('public_profile_copy_npub_btn'),
              value: _ProfileOverflowAction.copyProfileId,
              height: 48.0,
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  KijijiStiftIcon(
                    StiftIconId.copy,
                    size: 18,
                    color: KijijiTokens.inkPrimary,
                  ),
                  SizedBox(width: 10),
                  Flexible(
                    child: Text(
                      'Copy Profile ID (npub)',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w600,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            PopupMenuItem<_ProfileOverflowAction>(
              key: const Key('public_profile_mute_btn'),
              value: _ProfileOverflowAction.muteToggle,
              height: 48.0,
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  const KijijiStiftIcon(
                    StiftIconId.volumeOff,
                    size: 18,
                    color: KijijiTokens.inkPrimary,
                  ),
                  const SizedBox(width: 10),
                  Flexible(
                    child: Text(
                      isMuted ? 'Unmute User' : 'Mute User',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w600,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const PopupMenuItem<_ProfileOverflowAction>(
              key: Key('public_profile_report_btn'),
              value: _ProfileOverflowAction.reportProfile,
              height: 48.0,
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  KijijiStiftIcon(
                    StiftIconId.flag,
                    size: 18,
                    color: KijijiTokens.statusDanger,
                  ),
                  SizedBox(width: 10),
                  Flexible(
                    child: Text(
                      'Report Profile',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w700,
                        color: KijijiTokens.statusDanger,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ];
        },
        child: SizedBox(
          width: slotWidth,
          height: 44.0,
          child: Center(
            child: Container(
              width: circleSize,
              height: circleSize,
              decoration: BoxDecoration(
                color: KijijiTokens.surfaceCardWhite,
                shape: BoxShape.circle,
                border: Border.all(
                  color: KijijiTokens.surfaceCappuccino,
                  width: 1.0,
                ),
              ),
              child: const KijijiStiftIcon(
                StiftIconId.more,
                size: 18,
                color: KijijiTokens.surfaceEspresso,
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildIdentityRow(UserProfileModel profile) {
    return Wrap(
      spacing: 8,
      runSpacing: 4,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: <Widget>[
        Text(
          profile.displayName,
          key: const Key('public_profile_name'),
          style: const TextStyle(
            fontSize: 19,
            fontWeight: FontWeight.w800,
            height: 1.2,
            color: KijijiTokens.inkPrimary,
          ),
        ),
        Container(
          key: const Key('public_profile_role_badge'),
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
          decoration: BoxDecoration(
            color: profile.isShopProfile
                ? KijijiTokens.surfaceSunGold
                : KijijiTokens.surfacePaper,
            borderRadius: BorderRadius.circular(999),
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              if (profile.isShopProfile) ...<Widget>[
                const KijijiStiftIcon(
                  StiftIconId.verified,
                  size: 13,
                  color: KijijiTokens.surfaceEspresso,
                ),
                const SizedBox(width: 4),
              ],
              Flexible(
                child: Text(
                  profile.roleBadge,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: profile.isShopProfile
                        ? FontWeight.w800
                        : FontWeight.w700,
                    color: profile.isShopProfile
                        ? KijijiTokens.inkPrimary
                        : KijijiTokens.inkSecondary,
                  ),
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }

  bool _hasMetaRow(UserProfileModel profile) {
    final bool hasNeighborhood = profile.neighborhoodLabel != null &&
        profile.neighborhoodLabel!.trim().isNotEmpty;
    final bool hasLud16 =
        profile.lud16 != null && profile.lud16!.trim().isNotEmpty;
    return hasNeighborhood || hasLud16;
  }

  MarketMerchantItem? _findMappedMerchant(UserProfileModel profile) {
    if (!profile.isShopProfile) return null;
    for (final MarketMerchantItem m in widget.facade.loadMarketMerchants()) {
      if (m.merchantPubkey == profile.pubkey &&
          (m.hasPublicMapPin || m.hasValidCoordinates)) {
        return m;
      }
    }
    return null;
  }

  Widget _buildCalmMetaRow(UserProfileModel profile) {
    final bool hasNeighborhood = profile.neighborhoodLabel != null &&
        profile.neighborhoodLabel!.trim().isNotEmpty;
    final bool hasLud16 =
        profile.lud16 != null && profile.lud16!.trim().isNotEmpty;

    return Wrap(
      spacing: 8,
      runSpacing: 4,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: <Widget>[
        if (hasNeighborhood)
          Row(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              const KijijiStiftIcon(
                StiftIconId.city,
                size: 13,
                color: KijijiTokens.inkMuted,
              ),
              const SizedBox(width: 4),
              Flexible(
                child: Text(
                  profile.neighborhoodLabel!,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w600,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
              ),
            ],
          ),
        if (hasNeighborhood && hasLud16)
          const ExcludeSemantics(
            child: Text(
              '·',
              style: TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w700,
                color: KijijiTokens.inkMuted,
              ),
            ),
          ),
        if (hasLud16)
          Tooltip(
            message: 'Copy Lightning address',
            child: Semantics(
              button: true,
              label: _copiedLud16
                  ? 'Lightning address copied'
                  : 'Copy Lightning address ${profile.lud16!}',
              excludeSemantics: true,
              child: Material(
                color: Colors.transparent,
                child: InkWell(
                  key: const Key('public_profile_copy_lud16_btn'),
                  borderRadius: BorderRadius.circular(8),
                  onTap: () => _copyLightningAddress(profile.lud16!),
                  child: ConstrainedBox(
                    constraints: const BoxConstraints(minHeight: 44),
                    child: Padding(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 2,
                        vertical: 10,
                      ),
                      child: Directionality(
                        textDirection: TextDirection.ltr,
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            const KijijiStiftIcon(
                              StiftIconId.bolt,
                              size: 13,
                              color: KijijiTokens.accentBitcoinInk,
                            ),
                            const SizedBox(width: 3),
                            Flexible(
                              child: Text(
                                _copiedLud16 ? 'Copied' : profile.lud16!,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(
                                  fontSize: 12.5,
                                  fontWeight: FontWeight.w700,
                                  color: _copiedLud16
                                      ? KijijiTokens.statusPositive
                                      : KijijiTokens.inkSecondary,
                                ),
                              ),
                            ),
                            const SizedBox(width: 4),
                            KijijiStiftIcon(
                              _copiedLud16
                                  ? StiftIconId.checkCircle
                                  : StiftIconId.copy,
                              size: 12,
                              color: _copiedLud16
                                  ? KijijiTokens.statusPositive
                                  : KijijiTokens.inkMuted,
                            ),
                          ],
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
      ],
    );
  }

  Widget _buildPayoutGuardBanner() {
    return Semantics(
      liveRegion: true,
      child: Container(
        key: const Key('public_profile_payout_guard_banner'),
        width: double.infinity,
        padding: const EdgeInsets.all(9),
        decoration: BoxDecoration(
          color: KijijiTokens.statusCautionTint,
          borderRadius: BorderRadius.circular(12),
        ),
        child: const Row(
          children: <Widget>[
            KijijiStiftIcon(
              StiftIconId.shieldAlert,
              size: 16,
              color: KijijiTokens.statusCaution,
            ),
            SizedBox(width: 6),
            Expanded(
              child: Text(
                '72-Hour Safety Notice: This shop changed its payment address recently.',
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
    );
  }

  Widget _buildErrorBanner() {
    return Semantics(
      liveRegion: true,
      child: Container(
        key: const Key('public_profile_error_banner'),
        width: double.infinity,
        padding: const EdgeInsets.all(10),
        decoration: BoxDecoration(
          color: KijijiTokens.statusDangerTint,
          borderRadius: BorderRadius.circular(12),
        ),
        child: Row(
          children: <Widget>[
            const KijijiStiftIcon(
              StiftIconId.alertCircle,
              size: 16,
              color: KijijiTokens.statusDanger,
            ),
            const SizedBox(width: 8),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    _errorMessage!,
                    style: const TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w700,
                      color: KijijiTokens.statusDanger,
                    ),
                  ),
                  if (_errorTraceId != null && _errorTraceId!.isNotEmpty)
                    Directionality(
                      textDirection: TextDirection.ltr,
                      child: Text(
                        'trace_id: $_errorTraceId',
                        style: const TextStyle(
                          fontSize: 11,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                    ),
                ],
              ),
            ),
            TextButton(
              onPressed: () {
                setState(() {
                  _errorMessage = null;
                  _errorTraceId = null;
                });
              },
              child: const Text('Retry'),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildRateLimitedBanner() {
    return Semantics(
      liveRegion: true,
      child: Container(
        key: const Key('public_profile_rate_limited_banner'),
        width: double.infinity,
        padding: const EdgeInsets.all(9),
        decoration: BoxDecoration(
          color: KijijiTokens.statusCautionTint,
          borderRadius: BorderRadius.circular(12),
        ),
        child: const Row(
          children: <Widget>[
            KijijiStiftIcon(
              StiftIconId.hourglass,
              size: 16,
              color: KijijiTokens.statusCaution,
            ),
            SizedBox(width: 6),
            Expanded(
              child: Text(
                'Please wait a moment before trying again.',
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
    );
  }

  Widget _buildVerifiedLinkedRow(UserProfileModel linkedProfile) {
    final String prefix = linkedProfile.isShopProfile
        ? 'Verified Linked Shop · '
        : 'Verified Shop Owner · ';

    return Material(
      color: linkedProfile.isShopProfile
          ? KijijiTokens.surfaceSunGold
          : KijijiTokens.surfacePaper,
      borderRadius: BorderRadius.circular(14),
      child: InkWell(
        key: const Key('public_profile_linked_card'),
        onTap: () => _jumpToProfile(linkedProfile.pubkey),
        borderRadius: BorderRadius.circular(14),
        child: ConstrainedBox(
          constraints: const BoxConstraints(minHeight: 44),
          child: Padding(
            padding: const EdgeInsets.symmetric(
              horizontal: 12,
              vertical: 10,
            ),
            child: Row(
              children: <Widget>[
                KijijiStiftIcon(
                  linkedProfile.isShopProfile
                      ? StiftIconId.marketStall
                      : StiftIconId.person,
                  size: 17,
                  color: KijijiTokens.surfaceEspresso,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text.rich(
                    TextSpan(
                      children: <InlineSpan>[
                        TextSpan(
                          text: prefix,
                          style: const TextStyle(
                            fontSize: 12,
                            fontWeight: FontWeight.w700,
                            color: KijijiTokens.inkSecondary,
                          ),
                        ),
                        TextSpan(
                          text: linkedProfile.displayName,
                          style: const TextStyle(
                            fontSize: 12.5,
                            fontWeight: FontWeight.w800,
                            color: KijijiTokens.inkPrimary,
                          ),
                        ),
                      ],
                    ),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
                const SizedBox(width: 4),
                const KijijiStiftIcon(
                  StiftIconId.chevronRight,
                  size: 18,
                  color: KijijiTokens.surfaceEspresso,
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildContextTabs(UserProfileModel profile) {
    return Container(
      padding: const EdgeInsets.all(3),
      decoration: BoxDecoration(
        color: KijijiTokens.surfacePaper,
        borderRadius: BorderRadius.circular(999),
      ),
      child: Row(
        children: <Widget>[
          _buildTabPill(
            key: const Key('public_profile_tab_posts'),
            label: 'Posts',
            selected: _activeTab == 0,
            onTap: () => setState(() => _activeTab = 0),
          ),
          if (!_isInternationalViewScope)
            _buildTabPill(
              key: const Key('public_profile_tab_listings'),
              label: 'Listings',
              selected: _activeTab == 1,
              onTap: () => setState(() => _activeTab = 1),
            ),
          if (!_isInternationalViewScope && profile.isShopProfile)
            _buildTabPill(
              key: const Key('public_profile_tab_shop_deals'),
              label: 'Shop & Deals',
              selected: _activeTab == 2,
              onTap: () => setState(() => _activeTab = 2),
            ),
        ],
      ),
    );
  }

  Widget _buildTabPill({
    required Key key,
    required String label,
    required bool selected,
    required VoidCallback onTap,
  }) {
    return Expanded(
      child: Semantics(
        button: true,
        selected: selected,
        label: label,
        excludeSemantics: true,
        child: Material(
          color: selected
              ? KijijiTokens.surfaceEspresso
              : Colors.transparent,
          borderRadius: BorderRadius.circular(999),
          child: InkWell(
            key: key,
            onTap: onTap,
            borderRadius: BorderRadius.circular(999),
            child: ConstrainedBox(
              constraints: const BoxConstraints(minHeight: 38),
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 7),
                child: Center(
                  child: Text(
                    label,
                    textAlign: TextAlign.center,
                    maxLines: 1,
                    softWrap: false,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 11.5,
                      fontWeight: selected ? FontWeight.w800 : FontWeight.w700,
                      color: selected
                          ? KijijiTokens.surfaceCardWhite
                          : KijijiTokens.inkSecondary,
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildPostsSection(List<TownsquarePostItem> posts) {
    if (posts.isEmpty) {
      return const Padding(
        padding: EdgeInsets.symmetric(vertical: 12),
        child: Text(
          'No community posts from this profile yet.',
          style: TextStyle(
            fontSize: 12.5,
            color: KijijiTokens.inkSecondary,
          ),
        ),
      );
    }
    return Column(
      children: posts.map((TownsquarePostItem post) {
        return Padding(
          padding: const EdgeInsets.only(bottom: 8),
          child: Material(
            color: KijijiTokens.surfaceEditorialTint,
            borderRadius: BorderRadius.circular(16),
            clipBehavior: Clip.antiAlias,
            child: InkWell(
              key: Key('public_profile_post_${post.id}'),
              onTap: widget.onOpenPost == null
                  ? null
                  : () {
                      final NavigatorState nav = Navigator.of(context);
                      if (nav.canPop()) nav.pop();
                      widget.onOpenPost!(post);
                    },
              child: Container(
                width: double.infinity,
                padding: const EdgeInsets.all(12),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      post.isInternational
                          ? ExternalMediaLinkSanitizer.formatReadablePostBody(
                              post.body,
                            )
                          : post.body,
                      style: const TextStyle(
                        fontSize: 12.5,
                        height: 1.4,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                    const SizedBox(height: 6),
                    Wrap(
                      spacing: 4,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: <Widget>[
                        Text(
                          post.timestampLabel,
                          style: const TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.w700,
                            color: KijijiTokens.inkMuted,
                          ),
                        ),
                        const ExcludeSemantics(
                          child: Text(
                            '·',
                            style: TextStyle(
                              fontSize: 11,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.inkMuted,
                            ),
                          ),
                        ),
                        Directionality(
                          textDirection: TextDirection.ltr,
                          child: Text(
                            '${formatGroupedInt(post.zapsSats)} sats zapped',
                            style: const TextStyle(
                              fontSize: 11,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.inkMuted,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
          ),
        );
      }).toList(),
    );
  }

  Widget _buildListingsSection(
    List<MarketProductItem> listings,
    UserProfileModel profile,
  ) {
    if (listings.isEmpty) {
      return const Padding(
        padding: EdgeInsets.symmetric(vertical: 12),
        child: Text(
          'No active market listings from this profile yet.',
          style: TextStyle(
            fontSize: 12.5,
            color: KijijiTokens.inkSecondary,
          ),
        ),
      );
    }
    final HomeSnapshot snapshot = widget.facade.loadHomeSnapshot();
    final bool showFiat = !snapshot.fiatDisplaySuppressedByUser &&
        snapshot.rateFreshness != RateFreshnessBand.suppressedSatsOnly24h &&
        snapshot.satsPerFiatMajorX100 > 0;
    return Column(
      children: listings.map((MarketProductItem item) {
        final int? fiatMajor =
            showFiat ? snapshot.fiatMajorForSats(item.priceSats) : null;
        final String? fiatLabel = fiatMajor != null
            ? '${formatGroupedInt(fiatMajor)} ${snapshot.fiatCurrency}'
            : null;
        final String categoryClean =
            item.category != null && item.category!.trim().isNotEmpty
                ? formatCategoryLabel(item.category!)
                : '';
        final String priceLine = <String>[
          if (fiatLabel != null && fiatLabel.isNotEmpty) fiatLabel,
          '${formatGroupedInt(item.priceSats)} sats',
          if (categoryClean.isNotEmpty) categoryClean,
        ].join(' · ');
        return Padding(
          padding: const EdgeInsets.only(bottom: 8),
          child: Material(
            color: KijijiTokens.surfaceEditorialTint,
            borderRadius: BorderRadius.circular(16),
            clipBehavior: Clip.antiAlias,
            child: InkWell(
              key: Key('public_profile_listing_${item.id}'),
              onTap: widget.onOpenListing == null
                  ? null
                  : () {
                      final NavigatorState nav = Navigator.of(context);
                      if (nav.canPop()) nav.pop();
                      widget.onOpenListing!(item);
                    },
              child: Container(
                width: double.infinity,
                padding: const EdgeInsets.all(12),
                child: Row(
                  children: <Widget>[
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            item.name,
                            maxLines: 2,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontSize: 13,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Directionality(
                            textDirection: TextDirection.ltr,
                            child: Text(
                              priceLine,
                              key: Key('public_profile_listing_price_${item.id}'),
                              style: const TextStyle(
                                fontSize: 12,
                                fontWeight: FontWeight.w700,
                                color: KijijiTokens.inkSecondary,
                                fontFeatures: KijijiTokens.tabularFigures,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                    if (item.discountTag != null) ...<Widget>[
                      const SizedBox(width: 8),
                      Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 8,
                          vertical: 4,
                        ),
                        decoration: BoxDecoration(
                          color: item.isVerifiedMerchantDiscount
                              ? KijijiTokens.surfaceSunGold
                              : KijijiTokens.surfacePaper,
                          border: item.isVerifiedMerchantDiscount
                              ? null
                              : Border.all(
                                  color: KijijiTokens.accentBitcoinInk,
                                  width: 1,
                                ),
                          borderRadius: BorderRadius.circular(999),
                        ),
                        child: Text(
                          item.discountTag!,
                          style: const TextStyle(
                            fontSize: 10.5,
                            fontWeight: FontWeight.w800,
                            color: KijijiTokens.inkPrimary,
                          ),
                        ),
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ),
        );
      }).toList(),
    );
  }

  Widget _buildShopDealsSection(
    List<MarketProductItem> listings,
    List<TownsquarePostItem> posts,
    UserProfileModel profile,
  ) {
    final List<TownsquarePostItem> discounts = posts
        .where((TownsquarePostItem p) => p.kind == TownsquarePostKind.discount)
        .toList();
    final List<MarketMerchantItem> merchants =
        widget.facade.loadAllMapMerchants();
    final MarketMerchantItem? mappedMerchant = _findMappedMerchant(profile);

    if (discounts.isEmpty && listings.isEmpty && mappedMerchant == null) {
      return const Padding(
        padding: EdgeInsets.symmetric(vertical: 12),
        child: Text(
          'No active shop deals or listings right now.',
          style: TextStyle(
            fontSize: 12.5,
            color: KijijiTokens.inkSecondary,
          ),
        ),
      );
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        if (mappedMerchant != null) ...<Widget>[
          Material(
            color: KijijiTokens.surfaceSunGold,
            borderRadius: BorderRadius.circular(999),
            child: InkWell(
              key: const Key('public_profile_view_map_btn'),
              borderRadius: BorderRadius.circular(999),
              onTap: () {
                showLocalMerchantMapSheet(
                  context: context,
                  communityShortName:
                      widget.facade.loadHomeSnapshot().communityShortName,
                  merchants: merchants,
                  focusedMerchant: mappedMerchant,
                  mapConfig: widget.facade.loadCommunityMapConfig(),
                  activeRelayHost: widget.facade.activeRelayHost,
                  platformLnurlDomain: widget.facade.platformLnurlDomain,
                  allowedBlossomOriginUrl: widget.facade.activeBlossomOriginUrl,
                  isLiveNetworkEnabled: widget.facade.isLiveNetworkEnabled,
                  onOpenMerchantProfile: _jumpToProfile,
                  onPayMerchant: widget.onPayProfile == null
                      ? null
                      : (MarketMerchantItem merchant) {
                          final String? pubkey = merchant.merchantPubkey;
                          if (pubkey == null) return;
                          final UserProfileModel? target =
                              widget.facade.loadPublicProfile(
                            pubkey,
                            scope: _effectiveViewScope,
                          );
                          if (target != null) {
                            widget.onPayProfile!(target);
                          }
                        },
                ).ignore();
              },
              child: ConstrainedBox(
                constraints: const BoxConstraints(minWidth: 44, minHeight: 44),
                child: const Padding(
                  padding: EdgeInsets.symmetric(horizontal: 14, vertical: 10),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      KijijiStiftIcon(
                        StiftIconId.location,
                        size: 14,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                      SizedBox(width: 5),
                      Text(
                        'View on Map',
                        style: TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.surfaceEspresso,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
          const SizedBox(height: 10),
        ],
        if (discounts.isNotEmpty) ...<Widget>[
          const Text(
            'ACTIVE DEALS',
            style: TextStyle(
              fontSize: 10.5,
              fontWeight: FontWeight.w800,
              letterSpacing: 0.7,
              color: KijijiTokens.inkMuted,
            ),
          ),
          const SizedBox(height: 6),
          ...discounts.map((TownsquarePostItem deal) {
            return Container(
              width: double.infinity,
              margin: const EdgeInsets.only(bottom: 8),
              padding: const EdgeInsets.all(11),
              decoration: BoxDecoration(
                color: KijijiTokens.surfaceSunGold,
                borderRadius: BorderRadius.circular(16),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    deal.discountBadge ?? 'SATS DEAL',
                    style: const TextStyle(
                      fontSize: 11,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.surfaceEspresso,
                    ),
                  ),
                  const SizedBox(height: 3),
                  Text(
                    deal.body,
                    style: const TextStyle(
                      fontSize: 12.5,
                      color: KijijiTokens.inkPrimary,
                    ),
                  ),
                ],
              ),
            );
          }),
        ],
        if (listings.isNotEmpty) _buildListingsSection(listings, profile),
      ],
    );
  }
}
