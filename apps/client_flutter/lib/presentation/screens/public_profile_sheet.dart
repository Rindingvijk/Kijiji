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
import '../theme.dart';
import '../widgets/rounded_sheet.dart';
import 'bitcoin_amount_sheet.dart';

enum _ProfileOverflowAction {
  copyProfileId,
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
  String zapScope = 'LOCAL_COMMUNITY',
  String? zapOriginScope,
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
        zapScope: zapScope,
        zapOriginScope: zapOriginScope,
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
    this.zapScope = 'LOCAL_COMMUNITY',
    this.zapOriginScope,
  });

  final AppRuntimeFacade facade;
  final String initialPubkey;
  final ValueChanged<UserProfileModel> onMessageProfile;
  final ValueChanged<UserProfileModel>? onPayProfile;
  final ValueChanged<UserProfileModel> onReportProfile;
  final VoidCallback onFollowChanged;
  final String zapScope;
  final String? zapOriginScope;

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

  final DraggableScrollableController _sheetController =
      DraggableScrollableController();
  final List<String> _profileHistory = <String>[];
  final List<DateTime> _recentFollowTaps = <DateTime>[];

  late String _currentPubkey = widget.initialPubkey;
  int _activeTab = 0; // 0 = Posts, 1 = Listings, 2 = Shop & Deals
  double _sheetExtent = _initialExtent;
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
    if (initial.isShopProfile) {
      _activeTab = 2;
    }
  }

  @override
  void didUpdateWidget(covariant PublicProfileSheet oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.initialPubkey != widget.initialPubkey) {
      _cancelCopiedTimer();
      _profileHistory.clear();
      _currentPubkey = widget.initialPubkey;
      final UserProfileModel next = _resolveProfile();
      _activeTab = next.isShopProfile ? 2 : 0;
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
    if ((clamped - _sheetExtent).abs() > 0.001) {
      setState(() {
        _sheetExtent = clamped;
      });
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
    final bool isFullScreen = _sheetExtent >= _fullScreenThreshold;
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
    final double velocity = details.primaryVelocity ?? 0.0;
    if (velocity < -250.0) {
      _animateOrJumpExtent(context, _maxExtent);
      return;
    }
    if (velocity > 250.0) {
      if (_sheetExtent < 0.72) {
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
    if (_sheetExtent >= 0.91) {
      _animateOrJumpExtent(context, _maxExtent);
    } else if (_sheetExtent <= 0.56) {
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

  UserProfileModel _resolveProfile() {
    final UserProfileModel? found =
        widget.facade.loadPublicProfile(_currentPubkey);
    if (found != null) return found;
    final String shortKey = _currentPubkey.length >= 8
        ? '${_currentPubkey.substring(0, 8)}…'
        : _currentPubkey;
    return UserProfileModel(
      pubkey: _currentPubkey,
      isShopProfile: false,
      displayName: 'Member $shortKey',
      about: 'Member of your local Bitcoin community.',
      isFollowing: widget.facade.isFollowingPubkey(_currentPubkey),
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
      _activeTab = next.isShopProfile ? 2 : 0;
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
      _activeTab = previous.isShopProfile ? 2 : 0;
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
        widget.facade.toggleFollowPubkey(profile.pubkey);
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
        Clipboard.setData(ClipboardData(text: profile.pubkey)).ignore();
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
    showBitcoinAmountSheet(
      context: rootContext,
      mode: BitcoinAmountSheetMode.profileZap,
      facade: widget.facade,
      snapshot: widget.facade.loadHomeSnapshot(),
      recipientTarget: profile.lud16 ?? profile.displayName,
      recipientDisplayName: profile.displayName,
      recipientPubkey: profile.pubkey,
      zapScope: widget.zapScope,
      zapOriginScope: widget.zapOriginScope ?? widget.zapScope,
      initialAmountSats: 1500,
      payoutTargetChangedRecently: profile.payoutTargetChangedRecently,
      relayPayoutTargetUpdatedAtUnix: profile.payoutTargetUpdatedAtUnix,
      onStateChanged: widget.onFollowChanged,
    ).ignore();
  }

  @override
  Widget build(BuildContext context) {
    final UserProfileModel profile = _resolveProfile();
    final bool isFollowing = widget.facade.isFollowingPubkey(profile.pubkey);
    final UserProfileModel? linkedProfile =
        widget.facade.loadVerifiedLinkedProfile(profile);

    final List<TownsquarePostItem> allPosts = <TownsquarePostItem>[
      ...widget.facade.loadTownsquareFeed(scope: TownsquareScope.community),
      ...widget.facade.loadTownsquareFeed(scope: TownsquareScope.international),
    ];
    final List<TownsquarePostItem> authorPosts = allPosts
        .where(
          (TownsquarePostItem p) =>
              p.authorPubkey != null && p.authorPubkey!.trim().isNotEmpty
                  ? p.authorPubkey == profile.pubkey
                  : p.authorName.toLowerCase() ==
                      profile.displayName.toLowerCase(),
        )
        .toList();

    final List<MarketProductItem> listings = widget.facade
        .loadMarketProducts()
        .where(
          (MarketProductItem item) =>
              item.merchantPubkey != null &&
                      item.merchantPubkey!.trim().isNotEmpty
                  ? item.merchantPubkey == profile.pubkey
                  : item.merchantName.toLowerCase() ==
                      profile.displayName.toLowerCase(),
        )
        .toList();

    final Color bannerBg = profile.isShopProfile
        ? BitcoinBabiesTokens.surfaceSunGold
        : (profile.bannerColorHex ==
                BitcoinBabiesTokens.surfaceSunGold.toARGB32()
            ? BitcoinBabiesTokens.surfaceEspresso
            : Color(profile.bannerColorHex));
    final bool hasCustomBannerImage = profile.bannerBytes != null ||
        (profile.bannerAssetPath != null &&
            profile.bannerAssetPath!.startsWith('assets/'));
    final bool isLightCover = profile.isShopProfile && !hasCustomBannerImage;

    final double expandProgress =
        ((_sheetExtent - _initialExtent) / (_maxExtent - _initialExtent))
            .clamp(0.0, 1.0);
    final double dynamicTopRadius =
        BitcoinBabiesTokens.sheetTopRadius * (1.0 - expandProgress);
    final bool isFullScreen = _sheetExtent >= _fullScreenThreshold;
    final double padTop = MediaQuery.paddingOf(context).top;
    final double viewPadTop = MediaQuery.viewPaddingOf(context).top;
    final double topSafe = viewPadTop > padTop ? viewPadTop : padTop;
    final double effectiveTopSafe = topSafe * expandProgress;
    final double coverHeight = 96.0 + effectiveTopSafe;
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
          snap: true,
          snapSizes: const <double>[_initialExtent, _maxExtent],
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
                        physics: const ClampingScrollPhysics(),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            _buildHeroTransitionHeader(
                              context: layoutContext,
                              profile: profile,
                              isFollowing: isFollowing,
                              bannerBg: bannerBg,
                              isLightCover: isLightCover,
                              coverHeight: coverHeight,
                              effectiveTopSafe: effectiveTopSafe,
                              avatarSize: avatarSize,
                              avatarGap: avatarGap,
                              compact: compact,
                              largeText: largeText,
                            ),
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
                                    crossAxisAlignment:
                                        WrapCrossAlignment.center,
                                    children: <Widget>[
                                      _buildFollowButton(
                                        profile: profile,
                                        isFollowing: isFollowing,
                                        compact: compact,
                                        allowFlex: false,
                                      ),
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
                                    MediaQuery.viewPaddingOf(layoutContext)
                                        .bottom +
                                    24,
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
                                      profile
                                          .payoutTargetChangedRecently) ...<Widget>[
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
                                        color: BitcoinBabiesTokens.inkSecondary,
                                      ),
                                    ),
                                  ],
                                  if (linkedProfile != null) ...<Widget>[
                                    const SizedBox(height: 10),
                                    _buildVerifiedLinkedRow(linkedProfile),
                                  ],
                                  const SizedBox(height: 12),
                                  _buildContextTabs(profile),
                                  const SizedBox(height: 12),
                                  if (_activeTab == 0)
                                    _buildPostsSection(authorPosts)
                                  else if (_activeTab == 1)
                                    _buildListingsSection(listings, profile)
                                  else if (_activeTab == 2 &&
                                      profile.isShopProfile)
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
        ),
      ),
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
        ? BitcoinBabiesTokens.surfaceEspresso.withValues(alpha: 0.38)
        : BitcoinBabiesTokens.surfaceCardWhite.withValues(alpha: 0.88);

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
                icon: Icons.arrow_back,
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
                      ? Icons.close_fullscreen_outlined
                      : Icons.open_in_full_outlined,
                  tooltip: expandLabel,
                  semanticLabel: expandLabel,
                  onPressed: () => _toggleFullScreen(context),
                ),
                if (showCloseButton) ...<Widget>[
                  const SizedBox(width: 4),
                  _buildOverlayCircleButton(
                    key: const Key('public_profile_close_btn'),
                    icon: Icons.close,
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
    required IconData icon,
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
                    color: BitcoinBabiesTokens.surfaceCardWhite
                        .withValues(alpha: 0.90),
                    shape: BoxShape.circle,
                    boxShadow: BitcoinBabiesTokens.cardShadow,
                  ),
                  child: Icon(
                    icon,
                    size: iconSize,
                    color: BitcoinBabiesTokens.surfaceEspresso,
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
                          : (profile.bannerAssetPath != null &&
                                  profile.bannerAssetPath!.startsWith('assets/')
                              ? Opacity(
                                  opacity: 0.25,
                                  child: Image.asset(
                                    profile.bannerAssetPath!,
                                    fit: BoxFit.cover,
                                  ),
                                )
                              : const SizedBox.shrink()),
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
                                  BitcoinBabiesTokens.surfaceEspresso
                                      .withValues(alpha: 0.22),
                                  BitcoinBabiesTokens.surfaceEspresso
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
                color: BitcoinBabiesTokens.surfaceCardWhite,
              ),
            ],
          ),
          PositionedDirectional(
            start: 16.0,
            top: coverHeight - 28.0,
            child: Container(
              width: avatarSize,
              height: avatarSize,
              padding: const EdgeInsets.all(3),
              decoration: const BoxDecoration(
                color: BitcoinBabiesTokens.surfaceCardWhite,
                shape: BoxShape.circle,
                boxShadow: BitcoinBabiesTokens.cardShadow,
              ),
              child: ClipOval(
                child: Container(
                  color: BitcoinBabiesTokens.surfacePaper,
                  child: profile.pictureBytes != null
                      ? Image.memory(
                          profile.pictureBytes!,
                          key: const Key('public_profile_avatar_memory_image'),
                          fit: BoxFit.cover,
                          gaplessPlayback: true,
                        )
                      : (profile.pictureAssetPath != null &&
                              profile.pictureAssetPath!.startsWith('assets/')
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
                                  color: BitcoinBabiesTokens.inkPrimary,
                                ),
                              ),
                            )),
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
                  SizedBox(width: compact ? 4.0 : 6.0),
                  _buildMessageButton(
                    context: context,
                    profile: profile,
                    compact: compact,
                  ),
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
                      ? BitcoinBabiesTokens.statusPositiveTint
                      : BitcoinBabiesTokens.surfaceCardWhite,
                  borderRadius: BorderRadius.circular(999),
                  border: Border.all(
                    color: isFollowing
                        ? BitcoinBabiesTokens.statusPositive
                            .withValues(alpha: 0.35)
                        : BitcoinBabiesTokens.surfaceCappuccino,
                    width: 1.0,
                  ),
                ),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    if (!compact && isFollowing) ...<Widget>[
                      const Icon(
                        Icons.check,
                        size: 13,
                        color: BitcoinBabiesTokens.statusPositive,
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
                              ? BitcoinBabiesTokens.statusPositive
                              : BitcoinBabiesTokens.inkPrimary,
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

  Widget _buildMessageButton({
    required BuildContext context,
    required UserProfileModel profile,
    required bool compact,
  }) {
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
                    color: BitcoinBabiesTokens.surfaceCardWhite,
                    shape: BoxShape.circle,
                    border: Border.all(
                      color: BitcoinBabiesTokens.surfaceCappuccino,
                      width: 1.0,
                    ),
                  ),
                  child: Icon(
                    Icons.mail_outline,
                    size: compact ? 17.0 : 18.0,
                    color: BitcoinBabiesTokens.surfaceEspresso,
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
                  color: BitcoinBabiesTokens.accentBitcoin,
                  borderRadius: BorderRadius.circular(999),
                ),
                alignment: Alignment.center,
                child: FittedBox(
                  fit: BoxFit.scaleDown,
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      Icon(
                        Icons.bolt,
                        size: compact ? 14.0 : 15.0,
                        color: BitcoinBabiesTokens.surfaceEspresso,
                      ),
                      const SizedBox(width: 2),
                      Text(
                        label,
                        maxLines: 1,
                        softWrap: false,
                        style: TextStyle(
                          fontSize: compact ? 11.5 : 12.5,
                          fontWeight: FontWeight.w800,
                          color: BitcoinBabiesTokens.surfaceEspresso,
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
        color: BitcoinBabiesTokens.surfaceCardWhite,
        elevation: 4,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(16),
          side: const BorderSide(
            color: BitcoinBabiesTokens.hairlineWarm,
            width: 1.0,
          ),
        ),
        onSelected: (_ProfileOverflowAction action) =>
            _handleOverflowAction(context, profile, action),
        itemBuilder: (BuildContext menuContext) =>
            <PopupMenuEntry<_ProfileOverflowAction>>[
          const PopupMenuItem<_ProfileOverflowAction>(
            key: Key('public_profile_copy_npub_btn'),
            value: _ProfileOverflowAction.copyProfileId,
            height: 48.0,
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                Icon(
                  Icons.copy_outlined,
                  size: 18,
                  color: BitcoinBabiesTokens.inkPrimary,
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
                      color: BitcoinBabiesTokens.inkPrimary,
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
                Icon(
                  Icons.flag_outlined,
                  size: 18,
                  color: BitcoinBabiesTokens.statusDanger,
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
                      color: BitcoinBabiesTokens.statusDanger,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ],
        child: SizedBox(
          width: slotWidth,
          height: 44.0,
          child: Center(
            child: Container(
              width: circleSize,
              height: circleSize,
              decoration: BoxDecoration(
                color: BitcoinBabiesTokens.surfaceCardWhite,
                shape: BoxShape.circle,
                border: Border.all(
                  color: BitcoinBabiesTokens.surfaceCappuccino,
                  width: 1.0,
                ),
              ),
              child: const Icon(
                Icons.more_horiz,
                size: 18,
                color: BitcoinBabiesTokens.surfaceEspresso,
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
            color: BitcoinBabiesTokens.inkPrimary,
          ),
        ),
        Container(
          key: const Key('public_profile_role_badge'),
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
          decoration: BoxDecoration(
            color: profile.isShopProfile
                ? BitcoinBabiesTokens.surfaceSunGold
                : BitcoinBabiesTokens.surfacePaper,
            borderRadius: BorderRadius.circular(999),
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              if (profile.isShopProfile) ...<Widget>[
                const Icon(
                  Icons.verified_outlined,
                  size: 13,
                  color: BitcoinBabiesTokens.surfaceEspresso,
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
                        ? BitcoinBabiesTokens.inkPrimary
                        : BitcoinBabiesTokens.inkSecondary,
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
              const Icon(
                Icons.location_city_outlined,
                size: 13,
                color: BitcoinBabiesTokens.inkMuted,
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
                    color: BitcoinBabiesTokens.inkSecondary,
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
                color: BitcoinBabiesTokens.inkMuted,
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
                            const Icon(
                              Icons.bolt,
                              size: 13,
                              color: BitcoinBabiesTokens.accentBitcoin,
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
                                      ? BitcoinBabiesTokens.statusPositive
                                      : BitcoinBabiesTokens.inkSecondary,
                                ),
                              ),
                            ),
                            const SizedBox(width: 4),
                            Icon(
                              _copiedLud16
                                  ? Icons.check_circle_outline
                                  : Icons.copy_outlined,
                              size: 12,
                              color: _copiedLud16
                                  ? BitcoinBabiesTokens.statusPositive
                                  : BitcoinBabiesTokens.inkMuted,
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
          color: BitcoinBabiesTokens.statusCautionTint,
          borderRadius: BorderRadius.circular(12),
        ),
        child: const Row(
          children: <Widget>[
            Icon(
              Icons.gpp_maybe_outlined,
              size: 16,
              color: BitcoinBabiesTokens.statusCaution,
            ),
            SizedBox(width: 6),
            Expanded(
              child: Text(
                '72-Hour Safety Notice: This shop changed its payment address recently.',
                style: TextStyle(
                  fontSize: 11.5,
                  fontWeight: FontWeight.w700,
                  color: BitcoinBabiesTokens.statusCaution,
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
          color: BitcoinBabiesTokens.statusDangerTint,
          borderRadius: BorderRadius.circular(12),
        ),
        child: Row(
          children: <Widget>[
            const Icon(
              Icons.error_outline,
              size: 16,
              color: BitcoinBabiesTokens.statusDanger,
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
                      color: BitcoinBabiesTokens.statusDanger,
                    ),
                  ),
                  if (_errorTraceId != null && _errorTraceId!.isNotEmpty)
                    Directionality(
                      textDirection: TextDirection.ltr,
                      child: Text(
                        'trace_id: $_errorTraceId',
                        style: const TextStyle(
                          fontSize: 11,
                          color: BitcoinBabiesTokens.inkSecondary,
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
          color: BitcoinBabiesTokens.statusCautionTint,
          borderRadius: BorderRadius.circular(12),
        ),
        child: const Row(
          children: <Widget>[
            Icon(
              Icons.hourglass_empty_outlined,
              size: 16,
              color: BitcoinBabiesTokens.statusCaution,
            ),
            SizedBox(width: 6),
            Expanded(
              child: Text(
                'Please wait a moment before trying again.',
                style: TextStyle(
                  fontSize: 11.5,
                  fontWeight: FontWeight.w700,
                  color: BitcoinBabiesTokens.statusCaution,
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
          ? BitcoinBabiesTokens.surfaceSunGold
          : BitcoinBabiesTokens.surfacePaper,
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
                Icon(
                  linkedProfile.isShopProfile
                      ? Icons.storefront_outlined
                      : Icons.person_outline,
                  size: 17,
                  color: BitcoinBabiesTokens.surfaceEspresso,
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
                            color: BitcoinBabiesTokens.inkSecondary,
                          ),
                        ),
                        TextSpan(
                          text: linkedProfile.displayName,
                          style: const TextStyle(
                            fontSize: 12.5,
                            fontWeight: FontWeight.w800,
                            color: BitcoinBabiesTokens.inkPrimary,
                          ),
                        ),
                      ],
                    ),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
                const SizedBox(width: 4),
                const Icon(
                  Icons.chevron_right,
                  size: 18,
                  color: BitcoinBabiesTokens.surfaceEspresso,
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
        color: BitcoinBabiesTokens.surfacePaper,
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
          _buildTabPill(
            key: const Key('public_profile_tab_listings'),
            label: 'Listings',
            selected: _activeTab == 1,
            onTap: () => setState(() => _activeTab = 1),
          ),
          if (profile.isShopProfile)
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
              ? BitcoinBabiesTokens.surfaceEspresso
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
                          ? BitcoinBabiesTokens.surfaceCardWhite
                          : BitcoinBabiesTokens.inkSecondary,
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
            color: BitcoinBabiesTokens.inkSecondary,
          ),
        ),
      );
    }
    return Column(
      children: posts.map((TownsquarePostItem post) {
        return Container(
          width: double.infinity,
          margin: const EdgeInsets.only(bottom: 8),
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: BitcoinBabiesTokens.surfaceEditorialTint,
            borderRadius: BorderRadius.circular(16),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                post.body,
                style: const TextStyle(
                  fontSize: 12.5,
                  height: 1.4,
                  color: BitcoinBabiesTokens.inkPrimary,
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
                      color: BitcoinBabiesTokens.inkMuted,
                    ),
                  ),
                  const ExcludeSemantics(
                    child: Text(
                      '·',
                      style: TextStyle(
                        fontSize: 11,
                        fontWeight: FontWeight.w700,
                        color: BitcoinBabiesTokens.inkMuted,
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
                        color: BitcoinBabiesTokens.inkMuted,
                      ),
                    ),
                  ),
                ],
              ),
            ],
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
            color: BitcoinBabiesTokens.inkSecondary,
          ),
        ),
      );
    }
    return Column(
      children: listings.map((MarketProductItem item) {
        return Container(
          width: double.infinity,
          margin: const EdgeInsets.only(bottom: 8),
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: BitcoinBabiesTokens.surfaceEditorialTint,
            borderRadius: BorderRadius.circular(16),
          ),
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
                        color: BitcoinBabiesTokens.inkPrimary,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Directionality(
                      textDirection: TextDirection.ltr,
                      child: Text(
                        item.category != null && item.category!.isNotEmpty
                            ? '${formatGroupedInt(item.priceSats)} sats · ${item.category}'
                            : '${formatGroupedInt(item.priceSats)} sats',
                        style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w700,
                          color: BitcoinBabiesTokens.inkSecondary,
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
                        ? BitcoinBabiesTokens.surfaceSunGold
                        : BitcoinBabiesTokens.surfacePaper,
                    border: item.isVerifiedMerchantDiscount
                        ? null
                        : Border.all(
                            color: BitcoinBabiesTokens.accentBitcoin,
                            width: 1,
                          ),
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: Text(
                    item.discountTag!,
                    style: const TextStyle(
                      fontSize: 10.5,
                      fontWeight: FontWeight.w800,
                      color: BitcoinBabiesTokens.inkPrimary,
                    ),
                  ),
                ),
              ],
            ],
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

    if (discounts.isEmpty && listings.isEmpty) {
      return const Padding(
        padding: EdgeInsets.symmetric(vertical: 12),
        child: Text(
          'No active shop deals or listings right now.',
          style: TextStyle(
            fontSize: 12.5,
            color: BitcoinBabiesTokens.inkSecondary,
          ),
        ),
      );
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        if (discounts.isNotEmpty) ...<Widget>[
          const Text(
            'ACTIVE DEALS',
            style: TextStyle(
              fontSize: 10.5,
              fontWeight: FontWeight.w800,
              letterSpacing: 0.7,
              color: BitcoinBabiesTokens.inkMuted,
            ),
          ),
          const SizedBox(height: 6),
          ...discounts.map((TownsquarePostItem deal) {
            return Container(
              width: double.infinity,
              margin: const EdgeInsets.only(bottom: 8),
              padding: const EdgeInsets.all(11),
              decoration: BoxDecoration(
                color: BitcoinBabiesTokens.surfaceSunGold,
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
                      color: BitcoinBabiesTokens.surfaceEspresso,
                    ),
                  ),
                  const SizedBox(height: 3),
                  Text(
                    deal.body,
                    style: const TextStyle(
                      fontSize: 12.5,
                      color: BitcoinBabiesTokens.inkPrimary,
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
