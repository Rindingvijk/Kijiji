/// Unified Clickable Public Profile Viewer (`kind: 0`) for BOTH Community Members & Merchants.
///
/// Features:
/// - Cover banner + overlapping Avatar + Role Badge + copyable `lud16` & short `npub`
/// - Bio (`about`) + Zero-GPS neighborhood + reciprocal Shop ↔ Owner jump card
/// - Strictly outlined vector action bar (ZERO emojis!): `Follow/Following`, `Message`, `Zap / Pay`, `Report`
/// - Bottom context tabs: `Posts`, `Listings`, and `Shop & Deals` (on Shop profiles with prominent `Pay Shop` CTA)
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `lib/core/security/`, or `rust_ffi_runtime_facade.dart`.

import 'package:flutter/services.dart' show Clipboard, ClipboardData;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';
import '../widgets/rounded_sheet.dart';
import 'bitcoin_amount_sheet.dart';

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
  return showRoundedCommunitySheet<void>(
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
  late String _currentPubkey = widget.initialPubkey;
  int _activeTab = 0; // 0 = Posts, 1 = Listings, 2 = Shop & Deals
  bool _copiedLud16 = false;
  bool _copiedNpub = false;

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
    setState(() {
      _currentPubkey = targetPubkey;
      final UserProfileModel next = _resolveProfile();
      _activeTab = next.isShopProfile ? 2 : 0;
      _copiedLud16 = false;
      _copiedNpub = false;
    });
  }

  void _openProfilePayOrZap(BuildContext context, UserProfileModel profile) {
    final NavigatorState nav = Navigator.of(context);
    final BuildContext rootContext = nav.context;
    nav.pop();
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
  void initState() {
    super.initState();
    final UserProfileModel initial = _resolveProfile();
    if (initial.isShopProfile) {
      _activeTab = 2;
    }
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
              p.authorPubkey == profile.pubkey ||
              p.authorName.toLowerCase() == profile.displayName.toLowerCase(),
        )
        .toList();

    final List<MarketProductItem> listings = widget.facade
        .loadMarketProducts()
        .where(
          (MarketProductItem item) =>
              item.merchantPubkey == profile.pubkey ||
              item.merchantName.toLowerCase() ==
                  profile.displayName.toLowerCase(),
        )
        .toList();

    final Color bannerBg = profile.isShopProfile
        ? BitcoinBabiesTokens.surfaceSunGold
        : Color(profile.bannerColorHex);

    return RoundedSheetFrame(
      key: const Key('public_profile_sheet'),
      showDragHandle: false,
      showCloseButton: false,
      showHeaderDivider: false,
      bodyPadding: EdgeInsets.fromLTRB(
        0,
        0,
        0,
        MediaQuery.viewInsetsOf(context).bottom + 24,
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          // Cover Banner + Overlapping Avatar (clipped cleanly inside RoundedSheetFrame 28px radius!)
          Stack(
            clipBehavior: Clip.none,
            children: <Widget>[
              Container(
                height: 96,
                width: double.infinity,
                decoration: BoxDecoration(
                  color: bannerBg,
                  borderRadius: const BorderRadius.vertical(
                    top: Radius.circular(BitcoinBabiesTokens.sheetTopRadius),
                  ),
                ),
                clipBehavior: Clip.antiAlias,
                child: profile.bannerBytes != null
                    ? Image.memory(
                        profile.bannerBytes!,
                        key: const Key('public_profile_banner_memory_image'),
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
                        : null),
              ),
              Positioned(
                top: 8,
                right: 8,
                child: Material(
                  color: BitcoinBabiesTokens.surfaceCardWhite
                      .withValues(alpha: 0.9),
                  shape: const CircleBorder(),
                  child: IconButton(
                    key: const Key('public_profile_close_btn'),
                    tooltip: 'Close',
                    constraints:
                        const BoxConstraints(minWidth: 40, minHeight: 40),
                    padding: EdgeInsets.zero,
                    icon: const Icon(
                      Icons.close,
                      size: 19,
                      color: BitcoinBabiesTokens.surfaceEspresso,
                    ),
                    onPressed: () => Navigator.of(context).pop(),
                  ),
                ),
              ),
              Positioned(
                left: 18,
                bottom: -26,
                child: Container(
                  width: 64,
                  height: 64,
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
                              key: const Key(
                                'public_profile_avatar_memory_image',
                              ),
                              fit: BoxFit.cover,
                              gaplessPlayback: true,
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
                                      color: BitcoinBabiesTokens.inkPrimary,
                                    ),
                                  ),
                                )),
                    ),
                  ),
                ),
              ),
            ],
          ),
            const SizedBox(height: 34),

            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 18),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    profile.displayName,
                    key: const Key('public_profile_name'),
                    style: const TextStyle(
                      fontSize: 18,
                      fontWeight: FontWeight.w800,
                      color: BitcoinBabiesTokens.inkPrimary,
                    ),
                  ),
                  const SizedBox(height: 6),
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: <Widget>[
                      Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 9,
                          vertical: 4,
                        ),
                        decoration: BoxDecoration(
                          color: profile.isShopProfile
                              ? BitcoinBabiesTokens.surfaceSunGold
                              : BitcoinBabiesTokens.surfacePaper,
                          borderRadius: BorderRadius.circular(999),
                        ),
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            Icon(
                              profile.isShopProfile
                                  ? Icons.verified_outlined
                                  : Icons.badge_outlined,
                              size: 13,
                              color: BitcoinBabiesTokens.surfaceEspresso,
                            ),
                            const SizedBox(width: 4),
                            Flexible(
                              child: Text(
                                profile.roleBadge,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                  fontSize: 11,
                                  fontWeight: FontWeight.w800,
                                  color: BitcoinBabiesTokens.inkPrimary,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                      if (profile.neighborhoodLabel != null &&
                          profile.neighborhoodLabel!.isNotEmpty)
                        Container(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 9,
                            vertical: 4,
                          ),
                          decoration: BoxDecoration(
                            color: BitcoinBabiesTokens.surfaceEditorialTint,
                            borderRadius: BorderRadius.circular(999),
                          ),
                          child: Row(
                            mainAxisSize: MainAxisSize.min,
                            children: <Widget>[
                              const Icon(
                                Icons.location_city_outlined,
                                size: 13,
                                color: BitcoinBabiesTokens.inkSecondary,
                              ),
                              const SizedBox(width: 4),
                              Flexible(
                                child: Text(
                                  profile.neighborhoodLabel!,
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontSize: 11,
                                    fontWeight: FontWeight.w700,
                                    color: BitcoinBabiesTokens.inkSecondary,
                                  ),
                                ),
                              ),
                            ],
                          ),
                        ),
                    ],
                  ),
                  if (profile.isShopProfile &&
                      profile.payoutTargetChangedRecently) ...<Widget>[
                    const SizedBox(height: 8),
                    Container(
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
                  ],
                  const SizedBox(height: 8),

                  // Copyable lud16 & short npub chips (LTR isolated)
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: <Widget>[
                      if (profile.lud16 != null && profile.lud16!.isNotEmpty)
                        InkWell(
                          key: const Key('public_profile_lud16'),
                          onTap: () {
                            Clipboard.setData(
                              ClipboardData(text: profile.lud16!),
                            ).ignore();
                            setState(() => _copiedLud16 = true);
                          },
                          borderRadius: BorderRadius.circular(999),
                          child: Container(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 9,
                              vertical: 5,
                            ),
                            decoration: BoxDecoration(
                              color: BitcoinBabiesTokens.surfacePaper,
                              borderRadius: BorderRadius.circular(999),
                            ),
                            child: Row(
                              mainAxisSize: MainAxisSize.min,
                              children: <Widget>[
                                const Icon(
                                  Icons.bolt_outlined,
                                  size: 13,
                                  color: BitcoinBabiesTokens.accentBitcoin,
                                ),
                                const SizedBox(width: 4),
                                Flexible(
                                  child: Directionality(
                                    textDirection: TextDirection.ltr,
                                    child: Text(
                                      _copiedLud16 ? 'Copied!' : profile.lud16!,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: const TextStyle(
                                        fontSize: 11.5,
                                        fontFamily: 'monospace',
                                        fontWeight: FontWeight.w700,
                                        color: BitcoinBabiesTokens.inkPrimary,
                                      ),
                                    ),
                                  ),
                                ),
                                const SizedBox(width: 4),
                                const Icon(
                                  Icons.copy_outlined,
                                  size: 12,
                                  color: BitcoinBabiesTokens.inkMuted,
                                ),
                              ],
                            ),
                          ),
                        ),
                      InkWell(
                        key: const Key('public_profile_npub'),
                        onTap: () {
                          Clipboard.setData(
                            ClipboardData(text: profile.pubkey),
                          ).ignore();
                          setState(() => _copiedNpub = true);
                        },
                        borderRadius: BorderRadius.circular(999),
                        child: Container(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 9,
                            vertical: 5,
                          ),
                          decoration: BoxDecoration(
                            color: BitcoinBabiesTokens.surfaceEditorialTint,
                            borderRadius: BorderRadius.circular(999),
                          ),
                          child: Row(
                            mainAxisSize: MainAxisSize.min,
                            children: <Widget>[
                              Flexible(
                                child: Directionality(
                                  textDirection: TextDirection.ltr,
                                  child: Text(
                                    _copiedNpub ? 'Pubkey copied' : profile.shortNpub,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(
                                      fontSize: 11,
                                      fontFamily: 'monospace',
                                      color: BitcoinBabiesTokens.inkSecondary,
                                    ),
                                  ),
                                ),
                              ),
                              const SizedBox(width: 4),
                              const Icon(
                                Icons.copy_outlined,
                                size: 12,
                                color: BitcoinBabiesTokens.inkMuted,
                              ),
                            ],
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 10),

                  if (profile.about.isNotEmpty)
                    Text(
                      profile.about,
                      style: const TextStyle(
                        fontSize: 13,
                        height: 1.42,
                        color: BitcoinBabiesTokens.inkPrimary,
                      ),
                    ),

                  // Reciprocal Linked Shop / Linked Owner Jump Card
                  if (linkedProfile != null) ...<Widget>[
                    const SizedBox(height: 10),
                    Material(
                      color: linkedProfile.isShopProfile
                          ? BitcoinBabiesTokens.surfaceSunGold
                          : BitcoinBabiesTokens.surfacePaper,
                      borderRadius: BorderRadius.circular(16),
                      child: InkWell(
                        key: const Key('public_profile_linked_card'),
                        onTap: () => _jumpToProfile(linkedProfile.pubkey),
                        borderRadius: BorderRadius.circular(16),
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
                                size: 18,
                                color: BitcoinBabiesTokens.surfaceEspresso,
                              ),
                              const SizedBox(width: 8),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: <Widget>[
                                    Text(
                                      linkedProfile.isShopProfile
                                          ? 'Verified Linked Shop'
                                          : 'Verified Shop Owner',
                                      style: const TextStyle(
                                        fontSize: 10.5,
                                        fontWeight: FontWeight.w800,
                                        color: BitcoinBabiesTokens.inkSecondary,
                                      ),
                                    ),
                                    Text(
                                      linkedProfile.displayName,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: const TextStyle(
                                        fontSize: 13.5,
                                        fontWeight: FontWeight.w800,
                                        color: BitcoinBabiesTokens.inkPrimary,
                                      ),
                                    ),
                                  ],
                                ),
                              ),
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
                  ],
                  const SizedBox(height: 12),

                  // Strictly Outlined Vector Action Bar (ZERO emojis!)
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: <Widget>[
                      OutlinedButton.icon(
                        key: const Key('public_profile_follow_btn'),
                        onPressed: () {
                          setState(() {
                            widget.facade.toggleFollowPubkey(profile.pubkey);
                          });
                          widget.onFollowChanged();
                        },
                        style: OutlinedButton.styleFrom(
                          backgroundColor: isFollowing
                              ? BitcoinBabiesTokens.statusPositiveTint
                              : BitcoinBabiesTokens.surfaceCardWhite,
                          foregroundColor: isFollowing
                              ? BitcoinBabiesTokens.statusPositive
                              : BitcoinBabiesTokens.surfaceEspresso,
                          minimumSize: const Size(44, 38),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 8,
                          ),
                        ),
                        icon: Icon(
                          isFollowing
                              ? Icons.check_circle_outline
                              : Icons.person_add_outlined,
                          size: 16,
                        ),
                        label: Text(isFollowing ? 'Following' : 'Follow'),
                      ),
                      OutlinedButton.icon(
                        key: const Key('public_profile_message_btn'),
                        onPressed: () {
                          Navigator.of(context).pop();
                          widget.onMessageProfile(profile);
                        },
                        style: OutlinedButton.styleFrom(
                          minimumSize: const Size(44, 38),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 8,
                          ),
                        ),
                        icon: const Icon(Icons.mail_outline, size: 16),
                        label: const Text('Message'),
                      ),
                      FilledButton.icon(
                        key: const Key('public_profile_pay_btn'),
                        onPressed: () => _openProfilePayOrZap(context, profile),
                        style: FilledButton.styleFrom(
                          backgroundColor: BitcoinBabiesTokens.accentBitcoin,
                          foregroundColor: BitcoinBabiesTokens.surfaceEspresso,
                          minimumSize: const Size(44, 38),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 8,
                          ),
                        ),
                        icon: const Icon(Icons.bolt_outlined, size: 16),
                        label: const Text('Zap / Pay'),
                      ),
                      IconButton(
                        key: const Key('public_profile_report_btn'),
                        tooltip: 'Report confidentially',
                        onPressed: () {
                          Navigator.of(context).pop();
                          widget.onReportProfile(profile);
                        },
                        icon: const Icon(
                          Icons.flag_outlined,
                          size: 19,
                          color: BitcoinBabiesTokens.inkSecondary,
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 14),

                  // Bottom Context Tabs: Posts | Listings | (Shop & Deals when isShopProfile)
                  Container(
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
                  ),
                  const SizedBox(height: 12),

                  if (_activeTab == 0)
                    _buildPostsSection(authorPosts)
                  else if (_activeTab == 1)
                    _buildListingsSection(listings, profile)
                  else
                    _buildShopDealsSection(listings, authorPosts, profile),
                ],
              ),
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
      child: Material(
        color: selected
            ? BitcoinBabiesTokens.surfaceEspresso
            : Colors.transparent,
        borderRadius: BorderRadius.circular(999),
        child: InkWell(
          key: key,
          onTap: onTap,
          borderRadius: BorderRadius.circular(999),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 7),
            child: Text(
              label,
              textAlign: TextAlign.center,
              maxLines: 1,
              softWrap: false,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 11.5,
                fontWeight: FontWeight.w800,
                color: selected
                    ? const Color(0xFFFFFFFF)
                    : BitcoinBabiesTokens.inkSecondary,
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
          'No Townsquare posts from this profile yet.',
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
              Text(
                '${post.timestampLabel} · ${formatGroupedInt(post.zapsSats)} sats zapped',
                style: const TextStyle(
                  fontSize: 11,
                  fontWeight: FontWeight.w700,
                  color: BitcoinBabiesTokens.inkMuted,
                ),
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

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        SizedBox(
          width: double.infinity,
          child: FilledButton.icon(
            key: const Key('public_profile_pay_shop_btn'),
            onPressed: () => _openProfilePayOrZap(context, profile),
            style: FilledButton.styleFrom(
              backgroundColor: BitcoinBabiesTokens.surfaceEspresso,
              foregroundColor: const Color(0xFFFFFFFF),
            ),
            icon: const Icon(
              Icons.bolt_outlined,
              size: 18,
              color: BitcoinBabiesTokens.accentBitcoin,
            ),
            label: Text('Pay Shop · ${profile.lud16 ?? profile.displayName}'),
          ),
        ),
        const SizedBox(height: 10),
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
        _buildListingsSection(listings, profile),
      ],
    );
  }
}
