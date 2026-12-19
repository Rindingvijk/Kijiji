/// Townsquare Multi-Kind Feed Body (`docs/design/DESIGN.md` v2 §3).
///
/// Rounded `22px` borderless `#FFFFFF` cards across Discount, Post/Photo, Event, and Article
/// with strictly outlined vector action bar (ZERO emojis!) and non-dismissible International banner.
/// Strictly Tier 3 (`DAG-03`): ZERO imports of `lib/core/security/` or `dart:ffi`.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/empty_state_sticker.dart';
import '../widgets/stift_icon.dart';

class TownsquareTabBody extends StatelessWidget {
  const TownsquareTabBody({
    super.key,
    required this.scope,
    required this.filter,
    this.internationalFilter = InternationalFilter.all,
    required this.language,
    required this.posts,
    required this.savedPostIds,
    required this.rsvpEventIds,
    required this.onZapPost,
    this.onLongPressZapPost,
    required this.onToggleSave,
    required this.onToggleRsvp,
    required this.onClaimDeal,
    required this.onBackToCommunity,
    this.nowUnix = 1700000300,
    this.isFollowingPubkey,
    this.onShowAllInternational,
    this.privateDms = const <PrivateDmMessage>[],
    this.onOpenProfile,
    this.onReportPost,
    this.onOpenPrivateDm,
    this.activeBlossomOriginUrl,
  });

  final TownsquareScope scope;
  final TownsquareFilter filter;
  final InternationalFilter internationalFilter;
  final AppLanguage language;
  final List<TownsquarePostItem> posts;
  final Set<String> savedPostIds;
  final Set<String> rsvpEventIds;
  final ValueChanged<String> onZapPost;
  final ValueChanged<TownsquarePostItem>? onLongPressZapPost;
  final ValueChanged<String> onToggleSave;
  final ValueChanged<String> onToggleRsvp;
  final ValueChanged<TownsquarePostItem> onClaimDeal;
  final VoidCallback onBackToCommunity;
  final int nowUnix;
  final bool Function(String pubkey)? isFollowingPubkey;
  final VoidCallback? onShowAllInternational;
  final List<PrivateDmMessage> privateDms;
  final ValueChanged<String>? onOpenProfile;
  final ValueChanged<TownsquarePostItem>? onReportPost;
  final ValueChanged<String?>? onOpenPrivateDm;
  final String? activeBlossomOriginUrl;

  String? get _allowedBlossomOrigin =>
      scope == TownsquareScope.international ? null : activeBlossomOriginUrl;

  static int _engagementScore(TownsquarePostItem p) =>
      p.zapsSats + (p.repostsCount * 100) + (p.repliesCount * 50);

  static String _initialsForName(String name) {
    final List<String> parts = name
        .trim()
        .split(RegExp(r'\s+'))
        .where((String p) => p.isNotEmpty)
        .toList();
    if (parts.isEmpty) return '?';
    if (parts.length == 1) {
      final String word = parts.first;
      return word.length >= 2
          ? word.substring(0, 2).toUpperCase()
          : word.toUpperCase();
    }
    return '${parts.first[0]}${parts[1][0]}'.toUpperCase();
  }

  static String _cleanDmInboxTime(PrivateDmMessage msg) {
    if (msg.createdAtUnix != null && msg.createdAtUnix! > 0) {
      return formatDmClockTime(msg.createdAtUnix!);
    }
    final String fallback = msg.timestampLabel.trim();
    if (fallback.isEmpty || fallback.startsWith('Unix ')) {
      return '';
    }
    return fallback;
  }

  List<TownsquarePostItem> _applyFilter() {
    if (scope == TownsquareScope.international) {
      switch (internationalFilter) {
        case InternationalFilter.all:
          return posts;
        case InternationalFilter.following:
          return posts
              .where(
                (TownsquarePostItem p) =>
                    p.authorPubkey != null &&
                    (isFollowingPubkey?.call(p.authorPubkey!) ?? false),
              )
              .toList();
        case InternationalFilter.trending:
          final List<TownsquarePostItem> sorted =
              List<TownsquarePostItem>.of(posts);
          sorted.sort(
            (TownsquarePostItem a, TownsquarePostItem b) =>
                _engagementScore(b).compareTo(_engagementScore(a)),
          );
          return sorted;
        case InternationalFilter.last24h:
          return posts
              .where(
                (TownsquarePostItem p) =>
                    p.createdAtUnix > 0 &&
                    nowUnix >= p.createdAtUnix &&
                    (nowUnix - p.createdAtUnix) <= 86400,
              )
              .toList();
      }
    }
    switch (filter) {
      case TownsquareFilter.all:
        return posts;
      case TownsquareFilter.discounts:
        return posts
            .where((TownsquarePostItem p) =>
                p.kind == TownsquarePostKind.discount)
            .toList();
      case TownsquareFilter.photos:
        return posts
            .where((TownsquarePostItem p) =>
                p.hasPhoto || p.photoAssetPath != null)
            .toList();
      case TownsquareFilter.events:
        return posts
            .where(
                (TownsquarePostItem p) => p.kind == TownsquarePostKind.event)
            .toList();
    }
  }

  @override
  Widget build(BuildContext context) {
    return Column(
      children: <Widget>[
        // Strictly non-dismissible warning banner (ZERO IconButton / close controls inside!)
        if (scope == TownsquareScope.international)
          Container(
            key: const Key('international_public_warning_banner'),
            width: double.infinity,
            color: KijijiTokens.statusCautionTint,
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
            child: Row(
              children: <Widget>[
                const KijijiStiftIcon(
                  StiftIconId.globe,
                  size: 18,
                  color: KijijiTokens.statusCaution,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    AppStrings.tabLabel(language, 'international_banner'),
                    style: const TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.statusCaution,
                    ),
                  ),
                ),
              ],
            ),
          ),
        Expanded(child: _buildFeedBody()),
      ],
    );
  }

  Widget _buildFeedBody() {
    if (scope == TownsquareScope.dms) {
      if (privateDms.isEmpty) {
        return const Center(
          child: SingleChildScrollView(
            padding: EdgeInsets.only(bottom: 100),
            child: EmptyStateStickerView(
              key: Key('townsquare_dms_empty'),
              assetPath: 'assets/stickers/direct_messages_empty.png',
              title: 'No direct messages yet',
              subtitle:
                  'Tap + to start a private conversation with neighbors or merchants.',
            ),
          ),
        );
      }

      // Group active encrypted DM threads by peerPubkey (latest message per peer)
      final Map<String, PrivateDmMessage> latestByPeer =
          <String, PrivateDmMessage>{};
      for (final PrivateDmMessage dm in privateDms) {
        latestByPeer[dm.peerPubkey] = dm;
      }
      final List<PrivateDmMessage> threads =
          latestByPeer.values.toList().reversed.toList();

      return ListView(
        padding: const EdgeInsets.fromLTRB(16, 14, 16, 116),
        children: <Widget>[
          ...threads.map((PrivateDmMessage latest) {
            final ParsedDmPaymentRequest? parsedPayment =
                parseDmPaymentRequest(latest.body);
            final String cleanTime = _cleanDmInboxTime(latest);
            final String initials = _initialsForName(latest.peerName);
            final String? pinnedPeerPictureUrl =
                AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
              latest.peerPictureUrl,
              allowedBlossomOriginUrl: _allowedBlossomOrigin,
            );
            return Padding(
              padding: const EdgeInsets.only(bottom: 10),
              child: BorderlessCard(
                key: Key('dm_thread_card_${latest.peerPubkey}'),
                padding: EdgeInsets.zero,
                child: InkWell(
                  onTap: onOpenPrivateDm != null
                      ? () => onOpenPrivateDm!(latest.peerPubkey)
                      : null,
                  child: Padding(
                    padding: const EdgeInsets.all(14),
                    child: Row(
                      children: <Widget>[
                        CircleAvatar(
                          radius: 20,
                          backgroundColor: KijijiTokens.surfacePaper,
                          child: pinnedPeerPictureUrl != null
                              ? ClipOval(
                                  child: Image.network(
                                    pinnedPeerPictureUrl,
                                    key: Key(
                                      'dm_thread_avatar_${latest.peerPubkey}',
                                    ),
                                    width: 40,
                                    height: 40,
                                    fit: BoxFit.cover,
                                    errorBuilder: (
                                      BuildContext context,
                                      Object error,
                                      StackTrace? stackTrace,
                                    ) =>
                                        Text(
                                      initials,
                                      style: const TextStyle(
                                        fontSize: 12.5,
                                        fontWeight: FontWeight.w800,
                                        color: KijijiTokens.inkPrimary,
                                      ),
                                    ),
                                  ),
                                )
                              : Text(
                                  initials,
                                  style: const TextStyle(
                                    fontSize: 12.5,
                                    fontWeight: FontWeight.w800,
                                    color: KijijiTokens.inkPrimary,
                                  ),
                                ),
                        ),
                        const SizedBox(width: 12),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              Row(
                                children: <Widget>[
                                  Expanded(
                                    child: Text(
                                      latest.peerName,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: const TextStyle(
                                        fontSize: 14,
                                        fontWeight: FontWeight.w800,
                                        color: KijijiTokens.inkPrimary,
                                      ),
                                    ),
                                  ),
                                  if (cleanTime.isNotEmpty) ...<Widget>[
                                    const SizedBox(width: 8),
                                    Text(
                                      cleanTime,
                                      key: Key(
                                        'dm_thread_time_${latest.peerPubkey}',
                                      ),
                                      maxLines: 1,
                                      softWrap: false,
                                      style: const TextStyle(
                                        fontSize: 11.5,
                                        fontWeight: FontWeight.w600,
                                        color: KijijiTokens.inkMuted,
                                        fontFeatures:
                                            KijijiTokens.tabularFigures,
                                      ),
                                    ),
                                  ],
                                ],
                              ),
                              const SizedBox(height: 3),
                              if (parsedPayment != null)
                                Row(
                                  children: <Widget>[
                                    const KijijiStiftIcon(
                                      StiftIconId.bolt,
                                      size: 14,
                                      color: KijijiTokens.accentBitcoin,
                                    ),
                                    const SizedBox(width: 4),
                                    Expanded(
                                      child: Directionality(
                                        textDirection: TextDirection.ltr,
                                        child: Text(
                                          '${latest.isOutgoing ? 'Sent request' : 'Payment request'} · ${formatGroupedInt(parsedPayment.verifiedAmountSats)} sats',
                                          maxLines: 1,
                                          overflow: TextOverflow.ellipsis,
                                          style: const TextStyle(
                                            fontSize: 12.5,
                                            fontWeight: FontWeight.w700,
                                            color: KijijiTokens.inkPrimary,
                                            fontFeatures:
                                                KijijiTokens.tabularFigures,
                                          ),
                                        ),
                                      ),
                                    ),
                                  ],
                                )
                              else
                                Text(
                                  latest.body,
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontSize: 12.5,
                                    color: KijijiTokens.inkSecondary,
                                  ),
                                ),
                            ],
                          ),
                        ),
                        const SizedBox(width: 4),
                        const KijijiStiftIcon(
                          StiftIconId.chevronRight,
                          size: 18,
                          color: KijijiTokens.inkMuted,
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            );
          }),
        ],
      );
    }

    final List<TownsquarePostItem> visible = _applyFilter();
    if (visible.isEmpty) {
      final bool isIntlFollowingEmpty =
          scope == TownsquareScope.international &&
              internationalFilter == InternationalFilter.following;
      return Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.only(bottom: 100),
          child: EmptyStateStickerView(
            assetPath: 'assets/stickers/townsquare_empty.png',
            title: isIntlFollowingEmpty
                ? 'No posts from people you follow yet'
                : 'Nothing in this filter yet',
            subtitle: isIntlFollowingEmpty
                ? 'Follow neighbors or educators to see their public international updates here.'
                : 'Switch back to All posts or share an update with neighbors.',
            ctaLabel: 'Show All Posts',
            onCtaPressed: scope == TownsquareScope.international
                ? (onShowAllInternational ?? onBackToCommunity)
                : onBackToCommunity,
          ),
        ),
      );
    }

    return ListView.separated(
      padding: const EdgeInsets.fromLTRB(16, 14, 16, 116),
      itemCount: visible.length,
      separatorBuilder: (BuildContext context, int index) =>
          const SizedBox(height: 12),
      itemBuilder: (BuildContext context, int index) {
        final TownsquarePostItem post = visible[index];
        return _buildPostCard(post);
      },
    );
  }

  Widget _buildPostCard(TownsquarePostItem post) {
    final bool isSaved = savedPostIds.contains(post.id);
    final bool isGoing = rsvpEventIds.contains(post.id);

    final Widget cardInner = Padding(
      padding: const EdgeInsets.all(15),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Expanded(
                child: InkWell(
                  key: Key('post_author_tap_${post.id}'),
                  onTap: post.authorPubkey != null && onOpenProfile != null
                      ? () => onOpenProfile!(post.authorPubkey!)
                      : null,
                  borderRadius: BorderRadius.circular(12),
                  child: Row(
                    children: <Widget>[
                      Builder(
                        builder: (BuildContext context) {
                          final String? pinnedAuthorPictureUrl =
                              AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
                            post.authorPictureUrl,
                            allowedBlossomOriginUrl: post.isInternational
                                ? null
                                : _allowedBlossomOrigin,
                          );
                          return CircleAvatar(
                            radius: 19,
                            backgroundColor: KijijiTokens.surfacePaper,
                            child: pinnedAuthorPictureUrl != null
                                ? ClipOval(
                                    child: Image.network(
                                      pinnedAuthorPictureUrl,
                                      key: Key('post_author_avatar_${post.id}'),
                                      width: 38,
                                      height: 38,
                                      fit: BoxFit.cover,
                                      errorBuilder: (
                                        BuildContext context,
                                        Object error,
                                        StackTrace? stackTrace,
                                      ) =>
                                          Text(
                                        post.authorInitials,
                                        style: const TextStyle(
                                          fontSize: 12,
                                          fontWeight: FontWeight.w800,
                                          color: KijijiTokens.inkPrimary,
                                        ),
                                      ),
                                    ),
                                  )
                                : Text(
                                    post.authorInitials,
                                    style: const TextStyle(
                                      fontSize: 12,
                                      fontWeight: FontWeight.w800,
                                      color: KijijiTokens.inkPrimary,
                                    ),
                                  ),
                          );
                        },
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              post.authorName,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 14,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.inkPrimary,
                              ),
                            ),
                            Text(
                              post.timestampLabel,
                              style: const TextStyle(
                                fontSize: 11.5,
                                color: KijijiTokens.inkMuted,
                                fontFeatures:
                                    KijijiTokens.tabularFigures,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                ),
              ),
              if (post.discountBadge != null) ...<Widget>[
                const SizedBox(width: 6),
                Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 8,
                    vertical: 4,
                  ),
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfaceSunGold,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: Text(
                    post.discountBadge!,
                    maxLines: 1,
                    softWrap: false,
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
          const SizedBox(height: 10),

          if (post.kind == TownsquarePostKind.event) ...<Widget>[
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: KijijiTokens.surfaceEditorialTint,
                borderRadius: BorderRadius.circular(16),
              ),
              child: Row(
                children: <Widget>[
                  Container(
                    width: 48,
                    padding: const EdgeInsets.symmetric(vertical: 6),
                    decoration: BoxDecoration(
                      color: KijijiTokens.surfaceEspresso,
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: Text(
                      post.eventDayBadge ?? 'SAT 14',
                      textAlign: TextAlign.center,
                      style: const TextStyle(
                        fontSize: 11,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.accentBitcoin,
                        fontFeatures: KijijiTokens.tabularFigures,
                      ),
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      post.eventMeta ?? post.eventTitle ?? '',
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  FilledButton(
                    key: Key('event_rsvp_${post.id}'),
                    onPressed: () => onToggleRsvp(post.id),
                    style: FilledButton.styleFrom(
                      backgroundColor: isGoing
                          ? KijijiTokens.statusPositive
                          : KijijiTokens.surfaceEspresso,
                      foregroundColor: const Color(0xFFFFFFFF),
                      minimumSize: const Size(44, 34),
                      padding: const EdgeInsets.symmetric(
                        horizontal: 12,
                        vertical: 6,
                      ),
                    ),
                    child: Text(
                      isGoing ? 'Going ✓' : 'Going',
                      maxLines: 1,
                      softWrap: false,
                      style: const TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 8),
          ] else if (post.kind == TownsquarePostKind.article) ...<Widget>[
            Container(
              decoration: BoxDecoration(
                color: KijijiTokens.surfaceEditorialTint,
                borderRadius: BorderRadius.circular(16),
              ),
              clipBehavior: Clip.antiAlias,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  if (post.photoAssetPath != null)
                    SizedBox(
                      width: double.infinity,
                      height: 116,
                      child: Image.asset(
                        post.photoAssetPath!,
                        fit: BoxFit.cover,
                        alignment: Alignment.topCenter,
                      ),
                    ),
                  Padding(
                    padding: const EdgeInsets.all(12),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Text(
                          post.articleMeta ?? 'ARTICLE · 4 MIN READ',
                          style: const TextStyle(
                            fontSize: 10.5,
                            fontWeight: FontWeight.w800,
                            letterSpacing: 0.6,
                            color: KijijiTokens.accentBitcoin,
                          ),
                        ),
                        const SizedBox(height: 3),
                        Text(
                          post.articleHeadline ?? '',
                          style: const TextStyle(
                            fontSize: 15,
                            fontWeight: FontWeight.w800,
                            color: KijijiTokens.inkPrimary,
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 8),
          ],

          Text(
            post.body,
            style: const TextStyle(
              fontSize: 13.5,
              height: 1.42,
              color: KijijiTokens.inkPrimary,
            ),
          ),

          if (post.kind == TownsquarePostKind.note &&
              post.photoAssetPath != null) ...<Widget>[
            const SizedBox(height: 10),
            Container(
              width: double.infinity,
              height: 120,
              decoration: BoxDecoration(
                color: KijijiTokens.surfaceEditorialTint,
                borderRadius: BorderRadius.circular(16),
              ),
              padding: const EdgeInsets.all(10),
              child: Image.asset(
                post.photoAssetPath!,
                fit: BoxFit.contain,
              ),
            ),
          ],

          if (post.kind == TownsquarePostKind.discount) ...<Widget>[
            const SizedBox(height: 10),
            Align(
              alignment: AlignmentDirectional.centerEnd,
              child: FilledButton(
                key: Key('claim_deal_${post.id}'),
                onPressed: () => onClaimDeal(post),
                style: FilledButton.styleFrom(
                  backgroundColor: KijijiTokens.surfaceEspresso,
                  foregroundColor: const Color(0xFFFFFFFF),
                  minimumSize: const Size(44, 36),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 14,
                    vertical: 6,
                  ),
                ),
                child: Text(
                  post.discountCtaLabel ?? 'Claim Deal',
                  maxLines: 1,
                  softWrap: false,
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w800,
                  ),
                ),
              ),
            ),
          ],

          const SizedBox(height: 10),
          // Strictly Outlined Vector Action Bar (ZERO emojis, zero 320px overflow!)
          Row(
            children: <Widget>[
              Expanded(
                child: Wrap(
                  spacing: 12,
                  runSpacing: 4,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: <Widget>[
                    _PostActionChip(
                      icon: StiftIconId.chatBubble,
                      label: '${post.repliesCount}',
                      onTap: () {},
                    ),
                    _PostActionChip(
                      icon: StiftIconId.repost,
                      label: '${post.repostsCount}',
                      onTap: () {},
                    ),
                    _PostActionChip(
                      key: Key('zap_post_${post.id}'),
                      icon: StiftIconId.bolt,
                      iconColor: KijijiTokens.accentBitcoin,
                      label: formatGroupedInt(post.zapsSats),
                      onTap: () => onZapPost(post.id),
                      onLongPress: onLongPressZapPost != null
                          ? () => onLongPressZapPost!(post)
                          : null,
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 4),
              if (onReportPost != null)
                InkWell(
                  key: Key('report_post_${post.id}'),
                  onTap: () => onReportPost!(post),
                  borderRadius: BorderRadius.circular(999),
                  child: const Padding(
                    padding: EdgeInsets.all(6),
                    child: KijijiStiftIcon(
                      StiftIconId.flag,
                      size: 18,
                      color: KijijiTokens.inkMuted,
                    ),
                  ),
                ),
              InkWell(
                key: Key('bookmark_post_${post.id}'),
                onTap: () => onToggleSave(post.id),
                borderRadius: BorderRadius.circular(999),
                child: Padding(
                  padding: const EdgeInsets.all(6),
                  child: KijijiStiftIcon(
                    isSaved ? StiftIconId.bookmarkCheck : StiftIconId.bookmark,
                    size: 19,
                    color: isSaved
                        ? KijijiTokens.accentBitcoin
                        : KijijiTokens.inkSecondary,
                  ),
                ),
              ),
            ],
          ),
        ],
      ),
    );

    // Merchant discount cards feature a subtle 4px Sun-Gold left accent strip (DESIGN.md v2 §3)
    if (post.kind == TownsquarePostKind.discount) {
      return BorderlessCard(
        key: Key('townsquare_card_${post.kind.name}_${post.id}'),
        padding: EdgeInsets.zero,
        child: IntrinsicHeight(
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              const SizedBox(
                width: 4,
                child: ColoredBox(color: KijijiTokens.surfaceSunGold),
              ),
              Expanded(child: cardInner),
            ],
          ),
        ),
      );
    }

    return BorderlessCard(
      key: Key('townsquare_card_${post.kind.name}_${post.id}'),
      padding: EdgeInsets.zero,
      child: cardInner,
    );
  }
}

class _PostActionChip extends StatelessWidget {
  const _PostActionChip({
    super.key,
    required this.icon,
    required this.label,
    required this.onTap,
    this.onLongPress,
    this.iconColor = KijijiTokens.inkSecondary,
  });

  final StiftIconId icon;
  final String label;
  final VoidCallback onTap;
  final VoidCallback? onLongPress;
  final Color iconColor;

  @override
  Widget build(BuildContext context) {
    return InkWell(
      onTap: onTap,
      onLongPress: onLongPress,
      borderRadius: BorderRadius.circular(999),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 6),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            KijijiStiftIcon(icon, size: 18, color: iconColor),
            const SizedBox(width: 4),
            Text(
              label,
              style: const TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w700,
                color: KijijiTokens.inkSecondary,
                fontFeatures: KijijiTokens.tabularFigures,
              ),
            ),
          ],
        ),
      ),
    );
  }
}
