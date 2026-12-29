/// Townsquare Multi-Kind Feed & Unified Chats Body (`ADR-0006` §10, `docs/design/DESIGN.md` v2 §3).
///
/// Rounded `22px` borderless `#FFFFFF` cards across Pinned Official Announcements,
/// Merchant Deals, Community Notes/Photos (1–4 photos + lightbox), Events (live RSVPs),
/// Articles, and X-style International posts (privacy-safe external media cards, `#hashtags`),
/// plus Unified `Chats` (Official Role Groups, Private E2EE Groups, Community Groups & 1-on-1 DMs).
///
/// Strictly Tier 3 (`DAG-03`): ZERO imports of `lib/core/security/`, `dart:ffi`, `dart:io`,
/// or `rust_ffi_runtime_facade.dart`. Strictly Kijiji Stift vector icons only (ZERO `Icons.*`).

import 'dart:typed_data';

import 'package:flutter/services.dart' show Clipboard, ClipboardData;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/blossom_image.dart';
import '../widgets/empty_state_sticker.dart';
import '../widgets/photo_lightbox.dart';
import '../widgets/stift_icon.dart';

enum _PostOverflowAction {
  customZap,
  sharePost,
  deleteOwn,
  pinToggle,
  stewardHide,
  reportPost,
  muteAuthor,
}

class TownsquareTabBody extends StatelessWidget {
  const TownsquareTabBody({
    super.key,
    this.facade,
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
    this.onRefreshFeed,
    this.privateDms = const <PrivateDmMessage>[],
    this.onOpenProfile,
    this.onReportPost,
    this.onOpenPrivateDm,
    this.activeBlossomOriginUrl,
    this.searchQuery = '',
    this.onTapHashtag,
    this.onClearSearch,
    this.mutedPubkeys = const <String>{},
    this.isTouristReadOnly = false,
    this.isActiveMemberTourist = false,
    this.isActiveMemberSteward = false,
    this.onOpenThread,
    this.onRepostPost,
    this.onLikePost,
    this.onSharePost,
    this.showInternationalImages = true,
    this.privateCommunityHosts = const <String>{},
    this.onDeletePost,
    this.onModeratePost,
    this.onMuteAuthor,
    this.chatGroups = const <ChatGroupModel>[],
    this.unreadCountForThread,
    this.onOpenGroupChat,
    this.onJoinGroup,
    this.zappingPostIds = const <String>{},
    this.hydratedEngagement = const <String, TownsquareNoteEngagement>{},
    this.hydratedQuotedNotes = const <String, QuotedNotePreview>{},
    this.onOpenQuotedNote,
  });

  final AppRuntimeFacade? facade;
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
  final VoidCallback? onRefreshFeed;
  final List<PrivateDmMessage> privateDms;
  final ValueChanged<String>? onOpenProfile;
  final ValueChanged<TownsquarePostItem>? onReportPost;
  final ValueChanged<String?>? onOpenPrivateDm;
  final String? activeBlossomOriginUrl;
  final String searchQuery;
  final ValueChanged<String>? onTapHashtag;
  final VoidCallback? onClearSearch;
  final Set<String> mutedPubkeys;
  final bool isTouristReadOnly;
  final bool isActiveMemberTourist;
  final bool isActiveMemberSteward;
  final ValueChanged<TownsquarePostItem>? onOpenThread;
  final ValueChanged<TownsquarePostItem>? onRepostPost;
  final ValueChanged<TownsquarePostItem>? onLikePost;
  final ValueChanged<TownsquarePostItem>? onSharePost;
  final bool showInternationalImages;
  final Set<String> privateCommunityHosts;
  final ValueChanged<TownsquarePostItem>? onDeletePost;
  final void Function(TownsquarePostItem post, String action)? onModeratePost;
  final ValueChanged<TownsquarePostItem>? onMuteAuthor;
  final List<ChatGroupModel> chatGroups;
  final int Function(String threadId)? unreadCountForThread;
  final ValueChanged<ChatGroupModel>? onOpenGroupChat;
  final ValueChanged<ChatGroupModel>? onJoinGroup;
  final Set<String> zappingPostIds;
  final Map<String, TownsquareNoteEngagement> hydratedEngagement;
  final Map<String, QuotedNotePreview> hydratedQuotedNotes;
  final ValueChanged<QuotedNotePreview>? onOpenQuotedNote;

  String? get _allowedBlossomOrigin =>
      scope == TownsquareScope.international ? null : activeBlossomOriginUrl;

  static int _engagementScore(TownsquarePostItem p) =>
      p.zapsSats +
      (p.repostsCount * 100) +
      (p.likesCount * 60) +
      (p.repliesCount * 50);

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

  String? _formatDiscountExpiryChip(int? expiresAtUnix) {
    if (expiresAtUnix == null || expiresAtUnix <= nowUnix) return null;
    final int remainingSecs = expiresAtUnix - nowUnix;
    if (remainingSecs <= 86400) {
      final int hrs = (remainingSecs / 3600).ceil().clamp(1, 24);
      return 'Ends in ${hrs}h';
    }
    final int days = (remainingSecs / 86400).ceil();
    return 'Ends in ${days}d';
  }

  bool _isSavedPost(TownsquarePostItem p) =>
      p.isSaved || savedPostIds.contains(p.id);

  bool _matchesQuery(TownsquarePostItem p, String queryLower) {
    if (queryLower.isEmpty) return true;
    final String needle =
        queryLower.startsWith('#') ? queryLower : queryLower;
    final String bodyLower = p.body.toLowerCase();
    final String authorLower = p.authorName.toLowerCase();
    final String titleLower = (p.eventTitle ?? p.articleHeadline ?? '').toLowerCase();
    final String locationLower = (p.eventLocationLabel ?? '').toLowerCase();
    final String badgeLower = (p.discountBadge ?? '').toLowerCase();
    return bodyLower.contains(needle) ||
        authorLower.contains(needle) ||
        titleLower.contains(needle) ||
        locationLower.contains(needle) ||
        badgeLower.contains(needle);
  }

  List<TownsquarePostItem> _applyFilter() {
    final String cleanQuery = searchQuery.trim().toLowerCase();
    final List<TownsquarePostItem> unmuted = posts.where((TownsquarePostItem p) {
      final String pk = (p.authorPubkey ?? '').trim().toLowerCase();
      if (pk.isNotEmpty && mutedPubkeys.contains(pk)) return false;
      if ((scope == TownsquareScope.international || p.isInternational) &&
          ExternalMediaLinkSanitizer.isUnreadableMachinePayload(p.body)) {
        return false;
      }
      return _matchesQuery(p, cleanQuery);
    }).toList();

    if (scope == TownsquareScope.international) {
      switch (internationalFilter) {
        case InternationalFilter.all:
          return unmuted;
        case InternationalFilter.following:
          return unmuted
              .where(
                (TownsquarePostItem p) =>
                    p.authorPubkey != null &&
                    (isFollowingPubkey?.call(p.authorPubkey!) ?? false),
              )
              .toList();
        case InternationalFilter.trending:
          final List<TownsquarePostItem> sorted =
              List<TownsquarePostItem>.of(unmuted);
          sorted.sort(
            (TownsquarePostItem a, TownsquarePostItem b) =>
                _engagementScore(b).compareTo(_engagementScore(a)),
          );
          return sorted;
        case InternationalFilter.last24h:
          return unmuted
              .where(
                (TownsquarePostItem p) =>
                    p.createdAtUnix > 0 &&
                    nowUnix >= p.createdAtUnix &&
                    (nowUnix - p.createdAtUnix) <= 86400,
              )
              .toList();
        case InternationalFilter.saved:
          return unmuted.where(_isSavedPost).toList();
      }
    }

    switch (filter) {
      case TownsquareFilter.all:
        if (cleanQuery.isNotEmpty) return unmuted;
        final List<TownsquarePostItem> pinned = unmuted
            .where((TownsquarePostItem p) => p.isPinned)
            .take(2)
            .toList();
        final Set<String> pinnedIds =
            pinned.map((TownsquarePostItem p) => p.id).toSet();
        final List<TownsquarePostItem> regular = unmuted
            .where((TownsquarePostItem p) => !pinnedIds.contains(p.id))
            .toList();
        return <TownsquarePostItem>[...pinned, ...regular];
      case TownsquareFilter.discounts:
        return unmuted
            .where(
              (TownsquarePostItem p) => p.kind == TownsquarePostKind.discount,
            )
            .toList();
      case TownsquareFilter.photos:
        return unmuted
            .where((TownsquarePostItem p) => p.hasAnyPhoto)
            .toList();
      case TownsquareFilter.events:
        return unmuted
            .where((TownsquarePostItem p) => p.kind == TownsquarePostKind.event)
            .toList();
      case TownsquareFilter.saved:
        return unmuted.where(_isSavedPost).toList();
    }
  }

  void _openLightbox(BuildContext context, Widget imageWidget) {
    showKijijiPhotoLightbox(
      context: context,
      customImage: imageWidget,
      dialogKey: const Key('townsquare_photo_lightbox'),
      closeButtonKey: const Key('townsquare_lightbox_close_btn'),
    ).ignore();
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
        if (scope == TownsquareScope.community && isTouristReadOnly)
          Container(
            key: const Key('townsquare_tourist_readonly_banner'),
            width: double.infinity,
            color: KijijiTokens.surfaceEditorialTint,
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
            child: const Row(
              children: <Widget>[
                KijijiStiftIcon(
                  StiftIconId.tourist,
                  size: 18,
                  color: KijijiTokens.inkPrimary,
                ),
                SizedBox(width: 8),
                Expanded(
                  child: Text(
                    'Guest view — browse Townsquare updates, events, and local shops. Join as a community member to post.',
                    style: TextStyle(
                      fontSize: 12.5,
                      fontWeight: FontWeight.w700,
                      color: KijijiTokens.inkSecondary,
                    ),
                  ),
                ),
              ],
            ),
          ),
        Expanded(child: _buildFeedBody(context)),
      ],
    );
  }

  Widget _buildChatsSectionTitle(String title, Key key) {
    return Padding(
      key: key,
      padding: const EdgeInsetsDirectional.fromSTEB(4, 8, 4, 8),
      child: Text(
        title,
        style: const TextStyle(
          fontSize: 12.5,
          fontWeight: FontWeight.w800,
          letterSpacing: 0.3,
          color: KijijiTokens.inkSecondary,
        ),
      ),
    );
  }

  Widget _buildGroupCard(ChatGroupModel grp, {bool isDiscover = false}) {
    final bool isPrivateE2ee = grp.kind == ChatGroupKind.privateE2ee;
    final bool isRole = grp.kind == ChatGroupKind.roleChannel;
    final int unread =
        unreadCountForThread?.call(grp.id) ?? grp.unreadCount;
    final String timeLabel =
        grp.lastMessageUnix != null && grp.lastMessageUnix! > 0
            ? formatDmClockTime(grp.lastMessageUnix!)
            : '';
    final String kindChipLabel = isPrivateE2ee
        ? 'E2EE'
        : (isRole ? 'Official' : 'Group');

    return Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: BorderlessCard(
        key: Key('chat_group_card_${grp.id}'),
        padding: EdgeInsets.zero,
        child: InkWell(
          onTap: isDiscover
              ? (onJoinGroup != null ? () => onJoinGroup!(grp) : null)
              : (onOpenGroupChat != null ? () => onOpenGroupChat!(grp) : null),
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Row(
              children: <Widget>[
                Container(
                  width: 40,
                  height: 40,
                  decoration: BoxDecoration(
                    color: isPrivateE2ee
                        ? KijijiTokens.surfaceEspresso
                        : (isRole
                            ? KijijiTokens.surfaceSunGold
                            : KijijiTokens.surfacePaper),
                    shape: BoxShape.circle,
                  ),
                  child: KijijiStiftIcon(
                    isPrivateE2ee
                        ? StiftIconId.padlock
                        : (isRole ? StiftIconId.userShield : StiftIconId.people),
                    size: 19,
                    color: isPrivateE2ee
                        ? KijijiTokens.accentBitcoin
                        : KijijiTokens.surfaceEspresso,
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
                              grp.name,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 14,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.inkPrimary,
                              ),
                            ),
                          ),
                          const SizedBox(width: 6),
                          Container(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 7,
                              vertical: 2,
                            ),
                            decoration: BoxDecoration(
                              color: isPrivateE2ee
                                  ? KijijiTokens.surfaceEspresso
                                  : KijijiTokens.surfacePaper,
                              borderRadius: BorderRadius.circular(999),
                            ),
                            child: Text(
                              kindChipLabel,
                              maxLines: 1,
                              softWrap: false,
                              style: TextStyle(
                                fontSize: 10,
                                fontWeight: FontWeight.w800,
                                color: isPrivateE2ee
                                    ? KijijiTokens.accentBitcoin
                                    : KijijiTokens.inkSecondary,
                              ),
                            ),
                          ),
                          if (!isDiscover && timeLabel.isNotEmpty) ...<Widget>[
                            const SizedBox(width: 6),
                            Text(
                              timeLabel,
                              maxLines: 1,
                              softWrap: false,
                              style: const TextStyle(
                                fontSize: 11,
                                fontWeight: FontWeight.w600,
                                color: KijijiTokens.inkMuted,
                                fontFeatures: KijijiTokens.tabularFigures,
                              ),
                            ),
                          ],
                        ],
                      ),
                      const SizedBox(height: 3),
                      Text(
                        isDiscover
                            ? (grp.description.isNotEmpty
                                ? '${grp.description} · ${grp.memberCount} members'
                                : '${grp.memberCount} members')
                            : (grp.lastMessagePreview ?? grp.description),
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
                const SizedBox(width: 8),
                if (isDiscover)
                  FilledButton(
                    key: Key('discover_join_group_${grp.id}'),
                    onPressed:
                        onJoinGroup != null ? () => onJoinGroup!(grp) : null,
                    style: FilledButton.styleFrom(
                      backgroundColor: KijijiTokens.surfaceEspresso,
                      foregroundColor: const Color(0xFFFFFFFF),
                      minimumSize: const Size(44, 34),
                      padding: const EdgeInsets.symmetric(
                        horizontal: 12,
                        vertical: 6,
                      ),
                    ),
                    child: const Text(
                      'Join',
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                  )
                else ...<Widget>[
                  if (unread > 0)
                    Container(
                      key: Key('chat_group_unread_${grp.id}'),
                      padding: const EdgeInsets.symmetric(
                        horizontal: 7,
                        vertical: 2,
                      ),
                      decoration: BoxDecoration(
                        color: KijijiTokens.accentBitcoin,
                        borderRadius: BorderRadius.circular(999),
                      ),
                      child: Text(
                        '$unread',
                        style: const TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.surfaceEspresso,
                          fontFeatures: KijijiTokens.tabularFigures,
                        ),
                      ),
                    ),
                  const SizedBox(width: 4),
                  Transform.flip(
                    flipX: language.isRtl,
                    child: const KijijiStiftIcon(
                      StiftIconId.chevronRight,
                      size: 18,
                      color: KijijiTokens.inkMuted,
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildChatsBody() {
    final List<ChatGroupModel> visibleGroups = isActiveMemberTourist
        ? const <ChatGroupModel>[]
        : chatGroups.where((ChatGroupModel g) => !g.isArchived).toList();
    final List<ChatGroupModel> officialGroups = visibleGroups
        .where((ChatGroupModel g) => g.kind == ChatGroupKind.roleChannel)
        .toList();
    final List<ChatGroupModel> myGroups = visibleGroups
        .where(
          (ChatGroupModel g) =>
              g.kind != ChatGroupKind.roleChannel && g.isJoined,
        )
        .toList();
    final List<ChatGroupModel> discoverGroups = visibleGroups
        .where(
          (ChatGroupModel g) =>
              g.kind == ChatGroupKind.communityNip29 &&
              g.visibility == ChatGroupVisibility.openCommunity &&
              !g.isJoined,
        )
        .toList();

    if (privateDms.isEmpty && visibleGroups.isEmpty) {
      return Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.only(bottom: 100),
          child: EmptyStateStickerView(
            key: const Key('townsquare_dms_empty'),
            assetPath: 'assets/stickers/direct_messages_empty.png',
            title: 'No chats yet',
            subtitle: isActiveMemberTourist
                ? 'Tap + to start a private conversation with verified merchants and community stewards.'
                : 'Tap + to start a private conversation or group chat with neighbors and merchants.',
          ),
        ),
      );
    }

    // Group active encrypted DM threads by peerPubkey (keep highest timestamp per peer, sorted newest-first)
    final Map<String, PrivateDmMessage> latestByPeer =
        <String, PrivateDmMessage>{};
    for (final PrivateDmMessage dm in privateDms) {
      final PrivateDmMessage? existing = latestByPeer[dm.peerPubkey];
      if (existing == null ||
          (dm.createdAtUnix ?? 0) >= (existing.createdAtUnix ?? 0)) {
        latestByPeer[dm.peerPubkey] = dm;
      }
    }
    final List<PrivateDmMessage> threads = latestByPeer.values.toList()
      ..sort(
        (PrivateDmMessage a, PrivateDmMessage b) =>
            (b.createdAtUnix ?? 0).compareTo(a.createdAtUnix ?? 0),
      );

    return ListView(
      physics: const AlwaysScrollableScrollPhysics(),
      padding: const EdgeInsetsDirectional.fromSTEB(16, 12, 16, 116),
      children: <Widget>[
        if (officialGroups.isNotEmpty) ...<Widget>[
          _buildChatsSectionTitle(
            'Official Community Groups',
            const Key('chats_section_official_groups'),
          ),
          ...officialGroups.map(_buildGroupCard),
        ],
        if (myGroups.isNotEmpty) ...<Widget>[
          _buildChatsSectionTitle(
            'My Groups',
            const Key('chats_section_my_groups'),
          ),
          ...myGroups.map(_buildGroupCard),
        ],
        if (threads.isNotEmpty) ...<Widget>[
          _buildChatsSectionTitle(
            'Direct Messages',
            const Key('chats_section_dms'),
          ),
          ...threads.map((PrivateDmMessage latest) {
            final ParsedDmPaymentRequest? parsedPayment =
                parseDmPaymentRequest(latest.body);
            final String cleanTime = _cleanDmInboxTime(latest);
            final String initials = _initialsForName(latest.peerName);
            final int unread =
                unreadCountForThread?.call(latest.peerPubkey) ?? 0;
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
                                  child: KijijiBlossomImage(
                                    key: Key(
                                      'dm_thread_avatar_${latest.peerPubkey}',
                                    ),
                                    facade: facade,
                                    imageUrl: pinnedPeerPictureUrl,
                                    allowedBlossomOriginUrl:
                                        _allowedBlossomOrigin,
                                    width: 40,
                                    height: 40,
                                    fit: BoxFit.cover,
                                    fallbackBuilder: (_) => Center(
                                      child: Text(
                                        initials,
                                        style: const TextStyle(
                                          fontSize: 12.5,
                                          fontWeight: FontWeight.w800,
                                          color: KijijiTokens.inkPrimary,
                                        ),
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
                        const SizedBox(width: 6),
                        if (unread > 0)
                          Container(
                            key: Key('dm_thread_unread_${latest.peerPubkey}'),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 7,
                              vertical: 2,
                            ),
                            decoration: BoxDecoration(
                              color: KijijiTokens.accentBitcoin,
                              borderRadius: BorderRadius.circular(999),
                            ),
                            child: Text(
                              '$unread',
                              style: const TextStyle(
                                fontSize: 11,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.surfaceEspresso,
                                fontFeatures: KijijiTokens.tabularFigures,
                              ),
                            ),
                          ),
                        const SizedBox(width: 4),
                        Transform.flip(
                          flipX: language.isRtl,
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
            );
          }),
        ],
        if (discoverGroups.isNotEmpty) ...<Widget>[
          _buildChatsSectionTitle(
            'Discover Community Groups',
            const Key('chats_section_discover_groups'),
          ),
          ...discoverGroups.map(
            (ChatGroupModel g) => _buildGroupCard(g, isDiscover: true),
          ),
        ],
      ],
    );
  }

  Widget _buildFeedBody(BuildContext context) {
    if (scope == TownsquareScope.dms) {
      return _buildChatsBody();
    }

    final List<TownsquarePostItem> visible = _applyFilter();
    if (visible.isEmpty) {
      final bool hasQuery = searchQuery.trim().isNotEmpty;
      final bool isSavedFilter = (scope == TownsquareScope.community &&
              filter == TownsquareFilter.saved) ||
          (scope == TownsquareScope.international &&
              internationalFilter == InternationalFilter.saved);
      final bool isIntlFollowingEmpty =
          scope == TownsquareScope.international &&
              internationalFilter == InternationalFilter.following;
      final bool isAllFilter = (scope == TownsquareScope.community &&
              filter == TownsquareFilter.all) ||
          (scope == TownsquareScope.international &&
              internationalFilter == InternationalFilter.all);
      final VoidCallback fallbackShowAll =
          scope == TownsquareScope.international
              ? (onShowAllInternational ?? onBackToCommunity)
              : onBackToCommunity;
      final String emptyTitle;
      final String emptySubtitle;
      final String emptyCtaLabel;
      final VoidCallback emptyOnPressed;
      if (hasQuery) {
        emptyTitle = 'No matching posts found';
        emptySubtitle = 'Try a different keyword or #hashtag.';
        emptyCtaLabel = 'Clear Search';
        emptyOnPressed = onClearSearch ?? onBackToCommunity;
      } else if (isSavedFilter) {
        emptyTitle = 'No saved posts yet';
        emptySubtitle =
            'Tap the bookmark icon on any post to keep it handy here.';
        emptyCtaLabel = 'Show All Posts';
        emptyOnPressed = fallbackShowAll;
      } else if (isIntlFollowingEmpty) {
        emptyTitle = 'No posts from people you follow yet';
        emptySubtitle =
            'Follow neighbors or educators to see their public international updates here.';
        emptyCtaLabel = 'Show All Posts';
        emptyOnPressed = fallbackShowAll;
      } else if (isAllFilter) {
        emptyTitle = scope == TownsquareScope.international
            ? 'No international posts yet'
            : 'No community posts yet';
        emptySubtitle = scope == TownsquareScope.international
            ? 'Tap Refresh to load public Nostr updates from your relays.'
            : (isActiveMemberTourist
                ? 'Tap Refresh to check for community announcements and updates.'
                : 'Tap Refresh or + to share the first update with neighbors.');
        emptyCtaLabel = 'Refresh';
        emptyOnPressed = onRefreshFeed ?? fallbackShowAll;
      } else {
        emptyTitle = 'Nothing in this filter yet';
        emptySubtitle =
            'Switch back to All posts or share an update with neighbors.';
        emptyCtaLabel = 'Show All Posts';
        emptyOnPressed = fallbackShowAll;
      }
      return Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.only(bottom: 100),
          child: EmptyStateStickerView(
            assetPath: 'assets/stickers/townsquare_empty.png',
            title: emptyTitle,
            subtitle: emptySubtitle,
            ctaLabel: emptyCtaLabel,
            onCtaPressed: emptyOnPressed,
          ),
        ),
      );
    }

    return ListView.separated(
      physics: const AlwaysScrollableScrollPhysics(),
      padding: const EdgeInsetsDirectional.fromSTEB(16, 14, 16, 116),
      itemCount: visible.length,
      separatorBuilder: (BuildContext context, int index) =>
          const SizedBox(height: 12),
      itemBuilder: (BuildContext context, int index) {
        final TownsquarePostItem post = visible[index];
        return _buildPostCard(context, post);
      },
    );
  }

  Widget _buildPhotoGallery(BuildContext context, TownsquarePostItem post) {
    final List<Widget> tiles = <Widget>[];
    for (int i = 0; i < post.photoBytesList.length; i++) {
      final Uint8List bytes = post.photoBytesList[i];
      tiles.add(
        GestureDetector(
          key: Key('post_photo_${post.id}_$i'),
          onTap: () => _openLightbox(
            context,
            Image.memory(bytes, fit: BoxFit.contain, gaplessPlayback: true),
          ),
          child: ClipRRect(
            borderRadius: BorderRadius.circular(14),
            child: Image.memory(
              bytes,
              width: 172,
              height: 126,
              fit: BoxFit.cover,
              gaplessPlayback: true,
            ),
          ),
        ),
      );
    }
    if (tiles.isEmpty && !post.isInternational && post.imageRefs.isNotEmpty) {
      for (int i = 0; i < post.imageRefs.length; i++) {
        final String rawRef = post.imageRefs[i];
        final String? pinnedUrl = AppRuntimeFacade.resolvePinnedBlossomImageUrl(
          rawRef,
          allowedBlossomOriginUrl: _allowedBlossomOrigin,
        );
        if (pinnedUrl == null) continue;
        tiles.add(
          GestureDetector(
            key: Key('post_photo_net_${post.id}_$i'),
            onTap: () => _openLightbox(
              context,
              KijijiBlossomImage(
                facade: facade,
                imageUrl: pinnedUrl,
                allowedBlossomOriginUrl: _allowedBlossomOrigin,
                fit: BoxFit.contain,
                fallbackBuilder: (_) => const SizedBox.shrink(),
              ),
            ),
            child: ClipRRect(
              borderRadius: BorderRadius.circular(14),
              child: KijijiBlossomImage(
                facade: facade,
                imageUrl: pinnedUrl,
                allowedBlossomOriginUrl: _allowedBlossomOrigin,
                width: 172,
                height: 126,
                fit: BoxFit.cover,
                fallbackBuilder: (_) => Container(
                  width: 172,
                  height: 126,
                  color: KijijiTokens.surfaceEditorialTint,
                  alignment: Alignment.center,
                  child: const KijijiStiftIcon(
                    StiftIconId.image,
                    size: 24,
                    color: KijijiTokens.inkMuted,
                  ),
                ),
              ),
            ),
          ),
        );
      }
    }
    if (tiles.isEmpty &&
        !post.isInternational &&
        post.kind != TownsquarePostKind.article &&
        post.photoAssetPath != null &&
        post.photoAssetPath!.startsWith('assets/')) {
      final String assetPath = post.photoAssetPath!;
      return Padding(
        padding: const EdgeInsets.only(top: 10),
        child: GestureDetector(
          key: Key('post_photo_asset_${post.id}'),
          onTap: () => _openLightbox(
            context,
            Image.asset(assetPath, fit: BoxFit.contain),
          ),
          child: Container(
            width: double.infinity,
            height: 120,
            decoration: BoxDecoration(
              color: KijijiTokens.surfaceEditorialTint,
              borderRadius: BorderRadius.circular(16),
            ),
            padding: const EdgeInsets.all(10),
            child: Image.asset(
              assetPath,
              fit: BoxFit.contain,
            ),
          ),
        ),
      );
    }
    if (tiles.isEmpty) return const SizedBox.shrink();
    if (tiles.length == 1) {
      return Padding(
        padding: const EdgeInsets.only(top: 10),
        child: tiles.first,
      );
    }
    return Padding(
      padding: const EdgeInsets.only(top: 10),
      child: SizedBox(
        height: 130,
        child: ListView.separated(
          scrollDirection: Axis.horizontal,
          itemCount: tiles.length,
          separatorBuilder: (_, __) => const SizedBox(width: 8),
          itemBuilder: (_, int i) => tiles[i],
        ),
      ),
    );
  }

  Widget _buildOverflowMenu(BuildContext context, TownsquarePostItem post) {
    final bool showStewardActions =
        !post.isInternational && isActiveMemberSteward;
    final bool showOwnDelete = post.isOwnPost && onDeletePost != null;
    final bool showNonOwnActions = !post.isOwnPost;
    final bool showCommunityReport =
        !post.isInternational && showNonOwnActions && onReportPost != null;

    return PopupMenuButton<_PostOverflowAction>(
      key: Key('post_more_menu_${post.id}'),
      tooltip: 'Post options',
      padding: EdgeInsets.zero,
      onSelected: (_PostOverflowAction action) {
        switch (action) {
          case _PostOverflowAction.customZap:
            onLongPressZapPost?.call(post);
          case _PostOverflowAction.sharePost:
            if (onSharePost != null) {
              onSharePost!(post);
            } else {
              final String shareLink =
                  ExternalMediaLinkSanitizer.buildShareLinkForPost(
                postId: post.id,
                isInternational: post.isInternational,
                authorPubkey: post.authorPubkey,
              );
              Clipboard.setData(ClipboardData(text: shareLink)).ignore();
              ScaffoldMessenger.maybeOf(context)
                ?..hideCurrentSnackBar()
                ..showSnackBar(
                  SnackBar(
                    key: const Key('share_post_copied_snackbar'),
                    content: Text(
                      post.isInternational
                          ? 'Link copied'
                          : 'Community post link copied',
                    ),
                    behavior: SnackBarBehavior.floating,
                  ),
                );
            }
          case _PostOverflowAction.deleteOwn:
            onDeletePost?.call(post);
          case _PostOverflowAction.pinToggle:
            onModeratePost?.call(post, post.isPinned ? 'unpin' : 'pin');
          case _PostOverflowAction.stewardHide:
            onModeratePost?.call(post, 'hide');
          case _PostOverflowAction.reportPost:
            onReportPost?.call(post);
          case _PostOverflowAction.muteAuthor:
            onMuteAuthor?.call(post);
        }
      },
      itemBuilder: (_) => <PopupMenuEntry<_PostOverflowAction>>[
        if (onLongPressZapPost != null)
          PopupMenuItem<_PostOverflowAction>(
            key: Key('post_menu_custom_zap_${post.id}'),
            value: _PostOverflowAction.customZap,
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                const KijijiStiftIcon(
                  StiftIconId.bolt,
                  size: 16,
                  color: KijijiTokens.accentBitcoinInk,
                ),
                const SizedBox(width: 8),
                Text(AppStrings.t(language, 'custom_zap')),
              ],
            ),
          ),
        PopupMenuItem<_PostOverflowAction>(
          key: Key('post_menu_share_${post.id}'),
          value: _PostOverflowAction.sharePost,
          child: const Row(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              KijijiStiftIcon(
                StiftIconId.share,
                size: 16,
                color: KijijiTokens.inkPrimary,
              ),
              SizedBox(width: 8),
              Text('Share Post'),
            ],
          ),
        ),
        if (showOwnDelete)
          PopupMenuItem<_PostOverflowAction>(
            key: Key('post_menu_delete_${post.id}'),
            value: _PostOverflowAction.deleteOwn,
            child: const Row(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                KijijiStiftIcon(
                  StiftIconId.trash,
                  size: 16,
                  color: KijijiTokens.statusDanger,
                ),
                SizedBox(width: 8),
                Text(
                  'Delete Post',
                  style: TextStyle(
                    color: KijijiTokens.statusDanger,
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ],
            ),
          ),
        if (showStewardActions && onModeratePost != null) ...<PopupMenuEntry<
            _PostOverflowAction>>[
          PopupMenuItem<_PostOverflowAction>(
            key: Key('post_menu_pin_${post.id}'),
            value: _PostOverflowAction.pinToggle,
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                const KijijiStiftIcon(
                  StiftIconId.pin,
                  size: 16,
                  color: KijijiTokens.inkPrimary,
                ),
                const SizedBox(width: 8),
                Text(post.isPinned ? 'Unpin Post' : 'Pin to Top'),
              ],
            ),
          ),
          PopupMenuItem<_PostOverflowAction>(
            key: Key('post_menu_hide_${post.id}'),
            value: _PostOverflowAction.stewardHide,
            child: const Row(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                KijijiStiftIcon(
                  StiftIconId.eyeOff,
                  size: 16,
                  color: KijijiTokens.statusDanger,
                ),
                SizedBox(width: 8),
                Text(
                  'Hide / Remove Post',
                  style: TextStyle(
                    color: KijijiTokens.statusDanger,
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ],
            ),
          ),
        ],
        if (showCommunityReport)
          PopupMenuItem<_PostOverflowAction>(
            key: Key('post_menu_report_${post.id}'),
            value: _PostOverflowAction.reportPost,
            child: const Row(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                KijijiStiftIcon(
                  StiftIconId.flag,
                  size: 16,
                  color: KijijiTokens.inkPrimary,
                ),
                SizedBox(width: 8),
                Text('Report Post'),
              ],
            ),
          ),
        if (showNonOwnActions &&
            post.authorPubkey != null &&
            onMuteAuthor != null)
          PopupMenuItem<_PostOverflowAction>(
            key: Key('post_menu_mute_${post.id}'),
            value: _PostOverflowAction.muteAuthor,
            child: const Row(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                KijijiStiftIcon(
                  StiftIconId.volumeOff,
                  size: 16,
                  color: KijijiTokens.inkPrimary,
                ),
                SizedBox(width: 8),
                Text('Mute User'),
              ],
            ),
          ),
      ],
      child: const Padding(
        padding: EdgeInsets.all(6),
        child: KijijiStiftIcon(
          StiftIconId.more,
          size: 18,
          color: KijijiTokens.inkMuted,
        ),
      ),
    );
  }

  /// Single-pass `O(n)` Markdown heading parser (`#`..`######`, zero regex
  /// backtracking — `SEC-POLISH-01` / `NB-1`).
  static String? _parseLinearMarkdownHeading(String line) {
    final String left = line.trimLeft();
    int hashes = 0;
    while (hashes < left.length &&
        hashes < 7 &&
        left.codeUnitAt(hashes) == 0x23) {
      hashes++;
    }
    if (hashes < 1 || hashes > 6 || hashes >= left.length) {
      return null;
    }
    if (left.substring(hashes, hashes + 1).trim().isNotEmpty) {
      return null;
    }
    String content = left.substring(hashes + 1).trim();
    int end = content.length;
    while (end > 0 && content.codeUnitAt(end - 1) == 0x23) {
      end--;
    }
    if (end != content.length) {
      content = content.substring(0, end).trimRight();
    }
    return content.isEmpty ? null : content;
  }

  /// Single-pass `O(n)` Markdown bullet normalizer (`- `, `* `, `+ ` -> `• `).
  static String? _formatLinearMarkdownBullet(String line) {
    final String left = line.trimLeft();
    if (left.length < 2) {
      return null;
    }
    final int marker = left.codeUnitAt(0);
    if ((marker == 0x2D || marker == 0x2A || marker == 0x2B) &&
        left.substring(1, 2).trim().isEmpty) {
      return '• ${left.substring(2).trimLeft()}';
    }
    return null;
  }

  /// Extracts a missing article headline from a leading Markdown `#`/`##`
  /// heading line (removing that line from the body so it is not duplicated)
  /// and cleans raw Markdown heading hashes (`#`/`##`/`###`) and `- `/`+ `
  /// bullets into readable plain text in strict linear `O(n)` time (`SEC-POLISH-01`).
  static ({String? headline, String body}) formatArticleHeadlineAndBody({
    required String? explicitHeadline,
    required String rawBody,
  }) {
    String? headline = explicitHeadline?.trim();
    if (headline != null && headline.isEmpty) {
      headline = null;
    }

    final List<String> rawLines = rawBody
        .replaceAll('\r\n', '\n')
        .replaceAll('\r', '\n')
        .replaceAll('\u2028', '\n')
        .replaceAll('\u2029', '\n')
        .split('\n');
    int startIdx = 0;

    if (headline == null) {
      while (startIdx < rawLines.length && rawLines[startIdx].trim().isEmpty) {
        startIdx++;
      }
      if (startIdx < rawLines.length) {
        final String? extracted =
            _parseLinearMarkdownHeading(rawLines[startIdx]);
        if (extracted != null) {
          headline = extracted;
          startIdx++;
          while (startIdx < rawLines.length &&
              rawLines[startIdx].trim().isEmpty) {
            startIdx++;
          }
        }
      }
    }

    final List<String> formattedLines = <String>[];
    bool previousBlank = false;
    for (int i = startIdx; i < rawLines.length; i++) {
      final String line = rawLines[i];
      if (line.trim().isEmpty) {
        if (formattedLines.isNotEmpty && !previousBlank) {
          formattedLines.add('');
          previousBlank = true;
        }
        continue;
      }
      previousBlank = false;
      final String? headingText = _parseLinearMarkdownHeading(line);
      if (headingText != null) {
        formattedLines.add(headingText);
        continue;
      }
      final String? bulletText = _formatLinearMarkdownBullet(line);
      if (bulletText != null) {
        formattedLines.add(bulletText.trimRight());
      } else {
        formattedLines.add(line.trimRight());
      }
    }

    return (
      headline: headline,
      body: formattedLines.join('\n').trim(),
    );
  }

  Widget _buildPostCard(BuildContext context, TownsquarePostItem post) {
    final bool isSaved = _isSavedPost(post);
    final bool isGoing = post.isGoing || rsvpEventIds.contains(post.id);
    final String? expiryChip =
        _formatDiscountExpiryChip(post.discountExpiresAtUnix);
    final List<String> hashtags =
        ExternalMediaLinkSanitizer.extractHashtags(post.body);
    final List<SanitizedExternalUrl> externalLinks = <SanitizedExternalUrl>[];
    if (post.isInternational) {
      final Set<String> seenUrls = <String>{};
      for (final String rawImg in post.externalImageUrls) {
        final SanitizedExternalUrl? u = ExternalMediaLinkSanitizer.sanitizeUrl(
          rawImg,
          blockedHosts: privateCommunityHosts,
          forceImageKind: true,
        );
        if (u != null && seenUrls.add(u.url)) {
          externalLinks.add(u);
        }
      }
      for (final SanitizedExternalUrl u in ExternalMediaLinkSanitizer.extractFromText(
        post.body,
        blockedHosts: privateCommunityHosts,
      )) {
        if (seenUrls.add(u.url)) {
          externalLinks.add(u);
        }
      }
      for (final String raw in post.externalMediaUrls) {
        final SanitizedExternalUrl? u = ExternalMediaLinkSanitizer.sanitizeUrl(
          raw,
          blockedHosts: privateCommunityHosts,
        );
        if (u != null && seenUrls.add(u.url)) {
          externalLinks.add(u);
        }
      }
    }
    final List<SanitizedExternalUrl> directExternalImages =
        (post.isInternational &&
                showInternationalImages &&
                post.photoBytesList.isEmpty)
            ? externalLinks
                .where((SanitizedExternalUrl u) => u.kind == ExternalUrlKind.image)
                .toList()
            : const <SanitizedExternalUrl>[];
    final List<SanitizedExternalUrl> externalLinkCards = post.isInternational
        ? externalLinks
            .where(
              (SanitizedExternalUrl u) => !showInternationalImages
                  ? (post.photoBytesList.isEmpty ||
                      u.kind != ExternalUrlKind.image)
                  : (u.kind != ExternalUrlKind.image),
            )
            .toList()
        : const <SanitizedExternalUrl>[];
    final Set<String> renderedImageUrls = directExternalImages
        .map((SanitizedExternalUrl u) => u.url)
        .toSet();
    final List<String> quotedIds = <String>[];
    final Set<String> seenQuotedIds = <String>{};
    for (final String qid in <String>[
      ...post.quotedEventIds,
      ...ExternalMediaLinkSanitizer.extractQuotedEventIds(post.body),
    ]) {
      final String norm = qid.trim().toLowerCase();
      if (norm.isNotEmpty && seenQuotedIds.add(norm)) {
        quotedIds.add(norm);
      }
    }
    final bool hasQuoteRef = quotedIds.isNotEmpty ||
        ExternalMediaLinkSanitizer.hasQuotedEntityToken(post.body);
    QuotedNotePreview? resolvedQuotePreview;
    TownsquarePostItem? matchedLocalQuotedPost;
    for (final String qid in quotedIds) {
      final QuotedNotePreview? hydratedQuote = hydratedQuotedNotes[qid];
      if (hydratedQuote != null) {
        resolvedQuotePreview = hydratedQuote;
        break;
      }
      for (final TownsquarePostItem candidate in posts) {
        if (candidate.id.trim().toLowerCase() == qid &&
            candidate.id != post.id) {
          matchedLocalQuotedPost = candidate;
          resolvedQuotePreview = QuotedNotePreview(
            eventId: candidate.id,
            pubkey: candidate.authorPubkey ?? '',
            authorName: candidate.authorName,
            contentPreview: candidate.body,
            createdAtUnix: candidate.createdAtUnix,
          );
          break;
        }
      }
      if (resolvedQuotePreview != null) break;
    }

    final TownsquareNoteEngagement? hydratedMetrics =
        hydratedEngagement[post.id] ??
            hydratedEngagement[post.id.trim().toLowerCase()];
    final int displayRepliesCount = hydratedMetrics != null &&
            hydratedMetrics.replyCount > post.repliesCount
        ? hydratedMetrics.replyCount
        : post.repliesCount;
    final int displayRepostsCount = hydratedMetrics != null &&
            hydratedMetrics.repostCount > post.repostsCount
        ? hydratedMetrics.repostCount
        : post.repostsCount;
    final int displayLikesCount =
        hydratedMetrics != null && hydratedMetrics.likeCount > post.likesCount
            ? hydratedMetrics.likeCount
            : post.likesCount;
    final int displayZapsSats = hydratedMetrics != null &&
            hydratedMetrics.zapTotalSats > post.zapsSats
        ? hydratedMetrics.zapTotalSats
        : post.zapsSats;

    final String rawDisplayBody = (post.isInternational || hasQuoteRef)
        ? ExternalMediaLinkSanitizer.formatReadablePostBody(
            post.body,
            renderedImageUrls: renderedImageUrls,
            stripQuoteEntities: true,
          )
        : post.body;
    final ({String? headline, String body}) articleFormatted =
        post.kind == TownsquarePostKind.article
            ? formatArticleHeadlineAndBody(
                explicitHeadline: post.articleHeadline,
                rawBody: rawDisplayBody,
              )
            : (headline: post.articleHeadline, body: rawDisplayBody);
    final String? articleHeadline = articleFormatted.headline;
    final String displayBody = articleFormatted.body;

    // Compact Pinned Official Announcement banner-card so pinned notices stay calm
    // above the fold without pushing regular feed posts off-screen!
    if (post.isPinned &&
        !post.isInternational &&
        filter == TownsquareFilter.all &&
        searchQuery.trim().isEmpty) {
      return BorderlessCard(
        key: Key('townsquare_card_${post.kind.name}_${post.id}'),
        padding: EdgeInsets.zero,
        child: IntrinsicHeight(
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              const SizedBox(
                width: 4,
                child: ColoredBox(color: KijijiTokens.surfaceEspresso),
              ),
              Expanded(
                child: InkWell(
                  key: Key('post_card_tap_${post.id}'),
                  onTap:
                      onOpenThread != null ? () => onOpenThread!(post) : null,
                  child: Padding(
                    padding: const EdgeInsetsDirectional.fromSTEB(12, 10, 8, 10),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Row(
                          children: <Widget>[
                            Flexible(
                              child: Container(
                                key: Key('pinned_post_badge_${post.id}'),
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 8,
                                  vertical: 3,
                                ),
                                decoration: BoxDecoration(
                                  color: KijijiTokens.surfaceEspresso,
                                  borderRadius: BorderRadius.circular(999),
                                ),
                                child: Row(
                                  mainAxisSize: MainAxisSize.min,
                                  children: <Widget>[
                                    const KijijiStiftIcon(
                                      StiftIconId.pin,
                                      size: 11,
                                      color: KijijiTokens.surfaceSunGold,
                                    ),
                                    const SizedBox(width: 4),
                                    Flexible(
                                      child: Text(
                                        post.kind ==
                                                TownsquarePostKind.announcement
                                            ? 'Pinned Announcement'
                                            : 'Pinned Post',
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                        style: const TextStyle(
                                          fontSize: 10,
                                          fontWeight: FontWeight.w800,
                                          color: KijijiTokens.surfaceSunGold,
                                        ),
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            ),
                            const SizedBox(width: 6),
                            Flexible(
                              child: Text(
                                post.authorName,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                  fontSize: 11.5,
                                  fontWeight: FontWeight.w700,
                                  color: KijijiTokens.inkSecondary,
                                ),
                              ),
                            ),
                            _buildOverflowMenu(context, post),
                          ],
                        ),
                        const SizedBox(height: 6),
                        Text(
                          post.body,
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 12.5,
                            height: 1.35,
                            color: KijijiTokens.inkPrimary,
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

    final Widget cardInner = Padding(
      padding: const EdgeInsets.all(15),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          if (post.isPinned || post.isAnnouncement) ...<Widget>[
            Row(
              children: <Widget>[
                Flexible(
                  child: post.isPinned
                      ? Container(
                          key: Key('pinned_post_badge_${post.id}'),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 8,
                            vertical: 3,
                          ),
                          decoration: BoxDecoration(
                            color: KijijiTokens.surfaceEspresso,
                            borderRadius: BorderRadius.circular(999),
                          ),
                          child: Row(
                            mainAxisSize: MainAxisSize.min,
                            children: <Widget>[
                              const KijijiStiftIcon(
                                StiftIconId.pin,
                                size: 12,
                                color: KijijiTokens.surfaceSunGold,
                              ),
                              const SizedBox(width: 4),
                              Flexible(
                                child: Text(
                                  post.kind == TownsquarePostKind.announcement
                                      ? 'Pinned Announcement'
                                      : 'Pinned Post',
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontSize: 10.5,
                                    fontWeight: FontWeight.w800,
                                    color: KijijiTokens.surfaceSunGold,
                                  ),
                                ),
                              ),
                            ],
                          ),
                        )
                      : Container(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 8,
                            vertical: 3,
                          ),
                          decoration: BoxDecoration(
                            color: KijijiTokens.surfaceSunGold,
                            borderRadius: BorderRadius.circular(999),
                          ),
                          child: const Row(
                            mainAxisSize: MainAxisSize.min,
                            children: <Widget>[
                              KijijiStiftIcon(
                                StiftIconId.megaphone,
                                size: 12,
                                color: KijijiTokens.surfaceEspresso,
                              ),
                              SizedBox(width: 4),
                              Flexible(
                                child: Text(
                                  'Official Announcement',
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: TextStyle(
                                    fontSize: 10.5,
                                    fontWeight: FontWeight.w800,
                                    color: KijijiTokens.surfaceEspresso,
                                  ),
                                ),
                              ),
                            ],
                          ),
                        ),
                ),
              ],
            ),
            const SizedBox(height: 8),
          ],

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
                        builder: (BuildContext ctx) {
                          final bool allowPublicAuthorAvatar =
                              !post.isInternational &&
                                  post.authorSlot != ProfileSlot.shop;
                          final String? resolvedAuthorPictureUrl =
                              AppRuntimeFacade.resolveDisplayImageUrl(
                            post.authorPictureUrl,
                            isInternational: post.isInternational,
                            showInternationalImages: showInternationalImages,
                            allowedBlossomOriginUrl: _allowedBlossomOrigin,
                            privateCommunityHosts: privateCommunityHosts,
                            allowPublicHttps: allowPublicAuthorAvatar,
                          );
                          return CircleAvatar(
                            radius: 19,
                            backgroundColor:
                                post.authorSlot == ProfileSlot.shop
                                    ? KijijiTokens.surfaceSunGold
                                    : KijijiTokens.surfacePaper,
                            child: resolvedAuthorPictureUrl != null
                                ? ClipOval(
                                    child: KijijiBlossomImage(
                                      key: Key('post_author_avatar_${post.id}'),
                                      facade: facade,
                                      imageUrl: resolvedAuthorPictureUrl,
                                      isInternational: post.isInternational,
                                      showInternationalImages:
                                          showInternationalImages,
                                      allowPublicHttps: allowPublicAuthorAvatar,
                                      privateCommunityHosts:
                                          privateCommunityHosts,
                                      allowedBlossomOriginUrl:
                                          _allowedBlossomOrigin,
                                      width: 38,
                                      height: 38,
                                      fit: BoxFit.cover,
                                      fallbackBuilder: (_) => Center(
                                        child: Text(
                                          post.authorInitials,
                                          style: const TextStyle(
                                            fontSize: 12,
                                            fontWeight: FontWeight.w800,
                                            color: KijijiTokens.inkPrimary,
                                          ),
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
                              post.authorSlot == ProfileSlot.shop &&
                                      !post.isInternational
                                  ? 'Shop · ${post.timestampLabel}'
                                  : post.timestampLabel,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 11.5,
                                color: KijijiTokens.inkMuted,
                                fontFeatures: KijijiTokens.tabularFigures,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                ),
              ),
              _buildOverflowMenu(context, post),
            ],
          ),
          if (post.discountBadge != null) ...<Widget>[
            const SizedBox(height: 8),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: <Widget>[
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
                if (expiryChip != null)
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 8,
                      vertical: 4,
                    ),
                    decoration: BoxDecoration(
                      color: KijijiTokens.surfacePaper,
                      borderRadius: BorderRadius.circular(999),
                    ),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        const KijijiStiftIcon(
                          StiftIconId.clock,
                          size: 12,
                          color: KijijiTokens.inkSecondary,
                        ),
                        const SizedBox(width: 4),
                        Text(
                          expiryChip,
                          style: const TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.w700,
                            color: KijijiTokens.inkSecondary,
                          ),
                        ),
                      ],
                    ),
                  ),
              ],
            ),
          ],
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
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Text(
                          post.eventMeta ?? post.eventTitle ?? '',
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 13.5,
                            fontWeight: FontWeight.w800,
                            color: KijijiTokens.inkPrimary,
                          ),
                        ),
                        if (post.eventLocationLabel != null &&
                            post.eventLocationLabel!.isNotEmpty) ...<Widget>[
                          const SizedBox(height: 2),
                          Row(
                            children: <Widget>[
                              const KijijiStiftIcon(
                                StiftIconId.location,
                                size: 12,
                                color: KijijiTokens.inkSecondary,
                              ),
                              const SizedBox(width: 4),
                              Expanded(
                                child: Text(
                                  post.eventLocationLabel!,
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontSize: 11.5,
                                    color: KijijiTokens.inkSecondary,
                                  ),
                                ),
                              ),
                            ],
                          ),
                        ],
                        const SizedBox(height: 2),
                        Text(
                          '${post.rsvpGoingCount} going',
                          key: Key('event_rsvp_count_${post.id}'),
                          style: const TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.w700,
                            color: KijijiTokens.inkMuted,
                            fontFeatures: KijijiTokens.tabularFigures,
                          ),
                        ),
                      ],
                    ),
                  ),
                  if (!isActiveMemberTourist) ...<Widget>[
                    const SizedBox(width: 8),
                    FilledButton(
                      key: Key('event_rsvp_${post.id}'),
                      onPressed: () => onToggleRsvp(post.id),
                      style: FilledButton.styleFrom(
                        backgroundColor: isGoing
                            ? KijijiTokens.statusPositiveInk
                            : KijijiTokens.surfaceEspresso,
                        foregroundColor: const Color(0xFFFFFFFF),
                        minimumSize: const Size(44, 34),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 6,
                        ),
                      ),
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: <Widget>[
                          if (isGoing) ...<Widget>[
                            const KijijiStiftIcon(
                              StiftIconId.check,
                              size: 13,
                              color: Color(0xFFFFFFFF),
                            ),
                            const SizedBox(width: 4),
                          ],
                          const Text(
                            'Going',
                            maxLines: 1,
                            softWrap: false,
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w800,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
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
                  if (post.photoAssetPath != null &&
                      post.photoAssetPath!.startsWith('assets/'))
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
                            color: KijijiTokens.accentBitcoinInk,
                          ),
                        ),
                        if (articleHeadline != null &&
                            articleHeadline.isNotEmpty) ...<Widget>[
                          const SizedBox(height: 3),
                          Text(
                            articleHeadline,
                            key: Key('article_headline_${post.id}'),
                            style: const TextStyle(
                              fontSize: 15,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                        ],
                      ],
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 8),
          ],

          // Tappable post body -> opens Thread sheet, clamped to 8 lines with >= 44dp Show more/less (`R-14`, `DC-SJ-05`)
          if (displayBody.isNotEmpty)
            _ExpandablePostBody(
              postId: post.id,
              body: displayBody,
              language: language,
              onTapBody: onOpenThread != null ? () => onOpenThread!(post) : null,
            ),

          // Borderless Warm Paper Quote Card (`max_quote_depth = 1`, `R-14`, `DC-SJ-05`)
          if (hasQuoteRef) ...<Widget>[
            const SizedBox(height: 8),
            _buildQuotedNoteCard(
              context,
              postId: post.id,
              preview: resolvedQuotePreview,
              matchedLocalPost: matchedLocalQuotedPost,
            ),
          ],

          // Tappable #hashtag chips
          if (hashtags.isNotEmpty) ...<Widget>[
            const SizedBox(height: 8),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: hashtags.map((String tag) {
                return InkWell(
                  key: Key('post_hashtag_${post.id}_$tag'),
                  onTap: onTapHashtag != null
                      ? () => onTapHashtag!('#$tag')
                      : null,
                  borderRadius: BorderRadius.circular(999),
                  child: Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 9,
                      vertical: 3.5,
                    ),
                    decoration: BoxDecoration(
                      color: KijijiTokens.surfacePaper,
                      borderRadius: BorderRadius.circular(999),
                    ),
                    child: Text(
                      '#$tag',
                      style: const TextStyle(
                        fontSize: 11.5,
                        fontWeight: FontWeight.w700,
                        color: KijijiTokens.accentBitcoinInk,
                      ),
                    ),
                  ),
                );
              }).toList(),
            ),
          ],

          // Community or locally-cached International multi-photo gallery (1-4 photos + lightbox)
          _buildPhotoGallery(context, post),

          // Direct Worldwide Nostr Images on International (`ADR-0006` §10.6 #5: strictly validated https:// + opt-out toggle!)
          if (directExternalImages.isNotEmpty &&
              post.photoBytesList.isEmpty) ...<Widget>[
            const SizedBox(height: 10),
            if (directExternalImages.length == 1)
              GestureDetector(
                key: Key('intl_direct_image_${post.id}_0'),
                onTap: () => _openLightbox(
                  context,
                  Image.network(
                    directExternalImages.first.url,
                    fit: BoxFit.contain,
                  ),
                ),
                child: ClipRRect(
                  borderRadius: BorderRadius.circular(14),
                  child: Image.network(
                    directExternalImages.first.url,
                    width: double.infinity,
                    height: 180,
                    fit: BoxFit.cover,
                    errorBuilder: (_, __, ___) => _buildExternalLinkCardItem(
                      context,
                      directExternalImages.first,
                    ),
                  ),
                ),
              )
            else
              SizedBox(
                height: 132,
                child: ListView.separated(
                  scrollDirection: Axis.horizontal,
                  itemCount: directExternalImages.length,
                  separatorBuilder: (_, __) => const SizedBox(width: 8),
                  itemBuilder: (_, int i) {
                    final SanitizedExternalUrl img = directExternalImages[i];
                    return GestureDetector(
                      key: Key('intl_direct_image_${post.id}_$i'),
                      onTap: () => _openLightbox(
                        context,
                        Image.network(img.url, fit: BoxFit.contain),
                      ),
                      child: ClipRRect(
                        borderRadius: BorderRadius.circular(14),
                        child: Image.network(
                          img.url,
                          width: 172,
                          height: 130,
                          fit: BoxFit.cover,
                          errorBuilder: (_, __, ___) => SizedBox(
                            width: 172,
                            child: _buildExternalLinkCardItem(context, img),
                          ),
                        ),
                      ),
                    );
                  },
                ),
              ),
          ],

          // International Privacy-Safe External Link / Opt-Out Media Cards
          if (externalLinkCards.isNotEmpty) ...<Widget>[
            const SizedBox(height: 10),
            Column(
              key: const Key('external_media_privacy_card'),
              children: externalLinkCards
                  .map(
                    (SanitizedExternalUrl ext) => Padding(
                      padding: const EdgeInsets.only(bottom: 6),
                      child: _buildExternalLinkCardItem(context, ext),
                    ),
                  )
                  .toList(),
            ),
          ],

          // Merchant Deal footer: View Deal / View Shop CTA (ZERO direct payment!)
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
                  post.linkedListingId != null ? 'View Deal' : 'View Shop',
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
                      key: Key('reply_post_${post.id}'),
                      icon: StiftIconId.chatBubble,
                      label: '$displayRepliesCount',
                      onTap: onOpenThread != null
                          ? () => onOpenThread!(post)
                          : () {},
                    ),
                    if (!isActiveMemberTourist)
                      _PostActionChip(
                        key: Key('repost_post_${post.id}'),
                        icon: StiftIconId.repost,
                        iconColor: post.isRepostedByMe
                            ? KijijiTokens.statusPositiveInk
                            : KijijiTokens.inkSecondary,
                        labelColor: post.isRepostedByMe
                            ? KijijiTokens.statusPositiveInk
                            : KijijiTokens.inkSecondary,
                        label: '$displayRepostsCount',
                        onTap: onRepostPost != null
                            ? () => onRepostPost!(post)
                            : () {},
                      ),
                    if (!isActiveMemberTourist)
                      _PostActionChip(
                        key: Key('like_post_${post.id}'),
                        icon: StiftIconId.heart,
                        iconColor: post.isLikedByMe
                            ? KijijiTokens.accentBitcoinInk
                            : KijijiTokens.inkSecondary,
                        labelColor: post.isLikedByMe
                            ? KijijiTokens.accentBitcoinInk
                            : KijijiTokens.inkSecondary,
                        label: '$displayLikesCount',
                        onTap: onLikePost != null
                            ? () => onLikePost!(post)
                            : () {},
                      ),
                    _PostActionChip(
                      key: Key('zap_post_${post.id}'),
                      icon: StiftIconId.bolt,
                      iconColor: KijijiTokens.accentBitcoinInk,
                      label: formatGroupedInt(displayZapsSats),
                      isLoading: zappingPostIds.contains(post.id),
                      loadingLabel: AppStrings.t(language, 'sending'),
                      semanticLabel: AppStrings.t(language, 'zap_action_label')
                          .replaceAll(
                            '{sats}',
                            formatGroupedInt(displayZapsSats),
                          ),
                      onTapHint: AppStrings.t(language, 'zap_tap_hint'),
                      onLongPressHint: onLongPressZapPost != null
                          ? AppStrings.t(language, 'zap_long_press_hint')
                          : null,
                      onTap: () => onZapPost(post.id),
                      onLongPress: onLongPressZapPost != null
                          ? () => onLongPressZapPost!(post)
                          : null,
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 4),
              if (onReportPost != null && !post.isInternational && !post.isOwnPost)
                InkWell(
                  key: Key('report_post_${post.id}'),
                  onTap: () => onReportPost!(post),
                  borderRadius: BorderRadius.circular(999),
                  child: const SizedBox(
                    width: 44,
                    height: 44,
                    child: Center(
                      child: KijijiStiftIcon(
                        StiftIconId.flag,
                        size: 18,
                        color: KijijiTokens.inkMuted,
                      ),
                    ),
                  ),
                ),
              InkWell(
                key: Key('bookmark_post_${post.id}'),
                onTap: () => onToggleSave(post.id),
                borderRadius: BorderRadius.circular(999),
                child: SizedBox(
                  width: 44,
                  height: 44,
                  child: Center(
                    child: KijijiStiftIcon(
                      isSaved
                          ? StiftIconId.bookmarkCheck
                          : StiftIconId.bookmark,
                      size: 19,
                      color: isSaved
                          ? KijijiTokens.accentBitcoinInk
                          : KijijiTokens.inkSecondary,
                    ),
                  ),
                ),
              ),
            ],
          ),
        ],
      ),
    );

    // Merchant discount & pinned announcement cards get warm left accent strip
    if (post.kind == TownsquarePostKind.discount || post.isPinned) {
      return BorderlessCard(
        key: Key('townsquare_card_${post.kind.name}_${post.id}'),
        padding: EdgeInsets.zero,
        child: IntrinsicHeight(
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              SizedBox(
                width: 4,
                child: ColoredBox(
                  color: post.isPinned
                      ? KijijiTokens.surfaceEspresso
                      : KijijiTokens.surfaceSunGold,
                ),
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

  Widget _buildExternalLinkCardItem(
    BuildContext context,
    SanitizedExternalUrl ext,
  ) {
    return InkWell(
      onTap: () {
        Clipboard.setData(ClipboardData(text: ext.url)).ignore();
        ScaffoldMessenger.maybeOf(context)
          ?..hideCurrentSnackBar()
          ..showSnackBar(
            const SnackBar(
              key: Key('external_media_copied_snackbar'),
              content: Text('External link copied'),
              behavior: SnackBarBehavior.floating,
            ),
          );
      },
      borderRadius: BorderRadius.circular(14),
      child: Container(
        padding: const EdgeInsets.all(11),
        decoration: BoxDecoration(
          color: KijijiTokens.surfacePaper,
          borderRadius: BorderRadius.circular(14),
        ),
        child: Row(
          children: <Widget>[
            KijijiStiftIcon(
              ext.kind == ExternalUrlKind.image
                  ? StiftIconId.image
                  : (ext.kind == ExternalUrlKind.video
                      ? StiftIconId.video
                      : StiftIconId.externalLink),
              size: 18,
              color: KijijiTokens.inkSecondary,
            ),
            const SizedBox(width: 10),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    ext.kind == ExternalUrlKind.image
                        ? '${ext.mediaTypeLabel} · Preview paused for privacy'
                        : ext.mediaTypeLabel,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.inkPrimary,
                    ),
                  ),
                  Text(
                    ext.displayLabel,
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
            const SizedBox(width: 6),
            const KijijiStiftIcon(
              StiftIconId.copy,
              size: 16,
              color: KijijiTokens.inkMuted,
            ),
          ],
        ),
      ),
    );
  }

  /// Borderless Warm Paper (`#F7F1E8`, `14px` radius) Quote Card (`max_quote_depth = 1`).
  Widget _buildQuotedNoteCard(
    BuildContext context, {
    required String postId,
    required QuotedNotePreview? preview,
    TownsquarePostItem? matchedLocalPost,
  }) {
    if (preview == null) {
      return Container(
        key: Key('townsquare_quote_unavailable_$postId'),
        width: double.infinity,
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        decoration: BoxDecoration(
          color: KijijiTokens.surfacePaper,
          borderRadius: BorderRadius.circular(14),
        ),
        child: Row(
          children: <Widget>[
            const KijijiStiftIcon(
              StiftIconId.chatBubble,
              size: 14,
              color: KijijiTokens.inkMuted,
            ),
            const SizedBox(width: 8),
            Expanded(
              child: Text(
                AppStrings.t(language, 'quoted_note_unavailable'),
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(
                  fontSize: 12.5,
                  fontWeight: FontWeight.w600,
                  color: KijijiTokens.inkMuted,
                ),
              ),
            ),
          ],
        ),
      );
    }

    // Strictly `max_quote_depth = 1`: strip any nested quote entity tokens inside quoted body.
    final String cleanPreviewText =
        ExternalMediaLinkSanitizer.formatReadablePostBody(
      preview.contentPreview,
      stripQuoteEntities: true,
    ).trim();
    final String authorLabel = preview.authorName.trim().isNotEmpty
        ? preview.authorName.trim()
        : (preview.pubkey.length >= 12
            ? '${preview.pubkey.substring(0, 6)}…${preview.pubkey.substring(preview.pubkey.length - 4)}'
            : 'Neighbor');
    final String initials = _initialsForName(authorLabel);
    final String? timeLabel = preview.createdAtUnix > 0
        ? formatFeedTimestamp(preview.createdAtUnix, nowUnix: nowUnix)
        : null;

    return Material(
      color: KijijiTokens.surfacePaper,
      borderRadius: BorderRadius.circular(14),
      child: InkWell(
        key: Key('townsquare_quote_card_$postId'),
        borderRadius: BorderRadius.circular(14),
        onTap: () {
          if (matchedLocalPost != null && onOpenThread != null) {
            onOpenThread!(matchedLocalPost);
          } else if (onOpenQuotedNote != null) {
            onOpenQuotedNote!(preview);
          }
        },
        child: Padding(
          padding: const EdgeInsets.all(11),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Row(
                children: <Widget>[
                  Container(
                    width: 22,
                    height: 22,
                    decoration: const BoxDecoration(
                      color: KijijiTokens.surfaceCappuccino,
                      shape: BoxShape.circle,
                    ),
                    child: Center(
                      child: Text(
                        initials,
                        style: const TextStyle(
                          fontSize: 9.5,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.surfaceEspresso,
                        ),
                      ),
                    ),
                  ),
                  const SizedBox(width: 7),
                  Expanded(
                    child: Text(
                      authorLabel,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                  ),
                  if (timeLabel != null && timeLabel.isNotEmpty) ...<Widget>[
                    const SizedBox(width: 6),
                    Text(
                      timeLabel,
                      style: const TextStyle(
                        fontSize: 11,
                        fontWeight: FontWeight.w600,
                        color: KijijiTokens.inkMuted,
                      ),
                    ),
                  ],
                ],
              ),
              if (cleanPreviewText.isNotEmpty) ...<Widget>[
                const SizedBox(height: 6),
                Text(
                  cleanPreviewText,
                  maxLines: 3,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 12.5,
                    height: 1.38,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

/// Feed note body clamped to `maxLines: 8` with a `>= 44dp` localized
/// `"Show more"` / `"Show less"` toggle (`R-14`, `DC-SJ-05`).
class _ExpandablePostBody extends StatefulWidget {
  const _ExpandablePostBody({
    required this.postId,
    required this.body,
    required this.language,
    this.onTapBody,
  });

  final String postId;
  final String body;
  final AppLanguage language;
  final VoidCallback? onTapBody;

  @override
  State<_ExpandablePostBody> createState() => _ExpandablePostBodyState();
}

class _ExpandablePostBodyState extends State<_ExpandablePostBody> {
  static const int _collapsedMaxLines = 8;
  static const TextStyle _bodyStyle = TextStyle(
    fontSize: 13.5,
    height: 1.42,
    color: KijijiTokens.inkPrimary,
  );

  bool _expanded = false;

  @override
  Widget build(BuildContext context) {
    final TextDirection textDir = Directionality.of(context);
    final TextScaler textScaler = MediaQuery.textScalerOf(context);
    final double estimatedWidth =
        (MediaQuery.sizeOf(context).width - 72.0).clamp(180.0, 560.0);
    final TextPainter painter = TextPainter(
      text: TextSpan(text: widget.body, style: _bodyStyle),
      maxLines: _collapsedMaxLines,
      textDirection: textDir,
      textScaler: textScaler,
    )..layout(maxWidth: estimatedWidth);
    final bool exceedsLimit = painter.didExceedMaxLines;
    painter.dispose();

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        InkWell(
          key: Key('post_card_tap_${widget.postId}'),
          onTap: widget.onTapBody,
          borderRadius: BorderRadius.circular(10),
          child: SizedBox(
            width: double.infinity,
            child: Text(
              widget.body,
              maxLines: _expanded ? null : _collapsedMaxLines,
              overflow:
                  _expanded ? TextOverflow.visible : TextOverflow.ellipsis,
              style: _bodyStyle,
            ),
          ),
        ),
        if (exceedsLimit)
          Align(
            alignment: AlignmentDirectional.centerStart,
            child: TextButton(
              key: Key('townsquare_expand_btn_${widget.postId}'),
              onPressed: () => setState(() => _expanded = !_expanded),
              style: TextButton.styleFrom(
                foregroundColor: KijijiTokens.accentBitcoinInk,
                minimumSize: const Size(44, 44),
                padding: const EdgeInsets.symmetric(
                  horizontal: 4,
                  vertical: 8,
                ),
                tapTargetSize: MaterialTapTargetSize.padded,
              ),
              child: Text(
                AppStrings.t(
                  widget.language,
                  _expanded ? 'show_less' : 'show_more',
                ),
                style: const TextStyle(
                  fontSize: 12.5,
                  fontWeight: FontWeight.w800,
                ),
              ),
            ),
          ),
      ],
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
    this.labelColor = KijijiTokens.inkSecondary,
    this.isLoading = false,
    this.loadingLabel = 'Sending…',
    this.semanticLabel,
    this.onTapHint,
    this.onLongPressHint,
  });

  final StiftIconId icon;
  final String label;
  final VoidCallback onTap;
  final VoidCallback? onLongPress;
  final Color iconColor;
  final Color labelColor;
  final bool isLoading;
  final String loadingLabel;
  final String? semanticLabel;
  final String? onTapHint;
  final String? onLongPressHint;

  @override
  Widget build(BuildContext context) {
    final bool reduceMotion = MediaQuery.disableAnimationsOf(context);
    return Semantics(
      button: true,
      enabled: !isLoading,
      label: semanticLabel ?? label,
      onTapHint: onTapHint,
      onLongPressHint: onLongPressHint,
      child: InkWell(
        onTap: isLoading ? null : onTap,
        onLongPress: isLoading ? null : onLongPress,
        borderRadius: BorderRadius.circular(999),
        child: ConstrainedBox(
          constraints: const BoxConstraints(minWidth: 44, minHeight: 44),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 6),
            child: Row(
              mainAxisSize: MainAxisSize.min,
              mainAxisAlignment: MainAxisAlignment.center,
              children: <Widget>[
                if (isLoading) ...<Widget>[
                  if (reduceMotion)
                    Text(
                      loadingLabel,
                      style: TextStyle(
                        fontSize: 11.5,
                        fontWeight: FontWeight.w700,
                        color: iconColor,
                      ),
                    )
                  else ...<Widget>[
                    SizedBox(
                      width: 14,
                      height: 14,
                      child: CircularProgressIndicator(
                        strokeWidth: 2,
                        color: iconColor,
                      ),
                    ),
                    const SizedBox(width: 4),
                    Text(
                      label,
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w700,
                        color: labelColor,
                        fontFeatures: KijijiTokens.tabularFigures,
                      ),
                    ),
                  ],
                ] else ...<Widget>[
                  KijijiStiftIcon(icon, size: 17, color: iconColor),
                  const SizedBox(width: 4),
                  Text(
                    label,
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w700,
                      color: labelColor,
                      fontFeatures: KijijiTokens.tabularFigures,
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }
}
