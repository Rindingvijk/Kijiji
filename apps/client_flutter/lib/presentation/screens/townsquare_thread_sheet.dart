/// Expandable Townsquare Thread Sheet (`ADR-0006` §10.1).
///
/// Features:
/// - Smooth `DraggableScrollableSheet` (`0.85 -> 1.0`, `28px -> 0px` top corner radius)
/// - Full parent post card (pinned/shop/deal/event metadata, 1-4 photo gallery with tap-to-zoom lightbox,
///   privacy-safe external link/media cards on International with 0 automatic image fetches)
/// - Chronological replies list filtering muted authors automatically
/// - Clean bottom reply composer bar (or calm read-only guest notice for `Tourist`)
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, `dart:js_interop`,
/// `lib/core/security/`, or `rust_ffi_runtime_facade.dart` imports. Strictly Stift icons only.

import 'dart:typed_data';

import 'package:flutter/services.dart' show Clipboard, ClipboardData;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/blossom_image.dart';
import '../widgets/photo_lightbox.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';
import 'report_content_sheet.dart';

Future<void> showTownsquareThreadSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required TownsquarePostItem initialPost,
  required TownsquareScope scope,
  required VoidCallback onStateChanged,
  VoidCallback? onLocalStateChanged,
  ValueChanged<String>? onOpenProfile,
  ValueChanged<TownsquarePostItem>? onClaimDeal,
  ValueChanged<String>? onZapPost,
  ValueChanged<String>? onTapHashtag,
}) {
  return showExpandableCommunitySheet<void>(
    context: context,
    builder: (BuildContext sheetContext) {
      return TownsquareThreadSheet(
        facade: facade,
        initialPost: initialPost,
        scope: scope,
        onStateChanged: onStateChanged,
        onLocalStateChanged: onLocalStateChanged,
        onOpenProfile: onOpenProfile,
        onClaimDeal: onClaimDeal,
        onZapPost: onZapPost,
        onTapHashtag: onTapHashtag,
      );
    },
  );
}

class TownsquareThreadSheet extends StatefulWidget {
  const TownsquareThreadSheet({
    super.key,
    required this.facade,
    required this.initialPost,
    required this.scope,
    required this.onStateChanged,
    this.onLocalStateChanged,
    this.onOpenProfile,
    this.onClaimDeal,
    this.onZapPost,
    this.onTapHashtag,
  });

  final AppRuntimeFacade facade;
  final TownsquarePostItem initialPost;
  final TownsquareScope scope;
  final VoidCallback onStateChanged;
  final VoidCallback? onLocalStateChanged;
  final ValueChanged<String>? onOpenProfile;
  final ValueChanged<TownsquarePostItem>? onClaimDeal;
  final ValueChanged<String>? onZapPost;
  final ValueChanged<String>? onTapHashtag;

  @override
  State<TownsquareThreadSheet> createState() => _TownsquareThreadSheetState();
}

class _TownsquareThreadSheetState extends State<TownsquareThreadSheet> {
  static const double _kInitialExtent = 0.85;
  static const double _kMinExtent = 0.50;
  static const double _kMaxExtent = 1.0;

  final DraggableScrollableController _sheetController =
      DraggableScrollableController();
  final TextEditingController _replyController = TextEditingController();

  final ValueNotifier<double> _sheetExtentNotifier =
      ValueNotifier<double>(_kInitialExtent);
  String? _errorMessage;
  String? _errorTraceId;

  @override
  void initState() {
    super.initState();
    _sheetController.addListener(_onExtentChanged);
  }

  void _onExtentChanged() {
    if (!mounted || !_sheetController.isAttached) return;
    final double next = _sheetController.size.clamp(_kMinExtent, _kMaxExtent);
    if ((next - _sheetExtentNotifier.value).abs() > 0.004) {
      _sheetExtentNotifier.value = next;
    }
  }

  @override
  void dispose() {
    _sheetController.removeListener(_onExtentChanged);
    _sheetController.dispose();
    _sheetExtentNotifier.dispose();
    _replyController.dispose();
    super.dispose();
  }

  TownsquarePostItem _resolveCurrentPost() {
    final List<TownsquarePostItem> feed =
        widget.facade.loadTownsquareFeed(scope: widget.scope);
    for (final TownsquarePostItem p in feed) {
      if (p.id == widget.initialPost.id) return p;
    }
    return widget.initialPost;
  }

  String? get _allowedBlossomOrigin =>
      widget.scope == TownsquareScope.international
          ? null
          : widget.facade.activeBlossomOriginUrl;

  // Tourists are strictly blocked from replying regardless of `touristCanPostGeneral` (`SEC-T4-02`).
  bool get _isReplyBlockedForTourist => widget.facade.isActiveMemberTourist;

  void _submitReply(TownsquarePostItem post) {
    final String text = _replyController.text.trim();
    if (text.isEmpty) {
      setState(() {
        _errorMessage = 'Write a reply first.';
        _errorTraceId = null;
      });
      return;
    }
    final TownsquarePublishResult res = widget.facade.replyToTownsquarePost(
      rootPostId: post.id,
      scope: widget.scope,
      content: text,
      rootAuthorPubkey: post.authorPubkey,
    );
    if (res.success) {
      setState(() {
        _replyController.clear();
        _errorMessage = null;
        _errorTraceId = null;
      });
      widget.onStateChanged();
    } else {
      setState(() {
        _errorMessage = res.errorCode != null
            ? '${res.message} (${res.errorCode})'
            : res.message;
        _errorTraceId = res.traceId;
      });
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

  Widget _buildPhotoStrip(BuildContext context, TownsquarePostItem post) {
    final List<Widget> tiles = <Widget>[];
    for (int i = 0; i < post.photoBytesList.length; i++) {
      final Uint8List bytes = post.photoBytesList[i];
      tiles.add(
        GestureDetector(
          key: Key('thread_photo_tile_$i'),
          onTap: () => _openLightbox(
            context,
            Image.memory(bytes, fit: BoxFit.contain, gaplessPlayback: true),
          ),
          child: ClipRRect(
            borderRadius: BorderRadius.circular(14),
            child: Image.memory(
              bytes,
              width: 180,
              height: 140,
              fit: BoxFit.cover,
              gaplessPlayback: true,
            ),
          ),
        ),
      );
    }
    if (tiles.isEmpty && !post.isInternational && post.imageRefs.isNotEmpty) {
      for (int i = 0; i < post.imageRefs.length; i++) {
        final String? pinned = AppRuntimeFacade.resolvePinnedBlossomImageUrl(
          post.imageRefs[i],
          allowedBlossomOriginUrl: _allowedBlossomOrigin,
        );
        if (pinned == null) continue;
        tiles.add(
          GestureDetector(
            key: Key('thread_photo_net_tile_$i'),
            onTap: () => _openLightbox(
              context,
              KijijiBlossomImage(
                facade: widget.facade,
                imageUrl: pinned,
                allowedBlossomOriginUrl: _allowedBlossomOrigin,
                fit: BoxFit.contain,
                fallbackBuilder: (_) => const SizedBox.shrink(),
              ),
            ),
            child: ClipRRect(
              borderRadius: BorderRadius.circular(14),
              child: KijijiBlossomImage(
                facade: widget.facade,
                imageUrl: pinned,
                allowedBlossomOriginUrl: _allowedBlossomOrigin,
                width: 180,
                height: 140,
                fit: BoxFit.cover,
                fallbackBuilder: (_) => Container(
                  width: 180,
                  height: 140,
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
        post.photoAssetPath != null &&
        post.photoAssetPath!.startsWith('assets/')) {
      final String path = post.photoAssetPath!;
      tiles.add(
        GestureDetector(
          key: const Key('thread_photo_asset_tile'),
          onTap: () => _openLightbox(
            context,
            Image.asset(path, fit: BoxFit.contain),
          ),
          child: ClipRRect(
            borderRadius: BorderRadius.circular(14),
            child: Container(
              width: double.infinity,
              height: 140,
              color: KijijiTokens.surfaceEditorialTint,
              padding: const EdgeInsets.all(8),
              child: Image.asset(path, fit: BoxFit.contain),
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
        height: 144,
        child: ListView.separated(
          scrollDirection: Axis.horizontal,
          itemCount: tiles.length,
          separatorBuilder: (_, __) => const SizedBox(width: 8),
          itemBuilder: (_, int i) => tiles[i],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final TownsquarePostItem post = _resolveCurrentPost();
    final List<TownsquareReplyItem> rawReplies =
        widget.facade.loadTownsquareReplies(post.id);
    final List<TownsquareReplyItem> replies = post.isInternational
        ? rawReplies
            .where(
              (TownsquareReplyItem r) =>
                  !ExternalMediaLinkSanitizer.isUnreadableMachinePayload(
                    r.body,
                  ),
            )
            .toList()
        : rawReplies;
    final bool isSaved =
        widget.facade.loadSavedTownsquarePostIds().contains(post.id) ||
            post.isSaved;
    final Set<String> blockedHosts = widget.facade.privateCommunityHosts;
    final List<SanitizedExternalUrl> externalLinks = <SanitizedExternalUrl>[];
    if (post.isInternational) {
      final Set<String> seenUrls = <String>{};
      for (final String rawImg in post.externalImageUrls) {
        final SanitizedExternalUrl? u = ExternalMediaLinkSanitizer.sanitizeUrl(
          rawImg,
          blockedHosts: blockedHosts,
          forceImageKind: true,
        );
        if (u != null && seenUrls.add(u.url)) {
          externalLinks.add(u);
        }
      }
      for (final SanitizedExternalUrl u in ExternalMediaLinkSanitizer.extractFromText(
        post.body,
        blockedHosts: blockedHosts,
      )) {
        if (seenUrls.add(u.url)) {
          externalLinks.add(u);
        }
      }
      for (final String raw in post.externalMediaUrls) {
        final SanitizedExternalUrl? u = ExternalMediaLinkSanitizer.sanitizeUrl(
          raw,
          blockedHosts: blockedHosts,
        );
        if (u != null && seenUrls.add(u.url)) {
          externalLinks.add(u);
        }
      }
    }
    final bool showIntlImages = widget.facade.showInternationalImages;
    final List<SanitizedExternalUrl> directExternalImages =
        (post.isInternational && showIntlImages && post.photoBytesList.isEmpty)
            ? externalLinks
                .where((SanitizedExternalUrl u) => u.kind == ExternalUrlKind.image)
                .toList()
            : const <SanitizedExternalUrl>[];
    final List<SanitizedExternalUrl> externalLinkCards = post.isInternational
        ? externalLinks
            .where(
              (SanitizedExternalUrl u) => !showIntlImages
                  ? (post.photoBytesList.isEmpty ||
                      u.kind != ExternalUrlKind.image)
                  : (u.kind != ExternalUrlKind.image),
            )
            .toList()
        : const <SanitizedExternalUrl>[];
    final Set<String> renderedImageUrls = directExternalImages
        .map((SanitizedExternalUrl u) => u.url)
        .toSet();
    final String displayBody = post.isInternational
        ? ExternalMediaLinkSanitizer.formatReadablePostBody(
            post.body,
            renderedImageUrls: renderedImageUrls,
          )
        : post.body;
    final bool allowPublicAuthorAvatar =
        !post.isInternational && post.authorSlot != ProfileSlot.shop;
    final String? resolvedAuthorPictureUrl =
        AppRuntimeFacade.resolveDisplayImageUrl(
      post.authorPictureUrl,
      isInternational: post.isInternational,
      showInternationalImages: showIntlImages,
      allowedBlossomOriginUrl: _allowedBlossomOrigin,
      privateCommunityHosts: blockedHosts,
      allowPublicHttps: allowPublicAuthorAvatar,
    );
    final List<String> hashtags =
        ExternalMediaLinkSanitizer.extractHashtags(post.body);

    final double padTop = MediaQuery.paddingOf(context).top;
    final double viewPadTop = MediaQuery.viewPaddingOf(context).top;
    final double topSafe = viewPadTop > padTop ? viewPadTop : padTop;
    final double bottomInset = MediaQuery.viewInsetsOf(context).bottom;
    final double bottomSafe = effectiveBottomSafeInset(context);

    return DraggableScrollableSheet(
      controller: _sheetController,
      initialChildSize: _kInitialExtent,
      minChildSize: _kMinExtent,
      maxChildSize: _kMaxExtent,
      expand: false,
      builder: (BuildContext sheetContext, ScrollController scrollController) {
        final Widget threadScrollBody = Expanded(
          child: ListView(
            controller: scrollController,
            physics: const AlwaysScrollableScrollPhysics(),
            keyboardDismissBehavior: ScrollViewKeyboardDismissBehavior.onDrag,
            padding: const EdgeInsets.fromLTRB(16, 14, 16, 20),
            children: <Widget>[
              // Parent post header
              Row(
                children: <Widget>[
                  Expanded(
                    child: InkWell(
                      onTap: post.authorPubkey != null &&
                              widget.onOpenProfile != null
                          ? () {
                              Navigator.of(context).pop();
                              widget.onOpenProfile!(post.authorPubkey!);
                            }
                          : null,
                      borderRadius: BorderRadius.circular(12),
                      child: Row(
                        children: <Widget>[
                          CircleAvatar(
                            radius: 20,
                            backgroundColor: post.authorSlot == ProfileSlot.shop
                                ? KijijiTokens.surfaceSunGold
                                : KijijiTokens.surfacePaper,
                            child: resolvedAuthorPictureUrl != null
                                ? ClipOval(
                                    child: KijijiBlossomImage(
                                      key: Key(
                                        'thread_post_author_avatar_${post.id}',
                                      ),
                                      facade: widget.facade,
                                      imageUrl: resolvedAuthorPictureUrl,
                                      isInternational: post.isInternational,
                                      showInternationalImages: showIntlImages,
                                      privateCommunityHosts: blockedHosts,
                                      allowedBlossomOriginUrl:
                                          _allowedBlossomOrigin,
                                      allowPublicHttps: allowPublicAuthorAvatar,
                                      width: 40,
                                      height: 40,
                                      fit: BoxFit.cover,
                                      fallbackBuilder: (_) => Center(
                                        child: Text(
                                          post.authorInitials,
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
                                    post.authorInitials,
                                    style: const TextStyle(
                                      fontSize: 12.5,
                                      fontWeight: FontWeight.w800,
                                      color: KijijiTokens.inkPrimary,
                                    ),
                                  ),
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
                                    fontSize: 14.5,
                                    fontWeight: FontWeight.w800,
                                    color: KijijiTokens.inkPrimary,
                                  ),
                                ),
                                Text(
                                  post.timestampLabel,
                                  style: const TextStyle(
                                    fontSize: 11.5,
                                    color: KijijiTokens.inkMuted,
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                  if (post.discountBadge != null)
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
                        style: const TextStyle(
                          fontSize: 10.5,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                    ),
                ],
              ),
              const SizedBox(height: 12),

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
                          post.eventDayBadge ?? 'EVENT',
                          textAlign: TextAlign.center,
                          style: const TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.w800,
                            color: KijijiTokens.accentBitcoin,
                          ),
                        ),
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              post.eventTitle ??
                                  post.eventMeta ??
                                  'Community Event',
                              style: const TextStyle(
                                fontSize: 13.5,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.inkPrimary,
                              ),
                            ),
                            if (post.eventLocationLabel != null &&
                                post.eventLocationLabel!.isNotEmpty)
                              Text(
                                post.eventLocationLabel!,
                                style: const TextStyle(
                                  fontSize: 12,
                                  color: KijijiTokens.inkSecondary,
                                ),
                              ),
                            Text(
                              '${post.rsvpGoingCount} going',
                              style: const TextStyle(
                                fontSize: 11.5,
                                fontWeight: FontWeight.w700,
                                color: KijijiTokens.inkMuted,
                              ),
                            ),
                          ],
                        ),
                      ),
                      if (!widget.facade.isActiveMemberTourist)
                        FilledButton(
                          key: Key('thread_event_rsvp_${post.id}'),
                          onPressed: () {
                            final TownsquareActionResult res =
                                widget.facade.toggleEventRsvp(
                              eventPostId: post.id,
                              going: !post.isGoing,
                            );
                            if (res.success) {
                              setState(() {
                                _errorMessage = null;
                                _errorTraceId = null;
                              });
                              widget.onStateChanged();
                            } else {
                              setState(() {
                                _errorMessage = res.errorCode != null
                                    ? '${res.message} (${res.errorCode})'
                                    : res.message;
                                _errorTraceId = res.traceId;
                              });
                              ScaffoldMessenger.maybeOf(context)
                                ?..hideCurrentSnackBar()
                                ..showSnackBar(
                                  SnackBar(
                                    content: Text(res.message),
                                    behavior: SnackBarBehavior.floating,
                                  ),
                                );
                            }
                          },
                          style: FilledButton.styleFrom(
                            backgroundColor: post.isGoing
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
                              if (post.isGoing) ...<Widget>[
                                const KijijiStiftIcon(
                                  StiftIconId.check,
                                  size: 13,
                                  color: Color(0xFFFFFFFF),
                                ),
                                const SizedBox(width: 4),
                              ],
                              const Text(
                                'Going',
                                style: TextStyle(
                                  fontSize: 12,
                                  fontWeight: FontWeight.w800,
                                ),
                              ),
                            ],
                          ),
                        ),
                    ],
                  ),
                ),
                const SizedBox(height: 10),
              ],

              if (displayBody.isNotEmpty)
                Text(
                  displayBody,
                  style: const TextStyle(
                    fontSize: 14.5,
                    height: 1.45,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),

              if (hashtags.isNotEmpty) ...<Widget>[
                const SizedBox(height: 8),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: hashtags.map((String tag) {
                    return InkWell(
                      onTap: widget.onTapHashtag != null
                          ? () {
                              Navigator.of(context).pop();
                              widget.onTapHashtag!('#$tag');
                            }
                          : null,
                      borderRadius: BorderRadius.circular(999),
                      child: Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 9,
                          vertical: 4,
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

              _buildPhotoStrip(context, post),

              // Direct Worldwide Nostr Images on International (`ADR-0006` §10.6 #5)
              if (directExternalImages.isNotEmpty &&
                  post.photoBytesList.isEmpty) ...<Widget>[
                const SizedBox(height: 10),
                for (int i = 0; i < directExternalImages.length; i++) ...<Widget>[
                  GestureDetector(
                    key: Key('thread_intl_image_${post.id}_$i'),
                    onTap: () => _openLightbox(
                      context,
                      Image.network(
                        directExternalImages[i].url,
                        fit: BoxFit.contain,
                      ),
                    ),
                    child: ClipRRect(
                      borderRadius: BorderRadius.circular(14),
                      child: Image.network(
                        directExternalImages[i].url,
                        width: double.infinity,
                        height: 190,
                        fit: BoxFit.cover,
                        errorBuilder: (_, __, ___) => Container(
                          padding: const EdgeInsets.all(11),
                          decoration: BoxDecoration(
                            color: KijijiTokens.surfacePaper,
                            borderRadius: BorderRadius.circular(14),
                          ),
                          child: Text(
                            directExternalImages[i].displayLabel,
                            style: const TextStyle(
                              fontSize: 12,
                              color: KijijiTokens.inkSecondary,
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                  if (i + 1 < directExternalImages.length)
                    const SizedBox(height: 8),
                ],
              ],

              // External link cards / opt-out media cards on International
              for (final SanitizedExternalUrl ext in externalLinkCards) ...<Widget>[
                const SizedBox(height: 10),
                InkWell(
                  onTap: () {
                    Clipboard.setData(ClipboardData(text: ext.url)).ignore();
                    ScaffoldMessenger.maybeOf(context)
                      ?..hideCurrentSnackBar()
                      ..showSnackBar(
                        const SnackBar(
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
                        const KijijiStiftIcon(
                          StiftIconId.copy,
                          size: 16,
                          color: KijijiTokens.inkMuted,
                        ),
                      ],
                    ),
                  ),
                ),
              ],

              if (post.kind == TownsquarePostKind.discount &&
                  widget.onClaimDeal != null) ...<Widget>[
                const SizedBox(height: 10),
                Align(
                  alignment: AlignmentDirectional.centerEnd,
                  child: FilledButton(
                    onPressed: () {
                      Navigator.of(context).pop();
                      widget.onClaimDeal!(post);
                    },
                    style: FilledButton.styleFrom(
                      backgroundColor: KijijiTokens.surfaceEspresso,
                      foregroundColor: const Color(0xFFFFFFFF),
                    ),
                    child: Text(
                      post.linkedListingId != null ? 'View Deal' : 'View Shop',
                    ),
                  ),
                ),
              ],

              const SizedBox(height: 12),
              Row(
                children: <Widget>[
                  Expanded(
                    child: Wrap(
                      spacing: 4,
                      runSpacing: 4,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: <Widget>[
                        ConstrainedBox(
                          constraints: const BoxConstraints(
                            minWidth: 44,
                            minHeight: 44,
                          ),
                          child: Padding(
                            padding: const EdgeInsets.symmetric(horizontal: 6),
                            child: Row(
                              mainAxisSize: MainAxisSize.min,
                              children: <Widget>[
                                const KijijiStiftIcon(
                                  StiftIconId.chatBubble,
                                  size: 16,
                                  color: KijijiTokens.inkSecondary,
                                ),
                                const SizedBox(width: 4),
                                Text(
                                  '${replies.length}',
                                  style: const TextStyle(
                                    fontSize: 12,
                                    fontWeight: FontWeight.w700,
                                    color: KijijiTokens.inkSecondary,
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ),
                        if (!widget.facade.isActiveMemberTourist)
                          InkWell(
                            key: Key('thread_repost_btn_${post.id}'),
                            onTap: () {
                              final TownsquareActionResult res =
                                  widget.facade.repostTownsquarePost(
                                postId: post.id,
                                scope: widget.scope,
                              );
                              if (res.success) {
                                setState(() {
                                  _errorMessage = null;
                                  _errorTraceId = null;
                                });
                                widget.onStateChanged();
                              } else {
                                setState(() {
                                  _errorMessage = res.errorCode != null
                                      ? '${res.message} (${res.errorCode})'
                                      : res.message;
                                  _errorTraceId = res.traceId;
                                });
                                ScaffoldMessenger.maybeOf(context)
                                  ?..hideCurrentSnackBar()
                                  ..showSnackBar(
                                    SnackBar(
                                      content: Text(res.message),
                                      behavior: SnackBarBehavior.floating,
                                    ),
                                  );
                              }
                            },
                            borderRadius: BorderRadius.circular(999),
                            child: ConstrainedBox(
                              constraints: const BoxConstraints(
                                minWidth: 44,
                                minHeight: 44,
                              ),
                              child: Padding(
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 6,
                                ),
                                child: Row(
                                  mainAxisSize: MainAxisSize.min,
                                  children: <Widget>[
                                    KijijiStiftIcon(
                                      StiftIconId.repost,
                                      size: 16,
                                      color: post.isRepostedByMe
                                          ? KijijiTokens.statusPositiveInk
                                          : KijijiTokens.inkSecondary,
                                    ),
                                    const SizedBox(width: 4),
                                    Text(
                                      '${post.repostsCount}',
                                      style: TextStyle(
                                        fontSize: 12,
                                        fontWeight: FontWeight.w700,
                                        color: post.isRepostedByMe
                                            ? KijijiTokens.statusPositiveInk
                                            : KijijiTokens.inkSecondary,
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            ),
                          ),
                        if (!widget.facade.isActiveMemberTourist)
                          InkWell(
                            key: Key('thread_like_btn_${post.id}'),
                            onTap: () {
                              final TownsquareActionResult res =
                                  widget.facade.toggleLikeTownsquarePost(
                                postId: post.id,
                                scope: widget.scope,
                              );
                              if (res.success) {
                                setState(() {
                                  _errorMessage = null;
                                  _errorTraceId = null;
                                });
                                widget.onStateChanged();
                              } else {
                                setState(() {
                                  _errorMessage = res.errorCode != null
                                      ? '${res.message} (${res.errorCode})'
                                      : res.message;
                                  _errorTraceId = res.traceId;
                                });
                                ScaffoldMessenger.maybeOf(context)
                                  ?..hideCurrentSnackBar()
                                  ..showSnackBar(
                                    SnackBar(
                                      content: Text(res.message),
                                      behavior: SnackBarBehavior.floating,
                                    ),
                                  );
                              }
                            },
                            borderRadius: BorderRadius.circular(999),
                            child: ConstrainedBox(
                              constraints: const BoxConstraints(
                                minWidth: 44,
                                minHeight: 44,
                              ),
                              child: Padding(
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 6,
                                ),
                                child: Row(
                                  mainAxisSize: MainAxisSize.min,
                                  children: <Widget>[
                                    KijijiStiftIcon(
                                      StiftIconId.heart,
                                      size: 16,
                                      color: post.isLikedByMe
                                          ? KijijiTokens.accentBitcoinInk
                                          : KijijiTokens.inkSecondary,
                                    ),
                                    const SizedBox(width: 4),
                                    Text(
                                      '${post.likesCount}',
                                      style: TextStyle(
                                        fontSize: 12,
                                        fontWeight: FontWeight.w700,
                                        color: post.isLikedByMe
                                            ? KijijiTokens.accentBitcoinInk
                                            : KijijiTokens.inkSecondary,
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            ),
                          ),
                        if (widget.onZapPost != null)
                          InkWell(
                            key: Key('thread_zap_btn_${post.id}'),
                            onTap: () {
                              widget.onZapPost!(post.id);
                              setState(() {});
                            },
                            borderRadius: BorderRadius.circular(999),
                            child: ConstrainedBox(
                              constraints: const BoxConstraints(
                                minWidth: 44,
                                minHeight: 44,
                              ),
                              child: Padding(
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 6,
                                ),
                                child: Row(
                                  mainAxisSize: MainAxisSize.min,
                                  children: <Widget>[
                                    const KijijiStiftIcon(
                                      StiftIconId.bolt,
                                      size: 16,
                                      color: KijijiTokens.accentBitcoinInk,
                                    ),
                                    const SizedBox(width: 4),
                                    Text(
                                      formatGroupedInt(post.zapsSats),
                                      style: const TextStyle(
                                        fontSize: 12,
                                        fontWeight: FontWeight.w700,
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
                  InkWell(
                    key: Key('thread_bookmark_btn_${post.id}'),
                    onTap: () {
                      widget.facade.toggleSaveTownsquarePost(
                        postId: post.id,
                        saved: !isSaved,
                      );
                      setState(() {});
                      (widget.onLocalStateChanged ?? widget.onStateChanged)
                          .call();
                    },
                    borderRadius: BorderRadius.circular(999),
                    child: SizedBox(
                      width: 44,
                      height: 44,
                      child: Center(
                        child: KijijiStiftIcon(
                          isSaved
                              ? StiftIconId.bookmarkCheck
                              : StiftIconId.bookmark,
                          size: 18,
                          color: isSaved
                              ? KijijiTokens.accentBitcoinInk
                              : KijijiTokens.inkSecondary,
                        ),
                      ),
                    ),
                  ),
                ],
              ),

              const SizedBox(height: 14),
              const Divider(height: 1, color: KijijiTokens.surfacePaper),
              const SizedBox(height: 12),

              Text(
                replies.isEmpty ? 'Replies' : 'Replies (${replies.length})',
                style: const TextStyle(
                  fontSize: 13,
                  fontWeight: FontWeight.w800,
                  color: KijijiTokens.inkSecondary,
                ),
              ),
              const SizedBox(height: 10),
              if (replies.isEmpty)
                const Padding(
                  padding: EdgeInsets.symmetric(vertical: 16),
                  child: Text(
                    'No replies yet — start the conversation below.',
                    style: TextStyle(
                      fontSize: 13,
                      color: KijijiTokens.inkMuted,
                    ),
                  ),
                )
              else
                ...replies.map((TownsquareReplyItem reply) {
                  final bool replyIsShop = widget.facade
                          .loadPublicProfile(reply.authorPubkey)
                          ?.isShopProfile ??
                      false;
                  final bool allowPublicReplyAvatar =
                      !post.isInternational && !replyIsShop;
                  final String? resolvedReplyPictureUrl =
                      AppRuntimeFacade.resolveDisplayImageUrl(
                    reply.authorPictureUrl,
                    isInternational: post.isInternational,
                    showInternationalImages: showIntlImages,
                    allowedBlossomOriginUrl: _allowedBlossomOrigin,
                    privateCommunityHosts: blockedHosts,
                    allowPublicHttps: allowPublicReplyAvatar,
                  );
                  final String replyBodyText = post.isInternational
                      ? ExternalMediaLinkSanitizer.formatReadablePostBody(
                          reply.body,
                        )
                      : reply.body;
                  final String ownPersonalPk = widget.facade
                      .loadOwnProfile(isShop: false)
                      .pubkey
                      .trim()
                      .toLowerCase();
                  final String ownShopPk = widget.facade
                      .loadOwnProfile(isShop: true)
                      .pubkey
                      .trim()
                      .toLowerCase();
                  final String replyPk =
                      reply.authorPubkey.trim().toLowerCase();
                  final bool isOwnReply = replyPk.isNotEmpty &&
                      (replyPk == ownPersonalPk || replyPk == ownShopPk);
                  final bool canOpenReplyAuthor =
                      replyPk.isNotEmpty && widget.onOpenProfile != null;
                  final AppLanguage lang = resolveAppLanguage(context);
                  return Padding(
                    padding: const EdgeInsets.only(bottom: 10),
                    child: Container(
                      key: Key('thread_reply_item_${reply.id}'),
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: KijijiTokens.surfacePaper,
                        borderRadius: BorderRadius.circular(16),
                      ),
                      child: Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          InkWell(
                            key: Key('thread_reply_avatar_tap_${reply.id}'),
                            borderRadius: BorderRadius.circular(999),
                            onTap: canOpenReplyAuthor
                                ? () {
                                    final NavigatorState nav =
                                        Navigator.of(context);
                                    if (nav.canPop()) nav.pop();
                                    widget.onOpenProfile!(reply.authorPubkey);
                                  }
                                : null,
                            child: CircleAvatar(
                              radius: 15,
                              backgroundColor: KijijiTokens.surfaceCardWhite,
                              child: resolvedReplyPictureUrl != null
                                  ? ClipOval(
                                      child: KijijiBlossomImage(
                                        key: Key(
                                          'thread_reply_author_avatar_${reply.id}',
                                        ),
                                        facade: widget.facade,
                                        imageUrl: resolvedReplyPictureUrl,
                                        isInternational: post.isInternational,
                                        showInternationalImages: showIntlImages,
                                        privateCommunityHosts: blockedHosts,
                                        allowedBlossomOriginUrl:
                                            _allowedBlossomOrigin,
                                        allowPublicHttps:
                                            allowPublicReplyAvatar,
                                        width: 30,
                                        height: 30,
                                        fit: BoxFit.cover,
                                        fallbackBuilder: (_) => Center(
                                          child: Text(
                                            reply.authorInitials,
                                            style: const TextStyle(
                                              fontSize: 10.5,
                                              fontWeight: FontWeight.w800,
                                              color: KijijiTokens.inkPrimary,
                                            ),
                                          ),
                                        ),
                                      ),
                                    )
                                  : Text(
                                      reply.authorInitials,
                                      style: const TextStyle(
                                        fontSize: 10.5,
                                        fontWeight: FontWeight.w800,
                                        color: KijijiTokens.inkPrimary,
                                      ),
                                    ),
                            ),
                          ),
                          const SizedBox(width: 10),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: <Widget>[
                                Row(
                                  children: <Widget>[
                                    Expanded(
                                      child: InkWell(
                                        key: Key(
                                          'thread_reply_author_${reply.id}',
                                        ),
                                        borderRadius: BorderRadius.circular(6),
                                        onTap: canOpenReplyAuthor
                                            ? () {
                                                final NavigatorState nav =
                                                    Navigator.of(context);
                                                if (nav.canPop()) nav.pop();
                                                widget.onOpenProfile!(
                                                  reply.authorPubkey,
                                                );
                                              }
                                            : null,
                                        child: Padding(
                                          padding: const EdgeInsets.symmetric(
                                            vertical: 2,
                                          ),
                                          child: Text(
                                            reply.authorName,
                                            maxLines: 1,
                                            overflow: TextOverflow.ellipsis,
                                            style: const TextStyle(
                                              fontSize: 13,
                                              fontWeight: FontWeight.w800,
                                              color: KijijiTokens.inkPrimary,
                                            ),
                                          ),
                                        ),
                                      ),
                                    ),
                                    const SizedBox(width: 6),
                                    Text(
                                      reply.timestampLabel,
                                      style: const TextStyle(
                                        fontSize: 11,
                                        color: KijijiTokens.inkMuted,
                                      ),
                                    ),
                                    if (!isOwnReply && replyPk.isNotEmpty)
                                      SizedBox(
                                        width: 44,
                                        height: 44,
                                        child: PopupMenuButton<String>(
                                          key: Key(
                                            'thread_reply_menu_${reply.id}',
                                          ),
                                          padding: EdgeInsets.zero,
                                          tooltip: 'Reply options',
                                          icon: const KijijiStiftIcon(
                                            StiftIconId.more,
                                            size: 18,
                                            color: KijijiTokens.inkSecondary,
                                          ),
                                          onSelected: (String action) {
                                            if (action == 'report') {
                                              showReportContentSheet(
                                                context: context,
                                                facade: widget.facade,
                                                targetRef: reply.id,
                                                targetLabel:
                                                    'Reply · ${reply.authorName}',
                                              ).ignore();
                                            } else if (action == 'mute') {
                                              widget.facade.toggleMutePubkey(
                                                pubkey: reply.authorPubkey,
                                                muted: true,
                                              );
                                              if (mounted) setState(() {});
                                              widget.onStateChanged();
                                            }
                                          },
                                          itemBuilder:
                                              (BuildContext _) =>
                                                  <PopupMenuEntry<String>>[
                                            if (!post.isInternational)
                                              PopupMenuItem<String>(
                                                key: Key(
                                                  'thread_reply_report_${reply.id}',
                                                ),
                                                value: 'report',
                                                child: Text(
                                                  AppStrings.t(
                                                    lang,
                                                    'report_reply',
                                                  ),
                                                ),
                                              ),
                                            PopupMenuItem<String>(
                                              key: Key(
                                                'thread_reply_mute_${reply.id}',
                                              ),
                                              value: 'mute',
                                              child: Text(
                                                AppStrings.t(
                                                  lang,
                                                  'mute_author',
                                                ),
                                              ),
                                            ),
                                          ],
                                        ),
                                      ),
                                  ],
                                ),
                                const SizedBox(height: 4),
                                Text(
                                  replyBodyText,
                                  style: const TextStyle(
                                    fontSize: 13,
                                    height: 1.4,
                                    color: KijijiTokens.inkPrimary,
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ],
                      ),
                    ),
                  );
                }),
            ],
          ),
        );

        final Widget composerFooter = Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            if (_errorMessage != null)
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 4, 16, 4),
                child: Container(
                  key: const Key('thread_reply_error_banner'),
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: KijijiTokens.statusDangerTint,
                    borderRadius: BorderRadius.circular(12),
                  ),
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
                      if (_errorTraceId != null)
                        Text(
                          'trace_id: $_errorTraceId',
                          style: const TextStyle(
                            fontSize: 10.5,
                            fontFamily: 'monospace',
                            color: KijijiTokens.inkSecondary,
                          ),
                        ),
                    ],
                  ),
                ),
              ),
            const Divider(height: 1, color: KijijiTokens.surfacePaper),
            Padding(
              padding: EdgeInsets.fromLTRB(
                12,
                8,
                12,
                bottomInset + bottomSafe + 10,
              ),
              child: _isReplyBlockedForTourist
                  ? Container(
                      key: const Key('thread_tourist_readonly_notice'),
                      padding: const EdgeInsets.symmetric(
                        horizontal: 12,
                        vertical: 10,
                      ),
                      decoration: BoxDecoration(
                        color: KijijiTokens.surfacePaper,
                        borderRadius: BorderRadius.circular(14),
                      ),
                      child: const Row(
                        children: <Widget>[
                          KijijiStiftIcon(
                            StiftIconId.tourist,
                            size: 17,
                            color: KijijiTokens.inkSecondary,
                          ),
                          SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              'Guest visitors can read replies here. Join as a community member to reply.',
                              style: TextStyle(
                                fontSize: 12,
                                color: KijijiTokens.inkSecondary,
                              ),
                            ),
                          ),
                        ],
                      ),
                    )
                  : Row(
                      children: <Widget>[
                        Expanded(
                          child: TextField(
                            key: const Key('thread_reply_input'),
                            controller: _replyController,
                            minLines: 1,
                            maxLines: 3,
                            textInputAction: TextInputAction.send,
                            onSubmitted: (_) => _submitReply(post),
                            decoration: InputDecoration(
                              hintText:
                                  widget.scope == TownsquareScope.international
                                      ? 'Write a public reply…'
                                      : 'Write a reply…',
                              filled: true,
                              fillColor: KijijiTokens.surfacePaper,
                              isDense: true,
                              contentPadding: const EdgeInsets.symmetric(
                                horizontal: 14,
                                vertical: 10,
                              ),
                              border: OutlineInputBorder(
                                borderRadius: BorderRadius.circular(20),
                                borderSide: BorderSide.none,
                              ),
                            ),
                          ),
                        ),
                        const SizedBox(width: 8),
                        SizedBox(
                          width: 44,
                          height: 44,
                          child: FilledButton(
                            key: const Key('thread_reply_send_btn'),
                            onPressed: () => _submitReply(post),
                            style: FilledButton.styleFrom(
                              backgroundColor: KijijiTokens.surfaceEspresso,
                              foregroundColor: const Color(0xFFFFFFFF),
                              padding: EdgeInsets.zero,
                              shape: const CircleBorder(),
                            ),
                            child: const KijijiStiftIcon(
                              StiftIconId.send,
                              size: 18,
                              color: Color(0xFFFFFFFF),
                            ),
                          ),
                        ),
                      ],
                    ),
            ),
          ],
        );

        return ValueListenableBuilder<double>(
          valueListenable: _sheetExtentNotifier,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              threadScrollBody,
              composerFooter,
            ],
          ),
          builder: (BuildContext animContext, double sheetExtent, Widget? body) {
            final double expandProgress =
                ((sheetExtent - _kInitialExtent) /
                        (_kMaxExtent - _kInitialExtent))
                    .clamp(0.0, 1.0);
            final double dynamicTopRadius =
                KijijiTokens.sheetTopRadius * (1.0 - expandProgress);
            final double effectiveTopSafe = topSafe * expandProgress;

            return ClipRRect(
              key: const Key('townsquare_thread_sheet'),
              borderRadius: BorderRadius.vertical(
                top: Radius.circular(dynamicTopRadius),
              ),
              child: Material(
                color: KijijiTokens.surfaceCardWhite,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: <Widget>[
                    Padding(
                      padding: EdgeInsets.only(
                        top: effectiveTopSafe + 8,
                        bottom: 4,
                      ),
                      child: Center(
                        child: Container(
                          width: 40,
                          height: 4,
                          decoration: BoxDecoration(
                            color: KijijiTokens.surfaceCappuccino,
                            borderRadius: BorderRadius.circular(999),
                          ),
                        ),
                      ),
                    ),
                    Padding(
                      padding: const EdgeInsets.fromLTRB(16, 2, 8, 8),
                      child: Row(
                        children: <Widget>[
                          const Expanded(
                            child: Text(
                              'Thread',
                              style: TextStyle(
                                fontSize: 17,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.inkPrimary,
                              ),
                            ),
                          ),
                          SizedBox(
                            width: 44,
                            height: 44,
                            child: IconButton(
                              key: Key('thread_share_btn_${post.id}'),
                              tooltip: 'Share Post',
                              onPressed: () {
                                final String link = ExternalMediaLinkSanitizer
                                    .buildShareLinkForPost(
                                  postId: post.id,
                                  isInternational: post.isInternational,
                                  authorPubkey: post.authorPubkey,
                                );
                                Clipboard.setData(ClipboardData(text: link))
                                    .ignore();
                                ScaffoldMessenger.maybeOf(context)
                                  ?..hideCurrentSnackBar()
                                  ..showSnackBar(
                                    SnackBar(
                                      key: const Key(
                                        'share_post_copied_snackbar',
                                      ),
                                      content: Text(
                                        post.isInternational
                                            ? 'Link copied'
                                            : 'Community post link copied',
                                      ),
                                      behavior: SnackBarBehavior.floating,
                                    ),
                                  );
                              },
                              icon: const KijijiStiftIcon(
                                StiftIconId.share,
                                size: 19,
                                color: KijijiTokens.inkPrimary,
                              ),
                            ),
                          ),
                          SizedBox(
                            width: 44,
                            height: 44,
                            child: IconButton(
                              key: const Key('townsquare_thread_close_btn'),
                              tooltip: 'Close',
                              onPressed: () => Navigator.of(context).pop(),
                              icon: const KijijiStiftIcon(
                                StiftIconId.close,
                                size: 20,
                                color: KijijiTokens.inkPrimary,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                    const Divider(height: 1, color: KijijiTokens.surfacePaper),
                    Expanded(child: body!),
                  ],
                ),
              ),
            );
          },
        );
      },
    );
  }
}
