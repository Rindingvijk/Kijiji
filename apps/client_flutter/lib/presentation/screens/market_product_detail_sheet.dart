/// Expandable Market Product Detail Sheet.
///
/// Features:
/// - Smooth `DraggableScrollableSheet` (`0.84 -> 1.0`, `28px -> 0px` top corner radius)
/// - Swipeable photo gallery (up to 4 photos) with strict Blossom origin pinning
/// - Live Spark-rate price-anchored card (fiat-anchored or sats-anchored)
/// - Smart Buyer CTAs (Pay at pickup -> primary Message to Arrange + secondary Pay Now;
///   Instant Bitcoin / Verified Shop -> primary Pay Now + secondary Message;
///   Reserved / Sold -> Pay Now locked with calm explanation)
/// - Owner Controls: 1-tap Available / Reserved / Sold segmented control, Edit, Renew, Delete
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, `lib/core/security/`,
/// or `rust_ffi_runtime_facade.dart` imports. Strictly Stift icons only.

import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';
import '../widgets/blossom_image.dart';
import '../widgets/photo_lightbox.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';

Future<void> showMarketProductDetailSheet({
  required BuildContext context,
  AppRuntimeFacade? facade,
  required MarketProductItem item,
  required HomeSnapshot snapshot,
  String? allowedBlossomOriginUrl,
  required ValueChanged<MarketProductItem> onPayProduct,
  required ValueChanged<MarketProductItem> onMessageSeller,
  ValueChanged<String>? onOpenSellerProfile,
  MarketListingPublishResult Function(
    MarketProductItem item,
    MarketListingStatus status,
  )? onUpdateStatus,
  ValueChanged<MarketProductItem>? onEditListing,
  MarketListingPublishResult Function(MarketProductItem item)? onRenewListing,
  MarketListingPublishResult Function(MarketProductItem item)? onDeleteListing,
}) {
  return showExpandableCommunitySheet<void>(
    context: context,
    builder: (BuildContext sheetContext) {
      return MarketProductDetailSheet(
        facade: facade,
        item: item,
        snapshot: snapshot,
        allowedBlossomOriginUrl: allowedBlossomOriginUrl,
        onPayProduct: onPayProduct,
        onMessageSeller: onMessageSeller,
        onOpenSellerProfile: onOpenSellerProfile,
        onUpdateStatus: onUpdateStatus,
        onEditListing: onEditListing,
        onRenewListing: onRenewListing,
        onDeleteListing: onDeleteListing,
      );
    },
  );
}

class MarketProductDetailSheet extends StatefulWidget {
  const MarketProductDetailSheet({
    super.key,
    this.facade,
    required this.item,
    required this.snapshot,
    this.allowedBlossomOriginUrl,
    required this.onPayProduct,
    required this.onMessageSeller,
    this.onOpenSellerProfile,
    this.onUpdateStatus,
    this.onEditListing,
    this.onRenewListing,
    this.onDeleteListing,
  });

  final AppRuntimeFacade? facade;
  final MarketProductItem item;
  final HomeSnapshot snapshot;
  final String? allowedBlossomOriginUrl;
  final ValueChanged<MarketProductItem> onPayProduct;
  final ValueChanged<MarketProductItem> onMessageSeller;
  final ValueChanged<String>? onOpenSellerProfile;
  final MarketListingPublishResult Function(
    MarketProductItem item,
    MarketListingStatus status,
  )? onUpdateStatus;
  final ValueChanged<MarketProductItem>? onEditListing;
  final MarketListingPublishResult Function(MarketProductItem item)?
      onRenewListing;
  final MarketListingPublishResult Function(MarketProductItem item)?
      onDeleteListing;

  @override
  State<MarketProductDetailSheet> createState() =>
      _MarketProductDetailSheetState();
}

class _MarketProductDetailSheetState extends State<MarketProductDetailSheet> {
  static const double _kInitialExtent = 0.84;
  static const double _kMinExtent = 0.52;
  static const double _kMaxExtent = 1.0;

  final DraggableScrollableController _sheetController =
      DraggableScrollableController();
  final PageController _photoPageController = PageController();

  late MarketProductItem _currentItem;
  double _sheetExtent = _kInitialExtent;
  int _activePhotoIndex = 0;
  String? _ownerFeedback;
  bool _ownerFeedbackIsError = false;

  @override
  void initState() {
    super.initState();
    _currentItem = widget.item;
    _sheetController.addListener(_onSheetExtentChanged);
  }

  @override
  void didUpdateWidget(covariant MarketProductDetailSheet oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.item != widget.item) {
      _currentItem = widget.item;
    }
  }

  @override
  void dispose() {
    _sheetController.removeListener(_onSheetExtentChanged);
    _sheetController.dispose();
    _photoPageController.dispose();
    super.dispose();
  }

  void _onSheetExtentChanged() {
    if (!mounted || !_sheetController.isAttached) return;
    final double next = _sheetController.size.clamp(_kMinExtent, _kMaxExtent);
    if ((next - _sheetExtent).abs() > 0.004) {
      setState(() => _sheetExtent = next);
    }
  }

  String? get _effectiveBlossomOrigin =>
      widget.allowedBlossomOriginUrl ?? widget.facade?.activeBlossomOriginUrl;

  static String _initialsForName(String name) {
    final List<String> parts = name
        .trim()
        .split(RegExp(r'\s+'))
        .where((String p) => p.isNotEmpty)
        .toList();
    if (parts.isEmpty) return 'NB';
    if (parts.length == 1) {
      final String word = parts.first;
      return word.length >= 2
          ? word.substring(0, 2).toUpperCase()
          : word.toUpperCase();
    }
    return '${parts.first[0]}${parts[1][0]}'.toUpperCase();
  }

  Widget _buildSellerAvatar() {
    final String? sellerPk = _currentItem.merchantPubkey?.trim();
    UserProfileModel? sellerProfile;
    if (sellerPk != null && sellerPk.isNotEmpty && widget.facade != null) {
      try {
        sellerProfile = widget.facade!.loadPublicProfile(sellerPk);
      } on Object {
        sellerProfile = null;
      }
    }
    final String initials = (sellerProfile != null &&
            sellerProfile.displayName.trim().isNotEmpty)
        ? sellerProfile.initials
        : _initialsForName(_currentItem.merchantName);
    final Widget fallbackInitials = Center(
      child: Text(
        initials,
        key: const Key('product_detail_seller_initials'),
        style: TextStyle(
          fontSize: 13.5,
          fontWeight: FontWeight.w800,
          color: _currentItem.isVerifiedShopListing
              ? KijijiTokens.surfaceEspresso
              : KijijiTokens.inkPrimary,
        ),
      ),
    );
    final String? resolvedAvatarUrl = sellerProfile?.pictureBytes == null
        ? AppRuntimeFacade.resolveDisplayImageUrl(
            sellerProfile?.pictureUrl,
            isInternational: false,
            showInternationalImages: false,
            allowedBlossomOriginUrl: _effectiveBlossomOrigin,
            privateCommunityHosts:
                widget.facade?.privateCommunityHosts ?? const <String>{},
            allowPublicHttps: true,
          )
        : null;
    final Widget avatarContent;
    if (sellerProfile?.pictureBytes != null &&
        sellerProfile!.pictureBytes!.isNotEmpty) {
      avatarContent = Image.memory(
        sellerProfile.pictureBytes!,
        key: const Key('product_detail_seller_avatar_memory'),
        width: 40,
        height: 40,
        fit: BoxFit.cover,
        gaplessPlayback: true,
      );
    } else if (resolvedAvatarUrl != null) {
      avatarContent = KijijiBlossomImage(
        key: const Key('product_detail_seller_avatar_image'),
        facade: widget.facade,
        imageUrl: resolvedAvatarUrl,
        allowedBlossomOriginUrl: _effectiveBlossomOrigin,
        allowPublicHttps: true,
        width: 40,
        height: 40,
        fit: BoxFit.cover,
        fallbackBuilder: (_) => fallbackInitials,
      );
    } else {
      avatarContent = fallbackInitials;
    }

    return CircleAvatar(
      key: const Key('product_detail_seller_avatar'),
      radius: 20,
      backgroundColor: _currentItem.isVerifiedShopListing
          ? KijijiTokens.surfaceSunGold
          : KijijiTokens.surfaceCardWhite,
      child: ClipOval(
        child: SizedBox(
          width: 40,
          height: 40,
          child: avatarContent,
        ),
      ),
    );
  }

  List<_GallerySlide> _buildGallerySlides() {
    final List<_GallerySlide> slides = <_GallerySlide>[];
    final List<Uint8List> memPhotos = _currentItem.effectivePhotoBytesList;
    for (final Uint8List bytes in memPhotos.take(4)) {
      slides.add(_GallerySlide.memory(bytes));
    }
    if (slides.length < 4) {
      final String? origin = _effectiveBlossomOrigin;
      for (final String rawRef in _currentItem.effectiveImageRefs) {
        if (slides.length >= 4) break;
        final String? pinnedUrl =
            AppRuntimeFacade.resolvePinnedBlossomImageUrl(
          rawRef,
          allowedBlossomOriginUrl: origin,
        );
        final String? digest = AppRuntimeFacade.extractPinnedBlossomSha256(
          pinnedUrl ?? rawRef,
          allowedBlossomOriginUrl: origin,
        );
        if (pinnedUrl != null || digest != null) {
          slides.add(_GallerySlide.network(pinnedUrl ?? rawRef));
        }
      }
    }
    return slides;
  }

  void _handleStatusChange(MarketListingStatus status) {
    if (widget.onUpdateStatus == null) return;
    final MarketListingPublishResult res =
        widget.onUpdateStatus!(_currentItem, status);
    setState(() {
      if (res.success) {
        _currentItem = res.listing ?? _currentItem.copyWith(status: status);
        _ownerFeedback = res.message;
        _ownerFeedbackIsError = false;
      } else {
        _ownerFeedback = res.message;
        _ownerFeedbackIsError = true;
      }
    });
  }

  void _handleRenew() {
    if (widget.onRenewListing == null) return;
    final MarketListingPublishResult res = widget.onRenewListing!(_currentItem);
    setState(() {
      if (res.success) {
        _currentItem = res.listing ??
            _currentItem.copyWith(status: MarketListingStatus.available);
        _ownerFeedback = res.message;
        _ownerFeedbackIsError = false;
      } else {
        _ownerFeedback = res.message;
        _ownerFeedbackIsError = true;
      }
    });
  }

  Future<void> _confirmAndDelete() async {
    if (widget.onDeleteListing == null) return;
    final bool? confirmed = await showDialog<bool>(
      context: context,
      builder: (BuildContext dialogContext) {
        return AlertDialog(
          key: const Key('product_detail_delete_confirm_dialog'),
          backgroundColor: KijijiTokens.surfaceCardWhite,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(22),
          ),
          title: const Text(
            'Delete Listing?',
            style: TextStyle(
              fontSize: 16.5,
              fontWeight: FontWeight.w800,
              color: KijijiTokens.inkPrimary,
            ),
          ),
          content: Text(
            'Remove "${_currentItem.name}" from the local market? This action cannot be undone.',
            style: const TextStyle(
              fontSize: 13.5,
              height: 1.4,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          actions: <Widget>[
            TextButton(
              key: const Key('product_detail_delete_cancel_btn'),
              style: TextButton.styleFrom(minimumSize: const Size(44, 44)),
              onPressed: () => Navigator.of(dialogContext).pop(false),
              child: const Text('Cancel'),
            ),
            FilledButton(
              key: const Key('product_detail_delete_confirm_btn'),
              style: FilledButton.styleFrom(
                backgroundColor: KijijiTokens.statusDanger,
                foregroundColor: const Color(0xFFFFFFFF),
                minimumSize: const Size(44, 44),
              ),
              onPressed: () => Navigator.of(dialogContext).pop(true),
              child: const Text('Delete'),
            ),
          ],
        );
      },
    );
    if (!mounted || confirmed != true) return;
    _handleDelete();
  }

  void _handleDelete() {
    if (widget.onDeleteListing == null) return;
    final MarketListingPublishResult res =
        widget.onDeleteListing!(_currentItem);
    if (res.success) {
      final NavigatorState nav = Navigator.of(context);
      if (nav.canPop()) {
        nav.pop();
      }
      return;
    }
    setState(() {
      _ownerFeedback = res.message;
      _ownerFeedbackIsError = true;
    });
  }

  Widget _buildDragHandle(double topSafePadding) {
    return GestureDetector(
      key: const Key('product_detail_drag_handle'),
      behavior: HitTestBehavior.opaque,
      onVerticalDragUpdate: (DragUpdateDetails details) {
        if (!_sheetController.isAttached) return;
        final double screenH = MediaQuery.sizeOf(context).height;
        if (screenH <= 0) return;
        final double deltaFraction = -(details.primaryDelta ?? 0.0) / screenH;
        final double next =
            (_sheetController.size + deltaFraction).clamp(0.25, _kMaxExtent);
        _sheetController.jumpTo(next);
      },
      onVerticalDragEnd: (DragEndDetails details) {
        if (!_sheetController.isAttached) return;
        final double velocity = details.primaryVelocity ?? 0.0;
        if (velocity > 700 || _sheetController.size < 0.56) {
          final NavigatorState nav = Navigator.of(context);
          if (nav.canPop()) {
            nav.pop();
          }
          return;
        }
        final double target = (velocity < -500 || _sheetController.size > 0.91)
            ? _kMaxExtent
            : _kInitialExtent;
        _sheetController.animateTo(
          target,
          duration: const Duration(milliseconds: 200),
          curve: Curves.easeOutCubic,
        );
      },
      child: Padding(
        padding: EdgeInsets.only(top: topSafePadding + 8, bottom: 4),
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
    );
  }

  Widget _buildStatusPill(MarketListingStatus status) {
    final Color bg;
    final Color fg;
    final StiftIconId icon;
    switch (status) {
      case MarketListingStatus.available:
        bg = KijijiTokens.statusPositiveTint;
        fg = KijijiTokens.statusPositiveInk;
        icon = StiftIconId.checkCircle;
      case MarketListingStatus.reserved:
        bg = KijijiTokens.statusCautionTint;
        fg = KijijiTokens.statusCaution;
        icon = StiftIconId.clock;
      case MarketListingStatus.sold:
        bg = KijijiTokens.surfacePaper;
        fg = KijijiTokens.inkMuted;
        icon = StiftIconId.tag;
    }
    return Container(
      key: const Key('product_detail_status_badge'),
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(999),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          KijijiStiftIcon(icon, size: 13, color: fg),
          const SizedBox(width: 5),
          Text(
            status.label,
            style: TextStyle(
              fontSize: 11.5,
              fontWeight: FontWeight.w800,
              color: fg,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildInfoPill({
    required StiftIconId icon,
    required String label,
    Key? key,
    Color bgColor = KijijiTokens.surfacePaper,
    Color fgColor = KijijiTokens.inkSecondary,
  }) {
    return Container(
      key: key,
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
      decoration: BoxDecoration(
        color: bgColor,
        borderRadius: BorderRadius.circular(999),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          KijijiStiftIcon(icon, size: 13, color: fgColor),
          const SizedBox(width: 5),
          Flexible(
            child: Text(
              label,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 11.5,
                fontWeight: FontWeight.w700,
                color: fgColor,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildGallery(List<_GallerySlide> slides) {
    final Widget placeholder = Container(
      color: KijijiTokens.surfaceEditorialTint,
      alignment: Alignment.center,
      child: const Column(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          KijijiStiftIcon(
            StiftIconId.marketStall,
            size: 46,
            color: KijijiTokens.accentBitcoin,
          ),
          SizedBox(height: 6),
          Text(
            'Community Market Listing',
            style: TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w700,
              color: KijijiTokens.inkMuted,
            ),
          ),
        ],
      ),
    );

    return ClipRRect(
      borderRadius: BorderRadius.circular(20),
      child: AspectRatio(
        aspectRatio: 16 / 10,
        child: Stack(
          fit: StackFit.expand,
          children: <Widget>[
            if (slides.isEmpty)
              placeholder
            else
              PageView.builder(
                key: const Key('product_detail_gallery'),
                controller: _photoPageController,
                itemCount: slides.length,
                onPageChanged: (int index) =>
                    setState(() => _activePhotoIndex = index),
                itemBuilder: (BuildContext ctx, int idx) {
                  final _GallerySlide slide = slides[idx];
                  final Widget photo = slide.bytes != null
                      ? Image.memory(
                          slide.bytes!,
                          fit: BoxFit.cover,
                          gaplessPlayback: true,
                          errorBuilder: (_, __, ___) => placeholder,
                        )
                      : KijijiBlossomImage(
                          facade: widget.facade,
                          imageUrl: slide.networkUrl,
                          allowedBlossomOriginUrl: _effectiveBlossomOrigin,
                          fit: BoxFit.cover,
                          fallbackBuilder: (_) => placeholder,
                        );
                  return GestureDetector(
                    key: Key('market_detail_photo_$idx'),
                    onTap: () => showKijijiPhotoLightbox(
                      context: ctx,
                      facade: widget.facade,
                      imageUrl: slide.networkUrl,
                      localBytes: slide.bytes,
                      allowedBlossomOriginUrl: _effectiveBlossomOrigin,
                      caption: _currentItem.name,
                    ),
                    child: photo,
                  );
                },
              ),
            if (_currentItem.discountTag != null &&
                _currentItem.discountTag!.trim().isNotEmpty)
              Positioned(
                top: 10,
                left: 10,
                child: Container(
                  padding:
                      const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                  decoration: BoxDecoration(
                    color: _currentItem.isVerifiedMerchantDiscount
                        ? KijijiTokens.surfaceSunGold
                        : KijijiTokens.surfacePaper,
                    border: _currentItem.isVerifiedMerchantDiscount
                        ? null
                        : Border.all(
                            color: KijijiTokens.accentBitcoin,
                            width: 1,
                          ),
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      KijijiStiftIcon(
                        _currentItem.isVerifiedMerchantDiscount
                            ? StiftIconId.verified
                            : StiftIconId.tag,
                        size: 12,
                        color: _currentItem.isVerifiedMerchantDiscount
                            ? KijijiTokens.inkPrimary
                            : KijijiTokens.accentBitcoin,
                      ),
                      const SizedBox(width: 4),
                      Text(
                        _currentItem.discountTag!,
                        style: const TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            if (slides.length > 1)
              Positioned(
                bottom: 10,
                left: 0,
                right: 0,
                child: Row(
                  key: const Key('product_detail_gallery_dots'),
                  mainAxisAlignment: MainAxisAlignment.center,
                  children: List<Widget>.generate(slides.length, (int i) {
                    final bool active = i == _activePhotoIndex;
                    return Container(
                      width: active ? 18 : 7,
                      height: 7,
                      margin: const EdgeInsets.symmetric(horizontal: 3),
                      decoration: BoxDecoration(
                        color: active
                            ? KijijiTokens.accentBitcoin
                            : const Color(0xFFFFFFFF).withValues(alpha: 0.78),
                        borderRadius: BorderRadius.circular(999),
                      ),
                    );
                  }),
                ),
              ),
          ],
        ),
      ),
    );
  }

  Widget _buildBuyerCtas(BuildContext context, int displaySats) {
    final MarketListingStatus status = _currentItem.status;
    final bool isLocked = status == MarketListingStatus.reserved ||
        status == MarketListingStatus.sold;
    final bool isPayAtPickupPrimary = !_currentItem.isVerifiedShopListing &&
        _currentItem.paymentPreference == MarketPaymentPreference.payAtPickup;

    final String messageLabel = isPayAtPickupPrimary
        ? 'Message to Arrange'
        : (_currentItem.isVerifiedShopListing
            ? 'Message Shop'
            : 'Message Seller');

    void triggerPay() {
      final NavigatorState nav = Navigator.of(context);
      if (nav.canPop()) {
        nav.pop();
      }
      widget.onPayProduct(_currentItem);
    }

    void triggerMessage() {
      final NavigatorState nav = Navigator.of(context);
      if (nav.canPop()) {
        nav.pop();
      }
      widget.onMessageSeller(_currentItem);
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        if (isLocked) ...<Widget>[
          Container(
            key: const Key('product_detail_locked_notice'),
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            decoration: BoxDecoration(
              color: status == MarketListingStatus.reserved
                  ? KijijiTokens.statusCautionTint
                  : KijijiTokens.surfacePaper,
              borderRadius: BorderRadius.circular(14),
            ),
            child: Row(
              children: <Widget>[
                KijijiStiftIcon(
                  status == MarketListingStatus.reserved
                      ? StiftIconId.clock
                      : StiftIconId.info,
                  size: 16,
                  color: status == MarketListingStatus.reserved
                      ? KijijiTokens.statusCaution
                      : KijijiTokens.inkSecondary,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    status == MarketListingStatus.reserved
                        ? 'Reserved for pickup — payments paused'
                        : 'This item has been sold',
                    style: TextStyle(
                      fontSize: 12.5,
                      fontWeight: FontWeight.w700,
                      color: status == MarketListingStatus.reserved
                          ? KijijiTokens.statusCaution
                          : KijijiTokens.inkSecondary,
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 10),
        ],
        if (isPayAtPickupPrimary) ...<Widget>[
          FilledButton.icon(
            key: const Key('product_detail_message_btn'),
            onPressed: triggerMessage,
            style: FilledButton.styleFrom(
              backgroundColor: KijijiTokens.surfaceEspresso,
              foregroundColor: const Color(0xFFFFFFFF),
              minimumSize: const Size(double.infinity, 48),
            ),
            icon: const KijijiStiftIcon(
              StiftIconId.chatBubble,
              size: 18,
              color: Color(0xFFFFFFFF),
            ),
            label: Text(messageLabel),
          ),
          const SizedBox(height: 8),
          OutlinedButton.icon(
            key: const Key('product_detail_pay_btn'),
            onPressed: isLocked ? null : triggerPay,
            style: OutlinedButton.styleFrom(
              minimumSize: const Size(double.infinity, 46),
            ),
            icon: const KijijiStiftIcon(
              StiftIconId.bolt,
              size: 17,
              color: KijijiTokens.surfaceEspresso,
            ),
            label: Text('Pay Now · ${formatGroupedInt(displaySats)} sats'),
          ),
          const SizedBox(height: 6),
          const Text(
            'Direct non-custodial payment — pay at handoff or when agreed.',
            key: Key('product_detail_non_custodial_note'),
            textAlign: TextAlign.center,
            style: TextStyle(
              fontSize: 11.5,
              color: KijijiTokens.inkMuted,
            ),
          ),
        ] else ...<Widget>[
          FilledButton.icon(
            key: const Key('product_detail_pay_btn'),
            onPressed: isLocked ? null : triggerPay,
            style: FilledButton.styleFrom(
              backgroundColor: KijijiTokens.accentBitcoin,
              foregroundColor: KijijiTokens.surfaceEspresso,
              minimumSize: const Size(double.infinity, 48),
            ),
            icon: const KijijiStiftIcon(
              StiftIconId.bolt,
              size: 18,
              color: KijijiTokens.surfaceEspresso,
            ),
            label: Text(
              isLocked
                  ? (status == MarketListingStatus.reserved
                      ? 'Pay Now (Reserved)'
                      : 'Sold')
                  : 'Pay Now · ${formatGroupedInt(displaySats)} sats',
            ),
          ),
          const SizedBox(height: 8),
          OutlinedButton.icon(
            key: const Key('product_detail_message_btn'),
            onPressed: triggerMessage,
            style: OutlinedButton.styleFrom(
              minimumSize: const Size(double.infinity, 46),
            ),
            icon: const KijijiStiftIcon(
              StiftIconId.chatBubble,
              size: 17,
              color: KijijiTokens.surfaceEspresso,
            ),
            label: Text(messageLabel),
          ),
        ],
      ],
    );
  }

  Widget _buildOwnerControls(BuildContext context) {
    final bool isP2pRenewable =
        !_currentItem.isVerifiedShopListing || _currentItem.expiresAtUnix != null;
    return Container(
      key: const Key('product_detail_owner_controls'),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: KijijiTokens.surfaceEditorialTint,
        borderRadius: BorderRadius.circular(18),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          const Text(
            'MANAGE YOUR LISTING',
            style: TextStyle(
              fontSize: 11,
              fontWeight: FontWeight.w800,
              letterSpacing: 0.7,
              color: KijijiTokens.inkMuted,
            ),
          ),
          const SizedBox(height: 8),
          Row(
            children: <Widget>[
              for (final MarketListingStatus st
                  in MarketListingStatus.values) ...<Widget>[
                Expanded(
                  child: Padding(
                    padding: EdgeInsets.only(
                      right: st == MarketListingStatus.sold ? 0 : 6,
                    ),
                    child: ChoiceChip(
                      key: Key('product_detail_status_${st.wireName}'),
                      label: SizedBox(
                        width: double.infinity,
                        child: Text(
                          st.label,
                          textAlign: TextAlign.center,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                      showCheckmark: false,
                      selected: _currentItem.status == st,
                      selectedColor: KijijiTokens.surfaceEspresso,
                      backgroundColor: KijijiTokens.surfaceCardWhite,
                      side: BorderSide.none,
                      labelStyle: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w800,
                        color: _currentItem.status == st
                            ? const Color(0xFFFFFFFF)
                            : KijijiTokens.inkPrimary,
                      ),
                      onSelected: (_) => _handleStatusChange(st),
                    ),
                  ),
                ),
              ],
            ],
          ),
          if (_ownerFeedback != null) ...<Widget>[
            const SizedBox(height: 8),
            Text(
              _ownerFeedback!,
              key: const Key('product_detail_owner_feedback'),
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w700,
                color: _ownerFeedbackIsError
                    ? KijijiTokens.statusDanger
                    : KijijiTokens.statusPositiveInk,
              ),
            ),
          ],
          const SizedBox(height: 10),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              if (widget.onEditListing != null)
                OutlinedButton.icon(
                  key: const Key('product_detail_edit_btn'),
                  onPressed: () {
                    final NavigatorState nav = Navigator.of(context);
                    if (nav.canPop()) {
                      nav.pop();
                    }
                    widget.onEditListing!(_currentItem);
                  },
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(44, 44),
                    backgroundColor: KijijiTokens.surfaceCardWhite,
                  ),
                  icon: const KijijiStiftIcon(StiftIconId.edit, size: 16),
                  label: const Text('Edit'),
                ),
              if (isP2pRenewable && widget.onRenewListing != null)
                OutlinedButton.icon(
                  key: const Key('product_detail_renew_btn'),
                  onPressed: _handleRenew,
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(44, 44),
                    backgroundColor: KijijiTokens.surfaceCardWhite,
                  ),
                  icon: const KijijiStiftIcon(StiftIconId.refresh, size: 16),
                  label: const Text('Renew'),
                ),
              if (widget.onDeleteListing != null)
                OutlinedButton.icon(
                  key: const Key('product_detail_delete_btn'),
                  onPressed: () => _confirmAndDelete().ignore(),
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(44, 44),
                    foregroundColor: KijijiTokens.statusDanger,
                    backgroundColor: KijijiTokens.surfaceCardWhite,
                  ),
                  icon: const KijijiStiftIcon(
                    StiftIconId.trash,
                    size: 16,
                    color: KijijiTokens.statusDanger,
                  ),
                  label: const Text('Delete'),
                ),
            ],
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final List<_GallerySlide> slides = _buildGallerySlides();
    final int displaySats = _currentItem.resolveDisplaySats(widget.snapshot);
    final int? displayFiatMajor =
        _currentItem.resolveDisplayFiatMajor(widget.snapshot);
    final double cornerT = ((_sheetExtent - 0.92) / 0.08).clamp(0.0, 1.0);
    final double topRadius = KijijiTokens.sheetTopRadius * (1.0 - cornerT);
    final double topSafe = MediaQuery.paddingOf(context).top * cornerT;
    final double bottomSafe = effectiveBottomSafeInset(context);

    return DraggableScrollableSheet(
      controller: _sheetController,
      initialChildSize: _kInitialExtent,
      minChildSize: _kMinExtent,
      maxChildSize: _kMaxExtent,
      snap: true,
      snapSizes: const <double>[_kInitialExtent, _kMaxExtent],
      expand: false,
      builder: (BuildContext sheetContext, ScrollController scrollController) {
        return ClipRRect(
          borderRadius: BorderRadius.vertical(top: Radius.circular(topRadius)),
          child: Material(
            key: const Key('market_product_detail_sheet'),
            color: KijijiTokens.surfaceCardWhite,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                _buildDragHandle(topSafe),
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 2, 8, 8),
                  child: Row(
                    children: <Widget>[
                      _buildStatusPill(_currentItem.status),
                      const SizedBox(width: 8),
                      if (_currentItem.category != null &&
                          _currentItem.category!.trim().isNotEmpty)
                        Flexible(
                          child: _buildInfoPill(
                            icon: StiftIconId.tag,
                            label: _currentItem.category!,
                          ),
                        ),
                      const Spacer(),
                      SizedBox(
                        width: 44,
                        height: 44,
                        child: IconButton(
                          key: const Key('product_detail_close_btn'),
                          tooltip: 'Close',
                          onPressed: () {
                            final NavigatorState nav = Navigator.of(context);
                            if (nav.canPop()) nav.pop();
                          },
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
                Expanded(
                  child: SingleChildScrollView(
                    controller: scrollController,
                    physics: const ClampingScrollPhysics(),
                    padding: EdgeInsets.fromLTRB(
                      16,
                      4,
                      16,
                      bottomSafe + 24,
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: <Widget>[
                      _buildGallery(slides),
                      const SizedBox(height: 14),
                      Text(
                        _currentItem.name,
                        key: const Key('product_detail_title'),
                        style: const TextStyle(
                          fontSize: 20,
                          fontWeight: FontWeight.w800,
                          height: 1.2,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                      const SizedBox(height: 12),

                      // Live price-anchored price card
                      Container(
                        key: const Key('product_detail_price_card'),
                        padding: const EdgeInsets.all(14),
                        decoration: BoxDecoration(
                          color: KijijiTokens.surfacePaper,
                          borderRadius: BorderRadius.circular(18),
                        ),
                        child: Row(
                          children: <Widget>[
                            Expanded(
                              child: Directionality(
                                textDirection: TextDirection.ltr,
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: <Widget>[
                                    if (displayFiatMajor != null) ...<Widget>[
                                      Text(
                                        '${formatGroupedInt(displayFiatMajor)} ${widget.snapshot.fiatCurrency}',
                                        key: const Key(
                                          'product_detail_fiat_price',
                                        ),
                                        style: const TextStyle(
                                          fontSize: 22,
                                          fontWeight: FontWeight.w800,
                                          color: KijijiTokens.inkPrimary,
                                          fontFeatures:
                                              KijijiTokens.tabularFigures,
                                        ),
                                      ),
                                      Text(
                                        '${formatGroupedInt(displaySats)} sats',
                                        key: const Key(
                                          'product_detail_sats_price',
                                        ),
                                        style: const TextStyle(
                                          fontSize: 13.5,
                                          fontWeight: FontWeight.w700,
                                          color: KijijiTokens.inkSecondary,
                                          fontFeatures:
                                              KijijiTokens.tabularFigures,
                                        ),
                                      ),
                                    ] else
                                      Text(
                                        '${formatGroupedInt(displaySats)} sats',
                                        key: const Key(
                                          'product_detail_sats_price',
                                        ),
                                        style: const TextStyle(
                                          fontSize: 22,
                                          fontWeight: FontWeight.w800,
                                          color: KijijiTokens.inkPrimary,
                                          fontFeatures:
                                              KijijiTokens.tabularFigures,
                                        ),
                                      ),
                                  ],
                                ),
                              ),
                            ),
                            Container(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 10,
                                vertical: 6,
                              ),
                              decoration: BoxDecoration(
                                color: KijijiTokens.surfaceCardWhite,
                                borderRadius: BorderRadius.circular(999),
                              ),
                              child: Text(
                                _currentItem.isSatsAnchored
                                    ? 'Fixed in sats'
                                    : 'Priced in ${_currentItem.currency}',
                                style: const TextStyle(
                                  fontSize: 11,
                                  fontWeight: FontWeight.w700,
                                  color: KijijiTokens.inkSecondary,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                      const SizedBox(height: 12),

                      // Stock, Fulfillment, Payment Preference & Zero-GPS Pickup Area pills
                      Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        children: <Widget>[
                          _buildInfoPill(
                            key: const Key('product_detail_stock_pill'),
                            icon: StiftIconId.package,
                            label: _currentItem.stockMode.label,
                          ),
                          _buildInfoPill(
                            key: const Key('product_detail_fulfillment_pill'),
                            icon: _currentItem.fulfillmentMode ==
                                    MarketFulfillmentMode.localDelivery
                                ? StiftIconId.truck
                                : StiftIconId.handshake,
                            label: _currentItem.fulfillmentMode.label,
                          ),
                          _buildInfoPill(
                            key: const Key('product_detail_payment_pill'),
                            icon: StiftIconId.bolt,
                            label: _currentItem.paymentPreference.label,
                          ),
                          if (_currentItem.pickupArea != null &&
                              _currentItem.pickupArea!.trim().isNotEmpty)
                            _buildInfoPill(
                              key: const Key('product_detail_pickup_area_pill'),
                              icon: StiftIconId.location,
                              label: _currentItem.pickupArea!.trim(),
                            ),
                        ],
                      ),

                      if (_currentItem.description.trim().isNotEmpty) ...<Widget>[
                        const SizedBox(height: 14),
                        Text(
                          _currentItem.description,
                          key: const Key('product_detail_description'),
                          style: const TextStyle(
                            fontSize: 14,
                            height: 1.45,
                            color: KijijiTokens.inkSecondary,
                          ),
                        ),
                      ],

                      if (_currentItem.tags.isNotEmpty) ...<Widget>[
                        const SizedBox(height: 12),
                        Wrap(
                          spacing: 6,
                          runSpacing: 6,
                          children: _currentItem.tags
                              .map(
                                (String tag) => Container(
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 9,
                                    vertical: 4,
                                  ),
                                  decoration: BoxDecoration(
                                    color: KijijiTokens.surfaceEditorialTint,
                                    borderRadius: BorderRadius.circular(999),
                                  ),
                                  child: Text(
                                    '#$tag',
                                    style: const TextStyle(
                                      fontSize: 11.5,
                                      fontWeight: FontWeight.w700,
                                      color: KijijiTokens.inkSecondary,
                                    ),
                                  ),
                                ),
                              )
                              .toList(),
                        ),
                      ],

                      const SizedBox(height: 14),

                      // Clickable Seller Row -> opens PublicProfileSheet
                      Material(
                        color: KijijiTokens.surfacePaper,
                        borderRadius: BorderRadius.circular(16),
                        child: InkWell(
                          key: const Key('product_detail_seller_row'),
                          borderRadius: BorderRadius.circular(16),
                          onTap: _currentItem.merchantPubkey != null &&
                                  widget.onOpenSellerProfile != null
                              ? () {
                                  final NavigatorState nav =
                                      Navigator.of(context);
                                  if (nav.canPop()) nav.pop();
                                  widget.onOpenSellerProfile!(
                                    _currentItem.merchantPubkey!,
                                  );
                                }
                              : null,
                          child: Padding(
                            padding: const EdgeInsets.all(12),
                            child: Row(
                              children: <Widget>[
                                _buildSellerAvatar(),
                                const SizedBox(width: 10),
                                Expanded(
                                  child: Column(
                                    crossAxisAlignment:
                                        CrossAxisAlignment.start,
                                    children: <Widget>[
                                      Text(
                                        _currentItem.merchantName,
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                        style: const TextStyle(
                                          fontSize: 14.5,
                                          fontWeight: FontWeight.w800,
                                          color: KijijiTokens.inkPrimary,
                                        ),
                                      ),
                                      Text(
                                        _currentItem.isVerifiedShopListing
                                            ? 'Verified Community Shop'
                                            : 'Community Neighbor · P2P',
                                        style: const TextStyle(
                                          fontSize: 12,
                                          fontWeight: FontWeight.w600,
                                          color: KijijiTokens.inkSecondary,
                                        ),
                                      ),
                                    ],
                                  ),
                                ),
                                if (_currentItem.merchantPubkey != null &&
                                    widget.onOpenSellerProfile != null)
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

                      const SizedBox(height: 16),

                      // Owner controls for own listing; Buyer CTAs only for non-own listings (`SEC-MKT-L4`)
                      if (_currentItem.isOwnListing)
                        _buildOwnerControls(context)
                      else
                        _buildBuyerCtas(context, displaySats),
                    ],
                  ),
                ),
                ),
              ],
            ),
          ),
        );
      },
    );
  }
}

class _GallerySlide {
  const _GallerySlide.memory(this.bytes) : networkUrl = null;
  const _GallerySlide.network(this.networkUrl) : bytes = null;

  final Uint8List? bytes;
  final String? networkUrl;
}
