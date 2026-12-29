/// Redesigned Market Tab Body (`docs/design/DESIGN.md` v2, Human-approved `/grill-me` 2026-12-20).
///
/// Features:
/// - Products sub-tab: Horizontal category & filter chips (`All`, `Deals`, `My Listings`,
///   categories) + responsive 2-column visual product grid with live Spark-rate price anchoring,
///   status/discount pills, and Verified Shop badges; tapping any card opens `MarketProductDetailSheet`.
/// - Merchants sub-tab: Tappable Sun-Gold `Local Bitcoin Map · <Community>` card -> Zero-GPS
///   `LocalMerchantMapSheet`, `All` / `On Kijiji` / `OpenStreetMap` filter pills, hybrid
///   verified Kijiji merchant cards (Profile + Pay + Map Pin) and external OpenStreetMap
///   Bitcoin shop cards (Lightning/On-chain/hours + Map Pin, zero Nostr profile/Pay),
///   and calm non-merchant footer hint.
///
/// Strictly Tier 3 (`DAG-03`): ZERO imports of `lib/core/security/` or `dart:ffi`.
/// Strictly Stift icons only (`test/stift_icon_set_test.dart`).

import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../screens/local_merchant_map_sheet.dart';
import '../screens/merchant_claim_sheet.dart';
import '../theme.dart';
import '../widgets/blossom_image.dart';
import '../widgets/empty_state_sticker.dart';
import '../widgets/stift_icon.dart';

class MarketTabBody extends StatefulWidget {
  const MarketTabBody({
    super.key,
    this.facade,
    required this.section,
    required this.searchQuery,
    required this.snapshot,
    required this.products,
    required this.merchants,
    required this.onPayProduct,
    required this.onClearSearch,
    this.onSelectProduct,
    this.onOpenProfile,
    this.onOpenMerchantMap,
    this.onPayMerchant,
    this.regionalMapMerchants = const <MarketMerchantItem>[],
    this.mapConfig,
    this.activeRelayHost,
    this.platformLnurlDomain,
    this.allowedBlossomOriginUrl,
    this.isLiveCommunityMode = false,
    this.isLiveNetworkEnabled = false,
    this.onRefreshMerchants,
    this.onClaimOsmShop,
    this.onRequestNewShop,
  });

  final AppRuntimeFacade? facade;
  final MarketSection section;
  final String searchQuery;
  final HomeSnapshot snapshot;
  final List<MarketProductItem> products;
  final List<MarketMerchantItem> merchants;
  final ValueChanged<MarketProductItem> onPayProduct;
  final VoidCallback onClearSearch;
  final ValueChanged<MarketProductItem>? onSelectProduct;
  final ValueChanged<String>? onOpenProfile;
  final ValueChanged<MarketMerchantItem?>? onOpenMerchantMap;
  final ValueChanged<MarketMerchantItem>? onPayMerchant;
  final List<MarketMerchantItem> regionalMapMerchants;
  final CommunityMapConfig? mapConfig;
  final String? activeRelayHost;
  final String? platformLnurlDomain;
  final String? allowedBlossomOriginUrl;
  final bool isLiveCommunityMode;
  final bool isLiveNetworkEnabled;
  final VoidCallback? onRefreshMerchants;
  final ValueChanged<MarketMerchantItem>? onClaimOsmShop;
  final VoidCallback? onRequestNewShop;

  @override
  State<MarketTabBody> createState() => _MarketTabBodyState();
}

class _MarketTabBodyState extends State<MarketTabBody> {
  static const String _kFilterAll = 'All';
  static const String _kFilterDeals = 'Deals';
  static const String _kFilterMine = 'My Listings';

  static const String _kMerchantFilterAll = 'all';
  static const String _kMerchantFilterKijiji = 'kijiji';
  static const String _kMerchantFilterOsm = 'osm';

  String _selectedFilter = _kFilterAll;
  String _selectedMerchantFilter = _kMerchantFilterAll;
  MerchantVerificationClaimModel? _myClaim;
  bool _claimLoadedForMerchants = false;

  bool get _canClaimShop =>
      widget.facade?.canClaimMerchantShop ??
      (widget.onClaimOsmShop != null || widget.onRequestNewShop != null);

  @override
  void initState() {
    super.initState();
    if (widget.section == MarketSection.merchants) {
      _refreshMyClaim().ignore();
    }
  }

  Future<void> _refreshMyClaim() async {
    final AppRuntimeFacade? facade = widget.facade;
    if (facade == null || !facade.canClaimMerchantShop) {
      if (mounted && _myClaim != null) {
        setState(() => _myClaim = null);
      }
      return;
    }
    _claimLoadedForMerchants = true;
    try {
      final MerchantVerificationClaimModel? claim =
          await facade.loadMyMerchantClaim();
      if (!mounted) return;
      setState(() => _myClaim = claim);
    } on Object {
      // Non-fatal while offline or unauthenticated.
    }
  }

  void _handleClaimOsmShop(BuildContext context, MarketMerchantItem merchant) {
    if (!_canClaimShop) return;
    if (widget.onClaimOsmShop != null) {
      widget.onClaimOsmShop!(merchant);
      return;
    }
    final AppRuntimeFacade? facade = widget.facade;
    if (facade == null) return;
    showMerchantClaimSheet(
      context: context,
      facade: facade,
      osmMerchant: merchant,
      onClaimChanged: () => _refreshMyClaim().ignore(),
    ).ignore();
  }

  void _handleRequestNewShop(BuildContext context) {
    if (!_canClaimShop) return;
    if (widget.onRequestNewShop != null) {
      widget.onRequestNewShop!();
      return;
    }
    final AppRuntimeFacade? facade = widget.facade;
    if (facade == null) return;
    showMerchantClaimSheet(
      context: context,
      facade: facade,
      onClaimChanged: () => _refreshMyClaim().ignore(),
    ).ignore();
  }

  List<({String id, String label, String keySuffix})> _buildFilterChips() {
    final List<({String id, String label, String keySuffix})> chips =
        <({String id, String label, String keySuffix})>[
      (id: _kFilterAll, label: 'All', keySuffix: 'all'),
      (id: _kFilterDeals, label: 'Deals', keySuffix: 'deals'),
      (id: _kFilterMine, label: 'My Listings', keySuffix: 'mine'),
    ];
    final Set<String> reservedLower = <String>{
      _kFilterAll.toLowerCase(),
      _kFilterDeals.toLowerCase(),
      _kFilterMine.toLowerCase(),
    };
    final Set<String> usedSuffixes = <String>{'all', 'deals', 'mine'};
    final List<String> communityCategories =
        widget.snapshot.effectiveMarketCategories;
    for (int i = 0; i < communityCategories.length; i++) {
      final String cat = communityCategories[i];
      if (reservedLower.contains(cat.toLowerCase())) continue;
      final String base = marketCategoryKeySuffix(cat);
      final String suffix = usedSuffixes.add(base) ? base : '${base}_$i';
      chips.add((id: cat, label: formatCategoryLabel(cat), keySuffix: suffix));
    }
    return chips;
  }

  @override
  void didUpdateWidget(covariant MarketTabBody oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (_selectedFilter != _kFilterAll &&
        _selectedFilter != _kFilterDeals &&
        _selectedFilter != _kFilterMine &&
        !widget.snapshot.effectiveMarketCategories.contains(_selectedFilter)) {
      _selectedFilter = _kFilterAll;
    }
    if (widget.section == MarketSection.merchants &&
        (!_claimLoadedForMerchants ||
            oldWidget.section != MarketSection.merchants ||
            !identical(oldWidget.facade, widget.facade))) {
      _refreshMyClaim().ignore();
    }
  }

  void _openMapSheet(BuildContext context, [MarketMerchantItem? focused]) {
    if (widget.onOpenMerchantMap != null) {
      widget.onOpenMerchantMap!(focused);
      return;
    }
    showLocalMerchantMapSheet(
      context: context,
      communityShortName: widget.snapshot.communityShortName,
      merchants: AppRuntimeFacade.mergeAndDeduplicateMapMerchants(
        widget.merchants,
        widget.regionalMapMerchants,
      ),
      facade: widget.facade,
      focusedMerchant: focused,
      mapConfig: widget.mapConfig,
      activeRelayHost: widget.activeRelayHost,
      platformLnurlDomain: widget.platformLnurlDomain,
      allowedBlossomOriginUrl: widget.allowedBlossomOriginUrl,
      isLiveNetworkEnabled: widget.isLiveNetworkEnabled,
      onOpenMerchantProfile: widget.onOpenProfile,
      onPayMerchant: widget.onPayMerchant,
      onClaimOsmShop: _canClaimShop
          ? (MarketMerchantItem m) => _handleClaimOsmShop(context, m)
          : null,
    ).ignore();
  }

  void _handleCardTap(MarketProductItem item) {
    if (widget.onSelectProduct != null) {
      widget.onSelectProduct!(item);
      return;
    }
    widget.onPayProduct(item);
  }

  bool _matchesFilter(MarketProductItem item) {
    if (_selectedFilter == _kFilterAll) return true;
    if (_selectedFilter == _kFilterDeals) {
      return item.discountTag != null && item.discountTag!.trim().isNotEmpty;
    }
    if (_selectedFilter == _kFilterMine) {
      return item.isOwnListing;
    }
    return item.category == _selectedFilter;
  }

  static String _initialsFor(String name) {
    final List<String> parts = name
        .trim()
        .split(RegExp(r'\s+'))
        .where((String s) => s.isNotEmpty)
        .toList();
    if (parts.isEmpty) return 'KJ';
    if (parts.length == 1) {
      final String w = parts.first;
      return w.length >= 2 ? w.substring(0, 2).toUpperCase() : w.toUpperCase();
    }
    return '${parts.first[0]}${parts[1][0]}'.toUpperCase();
  }

  @override
  Widget build(BuildContext context) {
    final String needle = widget.searchQuery.trim().toLowerCase();

    if (widget.section == MarketSection.products) {
      final List<({String id, String label, String keySuffix})> filterChips =
          _buildFilterChips();
      final List<MarketProductItem> filtered = widget.products.where((
        MarketProductItem p,
      ) {
        if (!_matchesFilter(p)) return false;
        if (needle.isEmpty) return true;
        return p.name.toLowerCase().contains(needle) ||
            p.description.toLowerCase().contains(needle) ||
            p.merchantName.toLowerCase().contains(needle) ||
            (p.category?.toLowerCase().contains(needle) ?? false) ||
            (p.discountTag?.toLowerCase().contains(needle) ?? false) ||
            (p.pickupArea?.toLowerCase().contains(needle) ?? false) ||
            p.tags.any((String t) => t.toLowerCase().contains(needle));
      }).toList();

      final double textScale =
          MediaQuery.textScalerOf(context).scale(14.0) / 14.0;
      final double cardExtent =
          (256.0 + (textScale > 1.05 ? (textScale - 1.0) * 72.0 : 0.0))
              .clamp(256.0, 340.0);

      return CustomScrollView(
        key: const Key('market_products_scroll'),
        physics: const AlwaysScrollableScrollPhysics(),
        slivers: <Widget>[
          SliverToBoxAdapter(
            child: SizedBox(
              height: 56,
              child: ListView.separated(
                key: const Key('market_filter_chips'),
                scrollDirection: Axis.horizontal,
                padding: const EdgeInsetsDirectional.fromSTEB(16, 8, 16, 4),
                itemCount: filterChips.length,
                separatorBuilder: (_, __) => const SizedBox(width: 8),
                itemBuilder: (BuildContext ctx, int idx) {
                  final ({String id, String label, String keySuffix}) chip =
                      filterChips[idx];
                  final bool selected = _selectedFilter == chip.id;
                  return ChoiceChip(
                    key: Key('market_filter_${chip.keySuffix}'),
                    label: Text(chip.label),
                    materialTapTargetSize: MaterialTapTargetSize.padded,
                    showCheckmark: false,
                    selected: selected,
                    selectedColor: KijijiTokens.surfaceEspresso,
                    backgroundColor: KijijiTokens.surfaceCardWhite,
                    side: BorderSide.none,
                    labelStyle: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w800,
                      color: selected
                          ? const Color(0xFFFFFFFF)
                          : KijijiTokens.inkPrimary,
                    ),
                    onSelected: (_) => setState(() => _selectedFilter = chip.id),
                  );
                },
              ),
            ),
          ),
          if (filtered.isEmpty)
            SliverFillRemaining(
              hasScrollBody: false,
              child: Center(
                child: Padding(
                  padding: const EdgeInsets.fromLTRB(16, 16, 16, 116),
                  child: EmptyStateStickerView(
                    assetPath: 'assets/stickers/discounts_empty.png',
                    title: _selectedFilter == _kFilterMine
                        ? 'No listings posted yet'
                        : 'No matching stalls nearby',
                    subtitle: _selectedFilter == _kFilterMine
                        ? 'Tap the + button to share a product or deal with your local community.'
                        : 'Try another filter or search term to explore verified community shops and neighbors.',
                    ctaLabel: _selectedFilter != _kFilterAll
                        ? 'Show All Products'
                        : 'Clear Search',
                    onCtaPressed: () {
                      setState(() => _selectedFilter = _kFilterAll);
                      widget.onClearSearch();
                    },
                  ),
                ),
              ),
            )
          else
            SliverPadding(
              padding: const EdgeInsets.fromLTRB(16, 10, 16, 116),
              sliver: SliverGrid(
                key: const Key('market_products_grid'),
                gridDelegate: SliverGridDelegateWithFixedCrossAxisCount(
                  crossAxisCount: 2,
                  mainAxisSpacing: 12,
                  crossAxisSpacing: 12,
                  mainAxisExtent: cardExtent,
                ),
                delegate: SliverChildBuilderDelegate(
                  (BuildContext ctx, int index) {
                    return _buildProductGridCard(filtered[index]);
                  },
                  childCount: filtered.length,
                ),
              ),
            ),
        ],
      );
    }

    // Merchants Sub-Tab (Hybrid: Verified Kijiji Shops + OpenStreetMap Bitcoin Places, `ADR-0007` §9)
    final List<MarketMerchantItem> allMerchants =
        AppRuntimeFacade.mergeAndDeduplicateMapMerchants(
      widget.merchants,
      widget.regionalMapMerchants,
    );
    final int externalOsmCount = allMerchants
        .where(
          (MarketMerchantItem m) =>
              !m.verifiedByCommunity ||
              m.source == 'osm_external' ||
              m.source == 'btcmap_regional',
        )
        .length;
    final int verifiedKijijiCount = allMerchants.length - externalOsmCount;

    final List<MarketMerchantItem> filteredMerchants =
        allMerchants.where((MarketMerchantItem m) {
      if (_selectedMerchantFilter == _kMerchantFilterKijiji &&
          m.isExternalOsmMerchant) {
        return false;
      }
      if (_selectedMerchantFilter == _kMerchantFilterOsm &&
          !m.isExternalOsmMerchant) {
        return false;
      }
      if (needle.isEmpty) return true;
      return m.name.toLowerCase().contains(needle) ||
          m.specialty.toLowerCase().contains(needle) ||
          m.neighborhood.toLowerCase().contains(needle) ||
          m.openingHours.toLowerCase().contains(needle) ||
          (m.activeDiscountBadge?.toLowerCase().contains(needle) ?? false);
    }).toList();

    final String merchantCountText = externalOsmCount > 0
        ? '$verifiedKijijiCount verified · $externalOsmCount OpenStreetMap · Your location is never tracked'
        : (verifiedKijijiCount == 1
            ? '1 verified local merchant · Your location is never tracked'
            : '$verifiedKijijiCount verified local merchants · Your location is never tracked');

    return ListView(
      key: const Key('market_merchants_list'),
      physics: const AlwaysScrollableScrollPhysics(),
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 116),
      children: <Widget>[
        BorderlessCard(
          color: KijijiTokens.surfaceSunGold,
          padding: EdgeInsets.zero,
          child: InkWell(
            key: const Key('market_btcmap_card'),
            borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
            onTap: () => _openMapSheet(context),
            child: Padding(
              padding: const EdgeInsets.all(14),
              child: Row(
                children: <Widget>[
                  Image.asset(
                    'assets/illustrations/market_stall.png',
                    width: 48,
                    height: 48,
                    fit: BoxFit.contain,
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Text(
                          'Local Bitcoin Map · ${widget.snapshot.communityShortName}',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 15,
                            fontWeight: FontWeight.w800,
                            color: KijijiTokens.inkPrimary,
                          ),
                        ),
                        const SizedBox(height: 2),
                        Text(
                          merchantCountText,
                          style: const TextStyle(
                            fontSize: 12,
                            color: KijijiTokens.inkSecondary,
                          ),
                        ),
                        const SizedBox(height: 4),
                        const Row(
                          children: <Widget>[
                            KijijiStiftIcon(
                              StiftIconId.map,
                              size: 13,
                              color: KijijiTokens.surfaceEspresso,
                            ),
                            SizedBox(width: 4),
                            Flexible(
                              child: Text(
                                'Tap to explore local Bitcoin map',
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(
                                  fontSize: 11.5,
                                  fontWeight: FontWeight.w800,
                                  color: KijijiTokens.surfaceEspresso,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(width: 6),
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
        if (allMerchants.isNotEmpty) ...<Widget>[
          const SizedBox(height: 10),
          SingleChildScrollView(
            key: const Key('market_merchant_filter_chips'),
            scrollDirection: Axis.horizontal,
            child: Row(
              children: <Widget>[
                _buildMerchantFilterChip(
                  id: _kMerchantFilterAll,
                  label: 'All',
                  chipKey: const Key('market_merchant_filter_all'),
                ),
                const SizedBox(width: 8),
                _buildMerchantFilterChip(
                  id: _kMerchantFilterKijiji,
                  label: 'On Kijiji',
                  chipKey: const Key('market_merchant_filter_kijiji'),
                ),
                const SizedBox(width: 8),
                _buildMerchantFilterChip(
                  id: _kMerchantFilterOsm,
                  label: 'OpenStreetMap',
                  chipKey: const Key('market_merchant_filter_osm'),
                ),
              ],
            ),
          ),
        ],
        const SizedBox(height: 12),
        if (filteredMerchants.isEmpty &&
            (needle.isNotEmpty || _selectedMerchantFilter != _kMerchantFilterAll))
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 20),
            child: EmptyStateStickerView(
              assetPath: 'assets/stickers/discounts_empty.png',
              title: 'No matching merchants',
              subtitle:
                  'Try another filter or search term to view local Bitcoin shops in ${widget.snapshot.communityShortName}.',
              ctaLabel: 'Show All Merchants',
              onCtaPressed: () {
                setState(() => _selectedMerchantFilter = _kMerchantFilterAll);
                widget.onClearSearch();
              },
              imageSize: 120,
            ),
          )
        else if (filteredMerchants.isEmpty && widget.isLiveCommunityMode)
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 12),
            child: EmptyStateStickerView(
              key: const Key('market_merchants_live_empty_state'),
              assetPath: 'assets/stickers/discounts_empty.png',
              title: 'No verified merchants yet',
              subtitle:
                  'Verified community shops accepting instant Bitcoin will appear here once added.',
              ctaLabel: widget.onRefreshMerchants != null ? 'Refresh' : null,
              onCtaPressed: widget.onRefreshMerchants,
              imageSize: 120,
            ),
          )
        else
          ...filteredMerchants.map(
            (MarketMerchantItem m) => _buildMerchantCard(context, m),
          ),
        const SizedBox(height: 8),
        _buildMerchantsFooter(context),
      ],
    );
  }

  Widget _buildMerchantsFooter(BuildContext context) {
    final bool canClaim = _canClaimShop;
    final MerchantVerificationClaimModel? pendingClaim =
        (_myClaim != null && _myClaim!.isPending) ? _myClaim : null;

    if (!canClaim) {
      return const Padding(
        padding: EdgeInsets.symmetric(horizontal: 6, vertical: 8),
        child: Row(
          key: Key('market_non_merchant_footer'),
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            KijijiStiftIcon(
              StiftIconId.info,
              size: 15,
              color: KijijiTokens.inkMuted,
            ),
            SizedBox(width: 7),
            Expanded(
              child: Text(
                'Run a local shop? Ask a community steward to verify your shop.',
                style: TextStyle(
                  fontSize: 12,
                  height: 1.35,
                  color: KijijiTokens.inkMuted,
                ),
              ),
            ),
          ],
        ),
      );
    }

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 6),
      child: BorderlessCard(
        key: const Key('market_non_merchant_footer'),
        color: KijijiTokens.surfaceCardWhite,
        padding: EdgeInsets.zero,
        child: InkWell(
          key: const Key('request_new_shop_verification_btn'),
          borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
          onTap: () => _handleRequestNewShop(context),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 13),
            child: Row(
              children: <Widget>[
                Container(
                  width: 36,
                  height: 36,
                  decoration: BoxDecoration(
                    color: pendingClaim != null
                        ? KijijiTokens.surfaceSunGold
                        : KijijiTokens.surfacePaper,
                    borderRadius: BorderRadius.circular(11),
                  ),
                  child: Center(
                    child: KijijiStiftIcon(
                      pendingClaim != null
                          ? StiftIconId.hourglass
                          : StiftIconId.marketStall,
                      size: 18,
                      color: KijijiTokens.surfaceEspresso,
                    ),
                  ),
                ),
                const SizedBox(width: 11),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        pendingClaim != null
                            ? 'Shop verification pending · ${pendingClaim.requestedShopName}'
                            : 'Run a local shop? Request verification',
                        style: const TextStyle(
                          fontSize: 13,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        pendingClaim != null
                            ? 'Tap to view status or withdraw your request'
                            : 'Get verified in person by a community steward',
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

  Widget _buildProductGridCard(MarketProductItem item) {
    final int displaySats = item.resolveDisplaySats(widget.snapshot);
    final int? fiatEstimate = item.resolveDisplayFiatMajor(widget.snapshot);
    final bool hasDiscount =
        item.discountTag != null && item.discountTag!.trim().isNotEmpty;
    final bool isReserved = item.status == MarketListingStatus.reserved;
    final bool isSold = item.status == MarketListingStatus.sold;

    final List<Uint8List> memPhotos = item.effectivePhotoBytesList;
    final String? effectiveOrigin =
        widget.allowedBlossomOriginUrl ?? widget.facade?.activeBlossomOriginUrl;
    final String? rawPhotoRef =
        item.effectiveImageRefs.isNotEmpty ? item.effectiveImageRefs.first : null;
    final String? pinnedPhotoUrl = rawPhotoRef != null
        ? AppRuntimeFacade.resolvePinnedBlossomImageUrl(
            rawPhotoRef,
            allowedBlossomOriginUrl: effectiveOrigin,
          )
        : null;
    final bool hasPinnedPhotoRef = pinnedPhotoUrl != null ||
        (rawPhotoRef != null &&
            AppRuntimeFacade.extractPinnedBlossomSha256(
                  rawPhotoRef,
                  allowedBlossomOriginUrl: effectiveOrigin,
                ) !=
                null);

    const Widget photoPlaceholder = KijijiStiftIcon(
      StiftIconId.marketStall,
      size: 30,
      color: KijijiTokens.accentBitcoinInk,
    );

    Widget photoWidget = photoPlaceholder;
    if (memPhotos.isNotEmpty) {
      photoWidget = Image.memory(
        memPhotos.first,
        key: Key('market_product_photo_${item.id}'),
        fit: BoxFit.cover,
        gaplessPlayback: true,
        errorBuilder: (_, __, ___) => photoPlaceholder,
      );
    } else if (hasPinnedPhotoRef) {
      photoWidget = KijijiBlossomImage(
        key: Key('market_product_photo_${item.id}'),
        facade: widget.facade,
        imageUrl: pinnedPhotoUrl ?? rawPhotoRef,
        allowedBlossomOriginUrl: effectiveOrigin,
        fit: BoxFit.cover,
        fallbackBuilder: (_) => photoPlaceholder,
      );
    }

    return BorderlessCard(
      key: Key('market_product_card_${item.id}'),
      padding: EdgeInsets.zero,
      child: InkWell(
        onTap: () => _handleCardTap(item),
        borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            // Large clean photo header + top-left status/discount pill
            SizedBox(
              height: 118,
              child: Stack(
                fit: StackFit.expand,
                children: <Widget>[
                  ColoredBox(
                    color: KijijiTokens.surfaceEditorialTint,
                    child: Opacity(
                      opacity: isSold ? 0.55 : 1.0,
                      child: photoWidget,
                    ),
                  ),
                  if (isReserved || isSold)
                    Positioned(
                      top: 8,
                      left: 8,
                      right: 8,
                      child: Align(
                        alignment: Alignment.topLeft,
                        child: Container(
                          key: Key('market_product_status_${item.id}'),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 8,
                            vertical: 3,
                          ),
                          decoration: BoxDecoration(
                            color: isReserved
                                ? KijijiTokens.statusCautionTint
                                : KijijiTokens.surfaceEspresso,
                            borderRadius: BorderRadius.circular(999),
                          ),
                          child: Text(
                            isReserved ? 'Reserved' : 'Sold',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 10.5,
                              fontWeight: FontWeight.w800,
                              color: isReserved
                                  ? KijijiTokens.statusCaution
                                  : const Color(0xFFFFFFFF),
                            ),
                          ),
                        ),
                      ),
                    )
                  else if (hasDiscount)
                    Positioned(
                      top: 8,
                      left: 8,
                      right: 8,
                      child: Align(
                        alignment: Alignment.topLeft,
                        child: _buildDiscountPill(item),
                      ),
                    ),
                ],
              ),
            ),

            // Product title, live price-anchored fiat + sats, seller row
            Expanded(
              child: Padding(
                padding: const EdgeInsets.fromLTRB(10, 9, 10, 10),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      item.name,
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 13.5,
                        height: 1.25,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                    const Spacer(),
                    Directionality(
                      textDirection: TextDirection.ltr,
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          if (fiatEstimate != null) ...<Widget>[
                            Text(
                              '${formatGroupedInt(fiatEstimate)} ${widget.snapshot.fiatCurrency}',
                              key: Key('market_product_fiat_${item.id}'),
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 14,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.inkPrimary,
                                fontFeatures: KijijiTokens.tabularFigures,
                              ),
                            ),
                            Text(
                              '${formatGroupedInt(displaySats)} sats',
                              key: Key('market_product_sats_${item.id}'),
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 11.5,
                                fontWeight: FontWeight.w700,
                                color: KijijiTokens.inkSecondary,
                                fontFeatures: KijijiTokens.tabularFigures,
                              ),
                            ),
                          ] else
                            Text(
                              '${formatGroupedInt(displaySats)} sats',
                              key: Key('market_product_sats_${item.id}'),
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 14,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.inkPrimary,
                                fontFeatures: KijijiTokens.tabularFigures,
                              ),
                            ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 5),
                    Row(
                      children: <Widget>[
                        if (item.isVerifiedShopListing) ...<Widget>[
                          const KijijiStiftIcon(
                            StiftIconId.verified,
                            size: 13,
                            color: KijijiTokens.statusPositive,
                          ),
                          const SizedBox(width: 4),
                        ],
                        Expanded(
                          child: Text(
                            item.merchantName,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontSize: 11.5,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.inkSecondary,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildMerchantFilterChip({
    required String id,
    required String label,
    required Key chipKey,
  }) {
    final bool selected = _selectedMerchantFilter == id;
    return ChoiceChip(
      key: chipKey,
      label: Text(label),
      materialTapTargetSize: MaterialTapTargetSize.padded,
      showCheckmark: false,
      selected: selected,
      selectedColor: KijijiTokens.surfaceEspresso,
      backgroundColor: KijijiTokens.surfaceCardWhite,
      side: BorderSide.none,
      labelStyle: TextStyle(
        fontSize: 12,
        fontWeight: FontWeight.w800,
        color: selected ? const Color(0xFFFFFFFF) : KijijiTokens.inkPrimary,
      ),
      onSelected: (_) => setState(() => _selectedMerchantFilter = id),
    );
  }

  Widget _buildMerchantPaymentPill({
    required Key key,
    required StiftIconId icon,
    required String label,
  }) {
    return Container(
      key: key,
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
      decoration: BoxDecoration(
        color: KijijiTokens.surfaceEditorialTint,
        borderRadius: BorderRadius.circular(999),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          KijijiStiftIcon(
            icon,
            size: 11,
            color: KijijiTokens.surfaceEspresso,
          ),
          const SizedBox(width: 3),
          Text(
            label,
            style: const TextStyle(
              fontSize: 10.5,
              fontWeight: FontWeight.w700,
              color: KijijiTokens.inkPrimary,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildMerchantCard(BuildContext context, MarketMerchantItem m) {
    final bool isExternalOsm = m.isExternalOsmMerchant;
    final String? effectiveOrigin =
        widget.allowedBlossomOriginUrl ?? widget.facade?.activeBlossomOriginUrl;
    final String? pinnedAvatarUrl = isExternalOsm
        ? null
        : AppRuntimeFacade.resolvePinnedBlossomImageUrl(
            m.avatarUrl,
            allowedBlossomOriginUrl: effectiveOrigin,
          );
    final bool hasDiscount = !isExternalOsm &&
        m.activeDiscountBadge != null &&
        m.activeDiscountBadge!.trim().isNotEmpty;
    final bool canOpenProfile = !isExternalOsm &&
        m.merchantPubkey != null &&
        m.merchantPubkey!.trim().isNotEmpty &&
        widget.onOpenProfile != null;
    final bool canPayMerchant = !isExternalOsm && widget.onPayMerchant != null;

    final Widget avatarFallback = Center(
      child: isExternalOsm
          ? const KijijiStiftIcon(
              StiftIconId.globe,
              size: 20,
              color: KijijiTokens.inkSecondary,
            )
          : Text(
              _initialsFor(m.name),
              style: const TextStyle(
                fontSize: 13.5,
                fontWeight: FontWeight.w800,
                color: KijijiTokens.surfaceEspresso,
              ),
            ),
    );

    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: BorderlessCard(
        padding: EdgeInsets.zero,
        child: InkWell(
          key: Key('market_merchant_card_${m.id}'),
          borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
          onTap: canOpenProfile
              ? () => widget.onOpenProfile!(m.merchantPubkey!)
              : (isExternalOsm ? () => _openMapSheet(context, m) : null),
          child: Padding(
            padding: const EdgeInsetsDirectional.fromSTEB(14, 14, 10, 14),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.center,
              children: <Widget>[
                Container(
                  width: 44,
                  height: 44,
                  decoration: BoxDecoration(
                    color: isExternalOsm
                        ? KijijiTokens.surfaceEditorialTint
                        : KijijiTokens.surfacePaper,
                    shape: BoxShape.circle,
                  ),
                  clipBehavior: Clip.antiAlias,
                  child: pinnedAvatarUrl != null
                      ? KijijiBlossomImage(
                          facade: widget.facade,
                          imageUrl: pinnedAvatarUrl,
                          allowedBlossomOriginUrl: effectiveOrigin,
                          width: 44,
                          height: 44,
                          fit: BoxFit.cover,
                          fallbackBuilder: (_) => avatarFallback,
                        )
                      : avatarFallback,
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Row(
                        children: <Widget>[
                          Flexible(
                            child: Text(
                              m.name,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 15,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.inkPrimary,
                              ),
                            ),
                          ),
                          if (!isExternalOsm && m.verified) ...<Widget>[
                            const SizedBox(width: 5),
                            const KijijiStiftIcon(
                              StiftIconId.verified,
                              size: 15,
                              color: KijijiTokens.statusPositive,
                            ),
                          ],
                        ],
                      ),
                      const SizedBox(height: 4),
                      Wrap(
                        spacing: 6,
                        runSpacing: 4,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: <Widget>[
                          Container(
                            key: Key('market_merchant_badge_${m.id}'),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 8,
                              vertical: 2,
                            ),
                            decoration: BoxDecoration(
                              color: isExternalOsm
                                  ? KijijiTokens.surfacePaper
                                  : KijijiTokens.surfaceSunGold,
                              border: isExternalOsm
                                  ? Border.all(
                                      color: KijijiTokens.surfaceCappuccino,
                                      width: 1,
                                    )
                                  : null,
                              borderRadius: BorderRadius.circular(999),
                            ),
                            child: Row(
                              mainAxisSize: MainAxisSize.min,
                              children: <Widget>[
                                KijijiStiftIcon(
                                  isExternalOsm
                                      ? StiftIconId.globe
                                      : StiftIconId.verified,
                                  size: 11,
                                  color: isExternalOsm
                                      ? KijijiTokens.inkSecondary
                                      : KijijiTokens.surfaceEspresso,
                                ),
                                const SizedBox(width: 4),
                                Flexible(
                                  child: Text(
                                    isExternalOsm
                                        ? 'OpenStreetMap · No Kijiji account'
                                        : 'Verified · On Kijiji',
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(
                                      fontSize: 10.5,
                                      fontWeight: FontWeight.w800,
                                      color: isExternalOsm
                                          ? KijijiTokens.inkSecondary
                                          : KijijiTokens.inkPrimary,
                                    ),
                                  ),
                                ),
                              ],
                            ),
                          ),
                          if (isExternalOsm && m.acceptsLightning)
                            _buildMerchantPaymentPill(
                              key: Key('market_merchant_lightning_${m.id}'),
                              icon: StiftIconId.bolt,
                              label: 'Lightning',
                            ),
                          if (isExternalOsm && m.acceptsOnchain)
                            _buildMerchantPaymentPill(
                              key: Key('market_merchant_onchain_${m.id}'),
                              icon: StiftIconId.bitcoin,
                              label: 'On-chain',
                            ),
                          if (hasDiscount)
                            Container(
                              key: Key('market_merchant_discount_${m.id}'),
                              padding: const EdgeInsets.symmetric(
                                horizontal: 8,
                                vertical: 2,
                              ),
                              decoration: BoxDecoration(
                                color: KijijiTokens.accentBitcoin.withAlpha(32),
                                borderRadius: BorderRadius.circular(999),
                              ),
                              child: Text(
                                m.activeDiscountBadge!,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                  fontSize: 10.5,
                                  fontWeight: FontWeight.w800,
                                  color: KijijiTokens.inkPrimary,
                                ),
                              ),
                            ),
                        ],
                      ),
                      const SizedBox(height: 4),
                      Text(
                        formatCategoryLabel(m.specialty),
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 12.5,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                      const SizedBox(height: 4),
                      Wrap(
                        spacing: 8,
                        runSpacing: 3,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: <Widget>[
                          Text(
                            m.neighborhood,
                            style: const TextStyle(
                              fontSize: 11.5,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.inkMuted,
                            ),
                          ),
                          if (m.openingHours.trim().isNotEmpty)
                            Row(
                              key: Key('market_merchant_hours_${m.id}'),
                              mainAxisSize: MainAxisSize.min,
                              children: <Widget>[
                                const KijijiStiftIcon(
                                  StiftIconId.clock,
                                  size: 11.5,
                                  color: KijijiTokens.inkMuted,
                                ),
                                const SizedBox(width: 3),
                                Text(
                                  m.openingHours.trim(),
                                  style: const TextStyle(
                                    fontSize: 11,
                                    fontWeight: FontWeight.w600,
                                    color: KijijiTokens.inkMuted,
                                  ),
                                ),
                              ],
                            ),
                        ],
                      ),
                      if (isExternalOsm && _canClaimShop) ...<Widget>[
                        const SizedBox(height: 8),
                        OutlinedButton.icon(
                          key: Key('claim_osm_shop_${m.id}'),
                          onPressed: () => _handleClaimOsmShop(context, m),
                          style: OutlinedButton.styleFrom(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 10,
                              vertical: 6,
                            ),
                            minimumSize: const Size(0, 34),
                            tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                            side: const BorderSide(
                              color: KijijiTokens.surfaceCappuccino,
                            ),
                            foregroundColor: KijijiTokens.surfaceEspresso,
                          ),
                          icon: const KijijiStiftIcon(
                            StiftIconId.verified,
                            size: 13,
                            color: KijijiTokens.surfaceEspresso,
                          ),
                          label: const Text(
                            'Own this shop?',
                            style: TextStyle(
                              fontSize: 11.5,
                              fontWeight: FontWeight.w800,
                            ),
                          ),
                        ),
                      ],
                    ],
                  ),
                ),
                const SizedBox(width: 4),
                if (canPayMerchant)
                  IconButton(
                    key: Key('market_merchant_pay_${m.id}'),
                    tooltip: 'Pay ${m.name}',
                    constraints: const BoxConstraints(
                      minWidth: 44,
                      minHeight: 44,
                    ),
                    onPressed: () => widget.onPayMerchant!(m),
                    icon: Container(
                      width: 36,
                      height: 36,
                      decoration: BoxDecoration(
                        color: KijijiTokens.surfaceSunGold,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: const KijijiStiftIcon(
                        StiftIconId.bolt,
                        size: 18,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                    ),
                  ),
                IconButton(
                  key: Key('market_merchant_pin_${m.id}'),
                  tooltip: 'View ${m.name} on map',
                  constraints: const BoxConstraints(
                    minWidth: 44,
                    minHeight: 44,
                  ),
                  onPressed: () => _openMapSheet(context, m),
                  icon: Container(
                    width: 36,
                    height: 36,
                    decoration: BoxDecoration(
                      color: KijijiTokens.surfacePaper,
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: const KijijiStiftIcon(
                      StiftIconId.location,
                      size: 18,
                      color: KijijiTokens.accentBitcoinInk,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildDiscountPill(MarketProductItem item) {
    final bool verified = item.isVerifiedMerchantDiscount;
    return Container(
      key: Key('market_product_discount_${item.id}'),
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: verified
            ? KijijiTokens.surfaceSunGold
            : KijijiTokens.surfacePaper,
        border: verified
            ? null
            : Border.all(
                color: KijijiTokens.accentBitcoinInk,
                width: 1,
              ),
        borderRadius: BorderRadius.circular(999),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          KijijiStiftIcon(
            verified ? StiftIconId.verified : StiftIconId.tag,
            size: 12,
            color: verified
                ? KijijiTokens.inkPrimary
                : KijijiTokens.accentBitcoinInk,
          ),
          const SizedBox(width: 4),
          Flexible(
            child: Text(
              item.discountTag!,
              maxLines: 1,
              softWrap: false,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 10.5,
                fontWeight: verified ? FontWeight.w800 : FontWeight.w700,
                color: KijijiTokens.inkPrimary,
              ),
            ),
          ),
        ],
      ),
    );
  }
}
