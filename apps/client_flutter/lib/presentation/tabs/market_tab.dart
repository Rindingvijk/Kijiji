/// Market Tab Body (`docs/design/DESIGN.md` v2).
///
/// Products & Merchants borderless cards + Sun-Gold BTCMap tile + sticker empty search.
/// Strictly Tier 3 (`DAG-03`): ZERO imports of `lib/core/security/` or `dart:ffi`.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';
import '../widgets/empty_state_sticker.dart';
import '../widgets/stift_icon.dart';

class MarketTabBody extends StatelessWidget {
  const MarketTabBody({
    super.key,
    required this.section,
    required this.searchQuery,
    required this.snapshot,
    required this.products,
    required this.merchants,
    required this.onPayProduct,
    required this.onClearSearch,
    this.onOpenProfile,
    this.isLiveCommunityMode = false,
  });

  final MarketSection section;
  final String searchQuery;
  final HomeSnapshot snapshot;
  final List<MarketProductItem> products;
  final List<MarketMerchantItem> merchants;
  final ValueChanged<MarketProductItem> onPayProduct;
  final VoidCallback onClearSearch;
  final ValueChanged<String>? onOpenProfile;
  final bool isLiveCommunityMode;

  static const MarketProductItem _visitingKilifiProduct = MarketProductItem(
    id: 'prod_kilifi_visit',
    listingId: 'lst_seed_kilifi_visit',
    name: 'Coastal Coconut Oil (Visiting Stall)',
    description: 'Cold-pressed coastal coconut oil from visiting Kilifi growers.',
    merchantName: 'Mama Amina · Kilifi',
    priceSats: 3500,
    priceAmountStr: '350',
    currency: 'KES',
    category: 'Food & Groceries',
  );

  @override
  Widget build(BuildContext context) {
    final String needle = searchQuery.trim().toLowerCase();

    if (section == MarketSection.products) {
      final List<MarketProductItem> catalog = <MarketProductItem>[
        ...products,
        if (!isLiveCommunityMode &&
            !snapshot.communityShortName.toLowerCase().contains('kilifi'))
          _visitingKilifiProduct,
      ];
      final List<MarketProductItem> filtered = needle.isEmpty
          ? catalog
          : catalog
              .where(
                (MarketProductItem p) =>
                    p.name.toLowerCase().contains(needle) ||
                    p.description.toLowerCase().contains(needle) ||
                    p.merchantName.toLowerCase().contains(needle) ||
                    (p.category?.toLowerCase().contains(needle) ?? false) ||
                    (p.discountTag?.toLowerCase().contains(needle) ?? false),
              )
              .toList();

      if (filtered.isEmpty) {
        return Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.only(bottom: 100),
            child: EmptyStateStickerView(
              assetPath: 'assets/stickers/discounts_empty.png',
              title: 'No matching stalls nearby',
              subtitle:
                  'Try another search term or explore verified community merchants accepting instant Bitcoin.',
              ctaLabel: 'Show All Products',
              onCtaPressed: onClearSearch,
            ),
          ),
        );
      }

      return ListView(
        padding: const EdgeInsets.fromLTRB(16, 16, 16, 116),
        children: filtered.map((MarketProductItem item) {
          final int? fiatEstimate = snapshot.fiatMajorForSats(item.priceSats);
          final bool hasDiscount =
              item.discountTag != null && item.discountTag!.trim().isNotEmpty;
          final bool hasCategory =
              item.category != null && item.category!.trim().isNotEmpty;
          final bool hasDesc = item.description.trim().isNotEmpty;

          return Padding(
            padding: const EdgeInsets.only(bottom: 12),
            child: BorderlessCard(
              key: Key('market_product_card_${item.id}'),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Container(
                        width: 64,
                        height: 64,
                        decoration: BoxDecoration(
                          color: KijijiTokens.surfaceEditorialTint,
                          borderRadius: BorderRadius.circular(14),
                        ),
                        clipBehavior: Clip.antiAlias,
                        alignment: Alignment.center,
                        child: item.photoBytes != null
                            ? Image.memory(
                                item.photoBytes!,
                                key: Key('market_product_photo_${item.id}'),
                                width: 64,
                                height: 64,
                                fit: BoxFit.cover,
                                gaplessPlayback: true,
                                errorBuilder: (
                                  BuildContext context,
                                  Object error,
                                  StackTrace? stackTrace,
                                ) =>
                                    const KijijiStiftIcon(
                                  StiftIconId.marketStall,
                                  size: 26,
                                  color: KijijiTokens.accentBitcoin,
                                ),
                              )
                            : const KijijiStiftIcon(
                                StiftIconId.marketStall,
                                size: 26,
                                color: KijijiTokens.accentBitcoin,
                              ),
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            if (hasDiscount || hasCategory) ...<Widget>[
                              Wrap(
                                spacing: 6,
                                runSpacing: 4,
                                children: <Widget>[
                                  if (hasDiscount)
                                    _buildDiscountPill(item),
                                  if (hasCategory)
                                    Container(
                                      key: Key(
                                        'market_product_category_${item.id}',
                                      ),
                                      padding: const EdgeInsets.symmetric(
                                        horizontal: 8,
                                        vertical: 3,
                                      ),
                                      decoration: BoxDecoration(
                                        color: KijijiTokens.surfacePaper,
                                        borderRadius:
                                            BorderRadius.circular(999),
                                      ),
                                      child: Text(
                                        item.category!,
                                        maxLines: 1,
                                        softWrap: false,
                                        overflow: TextOverflow.ellipsis,
                                        style: const TextStyle(
                                          fontSize: 10.5,
                                          fontWeight: FontWeight.w700,
                                          color:
                                              KijijiTokens.inkSecondary,
                                        ),
                                      ),
                                    ),
                                ],
                              ),
                              const SizedBox(height: 6),
                            ],
                            Text(
                              item.name,
                              maxLines: 2,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 15,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.inkPrimary,
                              ),
                            ),
                            if (hasDesc) ...<Widget>[
                              const SizedBox(height: 3),
                              Text(
                                item.description,
                                key: Key('market_product_desc_${item.id}'),
                                maxLines: 2,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                  fontSize: 12.5,
                                  height: 1.35,
                                  color: KijijiTokens.inkSecondary,
                                ),
                              ),
                            ],
                            const SizedBox(height: 4),
                            InkWell(
                              key: Key('market_product_merchant_${item.id}'),
                              onTap: item.merchantPubkey != null &&
                                      onOpenProfile != null
                                  ? () => onOpenProfile!(item.merchantPubkey!)
                                  : null,
                              borderRadius: BorderRadius.circular(8),
                              child: Padding(
                                padding:
                                    const EdgeInsets.symmetric(vertical: 2),
                                child: Row(
                                  mainAxisSize: MainAxisSize.min,
                                  children: <Widget>[
                                    Flexible(
                                      child: Text(
                                        item.merchantName,
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                        style: const TextStyle(
                                          fontSize: 12,
                                          fontWeight: FontWeight.w700,
                                          color:
                                              KijijiTokens.inkSecondary,
                                        ),
                                      ),
                                    ),
                                    if (item.merchantPubkey != null &&
                                        onOpenProfile != null) ...<Widget>[
                                      const SizedBox(width: 2),
                                      const KijijiStiftIcon(
                                        StiftIconId.chevronRight,
                                        size: 14,
                                        color: KijijiTokens.inkMuted,
                                      ),
                                    ],
                                  ],
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 10),
                  // Full-width bottom row: stacked LTR tabular price + >= 44dp Pay CTA (320px-safe!)
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.center,
                    children: <Widget>[
                      Expanded(
                        child: Directionality(
                          textDirection: TextDirection.ltr,
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              if (fiatEstimate != null) ...<Widget>[
                                Text(
                                  '${formatGroupedInt(fiatEstimate)} ${snapshot.fiatCurrency}',
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontSize: 14.5,
                                    fontWeight: FontWeight.w800,
                                    color: KijijiTokens.inkPrimary,
                                    fontFeatures:
                                        KijijiTokens.tabularFigures,
                                  ),
                                ),
                                Text(
                                  '${formatGroupedInt(item.priceSats)} sats',
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontSize: 12,
                                    fontWeight: FontWeight.w700,
                                    color: KijijiTokens.inkSecondary,
                                    fontFeatures:
                                        KijijiTokens.tabularFigures,
                                  ),
                                ),
                              ] else
                                Text(
                                  '${formatGroupedInt(item.priceSats)} sats',
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontSize: 14.5,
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
                      const SizedBox(width: 10),
                      FilledButton(
                        key: Key('market_pay_btn_${item.id}'),
                        onPressed: () => onPayProduct(item),
                        style: FilledButton.styleFrom(
                          minimumSize: const Size(56, 44),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 18,
                            vertical: 10,
                          ),
                        ),
                        child: const Text(
                          'Pay',
                          maxLines: 1,
                          softWrap: false,
                        ),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          );
        }).toList(),
      );
    }

    final List<MarketMerchantItem> filteredMerchants = needle.isEmpty
        ? merchants
        : merchants
            .where(
              (MarketMerchantItem m) =>
                  m.name.toLowerCase().contains(needle) ||
                  m.specialty.toLowerCase().contains(needle),
            )
            .toList();

    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 116),
      children: <Widget>[
        BorderlessCard(
          color: KijijiTokens.surfaceSunGold,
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
                      'BTCMap · ${snapshot.communityShortName}',
                      style: const TextStyle(
                        fontSize: 15,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      isLiveCommunityMode
                          ? '${merchants.length == 1 ? '1 verified local merchant' : '${merchants.length} verified local merchants'} · Your location is never tracked'
                          : '34 verified local merchants · Your location is never tracked',
                      style: const TextStyle(
                        fontSize: 12,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        ...filteredMerchants.map(
          (MarketMerchantItem m) => Padding(
            padding: const EdgeInsets.only(bottom: 12),
            child: BorderlessCard(
              padding: EdgeInsets.zero,
              child: InkWell(
                key: Key('market_merchant_card_${m.id}'),
                onTap: m.merchantPubkey != null && onOpenProfile != null
                    ? () => onOpenProfile!(m.merchantPubkey!)
                    : null,
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Row(
                    children: <Widget>[
                      const CircleAvatar(
                        backgroundColor: KijijiTokens.surfacePaper,
                        child: KijijiStiftIcon(
                          StiftIconId.verified,
                          color: KijijiTokens.statusPositive,
                        ),
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              m.name,
                              style: const TextStyle(
                                fontSize: 15,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.inkPrimary,
                              ),
                            ),
                            const SizedBox(height: 2),
                            Text(
                              m.specialty,
                              maxLines: 2,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 12.5,
                                color: KijijiTokens.inkSecondary,
                              ),
                            ),
                            const SizedBox(height: 4),
                            Text(
                              m.neighborhood,
                              style: const TextStyle(
                                fontSize: 11.5,
                                fontWeight: FontWeight.w700,
                                color: KijijiTokens.inkMuted,
                              ),
                            ),
                          ],
                        ),
                      ),
                      if (m.merchantPubkey != null && onOpenProfile != null)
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
          ),
        ),
      ],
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
                color: KijijiTokens.accentBitcoin,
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
                : KijijiTokens.accentBitcoin,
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
