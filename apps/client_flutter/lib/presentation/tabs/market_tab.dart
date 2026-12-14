/// Market Tab Body (`docs/design/DESIGN.md` v2).
///
/// Products & Merchants borderless cards + Sun-Gold BTCMap tile + sticker empty search.
/// Strictly Tier 3 (`DAG-03`): ZERO imports of `lib/core/security/` or `dart:ffi`.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';
import '../widgets/empty_state_sticker.dart';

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
  });

  final MarketSection section;
  final String searchQuery;
  final HomeSnapshot snapshot;
  final List<MarketProductItem> products;
  final List<MarketMerchantItem> merchants;
  final ValueChanged<MarketProductItem> onPayProduct;
  final VoidCallback onClearSearch;
  final ValueChanged<String>? onOpenProfile;

  static const MarketProductItem _visitingKilifiProduct = MarketProductItem(
    id: 'prod_kilifi_visit',
    name: 'Coastal Coconut Oil (Visiting Stall)',
    merchantName: 'Mama Amina · Kilifi',
    priceSats: 3500,
    category: 'Kilifi Circular Economy',
  );

  @override
  Widget build(BuildContext context) {
    final String needle = searchQuery.trim().toLowerCase();

    if (section == MarketSection.products) {
      final List<MarketProductItem> catalog = <MarketProductItem>[
        ...products,
        if (snapshot.communityShortName.toLowerCase().contains('kimbo'))
          _visitingKilifiProduct,
      ];
      final List<MarketProductItem> filtered = needle.isEmpty
          ? catalog
          : catalog
              .where(
                (MarketProductItem p) =>
                    p.name.toLowerCase().contains(needle) ||
                    p.merchantName.toLowerCase().contains(needle) ||
                    p.category.toLowerCase().contains(needle),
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
          return Padding(
            padding: const EdgeInsets.only(bottom: 12),
            child: BorderlessCard(
              key: Key('market_product_card_${item.id}'),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Container(
                    width: 48,
                    height: 48,
                    decoration: BoxDecoration(
                      color: BitcoinBabiesTokens.surfaceEditorialTint,
                      borderRadius: BorderRadius.circular(14),
                    ),
                    child: const Icon(
                      Icons.storefront_outlined,
                      color: BitcoinBabiesTokens.accentBitcoin,
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        if (item.discountTag != null)
                          Container(
                            margin: const EdgeInsets.only(bottom: 6),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 8,
                              vertical: 3,
                            ),
                            decoration: BoxDecoration(
                              color: BitcoinBabiesTokens.surfaceSunGold,
                              borderRadius: BorderRadius.circular(999),
                            ),
                            child: Text(
                              item.discountTag!,
                              maxLines: 1,
                              softWrap: false,
                              style: const TextStyle(
                                fontSize: 10.5,
                                fontWeight: FontWeight.w800,
                                color: BitcoinBabiesTokens.inkPrimary,
                              ),
                            ),
                          ),
                        Text(
                          item.name,
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 14.5,
                            fontWeight: FontWeight.w800,
                            color: BitcoinBabiesTokens.inkPrimary,
                          ),
                        ),
                        const SizedBox(height: 3),
                        InkWell(
                          key: Key('market_product_merchant_${item.id}'),
                          onTap: item.merchantPubkey != null &&
                                  onOpenProfile != null
                              ? () => onOpenProfile!(item.merchantPubkey!)
                              : null,
                          borderRadius: BorderRadius.circular(8),
                          child: Padding(
                            padding: const EdgeInsets.symmetric(vertical: 2),
                            child: Row(
                              mainAxisSize: MainAxisSize.min,
                              children: <Widget>[
                                Flexible(
                                  child: Text(
                                    '${item.merchantName} · ${item.category}',
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(
                                      fontSize: 12,
                                      fontWeight: FontWeight.w700,
                                      color: BitcoinBabiesTokens.inkSecondary,
                                    ),
                                  ),
                                ),
                                if (item.merchantPubkey != null &&
                                    onOpenProfile != null) ...<Widget>[
                                  const SizedBox(width: 2),
                                  const Icon(
                                    Icons.chevron_right,
                                    size: 14,
                                    color: BitcoinBabiesTokens.inkMuted,
                                  ),
                                ],
                              ],
                            ),
                          ),
                        ),
                        const SizedBox(height: 8),
                        Row(
                          children: <Widget>[
                            Expanded(
                              child: Directionality(
                                textDirection: TextDirection.ltr,
                                child: Text(
                                  fiatEstimate != null
                                      ? '${formatGroupedInt(item.priceSats)} sats · ≈ ${formatGroupedInt(fiatEstimate)} ${snapshot.fiatCurrency}'
                                      : '${formatGroupedInt(item.priceSats)} sats',
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontSize: 13.5,
                                    fontWeight: FontWeight.w800,
                                    color: BitcoinBabiesTokens.inkPrimary,
                                    fontFeatures:
                                        BitcoinBabiesTokens.tabularFigures,
                                  ),
                                ),
                              ),
                            ),
                            const SizedBox(width: 8),
                            FilledButton(
                              key: Key('market_pay_btn_${item.id}'),
                              onPressed: () => onPayProduct(item),
                              style: FilledButton.styleFrom(
                                minimumSize: const Size(44, 36),
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 14,
                                  vertical: 6,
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
          color: BitcoinBabiesTokens.surfaceSunGold,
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
              const Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      'BTCMap · Kimbo',
                      style: TextStyle(
                        fontSize: 15,
                        fontWeight: FontWeight.w800,
                        color: BitcoinBabiesTokens.inkPrimary,
                      ),
                    ),
                    SizedBox(height: 2),
                    Text(
                      '34 verified local merchants · Your location is never tracked',
                      style: TextStyle(
                        fontSize: 12,
                        color: BitcoinBabiesTokens.inkSecondary,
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
                        backgroundColor: BitcoinBabiesTokens.surfacePaper,
                        child: Icon(
                          Icons.verified_outlined,
                          color: BitcoinBabiesTokens.statusPositive,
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
                                color: BitcoinBabiesTokens.inkPrimary,
                              ),
                            ),
                            const SizedBox(height: 2),
                            Text(
                              m.specialty,
                              maxLines: 2,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 12.5,
                                color: BitcoinBabiesTokens.inkSecondary,
                              ),
                            ),
                            const SizedBox(height: 4),
                            Text(
                              m.neighborhood,
                              style: const TextStyle(
                                fontSize: 11.5,
                                fontWeight: FontWeight.w700,
                                color: BitcoinBabiesTokens.inkMuted,
                              ),
                            ),
                          ],
                        ),
                      ),
                      if (m.merchantPubkey != null && onOpenProfile != null)
                        const Icon(
                          Icons.chevron_right,
                          size: 18,
                          color: BitcoinBabiesTokens.inkMuted,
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
}
