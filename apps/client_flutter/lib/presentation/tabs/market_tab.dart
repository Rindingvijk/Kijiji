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
  });

  final MarketSection section;
  final String searchQuery;
  final HomeSnapshot snapshot;
  final List<MarketProductItem> products;
  final List<MarketMerchantItem> merchants;
  final ValueChanged<MarketProductItem> onPayProduct;
  final VoidCallback onClearSearch;

  @override
  Widget build(BuildContext context) {
    final String needle = searchQuery.trim().toLowerCase();

    if (section == MarketSection.products) {
      final List<MarketProductItem> filtered = needle.isEmpty
          ? products
          : products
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
              title: 'No matching stalls in Kimbo',
              subtitle:
                  'Try another search term or explore verified community merchants accepting Spark sats.',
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
                        Text(
                          '${item.merchantName} · ${item.category}',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 12,
                            color: BitcoinBabiesTokens.inkSecondary,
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
                      '34 verified circular-economy merchants · Zero GPS tracking',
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
                ],
              ),
            ),
          ),
        ),
      ],
    );
  }
}
