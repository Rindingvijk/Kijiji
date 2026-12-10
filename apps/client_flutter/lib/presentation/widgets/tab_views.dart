/// Modular Master-Shell v2 Tab Bodies & Adaptive Header Builders
/// (`docs/design/DESIGN.md` v2 — All 7 Tabs, Borderless Surface Grammar, Outlined Vector Icons).
///
/// Strictly Tier 3 (`DAG-03`): ZERO imports of `lib/core/security/` or `dart:ffi`.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../features/workshop/workshop_placeholder.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import 'empty_state_sticker.dart';

/// Compact dark pill button used inside Deep Espresso (`#1E1512`) adaptive headers.
class EspressoActionPill extends StatelessWidget {
  const EspressoActionPill({
    super.key,
    required this.icon,
    required this.label,
    required this.onPressed,
    this.isPrimary = false,
  });

  final IconData icon;
  final String label;
  final VoidCallback onPressed;
  final bool isPrimary;

  @override
  Widget build(BuildContext context) {
    final Color bg = isPrimary
        ? BitcoinBabiesTokens.accentBitcoin
        : BitcoinBabiesTokens.surfaceEspressoElevated;
    final Color fg = isPrimary
        ? BitcoinBabiesTokens.surfaceEspresso
        : const Color(0xFFFFFFFF);

    return Material(
      color: bg,
      borderRadius: BorderRadius.circular(999),
      child: InkWell(
        onTap: onPressed,
        borderRadius: BorderRadius.circular(999),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 10),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            mainAxisAlignment: MainAxisAlignment.center,
            children: <Widget>[
              Icon(icon, size: 16, color: fg),
              const SizedBox(width: 5),
              Flexible(
                child: Text(
                  label,
                  maxLines: 1,
                  softWrap: false,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w800,
                    color: fg,
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// Home tab body: Connectivity banner, Bitcoin Price card (fresh / >60m amber / >24h sats-only),
/// Sun-Gold `My Shop · POS` tile (`market_stall.png`), Agenda card & Classroom editorial card (`classroom_savings.jpg`).
class HomeTabBody extends StatelessWidget {
  const HomeTabBody({
    super.key,
    required this.snapshot,
    required this.language,
    required this.connectivity,
    required this.onOpenPos,
    required this.onOpenClassroom,
    required this.onOpenTownsquare,
  });

  final HomeSnapshot snapshot;
  final AppLanguage language;
  final ConnectivityState connectivity;
  final VoidCallback onOpenPos;
  final VoidCallback onOpenClassroom;
  final VoidCallback onOpenTownsquare;

  @override
  Widget build(BuildContext context) {
    final int? fiatFor1000 = snapshot.fiatMajorFor1000Sats;

    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 116),
      children: <Widget>[
        if (connectivity != ConnectivityState.online)
          Padding(
            padding: const EdgeInsets.only(bottom: 12),
            child: BorderlessCard(
              key: const Key('connectivity_banner'),
              color: BitcoinBabiesTokens.statusCautionTint,
              padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
              child: Row(
                children: <Widget>[
                  const Icon(
                    Icons.wifi_off_outlined,
                    size: 18,
                    color: BitcoinBabiesTokens.statusCaution,
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      connectivity == ConnectivityState.offline
                          ? 'Offline · Showing cached community data'
                          : 'Degraded connection · Sync paused',
                      style: const TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w700,
                        color: BitcoinBabiesTokens.statusCaution,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),

        // Bitcoin Rate Card (#FFFFFF, 22px borderless)
        BorderlessCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Row(
                children: <Widget>[
                  const Expanded(
                    child: Text(
                      'Bitcoin Price',
                      style: TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w800,
                        color: BitcoinBabiesTokens.inkPrimary,
                      ),
                    ),
                  ),
                  if (snapshot.rateFreshness == RateFreshnessBand.fresh)
                    Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 8,
                        vertical: 4,
                      ),
                      decoration: BoxDecoration(
                        color: BitcoinBabiesTokens.statusPositiveTint,
                        borderRadius: BorderRadius.circular(999),
                      ),
                      child: const Text(
                        '+2.4%',
                        style: TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w800,
                          color: BitcoinBabiesTokens.statusPositive,
                          fontFeatures: BitcoinBabiesTokens.tabularFigures,
                        ),
                      ),
                    ),
                ],
              ),
              const SizedBox(height: 8),
              if (snapshot.rateFreshness ==
                  RateFreshnessBand.suppressedSatsOnly24h)
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: BitcoinBabiesTokens.statusCautionTint,
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Text(
                    AppStrings.tabLabel(language, 'sats_only_24h'),
                    key: const Key('price_sats_only_24h_banner'),
                    style: const TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w700,
                      color: BitcoinBabiesTokens.statusCaution,
                    ),
                  ),
                )
              else ...<Widget>[
                if (snapshot.rateFreshness == RateFreshnessBand.staleAmberWarn)
                  Container(
                    width: double.infinity,
                    margin: const EdgeInsets.only(bottom: 8),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 10,
                      vertical: 8,
                    ),
                    decoration: BoxDecoration(
                      color: BitcoinBabiesTokens.statusCautionTint,
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: const Text(
                      'Cached rate (> 60m old) · Confirm exact sats',
                      key: Key('price_stale_amber_banner'),
                      style: TextStyle(
                        fontSize: 12.5,
                        fontWeight: FontWeight.w700,
                        color: BitcoinBabiesTokens.statusCaution,
                      ),
                    ),
                  ),
                Directionality(
                  textDirection: TextDirection.ltr,
                  child: Text(
                    '1,000 sats ≈ ${formatGroupedInt(fiatFor1000 ?? 0)} ${snapshot.fiatCurrency}',
                    key: const Key('price_fiat_ltr'),
                    style: const TextStyle(
                      fontSize: 18,
                      fontWeight: FontWeight.w800,
                      color: BitcoinBabiesTokens.inkPrimary,
                      fontFeatures: BitcoinBabiesTokens.tabularFigures,
                    ),
                  ),
                ),
                const SizedBox(height: 2),
                const Text(
                  'Community median rate · Zero tracking',
                  style: TextStyle(
                    fontSize: 12,
                    color: BitcoinBabiesTokens.inkSecondary,
                  ),
                ),
              ],
            ],
          ),
        ),
        const SizedBox(height: 12),

        // Sun-Gold My Shop · POS Tile (#F9C53D + market_stall.png + crisp Open Till pill)
        if (snapshot.isMerchantOrStaff) ...<Widget>[
          BorderlessCard(
            key: const Key('home_my_shop_tile'),
            color: BitcoinBabiesTokens.surfaceSunGold,
            padding: const EdgeInsets.all(14),
            child: Row(
              children: <Widget>[
                Image.asset(
                  'assets/illustrations/market_stall.png',
                  width: 58,
                  height: 58,
                  fit: BoxFit.contain,
                  semanticLabel: 'My Shop Market Stall',
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      const Text(
                        'MY SHOP · POS',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 10.5,
                          fontWeight: FontWeight.w800,
                          letterSpacing: 0.6,
                          color: BitcoinBabiesTokens.inkPrimary,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        snapshot.shopName,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.w800,
                          color: BitcoinBabiesTokens.inkPrimary,
                        ),
                      ),
                      const SizedBox(height: 2),
                      const Text(
                        'Verified Merchant · Spark POS',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w600,
                          color: BitcoinBabiesTokens.inkSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 8),
                FilledButton(
                  key: const Key('home_open_till_btn'),
                  onPressed: onOpenPos,
                  style: FilledButton.styleFrom(
                    backgroundColor: BitcoinBabiesTokens.surfaceEspresso,
                    foregroundColor: const Color(0xFFFFFFFF),
                    minimumSize: const Size(44, 40),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 14,
                      vertical: 8,
                    ),
                  ),
                  child: const Text(
                    'Open Till',
                    maxLines: 1,
                    softWrap: false,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 12.5,
                      fontWeight: FontWeight.w800,
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),
        ],

        // Community Agenda Card (NIP-52 · Zero GPS)
        BorderlessCard(
          child: InkWell(
            onTap: onOpenTownsquare,
            borderRadius: BorderRadius.circular(16),
            child: Row(
              children: <Widget>[
                Container(
                  width: 50,
                  padding: const EdgeInsets.symmetric(vertical: 8),
                  decoration: BoxDecoration(
                    color: BitcoinBabiesTokens.surfaceEspresso,
                    borderRadius: BorderRadius.circular(14),
                  ),
                  child: const Column(
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      Text(
                        'SAT',
                        style: TextStyle(
                          fontSize: 10,
                          fontWeight: FontWeight.w800,
                          color: BitcoinBabiesTokens.accentBitcoin,
                        ),
                      ),
                      Text(
                        '14',
                        style: TextStyle(
                          fontSize: 17,
                          fontWeight: FontWeight.w800,
                          color: Color(0xFFFFFFFF),
                          fontFeatures: BitcoinBabiesTokens.tabularFigures,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      const Text(
                        'NEXT COMMUNITY EVENT',
                        style: TextStyle(
                          fontSize: 10.5,
                          fontWeight: FontWeight.w800,
                          letterSpacing: 0.6,
                          color: BitcoinBabiesTokens.inkMuted,
                        ),
                      ),
                      const SizedBox(height: 3),
                      Text(
                        snapshot.nextEventTitle,
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 14.5,
                          fontWeight: FontWeight.w800,
                          color: BitcoinBabiesTokens.inkPrimary,
                        ),
                      ),
                      const SizedBox(height: 2),
                      const Text(
                        'NIP-52 Community Agenda · Zero GPS',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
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
        ),
        const SizedBox(height: 12),

        // CLASSROOM GUIDE · Weekly Sats Savings (classroom_savings.jpg editorial thumbnail)
        BorderlessCard(
          key: const Key('home_classroom_guide_card'),
          padding: EdgeInsets.zero,
          child: InkWell(
            onTap: onOpenClassroom,
            borderRadius: BorderRadius.circular(BitcoinBabiesTokens.cardRadius),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Container(
                  color: BitcoinBabiesTokens.surfaceEditorialTint,
                  width: double.infinity,
                  height: 132,
                  child: Image.asset(
                    'assets/illustrations/classroom_savings.jpg',
                    fit: BoxFit.cover,
                    semanticLabel: 'Classroom Guide Weekly Sats Savings',
                  ),
                ),
                Padding(
                  padding: const EdgeInsets.all(14),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      const Text(
                        'CLASSROOM GUIDE',
                        style: TextStyle(
                          fontSize: 10.5,
                          fontWeight: FontWeight.w800,
                          letterSpacing: 0.7,
                          color: BitcoinBabiesTokens.accentBitcoin,
                        ),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        snapshot.latestNewsTitle,
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.w800,
                          color: BitcoinBabiesTokens.inkPrimary,
                        ),
                      ),
                      const SizedBox(height: 4),
                      const Text(
                        'NIP-23 Verified Educator Guide · Offline Audio & PDF',
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 12.5,
                          color: BitcoinBabiesTokens.inkSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

/// Market Tab Body: Products & Merchants borderless cards + Sun-Gold BTCMap tile + sticker empty search.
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

/// Classroom Tab Body: Featured editorial guide + lesson track cards.
class ClassroomTabBody extends StatelessWidget {
  const ClassroomTabBody({
    super.key,
    required this.tracks,
  });

  final List<ClassroomTrackItem> tracks;

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 116),
      children: <Widget>[
        BorderlessCard(
          padding: EdgeInsets.zero,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Container(
                color: BitcoinBabiesTokens.surfaceEditorialTint,
                width: double.infinity,
                height: 140,
                child: Image.asset(
                  'assets/illustrations/classroom_savings.jpg',
                  fit: BoxFit.cover,
                  semanticLabel: 'Weekly Sats Savings Track',
                ),
              ),
              const Padding(
                padding: EdgeInsets.all(14),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      'FEATURED TRACK · OFFLINE READY',
                      style: TextStyle(
                        fontSize: 10.5,
                        fontWeight: FontWeight.w800,
                        letterSpacing: 0.6,
                        color: BitcoinBabiesTokens.accentBitcoin,
                      ),
                    ),
                    SizedBox(height: 4),
                    Text(
                      'Weekly Sats Savings',
                      style: TextStyle(
                        fontSize: 16.5,
                        fontWeight: FontWeight.w800,
                        color: BitcoinBabiesTokens.inkPrimary,
                      ),
                    ),
                    SizedBox(height: 4),
                    Text(
                      'Mirrored over Nostr NIP-23 · Encrypted NIP-44 progress · Jailed static PDFs',
                      style: TextStyle(
                        fontSize: 12.5,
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
        ...tracks.map(
          (ClassroomTrackItem lesson) => Padding(
            padding: const EdgeInsets.only(bottom: 10),
            child: BorderlessCard(
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Container(
                    width: 40,
                    height: 40,
                    decoration: BoxDecoration(
                      color: lesson.isCompleted
                          ? BitcoinBabiesTokens.statusPositiveTint
                          : lesson.isDripLocked
                              ? BitcoinBabiesTokens.surfacePaper
                              : BitcoinBabiesTokens.statusCautionTint,
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: Icon(
                      lesson.isCompleted
                          ? Icons.check_circle_outline
                          : lesson.isDripLocked
                              ? Icons.schedule_outlined
                              : Icons.play_circle_outline,
                      size: 21,
                      color: lesson.isCompleted
                          ? BitcoinBabiesTokens.statusPositive
                          : lesson.isDripLocked
                              ? BitcoinBabiesTokens.inkMuted
                              : BitcoinBabiesTokens.accentBitcoin,
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Text(
                          lesson.title,
                          style: const TextStyle(
                            fontSize: 14.5,
                            fontWeight: FontWeight.w800,
                            color: BitcoinBabiesTokens.inkPrimary,
                          ),
                        ),
                        const SizedBox(height: 3),
                        Text(
                          lesson.summary,
                          style: const TextStyle(
                            fontSize: 12.5,
                            color: BitcoinBabiesTokens.inkSecondary,
                          ),
                        ),
                        const SizedBox(height: 6),
                        Wrap(
                          spacing: 8,
                          runSpacing: 4,
                          children: <Widget>[
                            Text(
                              lesson.durationLabel,
                              style: const TextStyle(
                                fontSize: 11.5,
                                fontWeight: FontWeight.w700,
                                color: BitcoinBabiesTokens.inkMuted,
                                fontFeatures:
                                    BitcoinBabiesTokens.tabularFigures,
                              ),
                            ),
                            Text(
                              '· ${lesson.statusLabel}',
                              style: TextStyle(
                                fontSize: 11.5,
                                fontWeight: FontWeight.w800,
                                color: lesson.isCompleted
                                    ? BitcoinBabiesTokens.statusPositive
                                    : BitcoinBabiesTokens.inkSecondary,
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
          ),
        ),
      ],
    );
  }
}

/// Townsquare Multi-Kind Feed Body (`DESIGN.md` v2 §3):
/// Rounded `22px` borderless `#FFFFFF` cards across Discount, Post/Photo, Event, and Article
/// with strictly outlined vector action bar (ZERO emojis!) and non-dismissible International banner.
class TownsquareTabBody extends StatelessWidget {
  const TownsquareTabBody({
    super.key,
    required this.scope,
    required this.filter,
    required this.language,
    required this.posts,
    required this.savedPostIds,
    required this.rsvpEventIds,
    required this.onZapPost,
    required this.onToggleSave,
    required this.onToggleRsvp,
    required this.onClaimDeal,
    required this.onBackToCommunity,
  });

  final TownsquareScope scope;
  final TownsquareFilter filter;
  final AppLanguage language;
  final List<TownsquarePostItem> posts;
  final Set<String> savedPostIds;
  final Set<String> rsvpEventIds;
  final ValueChanged<String> onZapPost;
  final ValueChanged<String> onToggleSave;
  final ValueChanged<String> onToggleRsvp;
  final ValueChanged<TownsquarePostItem> onClaimDeal;
  final VoidCallback onBackToCommunity;

  List<TownsquarePostItem> _applyFilter() {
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
            color: BitcoinBabiesTokens.statusCautionTint,
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
            child: Row(
              children: <Widget>[
                const Icon(
                  Icons.public_outlined,
                  size: 18,
                  color: BitcoinBabiesTokens.statusCaution,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    AppStrings.tabLabel(language, 'international_banner'),
                    style: const TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w800,
                      color: BitcoinBabiesTokens.statusCaution,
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
      return Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.only(bottom: 100),
          child: EmptyStateStickerView(
            key: const Key('townsquare_dms_empty'),
            assetPath: 'assets/stickers/direct_messages_empty.png',
            title: 'No direct messages yet',
            subtitle:
                'Private NIP-17 chats with neighbors and merchants stay end-to-end encrypted on your device.',
            ctaLabel: 'Back to Community',
            onCtaPressed: onBackToCommunity,
          ),
        ),
      );
    }

    final List<TownsquarePostItem> visible = _applyFilter();
    if (visible.isEmpty) {
      return Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.only(bottom: 100),
          child: EmptyStateStickerView(
            assetPath: 'assets/stickers/townsquare_empty.png',
            title: 'Nothing in this filter yet',
            subtitle:
                'Switch back to All posts or share a community update with Kimbo neighbors.',
            ctaLabel: 'Show All Posts',
            onCtaPressed: onBackToCommunity,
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
          // Author Header
          Row(
            children: <Widget>[
              CircleAvatar(
                radius: 19,
                backgroundColor: BitcoinBabiesTokens.surfacePaper,
                child: Text(
                  post.authorInitials,
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w800,
                    color: BitcoinBabiesTokens.inkPrimary,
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
                        fontSize: 14,
                        fontWeight: FontWeight.w800,
                        color: BitcoinBabiesTokens.inkPrimary,
                      ),
                    ),
                    Text(
                      post.timestampLabel,
                      style: const TextStyle(
                        fontSize: 11.5,
                        color: BitcoinBabiesTokens.inkMuted,
                        fontFeatures: BitcoinBabiesTokens.tabularFigures,
                      ),
                    ),
                  ],
                ),
              ),
              if (post.discountBadge != null)
                Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 8,
                    vertical: 4,
                  ),
                  decoration: BoxDecoration(
                    color: BitcoinBabiesTokens.surfaceSunGold,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: Text(
                    post.discountBadge!,
                    maxLines: 1,
                    softWrap: false,
                    style: const TextStyle(
                      fontSize: 10.5,
                      fontWeight: FontWeight.w800,
                      color: BitcoinBabiesTokens.inkPrimary,
                    ),
                  ),
                ),
            ],
          ),
          const SizedBox(height: 10),

          // Kind-specific rich block
          if (post.kind == TownsquarePostKind.event) ...<Widget>[
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: BitcoinBabiesTokens.surfaceEditorialTint,
                borderRadius: BorderRadius.circular(16),
              ),
              child: Row(
                children: <Widget>[
                  Container(
                    width: 48,
                    padding: const EdgeInsets.symmetric(vertical: 6),
                    decoration: BoxDecoration(
                      color: BitcoinBabiesTokens.surfaceEspresso,
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: Text(
                      post.eventDayBadge ?? 'SAT 14',
                      textAlign: TextAlign.center,
                      style: const TextStyle(
                        fontSize: 11,
                        fontWeight: FontWeight.w800,
                        color: BitcoinBabiesTokens.accentBitcoin,
                        fontFeatures: BitcoinBabiesTokens.tabularFigures,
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
                        color: BitcoinBabiesTokens.inkPrimary,
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  FilledButton(
                    key: Key('event_rsvp_${post.id}'),
                    onPressed: () => onToggleRsvp(post.id),
                    style: FilledButton.styleFrom(
                      backgroundColor: isGoing
                          ? BitcoinBabiesTokens.statusPositive
                          : BitcoinBabiesTokens.surfaceEspresso,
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
                color: BitcoinBabiesTokens.surfaceEditorialTint,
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
                            color: BitcoinBabiesTokens.accentBitcoin,
                          ),
                        ),
                        const SizedBox(height: 3),
                        Text(
                          post.articleHeadline ?? '',
                          style: const TextStyle(
                            fontSize: 15,
                            fontWeight: FontWeight.w800,
                            color: BitcoinBabiesTokens.inkPrimary,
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

          // Post Body Copy
          Text(
            post.body,
            style: const TextStyle(
              fontSize: 13.5,
              height: 1.42,
              color: BitcoinBabiesTokens.inkPrimary,
            ),
          ),

          // Optional inset photo for regular notes
          if (post.kind == TownsquarePostKind.note &&
              post.photoAssetPath != null) ...<Widget>[
            const SizedBox(height: 10),
            Container(
              width: double.infinity,
              height: 120,
              decoration: BoxDecoration(
                color: BitcoinBabiesTokens.surfaceEditorialTint,
                borderRadius: BorderRadius.circular(16),
              ),
              padding: const EdgeInsets.all(10),
              child: Image.asset(
                post.photoAssetPath!,
                fit: BoxFit.contain,
              ),
            ),
          ],

          // Discount CTA Pill
          if (post.kind == TownsquarePostKind.discount) ...<Widget>[
            const SizedBox(height: 10),
            Align(
              alignment: AlignmentDirectional.centerEnd,
              child: FilledButton(
                key: Key('claim_deal_${post.id}'),
                onPressed: () => onClaimDeal(post),
                style: FilledButton.styleFrom(
                  backgroundColor: BitcoinBabiesTokens.surfaceEspresso,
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
          // Strictly Outlined Vector Action Bar (ZERO emojis!)
          Row(
            children: <Widget>[
              _PostActionChip(
                icon: Icons.chat_bubble_outline,
                label: '${post.repliesCount}',
                onTap: () {},
              ),
              const SizedBox(width: 14),
              _PostActionChip(
                icon: Icons.repeat,
                label: '${post.repostsCount}',
                onTap: () {},
              ),
              const SizedBox(width: 14),
              _PostActionChip(
                key: Key('zap_post_${post.id}'),
                icon: Icons.bolt_outlined,
                iconColor: BitcoinBabiesTokens.accentBitcoin,
                label: formatGroupedInt(post.zapsSats),
                onTap: () => onZapPost(post.id),
              ),
              const Spacer(),
              InkWell(
                key: Key('bookmark_post_${post.id}'),
                onTap: () => onToggleSave(post.id),
                borderRadius: BorderRadius.circular(999),
                child: Padding(
                  padding: const EdgeInsets.all(6),
                  child: Icon(
                    isSaved ? Icons.bookmark : Icons.bookmark_border,
                    size: 19,
                    color: isSaved
                        ? BitcoinBabiesTokens.accentBitcoin
                        : BitcoinBabiesTokens.inkSecondary,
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
                child: ColoredBox(color: BitcoinBabiesTokens.surfaceSunGold),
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
    this.iconColor = BitcoinBabiesTokens.inkSecondary,
  });

  final IconData icon;
  final String label;
  final VoidCallback onTap;
  final Color iconColor;

  @override
  Widget build(BuildContext context) {
    return InkWell(
      onTap: onTap,
      borderRadius: BorderRadius.circular(999),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 6),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            Icon(icon, size: 18, color: iconColor),
            const SizedBox(width: 4),
            Text(
              label,
              style: const TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w700,
                color: BitcoinBabiesTokens.inkSecondary,
                fontFeatures: BitcoinBabiesTokens.tabularFigures,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Workshop Tab Body (`DAG-02` & `SEC-EXP-03` strictly preserved).
class WorkshopTabBody extends StatelessWidget {
  const WorkshopTabBody({
    super.key,
    required this.plainTextAiAnswer,
  });

  final String? plainTextAiAnswer;

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 116),
      children: <Widget>[
        WorkshopReservedPlaceholder(
          samplePlainTextAiAnswer: plainTextAiAnswer,
        ),
        const SizedBox(height: 14),
        if (plainTextAiAnswer == null)
          const EmptyStateStickerView(
            key: Key('workshop_empty_sticker'),
            assetPath: 'assets/stickers/workshop_empty.png',
            title: 'Community Workshop · R1.1',
            subtitle:
                'Tap any quick prompt in the header to test plain-text community guidance — zero clickable links, zero wallet/DM access.',
            imageSize: 152,
          ),
      ],
    );
  }
}

/// Wallet Tab Body (ALL members, NOT merchant-only!):
/// Decision A2 lock banner (`wallet_tab_a2_lock`), Chunked L1 Address (`chunked_l1_address_ltr`),
/// interactive Receive/Send feedback & Activity List (or `wallet_empty.png` sticker when empty!).
class WalletTabBody extends StatelessWidget {
  const WalletTabBody({
    super.key,
    required this.snapshot,
    required this.language,
    required this.lockCode,
    required this.chunkedL1Address,
    required this.activities,
    required this.lastOperation,
    required this.onGoToBackupKit,
    required this.onOpenReceive,
  });

  final HomeSnapshot snapshot;
  final AppLanguage language;
  final String? lockCode;
  final String chunkedL1Address;
  final List<WalletActivityItem> activities;
  final WalletOperationResult? lastOperation;
  final VoidCallback onGoToBackupKit;
  final VoidCallback onOpenReceive;

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 116),
      children: <Widget>[
        // Decision A2 Wallet Lock Banner (when lockedUnbacked)
        if (lockCode != null) ...<Widget>[
          BorderlessCard(
            key: const Key('wallet_tab_a2_lock'),
            color: BitcoinBabiesTokens.surfaceSunGold,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Row(
                  children: <Widget>[
                    const Icon(
                      Icons.lock_outline,
                      color: BitcoinBabiesTokens.surfaceEspresso,
                      size: 20,
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        AppStrings.tabLabel(language, 'wallet_locked'),
                        style: const TextStyle(
                          fontSize: 14.5,
                          fontWeight: FontWeight.w800,
                          color: BitcoinBabiesTokens.inkPrimary,
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 6),
                Text(
                  'Blocked Receive & Send ($lockCode)',
                  style: const TextStyle(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w600,
                    color: BitcoinBabiesTokens.inkSecondary,
                  ),
                ),
                const SizedBox(height: 10),
                FilledButton(
                  key: const Key('wallet_unlock_go_settings_btn'),
                  onPressed: onGoToBackupKit,
                  style: FilledButton.styleFrom(
                    minimumSize: const Size(44, 40),
                  ),
                  child: const Text(
                    'Open Sovereign Backup Kit',
                    maxLines: 1,
                    softWrap: false,
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),
        ],

        // Last interactive Send / Receive receipt banner
        if (lastOperation != null) ...<Widget>[
          BorderlessCard(
            key: const Key('wallet_operation_status_card'),
            color: lastOperation!.success
                ? BitcoinBabiesTokens.statusPositiveTint
                : BitcoinBabiesTokens.statusDangerTint,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  lastOperation!.message,
                  style: TextStyle(
                    fontSize: 13.5,
                    fontWeight: FontWeight.w800,
                    color: lastOperation!.success
                        ? BitcoinBabiesTokens.statusPositive
                        : BitcoinBabiesTokens.statusDanger,
                  ),
                ),
                if (lastOperation!.invoiceOrReceipt != null) ...<Widget>[
                  const SizedBox(height: 4),
                  Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      lastOperation!.invoiceOrReceipt!,
                      key: const Key('wallet_operation_receipt_text'),
                      style: const TextStyle(
                        fontSize: 11.5,
                        fontFamily: 'monospace',
                        color: BitcoinBabiesTokens.inkPrimary,
                      ),
                    ),
                  ),
                ],
                if (lastOperation!.traceId != null) ...<Widget>[
                  const SizedBox(height: 4),
                  Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      'trace_id: ${lastOperation!.traceId!}',
                      key: const Key('wallet_operation_trace_id_text'),
                      style: const TextStyle(
                        fontSize: 11,
                        fontFamily: 'monospace',
                        color: BitcoinBabiesTokens.inkSecondary,
                      ),
                    ),
                  ),
                ],
              ],
            ),
          ),
          const SizedBox(height: 12),
        ],

        // Chunked L1 Address Preview (LTR Isolated — SEC-EXP-05)
        BorderlessCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              const Text(
                'Chunked L1 Address Preview (LTR Isolated)',
                style: TextStyle(
                  fontSize: 13,
                  fontWeight: FontWeight.w800,
                  color: BitcoinBabiesTokens.inkPrimary,
                ),
              ),
              const SizedBox(height: 6),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: BitcoinBabiesTokens.surfaceEditorialTint,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Directionality(
                  textDirection: TextDirection.ltr,
                  child: Text(
                    chunkedL1Address,
                    key: const Key('chunked_l1_address_ltr'),
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 12.5,
                      color: BitcoinBabiesTokens.inkPrimary,
                    ),
                  ),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 14),

        const Text(
          'RECENT ACTIVITY',
          style: TextStyle(
            fontSize: 11,
            fontWeight: FontWeight.w800,
            letterSpacing: 0.7,
            color: BitcoinBabiesTokens.inkMuted,
          ),
        ),
        const SizedBox(height: 8),

        if (activities.isEmpty)
          EmptyStateStickerView(
            key: const Key('wallet_empty_activity'),
            assetPath: 'assets/stickers/wallet_empty.png',
            title: 'No sats activity yet',
            subtitle: snapshot.isWalletUnlocked
                ? 'Receive your first Spark payment or pay a verified Kimbo merchant.'
                : 'Complete your Sovereign Backup Kit to unlock instant Spark Receive & Send.',
            ctaLabel: snapshot.isWalletUnlocked
                ? 'Receive Sats'
                : 'Complete Backup Kit',
            onCtaPressed: snapshot.isWalletUnlocked
                ? onOpenReceive
                : onGoToBackupKit,
            imageSize: 152,
          )
        else
          ...activities.map((WalletActivityItem tx) {
            final ({
              String label,
              IconData icon,
              Color fg,
              Color bg,
              bool isSettled,
              bool isFailed,
            }) badge = _activityStatusBadge(tx.status);

            final Color leadingBg = !badge.isSettled
                ? badge.bg
                : (tx.isIncoming
                    ? BitcoinBabiesTokens.statusPositiveTint
                    : BitcoinBabiesTokens.surfacePaper);
            final IconData leadingIcon = !badge.isSettled
                ? badge.icon
                : (tx.isIncoming ? Icons.arrow_downward : Icons.arrow_upward);
            final Color leadingFg = !badge.isSettled
                ? badge.fg
                : (tx.isIncoming
                    ? BitcoinBabiesTokens.statusPositive
                    : BitcoinBabiesTokens.inkPrimary);
            final Color amountColor = !badge.isSettled
                ? badge.fg
                : (tx.isIncoming
                    ? BitcoinBabiesTokens.statusPositive
                    : BitcoinBabiesTokens.inkPrimary);

            return Padding(
              padding: const EdgeInsets.only(bottom: 10),
              child: BorderlessCard(
                key: Key('wallet_activity_${tx.id}'),
                padding: const EdgeInsets.symmetric(
                  horizontal: 14,
                  vertical: 12,
                ),
                child: Row(
                  children: <Widget>[
                    Container(
                      width: 38,
                      height: 38,
                      decoration: BoxDecoration(
                        color: leadingBg,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: Icon(
                        leadingIcon,
                        size: 18,
                        color: leadingFg,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            tx.title,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontSize: 14,
                              fontWeight: FontWeight.w800,
                              color: BitcoinBabiesTokens.inkPrimary,
                            ),
                          ),
                          Text(
                            '${tx.counterparty} · ${tx.timestampLabel}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontSize: 12,
                              color: BitcoinBabiesTokens.inkSecondary,
                            ),
                          ),
                          const SizedBox(height: 5),
                          Container(
                            key: Key('wallet_activity_status_${tx.id}'),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 8,
                              vertical: 3,
                            ),
                            decoration: BoxDecoration(
                              color: badge.bg,
                              borderRadius: BorderRadius.circular(999),
                            ),
                            child: Row(
                              mainAxisSize: MainAxisSize.min,
                              children: <Widget>[
                                Icon(badge.icon, size: 12, color: badge.fg),
                                const SizedBox(width: 4),
                                Flexible(
                                  child: Text(
                                    badge.label,
                                    maxLines: 1,
                                    softWrap: false,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(
                                      fontSize: 11,
                                      fontWeight: FontWeight.w800,
                                      color: badge.fg,
                                    ),
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 8),
                    Directionality(
                      textDirection: TextDirection.ltr,
                      child: Text(
                        '${tx.isIncoming ? '+' : '-'}${formatGroupedInt(tx.amountSats)} sats',
                        style: TextStyle(
                          fontSize: 13.5,
                          fontWeight: FontWeight.w800,
                          color: amountColor,
                          decoration: badge.isFailed
                              ? TextDecoration.lineThrough
                              : null,
                          fontFeatures: BitcoinBabiesTokens.tabularFigures,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            );
          }),
      ],
    );
  }

  static ({
    String label,
    IconData icon,
    Color fg,
    Color bg,
    bool isSettled,
    bool isFailed,
  }) _activityStatusBadge(String rawStatus) {
    final String normalized = rawStatus.trim().toUpperCase();
    switch (normalized) {
      case 'SETTLED':
      case 'CONFIRMED':
        return (
          label: 'Settled',
          icon: Icons.check_circle_outline,
          fg: BitcoinBabiesTokens.statusPositive,
          bg: BitcoinBabiesTokens.statusPositiveTint,
          isSettled: true,
          isFailed: false,
        );
      case 'DEFINITELY_FAILED':
      case 'FAILED':
        return (
          label: 'Failed',
          icon: Icons.error_outline,
          fg: BitcoinBabiesTokens.statusDanger,
          bg: BitcoinBabiesTokens.statusDangerTint,
          isSettled: false,
          isFailed: true,
        );
      case 'PENDING_VERIFICATION':
      default:
        return (
          label: 'Pending Verification',
          icon: Icons.schedule_outlined,
          fg: BitcoinBabiesTokens.statusCaution,
          bg: BitcoinBabiesTokens.statusCautionTint,
          isSettled: false,
          isFailed: false,
        );
    }
  }
}

/// Settings Tab Body: Sovereign Backup Kit (`sovereign_key_door.png` + unlock CTA),
/// Dock Labels toggle (`toggle_dock_labels`), and Relay Privacy card.
class SettingsTabBody extends StatelessWidget {
  const SettingsTabBody({
    super.key,
    required this.snapshot,
    required this.showDockLabels,
    required this.language,
    required this.onToggleDockLabels,
    required this.onCompleteBackupUnlock,
    required this.onSelectLanguage,
  });

  final HomeSnapshot snapshot;
  final bool showDockLabels;
  final AppLanguage language;
  final ValueChanged<bool> onToggleDockLabels;
  final VoidCallback onCompleteBackupUnlock;
  final ValueChanged<AppLanguage> onSelectLanguage;

  @override
  Widget build(BuildContext context) {
    final bool unlocked = snapshot.isWalletUnlocked;

    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 14, 16, 116),
      children: <Widget>[
        // Compact Sovereign Backup Kit Card (kept lean so toggle_dock_labels is visible at 320x640!)
        BorderlessCard(
          key: const Key('settings_sovereign_backup_card'),
          color: unlocked
              ? BitcoinBabiesTokens.statusPositiveTint
              : BitcoinBabiesTokens.surfaceSunGold,
          padding: const EdgeInsets.all(14),
          child: Row(
            children: <Widget>[
              Image.asset(
                'assets/stickers/sovereign_key_door.png',
                width: 48,
                height: 48,
                fit: BoxFit.contain,
                semanticLabel: 'Sovereign Backup Kit',
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      unlocked
                          ? 'Sovereign Backup Verified'
                          : 'Sovereign Backup Kit',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 14.5,
                        fontWeight: FontWeight.w800,
                        color: unlocked
                            ? BitcoinBabiesTokens.statusPositive
                            : BitcoinBabiesTokens.inkPrimary,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      unlocked
                          ? 'Spark Self-Custody Receive & Send active.'
                          : 'Verify your 12-word key to unlock Spark Wallet.',
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 12,
                        color: BitcoinBabiesTokens.inkSecondary,
                      ),
                    ),
                  ],
                ),
              ),
              if (!unlocked) ...<Widget>[
                const SizedBox(width: 8),
                FilledButton(
                  key: const Key('settings_complete_backup_btn'),
                  onPressed: onCompleteBackupUnlock,
                  style: FilledButton.styleFrom(
                    minimumSize: const Size(44, 40),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 8,
                    ),
                  ),
                  child: const Text(
                    'Unlock',
                    maxLines: 1,
                    softWrap: false,
                  ),
                ),
              ],
            ],
          ),
        ),
        const SizedBox(height: 12),

        // Preferences Group Card (contains exact Key('toggle_dock_labels')!)
        BorderlessCard(
          padding: const EdgeInsets.symmetric(vertical: 4),
          child: Column(
            children: <Widget>[
              SwitchListTile(
                key: const Key('toggle_dock_labels'),
                title: const Text(
                  'Show Dock Labels',
                  style: TextStyle(
                    fontWeight: FontWeight.w700,
                    color: BitcoinBabiesTokens.inkPrimary,
                  ),
                ),
                subtitle: const Text(
                  'Display tab titles beneath the 7 dock icons',
                  style: TextStyle(
                    fontSize: 12,
                    color: BitcoinBabiesTokens.inkSecondary,
                  ),
                ),
                activeThumbColor: BitcoinBabiesTokens.accentBitcoin,
                value: showDockLabels,
                onChanged: onToggleDockLabels,
              ),
              const Divider(height: 1, indent: 16, endIndent: 16),
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 12, 16, 12),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    const Text(
                      'Language',
                      style: TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w700,
                        color: BitcoinBabiesTokens.inkPrimary,
                      ),
                    ),
                    const SizedBox(height: 8),
                    Wrap(
                      spacing: 8,
                      runSpacing: 6,
                      children: AppLanguage.values.map((AppLanguage lang) {
                        final bool selected = lang == language;
                        return ChoiceChip(
                          label: Text(lang.code.toUpperCase()),
                          selected: selected,
                          selectedColor: BitcoinBabiesTokens.surfaceSunGold,
                          backgroundColor: BitcoinBabiesTokens.surfacePaper,
                          side: BorderSide.none,
                          onSelected: (_) => onSelectLanguage(lang),
                        );
                      }).toList(),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),

        // Community Relay & Zero-GPS Privacy Card
        BorderlessCard(
          child: Row(
            children: <Widget>[
              const Icon(
                Icons.location_off_outlined,
                color: BitcoinBabiesTokens.accentBitcoin,
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Text(
                  '${snapshot.communityShortName} · Zero-GPS Relay Weather & NIP-70 Scope Firewall active',
                  style: const TextStyle(
                    fontSize: 12.5,
                    color: BitcoinBabiesTokens.inkSecondary,
                  ),
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }
}
