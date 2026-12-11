/// Home Tab Body (`docs/design/DESIGN.md` v2 — Slice 4 Visual Polish).
///
/// Features:
/// - 2-Column Bento Row when `isMerchantOrStaff == true` (Sun-Gold `My Shop · POS` + White `Rate` Sparkline),
///   or full-width White `Rate` Sparkline card for non-merchant members.
/// - Borderless 7-Day Agenda Strip (`10 11 12 13 [14 Sat] 15 16`) + hairline + orange dot event row.
/// - `82×82` rounded-16px `Alignment.topCenter` Classroom Guide thumbnail card opening the offline Lesson Reader.
///
/// Strictly Tier 3 (`DAG-03`): ZERO imports of `lib/core/security/` or `dart:ffi`.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/empty_state_sticker.dart';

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
    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final bool isNarrow = constraints.maxWidth < 360;

        return ListView(
          padding: const EdgeInsets.fromLTRB(16, 16, 16, 116),
          children: <Widget>[
            if (connectivity != ConnectivityState.online)
              Padding(
                padding: const EdgeInsets.only(bottom: 12),
                child: BorderlessCard(
                  key: const Key('connectivity_banner'),
                  color: BitcoinBabiesTokens.statusCautionTint,
                  padding: const EdgeInsets.symmetric(
                    horizontal: 14,
                    vertical: 12,
                  ),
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

            // 2-Column Bento Row (Merchant) or Full-Width Rate Card (Non-Merchant)
            if (snapshot.isMerchantOrStaff)
              IntrinsicHeight(
                key: const Key('home_bento_row'),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: <Widget>[
                    Expanded(
                      child: _buildMyShopBentoCard(isNarrow: isNarrow),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: _buildRateBentoCard(
                        isNarrow: isNarrow,
                        isHalfWidth: true,
                      ),
                    ),
                  ],
                ),
              )
            else
              _buildRateBentoCard(
                isNarrow: isNarrow,
                isHalfWidth: false,
              ),

            const SizedBox(height: 12),

            // Borderless 7-Day Agenda Strip (10 11 12 13 [14 Sat] 15 16 + hairline + orange dot)
            _buildSevenDayAgendaCard(),

            const SizedBox(height: 12),

            // CLASSROOM GUIDE · Weekly Sats Savings (82x82 rounded-16px Alignment.topCenter thumbnail)
            _buildClassroomGuideCard(),
          ],
        );
      },
    );
  }

  Widget _buildMyShopBentoCard({required bool isNarrow}) {
    final double stallSize = isNarrow ? 50.0 : 64.0;
    return BorderlessCard(
      key: const Key('home_my_shop_tile'),
      color: BitcoinBabiesTokens.surfaceSunGold,
      padding: EdgeInsets.zero,
      child: ConstrainedBox(
        constraints: const BoxConstraints(minHeight: 148),
        child: Stack(
          children: <Widget>[
            PositionedDirectional(
              end: 2,
              bottom: 2,
              child: IgnorePointer(
                child: Image.asset(
                  'assets/illustrations/market_stall.png',
                  width: stallSize,
                  height: stallSize,
                  fit: BoxFit.contain,
                  semanticLabel: 'My Shop Market Stall',
                ),
              ),
            ),
            Padding(
              padding: EdgeInsets.all(isNarrow ? 11 : 13),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: <Widget>[
                  Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      const Text(
                        'My Shop · POS',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 10.5,
                          fontWeight: FontWeight.w800,
                          letterSpacing: 0.3,
                          color: BitcoinBabiesTokens.inkSecondary,
                        ),
                      ),
                      const SizedBox(height: 3),
                      Text(
                        snapshot.shopName,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: isNarrow ? 15.5 : 17,
                          fontWeight: FontWeight.w800,
                          color: BitcoinBabiesTokens.inkPrimary,
                          height: 1.15,
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 20),
                  Material(
                    color: BitcoinBabiesTokens.surfaceEspresso,
                    borderRadius: BorderRadius.circular(999),
                    child: InkWell(
                      key: const Key('home_open_till_btn'),
                      onTap: onOpenPos,
                      borderRadius: BorderRadius.circular(999),
                      child: Padding(
                        padding: EdgeInsets.symmetric(
                          horizontal: isNarrow ? 10 : 12,
                          vertical: 8,
                        ),
                        child: const Text(
                          'Open Till',
                          maxLines: 1,
                          softWrap: false,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontSize: 11.5,
                            fontWeight: FontWeight.w800,
                            color: Color(0xFFFFFFFF),
                          ),
                        ),
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildRateBentoCard({
    required bool isNarrow,
    required bool isHalfWidth,
  }) {
    final int? fiatFor1000 = snapshot.fiatMajorFor1000Sats;
    final bool isFresh = snapshot.rateFreshness == RateFreshnessBand.fresh;
    final bool isStaleAmber =
        snapshot.rateFreshness == RateFreshnessBand.staleAmberWarn;
    final bool isSuppressed24h =
        snapshot.rateFreshness == RateFreshnessBand.suppressedSatsOnly24h;

    return BorderlessCard(
      key: const Key('home_rate_bento_card'),
      padding: EdgeInsets.all(isNarrow && isHalfWidth ? 11 : 13),
      child: ConstrainedBox(
        constraints: BoxConstraints(minHeight: isHalfWidth ? 148 : 116),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: <Widget>[
            Row(
              children: <Widget>[
                const Expanded(
                  child: Text(
                    'Rate',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 13.5,
                      fontWeight: FontWeight.w800,
                      color: BitcoinBabiesTokens.inkPrimary,
                    ),
                  ),
                ),
                if (isFresh)
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 7,
                      vertical: 3,
                    ),
                    decoration: BoxDecoration(
                      color: BitcoinBabiesTokens.statusPositiveTint,
                      borderRadius: BorderRadius.circular(999),
                    ),
                    child: const Text(
                      '+2.4%',
                      maxLines: 1,
                      softWrap: false,
                      style: TextStyle(
                        fontSize: 10.5,
                        fontWeight: FontWeight.w800,
                        color: BitcoinBabiesTokens.statusPositive,
                        fontFeatures: BitcoinBabiesTokens.tabularFigures,
                      ),
                    ),
                  ),
              ],
            ),
            const SizedBox(height: 8),
            if (isSuppressed24h)
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(8),
                decoration: BoxDecoration(
                  color: BitcoinBabiesTokens.statusCautionTint,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Text(
                  AppStrings.tabLabel(language, 'sats_only_24h'),
                  key: const Key('price_sats_only_24h_banner'),
                  maxLines: 4,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 11.5,
                    fontWeight: FontWeight.w700,
                    color: BitcoinBabiesTokens.statusCaution,
                    height: 1.25,
                  ),
                ),
              )
            else ...<Widget>[
              if (isStaleAmber)
                Container(
                  width: double.infinity,
                  margin: const EdgeInsets.only(bottom: 6),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 7,
                    vertical: 4,
                  ),
                  decoration: BoxDecoration(
                    color: BitcoinBabiesTokens.statusCautionTint,
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: const Text(
                    'Rate > 60m old',
                    key: Key('price_stale_amber_banner'),
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 10.5,
                      fontWeight: FontWeight.w700,
                      color: BitcoinBabiesTokens.statusCaution,
                    ),
                  ),
                ),
              SizedBox(
                width: double.infinity,
                height: isStaleAmber ? 28 : 42,
                child: CustomPaint(
                  key: const Key('home_rate_sparkline'),
                  painter: _RateSparklinePainter(),
                ),
              ),
              const SizedBox(height: 8),
              Directionality(
                textDirection: TextDirection.ltr,
                child: Text(
                  '1k sats ≈ ${formatGroupedInt(fiatFor1000 ?? 0)} ${snapshot.fiatCurrency}',
                  key: const Key('price_fiat_ltr'),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: isNarrow && isHalfWidth ? 12 : 13.5,
                    fontWeight: FontWeight.w800,
                    color: BitcoinBabiesTokens.inkPrimary,
                    fontFeatures: BitcoinBabiesTokens.tabularFigures,
                  ),
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildSevenDayAgendaCard() {
    const List<({String dayNum, String? weekday, bool isSelected})> days =
        <({String dayNum, String? weekday, bool isSelected})>[
      (dayNum: '10', weekday: null, isSelected: false),
      (dayNum: '11', weekday: null, isSelected: false),
      (dayNum: '12', weekday: null, isSelected: false),
      (dayNum: '13', weekday: null, isSelected: false),
      (dayNum: '14', weekday: 'Sat', isSelected: true),
      (dayNum: '15', weekday: null, isSelected: false),
      (dayNum: '16', weekday: null, isSelected: false),
    ];

    return BorderlessCard(
      key: const Key('home_agenda_strip_card'),
      padding: const EdgeInsets.fromLTRB(12, 12, 12, 12),
      child: InkWell(
        onTap: onOpenTownsquare,
        borderRadius: BorderRadius.circular(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Row(
              children: days.map((day) {
                return Expanded(
                  child: Center(
                    child: day.isSelected
                        ? Container(
                            key: const Key('home_agenda_selected_day'),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 8,
                              vertical: 5,
                            ),
                            decoration: BoxDecoration(
                              color: BitcoinBabiesTokens.surfaceEspresso,
                              borderRadius: BorderRadius.circular(12),
                            ),
                            child: Column(
                              mainAxisSize: MainAxisSize.min,
                              children: <Widget>[
                                Text(
                                  day.dayNum,
                                  style: const TextStyle(
                                    fontSize: 13.5,
                                    fontWeight: FontWeight.w800,
                                    color: Color(0xFFFFFFFF),
                                    height: 1.1,
                                    fontFeatures:
                                        BitcoinBabiesTokens.tabularFigures,
                                  ),
                                ),
                                if (day.weekday != null)
                                  Text(
                                    day.weekday!,
                                    maxLines: 1,
                                    softWrap: false,
                                    style: const TextStyle(
                                      fontSize: 9.5,
                                      fontWeight: FontWeight.w800,
                                      color: BitcoinBabiesTokens.accentBitcoin,
                                      height: 1.15,
                                    ),
                                  ),
                              ],
                            ),
                          )
                        : Padding(
                            padding: const EdgeInsets.symmetric(vertical: 8),
                            child: Text(
                              day.dayNum,
                              style: const TextStyle(
                                fontSize: 13,
                                fontWeight: FontWeight.w700,
                                color: BitcoinBabiesTokens.inkMuted,
                                fontFeatures:
                                    BitcoinBabiesTokens.tabularFigures,
                              ),
                            ),
                          ),
                  ),
                );
              }).toList(),
            ),
            const Padding(
              padding: EdgeInsets.symmetric(vertical: 10),
              child: Divider(
                height: 1,
                thickness: 1,
                color: Color(0xFFEBE1D5),
              ),
            ),
            Row(
              children: <Widget>[
                Container(
                  width: 8,
                  height: 8,
                  decoration: const BoxDecoration(
                    color: BitcoinBabiesTokens.accentBitcoin,
                    shape: BoxShape.circle,
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    snapshot.nextEventTitle,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w700,
                      color: BitcoinBabiesTokens.inkPrimary,
                      fontFeatures: BitcoinBabiesTokens.tabularFigures,
                    ),
                  ),
                ),
                const SizedBox(width: 4),
                const Icon(
                  Icons.chevron_right,
                  size: 18,
                  color: BitcoinBabiesTokens.inkMuted,
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildClassroomGuideCard() {
    return BorderlessCard(
      key: const Key('home_classroom_guide_card'),
      padding: const EdgeInsets.all(12),
      child: InkWell(
        onTap: onOpenClassroom,
        borderRadius: BorderRadius.circular(16),
        child: Row(
          children: <Widget>[
            ClipRRect(
              key: const Key('home_classroom_thumb'),
              borderRadius: BorderRadius.circular(16),
              child: SizedBox(
                width: 82,
                height: 82,
                child: ColoredBox(
                  color: BitcoinBabiesTokens.surfaceEditorialTint,
                  child: Image.asset(
                    'assets/illustrations/classroom_savings.jpg',
                    width: 82,
                    height: 82,
                    fit: BoxFit.cover,
                    alignment: Alignment.topCenter,
                    semanticLabel: 'Classroom Guide Weekly Sats Savings',
                  ),
                ),
              ),
            ),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  const Text(
                    'CLASSROOM GUIDE',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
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
                      fontSize: 15.5,
                      fontWeight: FontWeight.w800,
                      color: BitcoinBabiesTokens.inkPrimary,
                      height: 1.2,
                    ),
                  ),
                  const SizedBox(height: 4),
                  const Text(
                    'Offline Nostr Lesson · 4 min',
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
            const SizedBox(width: 8),
            Container(
              key: const Key('home_classroom_arrow_btn'),
              width: 36,
              height: 36,
              decoration: const BoxDecoration(
                color: BitcoinBabiesTokens.surfaceEspresso,
                shape: BoxShape.circle,
              ),
              alignment: Alignment.center,
              child: const Icon(
                Icons.arrow_forward,
                size: 18,
                color: Color(0xFFFFFFFF),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Crisp dark-ink Bitcoin rate sparkline terminating in a `#F7931A` Bitcoin-orange dot.
class _RateSparklinePainter extends CustomPainter {
  static const List<double> _normalizedPoints = <double>[
    0.72,
    0.64,
    0.70,
    0.52,
    0.58,
    0.42,
    0.48,
    0.34,
    0.38,
    0.22,
  ];

  @override
  void paint(Canvas canvas, Size size) {
    if (size.width <= 8 || size.height <= 8) return;

    const double padX = 4.0;
    const double padY = 5.0;
    final double usableW = size.width - padX * 2 - 4.0;
    final double usableH = size.height - padY * 2;
    final double stepX = usableW / (_normalizedPoints.length - 1);

    final List<Offset> pts = <Offset>[
      for (int i = 0; i < _normalizedPoints.length; i++)
        Offset(padX + i * stepX, padY + _normalizedPoints[i] * usableH),
    ];

    final Path linePath = Path()..moveTo(pts.first.dx, pts.first.dy);
    for (int i = 0; i < pts.length - 1; i++) {
      final Offset p0 = pts[i];
      final Offset p1 = pts[i + 1];
      final double midX = (p0.dx + p1.dx) * 0.5;
      linePath.cubicTo(midX, p0.dy, midX, p1.dy, p1.dx, p1.dy);
    }

    final Path fillPath = Path.from(linePath)
      ..lineTo(pts.last.dx, size.height)
      ..lineTo(pts.first.dx, size.height)
      ..close();

    final Paint fillPaint = Paint()
      ..shader = const LinearGradient(
        begin: Alignment.topCenter,
        end: Alignment.bottomCenter,
        colors: <Color>[Color(0x22F7931A), Color(0x00F7931A)],
      ).createShader(Rect.fromLTWH(0, 0, size.width, size.height));
    canvas.drawPath(fillPath, fillPaint);

    final Paint strokePaint = Paint()
      ..color = BitcoinBabiesTokens.inkPrimary
      ..style = PaintingStyle.stroke
      ..strokeWidth = 2.1
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round;
    canvas.drawPath(linePath, strokePaint);

    // Subtle white halo + crisp #F7931A Bitcoin-orange end dot
    final Offset endPt = pts.last;
    canvas.drawCircle(
      endPt,
      6.0,
      Paint()..color = const Color(0xFFFFFFFF),
    );
    canvas.drawCircle(
      endPt,
      4.2,
      Paint()..color = BitcoinBabiesTokens.accentBitcoin,
    );
  }

  @override
  bool shouldRepaint(covariant _RateSparklinePainter oldDelegate) => false;
}
