/// Modular Dynamic Home Tab Body (`ARCH-M2S3-001` §3, `DESIGN.md` v2).
///
/// Renders ordered modular [HomeTileModel] cards projected from `AppRuntimeFacade.loadHomeTiles()`:
/// 1. Backup Required (Sun-Gold card, ONLY when `LockedUnbacked`)
/// 2. Unread DMs (`Key('home_unread_dms_tile')`, ONLY when `unreadCount > 0`;
///    STRICTLY ZERO DM body/snippet plaintext — `INV-M23-04` since Home has `FLAG_SECURE = false`)
/// 3. Bento Row: `My Shop · POS` (merchants only, real `shopName`) + Live Spark Rate card
///    (ZERO fake `+2.4%`, ZERO synthetic sparkline when `rateHistory.length < 2`,
///    clean price-only view, calm `Sats only` user pref, amber `> 60m`, hard `> 24h` suppression)
/// 4. Live 7-Day Agenda Strip anchored strictly to Rust `ClockPort` today (ZERO hardcoded `10..16`),
///    with orange dot indicators on days with real `NIP-52` events and interactive day selection
/// 5. Next Classroom Lesson card ONLY when real uncompleted lessons exist (completely hidden when 0)
///
/// Strictly Tier 3 (`DAG-03`): ZERO imports of `lib/core/security/`, `dart:ffi`, or `dart:io`.
/// Strictly Stift icons only (`test/stift_icon_set_test.dart`).

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/blossom_image.dart';
import '../widgets/empty_state_sticker.dart';
import '../widgets/spark_network_badge.dart';
import '../widgets/stift_icon.dart';

class HomeTabBody extends StatefulWidget {
  const HomeTabBody({
    super.key,
    required this.snapshot,
    required this.language,
    required this.connectivity,
    required this.onOpenPos,
    required this.onOpenClassroom,
    required this.onOpenTownsquare,
    this.onOpenTownsquareEvents,
    this.homeTiles,
    this.facade,
    this.activeBlossomOriginUrl,
    this.onOpenBackupKit,
    this.onOpenDms,
    this.onOpenClassroomLesson,
    this.onRefreshFiatRate,
    this.availableUpdate,
    this.onDownloadUpdate,
    this.onDismissUpdate,
  });

  final HomeSnapshot snapshot;
  final AppLanguage language;
  final ConnectivityState connectivity;
  final VoidCallback onOpenPos;
  final VoidCallback onOpenClassroom;
  final VoidCallback onOpenTownsquare;
  final VoidCallback? onOpenTownsquareEvents;
  final HomeTilesSnapshot? homeTiles;
  final AppRuntimeFacade? facade;
  final String? activeBlossomOriginUrl;
  final VoidCallback? onOpenBackupKit;
  final VoidCallback? onOpenDms;
  final ValueChanged<String>? onOpenClassroomLesson;
  final VoidCallback? onRefreshFiatRate;
  final AppUpdateCheckResult? availableUpdate;
  final VoidCallback? onDownloadUpdate;
  final VoidCallback? onDismissUpdate;

  @override
  State<HomeTabBody> createState() => _HomeTabBodyState();
}

class _HomeTabBodyState extends State<HomeTabBody> {
  int _selectedAgendaDayOffset = 0;
  String? _selectedRateTimeframe;
  BitcoinRateHistoryResult? _loadedRateHistory;
  bool _loadingRateHistory = false;

  Future<void> _selectRateTimeframe(String timeframe, String currency) async {
    final AppRuntimeFacade? facade = widget.facade;
    if (facade == null || _loadingRateHistory) return;
    setState(() {
      _selectedRateTimeframe = timeframe;
      _loadingRateHistory = true;
    });
    try {
      final BitcoinRateHistoryResult res = await facade.loadBitcoinRateHistory(
        currency: currency,
        timeframe: timeframe,
      );
      if (!mounted) return;
      setState(() {
        _loadedRateHistory = res;
        _loadingRateHistory = false;
      });
    } on Object {
      if (!mounted) return;
      setState(() {
        _loadingRateHistory = false;
      });
    }
  }

  List<HomeTileModel> _resolveTiles() {
    if (widget.homeTiles != null) {
      return widget.homeTiles!.tiles;
    }
    final HomeSnapshot snap = widget.snapshot;
    final List<HomeTileModel> fallback = <HomeTileModel>[];
    if (!snap.isWalletUnlocked) {
      fallback.add(const BackupRequiredHomeTile());
    }
    fallback.add(
      BentoRowHomeTile(
        showShopPos: snap.isMerchantOrStaff,
        shopName: snap.shopName,
        shopPubkey: snap.shopPubkey,
        fiatCurrency: snap.fiatCurrency,
        satsPerFiatMajorX100: snap.satsPerFiatMajorX100,
        rateFetchedAtUnix: snap.rateFetchedAtUnix,
        fiatDisplaySuppressedByUser: snap.fiatDisplaySuppressedByUser,
        rateHistory: snap.rateHistory,
        rateDeltaBps: snap.rateDeltaBps,
      ),
    );
    final int todayUtc = snap.nowUnix >= 0 ? (snap.nowUnix ~/ 86400) : 0;
    final List<AgendaDayItem> days = List<AgendaDayItem>.generate(
      7,
      (int offset) => AgendaDayItem.fromUtcDayIndex(
        todayUtc + offset,
        isToday: offset == 0,
      ),
      growable: false,
    );
    fallback.add(AgendaSevenDayHomeTile(days: days));
    if (snap.totalLessons > 0 && snap.completedLessons < snap.totalLessons) {
      fallback.add(
        NextClassroomLessonHomeTile(
          lessonId: 'next_lesson',
          title: snap.latestNewsTitle,
          metaLabel:
              '${snap.completedLessons} of ${snap.totalLessons} lessons completed',
          completedLessons: snap.completedLessons,
          totalLessons: snap.totalLessons,
        ),
      );
    }
    return fallback;
  }

  @override
  Widget build(BuildContext context) {
    final List<HomeTileModel> tiles = _resolveTiles();

    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final bool isNarrow = constraints.maxWidth < 360;

        return ListView(
          padding: const EdgeInsetsDirectional.fromSTEB(16, 16, 16, 116),
          children: <Widget>[
            // A-P0-7: Compact network badge on Home strictly when running on Regtest
            if (widget.snapshot.walletBackendMode.trim().toLowerCase() ==
                'live_spark_regtest')
              Padding(
                padding: const EdgeInsets.only(bottom: 10),
                child: Align(
                  alignment: AlignmentDirectional.centerStart,
                  child: SparkNetworkBadge(
                    key: const Key('home_regtest_network_badge'),
                    walletBackendMode: widget.snapshot.walletBackendMode,
                    language: widget.language,
                    compact: true,
                  ),
                ),
              ),
            // R-06 (`DC-SJ-06`): Calm passive update banner on `#EEFBF9` with `#0A6E63` ink
            if (widget.availableUpdate != null &&
                widget.availableUpdate!.updateAvailable)
              Padding(
                padding: const EdgeInsets.only(bottom: 12),
                child: _buildUpdateBanner(widget.availableUpdate!),
              ),
            if (widget.connectivity != ConnectivityState.online)
              Padding(
                padding: const EdgeInsets.only(bottom: 12),
                child: BorderlessCard(
                  key: const Key('connectivity_banner'),
                  color: KijijiTokens.statusCautionTint,
                  padding: const EdgeInsets.symmetric(
                    horizontal: 14,
                    vertical: 12,
                  ),
                  child: Row(
                    children: <Widget>[
                      const KijijiStiftIcon(
                        StiftIconId.wifiOff,
                        size: 18,
                        color: KijijiTokens.statusCaution,
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Text(
                          widget.connectivity == ConnectivityState.offline
                              ? 'Offline · Showing cached community data'
                              : 'Degraded connection · Sync paused',
                          style: const TextStyle(
                            fontSize: 13,
                            fontWeight: FontWeight.w700,
                            color: KijijiTokens.statusCaution,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            for (int i = 0; i < tiles.length; i++) ...<Widget>[
              _buildTileWidget(tiles[i], isNarrow: isNarrow),
              if (i < tiles.length - 1) const SizedBox(height: 12),
            ],
          ],
        );
      },
    );
  }

  Widget _buildTileWidget(HomeTileModel tile, {required bool isNarrow}) {
    switch (tile) {
      case BackupRequiredHomeTile():
        return _buildBackupRequiredTile(tile);
      case UnreadDmsHomeTile():
        return _buildUnreadDmsTile(tile);
      case BentoRowHomeTile():
        return _buildBentoRowTile(tile, isNarrow: isNarrow);
      case AgendaSevenDayHomeTile():
        return _buildSevenDayAgendaCard(tile);
      case NextClassroomLessonHomeTile():
        return _buildClassroomGuideCard(tile);
    }
  }

  Widget _buildUpdateBanner(AppUpdateCheckResult update) {
    final String title = AppStrings.t(widget.language, 'update_available_title')
        .replaceAll('{version}', update.latestVersion);
    final String host = update.downloadHost.isNotEmpty
        ? update.downloadHost
        : (widget.facade?.platformLnurlDomain ?? '');
    return Semantics(
      liveRegion: true,
      child: BorderlessCard(
        key: const Key('home_app_update_banner'),
        color: KijijiTokens.statusPositiveTint,
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                const Padding(
                  padding: EdgeInsets.only(top: 1),
                  child: KijijiStiftIcon(
                    StiftIconId.download,
                    size: 20,
                    color: KijijiTokens.statusPositiveInk,
                  ),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        title,
                        style: const TextStyle(
                          fontSize: 14,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.statusPositiveInk,
                        ),
                      ),
                      if (update.releaseNotesShort.isNotEmpty) ...<Widget>[
                        const SizedBox(height: 3),
                        Text(
                          update.releaseNotesShort,
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 12.5,
                            color: KijijiTokens.inkPrimary,
                            height: 1.35,
                          ),
                        ),
                      ],
                      if (host.isNotEmpty) ...<Widget>[
                        const SizedBox(height: 2),
                        Directionality(
                          textDirection: TextDirection.ltr,
                          child: Text(
                            host,
                            key: const Key('home_app_update_host'),
                            style: const TextStyle(
                              fontSize: 11.5,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.statusPositiveInk,
                            ),
                          ),
                        ),
                      ],
                    ],
                  ),
                ),
              ],
            ),
            const SizedBox(height: 10),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: <Widget>[
                FilledButton.icon(
                  key: const Key('home_update_download_btn'),
                  style: FilledButton.styleFrom(
                    minimumSize: const Size(44, 44),
                    backgroundColor: KijijiTokens.statusPositiveInk,
                    foregroundColor: Colors.white,
                  ),
                  onPressed: widget.onDownloadUpdate,
                  icon: const KijijiStiftIcon(
                    StiftIconId.download,
                    size: 16,
                    color: Colors.white,
                  ),
                  label: Text(AppStrings.t(widget.language, 'update_download')),
                ),
                OutlinedButton(
                  key: const Key('home_update_dismiss_btn'),
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(44, 44),
                    foregroundColor: KijijiTokens.statusPositiveInk,
                    side: const BorderSide(
                      color: KijijiTokens.statusPositiveInk,
                    ),
                  ),
                  onPressed: widget.onDismissUpdate,
                  child: Text(AppStrings.t(widget.language, 'update_dismiss')),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildBackupRequiredTile(BackupRequiredHomeTile tile) {
    return BorderlessCard(
      key: const Key('home_backup_required_tile'),
      color: KijijiTokens.surfaceSunGold,
      padding: const EdgeInsets.all(14),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: <Widget>[
          Container(
            width: 40,
            height: 40,
            decoration: BoxDecoration(
              color: KijijiTokens.surfaceEspresso,
              borderRadius: BorderRadius.circular(12),
            ),
            alignment: Alignment.center,
            child: const KijijiStiftIcon(
              StiftIconId.padlock,
              size: 20,
              color: KijijiTokens.surfaceSunGold,
            ),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  tile.title,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 14,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  tile.subtitle,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(width: 8),
          FilledButton(
            key: const Key('home_backup_required_cta_btn'),
            onPressed: widget.onOpenBackupKit,
            style: FilledButton.styleFrom(
              minimumSize: const Size(44, 44),
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            ),
            child: const Text(
              'Back Up',
              maxLines: 1,
              softWrap: false,
            ),
          ),
        ],
      ),
    );
  }

  /// Strict zero-plaintext Unread DMs tile (`INV-M23-04`):
  /// Renders ONLY count + up to 5 sender avatars/names — ZERO message body or snippet!
  Widget _buildUnreadDmsTile(UnreadDmsHomeTile tile) {
    final List<UnreadDmSenderSummary> visibleSenders =
        tile.senders.take(5).toList(growable: false);
    final String senderNames = visibleSenders
        .map((UnreadDmSenderSummary s) => s.displayName)
        .join(', ');

    return BorderlessCard(
      key: const Key('home_unread_dms_tile'),
      padding: EdgeInsets.zero,
      child: InkWell(
        onTap: widget.onOpenDms ?? widget.onOpenTownsquare,
        borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
          child: Row(
            children: <Widget>[
              Container(
                width: 40,
                height: 40,
                decoration: BoxDecoration(
                  color: KijijiTokens.surfacePaper,
                  borderRadius: BorderRadius.circular(12),
                ),
                alignment: Alignment.center,
                child: const KijijiStiftIcon(
                  StiftIconId.chatBubble,
                  size: 19,
                  color: KijijiTokens.accentBitcoinInk,
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Row(
                      children: <Widget>[
                        const Flexible(
                          child: Text(
                            'Private Messages',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 13.5,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                        ),
                        const SizedBox(width: 6),
                        Container(
                          key: const Key('home_unread_dms_count_badge'),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 7,
                            vertical: 2,
                          ),
                          decoration: BoxDecoration(
                            color: KijijiTokens.accentBitcoin,
                            borderRadius: BorderRadius.circular(999),
                          ),
                          child: Text(
                            '${tile.unreadCount} unread',
                            maxLines: 1,
                            softWrap: false,
                            style: const TextStyle(
                              fontSize: 10.5,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.surfaceEspresso,
                              fontFeatures: KijijiTokens.tabularFigures,
                            ),
                          ),
                        ),
                      ],
                    ),
                    if (senderNames.isNotEmpty) ...<Widget>[
                      const SizedBox(height: 3),
                      Text(
                        'From $senderNames',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w600,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                    ],
                  ],
                ),
              ),
              const SizedBox(width: 8),
              // Compact avatar stack (up to 5 senders, zero DM content!)
              Row(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  for (int i = 0; i < visibleSenders.length && i < 3; i++)
                    Padding(
                      padding: const EdgeInsetsDirectional.only(end: 3),
                      child: _buildSenderAvatar(visibleSenders[i]),
                    ),
                  const KijijiStiftIcon(
                    StiftIconId.chevronRight,
                    size: 18,
                    color: KijijiTokens.inkMuted,
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildSenderAvatar(UnreadDmSenderSummary sender) {
    // Defense-in-depth (`SEC-M23-05`): re-verify pinned Blossom origin before
    // rendering any network avatar on Home (`FLAG_SECURE = false`).
    final String? avatarUrl = AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
      sender.avatarUrl,
      allowedBlossomOriginUrl: widget.activeBlossomOriginUrl,
    );
    final Widget fallbackInitials = Text(
      sender.initials,
      style: const TextStyle(
        fontSize: 9.5,
        fontWeight: FontWeight.w800,
        color: KijijiTokens.surfaceEspresso,
      ),
    );
    return CircleAvatar(
      radius: 13,
      backgroundColor: KijijiTokens.surfaceSunGold,
      child: avatarUrl != null && avatarUrl.isNotEmpty
          ? ClipOval(
              child: KijijiBlossomImage(
                facade: widget.facade,
                imageUrl: avatarUrl,
                allowedBlossomOriginUrl: widget.activeBlossomOriginUrl,
                width: 26,
                height: 26,
                fit: BoxFit.cover,
                fallbackBuilder: (_) => fallbackInitials,
              ),
            )
          : fallbackInitials,
    );
  }

  Widget _buildBentoRowTile(
    BentoRowHomeTile tile, {
    required bool isNarrow,
  }) {
    if (tile.showShopPos) {
      return IntrinsicHeight(
        key: const Key('home_bento_row'),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            Expanded(
              child: _buildMyShopBentoCard(
                shopName: (tile.shopName != null && tile.shopName!.isNotEmpty)
                    ? tile.shopName!
                    : widget.snapshot.shopName,
                isNarrow: isNarrow,
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: _buildRateBentoCard(
                tile: tile,
                isNarrow: isNarrow,
                isHalfWidth: true,
              ),
            ),
          ],
        ),
      );
    }
    return _buildRateBentoCard(
      tile: tile,
      isNarrow: isNarrow,
      isHalfWidth: false,
    );
  }

  Widget _buildMyShopBentoCard({
    required String shopName,
    required bool isNarrow,
  }) {
    final double stallSize = isNarrow ? 50.0 : 64.0;
    return BorderlessCard(
      key: const Key('home_my_shop_tile'),
      color: KijijiTokens.surfaceSunGold,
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
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                      const SizedBox(height: 3),
                      Text(
                        shopName,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: isNarrow ? 15.5 : 17,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                          height: 1.15,
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 20),
                  Material(
                    color: KijijiTokens.surfaceEspresso,
                    borderRadius: BorderRadius.circular(999),
                    child: InkWell(
                      key: const Key('home_open_till_btn'),
                      onTap: widget.onOpenPos,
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

  static String _formatDeltaBps(int deltaBps) {
    final int absBps = deltaBps.abs();
    final int whole = absBps ~/ 100;
    final int tenths = (absBps % 100) ~/ 10;
    final String sign = deltaBps > 0 ? '+' : (deltaBps < 0 ? '-' : '');
    return '$sign$whole.$tenths%';
  }

  Widget _buildRateBentoCard({
    required BentoRowHomeTile tile,
    required bool isNarrow,
    required bool isHalfWidth,
  }) {
    final bool userSatsOnly = tile.fiatDisplaySuppressedByUser;
    final RateFreshnessBand freshness = widget.snapshot.rateFreshness;
    final bool isStaleAmber =
        !userSatsOnly && freshness == RateFreshnessBand.staleAmberWarn;
    final bool isSuppressed24h =
        !userSatsOnly && freshness == RateFreshnessBand.suppressedSatsOnly24h;
    final int? fiatFor1000 = (userSatsOnly ||
            isSuppressed24h ||
            tile.satsPerFiatMajorX100 <= 0)
        ? null
        : (1000 * 100) ~/ tile.satsPerFiatMajorX100;
    final BitcoinRateHistoryResult? activeHist =
        (!userSatsOnly && !isSuppressed24h && _selectedRateTimeframe != null)
            ? _loadedRateHistory
            : null;
    final List<RateHistoryPoint> displayPoints =
        (activeHist != null && activeHist.points.length >= 2)
            ? activeHist.points
            : tile.rateHistory;
    final bool hasRealSparkline =
        !userSatsOnly && !isSuppressed24h && displayPoints.length >= 2;
    final int? deltaBps = hasRealSparkline
        ? (activeHist?.deltaBps ?? tile.rateDeltaBps)
        : null;
    final bool showCachedNote =
        activeHist != null && activeHist.isOfflineFallback;
    final String trendDirectionLabel = deltaBps == null
        ? 'Rate trend unavailable'
        : (deltaBps > 0
            ? 'Up ${_formatDeltaBps(deltaBps)}'
            : (deltaBps < 0
                ? 'Down ${_formatDeltaBps(deltaBps)}'
                : 'Flat 0.0%'));

    final Widget rateColumn = Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: isHalfWidth ? MainAxisSize.max : MainAxisSize.min,
      mainAxisAlignment: isHalfWidth
          ? MainAxisAlignment.spaceBetween
          : MainAxisAlignment.start,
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
                  color: KijijiTokens.inkPrimary,
                ),
              ),
            ),
            if (deltaBps != null)
              Semantics(
                label: 'Bitcoin rate $trendDirectionLabel',
                child: Container(
                  key: const Key('home_rate_delta_pill'),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 7,
                    vertical: 3,
                  ),
                  decoration: BoxDecoration(
                    color: deltaBps >= 0
                        ? KijijiTokens.statusPositiveTint
                        : KijijiTokens.statusDangerTint,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: Directionality(
                    textDirection: TextDirection.ltr,
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        KijijiStiftIcon(
                          deltaBps >= 0
                              ? StiftIconId.trendingUp
                              : StiftIconId.arrowDown,
                          size: 11,
                          color: deltaBps >= 0
                              ? KijijiTokens.statusPositiveInk
                              : KijijiTokens.statusDanger,
                        ),
                        const SizedBox(width: 3),
                        Text(
                          _formatDeltaBps(deltaBps),
                          maxLines: 1,
                          softWrap: false,
                          style: TextStyle(
                            fontSize: 10.5,
                            fontWeight: FontWeight.w800,
                            color: deltaBps >= 0
                                ? KijijiTokens.statusPositiveInk
                                : KijijiTokens.statusDanger,
                            fontFeatures: KijijiTokens.tabularFigures,
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
          ],
        ),
        SizedBox(height: isHalfWidth ? 8 : 6),
        if (userSatsOnly)
          Container(
            key: const Key('home_rate_sats_only_user_pref'),
            width: double.infinity,
            padding: EdgeInsets.symmetric(
              horizontal: 10,
              vertical: isHalfWidth ? 10 : 8,
            ),
            decoration: BoxDecoration(
              color: KijijiTokens.surfacePaper,
              borderRadius: BorderRadius.circular(12),
            ),
            child: const Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  'Sats only',
                  style: TextStyle(
                    fontSize: 14,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                SizedBox(height: 2),
                Text(
                  'Fiat prices hidden in Settings.',
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w600,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
              ],
            ),
          )
        else if (isSuppressed24h)
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(8),
            decoration: BoxDecoration(
              color: KijijiTokens.statusCautionTint,
              borderRadius: BorderRadius.circular(12),
            ),
            child: Text(
              AppStrings.tabLabel(widget.language, 'sats_only_24h'),
              key: const Key('price_sats_only_24h_banner'),
              maxLines: 4,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(
                fontSize: 11.5,
                fontWeight: FontWeight.w700,
                color: KijijiTokens.statusCaution,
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
                color: KijijiTokens.statusCautionTint,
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
                  color: KijijiTokens.statusCaution,
                ),
              ),
            ),
          if (hasRealSparkline)
            Semantics(
              label:
                  'Bitcoin price chart (${_selectedRateTimeframe?.toUpperCase() ?? '24H'}), $trendDirectionLabel',
              child: SizedBox(
                width: double.infinity,
                height: isStaleAmber ? 28 : (isHalfWidth ? 42 : 36),
                child: CustomPaint(
                  key: const Key('home_rate_sparkline'),
                  painter: _RateSparklinePainter(points: displayPoints),
                ),
              ),
            )
          else
            Padding(
              key: const Key('home_rate_price_only_view'),
              padding: EdgeInsets.symmetric(vertical: isHalfWidth ? 6 : 2),
              child: const Row(
                children: <Widget>[
                  KijijiStiftIcon(
                    StiftIconId.bitcoin,
                    size: 16,
                    color: KijijiTokens.accentBitcoinInk,
                  ),
                  SizedBox(width: 6),
                  Expanded(
                    child: Text(
                      'Live Bitcoin Rate',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 11.5,
                        fontWeight: FontWeight.w600,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          if (showCachedNote)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Text(
                AppStrings.t(widget.language, 'cached_rate_note'),
                key: const Key('home_rate_cached_note'),
                style: const TextStyle(
                  fontSize: 10.5,
                  fontWeight: FontWeight.w700,
                  color: KijijiTokens.inkSecondary,
                ),
              ),
            ),
          SizedBox(height: isHalfWidth ? 8 : 4),
          // R-11 (`DC-SJ-06`, Design Blocker #2): On-demand `1W` / `1M` / `1Y` historical chips
          // with explicit `Semantics(button: true, selected: ...)` and `>= 44×44dp` touch targets!
          if (!isHalfWidth && !hasRealSparkline && widget.facade != null)
            Row(
              crossAxisAlignment: CrossAxisAlignment.center,
              children: <Widget>[
                Expanded(
                  child: Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      fiatFor1000 != null
                          ? '1k sats ≈ ${formatGroupedInt(fiatFor1000)} ${tile.fiatCurrency}'
                          : 'Rate unavailable',
                      key: const Key('price_fiat_ltr'),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                        fontFeatures: KijijiTokens.tabularFigures,
                      ),
                    ),
                  ),
                ),
                const SizedBox(width: 6),
                Directionality(
                  textDirection: TextDirection.ltr,
                  child: Wrap(
                    key: const Key('home_rate_timeframe_row'),
                    spacing: 4,
                    runSpacing: 4,
                    children: <String>['1w', '1m', '1y'].map((String tf) {
                      final bool selected = _selectedRateTimeframe == tf;
                      return Semantics(
                        button: true,
                        selected: selected,
                        label: AppStrings.t(
                          widget.language,
                          'rate_timeframe_$tf',
                        ),
                        child: Material(
                          color: selected
                              ? KijijiTokens.surfaceEspresso
                              : KijijiTokens.surfacePaper,
                          borderRadius: BorderRadius.circular(10),
                          clipBehavior: Clip.antiAlias,
                          child: InkWell(
                            key: Key('home_rate_tf_$tf'),
                            onTap: _loadingRateHistory
                                ? null
                                : () => _selectRateTimeframe(
                                      tf,
                                      tile.fiatCurrency,
                                    ),
                            child: ConstrainedBox(
                              constraints: const BoxConstraints(
                                minHeight: 44,
                                minWidth: 44,
                              ),
                              child: Center(
                                widthFactor: 1.0,
                                heightFactor: 1.0,
                                child: Padding(
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 6,
                                  ),
                                  child: Text(
                                    tf.toUpperCase(),
                                    maxLines: 1,
                                    softWrap: false,
                                    style: TextStyle(
                                      fontSize: 11,
                                      fontWeight: FontWeight.w800,
                                      fontFeatures: KijijiTokens.tabularFigures,
                                      color: selected
                                          ? Colors.white
                                          : KijijiTokens.inkPrimary,
                                    ),
                                  ),
                                ),
                              ),
                            ),
                          ),
                        ),
                      );
                    }).toList(growable: false),
                  ),
                ),
              ],
            )
          else ...<Widget>[
            Directionality(
              textDirection: TextDirection.ltr,
              child: Text(
                fiatFor1000 != null
                    ? '1k sats ≈ ${formatGroupedInt(fiatFor1000)} ${tile.fiatCurrency}'
                    : 'Rate unavailable',
                key: const Key('price_fiat_ltr'),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  fontSize: isNarrow && isHalfWidth ? 12 : 13.5,
                  fontWeight: FontWeight.w800,
                  color: KijijiTokens.inkPrimary,
                  fontFeatures: KijijiTokens.tabularFigures,
                ),
              ),
            ),
            if (widget.facade != null) ...<Widget>[
              const SizedBox(height: 6),
              Directionality(
                textDirection: TextDirection.ltr,
                child: Wrap(
                  key: const Key('home_rate_timeframe_row'),
                  spacing: 4,
                  runSpacing: 4,
                  children: <String>['1w', '1m', '1y'].map((String tf) {
                    final bool selected = _selectedRateTimeframe == tf;
                    return Semantics(
                      button: true,
                      selected: selected,
                      label: AppStrings.t(
                        widget.language,
                        'rate_timeframe_$tf',
                      ),
                      child: Material(
                        color: selected
                            ? KijijiTokens.surfaceEspresso
                            : KijijiTokens.surfacePaper,
                        borderRadius: BorderRadius.circular(10),
                        clipBehavior: Clip.antiAlias,
                        child: InkWell(
                          key: Key('home_rate_tf_$tf'),
                          onTap: _loadingRateHistory
                              ? null
                              : () => _selectRateTimeframe(
                                    tf,
                                    tile.fiatCurrency,
                                  ),
                          child: ConstrainedBox(
                            constraints: const BoxConstraints(
                              minHeight: 44,
                              minWidth: 44,
                            ),
                            child: Center(
                              widthFactor: 1.0,
                              heightFactor: 1.0,
                              child: Padding(
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 6,
                                ),
                                child: Text(
                                  tf.toUpperCase(),
                                  maxLines: 1,
                                  softWrap: false,
                                  style: TextStyle(
                                    fontSize: 11,
                                    fontWeight: FontWeight.w800,
                                    fontFeatures: KijijiTokens.tabularFigures,
                                    color: selected
                                        ? Colors.white
                                        : KijijiTokens.inkPrimary,
                                  ),
                                ),
                              ),
                            ),
                          ),
                        ),
                      ),
                    );
                  }).toList(growable: false),
                ),
              ),
            ],
          ],
        ],
      ],
    );

    final EdgeInsets cardPadding = isHalfWidth
        ? EdgeInsets.all(isNarrow ? 11 : 13)
        : const EdgeInsets.symmetric(horizontal: 14, vertical: 12);
    final Widget paddedContent = Padding(
      padding: cardPadding,
      child: isHalfWidth
          ? ConstrainedBox(
              constraints: const BoxConstraints(minHeight: 148),
              child: rateColumn,
            )
          : rateColumn,
    );

    return BorderlessCard(
      key: const Key('home_rate_bento_card'),
      padding: EdgeInsets.zero,
      child: widget.onRefreshFiatRate != null
          ? InkWell(
              onTap: widget.onRefreshFiatRate,
              borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
              child: paddedContent,
            )
          : paddedContent,
    );
  }

  Widget _buildSevenDayAgendaCard(AgendaSevenDayHomeTile tile) {
    final List<AgendaDayItem> days = tile.days;
    if (days.isEmpty) {
      return const SizedBox.shrink();
    }
    final int safeSelectedIdx =
        _selectedAgendaDayOffset.clamp(0, days.length - 1);
    final AgendaDayItem selectedDay = days[safeSelectedIdx];
    final bool anyWeekEvents = days.any((AgendaDayItem d) => d.hasEvents);
    final List<({AgendaDayItem day, AgendaEventSummary event})> goingEntries =
        <({AgendaDayItem day, AgendaEventSummary event})>[];
    for (final AgendaDayItem d in days) {
      for (final AgendaEventSummary ev in d.events) {
        if (ev.isGoing) {
          goingEntries.add((day: d, event: ev));
        }
      }
    }

    return BorderlessCard(
      key: const Key('home_agenda_strip_card'),
      padding: const EdgeInsetsDirectional.fromSTEB(12, 12, 12, 12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          if (goingEntries.isNotEmpty) ...<Widget>[
            InkWell(
              key: const Key('home_agenda_going_strip'),
              onTap: widget.onOpenTownsquareEvents ?? widget.onOpenTownsquare,
              borderRadius: BorderRadius.circular(12),
              child: Container(
                width: double.infinity,
                padding: const EdgeInsets.symmetric(
                  horizontal: 10,
                  vertical: 7,
                ),
                decoration: BoxDecoration(
                  color: KijijiTokens.statusPositiveTint,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Row(
                  children: <Widget>[
                    const KijijiStiftIcon(
                      StiftIconId.check,
                      size: 13,
                      color: KijijiTokens.statusPositiveInk,
                    ),
                    const SizedBox(width: 6),
                    Expanded(
                      child: Text(
                        'Going · ${goingEntries.first.day.weekdayShort} ${goingEntries.first.day.dayNumber} · ${goingEntries.first.event.title}',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.statusPositiveInk,
                        ),
                      ),
                    ),
                    if (goingEntries.length > 1) ...<Widget>[
                      const SizedBox(width: 6),
                      Text(
                        '+${goingEntries.length - 1}',
                        style: const TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.statusPositiveInk,
                          fontFeatures: KijijiTokens.tabularFigures,
                        ),
                      ),
                    ],
                  ],
                ),
              ),
            ),
            const SizedBox(height: 10),
          ],
          Row(
            children: <Widget>[
              for (int i = 0; i < days.length; i++)
                Expanded(
                  child: Center(
                    child: InkWell(
                      key: Key('home_agenda_day_$i'),
                      onTap: () =>
                          setState(() => _selectedAgendaDayOffset = i),
                      borderRadius: BorderRadius.circular(12),
                      child: i == safeSelectedIdx
                          ? Container(
                              key: const Key('home_agenda_selected_day'),
                              padding: const EdgeInsets.symmetric(
                                horizontal: 8,
                                vertical: 5,
                              ),
                              decoration: BoxDecoration(
                                color: KijijiTokens.surfaceEspresso,
                                borderRadius: BorderRadius.circular(12),
                              ),
                              child: Column(
                                mainAxisSize: MainAxisSize.min,
                                children: <Widget>[
                                  Text(
                                    '${days[i].dayNumber}',
                                    style: const TextStyle(
                                      fontSize: 13.5,
                                      fontWeight: FontWeight.w800,
                                      color: Color(0xFFFFFFFF),
                                      height: 1.1,
                                      fontFeatures: KijijiTokens.tabularFigures,
                                    ),
                                  ),
                                  Text(
                                    days[i].weekdayShort,
                                    maxLines: 1,
                                    softWrap: false,
                                    style: const TextStyle(
                                      fontSize: 9.5,
                                      fontWeight: FontWeight.w800,
                                      color: KijijiTokens.accentBitcoin,
                                      height: 1.15,
                                    ),
                                  ),
                                  if (days[i].events.any(
                                    (AgendaEventSummary e) => e.isGoing,
                                  ))
                                    Container(
                                      key: Key('home_agenda_day_going_dot_$i'),
                                      margin: const EdgeInsets.only(top: 2),
                                      width: 5,
                                      height: 5,
                                      decoration: const BoxDecoration(
                                        color: KijijiTokens.statusPositive,
                                        shape: BoxShape.circle,
                                      ),
                                    )
                                  else if (days[i].hasEvents)
                                    Container(
                                      key: Key('home_agenda_day_dot_$i'),
                                      margin: const EdgeInsets.only(top: 2),
                                      width: 5,
                                      height: 5,
                                      decoration: const BoxDecoration(
                                        color: KijijiTokens.accentBitcoin,
                                        shape: BoxShape.circle,
                                      ),
                                    ),
                                ],
                              ),
                            )
                          : Padding(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 4,
                                vertical: 6,
                              ),
                              child: Column(
                                mainAxisSize: MainAxisSize.min,
                                children: <Widget>[
                                  Text(
                                    '${days[i].dayNumber}',
                                    style: const TextStyle(
                                      fontSize: 13,
                                      fontWeight: FontWeight.w700,
                                      color: KijijiTokens.inkMuted,
                                      fontFeatures: KijijiTokens.tabularFigures,
                                    ),
                                  ),
                                  if (days[i].events.any(
                                    (AgendaEventSummary e) => e.isGoing,
                                  ))
                                    Container(
                                      key: Key('home_agenda_day_going_dot_$i'),
                                      margin: const EdgeInsets.only(top: 3),
                                      width: 5,
                                      height: 5,
                                      decoration: const BoxDecoration(
                                        color: KijijiTokens.statusPositive,
                                        shape: BoxShape.circle,
                                      ),
                                    )
                                  else if (days[i].hasEvents)
                                    Container(
                                      key: Key('home_agenda_day_dot_$i'),
                                      margin: const EdgeInsets.only(top: 3),
                                      width: 5,
                                      height: 5,
                                      decoration: const BoxDecoration(
                                        color: KijijiTokens.accentBitcoin,
                                        shape: BoxShape.circle,
                                      ),
                                    ),
                                ],
                              ),
                            ),
                    ),
                  ),
                ),
            ],
          ),
          const Padding(
            padding: EdgeInsets.symmetric(vertical: 10),
            child: Divider(
              height: 1,
              thickness: 1,
              color: Color(0xFFEBE1D5),
            ),
          ),
          if (selectedDay.events.isNotEmpty)
            InkWell(
              onTap: widget.onOpenTownsquare,
              borderRadius: BorderRadius.circular(10),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: selectedDay.events.take(3).map((AgendaEventSummary ev) {
                  return Padding(
                    padding: const EdgeInsets.symmetric(vertical: 3),
                    child: Row(
                      children: <Widget>[
                        Container(
                          width: 8,
                          height: 8,
                          decoration: BoxDecoration(
                            color: ev.isGoing
                                ? KijijiTokens.statusPositive
                                : KijijiTokens.accentBitcoin,
                            shape: BoxShape.circle,
                          ),
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            ev.timeLabel.isNotEmpty &&
                                    !ev.title.contains(ev.timeLabel)
                                ? '${ev.timeLabel} · ${ev.title}'
                                : ev.title,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontSize: 13,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.inkPrimary,
                              fontFeatures: KijijiTokens.tabularFigures,
                            ),
                          ),
                        ),
                        if (ev.isGoing) ...<Widget>[
                          const SizedBox(width: 6),
                          Container(
                            key: Key('home_agenda_event_going_pill_${ev.id}'),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 7,
                              vertical: 2,
                            ),
                            decoration: BoxDecoration(
                              color: KijijiTokens.statusPositiveTint,
                              borderRadius: BorderRadius.circular(999),
                            ),
                            child: const Row(
                              mainAxisSize: MainAxisSize.min,
                              children: <Widget>[
                                KijijiStiftIcon(
                                  StiftIconId.check,
                                  size: 11,
                                  color: KijijiTokens.statusPositiveInk,
                                ),
                                SizedBox(width: 3),
                                Text(
                                  'Going',
                                  style: TextStyle(
                                    fontSize: 10.5,
                                    fontWeight: FontWeight.w800,
                                    color: KijijiTokens.statusPositiveInk,
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ],
                        const SizedBox(width: 4),
                        const KijijiStiftIcon(
                          StiftIconId.chevronRight,
                          size: 18,
                          color: KijijiTokens.inkMuted,
                        ),
                      ],
                    ),
                  );
                }).toList(),
              ),
            )
          else
            Row(
              key: const Key('home_agenda_empty_message'),
              children: <Widget>[
                const KijijiStiftIcon(
                  StiftIconId.calendar,
                  size: 16,
                  color: KijijiTokens.inkMuted,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    anyWeekEvents
                        ? 'No events scheduled for ${selectedDay.weekdayShort} ${selectedDay.dayNumber}'
                        : 'No upcoming events this week',
                    maxLines: 1,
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
        ],
      ),
    );
  }

  Widget _buildClassroomGuideCard(NextClassroomLessonHomeTile tile) {
    return BorderlessCard(
      key: const Key('home_classroom_guide_card'),
      padding: const EdgeInsets.all(12),
      child: InkWell(
        onTap: () {
          if (widget.onOpenClassroomLesson != null &&
              tile.lessonId.isNotEmpty) {
            widget.onOpenClassroomLesson!(tile.lessonId);
          } else {
            widget.onOpenClassroom();
          }
        },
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
                  color: KijijiTokens.surfaceEditorialTint,
                  child: Image.asset(
                    'assets/illustrations/classroom_savings.jpg',
                    width: 82,
                    height: 82,
                    fit: BoxFit.cover,
                    alignment: Alignment.topCenter,
                    semanticLabel: 'Classroom lesson illustration',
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
                      color: KijijiTokens.accentBitcoinInk,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    tile.title,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 15.5,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.inkPrimary,
                      height: 1.2,
                    ),
                  ),
                  if (tile.metaLabel.isNotEmpty) ...<Widget>[
                    const SizedBox(height: 4),
                    Text(
                      tile.metaLabel,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 12,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                  ],
                ],
              ),
            ),
            const SizedBox(width: 8),
            Container(
              key: const Key('home_classroom_arrow_btn'),
              width: 36,
              height: 36,
              decoration: const BoxDecoration(
                color: KijijiTokens.surfaceEspresso,
                shape: BoxShape.circle,
              ),
              alignment: Alignment.center,
              child: const KijijiStiftIcon(
                StiftIconId.arrowRight,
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

/// Real data-driven Bitcoin rate sparkline (NEVER renders synthetic points!).
/// Draws fiat-per-BTC trajectory derived strictly from `points` (`points.length >= 2`).
class _RateSparklinePainter extends CustomPainter {
  const _RateSparklinePainter({required this.points});

  final List<RateHistoryPoint> points;

  @override
  void paint(Canvas canvas, Size size) {
    if (points.length < 2 || size.width <= 8 || size.height <= 8) return;

    // Higher fiat-per-BTC corresponds to LOWER satsPerFiatMajorX100 -> invert to plot price up!
    final List<double> values = points
        .map((RateHistoryPoint p) =>
            p.satsPerFiatMajorX100 > 0 ? (100000000.0 / p.satsPerFiatMajorX100) : 0.0)
        .toList(growable: false);

    double minV = values.first;
    double maxV = values.first;
    for (final double v in values) {
      if (v < minV) minV = v;
      if (v > maxV) maxV = v;
    }
    final double range = (maxV - minV).abs();

    const double padX = 4.0;
    const double padY = 5.0;
    final double usableW = size.width - padX * 2 - 4.0;
    final double usableH = size.height - padY * 2;
    final double stepX = usableW / (values.length - 1);

    final List<Offset> pts = <Offset>[
      for (int i = 0; i < values.length; i++)
        Offset(
          padX + i * stepX,
          range < 1e-9
              ? padY + usableH * 0.5
              : padY + (1.0 - ((values[i] - minV) / range)) * usableH,
        ),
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
      ..color = KijijiTokens.inkPrimary
      ..style = PaintingStyle.stroke
      ..strokeWidth = 2.1
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round;
    canvas.drawPath(linePath, strokePaint);

    final Offset endPt = pts.last;
    canvas.drawCircle(
      endPt,
      6.0,
      Paint()..color = const Color(0xFFFFFFFF),
    );
    canvas.drawCircle(
      endPt,
      4.2,
      Paint()..color = KijijiTokens.accentBitcoin,
    );
  }

  @override
  bool shouldRepaint(covariant _RateSparklinePainter oldDelegate) =>
      oldDelegate.points != points;
}
