/// Master-Shell v2 Uniform Chrome (`docs/design/DESIGN.md` §1):
/// - Adaptive Deep Espresso Header (`#1E1512`) identical on all 7 tabs
/// - Uniform 7-Tab Floating Cappuccino Dock (`#E2D2BE`, zero black border, 320px-safe WCAG targets)
/// - Desktop Sidebar (`>= 900px`) preserving `desktop_sidebar` & `desktop_workshop_reserved_slot`

import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import 'stift_icon.dart';

/// Canonical Workshop tab icon (`docs/design/DESIGN.md` §1.B #5).
/// Isolated as a single constant so Workshop icon refinements require a 1-line edit.
const StiftIconId kWorkshopTabStiftIcon = StiftIconId.wrench;

final RegExp _weatherCodeDelimiterPattern = RegExp(r'[\s_-]+');

String _normalizeWeatherCode(String raw) =>
    raw.trim().toLowerCase().replaceAll(_weatherCodeDelimiterPattern, '_');

/// Maps Zero-GPS community-level weather codes (`SEC-P1-002`) to canonical
/// Kijiji hand-drawn stift icons across the 5 canonical conditions.
StiftIconId weatherStiftIconForCode(String cityWeatherCode) {
  switch (_normalizeWeatherCode(cityWeatherCode)) {
    case 'sunny':
    case 'clear':
      return StiftIconId.sun;
    case 'cloudy':
    case 'partly_cloudy':
    case 'overcast':
    case 'windy':
      return StiftIconId.cloud;
    case 'clear_night':
    case 'night':
    case 'moon':
      return StiftIconId.moon;
    case 'storm':
    case 'stormy':
    case 'thunderstorm':
      return StiftIconId.storm;
    case 'rainy':
    case 'rain':
    case 'showers':
    default:
      return StiftIconId.rain;
  }
}

/// Plain-language condition label for accessibility announcements.
String weatherConditionLabel(String cityWeatherCode) {
  switch (_normalizeWeatherCode(cityWeatherCode)) {
    case 'sunny':
    case 'clear':
      return 'Sunny';
    case 'cloudy':
    case 'partly_cloudy':
    case 'overcast':
    case 'windy':
      return 'Cloudy';
    case 'clear_night':
    case 'night':
    case 'moon':
      return 'Clear night';
    case 'storm':
    case 'stormy':
    case 'thunderstorm':
      return 'Stormy';
    case 'rainy':
    case 'rain':
    case 'showers':
    default:
      return 'Rainy';
  }
}

/// Builds the exact 5-condition weather hand-drawn stift icon widget (`#F7931A`).
Widget buildWeatherIconWidget(
  String cityWeatherCode, {
  Key? key,
  Color color = KijijiTokens.accentBitcoin,
  double size = 21.0,
}) {
  return KijijiStiftIcon(
    weatherStiftIconForCode(cityWeatherCode),
    key: key,
    size: size,
    color: color,
  );
}

/// Interactive fixed-width (`48×44px`) weather slot that cross-fades strictly in place
/// (`AlignmentDirectional.centerStart`) between the city weather vector icon and bold tabular
/// `#F7931A` temperature (`23°C`) for 5 seconds on tap, with `0.0px` horizontal layout shift.
class InteractiveHeaderWeatherSlot extends StatefulWidget {
  const InteractiveHeaderWeatherSlot({
    super.key,
    required this.weatherCode,
    required this.temperatureCelsius,
    this.revertDuration = const Duration(seconds: 5),
    this.accentColor = KijijiTokens.accentBitcoin,
  });

  final String weatherCode;
  final int temperatureCelsius;
  final Duration revertDuration;
  final Color accentColor;

  @override
  State<InteractiveHeaderWeatherSlot> createState() =>
      _InteractiveHeaderWeatherSlotState();
}

class _InteractiveHeaderWeatherSlotState
    extends State<InteractiveHeaderWeatherSlot> {
  bool _showTemperature = false;
  Timer? _revertTimer;

  @override
  void dispose() {
    _revertTimer?.cancel();
    _revertTimer = null;
    super.dispose();
  }

  void _toggleTemperature() {
    _revertTimer?.cancel();
    _revertTimer = null;
    if (_showTemperature) {
      setState(() => _showTemperature = false);
      return;
    }
    setState(() => _showTemperature = true);
    _revertTimer = Timer(widget.revertDuration, () {
      _revertTimer = null;
      if (mounted) {
        setState(() => _showTemperature = false);
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final bool disableAnimations = MediaQuery.disableAnimationsOf(context);
    final String condition = weatherConditionLabel(widget.weatherCode);

    return Semantics(
      button: true,
      label:
          'Weather: $condition, ${widget.temperatureCelsius} degrees Celsius. Tap to show temperature.',
      child: SizedBox(
        width: 48,
        height: 44,
        child: Material(
          color: Colors.transparent,
          child: InkWell(
            key: const Key('header_weather_btn'),
            onTap: _toggleTemperature,
            borderRadius: BorderRadius.circular(10),
            child: Align(
              alignment: AlignmentDirectional.centerStart,
              child: AnimatedSwitcher(
                duration: disableAnimations
                    ? Duration.zero
                    : const Duration(milliseconds: 200),
                switchInCurve: Curves.easeOut,
                switchOutCurve: Curves.easeIn,
                layoutBuilder:
                    (Widget? currentChild, List<Widget> previousChildren) {
                  return Stack(
                    alignment: AlignmentDirectional.centerStart,
                    children: <Widget>[
                      ...previousChildren,
                      if (currentChild != null) currentChild,
                    ],
                  );
                },
                transitionBuilder:
                    (Widget child, Animation<double> animation) =>
                        FadeTransition(opacity: animation, child: child),
                child: _showTemperature
                    ? KeyedSubtree(
                        key: const Key('header_weather_temp_text'),
                        child: FittedBox(
                          fit: BoxFit.scaleDown,
                          alignment: AlignmentDirectional.centerStart,
                          child: Directionality(
                            textDirection: TextDirection.ltr,
                            child: Text(
                              '${widget.temperatureCelsius}°C',
                              key: const Key('header_weather_temp'),
                              maxLines: 1,
                              softWrap: false,
                              style: TextStyle(
                                fontSize: 13.5,
                                fontWeight: FontWeight.w800,
                                color: widget.accentColor,
                                fontFeatures:
                                    KijijiTokens.tabularFigures,
                              ),
                            ),
                          ),
                        ),
                      )
                    : buildWeatherIconWidget(
                        widget.weatherCode,
                        key: const Key('header_weather_icon'),
                        size: 20,
                        color: widget.accentColor,
                      ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

/// Returns the canonical hand-drawn stift icon for any of the 7 tabs (`docs/design/DESIGN.md` §1.B).
StiftIconId tabStiftIconFor(AppTab tab) {
  switch (tab) {
    case AppTab.home:
      return StiftIconId.house;
    case AppTab.market:
      return StiftIconId.marketStall;
    case AppTab.classroom:
      return StiftIconId.graduationCap;
    case AppTab.townsquare:
      return StiftIconId.kijijiK;
    case AppTab.workshop:
      return kWorkshopTabStiftIcon;
    case AppTab.wallet:
      return StiftIconId.bitcoin;
    case AppTab.settings:
      return StiftIconId.gear;
  }
}

/// Builds the canonical hand-drawn stift icon widget for any of the 7 tabs.
Widget buildTabOutlinedIcon({
  required AppTab tab,
  required Color color,
  required double size,
}) {
  return KijijiStiftIcon(
    tabStiftIconFor(tab),
    size: size,
    color: color,
  );
}

/// Uniform Adaptive Deep Espresso Header (`#1E1512`) shared identically across all 7 tabs.
///
/// Top row strictly contains ONLY the uniform header elements:
/// 1. Left: Fixed-width `InteractiveHeaderWeatherSlot` (icon <-> 5s `°C` reveal)
/// 2. Middle: `Expanded` Community/Tab title
/// 3. Right: Optional subtle offline indicator dot (ONLY when truly Offline; hidden when Online, with Sync & Outbox inspector in Settings -> Connections) + Outlined Notification bell
class EspressoMasterHeader extends StatelessWidget {
  const EspressoMasterHeader({
    super.key,
    required this.activeTab,
    required this.snapshot,
    required this.language,
    this.isWebSurface = false,
    this.onLanguageSelected,
    required this.onNotificationsPressed,
    this.onLockAndWipeWebSession,
    this.adaptiveContent,
    this.syncStatus,
    this.onTapSyncStatus,
    this.onSyncPressed,
    this.isShopWalletTheme = false,
    this.unreadNotificationsCount = 0,
    this.collapseProgress = 0.0,
    this.collapsibleBodyKey,
  });

  final AppTab activeTab;
  final HomeSnapshot snapshot;
  final AppLanguage language;

  /// Retained as an optional backward-compatible parameter; Web Lock & Wipe now lives in Settings.
  final bool isWebSurface;

  /// Retained as an optional backward-compatible parameter; Language now lives in Settings.
  final ValueChanged<AppLanguage>? onLanguageSelected;
  final VoidCallback onNotificationsPressed;

  /// Retained as an optional backward-compatible parameter; Web Lock & Wipe now lives in Settings.
  final VoidCallback? onLockAndWipeWebSession;
  final Widget? adaptiveContent;
  final SyncStatusDto? syncStatus;
  final VoidCallback? onTapSyncStatus;

  /// Backward-compatible alias for [onTapSyncStatus].
  final VoidCallback? onSyncPressed;

  /// When `true` (Shop Wallet active on Wallet tab), switches header surface to
  /// Sun-Gold (`#F9C53D`) with dark Espresso (`#1E1512`) WCAG AAA ink (`ARCH-M2S3-001` §4.1).
  final bool isShopWalletTheme;

  /// Count of unread in-app notifications; renders a subtle dot on the header bell when `> 0`.
  final int unreadNotificationsCount;

  /// Smooth X-style scroll collapse progress (`0.0` fully expanded -> `1.0` collapsed to safe-area only).
  final double collapseProgress;

  /// Optional key attached to the uncollapsed header body so callers can measure exact pixel height.
  final GlobalKey? collapsibleBodyKey;

  @override
  Widget build(BuildContext context) {
    final String headerTitle = activeTab == AppTab.home
        ? snapshot.communityName
        : AppStrings.tabLabel(language, activeTab.name);
    final VoidCallback? effectiveSyncTap = onTapSyncStatus ?? onSyncPressed;
    final Color baseHeaderBg = isShopWalletTheme
        ? KijijiTokens.surfaceSunGold
        : KijijiTokens.surfaceEspresso;
    final Color headerFg = isShopWalletTheme
        ? KijijiTokens.surfaceEspresso
        : const Color(0xFFFFFFFF);
    final Color weatherAccent = isShopWalletTheme
        ? KijijiTokens.surfaceEspresso
        : KijijiTokens.accentBitcoin;

    final double clampedCollapse = collapseProgress.clamp(0.0, 1.0);
    final bool enableCollapseWrapper =
        collapsibleBodyKey != null || clampedCollapse > 0.0;
    final Color chromeBackdropBg = enableCollapseWrapper
        ? Color.lerp(baseHeaderBg, KijijiTokens.surfacePaper, clampedCollapse)!
        : baseHeaderBg;
    final Widget headerBody = Padding(
      key: collapsibleBodyKey,
      padding: const EdgeInsetsDirectional.fromSTEB(16, 6, 12, 14),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          // Uniform Top Row across all 7 tabs (zero separate sync sub-row!)
          Row(
            children: <Widget>[
              InteractiveHeaderWeatherSlot(
                key: const Key('header_weather_slot'),
                weatherCode: snapshot.cityWeatherCode,
                temperatureCelsius: snapshot.cityTemperatureCelsius,
                accentColor: weatherAccent,
              ),
              const SizedBox(width: 4),
              Expanded(
                child: Text(
                  headerTitle,
                  key: const Key('header_title'),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.w800,
                    color: headerFg,
                    letterSpacing: -0.1,
                  ),
                ),
              ),
              const SizedBox(width: 4),
              // Sprint K Bug #5: Top header stays 100% clean when online (even if public/community
              // outbox items are queued). Strictly when truly offline, show a subtle amber dot!
              if (syncStatus != null &&
                  syncStatus!.connectivity == SyncConnectivityState.offline)
                Tooltip(
                  message: AppStrings.t(language, 'header_offline_dot_label'),
                  child: Semantics(
                    button: effectiveSyncTap != null,
                    label: AppStrings.t(language, 'header_offline_dot_label'),
                    child: SizedBox(
                      width: 44,
                      height: 44,
                      child: Material(
                        color: Colors.transparent,
                        child: InkWell(
                          key: const Key('header_offline_dot_btn'),
                          onTap: effectiveSyncTap,
                          borderRadius: BorderRadius.circular(999),
                          child: Center(
                            child: Container(
                              key: const Key('header_offline_dot_indicator'),
                              width: 9,
                              height: 9,
                              decoration: BoxDecoration(
                                color: isShopWalletTheme
                                    ? KijijiTokens.statusDanger
                                    : KijijiTokens.surfaceSunGold,
                                shape: BoxShape.circle,
                                border: Border.all(
                                  color: baseHeaderBg,
                                  width: 1.5,
                                ),
                              ),
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              SizedBox(
                width: 44,
                height: 44,
                child: Align(
                  alignment: AlignmentDirectional.centerEnd,
                  child: IconButton(
                    key: const Key('header_notifications_btn'),
                    tooltip: AppStrings.tabLabel(language, 'notifications'),
                    padding: EdgeInsets.zero,
                    constraints: const BoxConstraints(
                      minWidth: 44,
                      minHeight: 44,
                    ),
                    icon: Stack(
                      clipBehavior: Clip.none,
                      children: <Widget>[
                        KijijiStiftIcon(
                          StiftIconId.bell,
                          size: 23,
                          color: headerFg,
                        ),
                        if (unreadNotificationsCount > 0)
                          PositionedDirectional(
                            top: -5,
                            end: -6,
                            child: Container(
                              key: const Key(
                                'header_notifications_unread_dot',
                              ),
                              constraints: const BoxConstraints(
                                minWidth: 16,
                                minHeight: 16,
                              ),
                              padding: const EdgeInsets.symmetric(
                                horizontal: 4,
                                vertical: 1,
                              ),
                              decoration: BoxDecoration(
                                color: KijijiTokens.accentBitcoin,
                                borderRadius: BorderRadius.circular(999),
                                border: Border.all(
                                  color: baseHeaderBg,
                                  width: 1.5,
                                ),
                              ),
                              alignment: Alignment.center,
                              child: Text(
                                unreadNotificationsCount > 99
                                    ? '99+'
                                    : '$unreadNotificationsCount',
                                key: const Key(
                                  'header_notifications_unread_count',
                                ),
                                style: const TextStyle(
                                  fontSize: 9.5,
                                  height: 1.0,
                                  fontWeight: FontWeight.w900,
                                  color: KijijiTokens.surfaceEspresso,
                                  fontFeatures: KijijiTokens.tabularFigures,
                                ),
                              ),
                            ),
                          ),
                      ],
                    ),
                    onPressed: onNotificationsPressed,
                  ),
                ),
              ),
            ],
          ),
          if (adaptiveContent != null) ...<Widget>[
            const SizedBox(height: 12),
            adaptiveContent!,
          ],
        ],
      ),
    );

    final Widget safeBody = enableCollapseWrapper
        ? ClipRect(
            child: Align(
              key: const Key('espresso_header_collapsible_body'),
              alignment: Alignment.bottomCenter,
              heightFactor: (1.0 - clampedCollapse).clamp(0.0, 1.0),
              child: ExcludeFocus(
                excluding: clampedCollapse >= 0.99,
                child: IgnorePointer(
                  ignoring: clampedCollapse >= 0.99,
                  child: ColoredBox(
                    key: const Key('espresso_header_sliding_surface'),
                    color: baseHeaderBg,
                    child: Opacity(
                      opacity: (1.0 - (clampedCollapse * 0.92)).clamp(0.0, 1.0),
                      child: headerBody,
                    ),
                  ),
                ),
              ),
            ),
          )
        : headerBody;

    return ColoredBox(
      key: const Key('espresso_master_header'),
      color: chromeBackdropBg,
      child: SafeArea(
        bottom: false,
        child: safeBody,
      ),
    );
  }
}

/// Uniform 7-Tab Floating Cappuccino Dock (`#E2D2BE`, ZERO black border, 320px-safe!).
///
/// Hit-target proof at `320px` narrow Android viewport:
/// `outerPadding = 4px left + 4px right => 312px / 7 = 44.57px >= 44.0px`!
/// `minHeight = showLabels ? 56.0 : 52.0 (>= 48.0px)`!
class FloatingCappuccinoDock extends StatelessWidget {
  const FloatingCappuccinoDock({
    super.key,
    required this.activeTab,
    required this.language,
    required this.showLabels,
    required this.onSelectTab,
  });

  final AppTab activeTab;
  final AppLanguage language;
  final bool showLabels;
  final ValueChanged<AppTab> onSelectTab;

  @override
  Widget build(BuildContext context) {
    return SafeArea(
      top: false,
      child: LayoutBuilder(
        builder: (BuildContext context, BoxConstraints constraints) {
          final bool isNarrow = constraints.maxWidth < 356;
          final EdgeInsetsGeometry outerMargin = isNarrow
              ? const EdgeInsetsDirectional.fromSTEB(4, 12, 4, 6)
              : const EdgeInsetsDirectional.fromSTEB(12, 14, 12, 14);
          final EdgeInsets innerPadding = isNarrow
              ? EdgeInsets.zero
              : const EdgeInsets.symmetric(horizontal: 6);
          final double dockHeight = showLabels ? 62.0 : 58.0;
          final double medallionSize = showLabels
              ? (isNarrow ? 34.0 : 38.0)
              : (isNarrow ? 42.0 : 48.0);
          final double medallionRise = showLabels ? -4.0 : -11.0;

          return DecoratedBox(
            key: const Key('floating_dock_bottom_scrim'),
            decoration: BoxDecoration(
              gradient: LinearGradient(
                begin: Alignment.topCenter,
                end: Alignment.bottomCenter,
                colors: <Color>[
                  KijijiTokens.surfacePaper.withValues(alpha: 0.0),
                  KijijiTokens.surfacePaper.withValues(alpha: 0.88),
                  KijijiTokens.surfacePaper,
                ],
                stops: const <double>[0.0, 0.48, 1.0],
              ),
            ),
            child: Padding(
              padding: outerMargin,
              child: Container(
              key: const Key('pubky_mobile_dock'),
              height: dockHeight,
              padding: innerPadding,
              decoration: BoxDecoration(
                color: KijijiTokens.surfaceCappuccino,
                borderRadius: BorderRadius.circular(999),
                boxShadow: KijijiTokens.dockShadow,
              ),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.center,
                children: AppTab.values.map((AppTab tab) {
                  final bool selected = activeTab == tab;
                  final String label = AppStrings.tabLabel(language, tab.name);
                  final double iconSize = selected
                      ? (showLabels
                          ? (isNarrow ? 20.0 : 22.0)
                          : (isNarrow ? 24.0 : 26.0))
                      : (showLabels
                          ? (isNarrow ? 21.0 : 22.0)
                          : (isNarrow ? 22.0 : 24.0));

                  return Expanded(
                    child: Semantics(
                      button: true,
                      selected: selected,
                      label: label,
                      child: Material(
                        color: Colors.transparent,
                        child: InkWell(
                          key: Key('dock_tab_${tab.name}'),
                          onTap: () => onSelectTab(tab),
                          borderRadius: BorderRadius.circular(999),
                          child: ConstrainedBox(
                            constraints: BoxConstraints(
                              minWidth: 44,
                              minHeight: showLabels ? 56 : 48,
                            ),
                            child: Column(
                              mainAxisAlignment: MainAxisAlignment.center,
                              mainAxisSize: MainAxisSize.max,
                              children: <Widget>[
                                if (selected)
                                  Transform.translate(
                                    offset: Offset(0, medallionRise),
                                    child: Container(
                                      key: Key(
                                        'dock_active_medallion_${tab.name}',
                                      ),
                                      width: medallionSize,
                                      height: medallionSize,
                                      decoration: const BoxDecoration(
                                        color:
                                            KijijiTokens.accentBitcoin,
                                        shape: BoxShape.circle,
                                        boxShadow:
                                            KijijiTokens.medallionShadow,
                                      ),
                                      alignment: Alignment.center,
                                      child: buildTabOutlinedIcon(
                                        tab: tab,
                                        // Strict DESIGN.md invariant: #1E1512 dark espresso on #F7931A orange!
                                        color: KijijiTokens
                                            .surfaceEspresso,
                                        size: iconSize,
                                      ),
                                    ),
                                  )
                                else
                                  SizedBox(
                                    height: showLabels ? 34 : 36,
                                    child: Center(
                                      child: buildTabOutlinedIcon(
                                        tab: tab,
                                        color: KijijiTokens
                                            .dockIconInactive,
                                        size: iconSize,
                                      ),
                                    ),
                                  ),
                                if (showLabels)
                                  Padding(
                                    padding: const EdgeInsets.only(
                                      top: 1,
                                      left: 1,
                                      right: 1,
                                    ),
                                    child: Text(
                                      label,
                                      maxLines: 1,
                                      softWrap: false,
                                      overflow: TextOverflow.ellipsis,
                                      style: TextStyle(
                                        fontSize: 9.5,
                                        height: 1.1,
                                        fontWeight: selected
                                            ? FontWeight.w800
                                            : FontWeight.w600,
                                        color:
                                            KijijiTokens.surfaceEspresso,
                                      ),
                                    ),
                                  ),
                              ],
                            ),
                          ),
                        ),
                      ),
                    ),
                  );
                }).toList(),
              ),
            ),
            ),
          );
        },
      ),
    );
  }
}

/// Desktop (`>= 900px`) Sidebar preserving `desktop_sidebar` & `desktop_workshop_reserved_slot`.
class DesktopMasterSidebar extends StatelessWidget {
  const DesktopMasterSidebar({
    super.key,
    required this.activeTab,
    required this.language,
    required this.communityShortName,
    required this.onSelectTab,
  });

  final AppTab activeTab;
  final AppLanguage language;
  final String communityShortName;
  final ValueChanged<AppTab> onSelectTab;

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      key: const Key('desktop_sidebar'),
      width: 236,
      child: Material(
        color: KijijiTokens.surfaceCardWhite,
        child: Column(
          children: <Widget>[
            Container(
              width: double.infinity,
              padding: const EdgeInsetsDirectional.fromSTEB(18, 22, 18, 18),
              color: KijijiTokens.surfaceEspresso,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  const Text(
                    'Kijiji',
                    style: TextStyle(
                      color: Color(0xFFFFFFFF),
                      fontSize: 16,
                      fontWeight: FontWeight.w800,
                    ),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    communityShortName.trim().isNotEmpty
                        ? communityShortName.trim()
                        : 'No Community',
                    style: const TextStyle(
                      color: KijijiTokens.accentBitcoin,
                      fontSize: 12,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ],
              ),
            ),
            Expanded(
              child: ListView(
                padding: const EdgeInsets.symmetric(
                  horizontal: 10,
                  vertical: 12,
                ),
                children: AppTab.values.map((AppTab tab) {
                  final bool selected = activeTab == tab;
                  return Padding(
                    padding: const EdgeInsets.only(bottom: 4),
                    child: ListTile(
                      key: Key('desktop_tab_${tab.name}'),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(14),
                      ),
                      selected: selected,
                      selectedTileColor: KijijiTokens.surfaceCappuccino
                          .withValues(alpha: 0.55),
                      leading: buildTabOutlinedIcon(
                        tab: tab,
                        color: selected
                            ? KijijiTokens.surfaceEspresso
                            : KijijiTokens.dockIconInactive,
                        size: 21,
                      ),
                      title: Text(
                        AppStrings.tabLabel(language, tab.name),
                        style: TextStyle(
                          fontWeight:
                              selected ? FontWeight.w800 : FontWeight.w600,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                      onTap: () => onSelectTab(tab),
                    ),
                  );
                }).toList(),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Compact live sync & offline outbox status pill placed beside the notification bell.
///
/// Renders `SizedBox.shrink()` when `Online` with `0` pending outbox items so
/// normal connected sessions show ZERO `"Online"` clutter across all 7 tabs.
class KijijiSyncStatusPill extends StatelessWidget {
  const KijijiSyncStatusPill({
    super.key,
    required this.status,
    this.onTap,
  });

  final SyncStatusDto status;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    if (status.connectivity == SyncConnectivityState.online &&
        status.pendingOutboxCount == 0) {
      return const SizedBox.shrink();
    }

    final int localCount = status.pendingLocalOutboxCount;
    final int publicCount = status.pendingPublicOutboxCount;
    final bool hasSplitCounts = localCount > 0 || publicCount > 0;
    final String splitQueuedLabel = !hasSplitCounts
        ? '${status.pendingOutboxCount}'
        : (localCount > 0 && publicCount > 0
            ? '$localCount+$publicCount'
            : (publicCount > 0
                ? 'Public · $publicCount'
                : 'Community · $localCount'));
    final String splitQueuedSemantic = !hasSplitCounts
        ? '${status.pendingOutboxCount} queued'
        : (localCount > 0 && publicCount > 0
            ? '$localCount community, $publicCount public queued'
            : (publicCount > 0
                ? '$publicCount public relay queued'
                : '$localCount community relay queued'));

    final StiftIconId icon;
    final Color accentColor;
    final String label;
    final String semanticDescription;

    switch (status.connectivity) {
      case SyncConnectivityState.online:
        icon = StiftIconId.sync;
        accentColor = KijijiTokens.accentBitcoin;
        label = splitQueuedLabel;
        semanticDescription = 'Syncing $splitQueuedSemantic';
      case SyncConnectivityState.syncing:
        icon = StiftIconId.sync;
        accentColor = KijijiTokens.accentBitcoin;
        label = status.pendingOutboxCount > 0
            ? (hasSplitCounts
                ? splitQueuedLabel
                : 'Syncing · ${status.pendingOutboxCount}')
            : 'Syncing';
        semanticDescription = status.pendingOutboxCount > 0
            ? 'Syncing $splitQueuedSemantic'
            : 'Syncing';
      case SyncConnectivityState.offline:
        icon = StiftIconId.wifiOff;
        accentColor = KijijiTokens.surfaceSunGold;
        label = status.pendingOutboxCount > 0
            ? (publicCount > 0 && localCount == 0
                ? 'Public · $publicCount'
                : 'Offline · ${status.pendingOutboxCount}')
            : 'Offline';
        semanticDescription = status.pendingOutboxCount > 0
            ? 'Offline, $splitQueuedSemantic'
            : 'Offline';
      case SyncConnectivityState.disconnected:
        icon = StiftIconId.cloudOff;
        accentColor = KijijiTokens.statusDanger;
        label = 'Disconnected';
        semanticDescription = status.revokedOrClosed
            ? 'Disconnected, access closed'
            : 'Disconnected';
    }

    return Padding(
      padding: const EdgeInsetsDirectional.only(end: 2),
      child: Tooltip(
        message: semanticDescription,
        child: Semantics(
          button: onTap != null,
          liveRegion: true,
          label: 'Sync status: $semanticDescription',
          child: ConstrainedBox(
            constraints: const BoxConstraints(
              minWidth: 44,
              minHeight: 44,
              maxWidth: 132,
            ),
            child: Center(
              widthFactor: 1.0,
              child: Material(
                color: KijijiTokens.surfaceEspressoElevated,
                borderRadius: BorderRadius.circular(999),
                child: InkWell(
                  key: const Key('kijiji_sync_status_pill'),
                  onTap: onTap,
                  borderRadius: BorderRadius.circular(999),
                  child: ConstrainedBox(
                    constraints: const BoxConstraints(
                      minWidth: 44,
                      minHeight: 44,
                    ),
                    child: Padding(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 8,
                        vertical: 6,
                      ),
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: <Widget>[
                          KijijiStiftIcon(icon, size: 14, color: accentColor),
                          const SizedBox(width: 4),
                          Flexible(
                            child: Text(
                              label,
                              maxLines: 1,
                              softWrap: false,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 11,
                                fontWeight: FontWeight.w700,
                                color: KijijiTokens.inkOnEspresso,
                                fontFeatures: KijijiTokens.tabularFigures,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

/// Compact pill button used inside Deep Espresso (`#1E1512`) adaptive headers.
class EspressoActionPill extends StatelessWidget {
  const EspressoActionPill({
    super.key,
    required this.icon,
    required this.label,
    required this.onPressed,
    this.isPrimary = false,
    this.onSunGold = false,
  });

  final StiftIconId icon;
  final String label;
  final VoidCallback onPressed;
  final bool isPrimary;
  final bool onSunGold;

  @override
  Widget build(BuildContext context) {
    final Color bg = onSunGold
        ? (isPrimary
            ? KijijiTokens.surfaceEspresso
            : const Color(0x241E1512))
        : (isPrimary
            ? KijijiTokens.accentBitcoin
            : KijijiTokens.surfaceEspressoElevated);
    final Color fg = onSunGold
        ? (isPrimary
            ? KijijiTokens.surfaceSunGold
            : KijijiTokens.surfaceEspresso)
        : (isPrimary
            ? KijijiTokens.surfaceEspresso
            : const Color(0xFFFFFFFF));

    return Material(
      color: bg,
      borderRadius: BorderRadius.circular(999),
      child: InkWell(
        onTap: onPressed,
        borderRadius: BorderRadius.circular(999),
        child: ConstrainedBox(
          constraints: const BoxConstraints(minHeight: 44),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 10),
            child: Row(
              mainAxisSize: MainAxisSize.min,
              mainAxisAlignment: MainAxisAlignment.center,
              children: <Widget>[
                KijijiStiftIcon(icon, size: 17, color: fg),
                const SizedBox(width: 5),
                Flexible(
                  child: FittedBox(
                    fit: BoxFit.scaleDown,
                    child: Text(
                      label,
                      maxLines: 1,
                      softWrap: false,
                      style: TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w800,
                        color: fg,
                      ),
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
}
