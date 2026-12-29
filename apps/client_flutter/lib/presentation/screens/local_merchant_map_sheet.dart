/// Embedded Privacy-First Interactive Community Merchant Map Sheet (`ADR-0007` §9).
///
/// Runs a real interactive `FlutterMap` (`flutter_map` BSD-3-Clause + `latlong2`
/// Apache-2.0) 100% inside Kijiji:
/// - **Zero GPS / Zero Location Permissions:** Never requests GPS, never renders
///   a "Locate Me" button or user-location blue dot.
/// - **Zero External Redirects:** Zero `url_launcher`, zero external map website
///   redirects, zero "Copy Map Link" buttons.
/// - **Always-Visible Map & Radius Pan/Zoom Lock:** When tile proxy is enabled,
///   renders the interactive street map centered on the community even at `0` pins,
///   and locks panning & zooming strictly inside the community radius (`CameraConstraint.contain`).
/// - **Strictly Local Tile URL Construction (`SEC-ADR07-01`):** Tiles are loaded
///   solely via `MapTileService` (same-origin `/tiles/{z}/{x}/{y}.png` on Web;
///   pinned community relay or native-only platform fallback on mobile).
/// - **All 6 Canonical UI States + Tile-Proxy-Disabled Directory Fallback (`QA-ADR07-03`)**.
/// - **Strictly Tier 3 (`DAG-03`) & Stift Icons Only:** Zero `dart:ffi`, `dart:io`,
///   `lib/core/security/`, `rust_ffi_runtime_facade.dart`, `Icons.*`, or `CupertinoIcons.*`.

import 'dart:math' as math;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter_map/flutter_map.dart';
import 'package:latlong2/latlong.dart';
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/map/map_tile_service.dart';
import '../theme.dart';
import '../widgets/blossom_image.dart';
import '../widgets/empty_state_sticker.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';
import 'merchant_claim_sheet.dart';

/// Opens the embedded Zero-GPS interactive Local Bitcoin Map inside an
/// expandable `DraggableScrollableSheet` (`0.88 -> 1.0`, `28px -> 0px` radius).
Future<void> showLocalMerchantMapSheet({
  required BuildContext context,
  required String communityShortName,
  required List<MarketMerchantItem> merchants,
  AppRuntimeFacade? facade,
  MarketMerchantItem? focusedMerchant,
  CommunityMapConfig? mapConfig,
  String? activeRelayHost,
  String? platformLnurlDomain,
  String? allowedBlossomOriginUrl,
  bool isLiveNetworkEnabled = false,
  bool allowPlatformFallback = false,
  bool autoRefreshOnOpen = false,
  MapLoadState initialLoadState = MapLoadState.defaultReady,
  String? initialErrorMessage,
  VoidCallback? onRetry,
  Future<bool> Function()? onRefreshMap,
  ValueChanged<String>? onOpenMerchantProfile,
  ValueChanged<MarketMerchantItem>? onPayMerchant,
  ValueChanged<MarketMerchantItem>? onClaimOsmShop,
  TileProvider? tileProviderOverride,
  MapTileService? mapTileServiceOverride,
  bool? isWebOverride,
}) {
  return showExpandableCommunitySheet<void>(
    context: context,
    enableDrag: true,
    builder: (BuildContext sheetContext) {
      return LocalMerchantMapSheet(
        communityShortName: communityShortName,
        merchants: merchants,
        facade: facade,
        focusedMerchant: focusedMerchant,
        mapConfig: mapConfig,
        activeRelayHost: activeRelayHost,
        platformLnurlDomain: platformLnurlDomain,
        allowedBlossomOriginUrl: allowedBlossomOriginUrl,
        isLiveNetworkEnabled: isLiveNetworkEnabled,
        allowPlatformFallback: allowPlatformFallback,
        autoRefreshOnOpen: autoRefreshOnOpen,
        initialLoadState: initialLoadState,
        initialErrorMessage: initialErrorMessage,
        onRetry: onRetry,
        onRefreshMap: onRefreshMap,
        onOpenMerchantProfile: onOpenMerchantProfile,
        onPayMerchant: onPayMerchant,
        onClaimOsmShop: onClaimOsmShop,
        tileProviderOverride: tileProviderOverride,
        mapTileServiceOverride: mapTileServiceOverride,
        isWebOverride: isWebOverride,
      );
    },
  );
}

class LocalMerchantMapSheet extends StatefulWidget {
  const LocalMerchantMapSheet({
    super.key,
    required this.communityShortName,
    required this.merchants,
    this.facade,
    this.focusedMerchant,
    this.mapConfig,
    this.activeRelayHost,
    this.platformLnurlDomain,
    this.allowedBlossomOriginUrl,
    this.isLiveNetworkEnabled = false,
    this.allowPlatformFallback = false,
    this.autoRefreshOnOpen = false,
    this.initialLoadState = MapLoadState.defaultReady,
    this.initialErrorMessage,
    this.onRetry,
    this.onRefreshMap,
    this.onOpenMerchantProfile,
    this.onPayMerchant,
    this.onClaimOsmShop,
    this.tileProviderOverride,
    this.mapTileServiceOverride,
    this.isWebOverride,
  });

  final String communityShortName;
  final List<MarketMerchantItem> merchants;
  final AppRuntimeFacade? facade;
  final MarketMerchantItem? focusedMerchant;
  final CommunityMapConfig? mapConfig;
  final String? activeRelayHost;
  final String? platformLnurlDomain;
  final String? allowedBlossomOriginUrl;
  final bool isLiveNetworkEnabled;
  final bool allowPlatformFallback;
  final bool autoRefreshOnOpen;
  final MapLoadState initialLoadState;
  final String? initialErrorMessage;
  final VoidCallback? onRetry;
  final Future<bool> Function()? onRefreshMap;
  final ValueChanged<String>? onOpenMerchantProfile;
  final ValueChanged<MarketMerchantItem>? onPayMerchant;
  final ValueChanged<MarketMerchantItem>? onClaimOsmShop;
  final TileProvider? tileProviderOverride;
  final MapTileService? mapTileServiceOverride;
  final bool? isWebOverride;

  @override
  State<LocalMerchantMapSheet> createState() => _LocalMerchantMapSheetState();
}

typedef _TileServiceConfigKey = ({
  bool tileProxyEnabled,
  bool isWeb,
  String? activeRelayHost,
  String? platformLnurlDomain,
  bool allowPlatformFallback,
  bool isLiveNetworkEnabled,
  MapTileService? serviceOverride,
  TileProvider? providerOverride,
});

class _LocalMerchantMapSheetState extends State<LocalMerchantMapSheet> {
  static const double _initialExtent = 0.88;
  static const double _minExtent = 0.65;
  static const double _maxExtent = 1.0;
  static const LatLng _fallbackCenter = LatLng(-1.1462, 36.9605);

  final DraggableScrollableController _sheetController =
      DraggableScrollableController();
  final MapController _mapController = MapController();

  late MapTileService _tileService;
  late bool _ownsTileService;
  late TileProvider _effectiveTileProvider;
  late bool _usesOfflineTransparentTiles;
  _TileServiceConfigKey? _tileServiceConfigKey;
  int _tileLayerRevision = 0;

  late MapLoadState _loadState;
  late List<MarketMerchantItem> _merchants;
  CommunityMapConfig? _mapConfig;
  bool _isRefreshing = false;
  String? _selectedMerchantId;
  double _sheetExtent = _initialExtent;
  double _currentZoom = 14.5;
  double _effectiveMinZoom = 10.0;
  bool _mapReady = false;

  static double _latToMercatorNormY(double latDeg) {
    final double clamped = latDeg.clamp(-85.05112878, 85.05112878);
    final double rad = clamped * math.pi / 180.0;
    return (1.0 - math.log(math.tan(rad) + 1.0 / math.cos(rad)) / math.pi) /
        2.0;
  }

  static double _mercatorNormYToLat(double normY) {
    final double n = math.pi * (1.0 - 2.0 * normY.clamp(0.0, 1.0));
    final double sinhN = (math.exp(n) - math.exp(-n)) / 2.0;
    return math.atan(sinhN) * 180.0 / math.pi;
  }

  ({double minZoom, bool canContain}) _computeViewportMinZoom(
    LatLngBounds? bounds,
    double viewportW,
    double viewportH,
  ) {
    final double baseMin = _minZoom;
    if (bounds == null || viewportW <= 0 || viewportH <= 0) {
      return (minZoom: baseMin, canContain: false);
    }
    final double lonFrac = (bounds.east - bounds.west).abs() / 360.0;
    final double latFrac =
        (_latToMercatorNormY(bounds.south) - _latToMercatorNormY(bounds.north))
            .abs();
    if (lonFrac <= 1e-9 || latFrac <= 1e-9) {
      return (minZoom: baseMin, canContain: false);
    }
    final double zoomW = math.log(viewportW / (256.0 * lonFrac)) / math.ln2;
    final double zoomH = math.log(viewportH / (256.0 * latFrac)) / math.ln2;
    final double requiredZoom = math.max(zoomW, zoomH) + 0.08;
    if (requiredZoom > _maxZoom) {
      return (minZoom: baseMin, canContain: false);
    }
    return (
      minZoom: math.max(baseMin, requiredZoom).clamp(baseMin, _maxZoom),
      canContain: true,
    );
  }

  LatLng _clampCenterForContain({
    required LatLng target,
    required LatLngBounds bounds,
    required double viewportW,
    required double viewportH,
    required double zoom,
  }) {
    final double worldPx = 256.0 * math.pow(2.0, zoom);
    final double halfLon = ((viewportW / 2.0) / worldPx) * 360.0;
    final double minLon = bounds.west + halfLon;
    final double maxLon = bounds.east - halfLon;
    final double clampedLon = minLon <= maxLon
        ? target.longitude.clamp(minLon, maxLon)
        : (bounds.west + bounds.east) / 2.0;

    final double halfMercY = (viewportH / 2.0) / worldPx;
    final double northY = _latToMercatorNormY(bounds.north);
    final double southY = _latToMercatorNormY(bounds.south);
    final double minY = northY + halfMercY;
    final double maxY = southY - halfMercY;
    final double targetY = _latToMercatorNormY(target.latitude);
    final double clampedY = minY <= maxY
        ? targetY.clamp(minY, maxY)
        : (northY + southY) / 2.0;
    return LatLng(_mercatorNormYToLat(clampedY), clampedLon);
  }

  bool get _effectiveIsWeb => widget.isWebOverride ?? kIsWeb;

  List<MerchantMapPinModel> _buildPins() {
    final List<MerchantMapPinModel> pins = <MerchantMapPinModel>[];
    for (final MarketMerchantItem item in _merchants) {
      final MerchantMapPinModel? pin = MerchantMapPinModel.fromMarketMerchant(
        item,
        allowedBlossomOriginUrl: widget.allowedBlossomOriginUrl,
      );
      if (pin != null) {
        pins.add(pin);
      }
    }
    return pins;
  }

  MarketMerchantItem? _findMerchantById(String? id) {
    if (id == null) return null;
    for (final MarketMerchantItem item in _merchants) {
      if (item.id == id) return item;
    }
    return null;
  }

  double get _minZoom {
    final CommunityMapConfig? cfg = _mapConfig;
    if (cfg != null && cfg.hasValidBounds) {
      return cfg.minZoom.clamp(kMapMinZoom.toDouble(), kMapMaxZoom.toDouble());
    }
    return kMapMinZoom.toDouble();
  }

  double get _maxZoom {
    final CommunityMapConfig? cfg = _mapConfig;
    if (cfg != null && cfg.hasValidBounds) {
      return cfg.maxZoom.clamp(_minZoom, kMapMaxZoom.toDouble());
    }
    return kMapMaxZoom.toDouble();
  }

  double get _defaultZoom {
    final CommunityMapConfig? cfg = _mapConfig;
    final double raw = cfg?.defaultZoom ?? 14.5;
    return raw.clamp(_minZoom, _maxZoom);
  }

  LatLng _communityCenter(List<MerchantMapPinModel> pins) {
    final CommunityMapConfig? cfg = _mapConfig;
    if (cfg != null && cfg.hasValidBounds) {
      return LatLng(cfg.centerLat, cfg.centerLon);
    }
    if (pins.isNotEmpty) {
      return LatLng(pins.first.lat, pins.first.lon);
    }
    return _fallbackCenter;
  }

  LatLngBounds? _communityBounds() {
    final CommunityMapConfig? cfg = _mapConfig;
    if (cfg != null && cfg.hasValidBounds) {
      return LatLngBounds(
        LatLng(cfg.southLat, cfg.westLon),
        LatLng(cfg.northLat, cfg.eastLon),
      );
    }
    return null;
  }

  String? get _resolvedTileTemplate {
    final String? fromService = _tileService.tileUrlTemplate;
    if (fromService != null) return fromService;
    if (_mapConfig == null && widget.tileProviderOverride != null) {
      return kMapTileRelativeTemplate;
    }
    return null;
  }

  _TileServiceConfigKey _currentTileServiceConfigKey() => (
        tileProxyEnabled: _mapConfig?.tileProxyEnabled ?? false,
        isWeb: _effectiveIsWeb,
        activeRelayHost: widget.activeRelayHost,
        platformLnurlDomain: widget.platformLnurlDomain,
        allowPlatformFallback: widget.allowPlatformFallback,
        isLiveNetworkEnabled: widget.isLiveNetworkEnabled,
        serviceOverride: widget.mapTileServiceOverride,
        providerOverride: widget.tileProviderOverride,
      );

  static bool _sameMapViewportConfig(
    CommunityMapConfig? a,
    CommunityMapConfig? b,
  ) {
    if (identical(a, b)) return true;
    if (a == null || b == null) return false;
    return a.tileProxyEnabled == b.tileProxyEnabled &&
        a.centerLat == b.centerLat &&
        a.centerLon == b.centerLon &&
        a.defaultZoom == b.defaultZoom &&
        a.minZoom == b.minZoom &&
        a.maxZoom == b.maxZoom &&
        a.southLat == b.southLat &&
        a.westLon == b.westLon &&
        a.northLat == b.northLat &&
        a.eastLon == b.eastLon &&
        a.radiusMeters == b.radiusMeters;
  }

  void _initTileService() {
    _tileServiceConfigKey = _currentTileServiceConfigKey();
    if (widget.mapTileServiceOverride != null) {
      _tileService = widget.mapTileServiceOverride!;
      _ownsTileService = false;
    } else {
      final bool proxyEnabled = _mapConfig?.tileProxyEnabled ?? false;
      _tileService = MapTileService(
        tileProxyEnabled: proxyEnabled,
        isWeb: _effectiveIsWeb,
        activeRelayHost: widget.activeRelayHost,
        platformLnurlDomain: widget.platformLnurlDomain,
        allowPlatformFallback: widget.allowPlatformFallback,
      );
      _ownsTileService = true;
    }

    if (widget.tileProviderOverride != null) {
      _effectiveTileProvider = widget.tileProviderOverride!;
      _usesOfflineTransparentTiles =
          widget.tileProviderOverride is OfflineTransparentTileProvider;
    } else if (!_effectiveIsWeb && !widget.isLiveNetworkEnabled) {
      _effectiveTileProvider = OfflineTransparentTileProvider();
      _usesOfflineTransparentTiles = true;
    } else {
      _effectiveTileProvider = _tileService.createTileProvider();
      _usesOfflineTransparentTiles = false;
    }
  }

  /// Disposes & recreates [_tileService] ONLY when the effective tile origin,
  /// proxy toggle, network mode, or test override ACTUALLY changed so in-flight
  /// raster tile fetches are never aborted on no-op live refreshes.
  void _reinitializeTileServiceIfNeeded() {
    final _TileServiceConfigKey nextKey = _currentTileServiceConfigKey();
    if (_tileServiceConfigKey == nextKey) {
      return;
    }
    if (_ownsTileService) {
      _tileService.dispose();
    }
    _initTileService();
    _tileLayerRevision++;
  }

  void _syncSelectedPinFromCurrentPins() {
    final List<MerchantMapPinModel> pins = _buildPins();
    if (_selectedMerchantId != null &&
        pins.any((MerchantMapPinModel p) => p.id == _selectedMerchantId)) {
      return;
    }
    final MarketMerchantItem? focused = widget.focusedMerchant;
    if (focused != null) {
      for (final MerchantMapPinModel p in pins) {
        if (p.id == focused.id ||
            (focused.merchantPubkey != null &&
                p.merchantPubkey == focused.merchantPubkey)) {
          _selectedMerchantId = p.id;
          return;
        }
      }
    }
    _selectedMerchantId = pins.isNotEmpty ? pins.first.id : null;
  }

  bool get _canRunLiveRefresh =>
      widget.onRefreshMap != null || widget.facade != null;

  Future<void> _runLiveRefresh({required bool showLoadingWhenEmpty}) async {
    if (_isRefreshing || !_canRunLiveRefresh) return;
    _isRefreshing = true;
    if (showLoadingWhenEmpty &&
        _mapConfig == null &&
        _merchants.isEmpty &&
        mounted) {
      setState(() => _loadState = MapLoadState.loading);
    }
    bool ok = false;
    try {
      if (widget.onRefreshMap != null) {
        ok = await widget.onRefreshMap!();
      } else if (widget.facade != null) {
        ok = await widget.facade!.refreshCommunityMapMerchants();
      }
    } on Object {
      ok = false;
    } finally {
      _isRefreshing = false;
    }
    if (!mounted) return;
    final AppRuntimeFacade? facade = widget.facade;
    final List<MarketMerchantItem> refreshedMerchants =
        facade != null ? facade.loadAllMapMerchants() : _merchants;
    final CommunityMapConfig? refreshedConfig =
        facade != null ? facade.loadCommunityMapConfig() : _mapConfig;
    final CommunityMapConfig? previousConfig = _mapConfig;
    final bool viewportConfigChanged =
        !_sameMapViewportConfig(previousConfig, refreshedConfig);
    setState(() {
      _merchants = refreshedMerchants;
      _mapConfig = refreshedConfig;
      _reinitializeTileServiceIfNeeded();
      if (viewportConfigChanged) {
        _currentZoom = _defaultZoom.clamp(
          math.max(_minZoom, _effectiveMinZoom),
          _maxZoom,
        );
      }
      _syncSelectedPinFromCurrentPins();
      if (!ok && _mapConfig == null && _merchants.isEmpty) {
        _loadState = MapLoadState.error;
      } else {
        _loadState = MapLoadState.defaultReady;
      }
    });
    if (viewportConfigChanged &&
        _mapReady &&
        refreshedConfig != null &&
        refreshedConfig.hasValidBounds) {
      final double targetZoom = _defaultZoom.clamp(
        math.max(_minZoom, _effectiveMinZoom),
        _maxZoom,
      );
      _mapController.move(
        LatLng(refreshedConfig.centerLat, refreshedConfig.centerLon),
        targetZoom,
      );
    }
  }

  @override
  void initState() {
    super.initState();
    _merchants = List<MarketMerchantItem>.of(widget.merchants);
    _mapConfig = widget.mapConfig;
    _loadState = widget.initialLoadState;
    _currentZoom = _defaultZoom;
    _initTileService();
    _sheetController.addListener(_onSheetControllerChanged);
    _syncSelectedPinFromCurrentPins();

    if (widget.autoRefreshOnOpen &&
        widget.initialLoadState == MapLoadState.defaultReady &&
        _canRunLiveRefresh) {
      if (_mapConfig == null && _merchants.isEmpty) {
        _loadState = MapLoadState.loading;
      }
      _runLiveRefresh(showLoadingWhenEmpty: true).ignore();
    }
  }

  @override
  void didUpdateWidget(covariant LocalMerchantMapSheet oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.initialLoadState != widget.initialLoadState) {
      _loadState = widget.initialLoadState;
    }
    if (oldWidget.merchants != widget.merchants) {
      _merchants = List<MarketMerchantItem>.of(widget.merchants);
      _syncSelectedPinFromCurrentPins();
    }
    if (oldWidget.mapConfig != widget.mapConfig) {
      _mapConfig = widget.mapConfig;
      _currentZoom = _currentZoom.clamp(_minZoom, _maxZoom);
    }
    if (oldWidget.mapConfig != widget.mapConfig ||
        oldWidget.activeRelayHost != widget.activeRelayHost ||
        oldWidget.platformLnurlDomain != widget.platformLnurlDomain ||
        oldWidget.allowPlatformFallback != widget.allowPlatformFallback ||
        oldWidget.tileProviderOverride != widget.tileProviderOverride ||
        oldWidget.mapTileServiceOverride != widget.mapTileServiceOverride ||
        oldWidget.isLiveNetworkEnabled != widget.isLiveNetworkEnabled ||
        oldWidget.isWebOverride != widget.isWebOverride) {
      _reinitializeTileServiceIfNeeded();
    }
  }

  @override
  void dispose() {
    _sheetController.removeListener(_onSheetControllerChanged);
    _sheetController.dispose();
    _mapController.dispose();
    if (_ownsTileService) {
      _tileService.dispose();
    }
    super.dispose();
  }

  void _onSheetControllerChanged() {
    if (!mounted || !_sheetController.isAttached) return;
    final double next = _sheetController.size.clamp(_minExtent, _maxExtent);
    if ((next - _sheetExtent).abs() > 0.002) {
      setState(() => _sheetExtent = next);
    }
  }

  void _toggleFullScreen() {
    if (!_sheetController.isAttached) return;
    final double target = _sheetExtent >= 0.95 ? _initialExtent : _maxExtent;
    _sheetController
        .animateTo(
          target,
          duration: const Duration(milliseconds: 220),
          curve: Curves.easeOutCubic,
        )
        .ignore();
  }

  void _selectPin(MerchantMapPinModel pin) {
    setState(() => _selectedMerchantId = pin.id);
    if (_mapReady) {
      final double targetZoom =
          math.max(_currentZoom, math.min(15.2, _maxZoom));
      _mapController.move(LatLng(pin.lat, pin.lon), targetZoom);
    }
  }

  void _zoomBy(double delta) {
    if (!_mapReady) return;
    final double floorZoom = math.max(_minZoom, _effectiveMinZoom);
    final double nextZoom = (_currentZoom + delta).clamp(floorZoom, _maxZoom);
    final LatLng center = _mapController.camera.center;
    setState(() => _currentZoom = nextZoom);
    _mapController.move(center, nextZoom);
  }

  void _recenter(List<MerchantMapPinModel> pins) {
    final LatLng center = _communityCenter(pins);
    final double floorZoom = math.max(_minZoom, _effectiveMinZoom);
    final double zoom = _defaultZoom.clamp(floorZoom, _maxZoom);
    setState(() => _currentZoom = zoom);
    if (_mapReady) {
      _mapController.move(center, zoom);
    }
  }

  void _handleRetry() {
    widget.onRetry?.call();
    if (widget.onRefreshMap != null ||
        (widget.autoRefreshOnOpen && widget.facade != null)) {
      setState(() => _loadState = MapLoadState.loading);
      _runLiveRefresh(showLoadingWhenEmpty: false).ignore();
      return;
    }
    if (widget.onRetry == null) {
      setState(() => _loadState = MapLoadState.defaultReady);
    }
  }

  void _handleOpenShop(MerchantMapPinModel pin) {
    if (pin.isExternalOsmMerchant || !pin.verifiedByCommunity) return;
    final String? pubkey = pin.merchantPubkey;
    if (pubkey == null || widget.onOpenMerchantProfile == null) return;
    final NavigatorState nav = Navigator.of(context);
    if (nav.canPop()) nav.pop();
    widget.onOpenMerchantProfile!(pubkey);
  }

  void _handlePayShop(MerchantMapPinModel pin) {
    if (pin.isExternalOsmMerchant ||
        !pin.verifiedByCommunity ||
        widget.onPayMerchant == null) {
      return;
    }
    final MarketMerchantItem? item = _findMerchantById(pin.id);
    if (item == null) return;
    final NavigatorState nav = Navigator.of(context);
    if (nav.canPop()) nav.pop();
    widget.onPayMerchant!(item);
  }

  bool get _canClaimExternalOsmShop =>
      widget.onClaimOsmShop != null ||
      (widget.facade?.canClaimMerchantShop ?? false);

  void _handleClaimOsmPin(MerchantMapPinModel pin) {
    if (!pin.isExternalOsmMerchant || !_canClaimExternalOsmShop) return;
    final MarketMerchantItem item = _findMerchantById(pin.id) ??
        MarketMerchantItem(
          id: pin.id,
          name: pin.name,
          specialty: pin.specialty,
          neighborhood: pin.neighborhood,
          acceptsSpark: false,
          verified: false,
          verifiedByCommunity: false,
          source: 'osm_external',
          osmNodeId: pin.osmNodeId,
          lat: pin.lat,
          lon: pin.lon,
          hasPublicMapPin: true,
          openingHours: pin.openingHours,
          acceptsLightning: pin.acceptsLightning,
          acceptsOnchain: pin.acceptsOnchain,
        );
    if (widget.onClaimOsmShop != null) {
      widget.onClaimOsmShop!(item);
      return;
    }
    final AppRuntimeFacade? facade = widget.facade;
    if (facade == null) return;
    showMerchantClaimSheet(
      context: context,
      facade: facade,
      osmMerchant: item,
    ).ignore();
  }

  static String _initialsFor(String name) {
    final List<String> parts = name
        .trim()
        .split(RegExp(r'\s+'))
        .where((String s) => s.isNotEmpty)
        .toList();
    if (parts.isEmpty) return 'KJ';
    if (parts.length == 1) {
      final String word = parts.first;
      return word.length >= 2
          ? word.substring(0, 2).toUpperCase()
          : word.toUpperCase();
    }
    return '${parts.first[0]}${parts[1][0]}'.toUpperCase();
  }

  @override
  Widget build(BuildContext context) {
    final List<MerchantMapPinModel> pins = _buildPins();
    final double topSafe = MediaQuery.paddingOf(context).top;
    final double bottomSafe = effectiveBottomSafeInset(context);

    final double expandProgress =
        ((_sheetExtent - _initialExtent) / (_maxExtent - _initialExtent))
            .clamp(0.0, 1.0);
    final double topRadius =
        KijijiTokens.sheetTopRadius * (1.0 - expandProgress);
    final double headerTopInset = topSafe * expandProgress;

    return DraggableScrollableSheet(
      controller: _sheetController,
      initialChildSize: _initialExtent,
      minChildSize: _minExtent,
      maxChildSize: _maxExtent,
      snap: true,
      snapSizes: const <double>[_initialExtent, _maxExtent],
      expand: false,
      builder: (BuildContext sheetContext, ScrollController scrollController) {
        return ClipRRect(
          key: const Key('market_local_map_sheet'),
          clipBehavior: Clip.antiAlias,
          borderRadius: BorderRadius.vertical(top: Radius.circular(topRadius)),
          child: Material(
            color: KijijiTokens.surfaceCardWhite,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                _buildHeader(
                  scrollController: scrollController,
                  topInset: headerTopInset,
                  pinCount: pins.length,
                ),
                const Divider(
                  height: 1,
                  thickness: 1,
                  color: KijijiTokens.hairlineWarm,
                ),
                Expanded(
                  child: _buildBody(
                    pins: pins,
                    bottomSafe: bottomSafe,
                  ),
                ),
              ],
            ),
          ),
        );
      },
    );
  }

  Widget _buildHeader({
    required ScrollController scrollController,
    required double topInset,
    required int pinCount,
  }) {
    return Container(
      color: KijijiTokens.surfaceCardWhite,
      padding: EdgeInsets.only(top: topInset),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          SingleChildScrollView(
            controller: scrollController,
            physics: const ClampingScrollPhysics(),
            child: GestureDetector(
              behavior: HitTestBehavior.opaque,
              onTap: _toggleFullScreen,
              onVerticalDragEnd: (DragEndDetails details) {
                if ((details.primaryVelocity ?? 0) > 350) {
                  Navigator.of(context).maybePop();
                }
              },
              child: Padding(
                padding: const EdgeInsets.only(top: 10, bottom: 6),
                child: Center(
                  child: Container(
                    key: const Key('map_sheet_drag_handle'),
                    width: 40,
                    height: 4,
                    decoration: BoxDecoration(
                      color: KijijiTokens.surfaceCappuccino,
                      borderRadius: BorderRadius.circular(999),
                    ),
                  ),
                ),
              ),
            ),
          ),
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 0, 8, 10),
            child: Row(
              children: <Widget>[
                Container(
                  width: 36,
                  height: 36,
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfaceSunGold,
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: const KijijiStiftIcon(
                    StiftIconId.map,
                    size: 19,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      const Text(
                        'Local Bitcoin Map',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                      Text(
                        _mapConfig?.formattedRadius != null
                            ? '${widget.communityShortName} · ${_mapConfig!.formattedRadius}'
                            : widget.communityShortName,
                        key: const Key('map_header_subtitle'),
                        maxLines: 1,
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
                const SizedBox(width: 6),
                Container(
                  key: const Key('map_pin_count_pill'),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 10,
                    vertical: 5,
                  ),
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfacePaper,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      const KijijiStiftIcon(
                        StiftIconId.location,
                        size: 13,
                        color: KijijiTokens.accentBitcoinInk,
                      ),
                      const SizedBox(width: 4),
                      Text(
                        '$pinCount',
                        style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                          fontFeatures: KijijiTokens.tabularFigures,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 4),
                SizedBox(
                  width: 44,
                  height: 44,
                  child: IconButton(
                    key: const Key('market_local_map_close_btn'),
                    tooltip: 'Close',
                    icon: const KijijiStiftIcon(
                      StiftIconId.close,
                      size: 20,
                      color: KijijiTokens.inkPrimary,
                    ),
                    onPressed: () {
                      final NavigatorState nav = Navigator.of(context);
                      if (nav.canPop()) nav.pop();
                    },
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildBody({
    required List<MerchantMapPinModel> pins,
    required double bottomSafe,
  }) {
    switch (_loadState) {
      case MapLoadState.loading:
        return _buildStatusSurface(
          key: const Key('map_state_loading'),
          icon: const SizedBox(
            width: 36,
            height: 36,
            child: CircularProgressIndicator(
              strokeWidth: 3,
              color: KijijiTokens.accentBitcoin,
            ),
          ),
          title: 'Loading local Bitcoin map…',
          subtitle:
              'Fetching verified storefront locations. Your location is never tracked.',
        );
      case MapLoadState.error:
        return _buildStatusSurface(
          key: const Key('map_state_error'),
          icon: Container(
            width: 52,
            height: 52,
            decoration: const BoxDecoration(
              color: KijijiTokens.statusDangerTint,
              shape: BoxShape.circle,
            ),
            child: const KijijiStiftIcon(
              StiftIconId.alertCircle,
              size: 26,
              color: KijijiTokens.statusDanger,
            ),
          ),
          title: 'Could not load community map',
          subtitle: widget.initialErrorMessage ??
              'The community map is temporarily unreachable. Please try again.',
          action: FilledButton(
            key: const Key('map_retry_btn'),
            onPressed: _handleRetry,
            child: const Text('Try Again'),
          ),
        );
      case MapLoadState.permissionDenied:
        return _buildStatusSurface(
          key: const Key('map_state_permission_denied'),
          icon: Container(
            width: 52,
            height: 52,
            decoration: const BoxDecoration(
              color: KijijiTokens.statusCautionTint,
              shape: BoxShape.circle,
            ),
            child: const KijijiStiftIcon(
              StiftIconId.padlock,
              size: 26,
              color: KijijiTokens.statusCaution,
            ),
          ),
          title: 'Community membership required',
          subtitle:
              'Join ${widget.communityShortName} to view verified local Bitcoin shops on this map.',
        );
      case MapLoadState.rateLimited:
        return _buildStatusSurface(
          key: const Key('map_state_rate_limited'),
          icon: Container(
            width: 52,
            height: 52,
            decoration: const BoxDecoration(
              color: KijijiTokens.statusCautionTint,
              shape: BoxShape.circle,
            ),
            child: const KijijiStiftIcon(
              StiftIconId.hourglass,
              size: 26,
              color: KijijiTokens.statusCaution,
            ),
          ),
          title: 'Map temporarily resting',
          subtitle:
              'Too many map requests in a short window. Wait a moment and try again.',
          action: OutlinedButton(
            key: const Key('map_rate_limit_retry_btn'),
            onPressed: _handleRetry,
            child: const Text('Retry'),
          ),
        );
      case MapLoadState.empty:
        return _buildEmptyState(bottomSafe: bottomSafe);
      case MapLoadState.defaultReady:
        break;
    }

    final String? tileTemplate = _resolvedTileTemplate;
    if (tileTemplate == null) {
      return _buildTilesDisabledDirectoryFallback(
        pins: pins,
        bottomSafe: bottomSafe,
      );
    }

    // ADR-0007 §9 Amendment 1: When tiles are enabled, ALWAYS render the live
    // OpenStreetMap street map centered on the community even when `pins.isEmpty`!
    return _buildInteractiveMapBody(
      pins: pins,
      tileTemplate: tileTemplate,
      bottomSafe: bottomSafe,
    );
  }

  Widget _buildStatusSurface({
    required Key key,
    required Widget icon,
    required String title,
    required String subtitle,
    Widget? action,
  }) {
    return Container(
      key: key,
      color: KijijiTokens.surfacePaper,
      padding: const EdgeInsets.all(24),
      child: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 360),
          child: Container(
            padding: const EdgeInsets.all(22),
            decoration: BoxDecoration(
              color: KijijiTokens.surfaceCardWhite,
              borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
              boxShadow: KijijiTokens.cardShadow,
            ),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                icon,
                const SizedBox(height: 14),
                Text(
                  title,
                  textAlign: TextAlign.center,
                  style: const TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                const SizedBox(height: 8),
                Text(
                  subtitle,
                  textAlign: TextAlign.center,
                  style: const TextStyle(
                    fontSize: 13,
                    height: 1.4,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
                if (action != null) ...<Widget>[
                  const SizedBox(height: 16),
                  action,
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildEmptyState({required double bottomSafe}) {
    return Container(
      key: const Key('map_state_empty'),
      color: KijijiTokens.surfacePaper,
      padding: EdgeInsets.fromLTRB(20, 20, 20, bottomSafe + 20),
      child: const Center(
        child: EmptyStateStickerView(
          assetPath: 'assets/stickers/discounts_empty.png',
          title: 'No mapped shops yet',
          subtitle:
              'Verified community shops that opt in to share a public storefront will appear here. Your location is never tracked.',
          imageSize: 120,
        ),
      ),
    );
  }

  Widget _buildTilesDisabledDirectoryFallback({
    required List<MerchantMapPinModel> pins,
    required double bottomSafe,
  }) {
    final List<MarketMerchantItem> directoryItems = _merchants;
    return Container(
      key: const Key('map_tiles_disabled_fallback'),
      color: KijijiTokens.surfacePaper,
      child: ListView(
        padding: EdgeInsets.fromLTRB(16, 14, 16, bottomSafe + 20),
        children: <Widget>[
          Container(
            key: const Key('map_tiles_disabled_banner'),
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: KijijiTokens.surfaceSunGold,
              borderRadius: BorderRadius.circular(18),
            ),
            child: const Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                KijijiStiftIcon(
                  StiftIconId.info,
                  size: 18,
                  color: KijijiTokens.surfaceEspresso,
                ),
                SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        'Map tiles are off for this community — showing verified shop directory',
                        style: TextStyle(
                          fontSize: 13,
                          fontWeight: FontWeight.w800,
                          height: 1.3,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                      SizedBox(height: 4),
                      Text(
                        'Only public storefront landmarks are shown. Your device GPS is never accessed.',
                        style: TextStyle(
                          fontSize: 12,
                          height: 1.35,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 14),
          if (directoryItems.isEmpty)
            EmptyStateStickerView(
              assetPath: 'assets/stickers/discounts_empty.png',
              title: 'No mapped shops yet',
              subtitle:
                  'Verified shops in this community will appear here once published.',
              ctaLabel: widget.isLiveNetworkEnabled && _canRunLiveRefresh
                  ? 'Refresh Map'
                  : null,
              onCtaPressed: widget.isLiveNetworkEnabled && _canRunLiveRefresh
                  ? _handleRetry
                  : null,
              imageSize: 112,
            )
          else
            ...directoryItems.map((MarketMerchantItem m) {
              final bool isVerified =
                  !m.isExternalOsmMerchant && m.verifiedByCommunity && m.verified;
              return Container(
                key: Key('map_directory_merchant_${m.id}'),
                margin: const EdgeInsets.only(bottom: 10),
                decoration: BoxDecoration(
                  color: KijijiTokens.surfaceCardWhite,
                  borderRadius: BorderRadius.circular(18),
                  boxShadow: KijijiTokens.cardShadow,
                ),
                child: InkWell(
                  borderRadius: BorderRadius.circular(18),
                  onTap: isVerified &&
                          m.merchantPubkey != null &&
                          widget.onOpenMerchantProfile != null
                      ? () {
                          final NavigatorState nav = Navigator.of(context);
                          if (nav.canPop()) nav.pop();
                          widget.onOpenMerchantProfile!(m.merchantPubkey!);
                        }
                      : null,
                  child: Padding(
                    padding: const EdgeInsets.all(14),
                    child: Row(
                      children: <Widget>[
                        Container(
                          width: 40,
                          height: 40,
                          decoration: BoxDecoration(
                            color: isVerified
                                ? KijijiTokens.surfaceSunGold
                                : KijijiTokens.surfacePaper,
                            shape: BoxShape.circle,
                          ),
                          child: KijijiStiftIcon(
                            StiftIconId.location,
                            size: 19,
                            color: isVerified
                                ? KijijiTokens.surfaceEspresso
                                : KijijiTokens.inkSecondary,
                          ),
                        ),
                        const SizedBox(width: 12),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              Text(
                                m.name,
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
                                m.neighborhood,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                  fontSize: 12,
                                  fontWeight: FontWeight.w600,
                                  color: KijijiTokens.inkSecondary,
                                ),
                              ),
                              const SizedBox(height: 4),
                              _buildTrustBadge(
                                key: Key('map_dir_merchant_trust_badge_${m.id}'),
                                verifiedByCommunity: isVerified,
                              ),
                            ],
                          ),
                        ),
                        if (isVerified && widget.onPayMerchant != null) ...<Widget>[
                          const SizedBox(width: 8),
                          FilledButton(
                            key: Key('map_directory_pay_${m.id}'),
                            onPressed: () {
                              final NavigatorState nav = Navigator.of(context);
                              if (nav.canPop()) nav.pop();
                              widget.onPayMerchant!(m);
                            },
                            child: const Text('Pay Now'),
                          ),
                        ],
                      ],
                    ),
                  ),
                ),
              );
            }),
        ],
      ),
    );
  }

  Widget _buildInteractiveMapBody({
    required List<MerchantMapPinModel> pins,
    required String tileTemplate,
    required double bottomSafe,
  }) {
    final MerchantMapPinModel? selectedPin = pins.isEmpty
        ? null
        : pins.firstWhere(
            (MerchantMapPinModel p) => p.id == _selectedMerchantId,
            orElse: () => pins.first,
          );
    final LatLngBounds? bounds = _communityBounds();
    final LatLng initialCenter = widget.focusedMerchant != null &&
            widget.focusedMerchant!.hasValidCoordinates
        ? LatLng(widget.focusedMerchant!.lat!, widget.focusedMerchant!.lon!)
        : _communityCenter(pins);

    // Render selected pin last so it stays cleanly above overlapping neighbors.
    final List<MerchantMapPinModel> orderedPins = selectedPin == null
        ? const <MerchantMapPinModel>[]
        : <MerchantMapPinModel>[
            ...pins.where((MerchantMapPinModel p) => p.id != selectedPin.id),
            selectedPin,
          ];
    final Size screenSize = MediaQuery.sizeOf(context);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Expanded(
          child: LayoutBuilder(
            builder: (BuildContext mapCtx, BoxConstraints constraints) {
              final double viewportW = constraints.maxWidth.isFinite &&
                      constraints.maxWidth > 0
                  ? constraints.maxWidth
                  : screenSize.width;
              final double viewportH = math.max(
                constraints.maxHeight.isFinite && constraints.maxHeight > 0
                    ? constraints.maxHeight
                    : screenSize.height,
                screenSize.height,
              );
              final ({double minZoom, bool canContain}) zoomSpec =
                  _computeViewportMinZoom(bounds, viewportW, viewportH);
              final double effectiveMinZoom = zoomSpec.minZoom;
              _effectiveMinZoom = effectiveMinZoom;
              final double effectiveInitialZoom =
                  _defaultZoom.clamp(effectiveMinZoom, _maxZoom);
              final double effectiveCurrentZoom =
                  _currentZoom.clamp(effectiveMinZoom, _maxZoom);
              final LatLng effectiveInitialCenter =
                  (bounds != null && zoomSpec.canContain)
                      ? _clampCenterForContain(
                          target: initialCenter,
                          bounds: bounds,
                          viewportW: viewportW,
                          viewportH: viewportH,
                          zoom: effectiveInitialZoom,
                        )
                      : initialCenter;
              final bool canZoomIn = effectiveCurrentZoom < _maxZoom - 0.05;
              final bool canZoomOut =
                  effectiveCurrentZoom > effectiveMinZoom + 0.05;

              return Stack(
                children: <Widget>[
                  FlutterMap(
                    key: const Key('local_merchant_flutter_map'),
                    mapController: _mapController,
                    options: MapOptions(
                      initialCenter: effectiveInitialCenter,
                      initialZoom: effectiveInitialZoom,
                      minZoom: effectiveMinZoom,
                      maxZoom: _maxZoom,
                      backgroundColor: KijijiTokens.surfacePaper,
                      cameraConstraint: bounds != null
                          ? (zoomSpec.canContain
                              ? CameraConstraint.contain(bounds: bounds)
                              : CameraConstraint.containCenter(bounds: bounds))
                          : const CameraConstraint.unconstrained(),
                      interactionOptions: const InteractionOptions(
                        flags: InteractiveFlag.all & ~InteractiveFlag.rotate,
                      ),
                      onMapReady: () {
                        if (!mounted) return;
                        setState(() {
                          _mapReady = true;
                          _currentZoom = _mapController.camera.zoom
                              .clamp(effectiveMinZoom, _maxZoom);
                        });
                      },
                      onPositionChanged: (MapCamera camera, bool hasGesture) {
                        if (!mounted) return;
                        final double clampedZoom =
                            camera.zoom.clamp(effectiveMinZoom, _maxZoom);
                        if ((clampedZoom - _currentZoom).abs() > 0.02) {
                          setState(() => _currentZoom = clampedZoom);
                        }
                      },
                    ),
                    children: <Widget>[
                      TileLayer(
                        key: ValueKey<int>(_tileLayerRevision),
                        urlTemplate: tileTemplate,
                        tileProvider: _effectiveTileProvider,
                        minZoom: effectiveMinZoom,
                        maxZoom: _maxZoom,
                        minNativeZoom: kMapMinZoom,
                        maxNativeZoom: kMapMaxZoom,
                        tileBounds: bounds,
                        tileDisplay: _usesOfflineTransparentTiles
                            ? const TileDisplay.instantaneous()
                            : const TileDisplay.fadeIn(
                                duration: Duration(milliseconds: 180),
                              ),
                        userAgentPackageName: 'org.kijiji.community',
                      ),
                      if (orderedPins.isNotEmpty)
                        MarkerLayer(
                          markers: orderedPins
                              .map(
                                (MerchantMapPinModel pin) => _buildMarker(
                                  pin: pin,
                                  isSelected: pin.id == selectedPin?.id,
                                ),
                              )
                              .toList(),
                        ),
                    ],
                  ),

                  // Subtle top-start Zero-GPS reassurance chip
                  PositionedDirectional(
                    top: 12,
                    start: 12,
                    child: IgnorePointer(
                      child: Container(
                        key: const Key('map_zero_gps_badge'),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 10,
                          vertical: 6,
                        ),
                        decoration: BoxDecoration(
                          color: KijijiTokens.surfaceCardWhite.withAlpha(238),
                          borderRadius: BorderRadius.circular(999),
                          boxShadow: KijijiTokens.cardShadow,
                        ),
                        child: const Row(
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            KijijiStiftIcon(
                              StiftIconId.shield,
                              size: 13,
                              color: KijijiTokens.statusPositive,
                            ),
                            SizedBox(width: 5),
                            Text(
                              'Zero-GPS · Public shops only',
                              style: TextStyle(
                                fontSize: 11,
                                fontWeight: FontWeight.w700,
                                color: KijijiTokens.inkPrimary,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                  ),

                  // Floating Zoom + / - & Recenter controls (strictly ZERO GPS / Locate Me button!)
                  PositionedDirectional(
                    top: 12,
                    end: 12,
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        _buildMapControlButton(
                          key: const Key('map_zoom_in_btn'),
                          tooltip: 'Zoom in',
                          onPressed: canZoomIn ? () => _zoomBy(1.0) : null,
                          child: KijijiStiftIcon(
                            StiftIconId.plus,
                            size: 18,
                            color: canZoomIn
                                ? KijijiTokens.surfaceEspresso
                                : KijijiTokens.inkMuted,
                          ),
                        ),
                        const SizedBox(height: 8),
                        _buildMapControlButton(
                          key: const Key('map_zoom_out_btn'),
                          tooltip: 'Zoom out',
                          onPressed: canZoomOut ? () => _zoomBy(-1.0) : null,
                          child: Container(
                            width: 14,
                            height: 2.2,
                            decoration: BoxDecoration(
                              color: canZoomOut
                                  ? KijijiTokens.surfaceEspresso
                                  : KijijiTokens.inkMuted,
                              borderRadius: BorderRadius.circular(2),
                            ),
                          ),
                        ),
                        const SizedBox(height: 8),
                        _buildMapControlButton(
                          key: const Key('map_recenter_btn'),
                          tooltip: 'Center on community',
                          onPressed: () => _recenter(pins),
                          child: const KijijiStiftIcon(
                            StiftIconId.compass,
                            size: 18,
                            color: KijijiTokens.surfaceEspresso,
                          ),
                        ),
                      ],
                    ),
                  ),

                  // Non-blocking compact overlay pill when 0 pins are mapped yet (`ADR-0007` §9)
                  if (selectedPin == null)
                    PositionedDirectional(
                      bottom: bottomSafe + 40,
                      start: 14,
                      end: 14,
                      child: IgnorePointer(
                        child: Container(
                          key: const Key('map_empty_overlay_pill'),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 14,
                            vertical: 11,
                          ),
                          decoration: BoxDecoration(
                            color: KijijiTokens.surfaceCardWhite.withAlpha(244),
                            borderRadius: BorderRadius.circular(18),
                            border: Border.all(
                              color: KijijiTokens.hairlineWarm,
                              width: 1,
                            ),
                            boxShadow: KijijiTokens.cardShadow,
                          ),
                          child: Row(
                            children: <Widget>[
                              const KijijiStiftIcon(
                                StiftIconId.location,
                                size: 16,
                                color: KijijiTokens.accentBitcoinInk,
                              ),
                              const SizedBox(width: 9),
                              Expanded(
                                child: Text(
                                  (widget.facade?.isActiveMemberSteward ??
                                          false)
                                      ? 'No Bitcoin shops mapped yet · Sync OpenStreetMap in Admin Dashboard or verify local shops'
                                      : 'No Bitcoin shops mapped in this area yet.',
                                  style: const TextStyle(
                                    fontSize: 12,
                                    fontWeight: FontWeight.w700,
                                    height: 1.3,
                                    color: KijijiTokens.inkPrimary,
                                  ),
                                ),
                              ),
                            ],
                          ),
                        ),
                      ),
                    ),

                  // Mandatory plain-text OpenStreetMap ODbL attribution pill (ZERO external link!)
                  PositionedDirectional(
                    bottom: selectedPin == null ? bottomSafe + 10 : 10,
                    end: 10,
                    child: Container(
                      key: const Key('map_osm_attribution'),
                      padding: const EdgeInsets.symmetric(
                        horizontal: 8,
                        vertical: 4,
                      ),
                      decoration: BoxDecoration(
                        color: KijijiTokens.surfaceCardWhite.withAlpha(232),
                        borderRadius: BorderRadius.circular(8),
                        boxShadow: KijijiTokens.cardShadow,
                      ),
                      child: const Text(
                        '© OpenStreetMap contributors',
                        style: TextStyle(
                          fontSize: 10.5,
                          fontWeight: FontWeight.w700,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                    ),
                  ),
                ],
              );
            },
          ),
        ),

        // Floating-style Bottom Merchant Switcher + Selected Merchant Card Dock
        if (selectedPin != null)
          Container(
            decoration: const BoxDecoration(
              color: KijijiTokens.surfacePaper,
              border: Border(
                top: BorderSide(color: KijijiTokens.hairlineWarm, width: 1),
              ),
            ),
            padding: EdgeInsets.fromLTRB(14, 10, 14, bottomSafe + 12),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                if (pins.length > 1) ...<Widget>[
                  SizedBox(
                    height: 36,
                    child: ListView.separated(
                      key: const Key('map_merchant_switcher_strip'),
                      scrollDirection: Axis.horizontal,
                      itemCount: pins.length,
                      separatorBuilder: (_, __) => const SizedBox(width: 8),
                      itemBuilder: (BuildContext ctx, int idx) {
                        final MerchantMapPinModel pin = pins[idx];
                        final bool active = pin.id == selectedPin.id;
                        return Material(
                          color: active
                              ? KijijiTokens.surfaceEspresso
                              : (pin.verifiedByCommunity
                                  ? KijijiTokens.surfaceCardWhite
                                  : KijijiTokens.surfaceEditorialTint),
                          borderRadius: BorderRadius.circular(999),
                          child: InkWell(
                            key: Key('map_merchant_chip_${pin.id}'),
                            borderRadius: BorderRadius.circular(999),
                            onTap: () => _selectPin(pin),
                            child: Padding(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 11,
                                vertical: 7,
                              ),
                              child: Row(
                                mainAxisSize: MainAxisSize.min,
                                children: <Widget>[
                                  KijijiStiftIcon(
                                    StiftIconId.location,
                                    size: 13,
                                    color: active
                                        ? KijijiTokens.surfaceSunGold
                                        : (pin.verifiedByCommunity
                                            ? KijijiTokens.accentBitcoinInk
                                            : KijijiTokens.inkMuted),
                                  ),
                                  const SizedBox(width: 5),
                                  Text(
                                    pin.name,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(
                                      fontSize: 12,
                                      fontWeight: FontWeight.w800,
                                      color: active
                                          ? const Color(0xFFFFFFFF)
                                          : KijijiTokens.inkPrimary,
                                    ),
                                  ),
                                ],
                              ),
                            ),
                          ),
                        );
                      },
                    ),
                  ),
                  const SizedBox(height: 10),
                ],
                _buildSelectedMerchantCard(selectedPin),
              ],
            ),
          ),
      ],
    );
  }

  Marker _buildMarker({
    required MerchantMapPinModel pin,
    required bool isSelected,
  }) {
    final bool hasDiscount = pin.activeDiscountBadge != null &&
        pin.activeDiscountBadge!.trim().isNotEmpty;
    final Color bgColor;
    final Color iconColor;
    final Color borderColor;
    final double circleSize;

    if (isSelected) {
      bgColor = KijijiTokens.surfaceEspresso;
      iconColor = KijijiTokens.surfaceSunGold;
      borderColor = const Color(0xFFFFFFFF);
      circleSize = 44;
    } else if (pin.verifiedByCommunity) {
      bgColor = KijijiTokens.surfaceSunGold;
      iconColor = KijijiTokens.surfaceEspresso;
      borderColor = const Color(0xFFFFFFFF);
      circleSize = 40;
    } else {
      bgColor = KijijiTokens.surfacePaper;
      iconColor = KijijiTokens.inkSecondary;
      borderColor = KijijiTokens.surfaceCappuccino;
      circleSize = 38;
    }

    return Marker(
      point: LatLng(pin.lat, pin.lon),
      width: 52,
      height: 52,
      alignment: Alignment.center,
      child: Semantics(
        button: true,
        selected: isSelected,
        label: pin.verifiedByCommunity
            ? '${pin.name}, Verified Community Shop'
            : '${pin.name}, OpenStreetMap listing',
        child: GestureDetector(
          key: Key('map_pin_${pin.id}'),
          behavior: HitTestBehavior.opaque,
          onTap: () => _selectPin(pin),
          child: SizedBox(
            width: 52,
            height: 52,
            child: Stack(
              alignment: Alignment.center,
              children: <Widget>[
                Container(
                  width: circleSize,
                  height: circleSize,
                  decoration: BoxDecoration(
                    color: bgColor,
                    shape: BoxShape.circle,
                    border: Border.all(
                      color: borderColor,
                      width: isSelected ? 2.5 : 2.0,
                    ),
                    boxShadow: KijijiTokens.medallionShadow,
                  ),
                  child: KijijiStiftIcon(
                    StiftIconId.location,
                    size: isSelected ? 22 : 19,
                    color: iconColor,
                  ),
                ),
                if (hasDiscount)
                  PositionedDirectional(
                    top: 4,
                    end: 4,
                    child: Container(
                      key: Key('map_pin_discount_dot_${pin.id}'),
                      width: 12,
                      height: 12,
                      decoration: BoxDecoration(
                        color: KijijiTokens.accentBitcoin,
                        shape: BoxShape.circle,
                        border: Border.all(
                          color: const Color(0xFFFFFFFF),
                          width: 1.5,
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

  Widget _buildMapControlButton({
    required Key key,
    required String tooltip,
    required VoidCallback? onPressed,
    required Widget child,
  }) {
    final bool enabled = onPressed != null;
    return Material(
      color: enabled
          ? KijijiTokens.surfaceCardWhite
          : KijijiTokens.surfacePaper.withAlpha(230),
      shape: const CircleBorder(),
      elevation: 0,
      child: Container(
        decoration: const BoxDecoration(
          shape: BoxShape.circle,
          boxShadow: KijijiTokens.cardShadow,
        ),
        child: SizedBox(
          width: 44,
          height: 44,
          child: IconButton(
            key: key,
            tooltip: tooltip,
            padding: EdgeInsets.zero,
            onPressed: onPressed,
            icon: Center(child: child),
          ),
        ),
      ),
    );
  }

  Widget _buildTrustBadge({
    Key? key,
    required bool verifiedByCommunity,
  }) {
    if (verifiedByCommunity) {
      return Container(
        key: key,
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
        decoration: BoxDecoration(
          color: KijijiTokens.surfaceSunGold,
          borderRadius: BorderRadius.circular(999),
        ),
        child: const Row(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            KijijiStiftIcon(
              StiftIconId.verified,
              size: 12,
              color: KijijiTokens.surfaceEspresso,
            ),
            SizedBox(width: 4),
            Flexible(
              child: Text(
                'Verified Community Shop',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  fontSize: 10.5,
                  fontWeight: FontWeight.w800,
                  color: KijijiTokens.inkPrimary,
                ),
              ),
            ),
          ],
        ),
      );
    }

    return Container(
      key: key,
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: KijijiTokens.surfacePaper,
        border: Border.all(color: KijijiTokens.surfaceCappuccino, width: 1),
        borderRadius: BorderRadius.circular(999),
      ),
      child: const Row(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          KijijiStiftIcon(
            StiftIconId.globe,
            size: 12,
            color: KijijiTokens.inkSecondary,
          ),
          SizedBox(width: 4),
          Flexible(
            child: Text(
              'OpenStreetMap · No Kijiji account',
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 10.5,
                fontWeight: FontWeight.w800,
                color: KijijiTokens.inkSecondary,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildSelectedMerchantCard(MerchantMapPinModel pin) {
    final bool isExternal = pin.isExternalOsmMerchant;
    final bool hasDiscount = !isExternal &&
        pin.activeDiscountBadge != null &&
        pin.activeDiscountBadge!.trim().isNotEmpty;
    final bool canViewShop = !isExternal &&
        pin.verifiedByCommunity &&
        pin.merchantPubkey != null &&
        widget.onOpenMerchantProfile != null;
    final bool canPayShop = !isExternal &&
        pin.verifiedByCommunity &&
        widget.onPayMerchant != null;

    final Widget avatarFallback = Center(
      child: Text(
        _initialsFor(pin.name),
        style: TextStyle(
          fontSize: 13.5,
          fontWeight: FontWeight.w800,
          color: pin.verifiedByCommunity
              ? KijijiTokens.surfaceEspresso
              : KijijiTokens.inkSecondary,
        ),
      ),
    );

    return Container(
      key: const Key('map_selected_merchant_card'),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: KijijiTokens.surfaceCardWhite,
        borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
        boxShadow: KijijiTokens.cardShadow,
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Container(
                width: 44,
                height: 44,
                decoration: BoxDecoration(
                  color: pin.verifiedByCommunity
                      ? KijijiTokens.surfaceSunGold
                      : KijijiTokens.surfacePaper,
                  shape: BoxShape.circle,
                ),
                clipBehavior: Clip.antiAlias,
                child: pin.avatarUrl != null
                    ? KijijiBlossomImage(
                        facade: widget.facade,
                        imageUrl: pin.avatarUrl,
                        allowedBlossomOriginUrl: widget.allowedBlossomOriginUrl,
                        width: 44,
                        height: 44,
                        fit: BoxFit.cover,
                        fallbackBuilder: (_) => avatarFallback,
                      )
                    : avatarFallback,
              ),
              const SizedBox(width: 11),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    Text(
                      pin.name,
                      key: const Key('map_selected_merchant_name'),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 15,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Wrap(
                      spacing: 6,
                      runSpacing: 4,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: <Widget>[
                        _buildTrustBadge(
                          key: const Key('map_selected_merchant_trust_badge'),
                          verifiedByCommunity: !isExternal && pin.verifiedByCommunity,
                        ),
                        if (pin.acceptsLightning)
                          _buildPaymentMethodPill(
                            key: const Key('map_selected_lightning_pill'),
                            icon: StiftIconId.bolt,
                            label: 'Lightning',
                          ),
                        if (pin.acceptsOnchain)
                          _buildPaymentMethodPill(
                            key: const Key('map_selected_onchain_pill'),
                            icon: StiftIconId.bitcoin,
                            label: 'On-chain',
                          ),
                        if (hasDiscount)
                          Container(
                            key: const Key('map_selected_merchant_discount'),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 8,
                              vertical: 3,
                            ),
                            decoration: BoxDecoration(
                              color: KijijiTokens.accentBitcoin.withAlpha(32),
                              borderRadius: BorderRadius.circular(999),
                            ),
                            child: Text(
                              pin.activeDiscountBadge!,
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
                    const SizedBox(height: 5),
                    Text(
                      formatCategoryLabel(pin.specialty),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 12.5,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                    const SizedBox(height: 3),
                    Row(
                      children: <Widget>[
                        const KijijiStiftIcon(
                          StiftIconId.location,
                          size: 13,
                          color: KijijiTokens.inkMuted,
                        ),
                        const SizedBox(width: 4),
                        Expanded(
                          child: Text(
                            pin.neighborhood,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontSize: 11.5,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.inkMuted,
                            ),
                          ),
                        ),
                      ],
                    ),
                    if (pin.openingHours.trim().isNotEmpty) ...<Widget>[
                      const SizedBox(height: 3),
                      Row(
                        key: const Key('map_selected_opening_hours'),
                        children: <Widget>[
                          const KijijiStiftIcon(
                            StiftIconId.clock,
                            size: 13,
                            color: KijijiTokens.inkMuted,
                          ),
                          const SizedBox(width: 4),
                          Expanded(
                            child: Text(
                              pin.openingHours.trim(),
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 11.5,
                                fontWeight: FontWeight.w600,
                                color: KijijiTokens.inkMuted,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ],
                  ],
                ),
              ),
            ],
          ),
          if (canViewShop || canPayShop) ...<Widget>[
            const SizedBox(height: 12),
            Row(
              children: <Widget>[
                if (canViewShop)
                  Expanded(
                    child: OutlinedButton.icon(
                      key: const Key('map_selected_view_shop_btn'),
                      onPressed: () => _handleOpenShop(pin),
                      icon: const KijijiStiftIcon(
                        StiftIconId.marketStall,
                        size: 15,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                      label: const Text(
                        'View Shop',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                  ),
                if (canViewShop && canPayShop) const SizedBox(width: 8),
                if (canPayShop)
                  Expanded(
                    child: FilledButton.icon(
                      key: const Key('map_selected_pay_btn'),
                      onPressed: () => _handlePayShop(pin),
                      style: FilledButton.styleFrom(
                        backgroundColor: KijijiTokens.accentBitcoin,
                        foregroundColor: KijijiTokens.surfaceEspresso,
                      ),
                      icon: const KijijiStiftIcon(
                        StiftIconId.bolt,
                        size: 15,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                      label: const Text(
                        'Pay Now',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                  ),
              ],
            ),
          ] else if (isExternal || !pin.verifiedByCommunity) ...<Widget>[
            // Deduplicated OSM disclaimer (`P2`): external OSM pins already display
            // the single `'OpenStreetMap · No Kijiji account'` pill above; only show
            // the secondary unverified notice for non-OSM regional shops.
            if (!isExternal) ...<Widget>[
              const SizedBox(height: 10),
              Container(
                key: const Key('map_regional_unverified_notice'),
                padding:
                    const EdgeInsets.symmetric(horizontal: 10, vertical: 7),
                decoration: BoxDecoration(
                  color: KijijiTokens.surfaceEditorialTint,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: const Text(
                  'Regional shop · Not yet verified by this community.',
                  style: TextStyle(
                    fontSize: 11.5,
                    fontWeight: FontWeight.w600,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
              ),
            ],
            if (_canClaimExternalOsmShop) ...<Widget>[
              const SizedBox(height: 8),
              OutlinedButton.icon(
                key: Key('claim_osm_shop_${pin.id}'),
                onPressed: () => _handleClaimOsmPin(pin),
                style: OutlinedButton.styleFrom(
                  side: const BorderSide(color: KijijiTokens.surfaceCappuccino),
                  foregroundColor: KijijiTokens.surfaceEspresso,
                ),
                icon: const KijijiStiftIcon(
                  StiftIconId.verified,
                  size: 15,
                  color: KijijiTokens.surfaceEspresso,
                ),
                label: const Text(
                  'Own this shop?',
                  style: TextStyle(fontWeight: FontWeight.w800),
                ),
              ),
            ],
          ],
        ],
      ),
    );
  }

  Widget _buildPaymentMethodPill({
    required Key key,
    required StiftIconId icon,
    required String label,
  }) {
    return Container(
      key: key,
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 3),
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
}
