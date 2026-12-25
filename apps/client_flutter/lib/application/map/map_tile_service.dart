/// Tier-2 Privacy-First Map Tile Service, Bounded LRU Cache & Offline Test Seam
/// (`ADR-0007` §4.1 #3, `SEC-ADR07-01`, `QA-ADR07-03`).
///
/// Security & Privacy invariants:
/// - **Strictly Local Tile URL Construction (`SEC-ADR07-01`):** NEVER accepts a
///   server-supplied `tile_url_template`. Constructs tile URLs solely from
///   `tileProxyEnabled` + pinned origin + hardcoded literal `/tiles/{z}/{x}/{y}.png`.
/// - **Web CSP Parity (`SEC-P3-04`):** When `isWeb == true`, ONLY uses same-origin
///   relative `'/tiles/{z}/{x}/{y}.png'` when `tileProxyEnabled == true`; returns
///   `null` (calm directory fallback) when disabled. Writes `0` bytes to browser
///   `IndexedDB`/`localStorage`.
/// - **Native On-Device Bounded LRU Cache (`QA-ADR07-03`):** Enforces 8-byte PNG
///   magic validation (`\x89PNG\r\n\x1a\n`), `<= 256 KiB` tile cap, `7 d` TTL
///   (`604_800 s`), and `25 MiB` `nowUnix`-driven LRU eviction with deterministic
///   `(z, x, y)` ascending tie-breaking.
/// - **Offline R3.2 Determinism:** Exports [OfflineTransparentTileProvider]
///   returning a static 67-byte 1x1 transparent PNG synchronously via [MemoryImage]
///   (`0` real HTTP/socket calls in `flutter test --no-pub`).

import 'dart:async';
import 'dart:collection' show Queue;
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:flutter/foundation.dart'
    show SynchronousFuture, immutable, kIsWeb;
import 'package:flutter/painting.dart'
    show
        ImageConfiguration,
        ImageDecoderCallback,
        ImageProvider,
        ImageStreamCompleter,
        MemoryImage,
        MultiFrameImageStreamCompleter,
        PaintingBinding;
import 'package:flutter_map/flutter_map.dart'
    show TileCoordinates, TileLayer, TileProvider;
import 'package:http/http.dart' as http;

import '../app_runtime_facade.dart' show AppRuntimeFacade;
import '../community_models.dart' show MarketMerchantItem;
import 'map_tile_disk_store_stub.dart'
    if (dart.library.io) 'map_tile_disk_store_io.dart'
    as platform_disk_store;
import 'map_tile_disk_store_stub.dart' show MapTileDiskStore;

/// Minimum supported OpenStreetMap zoom level for bounded community maps (`ADR-0007`).
const int kMapMinZoom = 10;

/// Maximum supported OpenStreetMap zoom level for bounded community maps (`ADR-0007`).
const int kMapMaxZoom = 17;

/// Hard maximum accepted raster tile payload (`256 KiB`, `ADR-0007` §4.1 #3).
const int kMapTileMaxBytes = 256 * 1024;

/// Default native on-device bounded LRU tile cache quota (`25 MiB`, `ADR-0007` §4.1 #3).
const int kMapTileCacheMaxBytes = 25 * 1024 * 1024;

/// Minimum tile cache TTL (`7 days` = `604_800 s`, OSM Tile Usage Policy).
const int kMapTileCacheTtlSecs = 7 * 24 * 3600;

/// Hardcoded local tile path template (`SEC-ADR07-01`: NEVER server-supplied).
const String kMapTileRelativeTemplate = '/tiles/{z}/{x}/{y}.png';

/// Exact 8-byte PNG signature (`\x89PNG\r\n\x1a\n`).
const List<int> kPngMagicBytes = <int>[
  0x89,
  0x50,
  0x4E,
  0x47,
  0x0D,
  0x0A,
  0x1A,
  0x0A,
];

/// Static 67-byte 1x1 fully transparent PNG for offline deterministic tests
/// and graceful out-of-bounds tile fallback (`ADR-0007` §4.5 #1).
final Uint8List kTransparent1x1PngBytes = Uint8List.fromList(const <int>[
  0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, // PNG signature (8 B)
  0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, // IHDR (25 B)
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
  0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
  0x89,
  0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, // IDAT (22 B)
  0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05,
  0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4,
  0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, // IEND (12 B)
  0xAE, 0x42, 0x60, 0x82,
]);

/// Canonical 6-state UI lifecycle for `LocalMerchantMapSheet` (`QA-ADR07-03`).
enum MapLoadState {
  defaultReady,
  loading,
  empty,
  error,
  permissionDenied,
  rateLimited,
}

/// Immutable viewport + status projection for the interactive community map.
@immutable
class MapViewportState {
  const MapViewportState({
    required this.centerLat,
    required this.centerLon,
    required this.zoom,
    this.minZoom = 10.0,
    this.maxZoom = 17.0,
    required this.southLat,
    required this.westLon,
    required this.northLat,
    required this.eastLon,
    this.selectedMerchantId,
    this.loadState = MapLoadState.defaultReady,
    this.tileProxyEnabled = false,
    this.errorMessage,
  });

  final double centerLat;
  final double centerLon;
  final double zoom;
  final double minZoom;
  final double maxZoom;
  final double southLat;
  final double westLon;
  final double northLat;
  final double eastLon;
  final String? selectedMerchantId;
  final MapLoadState loadState;
  final bool tileProxyEnabled;
  final String? errorMessage;

  MapViewportState copyWith({
    double? centerLat,
    double? centerLon,
    double? zoom,
    double? minZoom,
    double? maxZoom,
    double? southLat,
    double? westLon,
    double? northLat,
    double? eastLon,
    String? selectedMerchantId,
    bool clearSelectedMerchantId = false,
    MapLoadState? loadState,
    bool? tileProxyEnabled,
    String? errorMessage,
    bool clearErrorMessage = false,
  }) {
    return MapViewportState(
      centerLat: centerLat ?? this.centerLat,
      centerLon: centerLon ?? this.centerLon,
      zoom: zoom ?? this.zoom,
      minZoom: minZoom ?? this.minZoom,
      maxZoom: maxZoom ?? this.maxZoom,
      southLat: southLat ?? this.southLat,
      westLon: westLon ?? this.westLon,
      northLat: northLat ?? this.northLat,
      eastLon: eastLon ?? this.eastLon,
      selectedMerchantId: clearSelectedMerchantId
          ? null
          : (selectedMerchantId ?? this.selectedMerchantId),
      loadState: loadState ?? this.loadState,
      tileProxyEnabled: tileProxyEnabled ?? this.tileProxyEnabled,
      errorMessage:
          clearErrorMessage ? null : (errorMessage ?? this.errorMessage),
    );
  }
}

/// Strictly validated merchant pin model rendered on the embedded map canvas.
@immutable
class MerchantMapPinModel {
  const MerchantMapPinModel({
    required this.id,
    required this.name,
    required this.specialty,
    required this.neighborhood,
    required this.lat,
    required this.lon,
    required this.verifiedByCommunity,
    this.activeDiscountBadge,
    this.merchantPubkey,
    this.avatarUrl,
    this.productCount = 0,
    this.acceptsSpark = true,
    this.openingHours = '',
    this.acceptsLightning = false,
    this.acceptsOnchain = false,
    this.source = 'community_verified',
    this.osmNodeId,
  });

  /// Converts a [MarketMerchantItem] into a [MerchantMapPinModel] when valid
  /// finite public storefront coordinates are present, pinning [avatarUrl]
  /// strictly to [allowedBlossomOriginUrl].
  static MerchantMapPinModel? fromMarketMerchant(
    MarketMerchantItem item, {
    String? allowedBlossomOriginUrl,
  }) {
    if (!item.hasValidCoordinates) {
      return null;
    }
    final bool isVerified = !item.isExternalOsmMerchant && item.verified;
    return MerchantMapPinModel(
      id: item.id,
      name: item.name,
      specialty: item.specialty,
      neighborhood: item.neighborhood,
      lat: item.lat!,
      lon: item.lon!,
      verifiedByCommunity: isVerified,
      activeDiscountBadge: item.activeDiscountBadge,
      merchantPubkey: isVerified ? item.merchantPubkey : null,
      avatarUrl: AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
        item.avatarUrl,
        allowedBlossomOriginUrl: allowedBlossomOriginUrl,
      ),
      productCount: item.productCount,
      acceptsSpark: item.acceptsSpark,
      openingHours: item.openingHours,
      acceptsLightning: item.acceptsLightning,
      acceptsOnchain: item.acceptsOnchain,
      source: isVerified ? 'community_verified' : 'osm_external',
      osmNodeId: item.osmNodeId,
    );
  }

  final String id;
  final String name;
  final String specialty;
  final String neighborhood;
  final double lat;
  final double lon;
  final bool verifiedByCommunity;
  final String? activeDiscountBadge;
  final String? merchantPubkey;
  final String? avatarUrl;
  final int productCount;
  final bool acceptsSpark;
  final String openingHours;
  final bool acceptsLightning;
  final bool acceptsOnchain;
  final String source;
  final int? osmNodeId;

  bool get isExternalOsmMerchant =>
      !verifiedByCommunity ||
      source == 'osm_external' ||
      source == 'btcmap_regional' ||
      merchantPubkey == null ||
      merchantPubkey!.trim().isEmpty;
}

/// Injectable tile byte fetcher seam for deterministic offline unit tests.
typedef TileByteFetcher = Future<Uint8List?> Function(String url);

/// Injectable Unix-seconds clock seam for deterministic TTL & LRU tests.
typedef MapUnixClock = int Function();

class _TileCacheKey {
  const _TileCacheKey(this.z, this.x, this.y);

  final int z;
  final int x;
  final int y;

  String get storageKey => '$z/$x/$y';

  int compareTo(_TileCacheKey other) {
    if (z != other.z) return z.compareTo(other.z);
    if (x != other.x) return x.compareTo(other.x);
    return y.compareTo(other.y);
  }
}

class _CachedTileEntry {
  _CachedTileEntry({
    required this.key,
    required this.bytes,
    required this.cachedAtUnix,
    required this.lastAccessedAtUnix,
  });

  final _TileCacheKey key;
  final Uint8List bytes;
  final int cachedAtUnix;
  int lastAccessedAtUnix;

  int get byteLength => bytes.length;
}

/// Default maximum simultaneous in-flight tile HTTP fetches per [MapTileService].
/// Keeps cold high-DPI map opens well below the relay proxy's OSM-polite burst cap.
const int kMapTileDefaultMaxConcurrentFetches = 4;

/// Default bounded retry count for transient HTTP `429` / `503` tile proxy responses.
const int kMapTileDefaultMaxTransientRetries = 2;

/// Default base retry backoff delay for transient HTTP `429` / `503` responses.
const Duration kMapTileDefaultRetryDelay = Duration(milliseconds: 650);

/// Privacy-first, locally pinned tile URL resolver & bounded native LRU cache
/// (`ADR-0007` §4.1 #3, `SEC-ADR07-01`, `QA-ADR07-03`).
class MapTileService {
  MapTileService({
    required this.tileProxyEnabled,
    this.isWeb = kIsWeb,
    this.activeRelayHost,
    this.platformLnurlDomain,
    this.allowPlatformFallback = false,
    MapUnixClock? nowUnix,
    TileByteFetcher? byteFetcher,
    this.cacheDir,
    this.maxCacheBytes = kMapTileCacheMaxBytes,
    this.cacheTtlSecs = kMapTileCacheTtlSecs,
    this.maxTileBytes = kMapTileMaxBytes,
    int maxConcurrentFetches = kMapTileDefaultMaxConcurrentFetches,
    int maxTransientRetries = kMapTileDefaultMaxTransientRetries,
    this.retryDelay = kMapTileDefaultRetryDelay,
    http.Client? httpClient,
  })  : maxConcurrentFetches =
            maxConcurrentFetches < 1 ? 1 : maxConcurrentFetches,
        maxTransientRetries = maxTransientRetries < 0 ? 0 : maxTransientRetries,
        _nowUnix = nowUnix ?? _defaultUnixClock,
        _byteFetcher = byteFetcher,
        _ownsHttpClient = byteFetcher == null && httpClient == null,
        _httpClient = httpClient,
        _diskStore = isWeb
            ? null
            : platform_disk_store.createPlatformMapTileDiskStore(cacheDir);

  final bool tileProxyEnabled;
  final bool isWeb;
  final String? activeRelayHost;
  final String? platformLnurlDomain;
  final bool allowPlatformFallback;
  final String? cacheDir;
  final int maxCacheBytes;
  final int cacheTtlSecs;
  final int maxTileBytes;
  final int maxConcurrentFetches;
  final int maxTransientRetries;
  final Duration retryDelay;

  final MapUnixClock _nowUnix;
  final TileByteFetcher? _byteFetcher;
  final bool _ownsHttpClient;
  http.Client? _httpClient;
  final MapTileDiskStore? _diskStore;

  final Map<String, _CachedTileEntry> _cache = <String, _CachedTileEntry>{};
  int _cachedBytes = 0;

  bool _disposed = false;
  int _inFlightFetches = 0;
  final Queue<Completer<void>> _fetchWaitQueue = Queue<Completer<void>>();
  final Completer<void> _disposeCompleter = Completer<void>();
  final Set<Timer> _pendingRetryTimers = <Timer>{};

  /// Whether [dispose] has been called on this service instance.
  bool get isDisposed => _disposed;

  static int _defaultUnixClock() =>
      DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000;

  /// Strictly validates a public lowercase FQDN host with zero scheme, path,
  /// port, userinfo, whitespace, or private/IP literal forms (`SEC-ADR07-01`).
  static String? sanitizePinnedHost(String? rawHost) {
    if (rawHost == null) return null;
    final String clean = rawHost.trim().toLowerCase();
    if (clean.isEmpty ||
        clean.contains('/') ||
        clean.contains(':') ||
        clean.contains('@') ||
        clean.contains('?') ||
        clean.contains('#')) {
      return null;
    }
    if (!AppRuntimeFacade.isValidPublicFqdn(clean)) {
      return null;
    }
    return clean;
  }

  /// Strictly constructs the local tile URL template (`SEC-ADR07-01`).
  ///
  /// - Web (`isWeb == true`): strictly same-origin `'/tiles/{z}/{x}/{y}.png'`
  ///   when [tileProxyEnabled] is `true`; `null` when disabled (preserving strict
  ///   CSP `img-src 'self' data:` and `connect-src 'self' wss:`).
  /// - Native (`isWeb == false`): strictly `'https://<activeRelayHost>/tiles/{z}/{x}/{y}.png'`
  ///   when [tileProxyEnabled] is `true`, or optional platform fallback
  ///   `'https://<platformLnurlDomain>/tiles/{z}/{x}/{y}.png'` when
  ///   [allowPlatformFallback] is `true`.
  static String? resolveTileUrlTemplate({
    required bool tileProxyEnabled,
    required bool isWeb,
    String? activeRelayHost,
    String? platformLnurlDomain,
    bool allowPlatformFallback = false,
  }) {
    if (isWeb) {
      return tileProxyEnabled ? kMapTileRelativeTemplate : null;
    }
    if (tileProxyEnabled) {
      final String? host = sanitizePinnedHost(activeRelayHost);
      if (host == null) return null;
      return 'https://$host$kMapTileRelativeTemplate';
    }
    if (allowPlatformFallback) {
      final String? domain = sanitizePinnedHost(platformLnurlDomain);
      if (domain == null) return null;
      return 'https://$domain$kMapTileRelativeTemplate';
    }
    return null;
  }

  /// Validates that [z], [x], [y] are canonical Web Mercator tile coordinates
  /// within `z = 10..17` and constructs the concrete tile URL from [template].
  static String? buildConcreteTileUrl({
    required String template,
    required int z,
    required int x,
    required int y,
  }) {
    if (z < kMapMinZoom || z > kMapMaxZoom) return null;
    final int axisLimit = 1 << z;
    if (x < 0 || x >= axisLimit || y < 0 || y >= axisLimit) return null;

    if (template == kMapTileRelativeTemplate) {
      return '/tiles/$z/$x/$y.png';
    }
    if (!template.startsWith('https://') ||
        !template.endsWith(kMapTileRelativeTemplate)) {
      return null;
    }
    final String host = template.substring(
      'https://'.length,
      template.length - kMapTileRelativeTemplate.length,
    );
    final String? cleanHost = sanitizePinnedHost(host);
    if (cleanHost == null) return null;
    return 'https://$cleanHost/tiles/$z/$x/$y.png';
  }

  /// Verifies strict 8-byte PNG signature (`\x89PNG\r\n\x1a\n`) and `<= maxBytes`
  /// size cap (`256 KiB` default), rejecting HTML/SVG/XML/oversized payloads.
  static bool isValidPngTileBytes(
    Uint8List bytes, {
    int maxBytes = kMapTileMaxBytes,
  }) {
    if (bytes.length < kPngMagicBytes.length || bytes.length > maxBytes) {
      return false;
    }
    for (int i = 0; i < kPngMagicBytes.length; i++) {
      if (bytes[i] != kPngMagicBytes[i]) {
        return false;
      }
    }
    return true;
  }

  /// Resolved tile URL template for this service instance, or `null` when
  /// interactive map tiles are unavailable / disabled for this surface.
  String? get tileUrlTemplate => resolveTileUrlTemplate(
        tileProxyEnabled: tileProxyEnabled,
        isWeb: isWeb,
        activeRelayHost: activeRelayHost,
        platformLnurlDomain: platformLnurlDomain,
        allowPlatformFallback: allowPlatformFallback,
      );

  /// Current total bytes held in the native LRU cache (`0` on Web).
  int get cachedBytes => _cachedBytes;

  /// Current count of entries in the native LRU cache (`0` on Web).
  int get cachedEntryCount => _cache.length;

  /// Whether `(z, x, y)` currently resides in the local cache index.
  bool containsCachedTile(int z, int x, int y) =>
      _cache.containsKey('$z/$x/$y');

  /// Fetches and validates tile `(z, x, y)` using the locally pinned template.
  ///
  /// On native (`!isWeb`), enforces `7 d` TTL + `25 MiB` LRU cache (backed by
  /// [cacheDir] when configured). On Web (`isWeb`), bypasses local persistence
  /// completely (`0` IndexedDB/localStorage writes) and validates fetched bytes.
  Future<Uint8List?> fetchTileBytes(int z, int x, int y) async {
    if (_disposed) return null;
    final String? template = tileUrlTemplate;
    if (template == null) return null;
    final String? url = buildConcreteTileUrl(
      template: template,
      z: z,
      x: x,
      y: y,
    );
    if (url == null) return null;

    final _TileCacheKey key = _TileCacheKey(z, x, y);
    final int now = _nowUnix();

    if (!isWeb) {
      final _CachedTileEntry? existing = _cache[key.storageKey];
      if (existing != null) {
        if (now - existing.cachedAtUnix < cacheTtlSecs) {
          existing.lastAccessedAtUnix = now;
          return existing.bytes;
        }
        await _evictEntry(existing);
      } else if (_diskStore != null) {
        final Uint8List? diskBytes = await _diskStore.readTile(z, x, y);
        if (_disposed) return null;
        if (diskBytes != null &&
            isValidPngTileBytes(diskBytes, maxBytes: maxTileBytes)) {
          await _storeInCache(key, diskBytes, now, writeDisk: false);
          return diskBytes;
        }
      }
    }

    if (!await _acquireFetchSlot()) {
      return null;
    }

    Uint8List? fetched;
    try {
      if (_disposed) return null;
      fetched = _byteFetcher != null
          ? await _byteFetcher(url)
          : await _defaultFetchTileBytes(url);
    } on Object {
      return null;
    } finally {
      _releaseFetchSlot();
    }

    if (_disposed ||
        fetched == null ||
        !isValidPngTileBytes(fetched, maxBytes: maxTileBytes)) {
      return null;
    }

    if (!isWeb) {
      await _storeInCache(key, fetched, now, writeDisk: true);
    }
    return fetched;
  }

  Future<bool> _acquireFetchSlot() async {
    if (_disposed) return false;
    if (_inFlightFetches < maxConcurrentFetches) {
      _inFlightFetches++;
      return true;
    }
    final Completer<void> waiter = Completer<void>();
    _fetchWaitQueue.addLast(waiter);
    await waiter.future;
    return !_disposed;
  }

  void _releaseFetchSlot() {
    while (_fetchWaitQueue.isNotEmpty) {
      final Completer<void> next = _fetchWaitQueue.removeFirst();
      if (!next.isCompleted) {
        if (_disposed) {
          next.complete();
        } else {
          next.complete();
          return;
        }
      }
    }
    if (_inFlightFetches > 0) {
      _inFlightFetches--;
    }
  }

  Future<void> _waitRetryDelay(Duration duration) {
    if (_disposed || duration <= Duration.zero) {
      return Future<void>.value();
    }
    final Completer<void> completer = Completer<void>();
    late final Timer timer;
    timer = Timer(duration, () {
      _pendingRetryTimers.remove(timer);
      if (!completer.isCompleted) {
        completer.complete();
      }
    });
    _pendingRetryTimers.add(timer);
    _disposeCompleter.future.then((_) {
      if (timer.isActive) {
        timer.cancel();
      }
      _pendingRetryTimers.remove(timer);
      if (!completer.isCompleted) {
        completer.complete();
      }
    });
    return completer.future;
  }

  Future<void> _storeInCache(
    _TileCacheKey key,
    Uint8List bytes,
    int now, {
    required bool writeDisk,
  }) async {
    if (maxCacheBytes <= 0 || bytes.length > maxCacheBytes) {
      return;
    }
    final _CachedTileEntry? prior = _cache.remove(key.storageKey);
    if (prior != null) {
      _cachedBytes -= prior.byteLength;
    }

    while (_cachedBytes + bytes.length > maxCacheBytes && _cache.isNotEmpty) {
      _CachedTileEntry? victim;
      for (final _CachedTileEntry candidate in _cache.values) {
        if (victim == null ||
            candidate.lastAccessedAtUnix < victim.lastAccessedAtUnix ||
            (candidate.lastAccessedAtUnix == victim.lastAccessedAtUnix &&
                candidate.key.compareTo(victim.key) < 0)) {
          victim = candidate;
        }
      }
      if (victim == null) break;
      await _evictEntry(victim);
    }

    final _CachedTileEntry entry = _CachedTileEntry(
      key: key,
      bytes: bytes,
      cachedAtUnix: now,
      lastAccessedAtUnix: now,
    );
    _cache[key.storageKey] = entry;
    _cachedBytes += entry.byteLength;
    if (writeDisk && _diskStore != null) {
      await _diskStore.writeTile(key.z, key.x, key.y, bytes);
    }
  }

  Future<void> _evictEntry(_CachedTileEntry entry) async {
    final _CachedTileEntry? removed = _cache.remove(entry.key.storageKey);
    if (removed != null) {
      _cachedBytes -= removed.byteLength;
      if (_cachedBytes < 0) _cachedBytes = 0;
    }
    if (_diskStore != null) {
      await _diskStore.deleteTile(entry.key.z, entry.key.x, entry.key.y);
    }
  }

  Future<Uint8List?> _defaultFetchTileBytes(String url) async {
    final Uri? uri = Uri.tryParse(url);
    if (uri == null || _disposed) return null;

    final int totalAttempts = maxTransientRetries + 1;
    for (int attempt = 0; attempt < totalAttempts; attempt++) {
      if (_disposed) return null;
      final http.Client client = _httpClient ??= http.Client();

      final http.Request request = http.Request('GET', uri)
        ..followRedirects = false
        ..maxRedirects = 0;
      if (!isWeb) {
        request.headers['User-Agent'] =
            'KijijiClient/0.1.0 (org.kijiji.community)';
      }

      final http.StreamedResponse response =
          await client.send(request).timeout(const Duration(seconds: 10));
      if (response.statusCode == 429 || response.statusCode == 503) {
        await response.stream.drain<void>();
        if (_disposed || attempt + 1 >= totalAttempts) {
          return null;
        }
        await _waitRetryDelay(retryDelay * (attempt + 1));
        continue;
      }
      if (response.statusCode != 200) {
        await response.stream.drain<void>();
        return null;
      }
      final int? contentLength = response.contentLength;
      if (contentLength != null && contentLength > maxTileBytes) {
        await response.stream.drain<void>();
        return null;
      }

      final BytesBuilder builder = BytesBuilder(copy: false);
      await for (final List<int> chunk in response.stream) {
        if (_disposed) return null;
        if (builder.length + chunk.length > maxTileBytes) {
          return null;
        }
        builder.add(chunk);
      }
      return builder.takeBytes();
    }
    return null;
  }

  /// Creates the [TileProvider] for [TileLayer], honoring [override] first.
  TileProvider createTileProvider({TileProvider? override}) {
    if (override != null) return override;
    return KijijiMapTileProvider(service: this);
  }

  void dispose() {
    if (_disposed) return;
    _disposed = true;
    if (!_disposeCompleter.isCompleted) {
      _disposeCompleter.complete();
    }
    for (final Timer timer in List<Timer>.of(_pendingRetryTimers)) {
      if (timer.isActive) {
        timer.cancel();
      }
    }
    _pendingRetryTimers.clear();
    while (_fetchWaitQueue.isNotEmpty) {
      final Completer<void> waiter = _fetchWaitQueue.removeFirst();
      if (!waiter.isCompleted) {
        waiter.complete();
      }
    }
    if (_ownsHttpClient) {
      _httpClient?.close();
    }
  }
}

/// Offline deterministic [TileProvider] returning a static 67-byte 1x1
/// transparent PNG synchronously via [MemoryImage] (`ADR-0007` §4.5 #1).
///
/// Makes `0` HTTP, DNS, or socket calls — guaranteeing `0`-flake offline
/// `flutter test --no-pub` execution across all map widget tests.
class OfflineTransparentTileProvider extends TileProvider {
  OfflineTransparentTileProvider({super.headers});

  final List<TileCoordinates> _requestedCoordinates = <TileCoordinates>[];

  int get requestCount => _requestedCoordinates.length;

  List<TileCoordinates> get requestedCoordinates =>
      List<TileCoordinates>.unmodifiable(_requestedCoordinates);

  @override
  ImageProvider<Object> getImage(
    TileCoordinates coordinates,
    TileLayer options,
  ) {
    _requestedCoordinates.add(coordinates);
    return MemoryImage(kTransparent1x1PngBytes);
  }
}

/// Live [TileProvider] backed by [MapTileService] (strict local URL pinning,
/// PNG magic + 256 KiB cap, and bounded native LRU cache).
class KijijiMapTileProvider extends TileProvider {
  KijijiMapTileProvider({
    required this.service,
    super.headers,
  });

  final MapTileService service;

  @override
  ImageProvider<Object> getImage(
    TileCoordinates coordinates,
    TileLayer options,
  ) {
    return _KijijiTileImageProvider(
      service: service,
      z: coordinates.z,
      x: coordinates.x,
      y: coordinates.y,
    );
  }
}

@immutable
class _KijijiTileImageProvider extends ImageProvider<_KijijiTileImageProvider> {
  const _KijijiTileImageProvider({
    required this.service,
    required this.z,
    required this.x,
    required this.y,
  });

  final MapTileService service;
  final int z;
  final int x;
  final int y;

  @override
  ImageStreamCompleter loadImage(
    _KijijiTileImageProvider key,
    ImageDecoderCallback decode,
  ) {
    return MultiFrameImageStreamCompleter(
      codec: _loadAsync(key, decode),
      scale: 1.0,
      debugLabel: 'KijijiTile($z/$x/$y)',
    );
  }

  Future<ui.Codec> _loadAsync(
    _KijijiTileImageProvider key,
    ImageDecoderCallback decode,
  ) async {
    final Uint8List? bytes = await service.fetchTileBytes(z, x, y);
    if (bytes == null) {
      scheduleMicrotask(() => PaintingBinding.instance.imageCache.evict(key));
      final ui.ImmutableBuffer fallback =
          await ui.ImmutableBuffer.fromUint8List(kTransparent1x1PngBytes);
      return decode(fallback);
    }
    try {
      final ui.ImmutableBuffer buffer =
          await ui.ImmutableBuffer.fromUint8List(bytes);
      return await decode(buffer);
    } on Object {
      scheduleMicrotask(() => PaintingBinding.instance.imageCache.evict(key));
      final ui.ImmutableBuffer fallback =
          await ui.ImmutableBuffer.fromUint8List(kTransparent1x1PngBytes);
      return decode(fallback);
    }
  }

  @override
  Future<_KijijiTileImageProvider> obtainKey(
    ImageConfiguration configuration,
  ) =>
      SynchronousFuture<_KijijiTileImageProvider>(this);

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is _KijijiTileImageProvider &&
          identical(service, other.service) &&
          z == other.z &&
          x == other.x &&
          y == other.y);

  @override
  int get hashCode => Object.hash(identityHashCode(service), z, x, y);
}
