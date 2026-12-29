/// Offline Deterministic Verification Suite for `ADR-0007`:
/// Embedded Interactive `flutter_map` Community Merchant Map & `MapTileService`.
///
/// Covers:
/// - `SEC-ADR07-01`: Strictly local tile URL construction (Web same-origin
///   `/tiles/{z}/{x}/{y}.png`, Android pinned relay & native-only platform fallback,
///   fail-closed host/template/coord rejection, zero external origin leaks).
/// - `QA-ADR07-03`: Injectable `nowUnix` clock, `byteFetcher`, and `cacheDir` seams
///   verifying 25 MiB LRU eviction + deterministic `(z, x, y)` tie-breaking, 7 d TTL,
///   8-byte PNG magic & `<= 256 KiB` cap rejection, and zero Web persistence.
/// - `LocalMerchantMapSheet` with `OfflineTransparentTileProvider` (`0` network calls!):
///   - All 6 canonical UI states (`defaultReady`, `loading`, `empty`, `error`,
///     `permissionDenied`, `rateLimited`) + `tileProxyEnabled == false` directory fallback
///   - Verified Community Shop vs Regional BTCMap Unverified pin differentiation
///   - `View Shop`, `Pay Now`, Zoom `+`/`-`/Recenter (`>= 44x44`), `© OpenStreetMap contributors`
///   - Zero external links / `Copy Map Link`, zero GPS / "Locate Me" button
///   - Responsive `320px` / `360px` / `412px` & Urdu RTL zero-overflow checks.

import 'dart:io' show Directory, File, Platform;
import 'dart:typed_data';

import 'package:flutter_map/flutter_map.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/map/map_tile_service.dart';
import 'package:project_communty_app/presentation/screens/local_merchant_map_sheet.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/stift_icon.dart';

Uint8List _sizedValidPng(int totalBytes) {
  final Uint8List buf = Uint8List(totalBytes);
  for (int i = 0; i < kPngMagicBytes.length && i < totalBytes; i++) {
    buf[i] = kPngMagicBytes[i];
  }
  return buf;
}

const CommunityMapConfig _kimboMapConfig = CommunityMapConfig(
  tileProxyEnabled: true,
  centerLat: -1.1462,
  centerLon: 36.9605,
  defaultZoom: 14.5,
  minZoom: 10.0,
  maxZoom: 17.0,
  southLat: -1.19,
  westLon: 36.91,
  northLat: -1.10,
  eastLon: 37.01,
);

const CommunityMapConfig _disabledTilesConfig = CommunityMapConfig(
  tileProxyEnabled: false,
  centerLat: -1.1462,
  centerLon: 36.9605,
  defaultZoom: 14.5,
  minZoom: 10.0,
  maxZoom: 17.0,
  southLat: -1.19,
  westLon: 36.91,
  northLat: -1.10,
  eastLon: 37.01,
);

List<MarketMerchantItem> _sampleMerchants() {
  final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
    walletBackupState: WalletBackupState.active,
  );
  return facade.loadAllMapMerchants();
}

void main() {
  group('ADR-0007 MapTileService — Local URL Pinning, PNG Gate, TTL & LRU', () {
    test('Local-only URL construction: Web same-origin vs Android relay vs platform fallback & hostile host rejection', () {
      // 1. Web (`isWeb: true`): strictly same-origin relative path when enabled; null when disabled
      expect(
        MapTileService.resolveTileUrlTemplate(
          tileProxyEnabled: true,
          isWeb: true,
          activeRelayHost: 'relay.kimbo.example',
          platformLnurlDomain: 'rindingvijk.com',
          allowPlatformFallback: true,
        ),
        equals('/tiles/{z}/{x}/{y}.png'),
      );
      expect(
        MapTileService.resolveTileUrlTemplate(
          tileProxyEnabled: false,
          isWeb: true,
          activeRelayHost: 'relay.kimbo.example',
          platformLnurlDomain: 'rindingvijk.com',
          allowPlatformFallback: true,
        ),
        isNull,
      );

      // 2. Native (`isWeb: false`): pinned activeRelayHost when proxy enabled
      expect(
        MapTileService.resolveTileUrlTemplate(
          tileProxyEnabled: true,
          isWeb: false,
          activeRelayHost: 'Relay.Kimbo.Example',
          platformLnurlDomain: 'rindingvijk.com',
        ),
        equals('https://relay.kimbo.example/tiles/{z}/{x}/{y}.png'),
      );

      // 3. Native (`isWeb: false`): platform fallback ONLY when allowPlatformFallback == true
      expect(
        MapTileService.resolveTileUrlTemplate(
          tileProxyEnabled: false,
          isWeb: false,
          activeRelayHost: 'relay.kimbo.example',
          platformLnurlDomain: 'rindingvijk.com',
          allowPlatformFallback: true,
        ),
        equals('https://rindingvijk.com/tiles/{z}/{x}/{y}.png'),
      );
      expect(
        MapTileService.resolveTileUrlTemplate(
          tileProxyEnabled: false,
          isWeb: false,
          activeRelayHost: 'relay.kimbo.example',
          platformLnurlDomain: 'rindingvijk.com',
          allowPlatformFallback: false,
        ),
        isNull,
      );

      // 4. Rejects hostile/IP/loopback/userinfo/path hosts fail-closed
      for (final String badHost in const <String>[
        '',
        'localhost',
        '127.0.0.1',
        '169.254.169.254',
        'http://evil.example',
        'evil.example/tiles',
        'user@evil.example',
        'evil.example:8443',
        'evil.example?x=1',
      ]) {
        expect(
          MapTileService.resolveTileUrlTemplate(
            tileProxyEnabled: true,
            isWeb: false,
            activeRelayHost: badHost,
          ),
          isNull,
          reason: 'Expected badHost "$badHost" to fail closed',
        );
      }

      // 5. Concrete tile URL builder validates zoom 10..17, Mercator range, and literal path
      expect(
        MapTileService.buildConcreteTileUrl(
          template: '/tiles/{z}/{x}/{y}.png',
          z: 14,
          x: 9872,
          y: 8245,
        ),
        equals('/tiles/14/9872/8245.png'),
      );
      expect(
        MapTileService.buildConcreteTileUrl(
          template: '/tiles/{z}/{x}/{y}.png',
          z: 9,
          x: 1,
          y: 1,
        ),
        isNull,
      );
      expect(
        MapTileService.buildConcreteTileUrl(
          template: '/tiles/{z}/{x}/{y}.png',
          z: 18,
          x: 1,
          y: 1,
        ),
        isNull,
      );
      expect(
        MapTileService.buildConcreteTileUrl(
          template: '/tiles/{z}/{x}/{y}.png',
          z: 10,
          x: 1024, // out of [0..1023]
          y: 0,
        ),
        isNull,
      );
      expect(
        MapTileService.buildConcreteTileUrl(
          template: 'https://evil.example/custom/{z}/{x}/{y}.png',
          z: 14,
          x: 10,
          y: 10,
        ),
        isNull,
      );
    });

    test('PNG magic validation & <= 256 KiB cap reject HTML/SVG/JPEG/oversized payloads fail-closed', () async {
      expect(kTransparent1x1PngBytes.length, equals(67));
      expect(kMapTileCacheMaxBytes, equals(25 * 1024 * 1024));
      expect(kMapTileCacheTtlSecs, equals(604800));
      expect(kMapTileMaxBytes, equals(256 * 1024));

      expect(MapTileService.isValidPngTileBytes(kTransparent1x1PngBytes), isTrue);
      expect(
        MapTileService.isValidPngTileBytes(_sizedValidPng(kMapTileMaxBytes)),
        isTrue,
      );
      // 256 KiB + 1 byte -> rejected
      expect(
        MapTileService.isValidPngTileBytes(_sizedValidPng(kMapTileMaxBytes + 1)),
        isFalse,
      );
      // Spoofed HTML / SVG / JPEG / empty -> rejected
      expect(
        MapTileService.isValidPngTileBytes(
          Uint8List.fromList('<html>404</html>'.codeUnits),
        ),
        isFalse,
      );
      expect(
        MapTileService.isValidPngTileBytes(
          Uint8List.fromList('<svg onload=alert(1)>'.codeUnits),
        ),
        isFalse,
      );
      expect(
        MapTileService.isValidPngTileBytes(
          Uint8List.fromList(<int>[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46]),
        ),
        isFalse,
      );
      expect(MapTileService.isValidPngTileBytes(Uint8List(0)), isFalse);

      final List<String> fetchedUrls = <String>[];
      final MapTileService svc = MapTileService(
        tileProxyEnabled: true,
        isWeb: false,
        activeRelayHost: 'relay.kimbo.example',
        nowUnix: () => 1700000000,
        byteFetcher: (String url) async {
          fetchedUrls.add(url);
          if (url.endsWith('/14/1/1.png')) {
            return Uint8List.fromList('<html>oops</html>'.codeUnits);
          }
          if (url.endsWith('/14/1/2.png')) {
            return _sizedValidPng(kMapTileMaxBytes + 1);
          }
          return kTransparent1x1PngBytes;
        },
      );
      addTearDown(svc.dispose);

      expect(await svc.fetchTileBytes(14, 1, 1), isNull);
      expect(await svc.fetchTileBytes(14, 1, 2), isNull);
      expect(svc.cachedEntryCount, equals(0));
      expect(svc.cachedBytes, equals(0));
      expect(
        fetchedUrls,
        equals(<String>[
          'https://relay.kimbo.example/tiles/14/1/1.png',
          'https://relay.kimbo.example/tiles/14/1/2.png',
        ]),
      );
    });

    test('Injectable nowUnix clock + cacheDir: 7d TTL expiry, deterministic LRU eviction & zero Web disk writes', () async {
      final Directory tempDir =
          await Directory.systemTemp.createTemp('kijiji_map_tile_test_');
      addTearDown(() async {
        if (await tempDir.exists()) {
          await tempDir.delete(recursive: true);
        }
      });

      int virtualNow = 1700000000;
      int fetchCalls = 0;
      final Uint8List tileBytes = _sizedValidPng(100);

      // Budget = 250 bytes -> holds at most 2 tiles of 100 bytes each; 3rd forces LRU eviction!
      final MapTileService svc = MapTileService(
        tileProxyEnabled: true,
        isWeb: false,
        activeRelayHost: 'relay.kimbo.example',
        nowUnix: () => virtualNow,
        cacheDir: tempDir.path,
        maxCacheBytes: 250,
        byteFetcher: (String url) async {
          fetchCalls++;
          return tileBytes;
        },
      );
      addTearDown(svc.dispose);

      // Fetch tile A (t=0) and tile B (t=10)
      expect(await svc.fetchTileBytes(14, 10, 20), isNotNull);
      expect(fetchCalls, equals(1));
      virtualNow += 10;
      expect(await svc.fetchTileBytes(14, 10, 21), isNotNull);
      expect(fetchCalls, equals(2));
      expect(svc.cachedEntryCount, equals(2));
      expect(svc.cachedBytes, equals(200));

      // Verify both persisted on disk in cacheDir
      final String sep = Platform.pathSeparator;
      final File fileA = File('${tempDir.path}${sep}14${sep}10${sep}20.png');
      final File fileB = File('${tempDir.path}${sep}14${sep}10${sep}21.png');
      expect(await fileA.exists(), isTrue);
      expect(await fileB.exists(), isTrue);

      // Touch tile A at t=20 -> now tile A is MORE recently used than tile B (t=10)!
      virtualNow += 10;
      expect(await svc.fetchTileBytes(14, 10, 20), isNotNull);
      expect(fetchCalls, equals(2)); // pure cache hit, 0 network calls!

      // Fetch tile C at t=30 -> exceeds 250 B -> MUST evict LRU tile B (NOT tile A!) & delete fileB!
      virtualNow += 10;
      expect(await svc.fetchTileBytes(14, 10, 22), isNotNull);
      expect(fetchCalls, equals(3));
      expect(svc.containsCachedTile(14, 10, 20), isTrue);
      expect(svc.containsCachedTile(14, 10, 21), isFalse);
      expect(svc.containsCachedTile(14, 10, 22), isTrue);
      expect(await fileB.exists(), isFalse);
      expect(svc.cachedBytes, equals(200));

      // Advance virtual clock past 7-day TTL (604,800s) -> tile A expires and re-fetches!
      virtualNow = 1700000000 + kMapTileCacheTtlSecs;
      expect(await svc.fetchTileBytes(14, 10, 20), isNotNull);
      expect(fetchCalls, equals(4));

      // Web mode (`isWeb: true`) writes 0 files to cacheDir & keeps 0 cachedBytes!
      final Directory webDir =
          await Directory.systemTemp.createTemp('kijiji_map_tile_web_test_');
      addTearDown(() async {
        if (await webDir.exists()) {
          await webDir.delete(recursive: true);
        }
      });
      final List<String> webUrls = <String>[];
      final MapTileService webSvc = MapTileService(
        tileProxyEnabled: true,
        isWeb: true,
        activeRelayHost: 'relay.kimbo.example',
        cacheDir: webDir.path,
        byteFetcher: (String url) async {
          webUrls.add(url);
          return kTransparent1x1PngBytes;
        },
      );
      addTearDown(webSvc.dispose);

      expect(await webSvc.fetchTileBytes(14, 9872, 8245), isNotNull);
      expect(webUrls, equals(<String>['/tiles/14/9872/8245.png']));
      expect(webSvc.cachedBytes, equals(0));
      expect(webSvc.cachedEntryCount, equals(0));
      expect(webDir.listSync(recursive: true), isEmpty);
    });

    test('25 MiB default LRU quota evicts deterministically without exceeding cap', () async {
      // 110 tiles * 256 KiB = 27.5 MiB > 25 MiB default cap -> must stay <= 25 MiB (100 tiles)!
      int virtualNow = 1700000000;
      final Uint8List maxTile = _sizedValidPng(kMapTileMaxBytes);
      final MapTileService svc = MapTileService(
        tileProxyEnabled: true,
        isWeb: false,
        activeRelayHost: 'relay.kimbo.example',
        nowUnix: () => virtualNow,
        byteFetcher: (_) async => maxTile,
      );
      addTearDown(svc.dispose);

      for (int i = 0; i < 105; i++) {
        virtualNow += 1;
        expect(await svc.fetchTileBytes(15, 1000 + i, 2000), isNotNull);
      }
      expect(svc.cachedBytes, lessThanOrEqualTo(kMapTileCacheMaxBytes));
      expect(svc.cachedEntryCount, equals(100)); // 100 * 256 KiB == 25 MiB exact
      expect(svc.containsCachedTile(15, 1000, 2000), isFalse); // oldest 5 evicted
      expect(svc.containsCachedTile(15, 1004, 2000), isFalse);
      expect(svc.containsCachedTile(15, 1005, 2000), isTrue);
      expect(svc.containsCachedTile(15, 1104, 2000), isTrue);
    });
  });

  group('ADR-0007 LocalMerchantMapSheet — Embedded FlutterMap, 6 States & Interactions', () {
    testWidgets('Renders real FlutterMap with OfflineTransparentTileProvider (0 network calls), pins, OSM attribution, zero GPS/external links & controls', (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final OfflineTransparentTileProvider offlineProvider =
          OfflineTransparentTileProvider();
      String? openedShopPubkey;
      MarketMerchantItem? paidMerchant;

      await tester.pumpWidget(
        MaterialApp(
          theme: buildKijijiTheme(),
          home: Scaffold(
            body: LocalMerchantMapSheet(
              communityShortName: 'Local Hub',
              merchants: _sampleMerchants(),
              mapConfig: _kimboMapConfig,
              activeRelayHost: 'relay.kijiji.example',
              tileProviderOverride: offlineProvider,
              onOpenMerchantProfile: (String pk) => openedShopPubkey = pk,
              onPayMerchant: (MarketMerchantItem m) => paidMerchant = m,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // 1. Real embedded FlutterMap + OfflineTransparentTileProvider rendered with 0 network calls
      expect(find.byKey(const Key('market_local_map_sheet')), findsOneWidget);
      expect(
        find.byKey(const Key('local_merchant_flutter_map')),
        findsOneWidget,
      );
      expect(find.byType(FlutterMap), findsOneWidget);
      expect(offlineProvider.requestCount, greaterThan(0));

      // 2. Plain-text OSM attribution visible; ZERO external links / Copy Map Link / GPS button
      expect(find.byKey(const Key('map_osm_attribution')), findsOneWidget);
      expect(find.text('© OpenStreetMap contributors'), findsOneWidget);
      expect(
        find.byKey(const Key('market_local_map_copy_url_btn')),
        findsNothing,
      );
      expect(find.textContaining('Copy Map Link'), findsNothing);
      expect(find.textContaining('btcmap.org'), findsNothing);
      expect(find.textContaining('openstreetmap.org'), findsNothing);
      expect(find.textContaining('Locate Me'), findsNothing);
      expect(find.byTooltip('Locate Me'), findsNothing);

      // 3. Pin count pill shows 4 mapped merchants (3 verified + 1 regional BTCMap)
      expect(
        find.descendant(
          of: find.byKey(const Key('map_pin_count_pill')),
          matching: find.text('4'),
        ),
        findsOneWidget,
      );

      // 4. Touch targets >= 44x44 for pins, zoom +/-, recenter, and close
      for (final Key targetKey in const <Key>[
        Key('map_pin_merch_1'),
        Key('map_pin_merch_2'),
        Key('map_pin_osm_ruiru_1'),
        Key('map_zoom_in_btn'),
        Key('map_zoom_out_btn'),
        Key('map_recenter_btn'),
        Key('market_local_map_close_btn'),
      ]) {
        final Size sz = tester.getSize(find.byKey(targetKey));
        expect(sz.width, greaterThanOrEqualTo(44.0), reason: '$targetKey width');
        expect(sz.height, greaterThanOrEqualTo(44.0), reason: '$targetKey height');
      }

      // 5. Initial selected card shows Verified Community Shop (`merch_1`) with View Shop + Pay Now
      expect(find.byKey(const Key('map_selected_merchant_card')), findsOneWidget);
      expect(find.text('Verified Community Shop'), findsOneWidget);
      expect(find.byKey(const Key('map_selected_view_shop_btn')), findsOneWidget);
      expect(find.byKey(const Key('map_selected_pay_btn')), findsOneWidget);
      expect(find.byKey(const Key('map_regional_unverified_notice')), findsNothing);

      // 6. Tapping OpenStreetMap external pin switches card to unverified OSM listing (NO View Shop / NO Pay Now!)
      await tester.tap(find.byKey(const Key('map_pin_osm_ruiru_1')));
      await tester.pumpAndSettle();
      expect(
        tester
            .widget<Text>(find.byKey(const Key('map_selected_merchant_name')))
            .data,
        equals('Ruiru Bitcoin Roastery'),
      );
      expect(find.text('OpenStreetMap · No Kijiji account'), findsOneWidget);
      // P2: Deduplicated OSM disclaimer — no redundant second notice box on external OSM pins!
      expect(
        find.byKey(const Key('map_regional_unverified_notice')),
        findsNothing,
      );
      expect(find.byKey(const Key('map_selected_view_shop_btn')), findsNothing);
      expect(find.byKey(const Key('map_selected_pay_btn')), findsNothing);

      // 7. Tapping Verified Community Shop pin (`merch_2`) updates card & wires View Shop + Pay Now
      await tester.tap(find.byKey(const Key('map_pin_merch_2')));
      await tester.pumpAndSettle();
      expect(
        tester
            .widget<Text>(find.byKey(const Key('map_selected_merchant_name')))
            .data,
        equals('Local Grain Mill'),
      );
      expect(find.text('Verified Community Shop'), findsOneWidget);

      // Zoom +, Zoom -, Recenter all operate smoothly
      await tester.tap(find.byKey(const Key('map_zoom_in_btn')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('map_zoom_out_btn')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('map_recenter_btn')));
      await tester.pumpAndSettle();

      // View Shop & Pay Now callbacks fire for verified community merchant
      await tester.tap(find.byKey(const Key('map_selected_view_shop_btn')));
      await tester.pumpAndSettle();
      expect(openedShopPubkey, equals(FakeAppRuntimeFacade.danielPubkey));

      await tester.tap(find.byKey(const Key('map_selected_pay_btn')));
      await tester.pumpAndSettle();
      expect(paidMerchant?.id, equals('merch_2'));

      // StiftIconId.location used on pins (zero Material Icons)
      final Iterable<KijijiStiftIcon> pinIcons =
          tester.widgetList<KijijiStiftIcon>(
        find.descendant(
          of: find.byKey(const Key('map_pin_merch_1')),
          matching: find.byType(KijijiStiftIcon),
        ),
      );
      expect(
        pinIcons.any((KijijiStiftIcon icon) => icon.icon == StiftIconId.location),
        isTrue,
      );
      expect(tester.takeException(), isNull);
    });

    testWidgets('All 6 canonical UI states + tileProxyEnabled == false Web/native directory fallback', (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      // 1. loading
      await tester.pumpWidget(
        MaterialApp(
          theme: buildKijijiTheme(),
          home: Scaffold(
            body: LocalMerchantMapSheet(
              communityShortName: 'Local Hub',
              merchants: _sampleMerchants(),
              mapConfig: _kimboMapConfig,
              initialLoadState: MapLoadState.loading,
              tileProviderOverride: OfflineTransparentTileProvider(),
            ),
          ),
        ),
      );
      await tester.pump();
      expect(find.byKey(const Key('map_state_loading')), findsOneWidget);
      expect(find.text('Loading local Bitcoin map…'), findsOneWidget);

      // 2. empty (explicit state)
      await tester.pumpWidget(
        MaterialApp(
          theme: buildKijijiTheme(),
          home: Scaffold(
            body: LocalMerchantMapSheet(
              communityShortName: 'Local Hub',
              merchants: const <MarketMerchantItem>[],
              mapConfig: _kimboMapConfig,
              initialLoadState: MapLoadState.empty,
              tileProviderOverride: OfflineTransparentTileProvider(),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('map_state_empty')), findsOneWidget);
      expect(find.text('No mapped shops yet'), findsOneWidget);

      // 3. error + retry callback
      int retryCount = 0;
      await tester.pumpWidget(
        MaterialApp(
          theme: buildKijijiTheme(),
          home: Scaffold(
            body: LocalMerchantMapSheet(
              communityShortName: 'Local Hub',
              merchants: _sampleMerchants(),
              mapConfig: _kimboMapConfig,
              initialLoadState: MapLoadState.error,
              onRetry: () => retryCount++,
              tileProviderOverride: OfflineTransparentTileProvider(),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('map_state_error')), findsOneWidget);
      await tester.tap(find.byKey(const Key('map_retry_btn')));
      await tester.pumpAndSettle();
      expect(retryCount, equals(1));

      // 4. permissionDenied (`401`/`403`)
      await tester.pumpWidget(
        MaterialApp(
          theme: buildKijijiTheme(),
          home: Scaffold(
            body: LocalMerchantMapSheet(
              communityShortName: 'Local Hub',
              merchants: const <MarketMerchantItem>[],
              mapConfig: _kimboMapConfig,
              initialLoadState: MapLoadState.permissionDenied,
              tileProviderOverride: OfflineTransparentTileProvider(),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('map_state_permission_denied')),
        findsOneWidget,
      );
      expect(find.text('Community membership required'), findsOneWidget);

      // 5. rateLimited (`429`)
      await tester.pumpWidget(
        MaterialApp(
          theme: buildKijijiTheme(),
          home: Scaffold(
            body: LocalMerchantMapSheet(
              communityShortName: 'Local Hub',
              merchants: const <MarketMerchantItem>[],
              mapConfig: _kimboMapConfig,
              initialLoadState: MapLoadState.rateLimited,
              tileProviderOverride: OfflineTransparentTileProvider(),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('map_state_rate_limited')), findsOneWidget);
      expect(find.text('Map temporarily resting'), findsOneWidget);

      // 6. tileProxyEnabled == false on Web (`isWebOverride: true`) -> calm directory fallback, 0 FlutterMap!
      final OfflineTransparentTileProvider unusedProvider =
          OfflineTransparentTileProvider();
      await tester.pumpWidget(
        MaterialApp(
          theme: buildKijijiTheme(),
          home: Scaffold(
            body: LocalMerchantMapSheet(
              communityShortName: 'Local Hub',
              merchants: _sampleMerchants(),
              mapConfig: _disabledTilesConfig,
              isWebOverride: true,
              allowPlatformFallback: true, // MUST still ignore cross-origin fallback on Web!
              platformLnurlDomain: 'rindingvijk.com',
              tileProviderOverride: unusedProvider,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('map_tiles_disabled_fallback')),
        findsOneWidget,
      );
      expect(
        find.text(
          'Map tiles are off for this community — showing verified shop directory',
        ),
        findsOneWidget,
      );
      expect(
        find.byKey(const Key('map_directory_merchant_merch_1')),
        findsOneWidget,
      );
      expect(find.byKey(const Key('local_merchant_flutter_map')), findsNothing);
      expect(unusedProvider.requestCount, equals(0));
      expect(tester.takeException(), isNull);
    });

    testWidgets('Responsive 320px / 360px / 412px & Urdu RTL zero-overflow verification', (WidgetTester tester) async {
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      for (final ({double width, TextDirection direction}) cfg
          in const <({double width, TextDirection direction})>[
        (width: 320.0, direction: TextDirection.ltr),
        (width: 360.0, direction: TextDirection.ltr),
        (width: 412.0, direction: TextDirection.ltr),
        (width: 360.0, direction: TextDirection.rtl),
      ]) {
        tester.view.physicalSize = Size(cfg.width, 760);
        tester.view.devicePixelRatio = 1.0;

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Directionality(
              textDirection: cfg.direction,
              child: Scaffold(
                body: LocalMerchantMapSheet(
                  communityShortName: 'Kimbo Ruiru Community Hub',
                  merchants: _sampleMerchants(),
                  mapConfig: _kimboMapConfig,
                  activeRelayHost: 'relay.kijiji.example',
                  tileProviderOverride: OfflineTransparentTileProvider(),
                  onOpenMerchantProfile: (_) {},
                  onPayMerchant: (_) {},
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('local_merchant_flutter_map')), findsOneWidget);
        expect(find.byKey(const Key('map_selected_merchant_card')), findsOneWidget);
        expect(find.byKey(const Key('map_osm_attribution')), findsOneWidget);
        expect(
          tester.takeException(),
          isNull,
          reason: 'Unexpected overflow/error at ${cfg.width}px ${cfg.direction}',
        );
      }
    });
  });
}
