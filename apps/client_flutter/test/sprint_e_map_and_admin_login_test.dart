/// Sprint E Verification Suite (`ADR-0007` §9 Amendment 1 & `ADR-0006` §12 Amendment 5):
/// 1. Always-visible OpenStreetMap sheet even at 0 pins, strict `CameraConstraint.contain`
///    pan/zoom lock, minZoom `-` button disablement, and dynamic radius header badge.
/// 2. Pure OpenStreetMap merchant metadata parity (`neighborhood`, `opening_hours`,
///    `accepts_lightning`, `accepts_onchain`, `source: "osm_external"` + legacy alias)
///    and ZERO user-facing `"BTCMap"` branding.
/// 3. Hybrid Merchants Directory (`All` / `On Kijiji` / `OpenStreetMap` filter pills,
///    `Verified · On Kijiji` Profile+Pay+Pin vs `OpenStreetMap · No Kijiji account` Pin-only).
/// 4. Same-Relay Workshop Admin Dashboard Login: strict RBAC tile gating, pairing code &
///    deep-link resolution, anti-phishing origin pinning (`SIGNER_RELAY_URL_MISMATCH`),
///    4-digit SAS confirmation, approval flow, and `AdminLoginDeepLinkBridge` auto-open.
/// 5. Static invariant guard (`AndroidManifest.xml` strictly `INTERNET`-only + deep-link
///    intent filter, zero `BTCMap` text, zero `Icons.*`, zero `DAG-03` violations).

import 'dart:async';
import 'dart:io' show File;
import 'dart:typed_data';

import 'package:flutter_map/flutter_map.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/map/map_tile_service.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/local_merchant_map_sheet.dart';
import 'package:project_communty_app/presentation/theme.dart';

const CommunityMapConfig _kimbo5kmConfig = CommunityMapConfig(
  tileProxyEnabled: true,
  centerLat: -1.1462,
  centerLon: 36.9605,
  defaultZoom: 12.0,
  minZoom: 12.0,
  maxZoom: 17.0,
  southLat: -1.1912,
  westLon: 36.9155,
  northLat: -1.1012,
  eastLon: 37.0055,
  radiusMeters: 5000,
);

void main() {
  group('1. Always-Visible Map at 0 Pins & Strict Radius Pan/Zoom Lock (ADR-0007 §9)', () {
    test('CommunityMapConfig.formattedRadius formats standard presets cleanly', () {
      CommunityMapConfig cfgWith(int? radius) => CommunityMapConfig(
            tileProxyEnabled: true,
            centerLat: -1.1462,
            centerLon: 36.9605,
            defaultZoom: 14.0,
            minZoom: 12.0,
            maxZoom: 17.0,
            southLat: -1.19,
            westLon: 36.91,
            northLat: -1.10,
            eastLon: 37.01,
            radiusMeters: radius,
          );

      expect(cfgWith(null).formattedRadius, isNull);
      expect(cfgWith(500).formattedRadius, equals('500 m'));
      expect(cfgWith(1000).formattedRadius, equals('1 km'));
      expect(cfgWith(5000).formattedRadius, equals('5 km'));
      expect(cfgWith(10000).formattedRadius, equals('10 km'));
    });

    testWidgets(
      'Zero pins renders live FlutterMap with CameraConstraint.contain, radius badge, non-blocking overlay pill, and locked minZoom button',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final OfflineTransparentTileProvider provider =
            OfflineTransparentTileProvider();

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: LocalMerchantMapSheet(
                communityShortName: 'Kimbo, Ruiru',
                merchants: const <MarketMerchantItem>[],
                mapConfig: _kimbo5kmConfig,
                activeRelayHost: 'relay.kimbo.example',
                tileProviderOverride: provider,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Always-visible live map even at 0 pins!
        expect(find.byKey(const Key('local_merchant_flutter_map')), findsOneWidget);
        expect(find.byKey(const Key('map_state_empty')), findsNothing);
        expect(find.byKey(const Key('map_selected_merchant_card')), findsNothing);
        expect(find.byKey(const Key('map_empty_overlay_pill')), findsOneWidget);
        // P2: Non-admin sees calm member-facing empty map message (admin dashboard copy hidden for non-admins!)
        expect(
          find.text('No Bitcoin shops mapped in this area yet.'),
          findsOneWidget,
        );

        // Header shows radius badge ("Kimbo, Ruiru · 5 km")
        expect(find.text('Kimbo, Ruiru · 5 km'), findsOneWidget);

        // Strict pan/zoom containment lock (`CameraConstraint.contain`)
        final FlutterMap mapWidget = tester.widget<FlutterMap>(
          find.byKey(const Key('local_merchant_flutter_map')),
        );
        expect(mapWidget.options.minZoom, greaterThanOrEqualTo(12.0));
        expect(mapWidget.options.cameraConstraint, isA<ContainCamera>());

        // At minZoom (12.0), the '-' zoom-out button is disabled!
        final IconButton zoomOutAtMin = tester.widget<IconButton>(
          find.byKey(const Key('map_zoom_out_btn')),
        );
        expect(zoomOutAtMin.onPressed, isNull);

        // After zooming in (+), '-' zoom-out button re-enables
        await tester.tap(find.byKey(const Key('map_zoom_in_btn')));
        await tester.pumpAndSettle();
        final IconButton zoomOutAfterZoomIn = tester.widget<IconButton>(
          find.byKey(const Key('map_zoom_out_btn')),
        );
        expect(zoomOutAfterZoomIn.onPressed, isNotNull);

        // Strictly zero user-facing "BTCMap" branding
        expect(find.textContaining('BTCMap'), findsNothing);
        expect(find.textContaining('btcmap'), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('2. OpenStreetMap Metadata Parity & External Pin Card (ADR-0007 §9)', () {
    test('LiveMapMerchantsCache parses OSM fields, radius_meters, default_zoom & legacy alias cleanly', () {
      final LiveMapMerchantsCache cache = LiveMapMerchantsCache();
      final bool applied = cache.applyPayload(<String, dynamic>{
        'tile_proxy_enabled': true,
        'radius_meters': 5000,
        'default_zoom': 13,
        'bbox': <String, dynamic>{
          'min_lat': -1.1912,
          'min_lon': 36.9155,
          'max_lat': -1.1012,
          'max_lon': 37.0055,
          'center_lat': -1.1462,
          'center_lon': 36.9605,
          'min_zoom': 12,
          'max_zoom': 17,
          'default_zoom': 13,
          'radius_meters': 5000,
        },
        'merchants': <Map<String, dynamic>>[
          <String, dynamic>{
            'id': 'osm_node_42',
            'name': 'Kimbo Coffee & Sats',
            'category': 'cafe',
            'neighborhood': 'Kimbo Stage',
            'opening_hours': 'Mo-Sa 07:30-20:00',
            'accepts_lightning': true,
            'accepts_onchain': true,
            'lat': -1.1471,
            'lon': 36.9612,
            'verified_by_community': false,
            'source': 'osm_external',
          },
          <String, dynamic>{
            'id': 'osm_legacy_alias_1',
            'name': 'Ruiru Hardware',
            'category': 'shop',
            'landmark_label': 'Regional BTCMap · Ruiru Town',
            'lat': -1.1489,
            'lon': 36.9630,
            'verified_by_community': false,
            'source': 'btcmap_regional',
          },
        ],
      });

      expect(applied, isTrue);
      expect(cache.config?.radiusMeters, equals(5000));
      expect(cache.config?.defaultZoom, equals(13.0));
      expect(cache.config?.formattedRadius, equals('5 km'));
      expect(cache.regionalMerchants.length, equals(2));

      final MarketMerchantItem first = cache.regionalMerchants.first;
      expect(first.isExternalOsmMerchant, isTrue);
      expect(first.source, equals('osm_external'));
      expect(first.neighborhood, equals('Kimbo Stage'));
      expect(first.openingHours, equals('Mo-Sa 07:30-20:00'));
      expect(first.acceptsLightning, isTrue);
      expect(first.acceptsOnchain, isTrue);

      final MarketMerchantItem legacy = cache.regionalMerchants[1];
      expect(legacy.source, equals('osm_external'));
      expect(legacy.neighborhood.toLowerCase(), isNot(contains('btcmap')));
    });

    testWidgets(
      'External OpenStreetMap pin card displays payment pills & opening hours with ZERO View Shop / Pay / Message / BTCMap actions',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        const MarketMerchantItem osmShop = MarketMerchantItem(
          id: 'osm_node_99',
          name: 'Kimbo Sats Bakery',
          specialty: 'Fresh Bread & Lightning Coffee',
          neighborhood: 'Kimbo Bypass',
          openingHours: 'Mo-Su 06:00-21:00',
          acceptsSpark: false,
          acceptsLightning: true,
          acceptsOnchain: true,
          verified: false,
          verifiedByCommunity: false,
          source: 'osm_external',
          lat: -1.1475,
          lon: 36.9615,
          hasPublicMapPin: true,
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: LocalMerchantMapSheet(
                communityShortName: 'Kimbo, Ruiru',
                merchants: const <MarketMerchantItem>[osmShop],
                mapConfig: _kimbo5kmConfig,
                activeRelayHost: 'relay.kimbo.example',
                tileProviderOverride: OfflineTransparentTileProvider(),
                onOpenMerchantProfile: (_) {},
                onPayMerchant: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text('Kimbo Sats Bakery'), findsOneWidget);
        expect(find.text('OpenStreetMap · No Kijiji account'), findsOneWidget);
        expect(find.byKey(const Key('map_selected_lightning_pill')), findsOneWidget);
        expect(find.byKey(const Key('map_selected_onchain_pill')), findsOneWidget);
        expect(find.byKey(const Key('map_selected_opening_hours')), findsOneWidget);
        expect(find.text('Mo-Su 06:00-21:00'), findsOneWidget);
        // P2: Deduplicated OSM disclaimer (single badge pill, no redundant second notice!)
        expect(
          find.byKey(const Key('map_regional_unverified_notice')),
          findsNothing,
        );

        // Strictly zero Kijiji profile / DM / Pay buttons on external OSM pins
        expect(find.byKey(const Key('map_selected_view_shop_btn')), findsNothing);
        expect(find.byKey(const Key('map_selected_pay_btn')), findsNothing);
        expect(find.text('Open Shop'), findsNothing);
        expect(find.text('View Profile'), findsNothing);
        expect(find.text('Message'), findsNothing);
        expect(find.text('Pay Now'), findsNothing);
        expect(find.textContaining('BTCMap'), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('3. Hybrid Merchants Directory (On Kijiji + OpenStreetMap)', () {
    testWidgets(
      'Market Merchants sub-tab shows Local Bitcoin Map title, All/On Kijiji/OpenStreetMap filters, and distinct card actions',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('dock_tab_market')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('market_section_merchants')));
        await tester.pumpAndSettle();

        // Updated card title with ZERO "BTCMap" user-facing branding
        expect(find.text('Local Bitcoin Map · Local Hub'), findsOneWidget);
        expect(find.textContaining('BTCMap'), findsNothing);

        // Filter chips visible
        expect(find.byKey(const Key('market_merchant_filter_all')), findsOneWidget);
        expect(find.byKey(const Key('market_merchant_filter_kijiji')), findsOneWidget);
        expect(find.byKey(const Key('market_merchant_filter_osm')), findsOneWidget);

        // On Kijiji merchant card has Verified badge + Pay button + Map Pin button
        expect(find.byKey(const Key('market_merchant_card_merch_1')), findsOneWidget);
        expect(
          find.descendant(
            of: find.byKey(const Key('market_merchant_badge_merch_1')),
            matching: find.text('Verified · On Kijiji'),
          ),
          findsOneWidget,
        );
        expect(find.byKey(const Key('market_merchant_pay_merch_1')), findsOneWidget);
        expect(find.byKey(const Key('market_merchant_pin_merch_1')), findsOneWidget);

        // Filter -> OpenStreetMap shows ONLY external OSM merchant with Lightning/On-chain/Hours + Map Pin, ZERO Pay button!
        await tester.tap(find.byKey(const Key('market_merchant_filter_osm')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('market_merchant_card_merch_1')), findsNothing);
        expect(find.byKey(const Key('market_merchant_card_osm_ruiru_1')), findsOneWidget);
        expect(
          find.descendant(
            of: find.byKey(const Key('market_merchant_badge_osm_ruiru_1')),
            matching: find.text('OpenStreetMap · No Kijiji account'),
          ),
          findsOneWidget,
        );
        expect(find.byKey(const Key('market_merchant_lightning_osm_ruiru_1')), findsOneWidget);
        expect(find.byKey(const Key('market_merchant_onchain_osm_ruiru_1')), findsOneWidget);
        expect(find.byKey(const Key('market_merchant_hours_osm_ruiru_1')), findsOneWidget);
        expect(find.byKey(const Key('market_merchant_pin_osm_ruiru_1')), findsOneWidget);
        expect(find.byKey(const Key('market_merchant_pay_osm_ruiru_1')), findsNothing);

        // P1-1: Tapping the external OSM card opens the live map focused on that shop (NEVER a Nostr public profile!)
        await tester.tap(find.byKey(const Key('market_merchant_card_osm_ruiru_1')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('public_profile_sheet')), findsNothing);
        expect(find.byKey(const Key('market_local_map_sheet')), findsOneWidget);
        expect(
          tester
              .widget<Text>(find.byKey(const Key('map_selected_merchant_name')))
              .data,
          equals('Ruiru Bitcoin Roastery'),
        );
        await tester.tap(find.byKey(const Key('market_local_map_close_btn')));
        await tester.pumpAndSettle();

        // Tapping the external OSM card's Map Pin opens the live map focused on that shop!
        await tester.tap(find.byKey(const Key('market_merchant_pin_osm_ruiru_1')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('market_local_map_sheet')), findsOneWidget);
        expect(
          tester
              .widget<Text>(find.byKey(const Key('map_selected_merchant_name')))
              .data,
          equals('Ruiru Bitcoin Roastery'),
        );
        await tester.tap(find.byKey(const Key('market_local_map_close_btn')));
        await tester.pumpAndSettle();

        // Filter -> On Kijiji hides OSM shop and restores verified shops
        await tester.tap(find.byKey(const Key('market_merchant_filter_kijiji')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('market_merchant_card_merch_1')), findsOneWidget);
        expect(find.byKey(const Key('market_merchant_card_osm_ruiru_1')), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('4. Workshop Admin Dashboard Login RBAC, SAS Confirmation & Anti-Phishing (ADR-0006 §12)', () {
    test('Workshop tile builtin_admin_dashboard_login strictly visible ONLY for Owner/BoardAdmin/Moderator/Educator', () {
      const List<String> allowedRoles = <String>[
        'owner',
        'board_admin',
        'moderator',
        'educator',
      ];
      const List<String> deniedRoles = <String>[
        'neighbor',
        'program_member',
        'verified_merchant',
        'shop_manager',
        'cashier_pos',
        'probation_member',
        'tourist',
      ];

      for (final String role in allowedRoles) {
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          activeMemberRoles: <String>[role],
        );
        final WorkshopSnapshot ws = facade.loadWorkshopTools();
        expect(
          ws.tools.any((WorkshopToolItem t) => t.id == 'builtin_admin_dashboard_login'),
          isTrue,
          reason: '$role MUST see Admin Dashboard Login tile',
        );
      }

      for (final String role in deniedRoles) {
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          activeMemberRoles: <String>[role],
        );
        final WorkshopSnapshot ws = facade.loadWorkshopTools();
        expect(
          ws.tools.any((WorkshopToolItem t) => t.id == 'builtin_admin_dashboard_login'),
          isFalse,
          reason: '$role MUST NOT see Admin Dashboard Login tile',
        );
      }
    });

    testWidgets(
      'Admin opens Workshop tile, resolves 8-char code, confirms 4-digit SAS, and approves sign-in; phishing origin is blocked fail-closed',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          activeMemberRoles: const <String>['board_admin'],
        );
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('dock_tab_workshop')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('workshop_tool_tile_builtin_admin_dashboard_login')),
          findsOneWidget,
        );

        await tester.tap(
          find.byKey(const Key('workshop_tool_tile_builtin_admin_dashboard_login')),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('workshop_admin_login_sheet')), findsOneWidget);

        // 1. Anti-phishing test: mismatched relay origin MUST fail closed!
        await tester.enterText(
          find.byKey(const Key('admin_login_input_field')),
          'kijiji-admin-login://v1?relay=https%3A%2F%2Fevil.phishing.example&challenge=chal_phish_0001&code=7777',
        );
        await tester.tap(find.byKey(const Key('admin_login_continue_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('admin_login_error_banner')), findsOneWidget);
        expect(find.text('Server mismatch blocked'), findsOneWidget);
        expect(find.byKey(const Key('admin_login_sas_card')), findsNothing);

        // 2. Valid 8-char pairing code resolves -> displays Community Host + giant 4-digit SAS -> Approve -> Success!
        await tester.enterText(
          find.byKey(const Key('admin_login_input_field')),
          'KJ48-AF1C',
        );
        await tester.tap(find.byKey(const Key('admin_login_continue_btn')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('admin_login_sas_card')), findsOneWidget);
        expect(
          tester.widget<Text>(find.byKey(const Key('admin_login_relay_origin'))).data,
          equals('https://relay.kijiji.example'),
        );
        final String sasText =
            tester.widget<Text>(find.byKey(const Key('admin_login_sas_code'))).data ?? '';
        expect(RegExp(r'^\d{4}$').hasMatch(sasText), isTrue);
        expect(
          find.text(
            'Confirm this 4-digit code matches your Admin Dashboard browser before approving',
          ),
          findsOneWidget,
        );

        await tester.tap(find.byKey(const Key('admin_login_approve_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('admin_login_success_card')), findsOneWidget);
        expect(find.text('Admin Sign-In Approved'), findsOneWidget);

        await tester.tap(find.byKey(const Key('admin_login_done_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('workshop_admin_login_sheet')), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Native camera QR deep-link via AdminLoginDeepLinkBridge auto-opens sheet & resolves 4-digit SAS code immediately',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final AdminLoginDeepLinkBridge bridge = AdminLoginDeepLinkBridge();
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          activeMemberRoles: const <String>['owner'],
        );

        await tester.pumpWidget(
          SovereignCommunityApp(
            facade: facade,
            adminLoginDeepLinkBridge: bridge,
          ),
        );
        await tester.pumpAndSettle();

        // Sanitizer blocks malformed / poll_secret-smuggling links fail-closed
        expect(
          AdminLoginDeepLinkBridge.sanitizeAdminLoginUri(
            'kijiji-admin-login://v1?relay=https%3A%2F%2Frelay.kijiji.example&challenge=chal_12345678&code=1234&poll_secret=leak',
          ),
          isNull,
        );
        expect(
          AdminLoginDeepLinkBridge.sanitizeAdminLoginUri('https://evil.example/admin'),
          isNull,
        );

        // Emit valid same-relay QR deep-link as if scanned by Android/Samsung system camera
        bridge.emitUriForTest(
          'kijiji-admin-login://v1?relay=https%3A%2F%2Frelay.kijiji.example&challenge=chal_camera_9999&code=4821',
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('workshop_admin_login_sheet')), findsOneWidget);
        expect(find.byKey(const Key('admin_login_sas_card')), findsOneWidget);
        expect(
          tester.widget<Text>(find.byKey(const Key('admin_login_relay_origin'))).data,
          equals('https://relay.kijiji.example'),
        );
        expect(
          tester.widget<Text>(find.byKey(const Key('admin_login_sas_code'))).data,
          equals('4821'),
        );

        await tester.tap(find.byKey(const Key('admin_login_approve_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('admin_login_success_card')), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('5. Static Zero-Permission, Zero-BTCMap, Stift-Only & DAG-03 Guard', () {
    test('AndroidManifest.xml retains strictly ADR-0002 Sprint J allowlist (INTERNET, CAMERA, USE_BIOMETRIC) & registers kijiji-admin-login://v1 deep-link', () {
      final File manifest = File('android/app/src/main/AndroidManifest.xml');
      expect(manifest.existsSync(), isTrue);
      final String xml = manifest.readAsStringSync();

      final List<String> permissions = RegExp(r'<uses-permission\b[^>]*/>')
          .allMatches(xml)
          .map((RegExpMatch m) => m.group(0)!)
          .toList();
      expect(
        permissions.length,
        equals(3),
        reason: 'Strictly INTERNET, CAMERA, and USE_BIOMETRIC per ADR-0002 Sprint J Addendum',
      );
      expect(xml, contains('android.permission.INTERNET'));
      expect(xml, contains('android.permission.CAMERA'));
      expect(xml, contains('android.permission.USE_BIOMETRIC'));
      expect(xml, isNot(contains('ACCESS_FINE_LOCATION')));
      expect(xml, isNot(contains('ACCESS_COARSE_LOCATION')));
      expect(xml, isNot(contains('READ_CONTACTS')));
      expect(xml, isNot(contains('RECORD_AUDIO')));
      expect(xml, isNot(contains('WRITE_EXTERNAL_STORAGE')));
      expect(xml, contains('android:scheme="kijiji-admin-login"'));
      expect(xml, contains('android:host="v1"'));
    });

    test('Dart R3.3 diagnostics scrubber redacts qch_*, qps_*, and kijiji-admin-login:// URIs (B11)', () {
      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade();
      for (final String secretCanary in const <String>[
        'qch_0123456789abcdef',
        'qps_fedcba9876543210',
        'kijiji-admin-login://v1?relay=https%3A%2F%2Frelay.kijiji.example&challenge=qch_01234567&code=4821',
      ]) {
        final SafeDiagnosticsResult diag = facade.buildSafeDiagnostics(
          lastTraceId: secretCanary,
        );
        expect(diag.success, isTrue);
        expect(diag.diagnosticsText, isNot(contains('qch_')));
        expect(diag.diagnosticsText, isNot(contains('qps_')));
        expect(diag.diagnosticsText, isNot(contains('kijiji-admin-login://')));
        expect(diag.diagnosticsText, contains('last_trace_id=<REDACTED_R3_3>'));
      }
    });

    test('Sprint E presentation files have ZERO BTCMap user-facing strings, ZERO Material/Cupertino icons, and ZERO DAG-03 violations', () {
      const List<String> files = <String>[
        'lib/presentation/screens/local_merchant_map_sheet.dart',
        'lib/presentation/tabs/market_tab.dart',
        'lib/presentation/screens/workshop_admin_login_sheet.dart',
      ];
      for (final String path in files) {
        final String src = File(path).readAsStringSync();
        final String codeOnly = src
            .split('\n')
            .where((String line) => !line.trimLeft().startsWith('//'))
            .join('\n');
        expect(codeOnly, isNot(contains('BTCMap')), reason: '$path must not contain BTCMap');
        expect(codeOnly, isNot(contains('Icons.')), reason: '$path must not use Material Icons');
        expect(codeOnly, isNot(contains('CupertinoIcons.')), reason: '$path must not use CupertinoIcons');
        expect(codeOnly, isNot(contains('dart:ffi')), reason: '$path DAG-03');
        expect(codeOnly, isNot(contains('dart:io')), reason: '$path DAG-03');
        expect(codeOnly, isNot(contains('core/security/')), reason: '$path DAG-03');
        expect(codeOnly, isNot(contains('rust_ffi_runtime_facade.dart')), reason: '$path DAG-03');
      }
    });
  });

  group('6. Live Tile Lifecycle, Concurrency Limiter & Transient 429/503 Retry (S24+ Bugfix)', () {
    testWidgets(
      '_runLiveRefresh returning identical tileProxyEnabled+origin preserves owned MapTileService, TileLayer revision, and in-flight tile fetches',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final Completer<bool> refreshCompleter = Completer<bool>();
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          isLiveCommunityMode: true,
          mapConfigOverride: _kimbo5kmConfig,
          refreshMapOverride: () => refreshCompleter.future,
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: LocalMerchantMapSheet(
                communityShortName: 'Kimbo, Ruiru',
                merchants: const <MarketMerchantItem>[],
                facade: facade,
                mapConfig: _kimbo5kmConfig,
                activeRelayHost: 'relay.kimbo.example',
                isLiveNetworkEnabled: true,
                autoRefreshOnOpen: true,
              ),
            ),
          ),
        );
        await tester.pump();

        // Capture owned MapTileService & TileLayer key BEFORE live refresh completes.
        final TileLayer layerBefore = tester.widget<TileLayer>(
          find.byType(TileLayer),
        );
        final KijijiMapTileProvider providerBefore =
            layerBefore.tileProvider as KijijiMapTileProvider;
        final MapTileService ownedServiceBefore = providerBefore.service;
        expect(ownedServiceBefore.isDisposed, isFalse);

        // Complete live refresh with the EXACT SAME tileProxyEnabled & relay origin.
        refreshCompleter.complete(true);
        await tester.pumpAndSettle();

        final TileLayer layerAfter = tester.widget<TileLayer>(
          find.byType(TileLayer),
        );
        final KijijiMapTileProvider providerAfter =
            layerAfter.tileProvider as KijijiMapTileProvider;

        // Owned MapTileService MUST NOT have been disposed or recreated!
        expect(ownedServiceBefore.isDisposed, isFalse);
        expect(identical(providerAfter.service, ownedServiceBefore), isTrue);
        expect(layerAfter.key, equals(layerBefore.key));

        // When live config ACTUALLY disables tileProxyEnabled, service IS disposed cleanly.
        const CommunityMapConfig disabledCfg = CommunityMapConfig(
          tileProxyEnabled: false,
          centerLat: -1.1462,
          centerLon: 36.9605,
          defaultZoom: 12.0,
          minZoom: 12.0,
          maxZoom: 17.0,
          southLat: -1.1912,
          westLon: 36.9155,
          northLat: -1.1012,
          eastLon: 37.0055,
          radiusMeters: 5000,
        );
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: LocalMerchantMapSheet(
                communityShortName: 'Kimbo, Ruiru',
                merchants: const <MarketMerchantItem>[],
                facade: facade,
                mapConfig: disabledCfg,
                activeRelayHost: 'relay.kimbo.example',
                isLiveNetworkEnabled: true,
                autoRefreshOnOpen: false,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(ownedServiceBefore.isDisposed, isTrue);
        expect(find.byKey(const Key('map_tiles_disabled_fallback')), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );

    test(
      'MapTileService caps concurrent fetches at maxConcurrentFetches, retries transient 429/503 to valid PNG, and unblocks queued fetches immediately on dispose',
      () async {
        final _ConcurrencyRetryMockHttpClient mockClient =
            _ConcurrencyRetryMockHttpClient(
          pngBytes: kTransparent1x1PngBytes,
        );
        final MapTileService service = MapTileService(
          tileProxyEnabled: true,
          isWeb: false,
          activeRelayHost: 'relay.kimbo.example',
          maxConcurrentFetches: 4,
          maxTransientRetries: 2,
          retryDelay: Duration.zero,
          httpClient: mockClient,
        );

        // Fire 24 simultaneous cold-open tile fetches (same burst pattern as S24+).
        final List<Future<Uint8List?>> futures = List<Future<Uint8List?>>.generate(
          24,
          (int i) => service.fetchTileBytes(15, 19740 + i, 16480),
        );
        final List<Uint8List?> results = await Future.wait(futures);

        // Every single tile MUST succeed after retrying 429 -> 503 -> 200!
        for (int i = 0; i < results.length; i++) {
          expect(results[i], isNotNull, reason: 'Tile $i must recover after 429/503');
          expect(results[i], equals(kTransparent1x1PngBytes));
        }
        // Concurrency MUST NEVER exceed maxConcurrentFetches (4).
        expect(mockClient.maxObservedConcurrency, lessThanOrEqualTo(4));
        expect(mockClient.maxObservedConcurrency, equals(4));
        // 24 tiles × 3 attempts (429, 503, 200) = 72 HTTP requests.
        expect(mockClient.totalRequests, equals(72));
        expect(service.cachedEntryCount, equals(24));
        service.dispose();
        expect(service.isDisposed, isTrue);

        // Verify queued fetches exit cleanly with null (no hang) when disposed mid-flight.
        final Completer<void> gate = Completer<void>();
        final _BlockingMockHttpClient blockingClient =
            _BlockingMockHttpClient(gate: gate);
        final MapTileService disposableService = MapTileService(
          tileProxyEnabled: true,
          isWeb: false,
          activeRelayHost: 'relay.kimbo.example',
          maxConcurrentFetches: 1,
          maxTransientRetries: 2,
          retryDelay: const Duration(seconds: 30),
          httpClient: blockingClient,
        );

        final Future<Uint8List?> first =
            disposableService.fetchTileBytes(15, 19800, 16480);
        final Future<Uint8List?> queued =
            disposableService.fetchTileBytes(15, 19801, 16480);
        await Future<void>.delayed(Duration.zero);

        disposableService.dispose();
        gate.complete();
        expect(await queued, isNull);
        expect(await first, isNull);
      },
    );
  });
}

class _ConcurrencyRetryMockHttpClient extends http.BaseClient {
  _ConcurrencyRetryMockHttpClient({required this.pngBytes});

  final Uint8List pngBytes;
  final Map<String, int> _attemptsByUrl = <String, int>{};
  int _active = 0;
  int maxObservedConcurrency = 0;
  int totalRequests = 0;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    totalRequests++;
    _active++;
    if (_active > maxObservedConcurrency) {
      maxObservedConcurrency = _active;
    }
    try {
      // Yield to event loop so concurrent callers overlap measurably.
      await Future<void>.delayed(Duration.zero);
      final String url = request.url.toString();
      final int attempt = (_attemptsByUrl[url] ?? 0) + 1;
      _attemptsByUrl[url] = attempt;
      if (attempt == 1) {
        return http.StreamedResponse(const Stream<List<int>>.empty(), 429);
      }
      if (attempt == 2) {
        return http.StreamedResponse(const Stream<List<int>>.empty(), 503);
      }
      return http.StreamedResponse(
        Stream<List<int>>.value(pngBytes),
        200,
        contentLength: pngBytes.length,
      );
    } finally {
      _active--;
    }
  }
}

class _BlockingMockHttpClient extends http.BaseClient {
  _BlockingMockHttpClient({required this.gate});

  final Completer<void> gate;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    await gate.future;
    return http.StreamedResponse(const Stream<List<int>>.empty(), 503);
  }
}
