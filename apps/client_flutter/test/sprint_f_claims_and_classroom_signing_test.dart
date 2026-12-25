/// Sprint F Verification Suite (`ADR-0007` §10 Amendment 2 & `ADR-0006` §13 Amendment 6):
/// (a) `OpenStreetMap` merchant card shows `Own this shop?` for eligible `Neighbor`
///     (non-Tourist, non-VerifiedMerchant) and hides it for `Tourist` and `VerifiedMerchant`;
///     footer offers tappable `Run a local shop? Request verification`.
/// (b) `MerchantClaimSheet` preserves authoritative `osmNodeId`, submits OSM-linked claim
///     with private steward note, renders pending status card, supports 1-tap `Withdraw Request`,
///     supports New Shop mode, and surfaces server conflict codes verbatim
///     (`MERCHANT_SHOP_ALREADY_CLAIMED`, `MERCHANT_CLAIM_ALREADY_PENDING`).
/// (c) `LocalMerchantMapSheet` external OSM detail card offers `Own this shop?` for `Neighbor`,
///     hides it for `Tourist`, and keeps ZERO Nostr Profile / DM / Pay / BTCMap UI.
/// (d) `WorkshopAdminLoginSheet` displays `Pending Admin Signatures (Classroom)` strictly for
///     `Owner | BoardAdmin | Educator` (hidden for `Moderator`), renders queued `kind:30004`
///     (`Community Tour` with `Tourist` role preview), signs & publishes on 1 tap, shows green
///     `"Signed & published to Classroom!"` banner, and publishes the course straight to Tab 3 Classroom.
/// (e) `_scrubDiagnosticsR33` scrubs `mcl_`, `srq_`, and `steward_note` (JSON + key=value),
///     plus static hygiene guards (`KijijiStiftIcon` only, zero `DAG-03`, zero `"BTCMap"`).

import 'dart:io' show File;

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/map/map_tile_service.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/local_merchant_map_sheet.dart';
import 'package:project_communty_app/presentation/screens/merchant_claim_sheet.dart';
import 'package:project_communty_app/presentation/screens/workshop_admin_login_sheet.dart';
import 'package:project_communty_app/presentation/theme.dart';

const CommunityMapConfig _kimbo5kmConfig = CommunityMapConfig(
  tileProxyEnabled: true,
  centerLat: -1.1462,
  centerLon: 36.9605,
  defaultZoom: 13.0,
  minZoom: 12.0,
  maxZoom: 17.0,
  southLat: -1.1912,
  westLon: 36.9155,
  northLat: -1.1012,
  eastLon: 37.0055,
  radiusMeters: 5000,
);

const MarketMerchantItem _osmTestShop = MarketMerchantItem(
  id: 'osm_ruiru_1',
  osmNodeId: 9001001,
  name: 'Kimbo Sats Bakery',
  specialty: 'Bakery · Lightning Coffee',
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

const PendingAdminSignRequestModel _communityTourSignRequest =
    PendingAdminSignRequestModel(
  reqId: 'srq_0123456789abcdef01234567',
  kind: 30004,
  dSlug: 'community-tour',
  summaryLabel: 'Community Tour',
  tags: <List<String>>[
    <String>['d', 'community-tour'],
    <String>['-'],
    <String>['title', 'Community Tour'],
    <String>['description', 'Welcome tour for new visitors and neighbors.'],
    <String>['role', 'tourist'],
    <String>['role', 'neighbor'],
  ],
  content: 'Welcome to our Bitcoin circular economy community tour!',
  createdAtUnix: 1735142400,
  expiresAtUnix: 1735143000,
);

void main() {
  group('(a) Market Merchants — OSM Claim Button & Footer RBAC (ADR-0007 §10.3)', () {
    test('LiveMapMerchantsCache preserves authoritative osm_node_id through MerchantMapPinModel', () {
      final LiveMapMerchantsCache cache = LiveMapMerchantsCache();
      final bool ok = cache.applyPayload(<String, dynamic>{
        'tile_proxy_enabled': true,
        'radius_meters': 5000,
        'bbox': <String, dynamic>{
          'min_lat': -1.1912,
          'min_lon': 36.9155,
          'max_lat': -1.1012,
          'max_lon': 37.0055,
          'center_lat': -1.1462,
          'center_lon': 36.9605,
          'min_zoom': 12,
          'max_zoom': 17,
        },
        'merchants': <Map<String, dynamic>>[
          <String, dynamic>{
            'id': 'osm_9001001',
            'osm_node_id': 9001001,
            'name': 'Kimbo Sats Bakery',
            'category': 'cafe',
            'neighborhood': 'Kimbo Bypass',
            'lat': -1.1475,
            'lon': 36.9615,
            'verified_by_community': false,
            'source': 'osm_external',
          },
        ],
      });
      expect(ok, isTrue);
      expect(cache.regionalMerchants.length, equals(1));
      expect(cache.regionalMerchants.first.osmNodeId, equals(9001001));

      final MerchantMapPinModel? pin =
          MerchantMapPinModel.fromMarketMerchant(cache.regionalMerchants.first);
      expect(pin, isNotNull);
      expect(pin!.osmNodeId, equals(9001001));
    });

    testWidgets(
      'OpenStreetMap merchant card shows Own this shop? & tappable footer for Neighbor',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: false,
          activeMemberRoles: const <String>['neighbor'],
        );
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('dock_tab_market')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('market_section_merchants')));
        await tester.pumpAndSettle();

        // Filter to OpenStreetMap to guarantee osm_ruiru_1 is in view immediately
        await tester.tap(find.byKey(const Key('market_merchant_filter_osm')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('claim_osm_shop_osm_ruiru_1')), findsOneWidget);
        expect(find.text('Own this shop?'), findsOneWidget);

        // Footer offers tappable "Run a local shop? Request verification"
        final Finder footerBtn =
            find.byKey(const Key('request_new_shop_verification_btn'));
        await tester.ensureVisible(footerBtn);
        expect(footerBtn, findsOneWidget);
        expect(find.text('Run a local shop? Request verification'), findsOneWidget);
        expect(find.textContaining('BTCMap'), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'OpenStreetMap merchant card hides Own this shop? for Tourist and VerifiedMerchant',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 1. Tourist: strictly hidden!
        final FakeAppRuntimeFacade touristFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: false,
          activeMemberRoles: const <String>['tourist'],
        );
        await tester.pumpWidget(SovereignCommunityApp(facade: touristFacade));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('dock_tab_market')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('market_section_merchants')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('market_merchant_filter_osm')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('market_merchant_card_osm_ruiru_1')), findsOneWidget);
        expect(find.byKey(const Key('claim_osm_shop_osm_ruiru_1')), findsNothing);
        expect(find.byKey(const Key('request_new_shop_verification_btn')), findsNothing);
        expect(tester.takeException(), isNull);

        // 2. VerifiedMerchant (already owns a verified shop): hidden!
        final FakeAppRuntimeFacade merchantFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: true,
          activeMemberRoles: const <String>['neighbor', 'verified_merchant'],
        );
        expect(merchantFacade.canClaimMerchantShop, isFalse);
        await tester.pumpWidget(SovereignCommunityApp(facade: merchantFacade));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('dock_tab_market')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('market_section_merchants')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('market_merchant_filter_osm')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('claim_osm_shop_osm_ruiru_1')), findsNothing);
        expect(find.byKey(const Key('request_new_shop_verification_btn')), findsNothing);
        expect(tester.takeException(), isNull);

        // 3. SEC-SF-02: Delegated shop staff (`shop_manager` & `cashier_pos`): hidden & ineligible!
        for (final List<String> staffRoles in const <List<String>>[
          <String>['shop_manager'],
          <String>['neighbor', 'shop_manager'],
          <String>['cashier_pos'],
          <String>['neighbor', 'cashier_pos'],
        ]) {
          final FakeAppRuntimeFacade staffFacade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
            isMerchantOrStaff: true,
            activeMemberRoles: staffRoles,
          );
          expect(
            staffFacade.canClaimMerchantShop,
            isFalse,
            reason: 'Expected canClaimMerchantShop == false for $staffRoles',
          );
          final MerchantClaimSubmitResult staffDenied =
              await staffFacade.submitMerchantClaim(
            osmNodeId: 9001001,
            shopName: 'Kimbo Sats Bakery',
            landmarkLabel: 'Kimbo Bypass',
          );
          expect(staffDenied.success, isFalse);
          expect(staffDenied.errorCode, equals('RELAY_CHANNEL_ACL_DENIED'));
        }

        // VerifiedMerchant direct submission fails closed with MERCHANT_SHOP_ALREADY_CLAIMED
        final MerchantClaimSubmitResult merchantDenied =
            await merchantFacade.submitMerchantClaim(
          osmNodeId: 9001001,
          shopName: 'Kimbo Sats Bakery',
          landmarkLabel: 'Kimbo Bypass',
        );
        expect(merchantDenied.success, isFalse);
        expect(
          merchantDenied.errorCode,
          equals('MERCHANT_SHOP_ALREADY_CLAIMED'),
        );

        // Widget check for cashier_pos hiding Own this shop? & Request verification footer
        final FakeAppRuntimeFacade cashierFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: false,
          activeMemberRoles: const <String>['cashier_pos'],
        );
        expect(cashierFacade.canClaimMerchantShop, isFalse);
        await tester.pumpWidget(SovereignCommunityApp(facade: cashierFacade));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('dock_tab_market')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('market_section_merchants')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('market_merchant_filter_osm')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('claim_osm_shop_osm_ruiru_1')), findsNothing);
        expect(find.byKey(const Key('request_new_shop_verification_btn')), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('(b) MerchantClaimSheet — OSM Claim, Steward Note, Pending State, Withdraw & Conflicts', () {
    testWidgets(
      'Submits OSM-linked claim with private steward note, renders pending card & supports Withdraw Request',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: false,
          activeMemberRoles: const <String>['neighbor'],
        );
        int claimChangeNotifications = 0;

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: MerchantClaimSheet(
                facade: facade,
                osmMerchant: _osmTestShop,
                onClaimChanged: () => claimChangeNotifications += 1,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Pre-filled OSM details + anti-impersonation notice + private steward note label
        expect(find.byKey(const Key('merchant_claim_osm_summary')), findsOneWidget);
        expect(find.text('Kimbo Sats Bakery'), findsOneWidget);
        expect(find.text('#9001001'), findsOneWidget);
        expect(
          find.text(
            'A community steward will verify your ownership in person before linking your Kijiji account — preventing impersonation.',
          ),
          findsOneWidget,
        );
        expect(
          find.text('Private · Only visible to community stewards'),
          findsOneWidget,
        );
        expect(find.textContaining('BTCMap'), findsNothing);

        // Enter private steward note & submit
        await tester.enterText(
          find.byKey(const Key('merchant_claim_steward_note_field')),
          'Ask for Faith at the front desk after 9am',
        );
        await tester.pumpAndSettle();

        final Finder submitBtn = find.byKey(const Key('merchant_claim_submit_btn'));
        await tester.drag(find.byType(ListView), const Offset(0, -400));
        await tester.pumpAndSettle();
        await tester.ensureVisible(submitBtn);
        await tester.pumpAndSettle();
        await tester.tap(submitBtn);
        await tester.pumpAndSettle();

        // Pending claim status card rendered & authoritative osmNodeId persisted!
        expect(find.byKey(const Key('merchant_claim_status_card')), findsOneWidget);
        expect(find.text('Pending Steward Review'), findsOneWidget);
        expect(find.byKey(const Key('merchant_claim_withdraw_btn')), findsOneWidget);
        expect(claimChangeNotifications, equals(1));

        final MerchantVerificationClaimModel? saved =
            await facade.loadMyMerchantClaim();
        expect(saved, isNotNull);
        expect(saved!.osmNodeId, equals(9001001));
        expect(saved.status, equals('pending'));
        expect(saved.requestedShopName, equals('Kimbo Sats Bakery'));
        expect(saved.claimId, startsWith('mcl_'));

        // Withdraw pending request
        final Finder withdrawBtn =
            find.byKey(const Key('merchant_claim_withdraw_btn'));
        await tester.ensureVisible(withdrawBtn);
        await tester.tap(withdrawBtn);
        await tester.pumpAndSettle();

        expect(claimChangeNotifications, equals(2));
        expect(find.text('Withdrawn'), findsOneWidget);
        // Form becomes available again after withdrawal
        expect(find.byKey(const Key('merchant_claim_submit_btn')), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'New shop mode validates inputs and submits a non-OSM shop verification request',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: false,
          activeMemberRoles: const <String>['neighbor'],
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: MerchantClaimSheet(facade: facade),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('merchant_claim_osm_summary')), findsNothing);
        expect(find.byKey(const Key('merchant_claim_shop_name_field')), findsOneWidget);
        expect(find.byKey(const Key('merchant_claim_landmark_field')), findsOneWidget);

        await tester.enterText(
          find.byKey(const Key('merchant_claim_shop_name_field')),
          'Kilifi Fresh Sats',
        );
        await tester.tap(find.byKey(const Key('merchant_claim_category_groceries')));
        await tester.enterText(
          find.byKey(const Key('merchant_claim_landmark_field')),
          'Opposite Kilifi Post Office',
        );
        await tester.pumpAndSettle();

        final Finder submitBtn = find.byKey(const Key('merchant_claim_submit_btn'));
        await tester.drag(find.byType(ListView), const Offset(0, -400));
        await tester.pumpAndSettle();
        await tester.ensureVisible(submitBtn);
        await tester.pumpAndSettle();
        await tester.tap(submitBtn);
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('merchant_claim_status_card')), findsOneWidget);
        expect(find.text('Kilifi Fresh Sats'), findsOneWidget);
        final MerchantVerificationClaimModel? saved =
            await facade.loadMyMerchantClaim();
        expect(saved, isNotNull);
        expect(saved!.osmNodeId, isNull);
        expect(saved.requestedCategory, equals('groceries'));
        expect(saved.requestedLandmark, equals('Opposite Kilifi Post Office'));
        expect(tester.takeException(), isNull);
      },
    );

    test('FakeAppRuntimeFacade rejects Tourist and surfaces MERCHANT_SHOP_ALREADY_CLAIMED & MERCHANT_CLAIM_ALREADY_PENDING', () async {
      final FakeAppRuntimeFacade tourist = FakeAppRuntimeFacade(
        isMerchantOrStaff: false,
        activeMemberRoles: const <String>['tourist'],
      );
      final MerchantClaimSubmitResult denied = await tourist.submitMerchantClaim(
        osmNodeId: 9001001,
        shopName: 'Kimbo Sats Bakery',
        landmarkLabel: 'Kimbo Bypass',
      );
      expect(denied.success, isFalse);
      expect(denied.errorCode, equals('RELAY_CHANNEL_ACL_DENIED'));

      final FakeAppRuntimeFacade alreadyClaimed = FakeAppRuntimeFacade(
        isMerchantOrStaff: false,
        activeMemberRoles: const <String>['neighbor'],
        alreadyClaimedOsmNodeIds: const <int>{9001001},
      );
      final MerchantClaimSubmitResult conflictShop =
          await alreadyClaimed.submitMerchantClaim(
        osmNodeId: 9001001,
        shopName: 'Kimbo Sats Bakery',
        landmarkLabel: 'Kimbo Bypass',
      );
      expect(conflictShop.success, isFalse);
      expect(conflictShop.errorCode, equals('MERCHANT_SHOP_ALREADY_CLAIMED'));

      final FakeAppRuntimeFacade neighbor = FakeAppRuntimeFacade(
        isMerchantOrStaff: false,
        activeMemberRoles: const <String>['neighbor'],
      );
      final MerchantClaimSubmitResult first = await neighbor.submitMerchantClaim(
        osmNodeId: 9001002,
        shopName: 'Ruiru Coffee',
        landmarkLabel: 'Ruiru Stage',
      );
      expect(first.success, isTrue);
      final MerchantClaimSubmitResult second = await neighbor.submitMerchantClaim(
        osmNodeId: 9001003,
        shopName: 'Another Shop',
        landmarkLabel: 'Town Road',
      );
      expect(second.success, isFalse);
      expect(second.errorCode, equals('MERCHANT_CLAIM_ALREADY_PENDING'));
    });
  });

  group('(c) LocalMerchantMapSheet — OSM Pin Claim CTA & Zero Nostr Profile/DM/Pay', () {
    testWidgets(
      'External OSM pin detail card offers Own this shop? for Neighbor while keeping ZERO Nostr Profile/DM/Pay/BTCMap',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade neighborFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: false,
          activeMemberRoles: const <String>['neighbor'],
        );
        MarketMerchantItem? claimedTarget;

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: LocalMerchantMapSheet(
                communityShortName: 'Kimbo, Ruiru',
                merchants: const <MarketMerchantItem>[_osmTestShop],
                facade: neighborFacade,
                mapConfig: _kimbo5kmConfig,
                activeRelayHost: 'relay.kimbo.example',
                tileProviderOverride: OfflineTransparentTileProvider(),
                onOpenMerchantProfile: (_) {},
                onPayMerchant: (_) {},
                onClaimOsmShop: (MarketMerchantItem m) => claimedTarget = m,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Own this shop? button visible on OSM pin detail card
        final Finder claimBtn =
            find.byKey(const Key('claim_osm_shop_osm_ruiru_1'));
        expect(claimBtn, findsOneWidget);
        expect(find.text('Own this shop?'), findsOneWidget);

        // Strictly zero Kijiji Profile / DM / Pay / BTCMap UI on external OSM pin!
        expect(find.byKey(const Key('map_selected_view_shop_btn')), findsNothing);
        expect(find.byKey(const Key('map_selected_pay_btn')), findsNothing);
        expect(find.text('View Shop'), findsNothing);
        expect(find.text('View Profile'), findsNothing);
        expect(find.text('Message'), findsNothing);
        expect(find.text('Pay Now'), findsNothing);
        expect(find.textContaining('BTCMap'), findsNothing);

        // Tapping passes exact osmNodeId to caller!
        await tester.tap(claimBtn);
        await tester.pumpAndSettle();
        expect(claimedTarget, isNotNull);
        expect(claimedTarget!.osmNodeId, equals(9001001));
        expect(claimedTarget!.id, equals('osm_ruiru_1'));
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'External OSM pin detail card hides Own this shop? for Tourist',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade touristFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: false,
          activeMemberRoles: const <String>['tourist'],
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: LocalMerchantMapSheet(
                communityShortName: 'Kimbo, Ruiru',
                merchants: const <MarketMerchantItem>[_osmTestShop],
                facade: touristFacade,
                mapConfig: _kimbo5kmConfig,
                activeRelayHost: 'relay.kimbo.example',
                tileProviderOverride: OfflineTransparentTileProvider(),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('map_selected_merchant_card')), findsOneWidget);
        expect(find.byKey(const Key('claim_osm_shop_osm_ruiru_1')), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('(d) WorkshopAdminLoginSheet — 1-Tap Phone Signing for Classroom (ADR-0006 §13.3)', () {
    testWidgets(
      'Shows queued kind:30004 Community Tour (Tourist · Neighbor) for Educator/Owner, signs & publishes in 1 tap, and makes course visible in Classroom',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade educatorFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          activeMemberRoles: const <String>['educator'],
          initialPendingAdminSignRequests: const <PendingAdminSignRequestModel>[
            _communityTourSignRequest,
          ],
        );
        bool classroomSignedCallbackFired = false;

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: WorkshopAdminLoginSheet(
                facade: educatorFacade,
                onClassroomEventSigned: () =>
                    classroomSignedCallbackFired = true,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Scroll down to Pending Admin Signatures (Classroom) section
        final Finder section =
            find.byKey(const Key('pending_admin_sign_requests_section'));
        await tester.scrollUntilVisible(
          section,
          220,
          scrollable: find.byType(Scrollable).first,
        );
        expect(section, findsOneWidget);
        expect(
          find.text('Pending Admin Signatures (Classroom)'),
          findsOneWidget,
        );

        final Finder card = find.byKey(
          const Key('pending_sign_request_card_srq_0123456789abcdef01234567'),
        );
        await tester.scrollUntilVisible(
          card,
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(card, findsOneWidget);
        expect(find.text('Community Tour'), findsOneWidget);
        expect(find.text('Course'), findsOneWidget);
        expect(
          find.byKey(
            const Key('pending_sign_roles_srq_0123456789abcdef01234567'),
          ),
          findsOneWidget,
        );
        expect(find.text('Tourist · Neighbor'), findsOneWidget);

        // 1-tap Sign & Publish!
        final Finder signBtn = find.byKey(
          const Key('sign_publish_admin_req_srq_0123456789abcdef01234567'),
        );
        await tester.drag(find.byType(ListView), const Offset(0, -350));
        await tester.pumpAndSettle();
        await tester.ensureVisible(signBtn);
        await tester.pumpAndSettle();
        await tester.tap(signBtn);
        await tester.pumpAndSettle();

        expect(classroomSignedCallbackFired, isTrue);
        expect(
          find.byKey(const Key('classroom_sign_success_banner')),
          findsOneWidget,
        );
        expect(find.text('Signed & published to Classroom!'), findsOneWidget);
        expect(card, findsNothing);

        // Newly signed Community Tour course is immediately visible to Tourist in Tab 3 Classroom!
        final List<ClassroomCourseModel> touristCourses =
            educatorFacade.loadClassroomCourses(
          callerRolesOverride: const <String>['tourist'],
        );
        expect(
          touristCourses.any((ClassroomCourseModel c) =>
              c.id == 'community-tour' && c.title == 'Community Tour'),
          isTrue,
        );
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Hides Pending Admin Signatures (Classroom) for Moderator (strictly Owner | BoardAdmin | Educator only)',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade modFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          activeMemberRoles: const <String>['moderator'],
          initialPendingAdminSignRequests: const <PendingAdminSignRequestModel>[
            _communityTourSignRequest,
          ],
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: WorkshopAdminLoginSheet(facade: modFacade),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('pending_admin_sign_requests_section')),
          findsNothing,
        );

        // Facade also enforces fail-closed RBAC even if invoked directly
        final AdminSignCompleteResult denied =
            await modFacade.approveAndSignAdminRequest(_communityTourSignRequest);
        expect(denied.success, isFalse);
        expect(denied.errorCode, equals('RELAY_CHANNEL_ACL_DENIED'));
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('(e) R3.3 Client Diagnostics Scrubbing & Sprint F Static Invariants', () {
    test('_scrubDiagnosticsR33 scrubs mcl_, srq_, and steward_note payloads', () {
      const String dirty =
          'claim=mcl_0123456789abcdef01234567 req=srq_fedcba9876543210fedcba98 '
          '{"steward_note":"Ask for Faith at 0712345678"} '
          'steward_note=Behind_Market_Stall_4';

      final String scrubbed = FakeAppRuntimeFacade.scrubDiagnosticsR33(dirty);
      expect(scrubbed, isNot(contains('mcl_0123456789abcdef01234567')));
      expect(scrubbed, isNot(contains('srq_fedcba9876543210fedcba98')));
      expect(scrubbed, isNot(contains('Ask for Faith')));
      expect(scrubbed, isNot(contains('0712345678')));
      expect(scrubbed, isNot(contains('Behind_Market_Stall_4')));
      expect(scrubbed, contains('<REDACTED_R3_3>'));

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade();
      final SafeDiagnosticsResult diag = facade.buildSafeDiagnostics(
        lastTraceId: 'mcl_0123456789abcdef01234567',
      );
      expect(diag.diagnosticsText, isNot(contains('mcl_0123456789abcdef01234567')));
      expect(diag.diagnosticsText, contains('last_trace_id=<REDACTED_R3_3>'));
    });

    test('Sprint F presentation files maintain zero Material/Cupertino icons, zero DAG-03, and zero BTCMap copy', () {
      const List<String> presentationFiles = <String>[
        'lib/presentation/screens/merchant_claim_sheet.dart',
        'lib/presentation/screens/workshop_admin_login_sheet.dart',
        'lib/presentation/screens/local_merchant_map_sheet.dart',
        'lib/presentation/tabs/market_tab.dart',
        'lib/presentation/app_shell.dart',
      ];
      for (final String rel in presentationFiles) {
        final File f = File(rel);
        expect(f.existsSync(), isTrue, reason: 'Expected $rel to exist');
        final String src = f.readAsStringSync();
        final String nonCommentSrc = src
            .split('\n')
            .where((String line) => !line.trimLeft().startsWith('//'))
            .join('\n');
        expect(nonCommentSrc, isNot(contains('Icons.')),
            reason: 'Zero Material Icons in $rel');
        expect(nonCommentSrc, isNot(contains('CupertinoIcons.')),
            reason: 'Zero CupertinoIcons in $rel');
        expect(
          RegExp(
            r'''^\s*import\s+['"][^'"]*(?:dart:ffi|core/security/|rust_ffi_runtime_facade\.dart)''',
            multiLine: true,
          ).hasMatch(nonCommentSrc),
          isFalse,
          reason: 'DAG-03 import violation in $rel',
        );
        // Zero user-facing "BTCMap" brand strings in non-comment Dart code
        // (preserving legacy wire enum `'btcmap_regional'` and existing widget key `'market_btcmap_card'`).
        expect(
          nonCommentSrc.contains('BTCMap'),
          isFalse,
          reason: 'Zero user-facing BTCMap brand strings in $rel',
        );
        expect(
          RegExp(
            r'''(?:Text\(|labelText:|hintText:|tooltip:)\s*['"][^'"]*btcmap[^'"]*['"]''',
            caseSensitive: false,
          ).hasMatch(nonCommentSrc),
          isFalse,
          reason: 'Zero user-facing btcmap UI copy in $rel',
        );
      }
    });
  });
}
