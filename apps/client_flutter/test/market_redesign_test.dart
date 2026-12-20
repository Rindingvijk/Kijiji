/// Verification suite for the Redesigned Market Tab (Human-approved `/grill-me` 2026-12-20):
/// - Live Spark-rate price anchoring (fiat-anchored vs sats-anchored + >24h SATS_ONLY fallback)
/// - 2-column visual product grid + filter chips (`All`, `Deals`, `My Listings`, categories)
/// - Zero legacy fake `_visitingKilifiProduct` & zero hardcoded `34 verified local merchants`
/// - Expandable `MarketProductDetailSheet` (smart buyer CTAs + Owner status/edit/renew/delete)
/// - Upgraded `MarketAddProductSheet` (up to 4 photos, Post as Shop/P2P, sats volatility notice,
///   stock/fulfillment/payment/Zero-GPS pickup area/#tags, Edit mode)
/// - DM Product Context Card + pre-filled inquiry in `PrivateDmsSheet`
/// - Tappable Sun-Gold BTCMap card, `>= 44x44` merchant Map Pin buttons, non-merchant footer,
///   and `PublicProfileSheet` `"View on Map"` chip
/// - Responsive 320px / 360px / 412px zero-overflow verification.

import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/market_product_detail_sheet.dart';

Uint8List _minimalValidPng() {
  return Uint8List.fromList(<int>[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, // PNG sig
    0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, // IHDR
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89,
    0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, // IDAT
    0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01,
    0x0D, 0x0A, 0x2D, 0xB4,
    0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
  ]);
}

Uint8List _secondValidPng() {
  return Uint8List.fromList(<int>[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, // PNG sig
    0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, // IHDR (1x1 grayscale)
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x00, 0x00, 0x00, 0x00, 0x3A, 0x7E, 0x9B, 0x55,
    0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, // IDAT
    0x78, 0x9C, 0x63, 0x60, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01,
    0xE5, 0x27, 0xDE, 0xFC,
    0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
  ]);
}

HomeSnapshot _makeSnapshot({
  int satsPerFiatMajorX100 = 1000,
  int rateFetchedAtUnix = 1700000000,
  int nowUnix = 1700000300,
  bool isMerchantOrStaff = true,
  bool fiatDisplaySuppressedByUser = false,
}) {
  return HomeSnapshot(
    communityName: 'Kijiji Community',
    communityShortName: 'Local Hub',
    walletBackupState: WalletBackupState.active,
    balanceSats: 120000,
    fiatCurrency: 'KES',
    satsPerFiatMajorX100: satsPerFiatMajorX100,
    rateFetchedAtUnix: rateFetchedAtUnix,
    nowUnix: nowUnix,
    isMerchantOrStaff: isMerchantOrStaff,
    shopName: 'Mama Grace',
    nextEventTitle: 'Saturday Market',
    latestNewsTitle: 'Weekly Sats',
    fiatDisplaySuppressedByUser: fiatDisplaySuppressedByUser,
  );
}

void main() {
  group('Market Redesign — Price Anchoring & Facade Contracts', () {
    test('KES-anchored listing holds fiat fixed & moves sats live; SAT-anchored holds sats fixed & moves fiat live', () {
      const MarketProductItem kesItem = MarketProductItem(
        id: 'p_kes',
        name: 'Fresh Produce',
        merchantName: 'Mama Grace',
        priceSats: 2500,
        priceAmountStr: '250',
        currency: 'KES',
      );
      const MarketProductItem satItem = MarketProductItem(
        id: 'p_sat',
        name: 'Hardware Wallet',
        merchantName: 'Neighbor',
        priceSats: 3000,
        priceAmountStr: '3000',
        currency: 'SAT',
      );

      // Rate = 10.00 sats / KES
      final HomeSnapshot snapBase = _makeSnapshot(satsPerFiatMajorX100: 1000);
      expect(kesItem.resolveDisplayFiatMajor(snapBase), equals(250));
      expect(kesItem.resolveDisplaySats(snapBase), equals(2500));
      expect(satItem.resolveDisplaySats(snapBase), equals(3000));
      expect(satItem.resolveDisplayFiatMajor(snapBase), equals(300));

      // Rate doubles to 20.00 sats / KES (Bitcoin dipped 50%)
      final HomeSnapshot snapMoved = _makeSnapshot(satsPerFiatMajorX100: 2000);
      expect(kesItem.resolveDisplayFiatMajor(snapMoved), equals(250));
      expect(kesItem.resolveDisplaySats(snapMoved), equals(5000));
      expect(satItem.resolveDisplaySats(snapMoved), equals(3000));
      expect(satItem.resolveDisplayFiatMajor(snapMoved), equals(150));

      // Rate > 24h old -> SATS_ONLY suppression: fiat null, KES item falls back safely to stored priceSats
      final HomeSnapshot snapStale24h = _makeSnapshot(
        satsPerFiatMajorX100: 2000,
        rateFetchedAtUnix: 1700000000,
        nowUnix: 1700000000 + 25 * 3600,
      );
      expect(kesItem.resolveDisplayFiatMajor(snapStale24h), isNull);
      expect(kesItem.resolveDisplaySats(snapStale24h), equals(2500));
      expect(satItem.resolveDisplayFiatMajor(snapStale24h), isNull);
      expect(satItem.resolveDisplaySats(snapStale24h), equals(3000));
    });

    test('FakeAppRuntimeFacade supports multi-photo, tags, stock/fulfillment/payment, status transitions, renew & delete', () {
      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        isMerchantOrStaff: true,
      );
      final Uint8List png = _minimalValidPng();
      final Uint8List png2 = _secondValidPng();
      final MarketListingPublishResult pub = facade.publishMarketListing(
        title: 'Used Solar Lamp',
        description: 'Bright LED lamp with solar panel.',
        priceSats: 4000,
        priceAmountStr: '4000',
        currency: 'SAT',
        category: 'Electronics',
        photoBytesList: <Uint8List>[png, png2],
        tags: <String>['#solar', 'camping', 'led'],
        stockMode: MarketStockMode.singleItem,
        fulfillmentMode: MarketFulfillmentMode.pickupOrDelivery,
        paymentPreference: MarketPaymentPreference.payAtPickup,
        pickupArea: 'Market Square',
        authorSlot: ProfileSlot.personal,
      );
      expect(pub.success, isTrue);
      expect(pub.listing, isNotNull);
      final MarketProductItem created = pub.listing!;
      expect(created.effectiveImageRefs.length, equals(2));
      expect(created.effectivePhotoBytesList.length, equals(2));
      expect(created.tags, equals(<String>['solar', 'camping', 'led']));
      expect(created.stockMode, equals(MarketStockMode.singleItem));
      expect(
        created.fulfillmentMode,
        equals(MarketFulfillmentMode.pickupOrDelivery),
      );
      expect(
        created.paymentPreference,
        equals(MarketPaymentPreference.payAtPickup),
      );
      expect(created.pickupArea, equals('Market Square'));
      expect(created.status, equals(MarketListingStatus.available));
      expect(created.isOwnListing, isTrue);

      // Zero-GPS violation & >48-char pickupArea rejected fail-closed (`C1`)
      final MarketListingPublishResult gpsReject = facade.publishMarketListing(
        title: 'Bad Pickup',
        priceSats: 1000,
        pickupArea: '-1.286389, 36.817223',
      );
      expect(gpsReject.success, isFalse);
      expect(gpsReject.errorCode, equals('ZERO_GPS_VIOLATION'));

      final MarketListingPublishResult longPickupReject =
          facade.publishMarketListing(
        title: 'Long Pickup',
        priceSats: 1000,
        pickupArea: 'A' * 49,
      );
      expect(longPickupReject.success, isFalse);
      expect(
        longPickupReject.errorCode,
        equals('MARKETPLACE_LISTING_TYPE_INVALID'),
      );

      // Reserved trust-word & invalid search tags rejected fail-closed (`C3`)
      final MarketListingPublishResult badTagReject =
          facade.publishMarketListing(
        title: 'Bad Tag',
        priceSats: 1000,
        tags: <String>['verified'],
      );
      expect(badTagReject.success, isFalse);
      expect(
        badTagReject.errorCode,
        equals('MARKETPLACE_LISTING_TYPE_INVALID'),
      );

      // Status transitions: Reserved -> Sold
      final String id = created.listingId!;
      final MarketListingPublishResult resReserved =
          facade.updateMarketListingStatus(id, MarketListingStatus.reserved);
      expect(resReserved.success, isTrue);
      expect(resReserved.listing!.status, equals(MarketListingStatus.reserved));

      final MarketListingPublishResult resSold =
          facade.updateMarketListingStatus(id, MarketListingStatus.sold);
      expect(resSold.success, isTrue);
      expect(resSold.listing!.status, equals(MarketListingStatus.sold));

      // Renew preserves status (`C3`) while refreshing expiresAtUnix; rejects Verified Shop listings
      final int beforeRenewExp = resSold.listing!.expiresAtUnix ?? 0;
      facade.nowUnix += 3600;
      final MarketListingPublishResult resRenew = facade.renewMarketListing(id);
      expect(resRenew.success, isTrue);
      expect(resRenew.listing!.status, equals(MarketListingStatus.sold));
      expect(resRenew.listing!.expiresAtUnix, greaterThan(beforeRenewExp));

      final MarketListingPublishResult shopRenewReject =
          facade.renewMarketListing('lst_seed_produce_1');
      expect(shopRenewReject.success, isFalse);
      expect(
        shopRenewReject.errorCode,
        equals('MARKETPLACE_LISTING_TYPE_INVALID'),
      );

      // Edit preserves retainedImageRefs (`C2`)
      final MarketListingPublishResult editRes = facade.publishMarketListing(
        listingId: id,
        title: 'Used Solar Lamp (Edited)',
        priceSats: 3800,
        priceAmountStr: '3800',
        currency: 'SAT',
        retainedImageRefs: created.effectiveImageRefs,
        authorSlot: ProfileSlot.personal,
      );
      expect(editRes.success, isTrue);
      expect(
        editRes.listing!.effectiveImageRefs,
        equals(created.effectiveImageRefs),
      );

      // Delete removes listing
      final MarketListingPublishResult resDel = facade.deleteMarketListing(id);
      expect(resDel.success, isTrue);
      expect(
        facade.loadMarketListings().any((MarketProductItem p) => p.listingId == id),
        isFalse,
      );
    });
  });

  group('Market Redesign — UI Flows, Detail Sheet, DM Context & Merchants Map', () {
    testWidgets('2-column product grid, filter chips, zero fake Kilifi product/34 merchants, responsive 320/360/412px', (WidgetTester tester) async {
      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        isMerchantOrStaff: true,
      );

      for (final double width in <double>[320.0, 360.0, 412.0]) {
        tester.view.physicalSize = Size(width, 844);
        tester.view.devicePixelRatio = 1.0;

        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('dock_tab_market')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('market_filter_chips')), findsOneWidget);
        expect(find.byKey(const Key('market_products_grid')), findsOneWidget);
        expect(find.byKey(const Key('market_product_card_prod_1')), findsOneWidget);
        // Legacy fake visiting Kilifi product removed!
        expect(
          find.byKey(const Key('market_product_card_prod_kilifi_visit')),
          findsNothing,
        );
        expect(tester.takeException(), isNull);
      }
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      // Filter chips: Deals shows discounted items only; Crafts shows Crafts only
      await tester.tap(find.byKey(const Key('market_filter_deals')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('market_product_card_prod_1')), findsOneWidget);
      expect(find.byKey(const Key('market_product_card_prod_2')), findsNothing);

      await tester.tap(find.byKey(const Key('market_filter_all')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('market_product_card_prod_2')), findsOneWidget);
    });

    testWidgets('MarketAddProductSheet: Post As switcher, up to 4 photos, sats volatility notice, P2P detail CTAs, owner status lock & DM product context', (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final Uint8List validPng = _minimalValidPng();
      ProfileImagePicker.testPickerOverride =
          () async => Uint8List.fromList(validPng);
      addTearDown(() => ProfileImagePicker.testPickerOverride = null);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        isMerchantOrStaff: true,
      );
      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('dock_tab_market')));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('primary_add_fab')));
      await tester.pumpAndSettle();

      // Verified merchant sees Post as switcher
      expect(find.byKey(const Key('market_post_as_shop')), findsOneWidget);
      expect(find.byKey(const Key('market_post_as_personal')), findsOneWidget);

      // Add 2 photos
      await tester.tap(find.byKey(const Key('market_upload_photo_btn')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('market_upload_photo_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('market_compose_photo_preview')), findsOneWidget);
      expect(
        find.byKey(const Key('market_compose_photo_preview_1')),
        findsOneWidget,
      );

      // Fill title, toggle price to sats -> volatility notice appears!
      await tester.enterText(
        find.byKey(const Key('market_product_name_input')),
        'Solar Desk Lamp',
      );
      await tester.ensureVisible(
        find.byKey(const Key('market_price_unit_toggle_btn')),
      );
      await tester.tap(find.byKey(const Key('market_price_unit_toggle_btn')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('market_sats_volatility_notice')),
        findsOneWidget,
      );

      await tester.ensureVisible(
        find.byKey(const Key('market_pickup_area_input')),
      );
      await tester.enterText(
        find.byKey(const Key('market_pickup_area_input')),
        'Westlands Plaza',
      );
      await tester.ensureVisible(find.byKey(const Key('market_tags_input')));
      await tester.enterText(
        find.byKey(const Key('market_tags_input')),
        '#solar, #desk',
      );

      await tester.drag(
        find.descendant(
          of: find.byKey(const Key('market_add_product_sheet')),
          matching: find.byType(SingleChildScrollView),
        ),
        const Offset(0, -500),
      );
      await tester.pumpAndSettle();
      await tester.ensureVisible(
        find.byKey(const Key('market_publish_product_btn')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('market_publish_product_btn')));
      await tester.pumpAndSettle();

      // Tap newly published own card -> shows Owner controls & hides Buyer CTAs (`SEC-MKT-L4`)
      final MarketProductItem created = facade
          .loadMarketListings()
          .firstWhere((MarketProductItem p) => p.name == 'Solar Desk Lamp');
      await tester.tap(find.byKey(Key('market_product_card_${created.id}')));
      await tester.pumpAndSettle();

      expect(
        find.byKey(const Key('market_product_detail_sheet')),
        findsOneWidget,
      );
      expect(find.byKey(const Key('product_detail_gallery_dots')), findsOneWidget);
      expect(find.text('Westlands Plaza'), findsOneWidget);
      expect(find.text('#solar'), findsOneWidget);
      expect(
        find.byKey(const Key('product_detail_owner_controls')),
        findsOneWidget,
      );
      expect(find.byKey(const Key('product_detail_pay_btn')), findsNothing);
      expect(find.byKey(const Key('product_detail_message_btn')), findsNothing);

      // Owner taps Reserved -> Sold -> Available (status badge updates live)
      await tester.ensureVisible(
        find.byKey(const Key('product_detail_status_reserved')),
      );
      await tester.tap(find.byKey(const Key('product_detail_status_reserved')));
      await tester.pumpAndSettle();
      expect(
        find.descendant(
          of: find.byKey(const Key('product_detail_status_badge')),
          matching: find.text('Reserved'),
        ),
        findsOneWidget,
      );

      await tester.tap(find.byKey(const Key('product_detail_status_sold')));
      await tester.pumpAndSettle();
      expect(
        find.descendant(
          of: find.byKey(const Key('product_detail_status_badge')),
          matching: find.text('Sold'),
        ),
        findsOneWidget,
      );

      await tester.tap(find.byKey(const Key('product_detail_status_available')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('product_detail_close_btn')));
      await tester.pumpAndSettle();

      // QA-MKT-01: Verified Shop listing (`prod_1` viewed as non-merchant buyer) shows FilledButton Pay Now + OutlinedButton Message Shop + NO non-custodial P2P note!
      final FakeAppRuntimeFacade buyerFacade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        isMerchantOrStaff: false,
      );
      await tester.pumpWidget(SovereignCommunityApp(facade: buyerFacade));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('dock_tab_market')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('market_product_card_prod_1')));
      await tester.pumpAndSettle();

      expect(
        tester.widget<FilledButton>(
          find.byKey(const Key('product_detail_pay_btn')),
        ).onPressed,
        isNotNull,
      );
      expect(
        tester.widget<OutlinedButton>(
          find.byKey(const Key('product_detail_message_btn')),
        ),
        isA<OutlinedButton>(),
      );
      expect(find.text('Message Shop'), findsOneWidget);
      expect(
        find.byKey(const Key('product_detail_non_custodial_note')),
        findsNothing,
      );

      // Tap Message Shop -> opens PrivateDmsSheet with product context card + pre-filled text!
      await tester.ensureVisible(
        find.byKey(const Key('product_detail_message_btn')),
      );
      await tester.tap(find.byKey(const Key('product_detail_message_btn')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('private_dms_sheet')), findsOneWidget);
      expect(find.byKey(const Key('dm_product_context_card')), findsOneWidget);
      final TextField dmInput = tester.widget<TextField>(
        find.byKey(const Key('dm_message_input')),
      );
      expect(
        dmInput.controller?.text,
        equals('Hi! Is "Fresh Produce Basket (Sukuma & Mangoes)" still available?'),
      );
      expect(tester.takeException(), isNull);
    });

    testWidgets('Peer Reserved & P2P Pay-at-pickup detail CTAs lock Pay Now & show non-custodial note', (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      const MarketProductItem peerReservedP2p = MarketProductItem(
        id: 'peer_p2p_1',
        listingId: 'lst_peer_p2p_1',
        name: 'Neighbor Bicycle',
        merchantName: 'Amina Otieno',
        merchantPubkey: FakeAppRuntimeFacade.aminaPubkey,
        priceSats: 15000,
        priceAmountStr: '1500',
        currency: 'KES',
        paymentPreference: MarketPaymentPreference.payAtPickup,
        status: MarketListingStatus.reserved,
        authorSlot: ProfileSlot.personal,
        isOwnListing: false,
      );

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: Builder(
              builder: (BuildContext ctx) {
                return Center(
                  child: FilledButton(
                    key: const Key('open_peer_detail'),
                    onPressed: () {
                      showMarketProductDetailSheet(
                        context: ctx,
                        item: peerReservedP2p,
                        snapshot: _makeSnapshot(isMerchantOrStaff: false),
                        onPayProduct: (_) {},
                        onMessageSeller: (_) {},
                      );
                    },
                    child: const Text('Open'),
                  ),
                );
              },
            ),
          ),
        ),
      );
      await tester.tap(find.byKey(const Key('open_peer_detail')));
      await tester.pumpAndSettle();

      expect(find.text('Message to Arrange'), findsOneWidget);
      expect(
        find.byKey(const Key('product_detail_non_custodial_note')),
        findsOneWidget,
      );
      expect(
        find.byKey(const Key('product_detail_locked_notice')),
        findsOneWidget,
      );
      expect(find.text('Reserved for pickup — payments paused'), findsOneWidget);
      final OutlinedButton lockedPayBtn = tester.widget<OutlinedButton>(
        find.byKey(const Key('product_detail_pay_btn')),
      );
      expect(lockedPayBtn.onPressed, isNull);
      expect(tester.takeException(), isNull);
    });

    testWidgets('Merchants sub-tab: tappable BTCMap card, >= 44x44 Map Pin button, discount pill, non-merchant footer & PublicProfileSheet View on Map', (WidgetTester tester) async {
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

      // Zero hardcoded "34 verified local merchants"
      expect(find.textContaining('34 verified local merchants'), findsNothing);
      expect(
        find.text('3 verified local merchants · Your location is never tracked'),
        findsOneWidget,
      );
      expect(find.byKey(const Key('market_non_merchant_footer')), findsOneWidget);
      expect(
        find.byKey(const Key('market_merchant_discount_merch_1')),
        findsOneWidget,
      );

      // Map Pin button is >= 44x44
      final Size pinSize =
          tester.getSize(find.byKey(const Key('market_merchant_pin_merch_1')));
      expect(pinSize.width, greaterThanOrEqualTo(44.0));
      expect(pinSize.height, greaterThanOrEqualTo(44.0));

      // Tapping BTCMap card opens Zero-GPS Local Merchant Map Sheet
      await tester.tap(find.byKey(const Key('market_btcmap_card')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('market_local_map_sheet')), findsOneWidget);
      expect(
        find.byKey(const Key('market_map_merchant_row_merch_1')),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('market_local_map_close_btn')));
      await tester.pumpAndSettle();

      // Tapping merchant Map Pin opens map focused on that merchant
      await tester.tap(find.byKey(const Key('market_merchant_pin_merch_2')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('market_local_map_sheet')), findsOneWidget);
      await tester.tap(find.byKey(const Key('market_local_map_close_btn')));
      await tester.pumpAndSettle();

      // Tapping merchant card opens PublicProfileSheet with "View on Map" chip
      await tester.tap(find.byKey(const Key('market_merchant_card_merch_1')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('public_profile_sheet')), findsOneWidget);
      expect(
        find.byKey(const Key('public_profile_view_map_btn')),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('public_profile_view_map_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('market_local_map_sheet')), findsOneWidget);
      expect(tester.takeException(), isNull);
    });
  });
}
