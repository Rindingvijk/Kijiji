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

import 'dart:convert' show base64Encode;
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/compose_sheets.dart';
import 'package:project_communty_app/presentation/screens/market_product_detail_sheet.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/stift_icon.dart';

class _TestEnabledTextPolishAdapter extends TextPolishAdapter {
  _TestEnabledTextPolishAdapter({
    this.shouldFail = false,
    this.shouldThrow = false,
    this.overrideTitle,
    this.overrideDescription,
  });

  final bool shouldFail;
  final bool shouldThrow;
  final String? overrideTitle;
  final String? overrideDescription;
  final List<({String title, String description})> calls =
      <({String title, String description})>[];

  @override
  bool get isEnabled => true;

  @override
  Future<TextPolishResult> polishListingText({
    required String title,
    required String description,
  }) async {
    calls.add((title: title, description: description));
    if (shouldThrow) {
      throw StateError('Simulated local model offline');
    }
    if (shouldFail) {
      return TextPolishResult(
        success: false,
        title: title,
        description: description,
        errorCode: 'TEST_POLISH_ERR',
        errorMessage: 'Local assistant busy.',
      );
    }
    return TextPolishResult(
      success: true,
      title: overrideTitle ?? 'Polished: $title',
      description: overrideDescription ?? 'Clear & friendly: $description',
    );
  }
}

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

      // Missing category rejected fail-closed (Rust/Dart parity)
      final MarketListingPublishResult noCatReject =
          facade.publishMarketListing(
        title: 'No Category Item',
        priceSats: 1000,
        category: null,
      );
      expect(noCatReject.success, isFalse);
      expect(
        noCatReject.errorCode,
        equals('MARKETPLACE_LISTING_TYPE_INVALID'),
      );

      // Zero-GPS violation & >48-char pickupArea rejected fail-closed (`C1`)
      final MarketListingPublishResult gpsReject = facade.publishMarketListing(
        title: 'Bad Pickup',
        priceSats: 1000,
        category: 'Goods',
        pickupArea: '-1.286389, 36.817223',
      );
      expect(gpsReject.success, isFalse);
      expect(gpsReject.errorCode, equals('ZERO_GPS_VIOLATION'));

      final MarketListingPublishResult longPickupReject =
          facade.publishMarketListing(
        title: 'Long Pickup',
        priceSats: 1000,
        category: 'Goods',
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
        category: 'Goods',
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
        category: 'Electronics',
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
      await tester.enterText(
        find.byKey(const Key('market_product_price_input')),
        '3500',
      );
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
      await tester.ensureVisible(
        find.byKey(const Key('market_cat_electronics')),
      );
      await tester.tap(find.byKey(const Key('market_cat_electronics')));
      await tester.pumpAndSettle();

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
        find.text('3 verified · 1 OpenStreetMap · Your location is never tracked'),
        findsOneWidget,
      );
      expect(
        find.byKey(const Key('market_merchant_discount_merch_1')),
        findsOneWidget,
      );
      await tester.dragUntilVisible(
        find.byKey(const Key('market_non_merchant_footer')),
        find.byKey(const Key('market_merchants_list')),
        const Offset(0, -250),
      );
      expect(find.byKey(const Key('market_non_merchant_footer')), findsOneWidget);
      await tester.dragUntilVisible(
        find.byKey(const Key('market_btcmap_card')),
        find.byKey(const Key('market_merchants_list')),
        const Offset(0, 250),
      );
      await tester.pumpAndSettle();

      // Map Pin button is >= 44x44
      final Size pinSize =
          tester.getSize(find.byKey(const Key('market_merchant_pin_merch_1')));
      expect(pinSize.width, greaterThanOrEqualTo(44.0));
      expect(pinSize.height, greaterThanOrEqualTo(44.0));

      // Tapping BTCMap card opens embedded interactive Zero-GPS Local Merchant Map Sheet (`ADR-0007`)
      await tester.tap(find.byKey(const Key('market_btcmap_card')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('market_local_map_sheet')), findsOneWidget);
      expect(
        find.byKey(const Key('local_merchant_flutter_map')),
        findsOneWidget,
      );
      expect(find.byKey(const Key('map_pin_merch_1')), findsOneWidget);
      expect(
        find.byKey(const Key('map_selected_merchant_card')),
        findsOneWidget,
      );
      // Strictly ZERO external URL copy buttons or external btcmap.org redirects (`ADR-0007`)
      expect(
        find.byKey(const Key('market_local_map_copy_url_btn')),
        findsNothing,
      );
      expect(find.textContaining('btcmap.org'), findsNothing);
      await tester.tap(find.byKey(const Key('market_local_map_close_btn')));
      await tester.pumpAndSettle();

      // Tapping merchant Map Pin opens embedded map focused on that merchant
      await tester.tap(find.byKey(const Key('market_merchant_pin_merch_2')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('market_local_map_sheet')), findsOneWidget);
      expect(
        find.byKey(const Key('local_merchant_flutter_map')),
        findsOneWidget,
      );
      expect(
        tester
            .widget<Text>(find.byKey(const Key('map_selected_merchant_name')))
            .data,
        equals('Local Grain Mill'),
      );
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
      expect(
        find.byKey(const Key('local_merchant_flutter_map')),
        findsOneWidget,
      );
      expect(tester.takeException(), isNull);
    });
  });

  group('Market Polish — Web Compression, BC-09 AI Seam, 12 Categories, Post As Switcher & Location Pin', () {
    test('Web compression constants, proportional 1600px downscale math, magic-byte sniffing & JPEG data URL decode', () {
      expect(maxRawUploadImageBytes, equals(15 * 1024 * 1024));
      expect(maxProfileImageBytes, equals(2 * 1024 * 1024));
      expect(maxCompressedImageDimensionPx, equals(1600));
      expect(
        webCompressionQualitySteps,
        equals(const <double>[0.85, 0.72, 0.58, 0.45]),
      );

      final ({int width, int height, bool needsScale}) landscape =
          computeScaledImageDimensions(4000, 3000);
      expect(landscape.needsScale, isTrue);
      expect(landscape.width, equals(1600));
      expect(landscape.height, equals(1200));

      final ({int width, int height, bool needsScale}) portrait =
          computeScaledImageDimensions(2000, 4000);
      expect(portrait.needsScale, isTrue);
      expect(portrait.width, equals(800));
      expect(portrait.height, equals(1600));

      final ({int width, int height, bool needsScale}) alreadySmall =
          computeScaledImageDimensions(1200, 900);
      expect(alreadySmall.needsScale, isFalse);
      expect(alreadySmall.width, equals(1200));
      expect(alreadySmall.height, equals(900));

      // Magic-byte sniffing accepts JPEG/PNG/WebP and rejects SVG/HTML/GIF fail-closed
      expect(detectSupportedImageMime(_minimalValidPng()), equals('image/png'));
      expect(
        detectSupportedImageMime(
          Uint8List.fromList(<int>[0xFF, 0xD8, 0xFF, 0xE0]),
        ),
        equals('image/jpeg'),
      );
      expect(
        detectSupportedImageMime(
          Uint8List.fromList(<int>[
            0x52, 0x49, 0x46, 0x46, 0x24, 0x00, 0x00, 0x00,
            0x57, 0x45, 0x42, 0x50,
          ]),
        ),
        equals('image/webp'),
      );
      expect(
        detectSupportedImageMime(
          Uint8List.fromList('<svg onload=alert(1)>'.codeUnits),
        ),
        isNull,
      );

      // CSP-safe `data:image/jpeg;base64,...` decoder
      final Uint8List fakeJpeg =
          Uint8List.fromList(<int>[0xFF, 0xD8, 0xFF, 0xD9]);
      final Uint8List? decoded = decodeJpegDataUrlBytes(
        'data:image/jpeg;base64,${base64Encode(fakeJpeg)}',
      );
      expect(decoded, equals(fakeJpeg));
      expect(decodeJpegDataUrlBytes('data:image/svg+xml;base64,PHN2Zz4='), isNull);
      expect(decodeJpegDataUrlBytes('blob:https://example.org/abc'), isNull);
    });

    test('SEC-MKT-01: extractImageDimensionsFromHeader parses PNG/JPEG/WebP headers & rejects 20000x20000 decompression bombs before decode', () {
      expect(maxTotalImagePixels, equals(100 * 1000 * 1000));

      // 1. Valid PNG (1x1)
      final ({int width, int height})? pngDims =
          extractImageDimensionsFromHeader(_minimalValidPng());
      expect(pngDims, isNotNull);
      expect(pngDims!.width, equals(1));
      expect(pngDims.height, equals(1));
      expect(areImageDimensionsWithinSafeLimits(pngDims.width, pngDims.height), isTrue);

      // 2. Oversized PNG decompression bomb (20000x20000 = 400 MP > 16384px & > 100 MP)
      final Uint8List bombPng = Uint8List.fromList(_minimalValidPng());
      ByteData.sublistView(bombPng)
        ..setUint32(16, 20000, Endian.big)
        ..setUint32(20, 20000, Endian.big);
      final ({int width, int height})? bombDims =
          extractImageDimensionsFromHeader(bombPng);
      expect(bombDims, isNotNull);
      expect(bombDims!.width, equals(20000));
      expect(bombDims.height, equals(20000));
      expect(
        areImageDimensionsWithinSafeLimits(bombDims.width, bombDims.height),
        isFalse,
      );
      // 12000x12000 = 144 MP (> 100 MP even though each side <= 16384px) MUST also reject!
      expect(areImageDimensionsWithinSafeLimits(12000, 12000), isFalse);

      // 3. Valid JPEG (skips APP0 & DHT 0xC4, reads SOF0 0xC0 1280x720)
      final Uint8List jpegHeader = Uint8List.fromList(<int>[
        0xFF, 0xD8, // SOI
        0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00, // APP0 (len 4)
        0xFF, 0xC4, 0x00, 0x04, 0x00, 0x00, // DHT (must skip!)
        0xFF, 0xC0, 0x00, 0x0B, // SOF0 (len 11)
        0x08, // precision
        0x02, 0xD0, // height = 720
        0x05, 0x00, // width = 1280
        0x01, 0x01, 0x11, 0x00,
        0xFF, 0xD9,
      ]);
      final ({int width, int height})? jpegDims =
          extractImageDimensionsFromHeader(jpegHeader);
      expect(jpegDims, equals((width: 1280, height: 720)));

      // 4. Valid WebP VP8X (1600x900), VP8L (640x480), and VP8 (320x240)
      final Uint8List vp8xWebp = Uint8List(30);
      vp8xWebp.setRange(0, 4, 'RIFF'.codeUnits);
      ByteData.sublistView(vp8xWebp).setUint32(4, 22, Endian.little);
      vp8xWebp.setRange(8, 12, 'WEBP'.codeUnits);
      vp8xWebp.setRange(12, 16, 'VP8X'.codeUnits);
      ByteData.sublistView(vp8xWebp).setUint32(16, 10, Endian.little);
      // width - 1 = 1599 = 0x00063F; height - 1 = 899 = 0x000383
      vp8xWebp[24] = 0x3F;
      vp8xWebp[25] = 0x06;
      vp8xWebp[26] = 0x00;
      vp8xWebp[27] = 0x83;
      vp8xWebp[28] = 0x03;
      vp8xWebp[29] = 0x00;
      expect(
        extractImageDimensionsFromHeader(vp8xWebp),
        equals((width: 1600, height: 900)),
      );

      final Uint8List vp8lWebp = Uint8List(25);
      vp8lWebp.setRange(0, 4, 'RIFF'.codeUnits);
      ByteData.sublistView(vp8lWebp).setUint32(4, 17, Endian.little);
      vp8lWebp.setRange(8, 12, 'WEBP'.codeUnits);
      vp8lWebp.setRange(12, 16, 'VP8L'.codeUnits);
      ByteData.sublistView(vp8lWebp).setUint32(16, 5, Endian.little);
      vp8lWebp[20] = 0x2F;
      final int vp8lBits = (640 - 1) | ((480 - 1) << 14);
      ByteData.sublistView(vp8lWebp).setUint32(21, vp8lBits, Endian.little);
      expect(
        extractImageDimensionsFromHeader(vp8lWebp),
        equals((width: 640, height: 480)),
      );

      final Uint8List vp8LossyWebp = Uint8List(30);
      vp8LossyWebp.setRange(0, 4, 'RIFF'.codeUnits);
      ByteData.sublistView(vp8LossyWebp).setUint32(4, 22, Endian.little);
      vp8LossyWebp.setRange(8, 12, 'WEBP'.codeUnits);
      vp8LossyWebp.setRange(12, 16, 'VP8 '.codeUnits);
      ByteData.sublistView(vp8LossyWebp).setUint32(16, 10, Endian.little);
      vp8LossyWebp[20] = 0x00; // keyframe bit = 0
      vp8LossyWebp[23] = 0x9D;
      vp8LossyWebp[24] = 0x01;
      vp8LossyWebp[25] = 0x2A;
      ByteData.sublistView(vp8LossyWebp).setUint16(26, 320, Endian.little);
      ByteData.sublistView(vp8LossyWebp).setUint16(28, 240, Endian.little);
      expect(
        extractImageDimensionsFromHeader(vp8LossyWebp),
        equals((width: 320, height: 240)),
      );

      // 5. Malformed / SVG / truncated bytes fail closed (`null`)
      expect(
        extractImageDimensionsFromHeader(
          Uint8List.fromList('<svg width="10" height="10"/>'.codeUnits),
        ),
        isNull,
      );
      expect(
        extractImageDimensionsFromHeader(Uint8List.fromList(<int>[0xFF, 0xD8, 0xFF, 0xD9])),
        isNull,
      );
    });

    test('12 default categories & CommunitySummaryModel.parseMarketCategories fallback/custom hydration', () {
      expect(
        marketListingCategories,
        equals(const <String>[
          'Food & Groceries',
          'Fresh Produce',
          'Clothing & Shoes',
          'Goods',
          'Home & Living',
          'Electronics',
          'Tools & Hardware',
          'Services',
          'Crafts',
          'Health & Beauty',
          'Bikes & Transport',
          'Other',
        ]),
      );
      expect(marketListingCategories.length, equals(12));

      // Null / empty / missing falls back cleanly to the 12 defaults
      expect(
        CommunitySummaryModel.parseMarketCategories(null),
        equals(marketListingCategories),
      );
      expect(
        CommunitySummaryModel.parseMarketCategories(<dynamic>[]),
        equals(marketListingCategories),
      );
      expect(
        CommunitySummaryModel.parseMarketCategories(<dynamic>['  ', '']),
        equals(marketListingCategories),
      );

      // Custom admin-configured categories hydrate in order & deduplicate
      expect(
        CommunitySummaryModel.parseMarketCategories(<dynamic>[
          ' Solar Kits ',
          'Farm Fresh',
          'solar kits',
          'Boda Parts',
        ]),
        equals(const <String>['Solar Kits', 'Farm Fresh', 'Boda Parts']),
      );
    });

    test('BC-09 TextPolishService defaults to disabled and enforces minimal payload, bounds & error resilience', () async {
      expect(TextPolishService.disabled.isEnabled, isFalse);
      final TextPolishResult disabledRes =
          await TextPolishService.disabled.polishListingText(
        title: 'Fresh Mangoes',
        description: 'Sweet coastal harvest',
      );
      expect(disabledRes.success, isFalse);
      expect(disabledRes.errorCode, equals('TEXT_POLISH_DISABLED'));
      expect(disabledRes.title, equals('Fresh Mangoes'));

      final _TestEnabledTextPolishAdapter adapter =
          _TestEnabledTextPolishAdapter();
      final TextPolishService enabledService =
          TextPolishService(adapter: adapter);
      expect(enabledService.isEnabled, isTrue);

      // Empty draft rejected before calling adapter
      final TextPolishResult emptyRes = await enabledService.polishListingText(
        title: '   ',
        description: '',
      );
      expect(emptyRes.success, isFalse);
      expect(emptyRes.errorCode, equals('TEXT_POLISH_EMPTY_DRAFT'));
      expect(adapter.calls, isEmpty);

      // Valid draft passes ONLY sanitized title/description
      final TextPolishResult okRes = await enabledService.polishListingText(
        title: 'Avocado\x00 Crate',
        description: 'Picked\x07 today',
      );
      expect(okRes.success, isTrue);
      expect(adapter.calls.length, equals(1));
      expect(adapter.calls.single.title, equals('Avocado Crate'));
      expect(adapter.calls.single.description, equals('Picked today'));
      expect(okRes.title, equals('Polished: Avocado Crate'));

      // Adapter returning explicit failure preserves user draft & returns adapter message
      final TextPolishService failingService = TextPolishService(
        adapter: _TestEnabledTextPolishAdapter(shouldFail: true),
      );
      final TextPolishResult failRes = await failingService.polishListingText(
        title: 'Solar Lamp',
        description: 'Bright LED',
      );
      expect(failRes.success, isFalse);
      expect(failRes.errorCode, equals('TEST_POLISH_ERR'));
      expect(failRes.errorMessage, equals('Local assistant busy.'));
      expect(failRes.title, equals('Solar Lamp'));

      // SEC-MKT-03: BiDi/invisible spoofing, C0/C1 controls, <script> angle brackets & single-line title enforcement
      final _TestEnabledTextPolishAdapter hostileOutputAdapter =
          _TestEnabledTextPolishAdapter(
        overrideTitle:
            'Fresh\n\tMangoes\r\n<script>alert(1)</script>\u202E\u2066\u200B\uFEFF\u061C\u2060\u00AD\u0085',
        overrideDescription:
            'Line 1\r\nLine 2\t<b>bold</b>\u202E\u200F\u009F\u0007',
      );
      final TextPolishService hardenedService =
          TextPolishService(adapter: hostileOutputAdapter);
      final TextPolishResult hardenedRes =
          await hardenedService.polishListingText(
        title: 'Fresh\nMangoes\u202E<b>',
        description: 'Sweet\u200B\u0085<script>',
      );
      expect(hardenedRes.success, isTrue);
      // Both input passed to adapter AND output returned to UI are stripped cleanly!
      expect(hostileOutputAdapter.calls.single.title, equals('Fresh Mangoesb'));
      expect(hostileOutputAdapter.calls.single.description, equals('Sweetscript'));
      expect(hardenedRes.title.contains('\n'), isFalse);
      expect(hardenedRes.title.contains('\r'), isFalse);
      expect(hardenedRes.title.contains('\t'), isFalse);
      expect(hardenedRes.title.contains('<'), isFalse);
      expect(hardenedRes.title.contains('>'), isFalse);
      expect(hardenedRes.title, equals('Fresh Mangoes scriptalert(1)/script'));
      expect(hardenedRes.description.contains('<'), isFalse);
      expect(hardenedRes.description.contains('>'), isFalse);
      expect(hardenedRes.description, equals('Line 1\nLine 2 bbold/b'));

      // Throwing adapter fails gracefully without losing user draft
      final TextPolishService throwingService = TextPolishService(
        adapter: _TestEnabledTextPolishAdapter(shouldThrow: true),
      );
      final TextPolishResult errRes = await throwingService.polishListingText(
        title: 'Solar Lamp',
        description: 'Bright LED',
      );
      expect(errRes.success, isFalse);
      expect(errRes.errorCode, equals('TEXT_POLISH_UNAVAILABLE'));
      expect(errRes.title, equals('Solar Lamp'));
      expect(errRes.description, equals('Bright LED'));
    });

    testWidgets('Mandatory category validation, 12 default & custom community categories in Composer + MarketTabBody', (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      // 1. Default 12 categories: blocks submit when none selected -> succeeds after picking one of the 12
      final FakeAppRuntimeFacade defaultFacade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        isMerchantOrStaff: true,
      );
      await tester.pumpWidget(SovereignCommunityApp(facade: defaultFacade));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('dock_tab_market')));
      await tester.pumpAndSettle();

      // Market filter chips include new 12-category defaults (scroll horizontal strip to Fresh Produce)
      final Finder chipScrollable = find.descendant(
        of: find.byKey(const Key('market_filter_chips')),
        matching: find.byType(Scrollable),
      );
      await tester.scrollUntilVisible(
        find.byKey(const Key('market_filter_fresh_produce')),
        140,
        scrollable: chipScrollable,
      );
      expect(find.byKey(const Key('market_filter_fresh_produce')), findsOneWidget);

      await tester.tap(find.byKey(const Key('primary_add_fab')));
      await tester.pumpAndSettle();

      expect(find.text('Category (required)'), findsOneWidget);
      // All 12 default category chips are rendered
      for (final String cat in marketListingCategories) {
        expect(
          find.byKey(Key('market_cat_${marketCategoryKeySuffix(cat)}')),
          findsOneWidget,
          reason: 'Expected category chip for "$cat"',
        );
      }

      await tester.enterText(
        find.byKey(const Key('market_product_name_input')),
        'Cargo Bike Rack',
      );
      await tester.ensureVisible(
        find.byKey(const Key('market_product_price_input')),
      );
      await tester.enterText(
        find.byKey(const Key('market_product_price_input')),
        '450',
      );
      await tester.pumpAndSettle();

      // Submit WITHOUT selecting a category -> blocked with inline error!
      await tester.ensureVisible(
        find.byKey(const Key('market_publish_product_btn')),
      );
      await tester.tap(find.byKey(const Key('market_publish_product_btn')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('market_add_product_sheet')), findsOneWidget);
      expect(
        find.text('Please select a category for your listing.'),
        findsOneWidget,
      );
      expect(
        find.byKey(const Key('market_category_required_indicator')),
        findsOneWidget,
      );

      // Pick 'Bikes & Transport' -> error clears & publish succeeds!
      await tester.ensureVisible(
        find.byKey(const Key('market_cat_bikes_transport')),
      );
      await tester.tap(find.byKey(const Key('market_cat_bikes_transport')));
      await tester.pumpAndSettle();
      expect(
        find.text('Please select a category for your listing.'),
        findsNothing,
      );

      await tester.ensureVisible(
        find.byKey(const Key('market_publish_product_btn')),
      );
      await tester.tap(find.byKey(const Key('market_publish_product_btn')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('market_add_product_sheet')), findsNothing);
      final MarketProductItem created = defaultFacade
          .loadMarketListings()
          .firstWhere((MarketProductItem p) => p.name == 'Cargo Bike Rack');
      expect(created.category, equals('Bikes & Transport'));

      // 2. Custom community admin categories hydrate cleanly in both MarketTabBody & MarketAddProductSheet
      final FakeAppRuntimeFacade customFacade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        isMerchantOrStaff: true,
        initialMarketCategories: const <String>[
          'Solar Kits',
          'Farm Fresh',
          'Boda Parts',
        ],
      );
      await tester.pumpWidget(SovereignCommunityApp(facade: customFacade));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('dock_tab_market')));
      await tester.pumpAndSettle();

      final Finder customChipScrollable = find.descendant(
        of: find.byKey(const Key('market_filter_chips')),
        matching: find.byType(Scrollable),
      );
      await tester.scrollUntilVisible(
        find.byKey(const Key('market_filter_solar_kits')),
        140,
        scrollable: customChipScrollable,
      );
      expect(find.byKey(const Key('market_filter_solar_kits')), findsOneWidget);
      await tester.scrollUntilVisible(
        find.byKey(const Key('market_filter_farm_fresh')),
        140,
        scrollable: customChipScrollable,
      );
      expect(find.byKey(const Key('market_filter_farm_fresh')), findsOneWidget);
      await tester.scrollUntilVisible(
        find.byKey(const Key('market_filter_boda_parts')),
        140,
        scrollable: customChipScrollable,
      );
      expect(find.byKey(const Key('market_filter_boda_parts')), findsOneWidget);
      expect(find.byKey(const Key('market_filter_electronics')), findsNothing);

      await tester.tap(find.byKey(const Key('primary_add_fab')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('market_cat_solar_kits')), findsOneWidget);
      expect(find.byKey(const Key('market_cat_farm_fresh')), findsOneWidget);
      expect(find.byKey(const Key('market_cat_boda_parts')), findsOneWidget);

      await tester.enterText(
        find.byKey(const Key('market_product_name_input')),
        '50W Rooftop Panel',
      );
      await tester.ensureVisible(find.byKey(const Key('market_cat_solar_kits')));
      await tester.tap(find.byKey(const Key('market_cat_solar_kits')));
      await tester.pumpAndSettle();
      await tester.ensureVisible(
        find.byKey(const Key('market_product_price_input')),
      );
      await tester.enterText(
        find.byKey(const Key('market_product_price_input')),
        '1500',
      );
      await tester.ensureVisible(
        find.byKey(const Key('market_publish_product_btn')),
      );
      await tester.tap(find.byKey(const Key('market_publish_product_btn')));
      await tester.pumpAndSettle();

      final MarketProductItem customCreated = customFacade
          .loadMarketListings()
          .firstWhere((MarketProductItem p) => p.name == '50W Rooftop Panel');
      expect(customCreated.category, equals('Solar Kits'));

      // 3. Edit mode pre-selects initialListing.category
      await tester.tap(
        find.byKey(Key('market_product_card_${customCreated.id}')),
      );
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.byKey(const Key('product_detail_edit_btn')));
      await tester.tap(find.byKey(const Key('product_detail_edit_btn')));
      await tester.pumpAndSettle();
      expect(
        tester
            .widget<ChoiceChip>(find.byKey(const Key('market_cat_solar_kits')))
            .selected,
        isTrue,
      );
      expect(tester.takeException(), isNull);
    });

    testWidgets('Removed scope badge + prominent Espresso (#1E1512) vs Sun-Gold (#F9C53D) Post As switcher (>= 48dp, 320px safe)', (WidgetTester tester) async {
      tester.view.physicalSize = const Size(320, 740);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        isMerchantOrStaff: true,
        shopName: 'Mama Grace',
      );
      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('dock_tab_market')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('primary_add_fab')));
      await tester.pumpAndSettle();

      // Scope badge pill is completely removed
      expect(find.byKey(const Key('market_compose_scope_badge')), findsNothing);
      expect(find.textContaining('Local Hub · Community Market'), findsNothing);

      // Post As 2-column switcher has >= 48dp height and Espresso selected by default
      final Finder personalFinder =
          find.byKey(const Key('market_post_as_personal'));
      final Finder shopFinder = find.byKey(const Key('market_post_as_shop'));
      expect(personalFinder, findsOneWidget);
      expect(shopFinder, findsOneWidget);

      expect(tester.getSize(personalFinder).height, greaterThanOrEqualTo(48.0));
      expect(tester.getSize(shopFinder).height, greaterThanOrEqualTo(48.0));

      expect(
        tester.widget<Material>(personalFinder).color,
        equals(KijijiTokens.surfaceEspresso),
      );
      expect(
        tester.widget<Material>(shopFinder).color,
        equals(KijijiTokens.surfacePaper),
      );
      expect(
        tester
            .widget<KijijiStiftIcon>(
              find.descendant(
                of: personalFinder,
                matching: find.byType(KijijiStiftIcon),
              ),
            )
            .icon,
        equals(StiftIconId.person),
      );
      expect(
        tester
            .widget<KijijiStiftIcon>(
              find.descendant(
                of: shopFinder,
                matching: find.byType(KijijiStiftIcon),
              ),
            )
            .icon,
        equals(StiftIconId.verified),
      );
      expect(
        find.descendant(of: shopFinder, matching: find.text('Mama Grace')),
        findsOneWidget,
      );

      // Tap My Shop (Verified) -> flips cleanly to Sun-Gold (#F9C53D) + Espresso ink
      await tester.tap(shopFinder);
      await tester.pumpAndSettle();

      expect(
        tester.widget<Material>(shopFinder).color,
        equals(KijijiTokens.surfaceSunGold),
      );
      expect(
        tester.widget<Material>(personalFinder).color,
        equals(KijijiTokens.surfacePaper),
      );
      expect(tester.takeException(), isNull);
    });

    testWidgets('Map Pin Icon uses StiftIconId.location across Merchant cards, LocalMerchantMapSheet & PublicProfileSheet View on Map', (WidgetTester tester) async {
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

      // 1. Merchant card pin button uses StiftIconId.location
      final KijijiStiftIcon merchantPinIcon = tester.widget<KijijiStiftIcon>(
        find.descendant(
          of: find.byKey(const Key('market_merchant_pin_merch_1')),
          matching: find.byType(KijijiStiftIcon),
        ),
      );
      expect(merchantPinIcon.icon, equals(StiftIconId.location));

      // 2. LocalMerchantMapSheet embedded map pin uses StiftIconId.location
      await tester.tap(find.byKey(const Key('market_merchant_pin_merch_1')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('local_merchant_flutter_map')),
        findsOneWidget,
      );
      final Iterable<KijijiStiftIcon> mapPinIcons =
          tester.widgetList<KijijiStiftIcon>(
        find.descendant(
          of: find.byKey(const Key('map_pin_merch_1')),
          matching: find.byType(KijijiStiftIcon),
        ),
      );
      expect(
        mapPinIcons.any((KijijiStiftIcon i) => i.icon == StiftIconId.location),
        isTrue,
      );
      expect(
        mapPinIcons.any((KijijiStiftIcon i) => i.icon == StiftIconId.pin),
        isFalse,
      );
      await tester.tap(find.byKey(const Key('market_local_map_close_btn')));
      await tester.pumpAndSettle();

      // 3. PublicProfileSheet "View on Map" chip uses StiftIconId.location
      await tester.tap(find.byKey(const Key('market_merchant_card_merch_1')));
      await tester.pumpAndSettle();
      final KijijiStiftIcon viewOnMapIcon = tester.widget<KijijiStiftIcon>(
        find.descendant(
          of: find.byKey(const Key('public_profile_view_map_btn')),
          matching: find.byType(KijijiStiftIcon),
        ),
      );
      expect(viewOnMapIcon.icon, equals(StiftIconId.location));
      expect(tester.takeException(), isNull);
    });

    testWidgets('BC-09 TextPolishService UI: hidden when disabled; visible + polishes & 1-tap Undo when enabled', (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
      );

      // 1. Default disabled -> Improve text button strictly hidden
      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('dock_tab_market')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('primary_add_fab')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('market_ai_polish_btn')), findsNothing);
      expect(find.byKey(const Key('market_ai_polish_undo_btn')), findsNothing);

      // 2. Enabled via test adapter -> visible, polishes active draft, and 1-tap Undo restores exact original!
      final _TestEnabledTextPolishAdapter adapter =
          _TestEnabledTextPolishAdapter();
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: Builder(
              builder: (BuildContext ctx) {
                return Center(
                  child: FilledButton(
                    key: const Key('open_ai_compose'),
                    onPressed: () {
                      showMarketAddProductSheet(
                        context: ctx,
                        snapshot: _makeSnapshot(),
                        textPolishService: TextPolishService(adapter: adapter),
                        onPublishListing: ({
                          required String title,
                          required String description,
                          required int priceSats,
                          required String priceAmountStr,
                          required String currency,
                          String? category,
                          String? discountLabel,
                          Uint8List? photoBytes,
                          List<Uint8List>? photoBytesList,
                          List<String>? retainedImageRefs,
                          List<String>? tags,
                          MarketStockMode stockMode =
                              MarketStockMode.singleItem,
                          MarketFulfillmentMode fulfillmentMode =
                              MarketFulfillmentMode.pickup,
                          MarketPaymentPreference paymentPreference =
                              MarketPaymentPreference.payAtPickup,
                          String? pickupArea,
                          ProfileSlot? authorSlot,
                          String? listingId,
                        }) =>
                            const MarketListingPublishResult(
                              success: true,
                              message: 'ok',
                            ),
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
      await tester.tap(find.byKey(const Key('open_ai_compose')));
      await tester.pumpAndSettle();

      final Finder polishBtn = find.byKey(const Key('market_ai_polish_btn'));
      expect(polishBtn, findsOneWidget);
      expect(find.byKey(const Key('market_ai_polish_undo_btn')), findsNothing);
      expect(
        tester
            .widget<KijijiStiftIcon>(
              find.descendant(
                of: polishBtn,
                matching: find.byType(KijijiStiftIcon),
              ),
            )
            .icon,
        equals(StiftIconId.sparkle),
      );

      await tester.enterText(
        find.byKey(const Key('market_product_name_input')),
        'fresh mangoes',
      );
      await tester.enterText(
        find.byKey(const Key('market_product_description_input')),
        'picked this morning',
      );
      await tester.pumpAndSettle();

      await tester.ensureVisible(polishBtn);
      await tester.tap(polishBtn);
      await tester.pumpAndSettle();

      expect(adapter.calls.length, equals(1));
      expect(
        tester
            .widget<TextField>(
              find.byKey(const Key('market_product_name_input')),
            )
            .controller!
            .text,
        equals('Polished: fresh mangoes'),
      );
      expect(
        tester
            .widget<TextField>(
              find.byKey(const Key('market_product_description_input')),
            )
            .controller!
            .text,
        equals('Clear & friendly: picked this morning'),
      );

      // 1-tap Undo restores exact original title & description
      final Finder undoBtn = find.byKey(const Key('market_ai_polish_undo_btn'));
      expect(undoBtn, findsOneWidget);
      await tester.tap(undoBtn);
      await tester.pumpAndSettle();

      expect(
        tester
            .widget<TextField>(
              find.byKey(const Key('market_product_name_input')),
            )
            .controller!
            .text,
        equals('fresh mangoes'),
      );
      expect(
        tester
            .widget<TextField>(
              find.byKey(const Key('market_product_description_input')),
            )
            .controller!
            .text,
        equals('picked this morning'),
      );
      expect(undoBtn, findsNothing);
      expect(tester.takeException(), isNull);
    });
  });
}
