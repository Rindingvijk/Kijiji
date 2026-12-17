// Zero-Mockup Live Community Mode, Live Settings Join, Onboarding UX Polish &
// Auto-Sync Regression Tests (Option A — Flutter Side).

import 'dart:convert' show utf8;
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/rust_ffi_runtime_facade.dart';
import 'package:project_communty_app/application/screen_security_controller.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/communities_relays_sheet.dart';
import 'package:project_communty_app/presentation/screens/onboarding_flow_screen.dart';
import 'package:project_communty_app/presentation/tabs/market_tab.dart';

class _RecordingScreenSecurityTransport implements ScreenSecurityTransport {
  final List<bool> calls = <bool>[];

  @override
  Future<void> setFlagSecure(bool enabled) async {
    calls.add(enabled);
  }
}

void _assertNoMockupCopy(WidgetTester tester, String stage) {
  final List<String> texts = tester
      .widgetList<Text>(find.byType(Text))
      .map((Text t) => t.data ?? t.textSpan?.toPlainText() ?? '')
      .where((String s) => s.trim().isNotEmpty)
      .toList(growable: false);
  final String combined = texts.join('\n').toLowerCase();
  const List<String> forbiddenMockups = <String>[
    'mama grace',
    'grace wanjiku',
    'saturday market',
    'weekly sats savings',
    'kofi tech',
    'coastal coconut oil',
    'mama amina',
    '34 verified local merchants',
    'kijiji-kilifi-2026',
  ];
  for (final String needle in forbiddenMockups) {
    expect(
      combined.contains(needle),
      isFalse,
      reason: 'Forbidden mockup string "$needle" appeared in live mode at [$stage]',
    );
  }
}

Future<void> _scrollAndTap(WidgetTester tester, Key key) async {
  final Finder f = find.byKey(key);
  await tester.ensureVisible(f);
  await tester.pumpAndSettle();
  await tester.tap(f);
  await tester.pumpAndSettle();
}

Future<void> _scrollAndEnterText(
  WidgetTester tester,
  Key key,
  String value,
) async {
  final Finder f = find.byKey(key);
  await tester.ensureVisible(f);
  await tester.pumpAndSettle();
  await tester.enterText(f, value);
  await tester.pumpAndSettle();
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Task 1: Zero-Mockup Clean Live Community Mode', () {
    test('isPlaceholderRelayUrl distinguishes RFC 2606 placeholders from live relays', () {
      expect(AppRuntimeFacade.isPlaceholderRelayUrl(null), isTrue);
      expect(AppRuntimeFacade.isPlaceholderRelayUrl(''), isTrue);
      expect(AppRuntimeFacade.isPlaceholderRelayUrl('wss://relay.kijiji.example'), isTrue);
      expect(AppRuntimeFacade.isPlaceholderRelayUrl('wss://community.invalid'), isTrue);
      expect(AppRuntimeFacade.isPlaceholderRelayUrl('wss://relay.local.test'), isTrue);
      expect(AppRuntimeFacade.isPlaceholderRelayUrl('wss://relay.yourcommunity.org'), isFalse);
      expect(AppRuntimeFacade.isPlaceholderRelayUrl('wss://hub.localnet.community'), isFalse);
    });

    test(
        'RustFfiRuntimeFacade in Clean Live Community Mode returns ZERO mockup fallbacks and derives isMerchantOrStaff strictly from active role',
        () {
      final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openVirtualForTest(
        initialUnix: 1700000000,
        isMerchantOrStaff: true,
      );
      addTearDown(facade.dispose);

      expect(facade.provisionNativeAccount('246810')['status'], equals('ok'));

      // Offline .example harness preserves backward compatibility (isLiveCommunityMode == false)
      expect(facade.isLiveCommunityMode, isFalse);

      // Enable Live Community Mode (matching live-network production builds)
      facade.setLiveNetworkEnabledForTest(true);
      expect(facade.isLiveNetworkEnabled, isTrue);
      expect(facade.isLiveCommunityMode, isTrue);

      // 0 mockup feeds, listings, merchants, tracks, contacts, or .example directory cards
      expect(facade.loadTownsquareFeed(scope: TownsquareScope.community), isEmpty);
      expect(facade.loadTownsquareFeed(scope: TownsquareScope.international), isEmpty);
      expect(facade.loadMarketListings(), isEmpty);
      expect(facade.loadMarketProducts(), isEmpty);
      expect(facade.loadMarketMerchants(), isEmpty);
      expect(facade.loadClassroomTracks(), isEmpty);
      expect(facade.loadWalletContacts(), isEmpty);
      expect(facade.loadPublicDirectory(), isEmpty);
      expect(facade.loadJoinedCommunities(), isEmpty);

      // Own & known profiles have ZERO Grace Wanjiku / Mama Grace mockups
      final UserProfileModel own = facade.loadOwnProfile(isShop: false);
      expect(own.displayName.toLowerCase(), isNot(contains('grace')));
      final List<UserProfileModel> known = facade.loadKnownProfiles();
      for (final UserProfileModel p in known) {
        expect(p.displayName.toLowerCase(), isNot(contains('mama grace')));
        expect(p.displayName.toLowerCase(), isNot(contains('grace wanjiku')));
      }

      // HomeSnapshot uses clean honest live empty states & role-derived isMerchantOrStaff
      facade.setActiveCommunityRoleForTest('neighbor');
      final HomeSnapshot neighborSnap = facade.loadHomeSnapshot();
      expect(neighborSnap.isMerchantOrStaff, isFalse);
      expect(neighborSnap.shopName.toLowerCase(), isNot(contains('mama grace')));
      expect(neighborSnap.memberDisplayName.toLowerCase(), isNot(contains('grace wanjiku')));
      expect(neighborSnap.nextEventTitle.toLowerCase(), isNot(contains('saturday market')));
      expect(neighborSnap.latestNewsTitle.toLowerCase(), isNot(contains('weekly sats savings')));
      expect(neighborSnap.completedLessons, equals(0));
      expect(neighborSnap.totalLessons, equals(0));

      facade.setActiveCommunityRoleForTest('verified_merchant');
      expect(facade.loadHomeSnapshot().isMerchantOrStaff, isTrue);

      facade.setActiveCommunityRoleForTest('merchant_staff');
      expect(facade.loadHomeSnapshot().isMerchantOrStaff, isTrue);

      // Publishing 1 real Townsquare note & 1 real Market listing yields strictly 1 item each (0 mockups!)
      final TownsquarePublishResult postRes = facade.publishTownsquarePost(
        scope: TownsquareScope.community,
        content: 'Live community update from member.',
      );
      expect(postRes.success, isTrue);
      final List<TownsquarePostItem> livePosts =
          facade.loadTownsquareFeed(scope: TownsquareScope.community);
      expect(livePosts.length, equals(1));
      expect(livePosts.first.body, equals('Live community update from member.'));

      final MarketListingPublishResult listRes = facade.publishMarketListing(
        title: 'Fresh Farm Honey',
        description: 'Local harvest jar.',
        priceSats: 2100,
        currency: 'SAT',
      );
      expect(listRes.success, isTrue);
      final List<MarketProductItem> liveListings = facade.loadMarketListings();
      expect(liveListings.length, equals(1));
      expect(liveListings.first.name, equals('Fresh Farm Honey'));
    });

    testWidgets(
        'SovereignCommunityApp renders Home, Market, Classroom, Townsquare, Wallet & Settings cleanly in empty Live Community Mode without errors or mockups',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        isLiveCommunityMode: true,
        isMerchantOrStaff: false,
        walletBackupState: WalletBackupState.active,
        communityName: 'Umoja Bitcoin Hub',
        communityShortName: 'Umoja',
        initialSyncStatus: const SyncStatusDto(
          connectivity: SyncConnectivityState.online,
          activeRelayUrl: 'wss://relay.yourcommunity.org',
          activeBlossomUrl: 'https://media.yourcommunity.org',
          pendingOutboxCount: 0,
          revokedOrClosed: false,
          isLiveNetworkEnabled: true,
        ),
      );
      addTearDown(facade.dispose);

      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      // Home tab: non-merchant hides shop tile, 0 mockup strings, tapping Classroom Guide safely navigates without StateError
      expect(find.byKey(const Key('home_my_shop_tile')), findsNothing);
      _assertNoMockupCopy(tester, 'Home');

      await tester.tap(find.byKey(const Key('home_classroom_guide_card')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('classroom_live_empty_state')), findsOneWidget);
      _assertNoMockupCopy(tester, 'Classroom');

      // Market -> Products empty state (0 visiting Kilifi mockup!) & Merchants empty state (0 Mama Grace!)
      await tester.tap(find.byKey(const Key('dock_tab_market')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('market_products_live_empty_state')), findsOneWidget);
      _assertNoMockupCopy(tester, 'Market Products');

      await tester.tap(find.byKey(const Key('market_section_merchants')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('market_merchants_live_empty_state')), findsOneWidget);
      _assertNoMockupCopy(tester, 'Market Merchants');

      // Townsquare -> Community, International & DMs empty states
      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();
      _assertNoMockupCopy(tester, 'Townsquare Community');

      await tester.tap(find.byKey(const Key('townsquare_scope_international')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('international_public_warning_banner')), findsOneWidget);
      _assertNoMockupCopy(tester, 'Townsquare International');

      await tester.tap(find.byKey(const Key('townsquare_dms_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('townsquare_dms_empty')), findsOneWidget);
      _assertNoMockupCopy(tester, 'Townsquare DMs');

      // Wallet & Settings tabs
      await tester.tap(find.byKey(const Key('dock_tab_wallet')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('wallet_empty_activity')), findsOneWidget);
      _assertNoMockupCopy(tester, 'Wallet');

      await tester.tap(find.byKey(const Key('dock_tab_settings')));
      await tester.pumpAndSettle();
      _assertNoMockupCopy(tester, 'Settings');

      expect(tester.takeException(), isNull);
    });

    testWidgets(
        'MarketTabBody in isLiveCommunityMode never appends _visitingKilifiProduct beside real listings and displays dynamic merchant count (0 or 1, never 34)',
        (WidgetTester tester) async {
      const HomeSnapshot liveSnap = HomeSnapshot(
        communityName: 'Umoja Bitcoin Hub',
        communityShortName: 'Umoja',
        walletBackupState: WalletBackupState.active,
        balanceSats: 10000,
        fiatCurrency: 'KES',
        satsPerFiatMajorX100: 1000,
        rateFetchedAtUnix: 1700000000,
        nowUnix: 1700000300,
        isMerchantOrStaff: false,
        shopName: 'My Shop',
        nextEventTitle: 'No upcoming community events yet',
        latestNewsTitle: 'No community lessons published yet',
        completedLessons: 0,
        totalLessons: 0,
      );
      const List<MarketProductItem> oneRealProduct = <MarketProductItem>[
        MarketProductItem(
          id: 'live_prod_1',
          name: 'Fresh Farm Honey',
          description: 'Local harvest jar.',
          merchantName: 'Umoja Beekeepers',
          priceSats: 2100,
          currency: 'SAT',
        ),
      ];
      const List<MarketMerchantItem> oneRealMerchant = <MarketMerchantItem>[
        MarketMerchantItem(
          id: 'live_merch_1',
          name: 'Umoja Beekeepers',
          specialty: 'Raw honey & beeswax',
          neighborhood: 'Umoja',
          acceptsSpark: true,
          verified: true,
        ),
      ];

      // 1. Products section with 1 real listing: ZERO _visitingKilifiProduct!
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: MarketTabBody(
              section: MarketSection.products,
              searchQuery: '',
              snapshot: liveSnap,
              products: oneRealProduct,
              merchants: oneRealMerchant,
              isLiveCommunityMode: true,
              onPayProduct: (_) {},
              onClearSearch: () {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('market_product_card_live_prod_1')), findsOneWidget);
      expect(find.byKey(const Key('market_product_card_prod_kilifi_visit')), findsNothing);
      expect(find.textContaining('Kilifi'), findsNothing);
      _assertNoMockupCopy(tester, 'MarketTabBody Live Products');

      // 2. Merchants section with 0 merchants -> dynamic "0 verified local merchants" (never 34)
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: MarketTabBody(
              section: MarketSection.merchants,
              searchQuery: '',
              snapshot: liveSnap,
              products: oneRealProduct,
              merchants: const <MarketMerchantItem>[],
              isLiveCommunityMode: true,
              onPayProduct: (_) {},
              onClearSearch: () {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(
        find.text('0 verified local merchants · Your location is never tracked'),
        findsOneWidget,
      );
      _assertNoMockupCopy(tester, 'MarketTabBody Live 0 Merchants');

      // 3. Merchants section with 1 merchant -> dynamic "1 verified local merchant" (never 34)
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: MarketTabBody(
              section: MarketSection.merchants,
              searchQuery: '',
              snapshot: liveSnap,
              products: oneRealProduct,
              merchants: oneRealMerchant,
              isLiveCommunityMode: true,
              onPayProduct: (_) {},
              onClearSearch: () {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(
        find.text('1 verified local merchant · Your location is never tracked'),
        findsOneWidget,
      );
      expect(find.byKey(const Key('market_merchant_card_live_merch_1')), findsOneWidget);
      _assertNoMockupCopy(tester, 'MarketTabBody Live 1 Merchant');
      expect(tester.takeException(), isNull);
    });
  });

  group('Task 2: Live Settings -> Communities & Relays Sheet', () {
    testWidgets(
        'CommunitiesRelaysSheet uses live fetchCommunityNip11Preview + joinCommunityLive, parses bare domain and nostr+community:// URI, and zeroizes inviteCodeUtf8',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      String? previewRequestedRelay;
      String? joinedRelay;
      String? joinedExpectedBlossom;
      Uint8List? capturedInviteBuf;
      String? capturedInvitePlain;
      bool failFirstJoinUnreachable = true;
      int onCommunityChangedCount = 0;

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        isLiveCommunityMode: true,
        walletBackupState: WalletBackupState.active,
        initialSyncStatus: const SyncStatusDto(
          connectivity: SyncConnectivityState.offline,
          activeRelayUrl: '',
          activeBlossomUrl: '',
          pendingOutboxCount: 0,
          revokedOrClosed: false,
          isLiveNetworkEnabled: true,
        ),
        previewOverride: (String relayUrl) async {
          previewRequestedRelay = relayUrl;
          return Nip11CommunityPreviewDto(
            canonicalWssUrl: relayUrl,
            blossomUrl: 'https://media.yourcommunity.org',
            supportedNips: const <int>[1, 11, 42, 57, 99],
            authRequired: true,
            restrictedWrites: true,
            lnurlDomain: 'yourcommunity.org',
            addressRailMode: 'COMMUNITY_SPARK_MANAGED',
            directoryCard: const DirectoryCard7Fields(
              name: 'Umoja Bitcoin Hub',
              welcomeSummary: 'Local neighbors trading with instant Bitcoin.',
              approxMemberCount: 84,
              verifiedMerchantCount: 9,
              supportedLanguages: <String>['en', 'sw'],
              localCurrency: 'KES',
              hasPublicClassroomPreview: true,
              publicClassroomPreviewRefs: <String>['lesson:intro'],
            ),
          );
        },
        joinLiveOverride: ({
          required String relayUrl,
          Uint8List? inviteCodeUtf8,
          String? expectedBlossomUrl,
        }) async {
          joinedRelay = relayUrl;
          joinedExpectedBlossom = expectedBlossomUrl;
          capturedInviteBuf = inviteCodeUtf8;
          capturedInvitePlain =
              inviteCodeUtf8 != null ? utf8.decode(inviteCodeUtf8) : null;
          if (failFirstJoinUnreachable) {
            failFirstJoinUnreachable = false;
            throw const RuntimeCommandException(
              errorCode: 'RELAY_UNREACHABLE',
              message: 'Socket timeout',
              traceId: 'live-join-timeout-1',
            );
          }
          return const JoinCommunityLiveResultDto(
            communityId: 'relay_yourcommunity_org',
            communityName: 'Umoja Bitcoin Hub',
            relayUrl: 'wss://relay.yourcommunity.org',
            blossomUrl: 'https://media.yourcommunity.org',
            admittedLive: true,
            syncedEventCount: 2,
            role: 'neighbor',
            directoryCard: DirectoryCard7Fields(
              name: 'Umoja Bitcoin Hub',
              welcomeSummary: 'Local neighbors trading with instant Bitcoin.',
              approxMemberCount: 84,
              verifiedMerchantCount: 9,
              supportedLanguages: <String>['en', 'sw'],
              localCurrency: 'KES',
              hasPublicClassroomPreview: true,
            ),
          );
        },
      );
      addTearDown(facade.dispose);

      await tester.pumpWidget(
        MaterialApp(
          home: CommunityRelaysPage(
            facade: facade,
            onCommunityChanged: () => onCommunityChangedCount++,
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Unjoined live mode shows clean empty status and zero hardcoded offline demo hints
      expect(find.text('No community joined yet'), findsOneWidget);
      _assertNoMockupCopy(tester, 'Live CommunitiesRelaysSheet Initial');

      // 1. Bare domain + invite code -> Preview calls fetchCommunityNip11Preview('wss://relay.yourcommunity.org')
      await _scrollAndEnterText(
        tester,
        const Key('community_relay_url_input'),
        'relay.yourcommunity.org',
      );
      await _scrollAndEnterText(
        tester,
        const Key('community_invite_code_input'),
        'KIJIJI-LIVE-2026',
      );
      await _scrollAndTap(tester, const Key('community_preview_invite_btn'));

      expect(previewRequestedRelay, equals('wss://relay.yourcommunity.org'));
      expect(find.byKey(const Key('community_closed_preview_card')), findsOneWidget);
      expect(find.text('Umoja Bitcoin Hub'), findsOneWidget);

      // 2. First Join fails with RELAY_UNREACHABLE -> inline banner shows friendly copy + inviteCodeUtf8 zeroized!
      await _scrollAndTap(tester, const Key('community_join_btn'));
      expect(joinedRelay, equals('wss://relay.yourcommunity.org'));
      expect(joinedExpectedBlossom, equals('https://media.yourcommunity.org'));
      expect(capturedInvitePlain, equals('KIJIJI-LIVE-2026'));
      expect(capturedInviteBuf, isNotNull);
      expect(
        capturedInviteBuf!.every((int b) => b == 0),
        isTrue,
        reason: 'inviteCodeUtf8 MUST be zeroized in finally on error',
      );
      expect(find.byKey(const Key('community_error_banner')), findsOneWidget);
      expect(
        find.text(
          "Couldn't reach this community. Check your internet connection and the address.",
        ),
        findsOneWidget,
      );

      // 3. Paste full nostr+community:// URI -> auto-splits relay URL & invite code, joins live & zeroizes bytes!
      await _scrollAndEnterText(
        tester,
        const Key('community_relay_url_input'),
        'nostr+community://relay.yourcommunity.org?invite=KIJIJI-URI-7777',
      );
      await _scrollAndTap(tester, const Key('community_join_btn'));

      expect(capturedInvitePlain, equals('KIJIJI-URI-7777'));
      expect(capturedInviteBuf, isNotNull);
      expect(
        capturedInviteBuf!.every((int b) => b == 0),
        isTrue,
        reason: 'inviteCodeUtf8 MUST be zeroized in finally on success',
      );
      expect(find.byKey(const Key('community_success_banner')), findsOneWidget);
      expect(onCommunityChangedCount, greaterThanOrEqualTo(1));
      expect(facade.syncCallCount, greaterThanOrEqualTo(1));
      expect(tester.takeException(), isNull);
    });
  });

  group('Task 3: Onboarding Error Placement & RELAY_UNREACHABLE Copy', () {
    testWidgets(
        'renders kijiji_onboard_invite_error_banner inside kijiji_onboard_preview_card next to Join and uses updated RELAY_UNREACHABLE copy',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      bool failFirstPreview = true;
      final _RecordingScreenSecurityTransport secTransport =
          _RecordingScreenSecurityTransport();
      final ScreenSecurityController security = ScreenSecurityController(
        transport: secTransport,
        defaultSecure: true,
      );
      addTearDown(security.dispose);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        isLiveCommunityMode: true,
        previewOverride: (String relayUrl) async {
          if (failFirstPreview) {
            failFirstPreview = false;
            throw const RuntimeCommandException(
              errorCode: 'RELAY_UNREACHABLE',
              message: 'DNS lookup failed',
            );
          }
          return Nip11CommunityPreviewDto(
            canonicalWssUrl: relayUrl,
            blossomUrl: 'https://media.yourcommunity.org',
            supportedNips: const <int>[1, 11, 42],
            authRequired: true,
            restrictedWrites: true,
            lnurlDomain: 'yourcommunity.org',
            addressRailMode: 'COMMUNITY_SPARK_MANAGED',
            directoryCard: const DirectoryCard7Fields(
              name: 'Umoja Bitcoin Hub',
              welcomeSummary: 'Local neighbors trading with instant Bitcoin.',
              approxMemberCount: 84,
              verifiedMerchantCount: 9,
              supportedLanguages: <String>['en'],
              localCurrency: 'KES',
            ),
          );
        },
        joinLiveOverride: ({
          required String relayUrl,
          Uint8List? inviteCodeUtf8,
          String? expectedBlossomUrl,
        }) async {
          throw const RuntimeCommandException(
            errorCode: 'RELAY_UNREACHABLE',
            message: 'Connection reset',
          );
        },
      );
      addTearDown(facade.dispose);

      await tester.pumpWidget(
        MaterialApp(
          home: KijijiOnboardingFlow(
            facade: facade,
            screenSecurity: security,
            onOnboardingComplete: () {},
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Step 1 -> Step 2 (Spend PIN) -> Step 3 (Join Community)
      await _scrollAndTap(tester, const Key('kijiji_onboard_create_btn'));
      await _scrollAndEnterText(
        tester,
        const Key('kijiji_onboard_spend_pin_input'),
        '482910',
      );
      await _scrollAndEnterText(
        tester,
        const Key('kijiji_onboard_spend_pin_confirm_input'),
        '482910',
      );
      await _scrollAndTap(tester, const Key('kijiji_onboard_spend_pin_confirm_btn'));
      await _scrollAndTap(tester, const Key('kijiji_onboard_enter_code_btn'));

      // 1. Preview fails with RELAY_UNREACHABLE -> error banner appears near Preview Community (no preview card)
      await _scrollAndEnterText(
        tester,
        const Key('kijiji_onboard_community_address_input'),
        'wss://relay.yourcommunity.org',
      );
      await _scrollAndTap(tester, const Key('kijiji_onboard_check_community_btn'));

      const String expectedCopy =
          "Couldn't reach this community. Check your internet connection and the address.";
      expect(find.byKey(const Key('kijiji_onboard_preview_card')), findsNothing);
      expect(find.byKey(const Key('kijiji_onboard_invite_error_banner')), findsOneWidget);
      expect(find.text(expectedCopy), findsOneWidget);

      // 2. Preview succeeds -> Join fails with RELAY_UNREACHABLE -> banner renders INSIDE kijiji_onboard_preview_card right next to Join!
      await _scrollAndTap(tester, const Key('kijiji_onboard_check_community_btn'));
      expect(find.byKey(const Key('kijiji_onboard_preview_card')), findsOneWidget);

      await _scrollAndTap(tester, const Key('kijiji_onboard_join_confirm_btn'));
      expect(
        find.descendant(
          of: find.byKey(const Key('kijiji_onboard_preview_card')),
          matching: find.byKey(const Key('kijiji_onboard_invite_error_banner')),
        ),
        findsOneWidget,
      );
      expect(find.text(expectedCopy), findsOneWidget);
      expect(tester.takeException(), isNull);
    });
  });

  group('Task 4: Automatic Live Sync on Launch & After Publishing', () {
    testWidgets(
        'SovereignCommunityApp auto-syncs on launch and after publishing Townsquare post, Market listing, Profile save & Private DM when isLiveNetworkEnabled is true',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      const UserProfileModel livePeer = UserProfileModel(
        pubkey: 'c2d3e4f5061728394a5b6c7d8e9f01a2c2d3e4f5061728394a5b6c7d8e9f01a2',
        isShopProfile: false,
        displayName: 'Samira Neighbor',
        lud16State: Lud16States.unclaimed,
        addressRailMode: 'COMMUNITY_SPARK_MANAGED',
        about: 'Community member',
        pictureAssetPath: 'assets/stickers/profile_setup.png',
        bannerColorHex: 0xFF33251F,
      );

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        isLiveCommunityMode: true,
        walletBackupState: WalletBackupState.active,
        additionalPeerProfiles: const <UserProfileModel>[livePeer],
        initialSyncStatus: const SyncStatusDto(
          connectivity: SyncConnectivityState.offline,
          activeRelayUrl: 'wss://relay.yourcommunity.org',
          activeBlossomUrl: 'https://media.yourcommunity.org',
          pendingOutboxCount: 0,
          revokedOrClosed: false,
          isLiveNetworkEnabled: true,
        ),
      );
      addTearDown(facade.dispose);

      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      // 1. Launch auto-sync fired automatically!
      expect(facade.syncCallCount, equals(1));

      // 2. Publish Townsquare post -> triggers post-publish sync
      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('primary_add_fab')));
      await tester.pumpAndSettle();
      await _scrollAndEnterText(
        tester,
        const Key('compose_post_content_input'),
        'Hello neighbors from live mode!',
      );
      await _scrollAndTap(tester, const Key('compose_publish_btn'));
      expect(facade.syncCallCount, equals(2));

      // 3. Publish Market listing -> triggers post-publish sync
      await tester.tap(find.byKey(const Key('dock_tab_market')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('primary_add_fab')));
      await tester.pumpAndSettle();
      await _scrollAndEnterText(
        tester,
        const Key('market_product_name_input'),
        'Fresh Avocados',
      );
      await _scrollAndEnterText(
        tester,
        const Key('market_product_price_input'),
        '1500',
      );
      await _scrollAndTap(tester, const Key('market_publish_product_btn'));
      expect(facade.syncCallCount, equals(3));

      // 4. Send Private DM -> triggers post-publish sync
      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('townsquare_dms_btn')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('primary_add_fab')));
      await tester.pumpAndSettle();
      await _scrollAndEnterText(
        tester,
        const Key('dm_message_input'),
        'See you at the meetup!',
      );
      await _scrollAndTap(tester, const Key('dm_send_btn'));
      expect(facade.syncCallCount, equals(4));
      await tester.tap(find.byKey(const Key('private_dms_close_btn')));
      await tester.pumpAndSettle();

      // 5. Save Profile -> triggers post-publish sync
      await tester.tap(find.byKey(const Key('dock_tab_settings')));
      await tester.pumpAndSettle();
      await _scrollAndTap(tester, const Key('settings_profiles_tile'));
      await _scrollAndTap(tester, const Key('edit_profile_appbar_save_btn'));
      expect(facade.syncCallCount, equals(5));
      expect(tester.takeException(), isNull);
    });

    testWidgets(
        'SovereignCommunityApp skips launch auto-sync when initialConnectivity is offline',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        isLiveCommunityMode: true,
        walletBackupState: WalletBackupState.active,
        initialSyncStatus: const SyncStatusDto(
          connectivity: SyncConnectivityState.offline,
          activeRelayUrl: 'wss://relay.yourcommunity.org',
          activeBlossomUrl: 'https://media.yourcommunity.org',
          pendingOutboxCount: 1,
          revokedOrClosed: false,
          isLiveNetworkEnabled: true,
        ),
      );
      addTearDown(facade.dispose);

      await tester.pumpWidget(
        SovereignCommunityApp(
          facade: facade,
          initialConnectivity: ConnectivityState.offline,
        ),
      );
      await tester.pumpAndSettle();

      expect(facade.syncCallCount, equals(0));
      expect(tester.takeException(), isNull);
    });
  });
}
