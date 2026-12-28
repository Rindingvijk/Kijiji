// Zero-Mockup Live Community Mode, Live Settings Join, Onboarding UX Polish &
// Auto-Sync Regression Tests (Option A — Flutter Side).

import 'dart:convert' show jsonDecode, jsonEncode, utf8;
import 'dart:io' show Directory, File, FileSystemException, Platform, pid;
import 'dart:typed_data';

import 'package:flutter/services.dart' show MethodCall, MethodChannel;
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

int _liveTestSandboxCounter = 0;

/// Allocates a repo-local test sandbox under `../../target/m21-test-sandboxes/`
/// instead of `Directory.systemTemp` (`/tmp` is rejected fail-closed by Rust
/// `FORBIDDEN_ROOT_PREFIXES` on Linux CI).
Directory _allocateLiveTestSandboxDir(String label) {
  final Directory workspaceTarget = Directory('../../target').existsSync()
      ? Directory('../../target')
      : Directory('target');
  workspaceTarget.createSync(recursive: true);
  final String canonicalTarget = workspaceTarget.resolveSymbolicLinksSync();
  final String uniqueId =
      '${label}_${DateTime.now().microsecondsSinceEpoch}_${pid}_${_liveTestSandboxCounter++}';
  final Directory sandbox = Directory(
    '$canonicalTarget${Platform.pathSeparator}'
    'm21-test-sandboxes${Platform.pathSeparator}$uniqueId',
  );
  sandbox.createSync(recursive: true);
  final Directory canonicalSandbox =
      Directory(sandbox.resolveSymbolicLinksSync());
  addTearDown(() {
    if (canonicalSandbox.existsSync()) {
      try {
        canonicalSandbox.deleteSync(recursive: true);
      } on FileSystemException {
        // Best-effort cleanup if host OS retains transient handle briefly.
      }
    }
  });
  return canonicalSandbox;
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
        category: 'Fresh Produce',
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

      // Home tab: non-merchant hides shop tile, 0 mockup strings, Next Classroom Lesson hidden when 0 lessons exist (`ARCH-M2S3-001` §3.2)
      expect(find.byKey(const Key('home_my_shop_tile')), findsNothing);
      expect(find.byKey(const Key('home_classroom_guide_card')), findsNothing);
      _assertNoMockupCopy(tester, 'Home');

      await tester.tap(find.byKey(const Key('dock_tab_classroom')));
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
      await _scrollAndTap(tester, const Key('market_cat_fresh_produce'));
      await _scrollAndTap(tester, const Key('market_publish_product_btn'));
      expect(facade.syncCallCount, equals(3));

      // 4. Send Private DM -> pick contact in 2-stage picker -> triggers post-publish sync
      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('townsquare_chats_pill')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('primary_add_fab')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('chats_action_new_dm')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(Key('dm_contact_item_${livePeer.pubkey}')));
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

  group('Batch 1: Timestamps, Native Photo Picker Channel & Blossom Profile Upload', () {
    Uint8List buildMinimalValidPng() {
      // Valid 1x1 PNG (IHDR=13 + IDAT + IEND) accepted by both Dart and Rust strippers
      return Uint8List.fromList(<int>[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
        0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
        0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41,
        0x54, 0x08, 0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00,
        0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D,
        0xB0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E,
        0x44, 0xAE, 0x42, 0x60, 0x82,
      ]);
    }

    test('Zero-dep human timestamp formatters never emit raw Unix labels', () {
      // 2026-10-14 14:32:00 UTC
      final int nowUnix =
          DateTime.utc(2026, 10, 14, 14, 32).millisecondsSinceEpoch ~/ 1000;

      expect(formatDmClockTime(nowUnix, useUtc: true), equals('14:32'));
      expect(
        formatDmClockTime(
          DateTime.utc(2026, 10, 14, 9, 5).millisecondsSinceEpoch ~/ 1000,
          useUtc: true,
        ),
        equals('09:05'),
      );
      expect(formatDmClockTime(0, useUtc: true), equals('Now'));

      expect(
        formatDmDateDivider(nowUnix - 120, nowUnix: nowUnix, useUtc: true),
        equals('Today'),
      );
      expect(
        formatDmDateDivider(
          DateTime.utc(2026, 10, 13, 21, 0).millisecondsSinceEpoch ~/ 1000,
          nowUnix: nowUnix,
          useUtc: true,
        ),
        equals('Yesterday'),
      );
      expect(
        formatDmDateDivider(
          DateTime.utc(2026, 9, 5, 10, 0).millisecondsSinceEpoch ~/ 1000,
          nowUnix: nowUnix,
          useUtc: true,
        ),
        equals('Sep 5'),
      );
      expect(
        formatDmDateDivider(
          DateTime.utc(2025, 11, 14, 10, 0).millisecondsSinceEpoch ~/ 1000,
          nowUnix: nowUnix,
          useUtc: true,
        ),
        equals('Nov 14, 2025'),
      );

      expect(
        formatFeedTimestamp(nowUnix - 15, nowUnix: nowUnix, useUtc: true),
        equals('Just now'),
      );
      expect(
        formatFeedTimestamp(nowUnix - 240, nowUnix: nowUnix, useUtc: true),
        equals('4m ago'),
      );
      expect(
        formatFeedTimestamp(nowUnix - 7200, nowUnix: nowUnix, useUtc: true),
        equals('2h ago'),
      );
      expect(
        formatFeedTimestamp(nowUnix - 3 * 86400, nowUnix: nowUnix, useUtc: true),
        equals('3d ago'),
      );
      expect(
        formatFeedTimestamp(
          DateTime.utc(2026, 9, 1, 10, 0).millisecondsSinceEpoch ~/ 1000,
          nowUnix: nowUnix,
          useUtc: true,
        ),
        equals('Sep 1'),
      );
      expect(
        formatFeedTimestamp(
          DateTime.utc(2024, 2, 20, 10, 0).millisecondsSinceEpoch ~/ 1000,
          nowUnix: nowUnix,
          useUtc: true,
        ),
        equals('Feb 20, 2024'),
      );
    });

    testWidgets(
        'image_picker_io routes ProfileImagePicker.pickImage over org.kijiji.community/media_picker',
        (WidgetTester tester) async {
      const MethodChannel channel =
          MethodChannel('org.kijiji.community/media_picker');
      final Uint8List validPng = buildMinimalValidPng();

      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        channel,
        (MethodCall call) async {
          expect(call.method, equals('pickImage'));
          return validPng;
        },
      );
      addTearDown(() {
        ProfileImagePicker.testPickerOverride = null;
        tester.binding.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, null);
      });

      ProfileImagePicker.testPickerOverride = null;
      final PickedProfileImage? picked = await ProfileImagePicker.pickImage();
      expect(picked, isNotNull);
      expect(picked!.mimeType, equals('image/png'));
      expect(picked.metadataStripped, isTrue);
      expect(picked.bytes.length, equals(validPng.length));

      // Cancel returns null cleanly
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        channel,
        (MethodCall call) async => null,
      );
      expect(await ProfileImagePicker.pickImage(), isNull);
    });

    test(
        'FakeAppRuntimeFacade.uploadAndSaveOwnProfilePhoto stores bytes and pinned community Blossom URL',
        () async {
      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade();
      addTearDown(facade.dispose);
      expect(
        facade.activeBlossomOriginUrl,
        equals('https://media.kijiji.example'),
      );
      final PickedProfileImage img = sanitizePickedImageBytes(
        buildMinimalValidPng(),
      );

      final ProfileOperationResult avatarRes =
          await facade.uploadAndSaveOwnProfilePhoto(
        isShop: false,
        image: img,
        isBanner: false,
      );
      expect(avatarRes.success, isTrue);
      expect(avatarRes.profile?.pictureBytes, isNotNull);
      expect(
        avatarRes.profile?.pictureUrl,
        startsWith('https://media.kijiji.example/blossom/'),
      );
      expect(
        AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
          avatarRes.profile?.pictureUrl,
          allowedBlossomOriginUrl: facade.activeBlossomOriginUrl,
        ),
        equals(avatarRes.profile?.pictureUrl),
      );

      final ProfileOperationResult bannerRes =
          await facade.uploadAndSaveOwnProfilePhoto(
        isShop: false,
        image: img,
        isBanner: true,
      );
      expect(bannerRes.success, isTrue);
      expect(bannerRes.profile?.bannerBytes, isNotNull);
      expect(
        bannerRes.profile?.bannerUrl,
        startsWith('https://media.kijiji.example/blossom/'),
      );
    });

    test(
        'SEC-B1-02 / COND-02: sanitizePinnedBlossomImageUrl enforces strict origin + /blossom/<64hex> pinning and isPermanentPlatformLnurlAddress matches permanent domains',
        () {
      const String origin = 'https://media.kijiji.example';
      final String validDigest = List<String>.filled(64, 'a').join();
      final String validUrl = '$origin/blossom/$validDigest';

      expect(
        AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
          validUrl,
          allowedBlossomOriginUrl: origin,
        ),
        equals(validUrl),
      );
      // Explicit :443 port and trailing slash on origin canonicalize cleanly
      expect(
        AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
          'https://MEDIA.KIJIJI.EXAMPLE:443/blossom/$validDigest',
          allowedBlossomOriginUrl: 'https://media.kijiji.example/',
        ),
        equals(validUrl),
      );

      // Fail-closed rejections: off-origin, non-443, query/fragment/userinfo, non-HTTPS, IP, non-SHA256, control/BiDi
      final List<String> rejectedUrls = <String>[
        'https://attacker.example/blossom/$validDigest',
        'https://media.kijiji.example:8443/blossom/$validDigest',
        'http://media.kijiji.example/blossom/$validDigest',
        'https://user@media.kijiji.example/blossom/$validDigest',
        'https://media.kijiji.example/blossom/$validDigest?track=1',
        'https://media.kijiji.example/blossom/$validDigest#frag',
        'https://media.kijiji.example/blossom/not-sha256.png',
        'https://media.kijiji.example/blossom/${'A' * 64}',
        'https://media.kijiji.example/blossom/%61${'a' * 63}',
        'https://media.kijiji.example/other/$validDigest',
        r'https://media.kijiji.example\blossom\' + validDigest,
        'https://media.kijiji.example/blossom/$validDigest\u202E',
        'https://127.0.0.1/blossom/$validDigest',
        'javascript:alert(1)',
        'file:///etc/passwd',
      ];
      for (final String bad in rejectedUrls) {
        expect(
          AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
            bad,
            allowedBlossomOriginUrl: origin,
          ),
          isNull,
          reason: 'Expected fail-closed null for $bad',
        );
      }
      // Invalid or missing allowedBlossomOriginUrl always fails closed
      expect(
        AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
          validUrl,
          allowedBlossomOriginUrl: null,
        ),
        isNull,
      );
      expect(
        AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
          validUrl,
          allowedBlossomOriginUrl: 'http://media.kijiji.example',
        ),
        isNull,
      );
      expect(
        AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
          'https://127.0.0.1/blossom/$validDigest',
          allowedBlossomOriginUrl: 'https://127.0.0.1',
        ),
        isNull,
      );

      // INV-M23-06 / COND-02 single swappable runtime-provided platform LNURL domain matching
      expect(
        AppRuntimeFacade.isPermanentPlatformLnurlAddress(
          'grace@rindingvijk.com',
          platformDomain: 'rindingvijk.com',
        ),
        isTrue,
      );
      expect(
        AppRuntimeFacade.isPermanentPlatformLnurlAddress(
          'GRACE@FUTURE.KIJIJI.ORG',
          platformDomain: 'future.kijiji.org',
        ),
        isTrue,
      );
      expect(
        AppRuntimeFacade.isPermanentPlatformLnurlAddress(
          'grace@kijiji.app',
          platformDomain: 'rindingvijk.com',
        ),
        isFalse,
      );
      expect(
        AppRuntimeFacade.isPermanentPlatformLnurlAddress(
          'grace@kilifi.circular.example',
          platformDomain: 'rindingvijk.com',
        ),
        isFalse,
      );
      expect(
        AppRuntimeFacade.isPermanentPlatformLnurlAddress(
          'grace@evil-rindingvijk.com',
          platformDomain: 'rindingvijk.com',
        ),
        isFalse,
      );
      expect(
        AppRuntimeFacade.isPermanentPlatformLnurlAddress(
          null,
          platformDomain: 'rindingvijk.com',
        ),
        isFalse,
      );
      expect(
        AppRuntimeFacade.isPermanentPlatformLnurlAddress(
          'not-an-address',
          platformDomain: 'rindingvijk.com',
        ),
        isFalse,
      );
    });

    test(
        'RustFfiRuntimeFacade emits zero Unix timestamps and stages/cleans up Blossom profile photo uploads',
        () async {
      final Directory tmpDir =
          _allocateLiveTestSandboxDir('kijiji_batch1_live');

      final RustFfiRuntimeFacade facade =
          RustFfiRuntimeFacade.openVirtualForTest(
        initialUnix: 1700500000,
        executeNetworkInline: true,
      );
      addTearDown(() async => facade.disposeAndDrain());

      final Uint8List msk = Uint8List.fromList(
        List<int>.generate(32, (int i) => (i * 7 + 13) & 0xFF),
      );
      final NativeStorageInitResult storageRes = facade.configureNativeStorage(
        storageRootDir: tmpDir.path,
        dbPath: '${tmpDir.path}/vault.db',
        masterStorageKeyBytes: msk,
      );
      expect(storageRes.success, isTrue);
      expect(facade.provisionSovereignAccount('246810').success, isTrue);
      final List<String> words = facade.fetchBackupWords().words;
      final List<int> quizIdx = facade.generateBackupQuizIndices();
      expect(
        facade
            .submitBackupQuiz(
              quizIdx,
              <String>[words[quizIdx[0]], words[quizIdx[1]], words[quizIdx[2]]],
            )
            .success,
        isTrue,
      );

      // 1. Wallet activity timestamp uses human formatting (zero `Unix ...`)
      expect(
        facade.creditSettledReceiveForTest(
          idempotencyKey: 'batch1-credit-1',
          label: 'Market Sale',
          amountSats: 2500,
        )['status'],
        equals('ok'),
      );
      facade.advanceVirtualClockForTest(180); // +3m
      final List<WalletActivityItem> activities = facade.loadWalletActivities();
      expect(activities, isNotEmpty);
      expect(activities.first.timestampLabel, equals('3m ago'));
      expect(activities.first.timestampLabel, isNot(startsWith('Unix ')));

      // 2. Private DM timestamp uses HH:mm clock time + populated createdAtUnix (zero `Unix ...`)
      final String peerPk = List<String>.filled(64, 'a').join();
      final DmOperationResult dmRes = facade.sendPrivateDm(
        recipientPubkey: peerPk,
        content: 'Hello from Batch 1 live test!',
      );
      expect(dmRes.success, isTrue);
      final List<PrivateDmMessage> dms =
          facade.loadPrivateDms(peerPubkey: peerPk);
      expect(dms, isNotEmpty);
      expect(dms.first.createdAtUnix, isNotNull);
      expect(dms.first.timestampLabel, matches(RegExp(r'^\d{2}:\d{2}$')));
      expect(dms.first.timestampLabel, isNot(startsWith('Unix ')));

      // 3. Live Blossom profile photo upload (community-private B-1 when syncProfileToPublicNostr == false)
      //    stages under media_staging, updates kind:0, and cleans up.
      facade.setLiveNetworkEnabledForTest(true);
      facade.setSyncProfileToPublicNostrForTest(false);
      final PickedProfileImage picked = sanitizePickedImageBytes(
        buildMinimalValidPng(),
      );
      final String digest = sha256Hex(picked.bytes);
      final String expectedBlossomUrl =
          'https://media.kijiji.example/blossom/$digest';
      String? observedStagedPath;
      facade.workerHookForTest =
          (Uint8List cmdUtf8, String traceId) async {
        final Map<String, dynamic> cmd =
            jsonDecode(utf8.decode(cmdUtf8)) as Map<String, dynamic>;
        expect(cmd['command'], equals('upload_blossom_image_file'));
        expect(cmd['storage_class'], equals('B-1'));
        expect(cmd['mime'], equals('image/png'));
        observedStagedPath = cmd['staged_file_path'] as String?;
        expect(observedStagedPath, isNotNull);
        expect(observedStagedPath, contains('media_staging'));
        return <String, dynamic>{
          'status': 'ok',
          'message': jsonEncode(<String, dynamic>{
            'sha256': digest,
            'full_url': expectedBlossomUrl,
            'mime': 'image/png',
            'size_bytes': picked.bytes.length,
            'storage_class': 'B-1',
          }),
          'trace_id': traceId,
        };
      };

      final ProfileOperationResult uploadRes =
          await facade.uploadAndSaveOwnProfilePhoto(
        isShop: false,
        image: picked,
        isBanner: false,
      );
      expect(uploadRes.success, isTrue, reason: uploadRes.message);
      expect(observedStagedPath, isNotNull);
      expect(uploadRes.profile?.pictureUrl, equals(expectedBlossomUrl));
      expect(uploadRes.profile?.pictureBytes, isNotNull);

      // Staging directory must have ZERO leftover staged files after upload completes
      final Directory stagingDir = Directory('${tmpDir.path}/media_staging');
      if (stagingDir.existsSync()) {
        expect(stagingDir.listSync(), isEmpty);
      }
    });

    test(
        'QA-B1-03 / SEC-B1-04: RustFfiRuntimeFacade.uploadAndSaveOwnProfilePhoto fails closed on off-origin, plaintext http://, or non-SHA256 upload responses, preserves local preview, and cleans up staged file',
        () async {
      final Directory tmpDir =
          _allocateLiveTestSandboxDir('kijiji_qab103_neg');

      final RustFfiRuntimeFacade facade =
          RustFfiRuntimeFacade.openVirtualForTest(
        initialUnix: 1700501000,
        executeNetworkInline: true,
      );
      addTearDown(() async => facade.disposeAndDrain());

      final Uint8List msk = Uint8List.fromList(
        List<int>.generate(32, (int i) => (i * 11 + 5) & 0xFF),
      );
      expect(
        facade
            .configureNativeStorage(
              storageRootDir: tmpDir.path,
              dbPath: '${tmpDir.path}/vault.db',
              masterStorageKeyBytes: msk,
            )
            .success,
        isTrue,
      );
      expect(facade.provisionSovereignAccount('246810').success, isTrue);
      final List<String> words = facade.fetchBackupWords().words;
      final List<int> quizIdx = facade.generateBackupQuizIndices();
      expect(
        facade
            .submitBackupQuiz(
              quizIdx,
              <String>[words[quizIdx[0]], words[quizIdx[1]], words[quizIdx[2]]],
            )
            .success,
        isTrue,
      );

      // Hydrate active community Blossom origin from Rust before live upload tests
      expect(
        facade.activeBlossomOriginUrl,
        equals('https://media.kijiji.example'),
      );
      facade.setLiveNetworkEnabledForTest(true);
      // Test private community B-1 fail-closed pinning (`syncProfileToPublicNostr == false`)
      facade.setSyncProfileToPublicNostrForTest(false);

      final PickedProfileImage picked = sanitizePickedImageBytes(
        buildMinimalValidPng(),
      );
      final String digest = sha256Hex(picked.bytes);
      final Directory stagingDir = Directory('${tmpDir.path}/media_staging');

      final List<String> maliciousResponses = <String>[
        'https://attacker.example/blossom/$digest',
        'http://media.kijiji.example/blossom/$digest',
        'https://media.kijiji.example/blossom/not-a-sha256.png',
        'https://media.kijiji.example:8443/blossom/$digest',
      ];

      for (final String badUrl in maliciousResponses) {
        String? stagedPathSeen;
        facade.workerHookForTest =
            (Uint8List cmdUtf8, String traceId) async {
          final Map<String, dynamic> cmd =
              jsonDecode(utf8.decode(cmdUtf8)) as Map<String, dynamic>;
          expect(cmd['command'], equals('upload_blossom_image_file'));
          stagedPathSeen = cmd['staged_file_path'] as String?;
          expect(stagedPathSeen, isNotNull);
          expect(File(stagedPathSeen!).existsSync(), isTrue);
          return <String, dynamic>{
            'status': 'ok',
            'message': jsonEncode(<String, dynamic>{
              'sha256': digest,
              'full_url': badUrl,
              'mime': 'image/png',
              'size_bytes': picked.bytes.length,
              'storage_class': 'B-1',
            }),
            'trace_id': traceId,
          };
        };

        final ProfileOperationResult negRes =
            await facade.uploadAndSaveOwnProfilePhoto(
          isShop: false,
          image: picked,
          isBanner: false,
        );
        expect(
          negRes.success,
          isFalse,
          reason: 'Expected fail-closed rejection for $badUrl',
        );
        expect(negRes.errorCode, equals('MEDIA_UPLOAD_FAILED'));
        // Local EXIF-stripped RAM preview remains safely preserved
        expect(negRes.profile?.pictureBytes, isNotNull);
        // Malicious URL NEVER persisted into own profile
        expect(facade.loadOwnProfile(isShop: false).pictureUrl, isNull);
        // Staged file MUST be unlinked in finally even on rejection
        expect(stagedPathSeen, isNotNull);
        expect(File(stagedPathSeen!).existsSync(), isFalse);
        if (stagingDir.existsSync()) {
          expect(stagingDir.listSync(), isEmpty);
        }
      }

      // Decision A2: When `syncProfileToPublicNostr == true` (default ON), Personal uploads route to
      // `upload_public_blossom_image_file` and still fail closed on http://, non-443, and private hosts!
      facade.setSyncProfileToPublicNostrForTest(true);
      final List<String> badPublicResponses = <String>[
        'http://blossom.primal.net/$digest.png',
        'https://blossom.primal.net:8443/$digest.png',
        'https://media.kijiji.example/blossom/$digest',
      ];
      for (final String badPubUrl in badPublicResponses) {
        String? pubStagedPathSeen;
        facade.workerHookForTest =
            (Uint8List cmdUtf8, String traceId) async {
          final Map<String, dynamic> cmd =
              jsonDecode(utf8.decode(cmdUtf8)) as Map<String, dynamic>;
          expect(cmd['command'], equals('upload_public_blossom_image_file'));
          pubStagedPathSeen = cmd['staged_file_path'] as String?;
          return <String, dynamic>{
            'status': 'ok',
            'message': jsonEncode(<String, dynamic>{
              'sha256': digest,
              'full_url': badPubUrl,
              'mime': 'image/png',
              'size_bytes': picked.bytes.length,
              'storage_class': 'B-2',
            }),
            'trace_id': traceId,
          };
        };
        final ProfileOperationResult negPubRes =
            await facade.uploadAndSaveOwnProfilePhoto(
          isShop: false,
          image: picked,
          isBanner: false,
        );
        expect(negPubRes.success, isFalse, reason: 'Expected rejection for $badPubUrl');
        expect(negPubRes.errorCode, equals('MEDIA_UPLOAD_FAILED'));
        expect(pubStagedPathSeen, isNotNull);
        expect(File(pubStagedPathSeen!).existsSync(), isFalse);
      }

      // Switching community updates activeBlossomOriginUrl and wipes cached synced state cleanly on lock
      facade.setLiveNetworkEnabledForTest(false);
      final CommunityOperationResult joinKilifi =
          facade.joinCommunityWithInvite(
        relayUrl: 'wss://kilifi.circular.example',
        inviteCode: 'KIJIJI-KILIFI-2026',
      );
      expect(joinKilifi.success, isTrue, reason: joinKilifi.message);
      final CommunityOperationResult switchRes =
          facade.switchActiveCommunity('kilifi-coast');
      expect(switchRes.success, isTrue, reason: switchRes.message);
      expect(
        facade.activeBlossomOriginUrl,
        equals('https://media.kilifi.circular.example'),
      );

      facade.lockAndWipeWebSession();
      expect(facade.slice5CacheEntryCountForTest, equals(0));
    });
  });
}
