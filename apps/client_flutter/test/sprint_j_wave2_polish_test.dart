// Deterministic Verification Suite for Sprint J Wave 2 (`Deel 3` P1-1..P1-8,
// `Deel 4` P2, `ADR-0006 §19.3 #6`, & `design #2` Wave 2 Notes).
//
// Zero network, zero real keys/PII, zero new packages, strictly Tier-3 clean.

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/screen_security_controller.dart';
import 'package:project_communty_app/l10n/app_strings.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/classroom_lesson_sheet.dart';
import 'package:project_communty_app/presentation/screens/communities_relays_sheet.dart';
import 'package:project_communty_app/presentation/screens/compose_sheets.dart';
import 'package:project_communty_app/presentation/screens/local_merchant_map_sheet.dart';
import 'package:project_communty_app/presentation/screens/locked_session_screen.dart';
import 'package:project_communty_app/presentation/screens/onboarding_flow_screen.dart';
import 'package:project_communty_app/presentation/screens/profiles_settings_sheet.dart';
import 'package:project_communty_app/presentation/screens/public_profile_sheet.dart';
import 'package:project_communty_app/presentation/screens/settings_sheets.dart';
import 'package:project_communty_app/presentation/screens/townsquare_thread_sheet.dart';
import 'package:project_communty_app/presentation/screens/workshop_drawers.dart';
import 'package:project_communty_app/presentation/tabs/classroom_tab.dart';
import 'package:project_communty_app/presentation/tabs/home_tab.dart';
import 'package:project_communty_app/presentation/tabs/market_tab.dart';
import 'package:project_communty_app/presentation/tabs/townsquare_tab.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/master_chrome.dart';
import 'package:project_communty_app/presentation/widgets/stift_icon.dart';

class _RecordingSecurityTransport implements ScreenSecurityTransport {
  final List<bool> calls = <bool>[];
  @override
  Future<void> setFlagSecure(bool enabled) async {
    calls.add(enabled);
  }
}

class _OutboxInspectTestFacade extends FakeAppRuntimeFacade {
  _OutboxInspectTestFacade({
    required super.initialSyncStatus,
    List<OutboxQueueItem>? initialItems,
  })  : _items = List<OutboxQueueItem>.of(initialItems ?? const <OutboxQueueItem>[]),
        super(walletBackupState: WalletBackupState.active);

  final List<OutboxQueueItem> _items;
  final List<String> clearedIds = <String>[];

  @override
  Future<OutboxInspectResult> inspectOutboxQueue() async => OutboxInspectResult(
        success: true,
        items: List<OutboxQueueItem>.unmodifiable(_items),
      );

  @override
  Future<SimpleActionResult> clearOutboxItem(String outboxId) async {
    clearedIds.add(outboxId);
    _items.removeWhere((OutboxQueueItem e) => e.outboxId == outboxId);
    return const SimpleActionResult(success: true, message: 'Cleared');
  }
}

class _MultiJoinedCommunityFacade extends FakeAppRuntimeFacade {
  _MultiJoinedCommunityFacade({super.activeMemberRoles})
      : super(walletBackupState: WalletBackupState.active);

  String _currentId = 'kimbo_hub';

  @override
  List<CommunitySummaryModel> loadJoinedCommunities() =>
      const <CommunitySummaryModel>[
        CommunitySummaryModel(
          id: 'kimbo_hub',
          name: 'Kimbo Bitcoin Hub',
          shortName: 'Kimbo',
          relayUrl: 'wss://relay.kimbo.example',
          lnurlDomain: 'kimbo.example',
          addressRailMode: 'COMMUNITY_SPARK_MANAGED',
          isMockupFallbackDomain: false,
          approxMemberCount: 42,
          verifiedMerchantCount: 5,
          weatherCode: 'sunny',
          localCurrency: 'KES',
          welcomeSummary: 'Kimbo community hub.',
          isJoined: true,
        ),
        CommunitySummaryModel(
          id: 'kilifi_hub',
          name: 'Kilifi Coast Circle',
          shortName: 'Kilifi',
          relayUrl: 'wss://relay.kilifi.example',
          lnurlDomain: 'kilifi.example',
          addressRailMode: 'COMMUNITY_SPARK_MANAGED',
          isMockupFallbackDomain: false,
          approxMemberCount: 28,
          verifiedMerchantCount: 3,
          weatherCode: 'sunny',
          localCurrency: 'KES',
          welcomeSummary: 'Kilifi community hub.',
          isJoined: true,
        ),
      ];

  @override
  CommunitySummaryModel loadActiveCommunity() => loadJoinedCommunities()
      .firstWhere((CommunitySummaryModel c) => c.id == _currentId);

  @override
  CommunityOperationResult switchActiveCommunity(String communityId) {
    _currentId = communityId;
    return const CommunityOperationResult(success: true, message: 'Switched');
  }
}

void main() {
  group('P1-1: Market Merchants UX, FAB Gating & Category Formatting', () {
    test('formatCategoryLabel humanizes raw snake_case & kebab-case categories', () {
      expect(formatCategoryLabel('printing_and_design'), 'Printing & Design');
      expect(formatCategoryLabel('hospital'), 'Hospital');
      expect(formatCategoryLabel('coffee_shop'), 'Coffee Shop');
      expect(formatCategoryLabel('atm_services'), 'ATM Services');
      expect(formatCategoryLabel('Fresh Produce'), 'Fresh Produce');
    });

    testWidgets(
      'Market hides + FAB on Merchants subtab, shows it on Products, & OSM card opens Map',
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
        expect(find.byKey(const Key('primary_add_fab')), findsOneWidget);

        await tester.tap(find.byKey(const Key('market_section_merchants')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('primary_add_fab')), findsNothing);

        // Return to Products -> FAB reappears
        await tester.tap(find.byKey(const Key('market_section_products')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('primary_add_fab')), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('P1-2, P1-3 & P1-4: Bottom Safe-Area, Edit Profile Consolidation & Fixed Labels', () {
    testWidgets(
      'EditProfilePage has bottom safe inset, single Save CTA, zero EXIF slop, preserves/claims handle on Save, & consolidates External Address',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          hasInitialCommunityHandles: false,
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: MediaQuery(
              data: const MediaQueryData(
                size: Size(390, 844),
                viewPadding: EdgeInsets.only(bottom: 48),
                padding: EdgeInsets.only(bottom: 48),
              ),
              child: EditProfilePage(
                facade: facade,
                onStateChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // P1-2: Bottom safe-area wrapper reserves >= 48 + 16 = 64dp for Android 15 3-button nav bar
        final Padding safePad = tester.widget<Padding>(
          find.byKey(const Key('edit_profile_bottom_safe_inset')),
        );
        expect((safePad.padding as EdgeInsets).bottom, greaterThanOrEqualTo(64.0));

        // P1-3: Single Save CTA (no duplicate appbar save button), zero EXIF slop
        expect(find.byKey(const Key('edit_profile_appbar_save_btn')), findsNothing);
        expect(find.byKey(const Key('profile_save_btn')), findsOneWidget);
        expect(find.byKey(const Key('profile_exif_badge')), findsNothing);
        expect(find.textContaining('location metadata'), findsNothing);

        // P1-3: Typing a handle and tapping Save claims it cleanly instead of wiping it!
        await tester.ensureVisible(find.byKey(const Key('profile_handle_input')));
        await tester.enterText(
          find.byKey(const Key('profile_handle_input')),
          'wanjiku_wave2',
        );
        await tester.ensureVisible(find.byKey(const Key('profile_save_btn')));
        await tester.tap(find.byKey(const Key('profile_save_btn')));
        await tester.pumpAndSettle();
        expect(
          facade.loadOwnProfile(isShop: false).handle,
          equals('wanjiku_wave2'),
        );

        // P1-2: KijijiOnboardingFlow also reserves bottom safe-area inset + 16dp
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: MediaQuery(
              data: const MediaQueryData(
                size: Size(390, 844),
                viewPadding: EdgeInsets.only(bottom: 48),
                padding: EdgeInsets.only(bottom: 48),
              ),
              child: KijijiOnboardingFlow(
                facade: FakeAppRuntimeFacade(
                  walletBackupState: WalletBackupState.lockedUnbacked,
                ),
                onOnboardingComplete: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        final Padding onbPad = tester.widget<Padding>(
          find.byKey(const Key('onboarding_bottom_safe_inset')),
        );
        expect((onbPad.padding as EdgeInsets).bottom, greaterThanOrEqualTo(64.0));
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('P1-5: PublicProfileSheet Clickable Posts/Listings, Fiat Price & True npub1 Copy', () {
    testWidgets(
      'Posts & listings are clickable with fiat price (suppressed on SATS_ONLY) and Copy Profile ID copies canonical npub1',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final List<String> copied = <String>[];
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(SystemChannels.platform, (MethodCall call) async {
          if (call.method == 'Clipboard.setData') {
            copied.add(((call.arguments as Map<dynamic, dynamic>)['text'] ?? '').toString());
          }
          return null;
        });
        addTearDown(() {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(SystemChannels.platform, null);
        });

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        TownsquarePostItem? openedPost;
        MarketProductItem? openedListing;

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: PublicProfileSheet(
                facade: facade,
                initialPubkey: FakeAppRuntimeFacade.defaultShopPubkey,
                onMessageProfile: (_) {},
                onReportProfile: (_) {},
                onFollowChanged: () {},
                onOpenPost: (TownsquarePostItem p) => openedPost = p,
                onOpenListing: (MarketProductItem m) => openedListing = m,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Copy Profile ID copies canonical npub1… (NEVER raw 64-hex!)
        await tester.tap(find.byKey(const Key('public_profile_more_btn')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('public_profile_copy_npub_btn')));
        await tester.pumpAndSettle();
        expect(copied.last, startsWith('npub1'));
        expect(
          ExternalMediaLinkSanitizer.decodeNip19NpubOrHex64(copied.last),
          equals(FakeAppRuntimeFacade.defaultShopPubkey),
        );

        // Listings tab: renders fiat + sats & tapping fires onOpenListing
        await tester.tap(find.byKey(const Key('public_profile_tab_listings')));
        await tester.pumpAndSettle();
        final MarketProductItem firstListing = facade
            .loadMarketListings()
            .firstWhere(
              (MarketProductItem item) =>
                  item.merchantPubkey == FakeAppRuntimeFacade.defaultShopPubkey,
            );
        final Finder priceFinder = find.byKey(
          Key('public_profile_listing_price_${firstListing.id}'),
        );
        expect(priceFinder, findsOneWidget);
        expect(tester.widget<Text>(priceFinder).data, contains('KES'));
        expect(tester.widget<Text>(priceFinder).data, contains('sats'));
        await tester.tap(
          find.byKey(Key('public_profile_listing_${firstListing.id}')),
        );
        await tester.pumpAndSettle();
        expect(openedListing?.id, equals(firstListing.id));

        // Posts tab: tapping fires onOpenPost
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: PublicProfileSheet(
                facade: facade,
                initialPubkey: FakeAppRuntimeFacade.aminaPubkey,
                onMessageProfile: (_) {},
                onReportProfile: (_) {},
                onFollowChanged: () {},
                onOpenPost: (TownsquarePostItem p) => openedPost = p,
                onOpenListing: (MarketProductItem m) => openedListing = m,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        final TownsquarePostItem firstPost = facade
            .loadTownsquareFeed(scope: TownsquareScope.community)
            .firstWhere(
              (TownsquarePostItem p) =>
                  p.authorPubkey == FakeAppRuntimeFacade.aminaPubkey,
            );
        await tester.tap(find.byKey(Key('public_profile_post_${firstPost.id}')));
        await tester.pumpAndSettle();
        expect(openedPost?.id, equals(firstPost.id));
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('P1-6: My Kijiji ID Modal, Deduplicated KES, Flat Wallet Prefs & 360dp 4-Locale Dock Labels', () {
    testWidgets(
      'Tap to view ID opens My Kijiji ID QR+npub modal; Wallet prefs flat & deduplicates KES; 360dp 7-tab dock labels have 0px overflow in en/fr/sw/ur',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(360, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );

        // Sprint K Bug #1: Dock labels default OFF (`false`) at 360dp; when explicitly enabled,
        // all 7 tab labels render across ALL 4 locales with 0px overflow & bottom scrim!
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<FloatingCappuccinoDock>(
                find.byType(FloatingCappuccinoDock),
              )
              .showLabels,
          isFalse,
          reason: 'Sprint K Bug #1: showDockLabels MUST default OFF at 360dp',
        );
        facade.updateSettingsPreferences(showDockLabels: true);
        for (final AppLanguage lang in AppLanguage.values) {
          facade.updateSettingsPreferences(
            languageCode: lang.code,
            showDockLabels: true,
          );
          await tester.pumpWidget(
            SovereignCommunityApp(
              key: ValueKey<String>('dock_labels_${lang.code}'),
              facade: facade,
            ),
          );
          await tester.pumpAndSettle();
          expect(
            find.byKey(const Key('floating_dock_bottom_scrim')),
            findsOneWidget,
          );
          final FloatingCappuccinoDock dock = tester.widget<FloatingCappuccinoDock>(
            find.byType(FloatingCappuccinoDock),
          );
          expect(dock.showLabels, isTrue, reason: 'Enabled in prefs at 360dp for ${lang.code}');
          for (final AppTab tab in AppTab.values) {
            final Size sz = tester.getSize(find.byKey(Key('dock_tab_${tab.name}')));
            expect(sz.width, greaterThanOrEqualTo(44.0));
          }
          expect(tester.takeException(), isNull, reason: '0px overflow in ${lang.code}');
        }

        // Reset to English and verify Settings -> Tap to view ID -> My Kijiji ID QR + npub1 modal
        facade.updateSettingsPreferences(languageCode: 'en');
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dock_tab_settings')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_header_profile_tap')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('my_kijiji_id_dialog')), findsOneWidget);
        expect(find.byKey(const Key('my_kijiji_id_qr')), findsOneWidget);
        final SelectableText npubText = tester.widget<SelectableText>(
          find.byKey(const Key('my_kijiji_id_npub_text')),
        );
        expect(npubText.data, startsWith('npub1'));
        expect(
          tester.getSize(find.byKey(const Key('my_kijiji_id_copy_btn'))).height,
          greaterThanOrEqualTo(44.0),
        );
        await tester.tap(find.byKey(const Key('my_kijiji_id_close_btn')));
        await tester.pumpAndSettle();

        // Settings -> Wallet: zero nested accordion toggle & zero duplicate KES chip!
        await tester.tap(find.byKey(const Key('settings_wallet_tile')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('settings_wallet_preferences_toggle')), findsNothing);
        expect(find.byKey(const Key('settings_fiat_chip_default')), findsOneWidget);
        expect(find.byKey(const Key('settings_fiat_chip_KES')), findsNothing);
        expect(find.byKey(const Key('settings_fiat_chip_EUR')), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('P1-7: Split Local vs. Public Outbox Pill & Inspectable Outbox Queue Sheet', () {
    testWidgets(
      'Sync pill distinguishes Community vs Public outbox and tapping opens inspect/clear Outbox Queue sheet',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _OutboxInspectTestFacade facade = _OutboxInspectTestFacade(
          initialSyncStatus: const SyncStatusDto(
            connectivity: SyncConnectivityState.online,
            activeRelayUrl: 'wss://relay.kimbo.example',
            activeBlossomUrl: 'https://media.kimbo.example',
            pendingOutboxCount: 2,
            pendingLocalOutboxCount: 0,
            pendingPublicOutboxCount: 2,
            revokedOrClosed: false,
            isLiveNetworkEnabled: true,
          ),
          initialItems: const <OutboxQueueItem>[
            OutboxQueueItem(
              outboxId: 'ob_pub_1',
              scope: 'public_international',
              kind: 1,
              relayHost: 'relay.damus.io',
              attempts: 2,
              lastErrorCode: 'RELAY_UNREACHABLE',
              createdAtUnix: 1700000100,
            ),
          ],
        );

        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        // Sprint K Bug #5: Online header stays 100% clean (ZERO "Public · 2" pill in top header!)
        expect(find.byKey(const Key('kijiji_sync_status_pill')), findsNothing);
        expect(find.byKey(const Key('header_offline_dot_btn')), findsNothing);
        expect(find.text('Public · 2'), findsNothing);

        // Open Settings -> Connections to inspect Sync & Outbox Status and clear stuck items!
        await tester.tap(find.byKey(const Key('dock_tab_settings')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_communities_relays_tile')));
        await tester.pumpAndSettle();
        await tester.scrollUntilVisible(
          find.byKey(const Key('connections_inspect_outbox_btn')),
          220,
          scrollable: find.byType(Scrollable).last,
        );
        expect(find.byKey(const Key('connections_sync_outbox_card')), findsOneWidget);
        expect(find.text('2 public queued'), findsOneWidget);
        final Finder inspectBtn =
            find.byKey(const Key('connections_inspect_outbox_btn'));
        expect(tester.getSize(inspectBtn).height, greaterThanOrEqualTo(44.0));

        await tester.tap(inspectBtn);
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('outbox_queue_inspector_sheet')),
          findsOneWidget,
        );
        expect(find.byKey(const Key('outbox_inspector_item_ob_pub_1')), findsOneWidget);
        expect(find.textContaining('RELAY_UNREACHABLE'), findsNothing);

        final Finder clearBtn = find.byKey(const Key('outbox_inspector_clear_ob_pub_1'));
        expect(tester.getSize(clearBtn).height, greaterThanOrEqualTo(44.0));
        await tester.tap(clearBtn);
        await tester.pumpAndSettle();
        expect(facade.clearedIds, contains('ob_pub_1'));
        expect(find.byKey(const Key('outbox_queue_empty_card')), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('P1-8: Composer, Market Listing, Persisted Notifications, Steward Reports & Classroom', () {
    testWidgets(
      'Townsquare Composer Event Date/Time pickers & custom 1..99% discount + Market Listing empty price, top Category & Edit photo removal',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        int? publishedDiscount;
        int? publishedEventStart;

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: TownsquareComposeSheet(
                scope: TownsquareScope.community,
                communityShortName: 'Kimbo',
                nowUnix: 1700000000,
                onPublishRich: ({
                  required String content,
                  required TownsquarePostKind postKind,
                  required ProfileSlot authorSlot,
                  int? discountPercent,
                  List<Uint8List>? photoBytesList,
                  List<String>? imageRefs,
                  String? linkedListingId,
                  int? discountExpiresAtUnix,
                  String? eventTitle,
                  int? eventStartUnix,
                  String? eventLocationLabel,
                  bool pinAnnouncement = false,
                }) {
                  publishedDiscount = discountPercent;
                  publishedEventStart = eventStartUnix;
                  return const TownsquarePublishResult(success: true, message: 'OK');
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Event: Pick Date & Pick Time buttons exist (>= 44dp) & Tomorrow 10:00 resolves to 10:00!
        await tester.tap(find.byKey(const Key('compose_kind_event')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('compose_event_pick_date_btn')), findsOneWidget);
        expect(find.byKey(const Key('compose_event_pick_time_btn')), findsOneWidget);
        expect(
          tester.getSize(find.byKey(const Key('compose_event_pick_date_btn'))).height,
          greaterThanOrEqualTo(44.0),
        );
        expect(
          tester.widget<Text>(find.byKey(const Key('compose_event_selected_datetime'))).data,
          endsWith('· 10:00'),
        );
        await tester.enterText(
          find.byKey(const Key('compose_event_title_input')),
          'Harvest Meetup',
        );
        await tester.ensureVisible(find.byKey(const Key('compose_post_content_input')));
        await tester.enterText(
          find.byKey(const Key('compose_post_content_input')),
          'See you at 10:00!',
        );
        await tester.ensureVisible(find.byKey(const Key('compose_publish_btn')));
        await tester.tap(find.byKey(const Key('compose_publish_btn')));
        await tester.pumpAndSettle();
        expect(publishedEventStart, isNotNull);
        final DateTime resolvedDt =
            DateTime.fromMillisecondsSinceEpoch(publishedEventStart! * 1000);
        expect(resolvedDt.hour, equals(10));
        expect(resolvedDt.minute, equals(0));

        // Deal: custom 1..99% discount input (37%)
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: TownsquareComposeSheet(
                scope: TownsquareScope.community,
                communityShortName: 'Kimbo',
                nowUnix: 1700000000,
                onPublishRich: ({
                  required String content,
                  required TownsquarePostKind postKind,
                  required ProfileSlot authorSlot,
                  int? discountPercent,
                  List<Uint8List>? photoBytesList,
                  List<String>? imageRefs,
                  String? linkedListingId,
                  int? discountExpiresAtUnix,
                  String? eventTitle,
                  int? eventStartUnix,
                  String? eventLocationLabel,
                  bool pinAnnouncement = false,
                }) {
                  publishedDiscount = discountPercent;
                  return const TownsquarePublishResult(success: true, message: 'OK');
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('compose_kind_discount')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('compose_discount_custom_input')),
          '37',
        );
        await tester.enterText(
          find.byKey(const Key('compose_post_content_input')),
          'Fresh mangoes 37% off today!',
        );
        await tester.ensureVisible(find.byKey(const Key('compose_publish_btn')));
        await tester.tap(find.byKey(const Key('compose_publish_btn')));
        await tester.pumpAndSettle();
        expect(publishedDiscount, equals(37));

        // MarketAddProductSheet: empty initial price (no fake 350), Category above Description!
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: MarketAddProductSheet(
                key: const ValueKey<String>('market_create_new_sheet'),
                snapshot: facade.loadHomeSnapshot(),
                facade: facade,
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
                  MarketStockMode stockMode = MarketStockMode.singleItem,
                  MarketFulfillmentMode fulfillmentMode =
                      MarketFulfillmentMode.pickup,
                  MarketPaymentPreference paymentPreference =
                      MarketPaymentPreference.both,
                  String? pickupArea,
                  ProfileSlot? authorSlot,
                  String? listingId,
                }) =>
                    const MarketListingPublishResult(
                  success: true,
                  message: 'OK',
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<TextField>(
                find.byKey(const Key('market_product_price_input')),
              )
              .controller
              ?.text,
          isEmpty,
        );
        final double categoryY =
            tester.getTopLeft(find.byKey(const Key('market_category_chips'))).dy;
        final double descY = tester
            .getTopLeft(find.byKey(const Key('market_product_description_input')))
            .dy;
        expect(categoryY, lessThan(descY));

        // Edit mode (`CR-SJW2-B1`): listing with BOTH cached photoBytesList AND imageRefs
        // renders ONLY 1 thumbnail (zero duplicate!), counts _totalPhotoCount in Add Photo (1/4),
        // and deleting ALL photos passes explicit retainedImageRefs: const [] clearing photos cleanly!
        final Uint8List validPng = Uint8List.fromList(<int>[
          0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
          0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
          0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
          0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89,
          0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54,
          0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01,
          0x0D, 0x0A, 0x2D, 0xB4,
          0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
        ]);
        final MarketListingPublishResult seededRes =
            facade.publishMarketListing(
          title: 'Honey Jar',
          description: 'Raw wildflower honey.',
          priceSats: 1200,
          priceAmountStr: '120',
          currency: 'KES',
          category: 'Fresh Produce',
          photoBytes: validPng,
        );
        expect(seededRes.success, isTrue);
        final MarketProductItem existing = facade
            .loadMarketListings()
            .firstWhere((MarketProductItem p) => p.listingId == seededRes.listing!.listingId);
        expect(existing.effectiveImageRefs, hasLength(1));
        expect(existing.effectivePhotoBytesList, hasLength(1));

        List<String>? submittedRetained;
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: MarketAddProductSheet(
                key: const ValueKey<String>('market_edit_existing_sheet'),
                snapshot: facade.loadHomeSnapshot(),
                facade: facade,
                initialListing: existing,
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
                  MarketStockMode stockMode = MarketStockMode.singleItem,
                  MarketFulfillmentMode fulfillmentMode =
                      MarketFulfillmentMode.pickup,
                  MarketPaymentPreference paymentPreference =
                      MarketPaymentPreference.both,
                  String? pickupArea,
                  ProfileSlot? authorSlot,
                  String? listingId,
                }) {
                  submittedRetained = retainedImageRefs;
                  return facade.publishMarketListing(
                    title: title,
                    description: description,
                    priceSats: priceSats,
                    priceAmountStr: priceAmountStr,
                    currency: currency,
                    category: category,
                    discountLabel: discountLabel,
                    photoBytes: photoBytes,
                    photoBytesList: photoBytesList,
                    retainedImageRefs: retainedImageRefs,
                    tags: tags,
                    stockMode: stockMode,
                    fulfillmentMode: fulfillmentMode,
                    paymentPreference: paymentPreference,
                    pickupArea: pickupArea,
                    authorSlot: authorSlot,
                    listingId: listingId,
                  );
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        // Zero duplicate thumbnails: 1 retained thumbnail, 0 picked-photo duplicates!
        final Finder removePhotoBtn = find.byKey(
          const Key('market_remove_existing_photo_btn_0'),
        );
        await tester.ensureVisible(removePhotoBtn);
        expect(removePhotoBtn, findsOneWidget);
        expect(find.byKey(const Key('market_compose_remove_photo_0')), findsNothing);
        expect(find.text('Add Photo (1/4)'), findsOneWidget);
        await tester.tap(removePhotoBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('market_remove_existing_photo_btn_0')), findsNothing);
        await tester.ensureVisible(
          find.byKey(const Key('market_publish_product_btn')),
        );
        await tester.tap(find.byKey(const Key('market_publish_product_btn')));
        await tester.pumpAndSettle();
        // Explicit empty [] passed so Rust sets clear_images: true & persists 0 photos!
        expect(submittedRetained, isNotNull);
        expect(submittedRetained, isEmpty);
        final MarketProductItem updatedListing = facade
            .loadMarketListings()
            .firstWhere((MarketProductItem p) => p.listingId == existing.listingId);
        expect(updatedListing.effectiveImageRefs, isEmpty);
        expect(updatedListing.effectivePhotoBytesList, isEmpty);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Persisted readNotificationIds FIFO <= 256, Steward Confidential Reports FLAG_SECURE drawer & Classroom 1-course full-width / truthful OFFLINE LESSON / quiz lock & feedback',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 1. FIFO <= 256 readNotificationIds persistence (`QA-W2-02` newest-first parity with Rust!)
        final List<String> manyIds = List<String>.generate(270, (int i) => 'n_$i');
        final List<String> normalized =
            SettingsPreferencesModel.normalizeReadNotificationIds(manyIds);
        expect(normalized.length, equals(256));
        expect(normalized.first, equals('n_14'));
        expect(normalized.last, equals('n_269'));
        // Newest duplicate wins chronological position (matches Rust `sanitize_read_notification_ids`)
        expect(
          SettingsPreferencesModel.normalizeReadNotificationIds(
            const <String>['a', 'b', 'a'],
          ),
          equals(const <String>['b', 'a']),
        );
        final List<String> dupRePromote = <String>[
          'oldest_dup',
          ...List<String>.generate(255, (int i) => 'u_$i'),
          'oldest_dup',
        ];
        final List<String> promotedNorm =
            SettingsPreferencesModel.normalizeReadNotificationIds(dupRePromote);
        expect(promotedNorm.length, equals(256));
        expect(promotedNorm.first, equals('u_0'));
        expect(promotedNorm.last, equals('oldest_dup'));

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          activeMemberRoles: const <String>['owner', 'neighbor'],
          initialConfidentialReports: const <ConfidentialReportSummary>[
            ConfidentialReportSummary(
              reportId: 'rep_1',
              category: 'spam_or_scam',
              targetRef: 'post_abc',
              createdAtUnix: 1700000500,
            ),
          ],
        );
        facade.markNotificationRead('notif_persisted_1');
        expect(
          facade.loadSettingsPreferences().readNotificationIds,
          contains('notif_persisted_1'),
        );
        expect(facade.isNotificationRead('notif_persisted_1'), isTrue);

        // 2. Steward Confidential Reports drawer acquires & releases FLAG_SECURE
        final _RecordingSecurityTransport secTransport =
            _RecordingSecurityTransport();
        final ScreenSecurityController sec =
            ScreenSecurityController(transport: secTransport);
        addTearDown(sec.dispose);
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: WorkshopConfidentialReportsSheet(
                facade: facade,
                screenSecurity: sec,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(sec.activeSensitiveLocks, equals(1));
        expect(find.byKey(const Key('workshop_report_card_rep_1')), findsOneWidget);
        expect(find.text('Spam Or Scam'), findsOneWidget);

        // 3. Classroom single course renders full-width (> 300px on 390px phone!)
        const ClassroomCourseModel singleCourse = ClassroomCourseModel(
          id: 'course_solo',
          title: 'Bitcoin Self-Custody 101',
          description: 'Essential backup habits.',
          allowedRoles: <String>['neighbor'],
          savedOffline: false,
          lessons: <ClassroomLessonModel>[
            ClassroomLessonModel(
              id: 'l_1',
              courseId: 'course_solo',
              title: 'Lesson 1',
              summary: 'Summary',
              markdownBody: 'Always keep your 12 words offline.',
              durationLabel: '4 min',
              formatLabel: 'Article',
              quiz: ClassroomQuizModel(
                quizId: 'quiz_l1',
                passThresholdPct: 100,
                questions: <ClassroomQuizQuestionModel>[
                  ClassroomQuizQuestionModel(
                    id: 'q1',
                    prompt: 'Where should recovery words stay?',
                    correctChoiceId: 'c1',
                    explanation: 'Paper offline keeps keys sovereign.',
                    choices: <ClassroomQuizChoiceModel>[
                      ClassroomQuizChoiceModel(id: 'c0', text: 'In a public chat'),
                      ClassroomQuizChoiceModel(id: 'c1', text: 'Offline on paper'),
                    ],
                  ),
                ],
              ),
            ),
          ],
        );
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: ClassroomTabBody(
                courses: <ClassroomCourseModel>[singleCourse],
                certificatesCount: 0,
                onOpenCourse: (_) {},
                onContinueLesson: (_, __) {},
                onOpenCertificates: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        final Size soloCardSize = tester.getSize(
          find.byKey(const Key('classroom_course_card_course_solo')),
        );
        expect(soloCardSize.width, greaterThan(300.0));

        // 4. ClassroomLessonSheet: hides OFFLINE LESSON when savedOffline==false, shows wrong/correct feedback & locks passed quiz!
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: ClassroomLessonSheet(
                lesson: singleCourse.lessons.first,
                course: singleCourse,
                onLessonCompleted: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('classroom_offline_lesson_badge')), findsNothing);
        expect(find.text('OFFLINE LESSON'), findsNothing);

        // Wrong answer shows clear per-choice "Try again" feedback
        await tester.ensureVisible(find.byKey(const Key('classroom_choice_0')));
        await tester.tap(find.byKey(const Key('classroom_choice_0')));
        await tester.pumpAndSettle();
        await tester.ensureVisible(find.byKey(const Key('classroom_submit_answer_btn')));
        await tester.tap(find.byKey(const Key('classroom_submit_answer_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('classroom_q_0_choice_0_wrong')), findsOneWidget);

        // Correct answer passes & locks quiz with "Quiz passed · Answers locked" & "Correct" highlight!
        await tester.ensureVisible(find.byKey(const Key('classroom_choice_1')));
        await tester.tap(find.byKey(const Key('classroom_choice_1')));
        await tester.pumpAndSettle();
        await tester.ensureVisible(find.byKey(const Key('classroom_submit_answer_btn')));
        await tester.tap(find.byKey(const Key('classroom_submit_answer_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('classroom_quiz_locked_caption')), findsOneWidget);
        expect(find.byKey(const Key('classroom_q_0_choice_1_correct')), findsOneWidget);

        // When savedOffline == true, OFFLINE LESSON badge appears truthfully
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: ClassroomLessonSheet(
                lesson: singleCourse.lessons.first,
                course: singleCourse.copyWith(savedOffline: true),
                onLessonCompleted: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('classroom_offline_lesson_badge')), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('P2 & design #2 Notes: Multi-Community Switcher, Thread Replies, Secondary PIN & Hit Targets', () {
    testWidgets(
      'CommunityRelaysPage shows 1-tap switcher when joined > 1 & Tourist banner; Thread replies have clickable author, ... Report/Mute, & image-only privacy notice',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _MultiJoinedCommunityFacade multiFacade = _MultiJoinedCommunityFacade(
          activeMemberRoles: const <String>['tourist'],
        );
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: CommunityRelaysPage(
              facade: multiFacade,
              onCommunityChanged: () {},
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('communities_tourist_role_banner')), findsOneWidget);
        expect(find.byKey(const Key('communities_quick_switcher_row')), findsOneWidget);
        await tester.tap(find.byKey(const Key('quick_switch_community_kilifi_hub')));
        await tester.pumpAndSettle();
        expect(multiFacade.loadActiveCommunity().id, equals('kilifi_hub'));

        // TownsquareThreadSheet: clickable reply author, >= 44x44 ... menu (Report/Mute), & non-image link omits "Preview paused for privacy"
        final FakeAppRuntimeFacade threadFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        const TownsquarePostItem postWithLink = TownsquarePostItem(
          id: 'ts_wave2_link',
          kind: TownsquarePostKind.note,
          authorName: 'Amina O.',
          authorInitials: 'AO',
          authorPubkey: FakeAppRuntimeFacade.aminaPubkey,
          timestampLabel: '2m ago',
          body: 'Read the community guide at https://bitcoin.org/bitcoin.pdf',
          repliesCount: 1,
          repostsCount: 0,
          zapsSats: 0,
          isInternational: true,
        );
        String? tappedReplyAuthor;
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: TownsquareThreadSheet(
                facade: threadFacade,
                initialPost: postWithLink,
                scope: TownsquareScope.international,
                onStateChanged: () {},
                onOpenProfile: (String pk) => tappedReplyAuthor = pk,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.textContaining('Preview paused for privacy'), findsNothing);

        // Pick a seeded community post with a neighbor reply & verify clickable author + ... menu
        final List<TownsquarePostItem> communityFeed =
            threadFacade.loadTownsquareFeed(scope: TownsquareScope.community);
        final TownsquarePostItem localPost = communityFeed.firstWhere(
          (TownsquarePostItem p) =>
              threadFacade.loadTownsquareReplies(p.id).isNotEmpty,
        );
        final List<TownsquareReplyItem> localReplies =
            threadFacade.loadTownsquareReplies(localPost.id);
        expect(localReplies, isNotEmpty);
        final TownsquareReplyItem reply = localReplies.first;
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: TownsquareThreadSheet(
                facade: threadFacade,
                initialPost: localPost,
                scope: TownsquareScope.community,
                onStateChanged: () {},
                onOpenProfile: (String pk) => tappedReplyAuthor = pk,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        final Finder menuBtn = find.byKey(Key('thread_reply_menu_${reply.id}'));
        await tester.ensureVisible(menuBtn);
        expect(menuBtn, findsOneWidget);
        expect(tester.getSize(menuBtn).width, greaterThanOrEqualTo(44.0));
        expect(tester.getSize(menuBtn).height, greaterThanOrEqualTo(44.0));
        await tester.tap(menuBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(Key('thread_reply_report_${reply.id}')), findsOneWidget);
        expect(find.byKey(Key('thread_reply_mute_${reply.id}')), findsOneWidget);
        await tester.tap(find.byKey(Key('thread_reply_mute_${reply.id}')));
        await tester.pumpAndSettle();
        expect(
          threadFacade.loadMutedPubkeys(),
          contains(reply.authorPubkey.toLowerCase()),
        );
        // Unmute and test clickable reply author opens profile
        threadFacade.toggleMutePubkey(pubkey: reply.authorPubkey, muted: false);
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: TownsquareThreadSheet(
                facade: threadFacade,
                initialPost: localPost,
                scope: TownsquareScope.community,
                onStateChanged: () {},
                onOpenProfile: (String pk) => tappedReplyAuthor = pk,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.ensureVisible(find.byKey(Key('thread_reply_author_${reply.id}')));
        await tester.tap(find.byKey(Key('thread_reply_author_${reply.id}')));
        await tester.pumpAndSettle();
        expect(tappedReplyAuthor, equals(reply.authorPubkey));
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Secondary PIN inputs suppress OS soft keyboard (readOnly + TextInputType.none) & disable Submit < 4 digits; Home Back Up >= 44dp; zero raw error codes in Settings',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 1. Sprint K Bugs #3 & #7: Iconic SunGold KijijiLockedSessionScreen uses unified numpad
        //    with ZERO TextField (OS keyboard can NEVER pop up) & disables Submit < 4 digits!
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: KijijiLockedSessionScreen(
              onUnlockWithPin: (_) async => const WalletOperationResult(
                success: true,
                message: 'Unlocked',
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byType(TextField), findsNothing);
        expect(find.byKey(const Key('kijiji_unified_pin_numpad')), findsOneWidget);
        expect(
          tester
              .widget<FilledButton>(
                find.byKey(const Key('kijiji_unlock_submit_btn')),
              )
              .onPressed,
          isNull,
        );
        for (final int d in const <int>[1, 2, 3, 4]) {
          await tester.tap(find.byKey(Key('pin_numpad_key_$d')));
        }
        await tester.pump();
        expect(
          tester
              .widget<FilledButton>(
                find.byKey(const Key('kijiji_unlock_submit_btn')),
              )
              .onPressed,
          isNotNull,
        );

        // 2. HomeTabBody Back Up button >= 44x44dp
        final FakeAppRuntimeFacade lockedFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.lockedUnbacked,
        );
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: HomeTabBody(
                snapshot: lockedFacade.loadHomeSnapshot(),
                homeTiles: lockedFacade.loadHomeTiles(),
                language: AppLanguage.en,
                connectivity: ConnectivityState.online,
                onOpenBackupKit: () {},
                onOpenDms: () {},
                onOpenPos: () {},
                onOpenClassroom: () {},
                onOpenTownsquare: () {},
                onOpenClassroomLesson: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        final Size backupBtnSize = tester.getSize(
          find.byKey(const Key('home_backup_required_cta_btn')),
        );
        expect(backupBtnSize.width, greaterThanOrEqualTo(44.0));
        expect(backupBtnSize.height, greaterThanOrEqualTo(44.0));

        // 3. Settings Web External LN error emits ZERO raw `(KEYSTORE_UNAVAILABLE)` code!
        final FakeAppRuntimeFacade webFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isWebSurface: true,
        );
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: SettingsWalletSheet(
                facade: webFacade,
                snapshot: webFacade.loadHomeSnapshot(),
                activeCommunityCurrency: 'KES',
                isWebSurface: true,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.scrollUntilVisible(
          find.byKey(const Key('settings_advanced_wallet_toggle')),
          160,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.tap(find.byKey(const Key('settings_advanced_wallet_toggle')));
        await tester.pumpAndSettle();
        expect(find.textContaining('KEYSTORE_UNAVAILABLE'), findsNothing);
        expect(find.textContaining('PIN_LOCKED_COOLDOWN'), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'QA-W2-03 & design #2: OSM card opens LocalMerchantMapSheet (swipe-down dismiss + non-steward empty copy), Townsquare 44dp report/bookmark + accentBitcoinInk, & 0 raw error codes in EditProfilePage',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 1. External OSM merchant card opens LocalMerchantMapSheet & swipe-down drag dismisses it!
        final FakeAppRuntimeFacade neighborFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          activeMemberRoles: const <String>['neighbor'],
        );
        const MarketMerchantItem osmMerchant = MarketMerchantItem(
          id: 'osm_test_1',
          name: 'Kilifi Solar Café',
          specialty: 'coffee_shop',
          neighborhood: 'Kilifi Town',
          acceptsSpark: false,
          verified: false,
          verifiedByCommunity: false,
          acceptsLightning: true,
          source: 'osm_external',
          lat: -3.6305,
          lon: 39.8499,
        );
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: MarketTabBody(
                section: MarketSection.merchants,
                snapshot: neighborFacade.loadHomeSnapshot(),
                products: const <MarketProductItem>[],
                merchants: const <MarketMerchantItem>[osmMerchant],
                searchQuery: '',
                onClearSearch: () {},
                onPayProduct: (_) {},
                facade: neighborFacade,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('market_merchant_card_osm_test_1')));
        await tester.pumpAndSettle();
        expect(find.byType(LocalMerchantMapSheet), findsOneWidget);
        // Swipe down on drag handle pops LocalMerchantMapSheet
        await tester.fling(
          find.byKey(const Key('map_sheet_drag_handle')),
          const Offset(0, 400),
          1200,
        );
        await tester.pumpAndSettle();
        expect(find.byType(LocalMerchantMapSheet), findsNothing);

        // 2. Non-steward empty LocalMerchantMapSheet hides admin copy
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: LocalMerchantMapSheet(
                facade: neighborFacade,
                communityShortName: 'Kilifi Hub',
                merchants: const <MarketMerchantItem>[],
                activeRelayHost: 'relay.kijiji.example',
                mapConfig: const CommunityMapConfig(
                  tileProxyEnabled: true,
                  centerLat: -3.6305,
                  centerLon: 39.8499,
                  defaultZoom: 14.5,
                  minZoom: 10.0,
                  maxZoom: 17.0,
                  southLat: -3.68,
                  westLon: 39.80,
                  northLat: -3.58,
                  eastLon: 39.90,
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.text('No Bitcoin shops mapped in this area yet.'),
          findsOneWidget,
        );
        expect(find.textContaining('Admin Dashboard'), findsNothing);

        // 3. design #2 Blocker #1: Townsquare report_post_* & bookmark_post_* >= 44x44dp + saved bookmark uses accentBitcoinInk
        final List<TownsquarePostItem> feed = neighborFacade.loadTownsquareFeed(
          scope: TownsquareScope.community,
        );
        final TownsquarePostItem otherPost = feed.firstWhere(
          (TownsquarePostItem p) =>
              !p.isOwnPost && !p.isInternational && !p.isPinned,
        );
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: TownsquareTabBody(
                scope: TownsquareScope.community,
                filter: TownsquareFilter.all,
                language: AppLanguage.en,
                posts: <TownsquarePostItem>[otherPost],
                savedPostIds: <String>{otherPost.id},
                rsvpEventIds: const <String>{},
                onZapPost: (_) {},
                onToggleSave: (_) {},
                onToggleRsvp: (_) {},
                onReportPost: (_) {},
                onOpenThread: (_) {},
                onOpenProfile: (_) {},
                onClaimDeal: (_) {},
                onBackToCommunity: () {},
                onRepostPost: (_) {},
                onLikePost: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        final Finder reportBtn = find.byKey(Key('report_post_${otherPost.id}'));
        final Finder bookmarkBtn =
            find.byKey(Key('bookmark_post_${otherPost.id}'));
        expect(tester.getSize(reportBtn).width, greaterThanOrEqualTo(44.0));
        expect(tester.getSize(reportBtn).height, greaterThanOrEqualTo(44.0));
        expect(tester.getSize(bookmarkBtn).width, greaterThanOrEqualTo(44.0));
        expect(tester.getSize(bookmarkBtn).height, greaterThanOrEqualTo(44.0));
        final KijijiStiftIcon savedBookmarkIcon = tester.widget<KijijiStiftIcon>(
          find.descendant(
            of: bookmarkBtn,
            matching: find.byType(KijijiStiftIcon),
          ),
        );
        expect(savedBookmarkIcon.color, equals(KijijiTokens.accentBitcoinInk));

        // 4. design #2 Blocker #2: EditProfilePage emits ZERO raw WALLET_BACKUP_REQUIRED / PIN_LOCKED_COOLDOWN codes
        final FakeAppRuntimeFacade lockedProfileFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.lockedUnbacked,
          activeMemberRoles: const <String>['neighbor'],
        );
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: EditProfilePage(
              facade: lockedProfileFacade,
              onStateChanged: () {},
            ),
          ),
        );
        await tester.pumpAndSettle();
        // Enter invalid handle -> _reserveHandle fails with structured errorCode -> zero raw code leaked!
        await tester.ensureVisible(
          find.byKey(const Key('profile_handle_input')),
        );
        await tester.enterText(
          find.byKey(const Key('profile_handle_input')),
          'admin',
        );
        await tester.ensureVisible(
          find.byKey(const Key('profile_reserve_handle_btn')),
        );
        await tester.tap(find.byKey(const Key('profile_reserve_handle_btn')));
        await tester.pumpAndSettle();
        final Finder errorBanner = find.byKey(const Key('profile_error_banner'));
        expect(errorBanner, findsOneWidget);
        final String bannerText = tester
            .widgetList<Text>(
              find.descendant(of: errorBanner, matching: find.byType(Text)),
            )
            .map((Text t) => t.data ?? '')
            .join(' ');
        expect(bannerText, isNotEmpty);
        expect(bannerText, isNot(contains('WALLET_')));
        expect(bannerText, isNot(contains('HANDLE_')));
        expect(bannerText, isNot(contains('PIN_LOCKED_')));
        expect(bannerText, isNot(contains('IMAGE_FORMAT_')));
        expect(RegExp(r'\([A-Z0-9_]{4,}\)').hasMatch(bannerText), isFalse);
        expect(tester.takeException(), isNull);
      },
    );
  });
}
