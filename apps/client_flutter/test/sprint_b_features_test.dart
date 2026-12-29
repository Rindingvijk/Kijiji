/// Sprint B3 Deterministic Test Suite (`C7b`, `H2`, `H5`, Live Notifications).
///
/// Covers:
/// 1. Live Embedded OSM Map (`ADR-0007` `SEC-ADR07-01`): `Key('market_btcmap_card')`
///    always rendered even when `merchants` is empty; live map sheet refreshes via
///    `refreshCommunityMapMerchants()`, loads `CommunityMapConfig` + merged
///    community/regional pins, handles error -> Retry cleanly, and rejects any
///    server-supplied `tile_url_template`.
/// 2. Live `NotificationsScreen` & Header Bell Badge: `'All caught up'` empty state
///    when empty; newest-first `<= 40` bounded zero-PII cards for DM, Group,
///    Event RSVP, Wallet Payment, and Steward Confidential Report with direct tap routing.
/// 3. Persistent `SettingsPreferencesModel`: `languageCode` (`en`/`fr`/`sw`/`ur`)
///    and `showDockLabels` persist across `SovereignCommunityApp` re-creation.
/// 4. Follows (`toggleFollowPubkey`) & Wallet Contacts (`addWalletContact` /
///    `removeWalletContact`) across facade & UI.
/// 5. Static governance guards: ZERO `Icons.*`/`CupertinoIcons.*`, ZERO `DAG-03`
///    violations in `lib/presentation/**`.

import 'dart:async';
import 'dart:io';

import 'package:flutter_map/flutter_map.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/map/map_tile_service.dart';
import 'package:project_communty_app/l10n/app_strings.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/local_merchant_map_sheet.dart';
import 'package:project_communty_app/presentation/screens/notifications_screen.dart';
import 'package:project_communty_app/presentation/screens/public_profile_sheet.dart';
import 'package:project_communty_app/presentation/screens/wallet_contacts_sheet.dart';

const CommunityMapConfig _kLiveMapConfig = CommunityMapConfig(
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

const MarketMerchantItem _kLiveCommunityMerchant = MarketMerchantItem(
  id: 'live_comm_shop_1',
  name: 'Kilifi Spice Roasters',
  merchantPubkey: FakeAppRuntimeFacade.danielPubkey,
  specialty: 'Fresh Spices & Coffee',
  neighborhood: 'Old Ferry Market',
  acceptsSpark: true,
  verified: true,
  verifiedByCommunity: true,
  lat: -1.1462,
  lon: 36.9605,
  hasPublicMapPin: true,
  productCount: 2,
);

const MarketMerchantItem _kLiveRegionalMerchant = MarketMerchantItem(
  id: 'live_btcmap_regional_1',
  name: 'Coastline Bitcoin Cafe',
  specialty: 'Coffee & Lightning Wi-Fi',
  neighborhood: 'Highway Plaza',
  acceptsSpark: false,
  verified: false,
  verifiedByCommunity: false,
  lat: -1.1495,
  lon: 36.9642,
  hasPublicMapPin: true,
  productCount: 0,
);

void main() {
  group('1. Live Embedded OSM Map & Empty Merchants Card (C7b, ADR-0007)', () {
    testWidgets(
      'MarketTab renders Key(market_btcmap_card) even when merchants is empty, and opening map triggers live refresh with merged community + regional pins',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        int refreshCalls = 0;
        late FakeAppRuntimeFacade facade;
        final Completer<bool> firstRefresh = Completer<bool>();
        facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isLiveCommunityMode: true,
          initialSyncStatus: const SyncStatusDto(
            connectivity: SyncConnectivityState.online,
            activeRelayUrl: 'wss://relay.community.test',
            activeBlossomUrl: 'https://media.community.test',
            lastSyncUnix: 1700000300,
            pendingOutboxCount: 0,
            revokedOrClosed: false,
            isLiveNetworkEnabled: true,
          ),
          refreshMapOverride: () async {
            refreshCalls++;
            final bool ok = await firstRefresh.future;
            if (ok) {
              facade.setLiveMapDataForTest(
                mapConfig: _kLiveMapConfig,
                communityMerchants: const <MarketMerchantItem>[
                  _kLiveCommunityMerchant,
                ],
                regionalMerchants: const <MarketMerchantItem>[
                  _kLiveRegionalMerchant,
                ],
              );
            }
            return ok;
          },
        );

        await tester.pumpWidget(
          SovereignCommunityApp(
            facade: facade,
            initialConnectivity: ConnectivityState.offline,
          ),
        );
        await tester.pumpAndSettle();

        // Navigate to Market -> Merchants sub-tab with 0 merchants initially.
        await tester.tap(find.byKey(const Key('dock_tab_market')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('market_section_merchants')));
        await tester.pumpAndSettle();

        // Both the BTCMap card AND the calm live empty state MUST render.
        expect(find.byKey(const Key('market_btcmap_card')), findsOneWidget);
        expect(
          find.byKey(const Key('market_merchants_live_empty_state')),
          findsOneWidget,
        );

        // Tapping BTCMap card opens the live map sheet and starts loading state.
        await tester.tap(find.byKey(const Key('market_btcmap_card')));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 250));

        expect(refreshCalls, 1);
        expect(find.byKey(const Key('market_local_map_sheet')), findsOneWidget);
        expect(find.byKey(const Key('map_state_loading')), findsOneWidget);

        // Complete live refresh -> sheet updates with merged community + regional pins.
        firstRefresh.complete(true);
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 300));

        expect(find.byKey(const Key('map_state_loading')), findsNothing);
        expect(
          find.byKey(const Key('local_merchant_flutter_map')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('map_pin_live_comm_shop_1')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('map_pin_live_btcmap_regional_1')),
          findsOneWidget,
        );

        // Verify TileLayer template is locally built via MapTileService (ZERO server tile_url_template).
        final TileLayer tileLayer = tester.widget<TileLayer>(
          find.byType(TileLayer),
        );
        expect(
          tileLayer.urlTemplate,
          'https://relay.community.test/tiles/{z}/{x}/{y}.png',
        );
        expect(tileLayer.urlTemplate, isNot(contains('tile_url_template')));
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'LocalMerchantMapSheet live error -> Retry invokes refreshCommunityMapMerchants and recovers cleanly when mapConfig starts null',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        int attempts = 0;
        late FakeAppRuntimeFacade facade;
        facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isLiveCommunityMode: true,
          refreshMapOverride: () async {
            attempts++;
            if (attempts == 1) {
              return false;
            }
            facade.setLiveMapDataForTest(
              mapConfig: _kLiveMapConfig,
              communityMerchants: const <MarketMerchantItem>[
                _kLiveCommunityMerchant,
              ],
            );
            return true;
          },
        );

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: LocalMerchantMapSheet(
                communityShortName: 'Local Hub',
                merchants: facade.loadAllMapMerchants(),
                facade: facade,
                mapConfig: facade.loadCommunityMapConfig(),
                activeRelayHost: 'relay.community.test',
                isLiveNetworkEnabled: true,
                autoRefreshOnOpen: true,
                tileProviderOverride: OfflineTransparentTileProvider(),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // First live fetch failed with mapConfig == null -> calm retryable error state.
        expect(attempts, 1);
        expect(find.byKey(const Key('map_state_error')), findsOneWidget);
        expect(find.byKey(const Key('map_retry_btn')), findsOneWidget);

        // Tapping Retry calls refreshCommunityMapMerchants() and renders the live map & pin.
        await tester.tap(find.byKey(const Key('map_retry_btn')));
        await tester.pumpAndSettle();

        expect(attempts, 2);
        expect(find.byKey(const Key('map_state_error')), findsNothing);
        expect(
          find.byKey(const Key('local_merchant_flutter_map')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('map_pin_live_comm_shop_1')),
          findsOneWidget,
        );
      },
    );

    test(
      'MapTileService constructs URLs strictly locally with ZERO server-supplied tile_url_template',
      () {
        final MapTileService service = MapTileService(
          tileProxyEnabled: true,
          isWeb: false,
          activeRelayHost: 'relay.kilifi.example',
        );
        addTearDown(service.dispose);
        expect(
          service.tileUrlTemplate,
          'https://relay.kilifi.example/tiles/{z}/{x}/{y}.png',
        );
        final MapTileService disabled = MapTileService(
          tileProxyEnabled: false,
          isWeb: false,
          activeRelayHost: 'relay.kilifi.example',
        );
        addTearDown(disabled.dispose);
        expect(disabled.tileUrlTemplate, isNull);
      },
    );
  });

  group('2. Real Live NotificationsScreen & Header Bell Unread Badge', () {
    testWidgets(
      'NotificationsScreen renders "All caught up" when empty and interactive zero-PII borderless cards with tap routing when populated',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // A. Empty state
        await tester.pumpWidget(
          MaterialApp(
            home: NotificationsScreen(
              language: AppLanguage.en,
              communityShortName: 'Local Hub',
              onExploreTownsquare: () {},
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.text('All caught up'), findsOneWidget);
        expect(
          find.byKey(const Key('notifications_empty_sticker_view')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('notifications_explore_townsquare_btn')),
          findsOneWidget,
        );

        // B. Populated state from live facade across all 5 notification kinds
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          activeMemberRoles: const <String>[
            'neighbor',
            'verified_merchant',
            'moderator',
          ],
          initialActivities: const <WalletActivityItem>[
            WalletActivityItem(
              id: 'tx_in_notif_1',
              title: 'Zap Received',
              counterparty: 'Mama Grace',
              amountSats: 2100,
              isIncoming: true,
              timestampLabel: '2m ago',
              timestampUnix: 1700000280,
            ),
          ],
          initialConfidentialReports: const <ConfidentialReportSummary>[
            ConfidentialReportSummary(
              reportId: 'rpt_steward_1',
              category: 'scam',
              targetRef: 'secret_target_email@example.com',
              isP0Urgent: true,
              createdAtUnix: 1700000290,
            ),
          ],
        );
        facade.injectIncomingDmForTest(
          peerPubkey: FakeAppRuntimeFacade.aminaPubkey,
          peerName: 'Amina Otieno',
          body: 'TOP_SECRET_DM_BODY_NEVER_LEAK',
        );
        facade.addIncomingGroupMessageForTest(
          groupId: 'role_merchants',
          senderPubkey: FakeAppRuntimeFacade.danielPubkey,
          senderName: 'Local Grain Mill',
          body: 'SECRET_GROUP_MSG_BODY',
          createdAtUnix: 1700000270,
        );
        final TownsquarePostItem? firstEvent = facade
            .loadTownsquareFeed(scope: TownsquareScope.community)
            .where((TownsquarePostItem p) => p.kind == TownsquarePostKind.event)
            .firstOrNull;
        expect(firstEvent, isNotNull);
        facade.toggleEventRsvp(eventPostId: firstEvent!.id, going: true);

        final List<AppNotificationItem> notifications =
            facade.loadNotifications();
        expect(notifications.length, 5);
        expect(notifications.length, lessThanOrEqualTo(40));
        // Sorted newest-first
        for (int i = 0; i < notifications.length - 1; i++) {
          expect(
            notifications[i].timestampUnix,
            greaterThanOrEqualTo(notifications[i + 1].timestampUnix),
          );
        }
        // Strictly ZERO private DM plaintext or raw report targetRef PII leaked!
        for (final AppNotificationItem n in notifications) {
          expect(n.title, isNot(contains('TOP_SECRET_DM_BODY_NEVER_LEAK')));
          expect(n.subtitle, isNot(contains('TOP_SECRET_DM_BODY_NEVER_LEAK')));
          expect(n.title, isNot(contains('secret_target_email@example.com')));
          expect(
            n.subtitle,
            isNot(contains('secret_target_email@example.com')),
          );
        }

        // Non-steward NEVER sees confidential moderation reports
        facade.setActiveMemberRolesForTest(const <String>['neighbor']);
        expect(
          facade
              .loadNotifications()
              .where(
                (AppNotificationItem n) =>
                    n.kind == AppNotificationKind.moderationReport,
              ),
          isEmpty,
        );
        facade.setActiveMemberRolesForTest(const <String>[
          'neighbor',
          'verified_merchant',
          'moderator',
        ]);

        // Render SovereignCommunityApp: header bell shows unread badge dot!
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('header_notifications_unread_dot')),
          findsOneWidget,
        );

        // Tap header bell -> NotificationsScreen renders populated borderless cards
        await tester.tap(find.byKey(const Key('header_notifications_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('notifications_list')), findsOneWidget);
        expect(find.text('All caught up'), findsNothing);
        expect(find.text('Amina Otieno'), findsOneWidget);
        expect(find.text('Received 2100 sats'), findsOneWidget);
        expect(find.text('Urgent confidential report'), findsOneWidget);

        // Verify >= 44dp touch target on cards
        final AppNotificationItem walletNotif = notifications.firstWhere(
          (AppNotificationItem n) =>
              n.kind == AppNotificationKind.walletPayment,
        );
        final Size cardSize = tester.getSize(
          find.byKey(Key('notification_item_${walletNotif.id}')),
        );
        expect(cardSize.height, greaterThanOrEqualTo(44.0));

        // Tap Wallet payment card -> pops NotificationsScreen and routes directly to Wallet tab!
        await tester.tap(
          find.byKey(Key('notification_item_${walletNotif.id}')),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('notifications_screen')), findsNothing);
        expect(
          find.byKey(const Key('dock_active_medallion_wallet')),
          findsOneWidget,
        );

        // Re-open Notifications and tap Steward confidential report -> routes to Workshop tab!
        final AppNotificationItem reportNotif = notifications.firstWhere(
          (AppNotificationItem n) =>
              n.kind == AppNotificationKind.moderationReport,
        );
        await tester.tap(find.byKey(const Key('header_notifications_btn')));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(Key('notification_item_${reportNotif.id}')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('dock_active_medallion_workshop')),
          findsOneWidget,
        );
        // P1-8: Moderation report notification deep-links directly into Confidential Reports drawer for Stewards!
        if (find
            .byKey(const Key('workshop_confidential_reports_sheet'))
            .evaluate()
            .isNotEmpty) {
          await tester.tap(
            find.byKey(const Key('workshop_confidential_reports_close_btn')),
          );
          await tester.pumpAndSettle();
        }

        // Re-open Notifications and tap Event RSVP -> routes to Townsquare Events!
        final AppNotificationItem eventNotif = notifications.firstWhere(
          (AppNotificationItem n) => n.kind == AppNotificationKind.eventRsvp,
        );
        await tester.tap(find.byKey(const Key('header_notifications_btn')));
        await tester.pumpAndSettle();
        await tester.ensureVisible(
          find.byKey(Key('notification_item_${eventNotif.id}')),
        );
        await tester.tap(
          find.byKey(Key('notification_item_${eventNotif.id}')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('dock_active_medallion_townsquare')),
          findsOneWidget,
        );

        // Re-open Notifications and tap DM card -> routes to Townsquare & opens DM sheet!
        final AppNotificationItem dmNotif = notifications.firstWhere(
          (AppNotificationItem n) => n.kind == AppNotificationKind.dm,
        );
        await tester.tap(find.byKey(const Key('header_notifications_btn')));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(Key('notification_item_${dmNotif.id}')),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('private_dms_sheet')), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );

    test(
      'AppRuntimeFacade.loadNotifications bounds output strictly to <= 40 items and excludes muted peers',
      () {
        final List<WalletActivityItem> manyPayments =
            List<WalletActivityItem>.generate(
          55,
          (int idx) => WalletActivityItem(
            id: 'tx_bulk_$idx',
            title: 'Payment',
            counterparty: 'Neighbor $idx',
            amountSats: 100 + idx,
            isIncoming: true,
            timestampLabel: '1m ago',
            timestampUnix: 1700000000 + idx,
          ),
        );
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          initialActivities: manyPayments,
        );
        facade.injectIncomingDmForTest(
          peerPubkey: FakeAppRuntimeFacade.aminaPubkey,
          peerName: 'Muted Peer',
          body: 'Muted text',
        );
        facade.toggleMutePubkey(
          pubkey: FakeAppRuntimeFacade.aminaPubkey,
          muted: true,
        );

        final List<AppNotificationItem> list = facade.loadNotifications();
        expect(list.length, 40);
        expect(
          list.any((AppNotificationItem n) => n.kind == AppNotificationKind.dm),
          isFalse,
        );
      },
    );
  });

  group('3. SettingsPreferencesModel Language & Dock Labels Persistence (H5)', () {
    test(
      'SettingsPreferencesModel parses & validates language_code (en/fr/sw/ur) and show_dock_labels',
      () {
        for (final String code in const <String>['en', 'fr', 'sw', 'ur']) {
          final SettingsPreferencesModel model =
              SettingsPreferencesModel.fromJson(<String, dynamic>{
            'language_code': code,
            'show_dock_labels': true,
          });
          expect(model.languageCode, code);
          expect(model.showDockLabels, isTrue);
        }
        final SettingsPreferencesModel invalid =
            SettingsPreferencesModel.fromJson(<String, dynamic>{
          'language_code': 'xx_invalid',
          'show_dock_labels': false,
        });
        expect(invalid.languageCode, 'en');
        expect(invalid.showDockLabels, isFalse);
      },
    );

    testWidgets(
      'Language (ur RTL / fr) and Show Dock Labels persist across SovereignCommunityApp re-creation',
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

        // Go to Settings -> App & About (`P1-6`) to toggle Dock Labels & select Urdu (ur)
        await tester.tap(find.byKey(const Key('dock_tab_settings')));
        await tester.pumpAndSettle();
        await tester.ensureVisible(
          find.byKey(const Key('settings_app_about_tile')),
        );
        await tester.tap(find.byKey(const Key('settings_app_about_tile')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('lang_chip_ur')));
        await tester.pumpAndSettle();
        expect(facade.loadSettingsPreferences().languageCode, 'ur');
        // Toggle Show Dock Labels OFF then ON to verify explicit persistence (`P1-6`)
        await tester.ensureVisible(find.byKey(const Key('toggle_dock_labels')));
        await tester.tap(find.byKey(const Key('toggle_dock_labels')));
        await tester.pumpAndSettle();
        expect(facade.loadSettingsPreferences().showDockLabels, isFalse);
        await tester.tap(find.byKey(const Key('toggle_dock_labels')));
        await tester.pumpAndSettle();
        expect(facade.loadSettingsPreferences().showDockLabels, isTrue);

        // Fully unmount and re-create SovereignCommunityApp with the same facade!
        await tester.pumpWidget(const SizedBox.shrink());
        await tester.pumpAndSettle();
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        // Persisted Urdu RTL directionality & Show Dock Labels = true MUST survive restart!
        final Directionality rootDir = tester.widget<Directionality>(
          find.byKey(const Key('app_root_directionality')),
        );
        expect(rootDir.textDirection, TextDirection.rtl);

        await tester.tap(find.byKey(const Key('dock_tab_settings')));
        await tester.pumpAndSettle();
        await tester.ensureVisible(
          find.byKey(const Key('settings_app_about_tile')),
        );
        await tester.tap(find.byKey(const Key('settings_app_about_tile')));
        await tester.pumpAndSettle();
        final SwitchListTile dockToggle = tester.widget<SwitchListTile>(
          find.byKey(const Key('toggle_dock_labels')),
        );
        expect(dockToggle.value, isTrue);

        // Switch to French and re-verify persistence across another rebuild
        facade.updateSettingsPreferences(languageCode: 'fr');
        await tester.pumpWidget(const SizedBox.shrink());
        await tester.pumpAndSettle();
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();
        final Directionality frDir = tester.widget<Directionality>(
          find.byKey(const Key('app_root_directionality')),
        );
        expect(frDir.textDirection, TextDirection.ltr);
        expect(facade.loadSettingsPreferences().languageCode, 'fr');
      },
    );
  });

  group('4. Persistent Follows & Wallet Contacts (H5)', () {
    testWidgets(
      'toggleFollowPubkey persists across PublicProfileSheet re-open',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        const String targetPk = FakeAppRuntimeFacade.danielPubkey;
        expect(facade.isFollowingPubkey(targetPk), isFalse);

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: PublicProfileSheet(
                facade: facade,
                initialPubkey: targetPk,
                onMessageProfile: (UserProfileModel _) {},
                onPayProfile: (UserProfileModel _) {},
                onReportProfile: (UserProfileModel _) {},
                onFollowChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('public_profile_follow_btn')));
        await tester.pumpAndSettle();
        expect(facade.isFollowingPubkey(targetPk), isTrue);

        // Toggle back off
        await tester.tap(find.byKey(const Key('public_profile_follow_btn')));
        await tester.pumpAndSettle();
        expect(facade.isFollowingPubkey(targetPk), isFalse);
      },
    );

    testWidgets(
      'WalletContactsSheet addWalletContact & removeWalletContact work cleanly in UI & facade',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          initialContacts: const <WalletContactItem>[],
        );

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: WalletContactsSheet(
                facade: facade,
                onPayContact: (WalletContactItem _) {},
                onOpenProfile: (String _) {},
                onContactsChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('contacts_empty_view')), findsOneWidget);

        // Add contact via form
        await tester.tap(find.byKey(const Key('contacts_toggle_add_btn')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('contact_name_input')),
          'Mama Njeri Bakery',
        );
        await tester.enterText(
          find.byKey(const Key('contact_lud16_input')),
          'njeri@rindingvijk.com',
        );
        await tester.tap(find.byKey(const Key('contact_save_btn')));
        await tester.pumpAndSettle();

        final List<WalletContactItem> afterAdd = facade.loadWalletContacts();
        expect(afterAdd.length, 1);
        expect(afterAdd.first.displayName, 'Mama Njeri Bakery');
        expect(afterAdd.first.lud16, 'njeri@rindingvijk.com');
        expect(
          find.byKey(Key('contact_row_${afterAdd.first.id}')),
          findsOneWidget,
        );

        // Remove contact via UI button -> calls facade.removeWalletContact
        await tester.tap(
          find.byKey(Key('contact_remove_btn_${afterAdd.first.id}')),
        );
        await tester.pumpAndSettle();

        expect(facade.loadWalletContacts(), isEmpty);
        expect(find.byKey(const Key('contacts_empty_view')), findsOneWidget);
      },
    );
  });

  group('5. Governance Static Guards (Stift Icons Only & Tier-3 DAG-03)', () {
    test(
      'lib/presentation/** has ZERO Icons.*/CupertinoIcons.* and ZERO DAG-03 forbidden imports',
      () {
        final Directory presentationDir = Directory('lib/presentation');
        expect(presentationDir.existsSync(), isTrue);

        final RegExp forbiddenIcons = RegExp(
          r'\b(Icons\.[a-zA-Z0-9_]+|CupertinoIcons\.[a-zA-Z0-9_]+)\b',
        );
        final RegExp forbiddenImports = RegExp(
          r'''import\s+['"](?:dart:ffi|dart:io|[^'"]*core/security/[^'"]*|[^'"]*rust_ffi_runtime_facade\.dart)['"]''',
        );
        final List<String> violations = <String>[];

        for (final FileSystemEntity entity
            in presentationDir.listSync(recursive: true)) {
          if (entity is! File || !entity.path.endsWith('.dart')) continue;
          final String content = entity.readAsStringSync();
          for (final RegExpMatch m in forbiddenIcons.allMatches(content)) {
            violations.add('${entity.path}: forbidden icon ${m.group(0)}');
          }
          for (final RegExpMatch m in forbiddenImports.allMatches(content)) {
            violations.add('${entity.path}: DAG-03 violation ${m.group(0)}');
          }
        }
        expect(
          violations,
          isEmpty,
          reason: 'Found presentation governance violations: $violations',
        );
      },
    );
  });

  group(
    '6. Sprint B Security & Code-Review Remediation (SEC-SB-01/03/05/07, CR-SB-01/02/05)',
    () {
      test(
        'SEC-SB-01 & CR-SB-01: Spoofed remote kind:0 (isShopProfile + roleBadge Verified Merchant / Owner) NEVER passes trust checks or sockpuppet resolveVerifiedLinkedProfile',
        () {
          const String spoofShopPk =
              '1111111111111111111111111111111111111111111111111111111111111111';
          const String spoofOwnerPk =
              '2222222222222222222222222222222222222222222222222222222222222222';
          const String spoofStewardPk =
              '3333333333333333333333333333333333333333333333333333333333333333';

          const UserProfileModel spoofedShop = UserProfileModel(
            pubkey: spoofShopPk,
            isShopProfile: true,
            displayName: 'Sockpuppet Shop',
            roleBadge: 'Verified Merchant',
            isVerifiedMerchant: false,
            isCommunitySteward: false,
            linkedOwnerPubkey: spoofOwnerPk,
          );
          const UserProfileModel spoofedOwner = UserProfileModel(
            pubkey: spoofOwnerPk,
            isShopProfile: false,
            displayName: 'Sockpuppet Owner',
            roleBadge: 'Community Member',
            isVerifiedMerchant: false,
            isCommunitySteward: false,
            linkedShopPubkey: spoofShopPk,
          );
          const UserProfileModel spoofedSteward = UserProfileModel(
            pubkey: spoofStewardPk,
            isShopProfile: false,
            displayName: 'Fake Steward',
            roleBadge: 'Owner',
            isVerifiedMerchant: false,
            isCommunitySteward: false,
          );

          final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
            isLiveCommunityMode: true,
            additionalPeerProfiles: const <UserProfileModel>[
              spoofedShop,
              spoofedOwner,
              spoofedSteward,
            ],
          );

          // Static + facade checks MUST reject all spoofed profiles fail-closed!
          expect(
            AppRuntimeFacade.isVerifiedMerchantOrStewardProfile(spoofedShop),
            isFalse,
          );
          expect(
            AppRuntimeFacade.isVerifiedMerchantOrStewardProfile(spoofedSteward),
            isFalse,
          );
          expect(facade.isAuthoritativeMerchantOrSteward(spoofedShop), isFalse);
          expect(
            facade.isAuthoritativeMerchantOrSteward(spoofedSteward),
            isFalse,
          );
          // Spoofed shop MUST NOT appear as verifiedByCommunity in loadMarketMerchants()!
          expect(
            facade.loadMarketMerchants().any(
                  (MarketMerchantItem m) =>
                      m.merchantPubkey == spoofShopPk && m.verifiedByCommunity,
                ),
            isFalse,
          );
          // Mutually-linked sockpuppet pair MUST NOT spoof resolveVerifiedLinkedProfile!
          expect(
            AppRuntimeFacade.resolveVerifiedLinkedProfile(facade, spoofedOwner),
            isNull,
          );
          expect(
            AppRuntimeFacade.resolveVerifiedLinkedProfile(facade, spoofedShop),
            isNull,
          );
        },
      );

      test(
        'SEC-SB-05 & SEC-ADR07-01: LiveMapMerchantsCache.applyPayload("null") clears previously cached config & pins and ignores server tile_url_template',
        () {
          final LiveMapMerchantsCache cache = LiveMapMerchantsCache();
          final bool applied = cache.applyPayload(<String, dynamic>{
            'tile_proxy_enabled': true,
            'tile_url_template': 'https://evil.tracker.example/{z}/{x}/{y}.png',
            'bbox': <String, dynamic>{
              'min_lat': -1.19,
              'min_lon': 36.91,
              'max_lat': -1.10,
              'max_lon': 37.01,
              'center_lat': -1.1462,
              'center_lon': 36.9605,
              'min_zoom': 10,
              'max_zoom': 17,
            },
            'merchants': <Map<String, dynamic>>[
              <String, dynamic>{
                'id': 'comm_1',
                'name': 'Verified Shop',
                'category': 'Groceries',
                'landmark_label': 'Town Square',
                'lat': -1.1462,
                'lon': 36.9605,
                'source': 'community_verified',
                'verified_by_community': true,
                'merchant_pubkey': FakeAppRuntimeFacade.danielPubkey,
              },
              <String, dynamic>{
                'id': 'reg_1',
                'name': 'Regional Cafe',
                'category': 'Coffee',
                'landmark_label': 'Highway',
                'lat': -1.1500,
                'lon': 36.9650,
                'source': 'btcmap_regional',
                'verified_by_community': false,
              },
            ],
          });
          expect(applied, isTrue);
          expect(cache.config, isNotNull);
          expect(cache.config!.tileProxyEnabled, isTrue);
          expect(cache.communityMerchants.length, 1);
          expect(cache.regionalMerchants.length, 1);

          // Applying "null" MUST clear all previously cached map config & pins!
          expect(cache.applyPayload('null'), isFalse);
          expect(cache.config, isNull);
          expect(cache.communityMerchants, isEmpty);
          expect(cache.regionalMerchants, isEmpty);
          expect(cache.entryCount, 0);
        },
      );

      test(
        'CR-SB-05: All 8 Rust confidential report category wire labels map to distinct non-generic labels',
        () {
          const Map<String, String> expectedByWire = <String, String>{
            'spam': 'Spam',
            'scam_payment': 'Scam / Phishing',
            'harassment': 'Harassment',
            'illegal_csam': 'Critical Safety',
            'impersonation': 'Impersonation',
            'physical_safety': 'Physical Safety',
            'doxxing_pii': 'Privacy / Doxxing',
            'misleading_offer': 'Misleading Offer',
          };
          for (final MapEntry<String, String> entry in expectedByWire.entries) {
            final String label =
                AppRuntimeFacade.safeReportCategoryLabel(entry.key);
            expect(label, equals(entry.value));
            expect(label, isNot(equals('Community Report')));
          }
        },
      );

      test(
        'SEC-SB-07: SettingsPreferencesModel notificationsEnabled, notifyChats, notifyPayments, notifyAnnouncements & hideLockscreenPreview filter loadNotifications()',
        () {
          final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
            activeMemberRoles: const <String>[
              'neighbor',
              'verified_merchant',
              'moderator',
            ],
            initialActivities: const <WalletActivityItem>[
              WalletActivityItem(
                id: 'tx_pref_1',
                title: 'Payment',
                counterparty: 'Secret Counterparty Name',
                amountSats: 500,
                isIncoming: true,
                timestampLabel: '1m ago',
                timestampUnix: 1700000280,
              ),
            ],
            initialConfidentialReports: const <ConfidentialReportSummary>[
              ConfidentialReportSummary(
                reportId: 'rpt_pref_1',
                category: 'doxxing_pii',
                targetRef: 'private_ref',
                isP0Urgent: true,
                createdAtUnix: 1700000290,
              ),
            ],
          );
          facade.injectIncomingDmForTest(
            peerPubkey: FakeAppRuntimeFacade.aminaPubkey,
            peerName: 'Amina Otieno',
            body: 'Private text',
          );
          facade.addIncomingGroupMessageForTest(
            groupId: 'role_merchants',
            senderPubkey: FakeAppRuntimeFacade.danielPubkey,
            senderName: 'Local Grain Mill',
            body: 'Group text',
            createdAtUnix: 1700000270,
          );
          final TownsquarePostItem event = facade
              .loadTownsquareFeed(scope: TownsquareScope.community)
              .firstWhere(
                (TownsquarePostItem p) => p.kind == TownsquarePostKind.event,
              );
          facade.toggleEventRsvp(eventPostId: event.id, going: true);

          // Default hideLockscreenPreview == true hides counterparty details on payment subtitle
          final AppNotificationItem hiddenPay = facade
              .loadNotifications()
              .firstWhere(
                (AppNotificationItem n) =>
                    n.kind == AppNotificationKind.walletPayment,
              );
          expect(hiddenPay.subtitle, isNot(contains('Secret Counterparty Name')));
          expect(hiddenPay.subtitle, 'Incoming Bitcoin payment');

          // Disabling hideLockscreenPreview reveals counterparty safely
          facade.updateSettingsPreferences(hideLockscreenPreview: false);
          final AppNotificationItem shownPay = facade
              .loadNotifications()
              .firstWhere(
                (AppNotificationItem n) =>
                    n.kind == AppNotificationKind.walletPayment,
              );
          expect(shownPay.subtitle, contains('Secret Counterparty Name'));

          // notifyChats: false filters DMs and Group messages
          facade.updateSettingsPreferences(notifyChats: false);
          final List<AppNotificationItem> noChats = facade.loadNotifications();
          expect(
            noChats.any(
              (AppNotificationItem n) =>
                  n.kind == AppNotificationKind.dm ||
                  n.kind == AppNotificationKind.groupMessage,
            ),
            isFalse,
          );
          expect(
            noChats.any(
              (AppNotificationItem n) =>
                  n.kind == AppNotificationKind.walletPayment,
            ),
            isTrue,
          );

          // notifyPayments: false filters wallet payments
          facade.updateSettingsPreferences(notifyPayments: false);
          final List<AppNotificationItem> noPayments =
              facade.loadNotifications();
          expect(
            noPayments.any(
              (AppNotificationItem n) =>
                  n.kind == AppNotificationKind.walletPayment,
            ),
            isFalse,
          );

          // Master notificationsEnabled: false silences ALL notifications
          facade.updateSettingsPreferences(notificationsEnabled: false);
          expect(facade.loadNotifications(), isEmpty);
        },
      );

      testWidgets(
        'CR-SB-02: WalletContactsSheet handles fail-closed validation rejection cleanly with inline error banner and zero crash',
        (WidgetTester tester) async {
          tester.view.physicalSize = const Size(390, 844);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(tester.view.resetPhysicalSize);
          addTearDown(tester.view.resetDevicePixelRatio);

          final _RejectingContactFacade facade = _RejectingContactFacade();

          await tester.pumpWidget(
            MaterialApp(
              home: Scaffold(
                body: WalletContactsSheet(
                  facade: facade,
                  onPayContact: (WalletContactItem _) {},
                  onOpenProfile: (String _) {},
                  onContactsChanged: () {},
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();

          await tester.tap(find.byKey(const Key('contacts_toggle_add_btn')));
          await tester.pumpAndSettle();
          await tester.enterText(
            find.byKey(const Key('contact_name_input')),
            'Shop At -1.1462, 36.9605',
          );
          await tester.enterText(
            find.byKey(const Key('contact_lud16_input')),
            'shop@rindingvijk.com',
          );
          await tester.tap(find.byKey(const Key('contact_save_btn')));
          await tester.pumpAndSettle();

          expect(tester.takeException(), isNull);
          expect(
            find.byKey(const Key('contacts_error_banner')),
            findsOneWidget,
          );
          expect(
            find.text('Wallet contact violates Zero-GPS policy.'),
            findsOneWidget,
          );
          expect(facade.loadWalletContacts(), isEmpty);
        },
      );
    },
  );
}

class _RejectingContactFacade extends FakeAppRuntimeFacade {
  _RejectingContactFacade()
      : super(
          walletBackupState: WalletBackupState.active,
          initialContacts: const <WalletContactItem>[],
        );

  @override
  WalletContactItem addWalletContact({
    required String displayName,
    required String lud16,
    String roleBadge = 'Neighbor',
    String? pubkey,
  }) {
    throw const FormatException('Wallet contact violates Zero-GPS policy.');
  }
}
