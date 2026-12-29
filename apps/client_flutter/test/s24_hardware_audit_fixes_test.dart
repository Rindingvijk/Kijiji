// Verification suite for Samsung Galaxy S24+ (Android 15 Edge-to-Edge) Live Hardware Audit Fixes #1-#5:
// 1. Flutter International sync wiring (unjoined launch sync, scope switch sync, Refresh CTA).
// 2. Android 15 edge-to-edge top status bar icons & bottom 3-button nav bar safe-area insets.
// 3. Townsquare empty-state copy & CTA when `All` filter is active vs sub-filters/search/saved/following.
// 4. Home Rate Bento card compact solo height vs 2-column merchant height parity.
// 5. Version sync (`pubspec.yaml` `0.5.0-beta+12`) & ref-counted `FLAG_SECURE` on `Invite a Neighbor` QR drawer.

import 'dart:io' show File;

import 'package:flutter/services.dart' show SystemUiOverlayStyle;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/runtime_bootstrap.dart';
import 'package:project_communty_app/application/screen_security_controller.dart';
import 'package:project_communty_app/l10n/app_strings.dart';
import 'package:project_communty_app/main.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/communities_relays_sheet.dart';
import 'package:project_communty_app/presentation/screens/notifications_screen.dart';
import 'package:project_communty_app/presentation/screens/workshop_drawers.dart';
import 'package:project_communty_app/presentation/tabs/townsquare_tab.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/master_chrome.dart';
import 'package:project_communty_app/presentation/widgets/rounded_sheet.dart';

class _RecordingScreenSecurityTransport implements ScreenSecurityTransport {
  final List<bool> calls = <bool>[];

  @override
  Future<void> setFlagSecure(bool enabled) async {
    calls.add(enabled);
  }
}

void main() {
  group('Fix #1 — Flutter International Sync Wiring', () {
    testWidgets(
      'Unjoined live runtime auto-syncs on launch via public relays, auto-syncs when switching to empty International, and wires Refresh CTA',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final List<bool> publicFlags = <bool>[];
        late final FakeAppRuntimeFacade facade;
        facade = FakeAppRuntimeFacade(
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
          syncOverride: ({
            required bool includePublicInternational,
            required bool flushOutboxFirst,
          }) async {
            publicFlags.add(includePublicInternational);
            return const SyncActiveCommunityResultDto(
              status: SyncStatusDto(
                connectivity: SyncConnectivityState.online,
                activeRelayUrl: '',
                activeBlossomUrl: '',
                pendingOutboxCount: 0,
                revokedOrClosed: false,
                isLiveNetworkEnabled: true,
              ),
              pulledCommunityEvents: 0,
              pulledPublicEvents: 0,
              flushedOutboxCount: 0,
            );
          },
        );
        addTearDown(facade.dispose);

        expect(facade.loadPublicRelays(), isNotEmpty);

        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        // 1. Launch auto-sync fired even when unjoined (activeRelayUrl == '') because public relays exist!
        expect(facade.syncCallCount, equals(1));
        expect(publicFlags.last, isTrue);

        // 2. Navigate to Townsquare -> switch to empty International -> triggers auto-sync!
        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('townsquare_scope_international')));
        await tester.pumpAndSettle();

        expect(facade.syncCallCount, equals(2));
        expect(publicFlags.last, isTrue);

        // 3. Empty International All state shows honest 'Refresh' CTA wired to _handleSyncRefresh!
        expect(find.text('No international posts yet'), findsOneWidget);
        expect(find.text('Refresh'), findsOneWidget);
        await tester.tap(find.text('Refresh'));
        await tester.pumpAndSettle();

        expect(facade.syncCallCount, equals(3));
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Offline connectivity skips both launch sync and International scope-switch sync',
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
            activeRelayUrl: '',
            activeBlossomUrl: '',
            pendingOutboxCount: 0,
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

        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('townsquare_scope_international')));
        await tester.pumpAndSettle();
        expect(facade.syncCallCount, equals(0));
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'CR-S24-02 & CR-S24-04: Unjoined device throwing RELAY_MEMBERSHIP_DENIED stays Offline (never Disconnected), joined device shows Disconnected, and unjoined post-publish sync fires via public relays',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 1. Unjoined device (`activeRelayUrl == ''`) throwing RELAY_MEMBERSHIP_DENIED -> Offline, NOT Disconnected!
        final FakeAppRuntimeFacade unjoinedDeniedFacade = FakeAppRuntimeFacade(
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
          syncOverride: ({
            required bool includePublicInternational,
            required bool flushOutboxFirst,
          }) async {
            throw const RuntimeCommandException(
              errorCode: 'RELAY_MEMBERSHIP_DENIED',
              message: 'No active community joined.',
              traceId: 'trace-unjoined-denied',
            );
          },
        );
        addTearDown(unjoinedDeniedFacade.dispose);

        await tester.pumpWidget(
          SovereignCommunityApp(facade: unjoinedDeniedFacade),
        );
        await tester.pumpAndSettle();

        // Sprint K Bug #5: Top header shows subtle offline dot strictly when offline (zero text pill!)
        expect(find.byKey(const Key('kijiji_sync_status_pill')), findsNothing);
        expect(find.byKey(const Key('header_offline_dot_btn')), findsOneWidget);
        expect(
          tester
              .widget<EspressoMasterHeader>(find.byType(EspressoMasterHeader))
              .syncStatus
              ?.connectivity,
          equals(SyncConnectivityState.offline),
        );

        // 2. Joined device (`activeRelayUrl` non-empty) throwing RELAY_MEMBERSHIP_DENIED -> Disconnected!
        final FakeAppRuntimeFacade joinedDeniedFacade = FakeAppRuntimeFacade(
          isLiveCommunityMode: true,
          walletBackupState: WalletBackupState.active,
          initialSyncStatus: const SyncStatusDto(
            connectivity: SyncConnectivityState.online,
            activeRelayUrl: 'wss://relay.yourcommunity.org',
            activeBlossomUrl: 'https://media.yourcommunity.org',
            pendingOutboxCount: 0,
            revokedOrClosed: false,
            isLiveNetworkEnabled: true,
          ),
          syncOverride: ({
            required bool includePublicInternational,
            required bool flushOutboxFirst,
          }) async {
            throw const RuntimeCommandException(
              errorCode: 'RELAY_MEMBERSHIP_DENIED',
              message: 'Membership revoked.',
              traceId: 'trace-joined-denied',
            );
          },
        );
        addTearDown(joinedDeniedFacade.dispose);

        await tester.pumpWidget(
          SovereignCommunityApp(facade: joinedDeniedFacade),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('kijiji_sync_status_pill')), findsNothing);
        expect(
          tester
              .widget<EspressoMasterHeader>(find.byType(EspressoMasterHeader))
              .syncStatus
              ?.connectivity,
          equals(SyncConnectivityState.disconnected),
        );

        // 3. CR-S24-04: Unjoined device with public relays triggers post-publish sync on International note publish!
        final FakeAppRuntimeFacade unjoinedPublishFacade = FakeAppRuntimeFacade(
          isLiveCommunityMode: true,
          walletBackupState: WalletBackupState.active,
          initialSyncStatus: const SyncStatusDto(
            connectivity: SyncConnectivityState.online,
            activeRelayUrl: '',
            activeBlossomUrl: '',
            pendingOutboxCount: 0,
            revokedOrClosed: false,
            isLiveNetworkEnabled: true,
          ),
        );
        addTearDown(unjoinedPublishFacade.dispose);

        await tester.pumpWidget(
          SovereignCommunityApp(facade: unjoinedPublishFacade),
        );
        await tester.pumpAndSettle();
        final int countBeforeIntl = unjoinedPublishFacade.syncCallCount;
        expect(countBeforeIntl, equals(1));

        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('townsquare_scope_international')));
        await tester.pumpAndSettle();
        final int countBeforePublish = unjoinedPublishFacade.syncCallCount;

        await tester.tap(find.byKey(const Key('primary_add_fab')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('compose_post_content_input')),
          'Public Nostr note from unjoined member!',
        );
        await tester.ensureVisible(find.byKey(const Key('compose_publish_btn')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('compose_publish_btn')));
        await tester.pumpAndSettle();

        expect(
          unjoinedPublishFacade.syncCallCount,
          greaterThan(countBeforePublish),
        );
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Fix #2 — Android 15 Edge-to-Edge System Bars & 3-Button Nav Bar Insets', () {
    test('KijijiTokens overlay styles and ThemeData.appBarTheme match dark/light contrast invariants', () {
      const SystemUiOverlayStyle darkStyle = KijijiTokens.darkHeaderOverlayStyle;
      expect(darkStyle.statusBarColor, equals(Colors.transparent));
      expect(darkStyle.statusBarIconBrightness, equals(Brightness.light));
      expect(darkStyle.statusBarBrightness, equals(Brightness.dark));
      expect(darkStyle.systemNavigationBarColor, equals(KijijiTokens.surfacePaper));
      expect(darkStyle.systemNavigationBarIconBrightness, equals(Brightness.dark));
      expect(darkStyle.systemNavigationBarContrastEnforced, isFalse);

      const SystemUiOverlayStyle lightStyle = KijijiTokens.lightSurfaceOverlayStyle;
      expect(lightStyle.statusBarColor, equals(Colors.transparent));
      expect(lightStyle.statusBarIconBrightness, equals(Brightness.dark));
      expect(lightStyle.statusBarBrightness, equals(Brightness.light));
      expect(lightStyle.systemNavigationBarColor, equals(KijijiTokens.surfacePaper));
      expect(lightStyle.systemNavigationBarIconBrightness, equals(Brightness.dark));
      expect(lightStyle.systemNavigationBarContrastEnforced, isFalse);

      final ThemeData theme = buildKijijiTheme();
      expect(
        theme.appBarTheme.systemOverlayStyle,
        equals(KijijiTokens.darkHeaderOverlayStyle),
      );
    });

    testWidgets(
      'Splash & Error screens use lightSurfaceOverlayStyle while AppShell, Onboarding, Locked & CommunityRelaysPage use darkHeaderOverlayStyle (and Shop Wallet uses lightSurfaceOverlayStyle)',
      (WidgetTester tester) async {
        // 1. Launch Splash (yellow) -> dark status bar icons
        await tester.pumpWidget(const KijijiLaunchSplashApp());
        await tester.pump();
        final AnnotatedRegion<SystemUiOverlayStyle> splashRegion = tester.widget(
          find.byType(AnnotatedRegion<SystemUiOverlayStyle>).first,
        );
        expect(splashRegion.value, equals(KijijiTokens.lightSurfaceOverlayStyle));

        // 2. Runtime Error (warm paper) -> dark status bar icons
        await tester.pumpWidget(
          const KijijiRuntimeErrorApp(
            errorCode: 'KEYSTORE_UNAVAILABLE',
            message: 'Secure storage unavailable.',
          ),
        );
        await tester.pump();
        final AnnotatedRegion<SystemUiOverlayStyle> errorRegion = tester.widget(
          find.byType(AnnotatedRegion<SystemUiOverlayStyle>).first,
        );
        expect(errorRegion.value, equals(KijijiTokens.lightSurfaceOverlayStyle));

        // 3. Onboarding (dark Espresso header) -> light status bar icons
        final FakeAppRuntimeFacade onboardFacade = FakeAppRuntimeFacade();
        addTearDown(onboardFacade.dispose);
        await tester.pumpWidget(
          buildRootAppForUri(
            Uri.parse('https://kijiji.example/'),
            isWeb: false,
            bootstrapResult: RuntimeBootstrapResult.ready(
              facade: onboardFacade,
              isNativeAndroidRuntime: true,
              hasPersonalVaultOverride: false,
            ),
          ),
        );
        await tester.pumpAndSettle();
        final AnnotatedRegion<SystemUiOverlayStyle> onboardRegion = tester.widget(
          find.byType(AnnotatedRegion<SystemUiOverlayStyle>).first,
        );
        expect(onboardRegion.value, equals(KijijiTokens.darkHeaderOverlayStyle));

        // 4. AppShell (dark Espresso header) -> light status bar icons; Shop Wallet (Sun-Gold) -> dark icons
        final FakeAppRuntimeFacade shellFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: true,
        );
        addTearDown(shellFacade.dispose);
        await tester.pumpWidget(SovereignCommunityApp(facade: shellFacade));
        await tester.pumpAndSettle();
        final AnnotatedRegion<SystemUiOverlayStyle> shellRegion = tester.widget(
          find.byType(AnnotatedRegion<SystemUiOverlayStyle>).first,
        );
        expect(shellRegion.value, equals(KijijiTokens.darkHeaderOverlayStyle));

        // Switch to Wallet -> Shop slot (Sun-Gold header)
        await tester.tap(find.byKey(const Key('dock_tab_wallet')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('wallet_slot_shop_btn')));
        await tester.pumpAndSettle();
        final AnnotatedRegion<SystemUiOverlayStyle> shopRegion = tester.widget(
          find.byType(AnnotatedRegion<SystemUiOverlayStyle>).first,
        );
        expect(shopRegion.value, equals(KijijiTokens.lightSurfaceOverlayStyle));

        // 5. CommunityRelaysPage (dark Espresso header) -> light status bar icons
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: CommunityRelaysPage(
              facade: shellFacade,
              onCommunityChanged: () {},
            ),
          ),
        );
        await tester.pumpAndSettle();
        final AnnotatedRegion<SystemUiOverlayStyle> relaysRegion = tester.widget(
          find.byType(AnnotatedRegion<SystemUiOverlayStyle>).first,
        );
        expect(relaysRegion.value, equals(KijijiTokens.darkHeaderOverlayStyle));

        // 6. CR-S24-06: NotificationsScreen (dark Espresso header) -> light status bar icons
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: NotificationsScreen(
              language: AppLanguage.en,
              communityShortName: 'Umoja',
              onExploreTownsquare: () {},
            ),
          ),
        );
        await tester.pumpAndSettle();
        final AnnotatedRegion<SystemUiOverlayStyle> notifRegion = tester.widget(
          find.byType(AnnotatedRegion<SystemUiOverlayStyle>).first,
        );
        expect(notifRegion.value, equals(KijijiTokens.darkHeaderOverlayStyle));
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      '3-button Android nav bar (48px viewPadding.bottom) insets AppShell, CommunityRelaysPage, Notifications/Privacy drawers, Workshop drawers & RoundedSheetFrame cleanly (and collapses when keyboard opens)',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        tester.view.viewPadding = const FakeViewPadding(
          left: 0,
          top: 36,
          right: 0,
          bottom: 48,
        );
        tester.view.padding = const FakeViewPadding(
          left: 0,
          top: 36,
          right: 0,
          bottom: 48,
        );
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);
        addTearDown(tester.view.resetViewPadding);
        addTearDown(tester.view.resetPadding);
        addTearDown(tester.view.resetViewInsets);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        addTearDown(facade.dispose);

        // 1. AppShell applies 48px bottom safe inset around tab body
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();
        final Padding shellBodyPad = tester.widget<Padding>(
          find.byKey(const Key('app_shell_body_nav_safe_inset')),
        );
        expect(shellBodyPad.padding, equals(const EdgeInsets.only(bottom: 48.0)));

        // 2. Open Settings -> Notifications drawer -> 48px bottom safe inset
        await tester.tap(find.byKey(const Key('dock_tab_settings')));
        await tester.pumpAndSettle();
        await tester.drag(find.byType(ListView).first, const Offset(0, -300));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_notifications_tile')));
        await tester.pumpAndSettle();
        expect(
          tester
              .getSize(find.byKey(const Key('settings_sheet_bottom_safe_inset')))
              .height,
          equals(48.0),
        );
        await tester.tap(find.byKey(const Key('settings_notifications_close_btn')));
        await tester.pumpAndSettle();

        // 3. Open Settings -> Privacy & Safety drawer -> 48px bottom safe inset
        await tester.tap(find.byKey(const Key('settings_privacy_safety_tile')));
        await tester.pumpAndSettle();
        expect(
          tester
              .getSize(find.byKey(const Key('settings_sheet_bottom_safe_inset')))
              .height,
          equals(48.0),
        );
        await tester.tap(find.byKey(const Key('settings_privacy_safety_close_btn')));
        await tester.pumpAndSettle();

        // 4. Open Community & Relays page -> 48px bottom safe inset
        await tester.drag(find.byType(ListView).first, const Offset(0, 300));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_communities_relays_tile')));
        await tester.pumpAndSettle();
        final Padding relaysPad = tester.widget<Padding>(
          find.byKey(const Key('community_relays_bottom_safe_inset')),
        );
        expect(relaysPad.padding, equals(const EdgeInsets.only(bottom: 48.0)));
        await tester.tap(find.byKey(const Key('communities_sheet_close_btn')));
        await tester.pumpAndSettle();

        // 5. Open Workshop -> Invite a Neighbor & Community Info drawers -> 48px bottom safe inset
        await tester.tap(find.byKey(const Key('dock_tab_workshop')));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const Key('workshop_tool_tile_builtin_invite_neighbor')),
        );
        await tester.pumpAndSettle();
        expect(
          tester
              .getSize(find.byKey(const Key('workshop_invite_bottom_safe_inset')))
              .height,
          equals(48.0),
        );
        await tester.tap(find.byKey(const Key('workshop_neighbor_invite_close_btn')));
        await tester.pumpAndSettle();

        await tester.tap(
          find.byKey(const Key('workshop_tool_tile_builtin_community_info')),
        );
        await tester.pumpAndSettle();
        expect(
          tester
              .getSize(find.byKey(const Key('workshop_info_bottom_safe_inset')))
              .height,
          equals(48.0),
        );
        await tester.tap(find.byKey(const Key('workshop_community_info_close_btn')));
        await tester.pumpAndSettle();

        // 6. RoundedSheetFrame reserves 48px when keyboard closed and 0px when keyboard covers nav bar
        await tester.pumpWidget(
          const MaterialApp(
            home: Scaffold(
              body: Align(
                alignment: Alignment.bottomCenter,
                child: RoundedSheetFrame(
                  title: 'Test Sheet',
                  child: Text('Body'),
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          tester
              .getSize(find.byKey(const Key('rounded_sheet_bottom_safe_inset')))
              .height,
          equals(48.0),
        );

        // Keyboard opens (300px) -> bottom safe inset collapses cleanly to 0 (no double gap)
        tester.view.viewInsets = const FakeViewPadding(
          left: 0,
          top: 0,
          right: 0,
          bottom: 300,
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('rounded_sheet_bottom_safe_inset')),
          findsNothing,
        );
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Fix #3 — Townsquare Empty State When All Filter Is Selected', () {
    Widget buildEmptyTownsquare({
      required TownsquareScope scope,
      TownsquareFilter filter = TownsquareFilter.all,
      InternationalFilter internationalFilter = InternationalFilter.all,
      String searchQuery = '',
      bool isActiveMemberTourist = false,
      VoidCallback? onRefreshFeed,
      VoidCallback? onBackToCommunity,
      VoidCallback? onShowAllInternational,
      VoidCallback? onClearSearch,
    }) {
      return MaterialApp(
        theme: buildKijijiTheme(),
        home: Scaffold(
          body: TownsquareTabBody(
            scope: scope,
            filter: filter,
            internationalFilter: internationalFilter,
            language: AppLanguage.en,
            posts: const <TownsquarePostItem>[],
            savedPostIds: const <String>{},
            rsvpEventIds: const <String>{},
            searchQuery: searchQuery,
            isActiveMemberTourist: isActiveMemberTourist,
            onZapPost: (_) {},
            onToggleSave: (_) {},
            onToggleRsvp: (_) {},
            onClaimDeal: (_) {},
            onBackToCommunity: onBackToCommunity ?? () {},
            onShowAllInternational: onShowAllInternational,
            onRefreshFeed: onRefreshFeed,
            onClearSearch: onClearSearch,
          ),
        ),
      );
    }

    testWidgets(
      'Community All & International All show Refresh CTA; sub-filters, Saved, Following & Search keep specific copy',
      (WidgetTester tester) async {
        int refreshCount = 0;
        int showAllCount = 0;
        int clearSearchCount = 0;

        // 1. Community + All (Regular Member)
        await tester.pumpWidget(
          buildEmptyTownsquare(
            scope: TownsquareScope.community,
            filter: TownsquareFilter.all,
            onRefreshFeed: () => refreshCount++,
          ),
        );
        expect(find.text('No community posts yet'), findsOneWidget);
        expect(
          find.text('Tap Refresh or + to share the first update with neighbors.'),
          findsOneWidget,
        );
        expect(find.text('Refresh'), findsOneWidget);
        expect(find.text('Nothing in this filter yet'), findsNothing);
        await tester.tap(find.text('Refresh'));
        expect(refreshCount, equals(1));

        // 1b. CR-S24-07: Community + All (Tourist guest — no '+' FAB!)
        await tester.pumpWidget(
          buildEmptyTownsquare(
            scope: TownsquareScope.community,
            filter: TownsquareFilter.all,
            isActiveMemberTourist: true,
            onRefreshFeed: () => refreshCount++,
          ),
        );
        expect(find.text('No community posts yet'), findsOneWidget);
        expect(
          find.text('Tap Refresh to check for community announcements and updates.'),
          findsOneWidget,
        );
        expect(find.textContaining('or +'), findsNothing);
        expect(find.text('Refresh'), findsOneWidget);

        // 2. International + All
        await tester.pumpWidget(
          buildEmptyTownsquare(
            scope: TownsquareScope.international,
            internationalFilter: InternationalFilter.all,
            onRefreshFeed: () => refreshCount++,
          ),
        );
        expect(find.text('No international posts yet'), findsOneWidget);
        expect(
          find.text('Tap Refresh to load public Nostr updates from your relays.'),
          findsOneWidget,
        );
        expect(find.text('Refresh'), findsOneWidget);
        expect(find.text('Nothing in this filter yet'), findsNothing);
        await tester.tap(find.text('Refresh'));
        expect(refreshCount, equals(2));

        // 3. Specific non-All sub-filter (Discounts, Trending, 24h)
        await tester.pumpWidget(
          buildEmptyTownsquare(
            scope: TownsquareScope.community,
            filter: TownsquareFilter.discounts,
            onBackToCommunity: () => showAllCount++,
          ),
        );
        expect(find.text('Nothing in this filter yet'), findsOneWidget);
        expect(find.text('Show All Posts'), findsOneWidget);
        await tester.tap(find.text('Show All Posts'));
        expect(showAllCount, equals(1));

        await tester.pumpWidget(
          buildEmptyTownsquare(
            scope: TownsquareScope.international,
            internationalFilter: InternationalFilter.trending,
            onShowAllInternational: () => showAllCount++,
          ),
        );
        expect(find.text('Nothing in this filter yet'), findsOneWidget);
        expect(find.text('Show All Posts'), findsOneWidget);
        await tester.tap(find.text('Show All Posts'));
        expect(showAllCount, equals(2));

        // 4. Saved filter
        await tester.pumpWidget(
          buildEmptyTownsquare(
            scope: TownsquareScope.community,
            filter: TownsquareFilter.saved,
          ),
        );
        expect(find.text('No saved posts yet'), findsOneWidget);
        expect(find.text('Show All Posts'), findsOneWidget);

        // 5. International Following filter
        await tester.pumpWidget(
          buildEmptyTownsquare(
            scope: TownsquareScope.international,
            internationalFilter: InternationalFilter.following,
          ),
        );
        expect(find.text('No posts from people you follow yet'), findsOneWidget);
        expect(find.text('Show All Posts'), findsOneWidget);

        // 6. Search query active on All -> takes precedence over All empty state
        await tester.pumpWidget(
          buildEmptyTownsquare(
            scope: TownsquareScope.community,
            filter: TownsquareFilter.all,
            searchQuery: 'mango',
            onClearSearch: () => clearSearchCount++,
          ),
        );
        expect(find.text('No matching posts found'), findsOneWidget);
        expect(find.text('Clear Search'), findsOneWidget);
        await tester.tap(find.text('Clear Search'));
        expect(clearSearchCount, equals(1));
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Fix #4 — Home Rate Bento Card Compact Solo Height vs Merchant 2-Col Parity', () {
    testWidgets(
      'Solo full-width Rate card renders snugly without 116px minHeight whitespace while 2-column merchant row keeps >=148px height',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 1. Non-merchant solo price-only card (<2 rate points) -> compact height (< 120px)
        final FakeAppRuntimeFacade soloFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isLiveCommunityMode: true,
          isMerchantOrStaff: false,
          satsPerFiatMajorX100: 1000,
          rateFetchedAtUnix: 1700000000,
          nowUnix: 1700000300,
          initialRateHistory: const <RateHistoryPoint>[
            RateHistoryPoint(timestampUnix: 1700000000, satsPerFiatMajorX100: 1000),
          ],
        );
        addTearDown(soloFacade.dispose);

        await tester.pumpWidget(SovereignCommunityApp(facade: soloFacade));
        await tester.pumpAndSettle();

        final Size soloSize =
            tester.getSize(find.byKey(const Key('home_rate_bento_card')));
        expect(soloSize.height, lessThan(120.0));
        expect(find.byKey(const Key('home_rate_price_only_view')), findsOneWidget);
        expect(find.byKey(const Key('price_fiat_ltr')), findsOneWidget);

        // 2. Merchant 2-column Bento row -> preserves >= 148px height matching My Shop
        final FakeAppRuntimeFacade merchantFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: true,
        );
        addTearDown(merchantFacade.dispose);

        await tester.pumpWidget(SovereignCommunityApp(facade: merchantFacade));
        await tester.pumpAndSettle();

        final Size shopSize =
            tester.getSize(find.byKey(const Key('home_my_shop_tile')));
        final Size merchantRateSize =
            tester.getSize(find.byKey(const Key('home_rate_bento_card')));
        expect(merchantRateSize.height, greaterThanOrEqualTo(148.0));
        expect(merchantRateSize.height, closeTo(shopSize.height, 1.0));
        expect(find.byKey(const Key('home_rate_sparkline')), findsOneWidget);
        expect(find.byKey(const Key('home_rate_delta_pill')), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Fix #5 — Version Sync & FLAG_SECURE on Invite a Neighbor QR Drawer', () {
    test('pubspec.yaml version matches Settings App & About 0.5.0-beta+12', () {
      final File pubspec = File('pubspec.yaml');
      expect(pubspec.existsSync(), isTrue);
      final String content = pubspec.readAsStringSync();
      expect(
        RegExp(r'^version:\s*0\.5\.0-beta\+12\s*$', multiLine: true)
            .hasMatch(content),
        isTrue,
        reason: 'pubspec.yaml must declare version: 0.5.0-beta+12',
      );
    });

    testWidgets(
      'Invite a Neighbor QR drawer acquires FLAG_SECURE immediately on open and balances release on both Close button and barrier/back dismissal',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingScreenSecurityTransport transport =
            _RecordingScreenSecurityTransport();
        final ScreenSecurityController security = ScreenSecurityController(
          transport: transport,
          defaultSecure: false,
        );
        addTearDown(security.dispose);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        addTearDown(facade.dispose);

        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: security,
            child: SovereignCommunityApp(facade: facade),
          ),
        );
        await tester.pumpAndSettle();

        // Navigate to Workshop (non-sensitive tab -> 0 locks)
        await tester.tap(find.byKey(const Key('dock_tab_workshop')));
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(0));

        // 1. Open Invite a Neighbor QR drawer -> FLAG_SECURE acquired immediately!
        await tester.tap(
          find.byKey(const Key('workshop_tool_tile_builtin_invite_neighbor')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('workshop_neighbor_invite_sheet')),
          findsOneWidget,
        );
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);

        // Dismiss via Close button -> FLAG_SECURE released cleanly!
        await tester.tap(find.byKey(const Key('workshop_neighbor_invite_close_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('workshop_neighbor_invite_sheet')),
          findsNothing,
        );
        expect(security.activeSensitiveLocks, equals(0));
        expect(transport.calls.last, isFalse);

        // 2. Re-open Invite a Neighbor QR drawer -> dismiss via Android back gesture -> ZERO lock leak!
        await tester.tap(
          find.byKey(const Key('workshop_tool_tile_builtin_invite_neighbor')),
        );
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);

        await tester.binding.handlePopRoute();
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('workshop_neighbor_invite_sheet')),
          findsNothing,
        );
        expect(security.activeSensitiveLocks, equals(0));
        expect(transport.calls.last, isFalse);

        // 3. CR-S24-08: Re-open Invite a Neighbor QR drawer -> dismiss via dimmed barrier tap -> ZERO lock leak!
        await tester.tap(
          find.byKey(const Key('workshop_tool_tile_builtin_invite_neighbor')),
        );
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);

        await tester.tapAt(const Offset(195, 24));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('workshop_neighbor_invite_sheet')),
          findsNothing,
        );
        expect(security.activeSensitiveLocks, equals(0));
        expect(transport.calls.last, isFalse);

        // 4. SEC-S24-02: Swapping ScreenSecurityController acquires on next BEFORE releasing old (0 momentary drop!)
        final List<String> orderLog = <String>[];
        final _OrderedTransport t1 = _OrderedTransport('c1', orderLog);
        final _OrderedTransport t2 = _OrderedTransport('c2', orderLog);
        final ScreenSecurityController c1 =
            ScreenSecurityController(transport: t1, defaultSecure: false);
        final ScreenSecurityController c2 =
            ScreenSecurityController(transport: t2, defaultSecure: false);
        addTearDown(c1.dispose);
        addTearDown(c2.dispose);

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: WorkshopNeighborInviteSheet(
                facade: facade,
                screenSecurity: c1,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(orderLog, equals(<String>['c1:true']));

        // Swap to c2 -> MUST acquire c2:true BEFORE releasing c1:false!
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: WorkshopNeighborInviteSheet(
                facade: facade,
                screenSecurity: c2,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(orderLog, equals(<String>['c1:true', 'c2:true', 'c1:false']));
        expect(c1.activeSensitiveLocks, equals(0));
        expect(c2.activeSensitiveLocks, equals(1));
        expect(tester.takeException(), isNull);
      },
    );
  });
}

class _OrderedTransport implements ScreenSecurityTransport {
  _OrderedTransport(this.label, this.log);

  final String label;
  final List<String> log;

  @override
  Future<void> setFlagSecure(bool enabled) async {
    log.add('$label:$enabled');
  }
}
