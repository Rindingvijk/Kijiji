import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/core/security/security_guards.dart';
import 'package:project_communty_app/features/workshop/workshop_placeholder.dart';
import 'package:project_communty_app/l10n/app_strings.dart';
import 'package:project_communty_app/presentation/app_shell.dart';

void main() {
  testWidgets(
      '320px narrow Android 7-icon Pubky dock & Show Dock Labels mode keep >= 44px hit targets',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(320, 640);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(
      SovereignCommunityApp(facade: FakeAppRuntimeFacade()),
    );
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('pubky_mobile_dock')), findsOneWidget);
    const List<String> allSevenTabs = <String>[
      'home',
      'market',
      'classroom',
      'townsquare',
      'workshop',
      'wallet',
      'settings',
    ];
    for (final String key in allSevenTabs) {
      final Size size = tester.getSize(find.byKey(Key('dock_tab_$key')));
      expect(size.width, greaterThanOrEqualTo(44.0),
          reason: 'tab $key width >= 44px');
      expect(size.height, greaterThanOrEqualTo(48.0),
          reason: 'tab $key height >= 48px');
    }

    // Enable Show Dock Labels inside Settings -> App & About (`P1-6`) and verify all 7 tabs keep >= 44x56px hit targets
    await tester.tap(find.byKey(const Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    await tester.drag(find.byType(ListView).first, const Offset(0, -320));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_app_about_tile')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('toggle_dock_labels')));
    await tester.tap(find.byKey(const Key('toggle_dock_labels')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_app_about_close_btn')));
    await tester.pumpAndSettle();
    for (final String key in allSevenTabs) {
      final Size size = tester.getSize(find.byKey(Key('dock_tab_$key')));
      expect(size.width, greaterThanOrEqualTo(44.0),
          reason: 'labeled tab $key width >= 44px');
      expect(size.height, greaterThanOrEqualTo(56.0),
          reason: 'labeled tab $key height >= 56px');
    }
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'Decision A2 Wallet Locked banner, >60m amber caution & >24h Sats-Only suppression render cleanly',
      (WidgetTester tester) async {
    // 1. > 24h stale -> Sats-Only suppression
    final FakeAppRuntimeFacade stale24h = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.lockedUnbacked,
      rateFetchedAtUnix: 1700000000,
      nowUnix: 1700086401,
    );
    await tester.pumpWidget(SovereignCommunityApp(facade: stale24h));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('wallet_locked_a2_banner')), findsOneWidget);
    expect(find.byKey(const Key('price_sats_only_24h_banner')), findsOneWidget);
    expect(find.byKey(const Key('price_fiat_ltr')), findsNothing);
    expect(stale24h.tryRequestReceiveInvoice(1000), 'WALLET_BACKUP_REQUIRED');
    expect(stale24h.tryRequestSendPayment('shop', 1000), 'WALLET_BACKUP_REQUIRED');

    // 2. > 60m to <= 24h stale -> distinct amber caution banner + computed fiat
    final FakeAppRuntimeFacade staleAmber = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
      rateFetchedAtUnix: 1700000000,
      nowUnix: 1700003601,
    );
    await tester.pumpWidget(SovereignCommunityApp(facade: staleAmber));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('price_stale_amber_banner')), findsOneWidget);
    expect(find.byKey(const Key('price_fiat_ltr')), findsOneWidget);
  });

  testWidgets(
      'Townsquare International tab shows non-dismissible Public Worldwide warning banner',
      (WidgetTester tester) async {
    await tester.pumpWidget(
      SovereignCommunityApp(facade: FakeAppRuntimeFacade()),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('primary_add_fab')), findsOneWidget);
    expect(find.byKey(const Key('international_public_warning_banner')),
        findsNothing);

    await tester.tap(find.text('International'));
    await tester.pumpAndSettle();
    final Finder banner =
        find.byKey(const Key('international_public_warning_banner'));
    expect(banner, findsOneWidget);
    // Assert banner is strictly non-dismissible (zero IconButton / close controls inside)
    expect(
      find.descendant(of: banner, matching: find.byType(IconButton)),
      findsNothing,
    );
  });

  testWidgets(
      'Urdu RTL sets outer TextDirection.rtl while isolating balance, fiat & chunked L1 address in LTR',
      (WidgetTester tester) async {
    await tester.pumpWidget(
      SovereignCommunityApp(
        facade: FakeAppRuntimeFacade(walletBackupState: WalletBackupState.active),
        initialLanguage: AppLanguage.ur,
      ),
    );
    await tester.pumpAndSettle();

    // Assert outer root Directionality is genuinely RTL (`QA-S0-04`)
    final Directionality rootDir = tester.widget<Directionality>(
      find.byKey(const Key('app_root_directionality')),
    );
    expect(rootDir.textDirection, TextDirection.rtl);

    // Home Wallet balance & fiat rate stay LTR-isolated
    for (final Key ltrKey in const <Key>[
      Key('wallet_balance_ltr'),
      Key('price_fiat_ltr'),
    ]) {
      final Directionality innerDir = tester.widget<Directionality>(
        find
            .ancestor(of: find.byKey(ltrKey), matching: find.byType(Directionality))
            .first,
      );
      expect(innerDir.textDirection, TextDirection.ltr);
    }

    // Wallet tab -> Receive opens Instant Lightning QR by default; Other ways -> On-Chain reveals chunked L1 address in LTR
    await tester.tap(find.byKey(const Key('dock_tab_wallet')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('wallet_action_receive_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('receive_static_ln_view')), findsOneWidget);
    await tester.ensureVisible(
      find.byKey(const Key('receive_other_ways_btn')),
    );
    await tester.tap(find.byKey(const Key('receive_other_ways_btn')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('receive_mode_onchain_btn')));
    await tester.pumpAndSettle();
    final Finder addrFinder = find.byKey(const Key('chunked_l1_address_ltr'));
    expect(addrFinder, findsOneWidget);
    expect(
      tester.widget<Text>(addrFinder).data,
      'bc1q w508 d6qe jxtd g4y5 r3za rvar y0c5 xw7k v8f3 t4',
    );
    final Directionality addrDir = tester.widget<Directionality>(
      find.ancestor(of: addrFinder, matching: find.byType(Directionality)).first,
    );
    expect(addrDir.textDirection, TextDirection.ltr);
  });

  testWidgets(
      'OQ-EXP-04 Web Companion Gate blocks browser seeds, pairs NIP-46 & wipes RAM on Lock',
      (WidgetTester tester) async {
    final WebCompanionSecurityGuard guard =
        WebCompanionSecurityGuard(isWebSurface: true);
    expect(guard.canCreateLocalWalletSeed(), isFalse);
    expect(guard.assertNoBrowserSeedPersistence, throwsStateError);
    expect(() => guard.pairViaNip46(encryptionScheme: 'nip04'), throwsStateError);
    guard.pairViaNip46(encryptionScheme: 'nip44_v2');
    guard.putVolatileSessionData('dm_1', 'ephemeral');
    expect(guard.ephemeralRamEntries, 1);
    guard.lockAndWipeWebSession();
    expect(guard.ephemeralRamEntries, 0);
    expect(guard.authMode, WebAuthMode.unauthenticatedGate);

    await tester.pumpWidget(
      SovereignCommunityApp(
        facade: FakeAppRuntimeFacade(isWebSurface: true),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('web_oq_exp_04_gate')), findsOneWidget);

    await tester.tap(find.byKey(const Key('web_pair_nip46_btn')));
    await tester.pumpAndSettle();
    // Lock & Wipe Browser Session lives cleanly in Settings -> Privacy & Safety (not in header!)
    expect(find.byKey(const Key('lock_and_wipe_web_session')), findsNothing);
    await tester.tap(find.byKey(const Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    await tester.drag(find.byType(ListView).first, const Offset(0, -400));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_privacy_safety_tile')));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.byKey(const Key('lock_and_wipe_web_session')),
      200,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.ensureVisible(find.byKey(const Key('lock_and_wipe_web_session')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('lock_and_wipe_web_session')), findsOneWidget);

    await tester.tap(find.byKey(const Key('lock_and_wipe_web_session')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('web_oq_exp_04_gate')), findsOneWidget);
  });

  testWidgets(
      'Desktop >= 900px renders sidebar + reserved R1.1 Workshop slot & all orthogonal ViewStates',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(1280, 800);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(
      SovereignCommunityApp(
        facade: FakeAppRuntimeFacade(),
        initialConnectivity: ConnectivityState.offline,
      ),
    );
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('desktop_sidebar')), findsOneWidget);
    // P1-10: Duplicate bottom 'Workshop · Preview' slot removed; Workshop lives cleanly in main sidebar nav!
    expect(find.byKey(const Key('desktop_workshop_reserved_slot')), findsNothing);
    expect(find.byKey(const Key('desktop_tab_workshop')), findsOneWidget);
    expect(find.byKey(const Key('connectivity_banner')), findsOneWidget);

    for (final ({ViewState state, Key key}) entry
        in const <({ViewState state, Key key})>[
      (state: ViewState.loading, key: Key('view_state_loading')),
      (state: ViewState.empty, key: Key('view_state_empty')),
      (state: ViewState.error, key: Key('view_state_error')),
      (state: ViewState.permissionDenied, key: Key('view_state_permission_denied')),
      (state: ViewState.rateLimited, key: Key('view_state_rate_limited')),
      (state: ViewState.pendingVerification, key: Key('view_state_pending_verification')),
    ]) {
      await tester.pumpWidget(
        SovereignCommunityApp(
          facade: FakeAppRuntimeFacade(),
          initialViewState: entry.state,
        ),
      );
      await tester.pump();
      expect(find.byKey(entry.key), findsOneWidget);
    }
  });

  testWidgets(
      'SEC-EXP-03 Workshop AI answer renders strictly as non-clickable plain Text (textSpan == null)',
      (WidgetTester tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: Scaffold(
          body: WorkshopReservedPlaceholder(
            samplePlainTextAiAnswer:
                'Never click lightning:lnbc1fake or https://phish.example',
          ),
        ),
      ),
    );
    final Finder aiTextFinder = find.byKey(const Key('workshop_ai_plain_text'));
    expect(aiTextFinder, findsOneWidget);
    expect(tester.widget<Text>(aiTextFinder).textSpan, isNull);
    expect(find.byType(GestureDetector), findsNothing);
    expect(find.byType(InkWell), findsNothing);
  });
}
