import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/master_chrome.dart';
import 'package:project_communty_app/presentation/widgets/stift_icon.dart';

void main() {
  const List<String> allSevenTabs = <String>[
    'home',
    'market',
    'classroom',
    'townsquare',
    'workshop',
    'wallet',
    'settings',
  ];

  testWidgets(
      'All 7 tabs render cleanly at 320x640 (>= 44x48 WCAG dock hit targets) and 390x844 with zero overflow',
      (WidgetTester tester) async {
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    for (final Size viewport in const <Size>[Size(320, 640), Size(390, 844)]) {
      tester.view.physicalSize = viewport;

      await tester.pumpWidget(
        SovereignCommunityApp(
          facade: FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Verify Cappuccino floating dock exists with ZERO hard black border
      final Container dockContainer = tester.widget<Container>(
        find.byKey(const Key('pubky_mobile_dock')),
      );
      final BoxDecoration dockDec = dockContainer.decoration! as BoxDecoration;
      expect(dockDec.color, KijijiTokens.surfaceCappuccino);
      expect(dockDec.border, isNull);

      for (final String tab in allSevenTabs) {
        final Finder tabFinder = find.byKey(Key('dock_tab_$tab'));
        expect(tabFinder, findsOneWidget, reason: 'dock tab $tab visible');
        final Size size = tester.getSize(tabFinder);
        expect(
          size.width,
          greaterThanOrEqualTo(44.0),
          reason: '$tab at ${viewport.width}px width >= 44px',
        );
        expect(
          size.height,
          greaterThanOrEqualTo(48.0),
          reason: '$tab at ${viewport.width}px height >= 48px',
        );

        await tester.tap(tabFinder);
        await tester.pumpAndSettle();
        expect(
          tester.takeException(),
          isNull,
          reason: 'Zero overflow on $tab at ${viewport.width}x${viewport.height}',
        );
      }
    }
  });

  testWidgets(
      'Uniform Espresso header (#1E1512), Bitcoin Orange weather icon (#F7931A) & notification bell appear on ALL 7 tabs and open Notifications Empty State',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(
      SovereignCommunityApp(
        facade: FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        ),
      ),
    );
    await tester.pumpAndSettle();

    for (final String tab in allSevenTabs) {
      await tester.tap(find.byKey(Key('dock_tab_$tab')));
      await tester.pumpAndSettle();

      final ColoredBox headerBox = tester.widget<ColoredBox>(
        find.byKey(const Key('espresso_master_header')),
      );
      expect(headerBox.color, KijijiTokens.surfaceEspresso);

      final KijijiStiftIcon weatherIcon = tester.widget<KijijiStiftIcon>(
        find.byKey(const Key('header_weather_icon')),
      );
      expect(weatherIcon.icon, StiftIconId.rain);
      expect(weatherIcon.color, KijijiTokens.accentBitcoin);

      expect(find.byKey(const Key('header_notifications_btn')), findsOneWidget);
    }

    // Open Notifications Empty State screen via white outlined notification bell
    await tester.tap(find.byKey(const Key('header_notifications_btn')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('notifications_screen')), findsOneWidget);
    expect(find.text('All caught up'), findsOneWidget);

    final Image sticker = tester.widget<Image>(
      find.descendant(
        of: find.byKey(const Key('notifications_empty_sticker_view')),
        matching: find.byType(Image),
      ),
    );
    expect(
      (sticker.image as AssetImage).assetName,
      'assets/stickers/notifications_empty.png',
    );

    // Tapping "Explore Townsquare" returns and opens Townsquare tab
    await tester.tap(find.byKey(const Key('notifications_explore_townsquare_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('townsquare_scope_switcher')), findsOneWidget);
  });

  testWidgets(
      'Active dock medallion renders #1E1512 dark espresso stift icon on #F7931A (never white) & Workshop uses canonical KijijiStiftIcon CustomPaint',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(
      SovereignCommunityApp(facade: FakeAppRuntimeFacade()),
    );
    await tester.pumpAndSettle();

    // Verify Home active medallion color & icon color (#1E1512 on #F7931A)
    final Finder homeMedallionFinder =
        find.byKey(const Key('dock_active_medallion_home'));
    expect(homeMedallionFinder, findsOneWidget);
    final Container homeMedallion =
        tester.widget<Container>(homeMedallionFinder);
    final BoxDecoration homeDec = homeMedallion.decoration! as BoxDecoration;
    expect(homeDec.color, KijijiTokens.accentBitcoin);
    expect(homeDec.shape, BoxShape.circle);

    final KijijiStiftIcon homeActiveIcon = tester.widget<KijijiStiftIcon>(
      find.descendant(
        of: homeMedallionFinder,
        matching: find.byType(KijijiStiftIcon),
      ),
    );
    expect(homeActiveIcon.icon, StiftIconId.house);
    expect(homeActiveIcon.color, KijijiTokens.surfaceEspresso);
    expect(homeActiveIcon.color, isNot(Colors.white));

    // Verify Workshop dock tab uses canonical KijijiStiftIcon + CustomPaint
    final Finder workshopTabFinder = find.byKey(const Key('dock_tab_workshop'));
    final Finder workshopIconFinder = find.descendant(
      of: workshopTabFinder,
      matching: find.byType(KijijiStiftIcon),
    );
    expect(workshopIconFinder, findsOneWidget);
    expect(
      tester.widget<KijijiStiftIcon>(workshopIconFinder).icon,
      kWorkshopTabStiftIcon,
    );
    expect(
      find.descendant(
        of: workshopIconFinder,
        matching: find.byType(CustomPaint),
      ),
      findsOneWidget,
    );

    // Activate Workshop and assert active medallion uses #1E1512 KijijiStiftIcon on #F7931A
    await tester.tap(workshopTabFinder);
    await tester.pumpAndSettle();
    final Finder workshopMedallionFinder =
        find.byKey(const Key('dock_active_medallion_workshop'));
    expect(workshopMedallionFinder, findsOneWidget);
    final KijijiStiftIcon activeWorkshopIcon = tester.widget<KijijiStiftIcon>(
      find.descendant(
        of: workshopMedallionFinder,
        matching: find.byType(KijijiStiftIcon),
      ),
    );
    expect(activeWorkshopIcon.icon, kWorkshopTabStiftIcon);
    expect(activeWorkshopIcon.color, KijijiTokens.surfaceEspresso);
    expect(activeWorkshopIcon.color, isNot(Colors.white));

    // Open Local AI Helper drawer from 2-column Workshop grid -> verify SEC-EXP-03 plain-text AI answer
    await tester.tap(find.byKey(const Key('workshop_tool_tile_builtin_local_ai')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('workshop_ai_starter_How do sats work?')));
    await tester.pumpAndSettle();
    final Finder aiPlain = find.byKey(const Key('workshop_ai_plain_text'));
    expect(aiPlain, findsOneWidget);
    expect(tester.widget<Text>(aiPlain).textSpan, isNull);
    await tester.tap(find.byKey(const Key('workshop_local_ai_close_btn')));
    await tester.pumpAndSettle();
  });

  testWidgets(
      'Townsquare displays multi-kind borderless cards (Discount, Note, Event, Article), vector Icons.bolt_outlined (zero emojis), DMs empty sticker & International warning',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 960);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(
      SovereignCommunityApp(facade: FakeAppRuntimeFacade()),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
    await tester.pumpAndSettle();

    // Discount & Pinned Announcement visible initially; scroll down to inspect Note, Event & Article
    expect(
      find.byKey(const Key('townsquare_card_discount_ts_discount_1')),
      findsOneWidget,
    );
    expect(find.text('15% OFF · SATS'), findsOneWidget);
    expect(find.text('View Deal'), findsOneWidget);
    await tester.scrollUntilVisible(
      find.byKey(const Key('townsquare_card_note_ts_note_1')),
      220,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.pumpAndSettle();
    expect(
      find.byKey(const Key('townsquare_card_note_ts_note_1')),
      findsOneWidget,
    );

    // Vector KijijiStiftIcon(StiftIconId.bolt) present; ZERO emoji lightning bolts
    expect(
      find.byWidgetPredicate(
        (Widget w) => w is KijijiStiftIcon && w.icon == StiftIconId.bolt,
      ),
      findsWidgets,
    );
    expect(find.textContaining('⚡'), findsNothing);

    // Scroll to verify Event & Article cards
    await tester.scrollUntilVisible(
      find.byKey(const Key('townsquare_card_article_ts_article_1')),
      300,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.pumpAndSettle();
    expect(
      find.byKey(const Key('townsquare_card_event_ts_event_1')),
      findsOneWidget,
    );
    expect(
      find.byKey(const Key('townsquare_card_article_ts_article_1')),
      findsOneWidget,
    );
    expect(find.text('ARTICLE · 4 MIN READ'), findsOneWidget);

    // Reveal X-style collapsible Townsquare header after scrolling down, then tap Chats scope
    await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('townsquare_chats_pill')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const Key('chats_section_official_groups')),
      findsOneWidget,
    );
    expect(find.byKey(const Key('chats_section_my_groups')), findsOneWidget);

    // International scope displays non-dismissible banner
    await tester.tap(find.text('International'));
    await tester.pumpAndSettle();
    final Finder intlBanner =
        find.byKey(const Key('international_public_warning_banner'));
    expect(intlBanner, findsOneWidget);
    expect(
      find.descendant(of: intlBanner, matching: find.byType(IconButton)),
      findsNothing,
    );
  });

  testWidgets(
      'Wallet tab serves non-merchant members, enforces Decision A2 lock, shows wallet_empty.png & executes interactive Receive/Send when active',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    // 1. Non-merchant member (isMerchantOrStaff == false) starts locked
    final FakeAppRuntimeFacade lockedMember = FakeAppRuntimeFacade(
      isMerchantOrStaff: false,
      walletBackupState: WalletBackupState.lockedUnbacked,
    );
    await tester.pumpWidget(SovereignCommunityApp(facade: lockedMember));
    await tester.pumpAndSettle();

    // Non-merchant does not see My Shop tile on Home, but DOES get full Wallet tab
    expect(find.byKey(const Key('home_my_shop_tile')), findsNothing);
    await tester.tap(find.byKey(const Key('dock_tab_wallet')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('wallet_tab_a2_lock')), findsOneWidget);
    expect(find.byKey(const Key('wallet_empty_activity')), findsOneWidget);

    final Image walletSticker = tester.widget<Image>(
      find.descendant(
        of: find.byKey(const Key('wallet_empty_activity')),
        matching: find.byType(Image),
      ),
    );
    expect(
      (walletSticker.image as AssetImage).assetName,
      'assets/stickers/wallet_empty.png',
    );

    // P0-4 & P0-7: While locked, Wallet header shows 'Wallet Locked' + Start Backup Check
    // and hides misleading live '0 sats' balance / Send / Receive / QR pills!
    expect(find.byKey(const Key('wallet_header_locked_banner')), findsOneWidget);
    expect(find.text('Wallet Locked'), findsOneWidget);
    expect(find.byKey(const Key('wallet_header_unlock_backup_btn')), findsOneWidget);
    expect(find.byKey(const Key('wallet_tab_balance_ltr')), findsNothing);
    expect(find.byKey(const Key('wallet_action_receive_btn')), findsNothing);
    expect(find.byKey(const Key('wallet_action_qr_btn')), findsNothing);
    expect(lockedMember.loadWalletActivities(), isEmpty);

    // Home tab Receive still fails closed with Backup Gate inside BitcoinAmountSheet (Decision A2)
    await tester.tap(find.byKey(const Key('dock_tab_home')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('hide_balance_toggle')), findsNothing);
    await tester.tap(find.byKey(const Key('home_header_receive_btn')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const Key('amount_sheet_backup_locked_card')),
      findsOneWidget,
    );
    expect(find.byIcon(Icons.qr_code_2), findsNothing);
    await tester.tap(find.byKey(const Key('amount_sheet_close_btn')));
    await tester.pumpAndSettle();

    // 2. Settings Sovereign Backup Kit unlocks wallet cleanly via AppRuntimeFacade
    await tester.tap(find.byKey(const Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const Key('settings_complete_backup_btn')),
      findsOneWidget,
    );
    await tester.tap(find.byKey(const Key('settings_complete_backup_btn')));
    await tester.pumpAndSettle();
    expect(lockedMember.walletBackupState, WalletBackupState.active);
    // P1-6: Once verified, compact backup card moves inside Settings -> Privacy & Safety
    await tester.ensureVisible(
      find.byKey(const Key('settings_privacy_safety_tile')),
    );
    await tester.tap(find.byKey(const Key('settings_privacy_safety_tile')));
    await tester.pumpAndSettle();
    expect(find.text('Sovereign Backup Verified'), findsOneWidget);
    await tester.tap(find.byKey(const Key('settings_privacy_safety_close_btn')));
    await tester.pumpAndSettle();

    // 3. Return to Wallet: lock banner gone; universal BitcoinAmountSheet Receive & Send update balance
    await tester.tap(find.byKey(const Key('dock_tab_wallet')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('wallet_tab_a2_lock')), findsNothing);

    await tester.tap(find.byKey(const Key('wallet_action_receive_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('receive_static_ln_view')), findsOneWidget);
    await tester.tap(find.byKey(const Key('receive_set_amount_btn')));
    await tester.pumpAndSettle();
    // Enter 250 KES (= 2,500 sats at 10 sats/KES) via built-in 3x4 keypad
    await tester.tap(find.byKey(const Key('keypad_digit_2')));
    await tester.tap(find.byKey(const Key('keypad_digit_5')));
    await tester.tap(find.byKey(const Key('keypad_digit_0')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const Key('amount_sheet_receive_qr_card')),
      findsOneWidget,
    );
    await tester.tap(find.byKey(const Key('amount_sheet_close_btn')));
    await tester.pumpAndSettle();
    expect(find.text('127,000 sats'), findsOneWidget);
    expect(lockedMember.loadWalletActivities().length, 1);

    await tester.tap(find.byKey(const Key('wallet_action_send_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('send_step1_recipient_picker')), findsOneWidget);
    await tester.tap(find.byKey(const Key('send_directory_item_0')));
    await tester.pumpAndSettle();
    // Enter 150 KES (= 1,500 sats) via built-in 3x4 keypad
    await tester.tap(find.byKey(const Key('keypad_digit_1')));
    await tester.tap(find.byKey(const Key('keypad_digit_5')));
    await tester.tap(find.byKey(const Key('keypad_digit_0')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('amount_sheet_paid_view')), findsOneWidget);
    await tester.tap(find.byKey(const Key('amount_sheet_done_btn')));
    await tester.pumpAndSettle();
    expect(find.text('125,500 sats'), findsOneWidget);
    expect(lockedMember.loadWalletActivities().length, 2);
  });

  testWidgets('ViewState.empty renders transparent die-cut sticker cleanly',
      (WidgetTester tester) async {
    await tester.pumpWidget(
      SovereignCommunityApp(
        facade: FakeAppRuntimeFacade(),
        initialViewState: ViewState.empty,
      ),
    );
    await tester.pumpAndSettle();

    final Finder emptyFinder = find.byKey(const Key('view_state_empty'));
    expect(emptyFinder, findsOneWidget);
    final Image sticker = tester.widget<Image>(
      find.descendant(of: emptyFinder, matching: find.byType(Image)),
    );
    expect(
      (sticker.image as AssetImage).assetName,
      'assets/stickers/townsquare_empty.png',
    );
  });

  test('weatherStiftIconForCode & buildWeatherIconWidget map all 5 canonical weather conditions cleanly', () {
    expect(weatherStiftIconForCode('sunny'), StiftIconId.sun);
    expect(weatherStiftIconForCode('partly_cloudy'), StiftIconId.cloud);
    expect(weatherStiftIconForCode('cloudy'), StiftIconId.cloud);
    expect(weatherStiftIconForCode('overcast'), StiftIconId.cloud);
    expect(weatherStiftIconForCode('cloudy'), isNot(StiftIconId.rain));
    expect(weatherStiftIconForCode('rainy'), StiftIconId.rain);
    final Widget rainWidget = buildWeatherIconWidget('rainy');
    expect(rainWidget, isA<KijijiStiftIcon>());
    expect((rainWidget as KijijiStiftIcon).icon, StiftIconId.rain);
    expect(weatherStiftIconForCode('storm'), StiftIconId.storm);
    expect(weatherStiftIconForCode('clear_night'), StiftIconId.moon);
  });

  test('FakeAppRuntimeFacade emits canonical ErrorCodes for malformed invoice & insufficient balance', () {
    final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
      balanceSats: 1000,
    );
    expect(facade.supportsDemoBackupUnlock, isTrue);

    final WalletOperationResult badRecv = facade.createReceiveInvoice(0);
    expect(badRecv.success, isFalse);
    expect(badRecv.errorCode, 'WALLET_INVOICE_MALFORMED');

    final WalletOperationResult emptyTarget = facade.executeSendPayment('   ', 500);
    expect(emptyTarget.success, isFalse);
    expect(emptyTarget.errorCode, 'WALLET_INVOICE_MALFORMED');

    final WalletOperationResult zeroSend = facade.executeSendPayment('Mama Grace', 0);
    expect(zeroSend.success, isFalse);
    expect(zeroSend.errorCode, 'WALLET_INVOICE_MALFORMED');

    final WalletOperationResult overBalance = facade.executeSendPayment('Mama Grace', 5000);
    expect(overBalance.success, isFalse);
    expect(overBalance.errorCode, 'WALLET_INSUFFICIENT_BALANCE');
  });

  testWidgets(
      'WalletTabBody renders explicit non-color status badges (Settled, Pending Verification, Failed) cleanly at 320px',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(320, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
      initialActivities: const <WalletActivityItem>[
        WalletActivityItem(
          id: 'tx_pend',
          title: 'Solar Deposit',
          counterparty: 'Spark Outbound',
          amountSats: 5000,
          timestampLabel: 'Just now',
          isIncoming: false,
          status: 'PENDING_VERIFICATION',
        ),
        WalletActivityItem(
          id: 'tx_fail',
          title: 'Stale Invoice Attempt',
          counterparty: 'Spark Outbound',
          amountSats: 1200,
          timestampLabel: '2m ago',
          isIncoming: false,
          status: 'DEFINITELY_FAILED',
        ),
        WalletActivityItem(
          id: 'tx_ok',
          title: 'Fresh Mangoes',
          counterparty: 'Mama Grace',
          amountSats: 2500,
          timestampLabel: '5m ago',
          isIncoming: false,
          status: 'SETTLED',
        ),
      ],
    );

    await tester.pumpWidget(SovereignCommunityApp(facade: facade));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('dock_tab_wallet')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('wallet_activity_status_tx_pend')), findsOneWidget);
    expect(find.text('Pending Verification'), findsOneWidget);
    expect(find.byKey(const Key('wallet_activity_status_tx_fail')), findsOneWidget);
    expect(find.text('Failed'), findsOneWidget);
    // Slice M2.3: noisy Settled pill omitted on settled rows; Pending & Failed kept!
    expect(find.byKey(const Key('wallet_activity_status_tx_ok')), findsNothing);
    expect(find.byKey(const Key('wallet_activity_tx_ok')), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}
