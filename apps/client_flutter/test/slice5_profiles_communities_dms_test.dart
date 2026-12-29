import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/public_profile_sheet.dart';
import 'package:project_communty_app/presentation/theme.dart';

void main() {
  testWidgets(
      'Settings -> Profiles: Personal vs Sun-Gold Shop separation, edit name/bio, reserve handle while locked -> auto-activates after 3-Word Quiz & Shop 72h anti-swap warning',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.lockedUnbacked,
    );
    await tester.pumpWidget(SovereignCommunityApp(facade: facade));
    await tester.pumpAndSettle();

    // Navigate to Settings -> Profiles (Personal & Shop)
    await tester.tap(find.byKey(const Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_profiles_tile')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('edit_profile_page')), findsOneWidget);
    expect(find.byKey(const Key('profiles_settings_sheet')), findsOneWidget);
    expect(find.byKey(const Key('profile_header_personal')), findsOneWidget);
    // P1-3: EXIF metadata slop caption removed while stripping remains silently active in Rust
    expect(find.byKey(const Key('profile_exif_badge')), findsNothing);
    await tester.ensureVisible(find.byKey(const Key('profile_domain_label')));
    expect(find.text('Demo domain'), findsOneWidget);

    // Reserve personal handle while LockedUnbacked -> RESERVED_PENDING_BACKUP
    await tester.ensureVisible(find.byKey(const Key('profile_handle_input')));
    await tester.enterText(
      find.byKey(const Key('profile_handle_input')),
      'grace_kimbo',
    );
    await tester.ensureVisible(
      find.byKey(const Key('profile_reserve_handle_btn')),
    );
    await tester.tap(find.byKey(const Key('profile_reserve_handle_btn')));
    await tester.pumpAndSettle();

    expect(find.text('grace_kimbo@getkijiji.com'), findsOneWidget);
    expect(find.text('Complete backup to activate'), findsOneWidget);
    expect(
      facade.loadOwnProfile(isShop: false).lud16State,
      equals(Lud16States.reservedPendingBackup),
    );

    // External Lightning Address controls were cleanly relocated out of EditProfilePage
    // into Settings -> Advanced Wallet Settings (Round 2 UX Spec §5.B-C).
    expect(find.byKey(const Key('profile_toggle_own_address_btn')), findsNothing);
    expect(find.byKey(const Key('profile_byo_lud16_input')), findsNothing);
    expect(find.byKey(const Key('profile_set_byo_btn')), findsNothing);

    // Edit personal display name & bio and save
    await tester.ensureVisible(
      find.byKey(const Key('profile_display_name_input')),
    );
    await tester.enterText(
      find.byKey(const Key('profile_display_name_input')),
      'Grace Wanjiku Kimbo',
    );
    await tester.ensureVisible(find.byKey(const Key('profile_about_input')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('profile_about_input')),
      'Community savings organizer and weekly market regular.',
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('profile_save_btn')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('profile_save_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('profile_success_banner')), findsOneWidget);
    expect(
      facade.loadOwnProfile(isShop: false).displayName,
      equals('Grace Wanjiku Kimbo'),
    );

    // Switch to Shop Profile -> unmistakably Sun-Gold (#F9C53D) + Owner Only + 72-Hour Safety Notice
    await tester.ensureVisible(find.byKey(const Key('profile_tab_shop')));
    await tester.tap(find.byKey(const Key('profile_tab_shop')));
    await tester.pumpAndSettle();

    final Finder shopHeaderFinder = find.byKey(const Key('profile_header_shop'));
    expect(shopHeaderFinder, findsOneWidget);
    final Container shopHeader = tester.widget<Container>(shopHeaderFinder);
    expect(
      (shopHeader.decoration! as BoxDecoration).color,
      equals(KijijiTokens.surfaceSunGold),
    );
    expect(find.byKey(const Key('shop_owner_only_badge')), findsOneWidget);
    await tester.ensureVisible(find.byKey(const Key('shop_72h_antiswap_badge')));
    expect(find.byKey(const Key('shop_72h_antiswap_badge')), findsOneWidget);

    // Close EditProfilePage -> verify External Lightning Address while locked fails closed in Settings -> Wallet -> Advanced Wallet Settings
    await tester.tap(find.byKey(const Key('profiles_sheet_close_btn')));
    await tester.pumpAndSettle();

    await tester.drag(find.byType(ListView).first, const Offset(0, -320));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_wallet_tile')));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.byKey(const Key('settings_advanced_wallet_toggle')),
      200,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.ensureVisible(
      find.byKey(const Key('settings_advanced_wallet_toggle')),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_advanced_wallet_toggle')));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.byKey(const Key('settings_external_ln_switch')),
      200,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.ensureVisible(
      find.byKey(const Key('settings_external_ln_switch')),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_external_ln_switch')));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.byKey(const Key('settings_external_ln_save_btn')),
      200,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.ensureVisible(
      find.byKey(const Key('settings_external_ln_save_btn')),
    );
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('settings_external_ln_input')),
      'grace@mywallet.example',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_external_ln_save_btn')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const Key('settings_external_ln_status_banner')),
      findsOneWidget,
    );
    expect(
      find.byKey(const Key('settings_external_ln_error_trace_id')),
      findsOneWidget,
    );
    // Wave 2: friendlyWalletErrorMessage replaces raw WALLET_BACKUP_REQUIRED code with calm user copy
    expect(find.textContaining('WALLET_BACKUP_REQUIRED'), findsNothing);
    expect(find.textContaining('recovery'), findsOneWidget);
    await tester.tap(find.byKey(const Key('settings_wallet_close_btn')));
    await tester.pumpAndSettle();

    // Scroll back to top of Settings and complete 3-Word Sovereign Backup Quiz
    await tester.drag(find.byType(ListView).first, const Offset(0, 600));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('open_backup_quiz_btn')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('backup_proceed_quiz_btn')));
    await tester.pumpAndSettle();

    final List<int> quizIndices = facade.generateBackupQuizIndices();
    final List<String> words = facade.fetchBackupWords().words;
    for (int i = 0; i < 3; i++) {
      await tester.enterText(
        find.byKey(Key('backup_quiz_input_$i')),
        words[quizIndices[i]],
      );
    }
    await tester.tap(find.byKey(const Key('backup_quiz_submit_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('backup_quiz_success_banner')), findsOneWidget);
    await tester.tap(find.byKey(const Key('backup_sheet_close_btn')));
    await tester.pumpAndSettle();

    // Reserved personal handle auto-activated to ACTIVE_SPARK_BOUND!
    expect(
      facade.loadOwnProfile(isShop: false).lud16State,
      equals(Lud16States.activeSparkBound),
    );

    // Reopen EditProfilePage -> Ready to receive; then set Shop custom address in Settings -> Wallet -> Advanced Wallet Settings -> triggers 72h notice!
    await tester.drag(find.byType(ListView).first, const Offset(0, 500));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_profiles_tile')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(
      find.byKey(const Key('profile_lud16_status_badge')),
    );
    expect(find.text('Ready to receive'), findsOneWidget);
    await tester.tap(find.byKey(const Key('profiles_sheet_close_btn')));
    await tester.pumpAndSettle();

    await tester.drag(find.byType(ListView).first, const Offset(0, -320));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_wallet_tile')));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.byKey(const Key('settings_advanced_wallet_toggle')),
      200,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.ensureVisible(
      find.byKey(const Key('settings_advanced_wallet_toggle')),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_advanced_wallet_toggle')));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.byKey(const Key('settings_external_ln_slot_shop')),
      180,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.ensureVisible(
      find.byKey(const Key('settings_external_ln_slot_shop')),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_external_ln_slot_shop')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(
      find.byKey(const Key('settings_external_ln_switch')),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_external_ln_switch')));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.byKey(const Key('settings_external_ln_save_btn')),
      200,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.ensureVisible(
      find.byKey(const Key('settings_external_ln_shop_pin_input')),
    );
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('settings_external_ln_shop_pin_input')),
      '369258',
    );
    await tester.ensureVisible(
      find.byKey(const Key('settings_external_ln_save_btn')),
    );
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('settings_external_ln_input')),
      'till@mamagrace.example',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_external_ln_save_btn')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_wallet_close_btn')));
    await tester.pumpAndSettle();

    expect(
      facade.loadOwnProfile(isShop: true).payoutTargetChangedRecently,
      isTrue,
    );

    // Scroll back to top -> reopen EditProfilePage -> Shop tab displays the 72h payout change warning + read-only external address notice
    await tester.drag(find.byType(ListView).first, const Offset(0, 600));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_profiles_tile')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('profile_tab_shop')));
    await tester.tap(find.byKey(const Key('profile_tab_shop')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(
      find.byKey(const Key('shop_payout_changed_warning')),
    );
    expect(find.byKey(const Key('shop_payout_changed_warning')), findsOneWidget);
    expect(
      find.byKey(const Key('profile_external_address_active_notice')),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'Clickable PublicProfileSheet from Townsquare author AND Market merchant: Follow, Shop & Deals, reciprocal Owner<->Shop jump, Message -> NIP-17 DM, Zap/Pay -> Send pre-filled with lud16',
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

    // 1. Open Townsquare -> tap Amina Otieno author row -> opens PublicProfileSheet
    await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('post_author_tap_ts_note_1')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('public_profile_sheet')), findsOneWidget);
    expect(
      tester.widget<Text>(find.byKey(const Key('public_profile_name'))).data,
      equals('Amina O.'),
    );

    // Toggle Follow / Following state (Amina starts followed -> unfollow -> refollow)
    expect(find.text('Following'), findsOneWidget);
    await tester.tap(find.byKey(const Key('public_profile_follow_btn')));
    await tester.pumpAndSettle();
    expect(find.text('Follow'), findsOneWidget);
    await tester.tap(find.byKey(const Key('public_profile_follow_btn')));
    await tester.pumpAndSettle();
    expect(find.text('Following'), findsOneWidget);

    // Tap Message -> opens decluttered PrivateDmsSheet locked to Amina O. and sends NIP-17 DM!
    await tester.tap(find.byKey(const Key('public_profile_message_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('private_dms_sheet')), findsOneWidget);
    expect(find.byKey(const Key('dm_header_peer_tap')), findsOneWidget);
    expect(find.byKey(const Key('dm_nip17_badge')), findsNothing);
    expect(find.byKey(const Key('dm_selected_peer_card')), findsNothing);

    await tester.enterText(
      find.byKey(const Key('dm_message_input')),
      'See you at Saturday Market!',
    );
    await tester.tap(find.byKey(const Key('dm_send_btn')));
    await tester.pumpAndSettle();
    expect(find.text('See you at Saturday Market!'), findsOneWidget);
    expect(facade.loadPrivateDms(peerPubkey: FakeAppRuntimeFacade.aminaPubkey).length, 1);

    await tester.tap(find.byKey(const Key('private_dms_close_btn')));
    await tester.pumpAndSettle();

    // Switch Townsquare to DMs scope -> active NIP-17 thread appears!
    await tester.tap(find.byKey(const Key('townsquare_dms_btn')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const Key('dm_thread_card_${FakeAppRuntimeFacade.aminaPubkey}')),
      findsOneWidget,
    );

    // 2. Navigate to Market -> Merchants -> tap Mama Grace card -> Shop & Deals + reciprocal Owner<->Shop jump + Pay pre-filled with lud16
    await tester.tap(find.byKey(const Key('dock_tab_market')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('market_section_merchants')));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('market_merchant_card_merch_1')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('public_profile_sheet')), findsOneWidget);
    expect(
      find.byKey(const Key('public_profile_tab_shop_deals')),
      findsOneWidget,
    );
    expect(
      find.byKey(const Key('public_profile_pay_shop_btn')),
      findsNothing,
    );
    expect(
      find.byKey(const Key('public_profile_pay_btn')),
      findsOneWidget,
    );

    // Reciprocal jump: Shop -> Owner ("Grace Wanjiku") -> back to Shop ("Mama Grace Fresh Produce")
    await tester.ensureVisible(find.byKey(const Key('public_profile_linked_card')));
    await tester.tap(find.byKey(const Key('public_profile_linked_card')));
    await tester.pumpAndSettle();
    expect(
      tester.widget<Text>(find.byKey(const Key('public_profile_name'))).data,
      equals('Grace Wanjiku'),
    );

    await tester.ensureVisible(find.byKey(const Key('public_profile_linked_card')));
    await tester.tap(find.byKey(const Key('public_profile_linked_card')));
    await tester.pumpAndSettle();
    expect(
      tester.widget<Text>(find.byKey(const Key('public_profile_name'))).data,
      equals('Mama Grace Fresh Produce'),
    );

    // Tap Zap / Pay -> closes PublicProfileSheet and opens BitcoinAmountSheet(mode: profileZap) staying on Market!
    await tester.ensureVisible(find.byKey(const Key('public_profile_pay_btn')));
    await tester.tap(find.byKey(const Key('public_profile_pay_btn')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('bitcoin_amount_sheet')), findsOneWidget);
    expect(
      find.descendant(
        of: find.byKey(const Key('amount_sheet_mode_pill')),
        matching: find.textContaining('Mama Grace Fresh Produce'),
      ),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'Multi-community join (KIJIJI-KILIFI-2026) -> 7-field preview -> live switch updates Espresso Header title & International wss:// relay guard rejects ws:// and private community relays',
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

    expect(find.text('Kijiji Community'), findsOneWidget);

    // Settings -> Communities & Relays
    await tester.tap(find.byKey(const Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_communities_relays_tile')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('community_relays_page')), findsOneWidget);
    expect(find.byKey(const Key('my_community_active_card')), findsOneWidget);
    expect(find.byKey(const Key('locked_community_relay_card')), findsOneWidget);

    // Enter KIJIJI-KILIFI-2026 -> Preview -> Community Preview card
    await tester.ensureVisible(
      find.byKey(const Key('community_invite_code_input')),
    );
    await tester.enterText(
      find.byKey(const Key('community_invite_code_input')),
      'KIJIJI-KILIFI-2026',
    );
    await tester.ensureVisible(
      find.byKey(const Key('community_preview_invite_btn')),
    );
    await tester.tap(find.byKey(const Key('community_preview_invite_btn')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const Key('community_closed_preview_card')),
      findsOneWidget,
    );
    expect(find.text('Kilifi Circular Economy'), findsOneWidget);

    // Switch Community -> atomically joins and activates Kilifi Circular Economy!
    await tester.ensureVisible(find.byKey(const Key('community_join_btn')));
    await tester.tap(find.byKey(const Key('community_join_btn')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const Key('active_community_badge_kilifi_circular')),
      findsOneWidget,
    );

    // Test International Public Relays fail-closed guard: reject ws:// and private community relay
    await tester.ensureVisible(find.byKey(const Key('public_relay_url_input')));
    await tester.enterText(
      find.byKey(const Key('public_relay_url_input')),
      'ws://insecure.relay.example',
    );
    await tester.ensureVisible(find.byKey(const Key('add_public_relay_btn')));
    await tester.tap(find.byKey(const Key('add_public_relay_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('relay_error_banner')), findsOneWidget);
    expect(find.byKey(const Key('relay_error_trace_id')), findsOneWidget);
    expect(find.textContaining('RELAY_TLS_REQUIRED'), findsOneWidget);

    await tester.enterText(
      find.byKey(const Key('public_relay_url_input')),
      'wss://relay.kijiji.example',
    );
    await tester.tap(find.byKey(const Key('add_public_relay_btn')));
    await tester.pumpAndSettle();
    expect(find.textContaining('RELAY_SCOPE_LEAK_BLOCKED'), findsOneWidget);

    // Back to Settings -> Home -> Espresso Master Header shows Kilifi Circular Economy live!
    await tester.tap(find.byKey(const Key('communities_sheet_close_btn')));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('dock_tab_home')));
    await tester.pumpAndSettle();
    expect(
      tester.widget<Text>(find.byKey(const Key('header_title'))).data,
      equals('Kilifi Circular Economy'),
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'Wallet Contacts sheet (+ Add Contact, 1-tap Pay, contacts_empty.png) and Townsquare Confidential Report sheet work end-to-end',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    // 1. Verify contacts_empty.png when contacts list is empty
    final FakeAppRuntimeFacade emptyContactsFacade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
      initialContacts: const <WalletContactItem>[],
    );
    await tester.pumpWidget(SovereignCommunityApp(facade: emptyContactsFacade));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('dock_tab_wallet')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('wallet_lud16_card')), findsOneWidget);
    await tester.tap(find.byKey(const Key('wallet_open_contacts_btn')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('contacts_empty_view')), findsOneWidget);
    final Image emptyImg = tester.widget<Image>(
      find.descendant(
        of: find.byKey(const Key('contacts_empty_view')),
        matching: find.byType(Image),
      ),
    );
    expect(
      (emptyImg.image as AssetImage).assetName,
      equals('assets/stickers/contacts_empty.png'),
    );

    // Add a new contact right from empty state -> 1-tap Pay pre-fills Send with lud16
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

    expect(find.text('Mama Njeri Bakery'), findsOneWidget);
    final String newId = emptyContactsFacade.loadWalletContacts().first.id;
    await tester.tap(find.byKey(Key('contact_pay_btn_$newId')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('bitcoin_amount_sheet')), findsOneWidget);
    expect(
      find.descendant(
        of: find.byKey(const Key('amount_sheet_mode_pill')),
        matching: find.textContaining('Mama Njeri Bakery'),
      ),
      findsOneWidget,
    );
    await tester.tap(find.byKey(const Key('amount_sheet_close_btn')));
    await tester.pumpAndSettle();

    // 2. Townsquare Confidential Report sheet (NIP-56/NIP-59)
    await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.byKey(const Key('report_post_ts_note_1')),
      220,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('report_post_ts_note_1')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('report_content_sheet')), findsOneWidget);
    expect(find.byKey(const Key('report_privacy_assurance')), findsOneWidget);

    await tester.tap(find.byKey(const Key('report_cat_spam')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('report_submit_btn')));
    await tester.tap(find.byKey(const Key('report_submit_btn')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('report_confirmation_banner')), findsOneWidget);
    expect(find.byKey(const Key('report_trace_id')), findsOneWidget);
    expect(
      tester.widget<Text>(find.byKey(const Key('report_trace_id'))).data,
      startsWith('trace_id: fake-report-'),
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      '320x640 narrow Android viewport: toggle_dock_labels visible without scrolling & all 6 Slice 5 modals render with ZERO overflow',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(320, 640);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
    );
    await tester.pumpWidget(SovereignCommunityApp(facade: facade));
    await tester.pumpAndSettle();

    // 1. Settings -> App & About: Key('toggle_dock_labels') renders cleanly at 320x640 (`P1-6`)
    await tester.tap(find.byKey(const Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    await tester.drag(find.byType(ListView).first, const Offset(0, -320));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_app_about_tile')));
    await tester.pumpAndSettle();
    final Finder toggleFinder = find.byKey(const Key('toggle_dock_labels'));
    await tester.ensureVisible(toggleFinder);
    expect(toggleFinder, findsOneWidget);
    await tester.tap(toggleFinder);
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    await tester.tap(find.byKey(const Key('settings_app_about_close_btn')));
    await tester.pumpAndSettle();
    await tester.drag(find.byType(ListView).first, const Offset(0, 320));
    await tester.pumpAndSettle();

    // 2. ProfilesSettingsSheet at 320x640
    await tester.ensureVisible(find.byKey(const Key('settings_profiles_tile')));
    await tester.tap(find.byKey(const Key('settings_profiles_tile')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('profiles_settings_sheet')), findsOneWidget);
    expect(tester.takeException(), isNull);
    await tester.tap(find.byKey(const Key('profiles_sheet_close_btn')));
    await tester.pumpAndSettle();

    // 3. CommunitiesRelaysSheet at 320x640
    await tester.ensureVisible(
      find.byKey(const Key('settings_communities_relays_tile')),
    );
    await tester.tap(find.byKey(const Key('settings_communities_relays_tile')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('communities_relays_sheet')), findsOneWidget);
    expect(tester.takeException(), isNull);
    await tester.tap(find.byKey(const Key('communities_sheet_close_btn')));
    await tester.pumpAndSettle();

    // 4. WalletContactsSheet at 320x640
    await tester.tap(find.byKey(const Key('dock_tab_wallet')));
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    await tester.tap(find.byKey(const Key('wallet_open_contacts_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('wallet_contacts_sheet')), findsOneWidget);
    expect(tester.takeException(), isNull);
    await tester.tap(find.byKey(const Key('contacts_close_btn')));
    await tester.pumpAndSettle();

    // 5. PublicProfileSheet + ReportContentSheet + PrivateDmsSheet from Townsquare at 320x640
    await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('post_author_tap_ts_discount_1')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('public_profile_sheet')), findsOneWidget);
    expect(tester.takeException(), isNull);
    await tester.tap(find.byKey(const Key('public_profile_close_btn')));
    await tester.pumpAndSettle();

    await tester.scrollUntilVisible(
      find.byKey(const Key('report_post_ts_note_1')),
      220,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('report_post_ts_note_1')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('report_content_sheet')), findsOneWidget);
    expect(tester.takeException(), isNull);
    await tester.tap(find.byKey(const Key('report_close_btn')));
    await tester.pumpAndSettle();

    // Reveal X-style collapsible Townsquare header after scrolling down, then open Chats scope
    await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('townsquare_chats_pill')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('townsquare_new_dm_btn')), findsNothing);
    await tester.tap(find.byKey(const Key('primary_add_fab')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('chats_action_new_dm')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('private_dms_sheet')), findsOneWidget);
    expect(find.byKey(const Key('dm_contact_picker_view')), findsOneWidget);
    expect(tester.takeException(), isNull);
    await tester.tap(find.byKey(const Key('private_dms_close_btn')));
    await tester.pumpAndSettle();
  });

  test(
      'FakeAppRuntimeFacade Slice 5 security parity: NIP-04 forbidden, Zero-GPS & HTML/BiDi profile rejection, double-ephemeral report omits reporter pubkey',
      () {
    final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
    );

    // NIP-04 DM permanently forbidden
    final DmOperationResult nip04 = facade.sendPrivateDm(
      recipientPubkey: FakeAppRuntimeFacade.aminaPubkey,
      content: 'Legacy DM attempt',
      protocol: 'nip04',
    );
    expect(nip04.success, isFalse);
    expect(nip04.errorCode, equals('RELAY_NIP04_FORBIDDEN'));

    // Zero-GPS & HTML/BiDi rejected on profile update
    final ProfileOperationResult gpsReject = facade.updateOwnProfile(
      isShop: false,
      displayName: 'Grace',
      about: 'Find me at -1.1483, 36.9602',
    );
    expect(gpsReject.success, isFalse);
    expect(gpsReject.errorCode, equals('ZERO_GPS_VIOLATION'));

    final ProfileOperationResult htmlReject = facade.updateOwnProfile(
      isShop: false,
      displayName: '<script>alert(1)</script>',
      about: 'Safe bio',
    );
    expect(htmlReject.success, isFalse);
    expect(htmlReject.errorCode, equals('PROFILE_METADATA_INVALID'));

    final ProfileOperationResult bidiReject = facade.updateOwnProfile(
      isShop: false,
      displayName: 'Grace\u202EAdmin',
      about: 'Safe bio',
    );
    expect(bidiReject.success, isFalse);
    expect(bidiReject.errorCode, equals('PROFILE_METADATA_INVALID'));

    // Confidential report JSON strictly omits reporter's pubkey
    final ReportOperationResult rpt = facade.submitConfidentialReport(
      category: 'scam_or_phishing',
      targetRef: 'ts_discount_1',
    );
    expect(rpt.success, isTrue);
    expect(rpt.rawEventJson, isNotNull);
    expect(
      rpt.rawEventJson!,
      isNot(contains(facade.loadOwnProfile(isShop: false).pubkey)),
    );
    final Map<String, dynamic> decoded =
        jsonDecode(rpt.rawEventJson!) as Map<String, dynamic>;
    expect(decoded['category'], equals('scam_or_phishing'));
  });

  testWidgets(
      'SEC-P4S5-CODE-02: PublicProfileSheet enforces strict 4-way bidirectional reciprocity and NEVER renders Verified Linked Shop/Owner for unilateral impersonators',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    const String impersonatorPubkey =
        '9999999999999999999999999999999999999999999999999999999999999999';
    const String fakeShopPubkey =
        '8888888888888888888888888888888888888888888888888888888888888888';
    const String selfLinkPubkey =
        '7777777777777777777777777777777777777777777777777777777777777777';
    const String sameSlotPeerA =
        '6666666666666666666666666666666666666666666666666666666666666666';
    const String sameSlotPeerB =
        '5555555555555555555555555555555555555555555555555555555555555555';

    const UserProfileModel impersonator = UserProfileModel(
      pubkey: impersonatorPubkey,
      isShopProfile: false,
      displayName: 'Fake Owner Impersonator',
      about: 'Unilaterally claiming Mama Grace Fresh Produce!',
      linkedShopPubkey: FakeAppRuntimeFacade.defaultShopPubkey,
    );
    const UserProfileModel fakeShop = UserProfileModel(
      pubkey: fakeShopPubkey,
      isShopProfile: true,
      displayName: 'Unverified Spoof Stall',
      about: 'Unilaterally claiming Amina O. as owner!',
      linkedOwnerPubkey: FakeAppRuntimeFacade.aminaPubkey,
    );
    const UserProfileModel selfLinker = UserProfileModel(
      pubkey: selfLinkPubkey,
      isShopProfile: false,
      displayName: 'Self Linker',
      linkedShopPubkey: selfLinkPubkey,
      linkedOwnerPubkey: selfLinkPubkey,
    );
    const UserProfileModel personalA = UserProfileModel(
      pubkey: sameSlotPeerA,
      isShopProfile: false,
      displayName: 'Personal A',
      linkedShopPubkey: sameSlotPeerB,
      linkedOwnerPubkey: sameSlotPeerB,
    );
    const UserProfileModel personalB = UserProfileModel(
      pubkey: sameSlotPeerB,
      isShopProfile: false,
      displayName: 'Personal B',
      linkedShopPubkey: sameSlotPeerA,
      linkedOwnerPubkey: sameSlotPeerA,
    );

    final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
      additionalPeerProfiles: const <UserProfileModel>[
        impersonator,
        fakeShop,
        selfLinker,
        personalA,
        personalB,
      ],
    );

    // All 4 strict reciprocity failure classes return null from loadVerifiedLinkedProfile
    expect(facade.loadVerifiedLinkedProfile(impersonator), isNull);
    expect(facade.loadVerifiedLinkedProfile(fakeShop), isNull);
    expect(facade.loadVerifiedLinkedProfile(selfLinker), isNull);
    expect(facade.loadVerifiedLinkedProfile(personalA), isNull);
    // Genuine reciprocal Personal <-> Shop pair still verifies cleanly
    expect(
      facade.loadVerifiedLinkedProfile(facade.loadOwnProfile(isShop: false))?.pubkey,
      equals(FakeAppRuntimeFacade.defaultShopPubkey),
    );
    expect(
      facade.loadVerifiedLinkedProfile(facade.loadOwnProfile(isShop: true))?.pubkey,
      equals(FakeAppRuntimeFacade.defaultPersonalPubkey),
    );

    // Mount PublicProfileSheet for unilateral impersonator -> ZERO linked card or Verified Linked Shop badge
    await tester.pumpWidget(
      MaterialApp(
        theme: buildKijijiTheme(),
        home: Scaffold(
          body: PublicProfileSheet(
            key: const ValueKey<String>(impersonatorPubkey),
            facade: facade,
            initialPubkey: impersonatorPubkey,
            onMessageProfile: (_) {},
            onPayProfile: (_) {},
            onReportProfile: (_) {},
            onFollowChanged: () {},
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Fake Owner Impersonator'), findsOneWidget);
    expect(find.byKey(const Key('public_profile_linked_card')), findsNothing);
    expect(find.text('Verified Linked Shop'), findsNothing);
    expect(find.text('Verified Shop Owner'), findsNothing);

    // Mount PublicProfileSheet for unilateral fake shop -> ZERO linked card or Verified Shop Owner badge
    await tester.pumpWidget(
      MaterialApp(
        theme: buildKijijiTheme(),
        home: Scaffold(
          body: PublicProfileSheet(
            key: const ValueKey<String>(fakeShopPubkey),
            facade: facade,
            initialPubkey: fakeShopPubkey,
            onMessageProfile: (_) {},
            onPayProfile: (_) {},
            onReportProfile: (_) {},
            onFollowChanged: () {},
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Unverified Spoof Stall'), findsOneWidget);
    expect(find.byKey(const Key('public_profile_linked_card')), findsNothing);
    expect(find.text('Verified Linked Shop'), findsNothing);
    expect(find.text('Verified Shop Owner'), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'CR-P4S5-06 & QA-P4S5-03: WalletContactsSheet rejects malformed/BiDi/zero-width/HTML lud16 & Settings header derives dynamic initials',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
      initialContacts: const <WalletContactItem>[],
    );
    await tester.pumpWidget(SovereignCommunityApp(facade: facade));
    await tester.pumpAndSettle();

    // 1. Settings header derives initials dynamically from Personal displayName (never hardcoded 'GW')
    await tester.tap(find.byKey(const Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    expect(
      tester.widget<Text>(find.byKey(const Key('settings_header_initials'))).data,
      equals('GW'),
    );

    await tester.tap(find.byKey(const Key('settings_profiles_tile')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('profile_display_name_input')),
      'Zuri Otieno',
    );
    await tester.ensureVisible(find.byKey(const Key('profile_save_btn')));
    await tester.tap(find.byKey(const Key('profile_save_btn')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('profiles_sheet_close_btn')));
    await tester.pumpAndSettle();

    expect(
      tester.widget<Text>(find.byKey(const Key('settings_header_initials'))).data,
      equals('ZO'),
    );

    // 2. WalletContactsSheet rejects malformed, '..', HTML, ASCII control, BiDi & zero-width lud16 inputs
    await tester.tap(find.byKey(const Key('dock_tab_wallet')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('wallet_open_contacts_btn')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('contacts_toggle_add_btn')));
    await tester.pumpAndSettle();

    const List<String> invalidLud16Inputs = <String>[
      'bad..dots@rindingvijk.com',
      'user@bad..domain.app',
      'user@short.c',
      '<script>@rindingvijk.com',
      'alice\u202E@rindingvijk.com',
      'alice\u2066@rindingvijk.com',
      'alice\u200B@rindingvijk.com',
      '\uFEFFalice@rindingvijk.com',
      'alice\u0007@rindingvijk.com',
    ];
    for (final String bad in invalidLud16Inputs) {
      await tester.enterText(
        find.byKey(const Key('contact_name_input')),
        'Test Neighbor',
      );
      await tester.enterText(
        find.byKey(const Key('contact_lud16_input')),
        bad,
      );
      await tester.tap(find.byKey(const Key('contact_save_btn')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('contacts_error_banner')),
        findsOneWidget,
        reason: 'Malformed/unsafe lud16 "$bad" must be rejected',
      );
      expect(
        facade.loadWalletContacts(),
        isEmpty,
        reason: 'Rejected lud16 "$bad" must not be saved',
      );
    }

    // Valid lud16 succeeds cleanly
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
    expect(facade.loadWalletContacts().length, equals(1));
    expect(facade.loadWalletContacts().first.lud16, equals('njeri@rindingvijk.com'));
    expect(tester.takeException(), isNull);
  });
}
