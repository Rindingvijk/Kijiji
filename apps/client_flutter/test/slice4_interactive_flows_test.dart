import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/compose_sheets.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/stift_icon.dart';

void main() {
  testWidgets(
      'Home 2-column Bento row (My Shop + Rate sparkline), 7-day Agenda & 82x82 topCenter Classroom Guide render cleanly at 320x640 and 390x844 with zero overflow',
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
            isMerchantOrStaff: true,
          ),
        ),
      );
      await tester.pumpAndSettle();

      // 2-Column Bento Row: Sun-Gold My Shop left + White Rate sparkline right
      expect(find.byKey(const Key('home_bento_row')), findsOneWidget);
      expect(find.byKey(const Key('home_my_shop_tile')), findsOneWidget);
      expect(find.byKey(const Key('home_open_till_btn')), findsOneWidget);
      expect(find.byKey(const Key('home_rate_bento_card')), findsOneWidget);
      expect(find.byKey(const Key('home_rate_sparkline')), findsOneWidget);
      expect(find.byKey(const Key('price_fiat_ltr')), findsOneWidget);
      expect(find.byKey(const Key('home_rate_delta_pill')), findsOneWidget);

      // Verify My Shop & Rate cards sit side-by-side in 2 columns
      final Rect shopRect =
          tester.getRect(find.byKey(const Key('home_my_shop_tile')));
      final Rect rateRect =
          tester.getRect(find.byKey(const Key('home_rate_bento_card')));
      expect(shopRect.right, lessThanOrEqualTo(rateRect.left));

      // Verify Borderless 7-Day Agenda Strip anchored strictly to ClockPort today (nowUnix=1700000300 -> Tue 14 Nov 2023 UTC)
      expect(find.byKey(const Key('home_agenda_strip_card')), findsOneWidget);
      expect(find.byKey(const Key('home_agenda_selected_day')), findsOneWidget);
      expect(find.text('14'), findsOneWidget);
      expect(find.text('Tue'), findsOneWidget);

      // Verify 82x82 rounded-16px Alignment.topCenter Classroom Guide thumbnail
      await tester.scrollUntilVisible(
        find.byKey(const Key('home_classroom_guide_card')),
        120,
        scrollable: find.byType(Scrollable).first,
      );
      await tester.pumpAndSettle();
      final Finder thumbFinder = find.byKey(const Key('home_classroom_thumb'));
      expect(thumbFinder, findsOneWidget);
      final Size thumbSize = tester.getSize(thumbFinder);
      expect(thumbSize.width, closeTo(82.0, 0.5));
      expect(thumbSize.height, closeTo(82.0, 0.5));

      final Image classroomImg = tester.widget<Image>(
        find.descendant(of: thumbFinder, matching: find.byType(Image)),
      );
      expect(classroomImg.fit, BoxFit.cover);
      expect(classroomImg.alignment, Alignment.topCenter);
      expect(find.byKey(const Key('home_classroom_arrow_btn')), findsOneWidget);
      expect(
        tester.takeException(),
        isNull,
        reason: 'Zero overflow on Home at ${viewport.width}x${viewport.height}',
      );
    }
  });

  testWidgets(
      'Interactive 12-word Sovereign Backup Kit & 3-word Quiz rejects wrong word, unlocks Active on correct 3 words, and exports NIP-49 card',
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

    // Tapping Home Wallet Locked banner opens Interactive Sovereign Backup Sheet
    await tester.tap(find.byKey(const Key('wallet_locked_a2_banner')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('sovereign_backup_sheet')), findsOneWidget);

    // Step 1: all 12 words visible
    for (int i = 0; i < 12; i++) {
      expect(find.byKey(Key('backup_word_$i')), findsOneWidget);
    }

    // Proceed to Step 2: 3-Word Quiz
    await tester.tap(find.byKey(const Key('backup_proceed_quiz_btn')));
    await tester.pumpAndSettle();

    final List<int> quizIndices = facade.generateBackupQuizIndices();
    final List<String> expectedWords = facade.fetchBackupWords().words;

    // Wrong word rejected -> stays lockedUnbacked
    await tester.enterText(
      find.byKey(const Key('backup_quiz_input_0')),
      'wrongword',
    );
    await tester.enterText(
      find.byKey(const Key('backup_quiz_input_1')),
      expectedWords[quizIndices[1]],
    );
    await tester.enterText(
      find.byKey(const Key('backup_quiz_input_2')),
      expectedWords[quizIndices[2]],
    );
    await tester.tap(find.byKey(const Key('backup_quiz_submit_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('backup_quiz_error_banner')), findsOneWidget);
    expect(facade.walletBackupState, WalletBackupState.lockedUnbacked);

    // Correct 3 words -> unlocks Active!
    await tester.enterText(
      find.byKey(const Key('backup_quiz_input_0')),
      expectedWords[quizIndices[0]],
    );
    await tester.tap(find.byKey(const Key('backup_quiz_submit_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('backup_quiz_success_banner')), findsOneWidget);
    expect(facade.walletBackupState, WalletBackupState.active);

    // Export NIP-49 encrypted backup card
    await tester.enterText(
      find.byKey(const Key('nip49_passphrase_input')),
      'KimboStrongPass2026!',
    );
    await tester.tap(find.byKey(const Key('nip49_export_btn')));
    await tester.pumpAndSettle();
    final Finder nip49Finder = find.byKey(const Key('nip49_exported_card_text'));
    expect(nip49Finder, findsOneWidget);
    expect(tester.widget<Text>(nip49Finder).data, startsWith('ncryptsec1'));
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'Townsquare + FAB composes & publishes live Community post and Zap/Bookmark/RSVP toggles work cleanly',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 960);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
    );
    await tester.pumpWidget(SovereignCommunityApp(facade: facade));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
    await tester.pumpAndSettle();

    // Tap + FAB -> opens TownsquareComposeSheet cleanly WITHOUT redundant Local Hub Community Relay pill (`ADR-0006` §10.6 #4)
    await tester.tap(find.byKey(const Key('primary_add_fab')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('townsquare_compose_sheet')), findsOneWidget);
    expect(find.byKey(const Key('compose_scope_badge')), findsNothing);
    expect(find.text('Local Hub · Community Relay'), findsNothing);

    await tester.enterText(
      find.byKey(const Key('compose_post_content_input')),
      'Fresh passionfruit harvest arriving at Kimbo Center!',
    );
    await tester.tap(find.byKey(const Key('compose_publish_btn')));
    await tester.pumpAndSettle();

    // New post renders live at top of Townsquare feed
    expect(
      find.text('Fresh passionfruit harvest arriving at Kimbo Center!'),
      findsOneWidget,
    );

    // Interactive Zap increments sats by +21 (ts_discount_1 starts at 420 -> 441)
    await tester.scrollUntilVisible(
      find.byKey(const Key('zap_post_ts_discount_1')),
      200,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.pumpAndSettle();
    expect(find.text('420'), findsOneWidget);
    await tester.tap(find.byKey(const Key('zap_post_ts_discount_1')));
    await tester.pumpAndSettle();
    expect(find.text('441'), findsOneWidget);

    // Interactive Bookmark toggles unsaved -> saved stift icon
    final Finder bmFinder = find.byKey(const Key('bookmark_post_ts_discount_1'));
    expect(
      find.descendant(
        of: bmFinder,
        matching: find.byWidgetPredicate(
          (Widget w) => w is KijijiStiftIcon && w.icon == StiftIconId.bookmark,
        ),
      ),
      findsOneWidget,
    );
    await tester.tap(bmFinder);
    await tester.pumpAndSettle();
    expect(
      find.descendant(
        of: bmFinder,
        matching: find.byWidgetPredicate(
          (Widget w) =>
              w is KijijiStiftIcon && w.icon == StiftIconId.bookmarkCheck,
        ),
      ),
      findsOneWidget,
    );

    // Interactive Event RSVP toggles Going -> Going + vector StiftIconId.check (zero Unicode ✓!)
    await tester.scrollUntilVisible(
      find.byKey(const Key('event_rsvp_ts_event_1')),
      240,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.pumpAndSettle();
    expect(find.text('Going'), findsOneWidget);
    await tester.tap(find.byKey(const Key('event_rsvp_ts_event_1')));
    await tester.pumpAndSettle();
    expect(find.text('Going ✓'), findsNothing);
    expect(
      find.descendant(
        of: find.byKey(const Key('event_rsvp_ts_event_1')),
        matching: find.byWidgetPredicate(
          (Widget w) => w is KijijiStiftIcon && w.icon == StiftIconId.check,
        ),
      ),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'Market + FAB adds a new product listing with -10% Deal live to the products list',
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

    await tester.tap(find.byKey(const Key('dock_tab_market')));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('primary_add_fab')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('market_add_product_sheet')), findsOneWidget);

    await tester.enterText(
      find.byKey(const Key('market_product_name_input')),
      'Solar Lantern Kit',
    );
    await tester.enterText(
      find.byKey(const Key('market_product_price_input')),
      '450',
    );
    await tester.ensureVisible(find.byKey(const Key('market_cat_crafts')));
    await tester.tap(find.byKey(const Key('market_cat_crafts')));
    await tester.ensureVisible(
      find.byKey(const Key('market_product_discount_input')),
    );
    await tester.enterText(
      find.byKey(const Key('market_product_discount_input')),
      '10% OFF',
    );
    await tester.pumpAndSettle();

    await tester.ensureVisible(
      find.byKey(const Key('market_publish_product_btn')),
    );
    await tester.tap(find.byKey(const Key('market_publish_product_btn')));
    await tester.pumpAndSettle();

    expect(find.text('Solar Lantern Kit'), findsOneWidget);
    expect(find.textContaining('4,500 sats'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'Merchant Open Till POS sheet generates high-contrast POS invoice and issues/pairs/revokes Receive-Only Cashier staff cleanly',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
      isMerchantOrStaff: true,
    );
    await tester.pumpWidget(SovereignCommunityApp(facade: facade));
    await tester.pumpAndSettle();

    // Tap Open Till on Home Bento Left card -> opens universal BitcoinAmountSheet(mode: shopPos)
    await tester.tap(find.byKey(const Key('home_open_till_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('bitcoin_amount_sheet')), findsOneWidget);

    // Enter 320 KES (= 3,200 sats) -> generate invoice inside qrQuietZoneBackground (#FFFFFF)
    await tester.tap(find.byKey(const Key('keypad_digit_3')));
    await tester.tap(find.byKey(const Key('keypad_digit_2')));
    await tester.tap(find.byKey(const Key('keypad_digit_0')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
    await tester.pumpAndSettle();

    final Finder qrCardFinder = find.byKey(const Key('pos_invoice_qr_card'));
    expect(qrCardFinder, findsOneWidget);
    final Container qrCard = tester.widget<Container>(qrCardFinder);
    expect(
      (qrCard.decoration! as BoxDecoration).color,
      KijijiTokens.qrQuietZoneBackground,
    );
    expect(
      tester.widget<Text>(find.byKey(const Key('pos_invoice_text'))).data,
      startsWith('lnbc3200'),
    );
    await tester.tap(find.byKey(const Key('amount_sheet_close_btn')));
    await tester.pumpAndSettle();

    // Settings -> My Shop (Shop Management ONLY — zero POS keypad!) -> pair & revoke Receive-Only Cashier
    await tester.tap(find.byKey(const Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('settings_my_shop_tile')));
    await tester.tap(find.byKey(const Key('settings_my_shop_tile')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('merchant_pos_sheet')), findsOneWidget);
    expect(find.byKey(const Key('keypad_digit_1')), findsNothing);

    await tester.ensureVisible(find.byKey(const Key('pos_issue_staff_code_btn')));
    await tester.tap(find.byKey(const Key('pos_issue_staff_code_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('pos_pairing_code_card')), findsOneWidget);
    expect(find.byKey(const Key('pos_pairing_code_text')), findsOneWidget);

    await tester.ensureVisible(find.byKey(const Key('pos_claim_pairing_btn')));
    await tester.tap(find.byKey(const Key('pos_claim_pairing_btn')));
    await tester.pumpAndSettle();
    expect(facade.loadMerchantStaff().length, 1);
    expect(facade.loadMerchantStaff().first.isRevoked, isFalse);

    final String staffKey = facade.loadMerchantStaff().first.staffPubkey;
    await tester.ensureVisible(find.byKey(Key('pos_revoke_staff_$staffKey')));
    await tester.tap(find.byKey(Key('pos_revoke_staff_$staffKey')));
    await tester.pumpAndSettle();
    // P0-8: Destructive cashier revoke requires explicit confirmation dialog!
    expect(
      find.byKey(const Key('pos_revoke_staff_confirm_dialog')),
      findsOneWidget,
    );
    expect(facade.loadMerchantStaff().first.isRevoked, isFalse);
    await tester.tap(find.byKey(const Key('pos_revoke_staff_confirm_btn')));
    await tester.pumpAndSettle();
    expect(facade.loadMerchantStaff().first.isRevoked, isTrue);
    expect(find.byKey(Key('pos_staff_revoked_$staffKey')), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'Classroom track and Home Classroom Guide open Offline Lesson Reader & complete deterministic mastery check',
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

    // Tap Home Classroom Guide card directly -> opens Lesson 4 Offline Reader
    await tester.scrollUntilVisible(
      find.byKey(const Key('home_classroom_guide_card')),
      120,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('home_classroom_guide_card')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('classroom_lesson_sheet')), findsOneWidget);
    expect(find.byKey(const Key('classroom_lesson_body')), findsOneWidget);
    expect(find.byKey(const Key('classroom_mastery_quiz')), findsOneWidget);

    // Select wrong answer (index 0) -> retry banner shown, lesson NOT completed
    await tester.ensureVisible(find.byKey(const Key('classroom_choice_0')));
    await tester.tap(find.byKey(const Key('classroom_choice_0')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('classroom_submit_answer_btn')));
    await tester.tap(find.byKey(const Key('classroom_submit_answer_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('classroom_quiz_retry_banner')), findsOneWidget);
    expect(
      facade
          .loadClassroomTracks()
          .firstWhere((ClassroomTrackItem t) => t.id == 'lesson_4')
          .isCompleted,
      isFalse,
    );

    // Select correct answer (index 1) -> mastery passed & lesson completed!
    await tester.ensureVisible(find.byKey(const Key('classroom_choice_1')));
    await tester.tap(find.byKey(const Key('classroom_choice_1')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('classroom_submit_answer_btn')));
    await tester.tap(find.byKey(const Key('classroom_submit_answer_btn')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('classroom_quiz_passed_banner')), findsOneWidget);
    expect(
      facade
          .loadClassroomTracks()
          .firstWhere((ClassroomTrackItem t) => t.id == 'lesson_4')
          .isCompleted,
      isTrue,
    );
    expect(facade.loadHomeSnapshot().completedLessons, 4);
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'Negative paths & CR-P4S4-01 trace_id: empty post rejected, Merchant Discount absent on International, 0-sat POS invoice rejected, and 320x640 modals render with 0 overflow',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(320, 640);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.lockedUnbacked,
      isMerchantOrStaff: true,
    );
    await tester.pumpWidget(SovereignCommunityApp(facade: facade));
    await tester.pumpAndSettle();

    // 1. SovereignBackupSheet at 320x640: wrong word shows error banner + trace_id, then unlocks cleanly
    await tester.tap(find.byKey(const Key('wallet_locked_a2_banner')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('sovereign_backup_sheet')), findsOneWidget);
    expect(tester.takeException(), isNull);

    await tester.ensureVisible(find.byKey(const Key('backup_proceed_quiz_btn')));
    await tester.tap(find.byKey(const Key('backup_proceed_quiz_btn')));
    await tester.pumpAndSettle();

    final List<int> quizIndices = facade.generateBackupQuizIndices();
    final List<String> words = facade.fetchBackupWords().words;
    await tester.enterText(
      find.byKey(const Key('backup_quiz_input_0')),
      'incorrect',
    );
    await tester.enterText(
      find.byKey(const Key('backup_quiz_input_1')),
      words[quizIndices[1]],
    );
    await tester.enterText(
      find.byKey(const Key('backup_quiz_input_2')),
      words[quizIndices[2]],
    );
    await tester.ensureVisible(find.byKey(const Key('backup_quiz_submit_btn')));
    await tester.tap(find.byKey(const Key('backup_quiz_submit_btn')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('backup_quiz_error_banner')), findsOneWidget);
    expect(find.byKey(const Key('backup_quiz_error_trace_id')), findsOneWidget);
    expect(
      tester
          .widget<Text>(find.byKey(const Key('backup_quiz_error_trace_id')))
          .data,
      startsWith('trace_id: fake-'),
    );
    expect(tester.takeException(), isNull);

    // Complete quiz & trigger short NIP-49 passphrase error banner + trace_id at 320x640
    await tester.enterText(
      find.byKey(const Key('backup_quiz_input_0')),
      words[quizIndices[0]],
    );
    await tester.ensureVisible(find.byKey(const Key('backup_quiz_submit_btn')));
    await tester.tap(find.byKey(const Key('backup_quiz_submit_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('backup_quiz_success_banner')), findsOneWidget);

    await tester.enterText(
      find.byKey(const Key('nip49_passphrase_input')),
      'short',
    );
    await tester.ensureVisible(find.byKey(const Key('nip49_export_btn')));
    await tester.tap(find.byKey(const Key('nip49_export_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('nip49_export_error')), findsOneWidget);
    expect(find.byKey(const Key('nip49_export_error_trace_id')), findsOneWidget);
    expect(tester.takeException(), isNull);

    await tester.tap(find.byKey(const Key('backup_sheet_close_btn')));
    await tester.pumpAndSettle();

    // 2. Shop POS BitcoinAmountSheet at 320x640: 0 KES keeps primary CTA disabled with 0 overflow
    await tester.tap(find.byKey(const Key('home_open_till_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('bitcoin_amount_sheet')), findsOneWidget);
    final FilledButton zeroCta = tester.widget<FilledButton>(
      find.byKey(const Key('amount_sheet_primary_cta')),
    );
    expect(zeroCta.onPressed, isNull);
    expect(find.byKey(const Key('pos_invoice_qr_card')), findsNothing);
    expect(tester.takeException(), isNull);
    await tester.tap(find.byKey(const Key('amount_sheet_close_btn')));
    await tester.pumpAndSettle();

    // Settings -> My Shop at 320x640: pair #1, close & reopen, pair #2 (no counter collision!)
    await tester.tap(find.byKey(const Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    await tester.drag(find.byType(ListView).first, const Offset(0, -180));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_my_shop_tile')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('merchant_pos_sheet')), findsOneWidget);
    await tester.ensureVisible(find.byKey(const Key('pos_issue_staff_code_btn')));
    await tester.tap(find.byKey(const Key('pos_issue_staff_code_btn')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('pos_claim_pairing_btn')));
    await tester.tap(find.byKey(const Key('pos_claim_pairing_btn')));
    await tester.pumpAndSettle();
    expect(facade.loadMerchantStaff().length, 1);
    final String firstStaffPubkey = facade.loadMerchantStaff().first.staffPubkey;
    expect(tester.takeException(), isNull);

    await tester.tap(find.byKey(const Key('shop_mgmt_close_btn')));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('settings_my_shop_tile')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('pos_issue_staff_code_btn')));
    await tester.tap(find.byKey(const Key('pos_issue_staff_code_btn')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('pos_claim_pairing_btn')));
    await tester.tap(find.byKey(const Key('pos_claim_pairing_btn')));
    await tester.pumpAndSettle();
    expect(facade.loadMerchantStaff().length, 2);
    expect(
      facade.loadMerchantStaff().first.staffPubkey,
      isNot(equals(firstStaffPubkey)),
    );
    expect(tester.takeException(), isNull);

    await tester.tap(find.byKey(const Key('shop_mgmt_close_btn')));
    await tester.pumpAndSettle();

    // 3. TownsquareComposeSheet at 320x640: empty post rejected + trace_id; International hides Merchant Discount
    await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('primary_add_fab')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('compose_kind_discount')), findsOneWidget);
    await tester.ensureVisible(find.byKey(const Key('compose_publish_btn')));
    await tester.tap(find.byKey(const Key('compose_publish_btn')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('compose_error_banner')), findsOneWidget);
    expect(find.byKey(const Key('compose_error_trace_id')), findsOneWidget);
    expect(
      tester.widget<Text>(find.byKey(const Key('compose_error_trace_id'))).data,
      startsWith('trace_id: fake-'),
    );
    expect(tester.takeException(), isNull);

    Navigator.of(
      tester.element(find.byKey(const Key('townsquare_compose_sheet'))),
    ).pop();
    await tester.pumpAndSettle();

    // 4. TownsquareComposeSheet in International scope at 320x640: Merchant Discount absent + 0 overflow
    await tester.pumpWidget(
      MaterialApp(
        theme: buildKijijiTheme(),
        home: Scaffold(
          body: TownsquareComposeSheet(
            scope: TownsquareScope.international,
            communityShortName: 'Local Hub',
            onPublish: ({required String content, int? discountPercent}) =>
                facade.publishTownsquarePost(
              scope: TownsquareScope.international,
              originScope: TownsquareScope.international,
              content: content,
              discountPercent: discountPercent,
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('townsquare_compose_sheet')), findsOneWidget);
    expect(
      find.descendant(
        of: find.byKey(const Key('compose_scope_badge')),
        matching: find.text('International · Public Worldwide'),
      ),
      findsOneWidget,
    );
    expect(find.byKey(const Key('compose_kind_discount')), findsNothing);
    expect(find.text('Merchant Discount'), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'Townsquare International scope FAB hides Merchant Discount toggle end-to-end inside SovereignCommunityApp',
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

    await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
    await tester.pumpAndSettle();
    await tester.tap(
      find.descendant(
        of: find.byKey(const Key('townsquare_scope_switcher')),
        matching: find.text('International'),
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('primary_add_fab')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('townsquare_compose_sheet')), findsOneWidget);
    expect(
      find.descendant(
        of: find.byKey(const Key('compose_scope_badge')),
        matching: find.text('International · Public Worldwide'),
      ),
      findsOneWidget,
    );
    expect(find.byKey(const Key('compose_kind_discount')), findsNothing);
    expect(find.text('Merchant Discount'), findsNothing);
    expect(tester.takeException(), isNull);
  });

  test(
      'FakeAppRuntimeFacade parity: post bounds, International discount & Zero-GPS rejection, Web/A2 staff guards, 300s expiry, replay & idempotent token-clearing revoke',
      () {
    final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
      nowUnix: 1700000000,
    );

    // Oversized post (>4096 bytes) rejected
    final TownsquarePublishResult oversized = facade.publishTownsquarePost(
      scope: TownsquareScope.community,
      content: 'a' * 4097,
    );
    expect(oversized.success, isFalse);
    expect(oversized.errorCode, equals('WALLET_INVOICE_MALFORMED'));
    expect(oversized.traceId, isNotNull);

    // Discount rejected on International scope & outside 1..=90
    final TownsquarePublishResult intlDiscount = facade.publishTownsquarePost(
      scope: TownsquareScope.international,
      content: 'Global promo attempt',
      discountPercent: 15,
    );
    expect(intlDiscount.success, isFalse);
    expect(intlDiscount.errorCode, equals('MARKETPLACE_LISTING_TYPE_INVALID'));

    expect(
      facade
          .publishTownsquarePost(
            scope: TownsquareScope.community,
            content: 'Bad 0% deal',
            discountPercent: 0,
          )
          .errorCode,
      equals('MARKETPLACE_LISTING_TYPE_INVALID'),
    );
    expect(
      facade
          .publishTownsquarePost(
            scope: TownsquareScope.community,
            content: 'Bad 91% deal',
            discountPercent: 91,
          )
          .errorCode,
      equals('MARKETPLACE_LISTING_TYPE_INVALID'),
    );

    // Zero-GPS coordinate/map URL rejected
    expect(
      facade
          .publishTownsquarePost(
            scope: TownsquareScope.community,
            content: 'Meet at -1.1483, 36.9602 by the stall',
          )
          .errorCode,
      equals('ZERO_GPS_VIOLATION'),
    );
    expect(
      facade
          .publishTownsquarePost(
            scope: TownsquareScope.community,
            content: 'Pin: https://maps.google.com/?q=ruiru',
          )
          .errorCode,
      equals('ZERO_GPS_VIOLATION'),
    );

    // Web Companion & Decision A2 Locked guards on staff delegation
    final FakeAppRuntimeFacade webFacade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
      isWebSurface: true,
    );
    expect(
      webFacade
          .issueStaffPairing(shopPubkey: webFacade.activeShopPubkey)
          .errorCode,
      equals('KEYSTORE_UNAVAILABLE'),
    );
    expect(
      webFacade
          .revokeStaffDelegation(
            shopPubkey: webFacade.activeShopPubkey,
            staffPubkey: '1' * 64,
          )
          .errorCode,
      equals('KEYSTORE_UNAVAILABLE'),
    );

    final FakeAppRuntimeFacade lockedFacade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.lockedUnbacked,
    );
    expect(
      lockedFacade
          .issueStaffPairing(shopPubkey: lockedFacade.activeShopPubkey)
          .errorCode,
      equals('WALLET_BACKUP_REQUIRED'),
    );
    expect(
      lockedFacade
          .revokeStaffDelegation(
            shopPubkey: lockedFacade.activeShopPubkey,
            staffPubkey: '1' * 64,
          )
          .errorCode,
      equals('WALLET_BACKUP_REQUIRED'),
    );

    // 300s expiry, replay rejection, idempotent unknown revoke, and token wipe on revoke
    final StaffPairingResult expiredIssue = facade.issueStaffPairing(
      shopPubkey: facade.activeShopPubkey,
    );
    expect(expiredIssue.success, isTrue);
    facade.nowUnix += 301;
    final StaffPairingResult expiredClaim = facade.claimStaffPairing(
      pairingCode: expiredIssue.pairingCode!,
      staffPubkey: '2' * 64,
    );
    expect(expiredClaim.success, isFalse);
    expect(expiredClaim.errorCode, equals('MERCHANT_PAIRING_CODE_EXPIRED'));

    final StaffPairingResult activeIssue = facade.issueStaffPairing(
      shopPubkey: facade.activeShopPubkey,
    );
    final StaffPairingResult claimed = facade.claimStaffPairing(
      pairingCode: activeIssue.pairingCode!,
      staffPubkey: '3' * 64,
    );
    expect(claimed.success, isTrue);
    expect(facade.loadMerchantStaff().first.delegationToken, isNotNull);

    final StaffPairingResult replay = facade.claimStaffPairing(
      pairingCode: activeIssue.pairingCode!,
      staffPubkey: '4' * 64,
    );
    expect(replay.success, isFalse);
    expect(replay.errorCode, equals('MERCHANT_PAIRING_CODE_REPLAYED'));

    // Unknown revoke is idempotent (matches Rust!)
    final StaffPairingResult unknownRevoke = facade.revokeStaffDelegation(
      shopPubkey: facade.activeShopPubkey,
      staffPubkey: '9' * 64,
    );
    expect(unknownRevoke.success, isTrue);
    expect(unknownRevoke.pausedOffersCount, equals(0));

    // Active revoke clears raw delegationToken in Dart memory
    final StaffPairingResult activeRevoke = facade.revokeStaffDelegation(
      shopPubkey: facade.activeShopPubkey,
      staffPubkey: '3' * 64,
    );
    expect(activeRevoke.success, isTrue);
    expect(activeRevoke.pausedOffersCount, equals(1));
    expect(facade.loadMerchantStaff().first.isRevoked, isTrue);
    expect(facade.loadMerchantStaff().first.delegationToken, isNull);
  });
}
