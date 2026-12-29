/// Comprehensive Phase 4 Finetune Round 3 & `BUG-DRYRUN-0001` Verification Suite
/// (`docs/design/FINETUNE_ROUND_3_PUBLIC_PROFILE_SPEC.md`).
///
/// Covers:
/// 1. Slide-to-full-screen (`0.82 <-> 1.0`) snap expansion/collapse via button & drag handle,
///    `28px -> 0px` `ClipRRect` corner interpolation, top safe-area bleed, top-left Back vs
///    top-right Close swap, and `disableAnimations` instant jump.
/// 2. Linked profile history stack (`Shop -> Owner -> Back -> Shop`), `PopScope` system Back
///    interception, and `SEC-P4S5-CODE-02` 4-way reciprocity preservation.
/// 3. Hit-test-safe cover-to-white 4-control action strip: `Follow`, `Message`, `Zap`/`Pay`
///    (verifying `sendNip57Zap` wiring), `⋯` overflow (`Copy Profile ID (npub)` + 2-tap `Report Profile`),
///    inline tap-to-copy Lightning address (`public_profile_copy_lud16_btn` with 2.5s auto-revert),
///    72-hour caution banner (`public_profile_payout_guard_banner`), Sun-Gold merchant exclusivity,
///    and removal of redundant `public_profile_pay_shop_btn`.
/// 4. Narrow `320x640` zero-overflow sweep in Slide (`0.82`), Full-Screen (`1.0`), Large-Text (`1.4x`),
///    and Urdu RTL (`TextDirection.rtl`) with strict LTR isolation for Lightning addresses & sats.
/// 5. `BUG-DRYRUN-0001` weather code delimiter normalization (`partly-cloudy`, `partly cloudy`,
///    `clear-night`, `clear night`, plus canonical weather codes).
/// 6. `COPY-PLAIN-01` plain-human copy & `DAG-03` presentation-layer import hygiene.

import 'dart:io' show File;

import 'package:flutter/services.dart' show MethodCall, SystemChannels;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/l10n/app_strings.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/public_profile_sheet.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/master_chrome.dart';
import 'package:project_communty_app/presentation/widgets/stift_icon.dart';

void main() {
  group('Finetune Round 3 — Calm Public Profile & Slide-to-Full-Screen', () {
    testWidgets(
        '1. Slide-to-full-screen (0.82 <-> 1.0): corner radius 28 -> 0, safe-area bleed, Back vs Close swap, drag handle & reduced motion',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      // Also verify FakeViewPadding sets viewPadding in Test 1!
      tester.view.padding = const FakeViewPadding(top: 24.0);
      tester.view.viewPadding = const FakeViewPadding(top: 24.0);
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPadding);
      addTearDown(tester.view.resetViewPadding);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
      );
      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      // Open Amina O. from Townsquare
      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('post_author_tap_ts_note_1')),
        220,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('post_author_tap_ts_note_1')));
      await tester.pumpAndSettle();

      final Finder sheetFinder = find.byKey(const Key('public_profile_sheet'));
      expect(sheetFinder, findsOneWidget);

      // Initial 0.82 slide state: 28px top radius, no Back button, Expand + Close visible
      ClipRRect readSheetClip() => tester.widget<ClipRRect>(
            find
                .descendant(of: sheetFinder, matching: find.byType(ClipRRect))
                .first,
          );

      expect(
        readSheetClip().borderRadius,
        equals(
          const BorderRadius.vertical(
            top: Radius.circular(KijijiTokens.sheetTopRadius),
          ),
        ),
      );
      final Rect slideRect = tester.getRect(sheetFinder);
      expect(slideRect.height, closeTo(844.0 * 0.82, 2.0));
      expect(find.byKey(const Key('public_profile_back_btn')), findsNothing);
      expect(find.byKey(const Key('public_profile_expand_btn')), findsOneWidget);
      expect(find.byKey(const Key('public_profile_close_btn')), findsOneWidget);
      expect(
        find.byKey(const Key('public_profile_drag_handle')),
        findsOneWidget,
      );
      expect(
        tester.getSize(find.byKey(const Key('public_profile_expand_btn'))),
        equals(const Size(44.0, 44.0)),
      );
      expect(
        tester.getSize(find.byKey(const Key('public_profile_close_btn'))),
        equals(const Size(44.0, 44.0)),
      );

      // Expand to 1.0 full-screen via expand toggle button
      await tester.tap(find.byKey(const Key('public_profile_expand_btn')));
      await tester.pumpAndSettle();

      expect(
        readSheetClip().borderRadius,
        equals(const BorderRadius.vertical(top: Radius.circular(0.0))),
      );
      final Rect fullRect = tester.getRect(sheetFinder);
      expect(fullRect.top, closeTo(0.0, 1.0));
      expect(fullRect.height, closeTo(844.0, 1.0));

      // Full-screen controls: Back visible below 24px status bar, Close hidden
      final Finder backFinder = find.byKey(const Key('public_profile_back_btn'));
      expect(backFinder, findsOneWidget);
      expect(tester.getSize(backFinder), equals(const Size(44.0, 44.0)));
      expect(tester.getRect(backFinder).top, greaterThanOrEqualTo(24.0));
      expect(find.byKey(const Key('public_profile_close_btn')), findsNothing);

      // Collapse back to 0.82 via expand toggle button
      await tester.tap(find.byKey(const Key('public_profile_expand_btn')));
      await tester.pumpAndSettle();

      expect(
        readSheetClip().borderRadius,
        equals(
          const BorderRadius.vertical(
            top: Radius.circular(KijijiTokens.sheetTopRadius),
          ),
        ),
      );
      expect(find.byKey(const Key('public_profile_back_btn')), findsNothing);
      expect(find.byKey(const Key('public_profile_close_btn')), findsOneWidget);

      // Drag upward on drag handle -> snaps cleanly to 1.0 full-screen
      await tester.drag(
        find.byKey(const Key('public_profile_drag_handle')),
        const Offset(0, -240),
      );
      await tester.pumpAndSettle();
      expect(tester.getRect(sheetFinder).height, closeTo(844.0, 1.0));
      expect(find.byKey(const Key('public_profile_back_btn')), findsOneWidget);

      // Single-tap drag handle toggles back to 0.82, then again to 1.0
      await tester.tap(find.byKey(const Key('public_profile_drag_handle')));
      await tester.pumpAndSettle();
      expect(tester.getRect(sheetFinder).height, closeTo(844.0 * 0.82, 2.0));

      await tester.tap(find.byKey(const Key('public_profile_drag_handle')));
      await tester.pumpAndSettle();
      expect(tester.getRect(sheetFinder).height, closeTo(844.0, 1.0));

      // Tapping Back at full-screen root closes sheet cleanly
      await tester.tap(find.byKey(const Key('public_profile_back_btn')));
      await tester.pumpAndSettle();
      expect(sheetFinder, findsNothing);

      // Reduced-motion mode (`disableAnimations: true`) uses instant jumpTo
      await tester.pumpWidget(
        MediaQuery(
          data: const MediaQueryData(
            size: Size(390, 844),
            disableAnimations: true,
          ),
          child: MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: PublicProfileSheet(
                facade: facade,
                initialPubkey: FakeAppRuntimeFacade.aminaPubkey,
                onMessageProfile: (_) {},
                onPayProfile: (_) {},
                onReportProfile: (_) {},
                onFollowChanged: () {},
              ),
            ),
          ),
        ),
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('public_profile_expand_btn')));
      await tester.pump();
      expect(
        tester.getRect(find.byKey(const Key('public_profile_sheet'))).height,
        closeTo(844.0, 1.0),
      );
      await tester.tap(find.byKey(const Key('public_profile_expand_btn')));
      await tester.pump();
      expect(
        tester.getRect(find.byKey(const Key('public_profile_sheet'))).height,
        closeTo(844.0 * 0.82, 2.0),
      );
      expect(tester.takeException(), isNull);
    });

    testWidgets(
        '2. Linked profile history stack (Shop -> Owner -> Back -> Shop), PopScope system back & SEC-P4S5-CODE-02 reciprocity',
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

      // Open Mama Grace Fresh Produce (Shop) from Market -> Merchants
      await tester.tap(find.byKey(const Key('dock_tab_market')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('market_section_merchants')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('market_merchant_card_merch_1')));
      await tester.pumpAndSettle();

      expect(
        tester.widget<Text>(find.byKey(const Key('public_profile_name'))).data,
        equals('Mama Grace Fresh Produce'),
      );
      // On standard 390x844 phone, Shop & Deals tab + ACTIVE DEALS are immediately visible above the fold!
      expect(
        tester
            .getRect(find.byKey(const Key('public_profile_tab_shop_deals')))
            .bottom,
        lessThan(844.0),
      );
      expect(tester.getRect(find.text('ACTIVE DEALS')).top, lessThan(844.0));
      expect(find.byKey(const Key('public_profile_back_btn')), findsNothing);
      expect(find.byKey(const Key('public_profile_linked_card')), findsOneWidget);

      // Jump Shop -> Owner ("Grace Wanjiku")
      await tester.tap(find.byKey(const Key('public_profile_linked_card')));
      await tester.pumpAndSettle();
      expect(
        tester.widget<Text>(find.byKey(const Key('public_profile_name'))).data,
        equals('Grace Wanjiku'),
      );
      // Back button appears immediately in slide mode when history is non-empty!
      expect(find.byKey(const Key('public_profile_back_btn')), findsOneWidget);
      expect(find.byKey(const Key('public_profile_close_btn')), findsOneWidget);

      // Tap Back -> returns to Mama Grace Fresh Produce without closing sheet
      await tester.tap(find.byKey(const Key('public_profile_back_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('public_profile_sheet')), findsOneWidget);
      expect(
        tester.widget<Text>(find.byKey(const Key('public_profile_name'))).data,
        equals('Mama Grace Fresh Produce'),
      );
      expect(find.byKey(const Key('public_profile_back_btn')), findsNothing);

      // Jump again -> trigger system back (`Navigator.maybePop` -> exercises PopScope!)
      await tester.tap(find.byKey(const Key('public_profile_linked_card')));
      await tester.pumpAndSettle();
      expect(
        tester.widget<Text>(find.byKey(const Key('public_profile_name'))).data,
        equals('Grace Wanjiku'),
      );

      final NavigatorState nav = Navigator.of(
        tester.element(find.byKey(const Key('public_profile_sheet'))),
      );
      await nav.maybePop();
      await tester.pumpAndSettle();
      // First system back pops history back to Shop!
      expect(find.byKey(const Key('public_profile_sheet')), findsOneWidget);
      expect(
        tester.widget<Text>(find.byKey(const Key('public_profile_name'))).data,
        equals('Mama Grace Fresh Produce'),
      );

      // Second system back (history now empty) closes the sheet cleanly!
      await nav.maybePop();
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('public_profile_sheet')), findsNothing);

      // SEC-P4S5-CODE-02: unilateral impersonator NEVER gets a Verified Linked card
      const String spoofPubkey =
          '4444444444444444444444444444444444444444444444444444444444444444';
      final FakeAppRuntimeFacade spoofFacade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        additionalPeerProfiles: const <UserProfileModel>[
          UserProfileModel(
            pubkey: spoofPubkey,
            isShopProfile: false,
            displayName: 'Unilateral Spoofer',
            linkedShopPubkey: FakeAppRuntimeFacade.defaultShopPubkey,
          ),
        ],
      );
      await tester.pumpWidget(
        MaterialApp(
          theme: buildKijijiTheme(),
          home: Scaffold(
            body: PublicProfileSheet(
              facade: spoofFacade,
              initialPubkey: spoofPubkey,
              onMessageProfile: (_) {},
              onPayProfile: (_) {},
              onReportProfile: (_) {},
              onFollowChanged: () {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('public_profile_linked_card')), findsNothing);
      expect(tester.takeException(), isNull);
    });

    testWidgets(
        '3. Cover-to-white action strip hit-tests, Follow/Message/Zap->sendNip57Zap, overflow Copy Profile ID & 2-tap Report, lud16 copy auto-revert, 72h notice & removed pay_shop_btn',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final List<String> copiedClipboard = <String>[];
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        SystemChannels.platform,
        (MethodCall call) async {
          if (call.method == 'Clipboard.setData') {
            final Map<Object?, Object?> args =
                call.arguments as Map<Object?, Object?>;
            final String? text = args['text'] as String?;
            if (text != null) copiedClipboard.add(text);
          }
          return null;
        },
      );
      addTearDown(() {
        tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
          SystemChannels.platform,
          null,
        );
      });

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
      );
      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      // Open Amina O. (Personal Member)
      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('post_author_tap_ts_note_1')),
        220,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('post_author_tap_ts_note_1')));
      await tester.pumpAndSettle();

      // Personal role badge uses warm paper (#F7F1E8), NEVER Sun-Gold (#F9C53D)
      final Container personalBadge = tester.widget<Container>(
        find.byKey(const Key('public_profile_role_badge')),
      );
      expect(
        (personalBadge.decoration! as BoxDecoration).color,
        equals(KijijiTokens.surfacePaper),
      );

      // Action strip shows 'Zap' on personal profile; old hero pills absent
      expect(
        find.descendant(
          of: find.byKey(const Key('public_profile_pay_btn')),
          matching: find.text('Zap'),
        ),
        findsOneWidget,
      );
      expect(find.byKey(const Key('public_profile_npub')), findsNothing);
      expect(find.byKey(const Key('public_profile_lud16')), findsNothing);
      expect(
        find.byKey(const Key('public_profile_copy_lud16_btn')),
        findsOneWidget,
      );
      expect(
        tester
            .getSize(find.byKey(const Key('public_profile_copy_lud16_btn')))
            .height,
        greaterThanOrEqualTo(44.0),
      );

      // Tap inline Lightning address -> copies to clipboard, shows 'Copied', auto-reverts after 2.5s
      await tester.tap(find.byKey(const Key('public_profile_copy_lud16_btn')));
      await tester.pump();
      expect(copiedClipboard.last, equals('amina@getkijiji.com'));
      expect(find.text('Copied'), findsOneWidget);
      await tester.pump(const Duration(milliseconds: 2600));
      expect(find.text('amina@getkijiji.com'), findsOneWidget);

      // Follow toggle hit-test
      expect(find.text('Following'), findsOneWidget);
      await tester.tap(find.byKey(const Key('public_profile_follow_btn')));
      await tester.pumpAndSettle();
      expect(find.text('Follow'), findsOneWidget);
      await tester.tap(find.byKey(const Key('public_profile_follow_btn')));
      await tester.pumpAndSettle();
      expect(find.text('Following'), findsOneWidget);

      // Overflow menu -> Copy Profile ID (npub) -> SnackBar 'Profile ID copied' (ZERO 'Pubkey')
      await tester.tap(find.byKey(const Key('public_profile_more_btn')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('public_profile_copy_npub_btn')),
        findsOneWidget,
      );
      expect(
        find.byKey(const Key('public_profile_report_btn')),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('public_profile_copy_npub_btn')));
      await tester.pumpAndSettle();
      // P1-5: Copy Profile ID copies canonical BIP-173 npub1…, NEVER raw 64-hex!
      expect(
        copiedClipboard.last,
        equals(
          ExternalMediaLinkSanitizer.encodeHex64ToNip19Npub(
            FakeAppRuntimeFacade.aminaPubkey,
          ),
        ),
      );
      expect(copiedClipboard.last, startsWith('npub1'));
      expect(
        find.byKey(const Key('public_profile_copied_snackbar')),
        findsOneWidget,
      );
      expect(find.text('Profile ID copied'), findsOneWidget);
      expect(find.textContaining('Pubkey'), findsNothing);

      // Overflow menu -> 2-tap Report Profile -> opens confidential ReportContentSheet
      await tester.tap(find.byKey(const Key('public_profile_more_btn')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('public_profile_report_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('public_profile_sheet')), findsNothing);
      expect(find.byKey(const Key('report_content_sheet')), findsOneWidget);
      await tester.tap(find.byKey(const Key('report_close_btn')));
      await tester.pumpAndSettle();

      // Reopen Amina O. -> Message button opens PrivateDmsSheet
      await tester.tap(find.byKey(const Key('post_author_tap_ts_note_1')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('public_profile_message_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('private_dms_sheet')), findsOneWidget);
      await tester.tap(find.byKey(const Key('private_dms_close_btn')));
      await tester.pumpAndSettle();

      // Reopen Amina O. -> Zap button routes cleanly through sendNip57Zap -> inline Paid!
      await tester.tap(find.byKey(const Key('post_author_tap_ts_note_1')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('public_profile_pay_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('bitcoin_amount_sheet')), findsOneWidget);
      await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('amount_sheet_paid_view')), findsOneWidget);
      expect(
        facade.pinnedMerchantTargetSha256ForTest(FakeAppRuntimeFacade.aminaPubkey),
        isNotNull,
      );
      await tester.tap(find.byKey(const Key('amount_sheet_close_btn')));
      await tester.pumpAndSettle();

      // Verify Shop Profile: Sun-Gold badge, 'Pay' CTA, NO redundant pay_shop_btn, & 72h caution banner when flagged
      const String flaggedShopPubkey =
          '3333333333333333333333333333333333333333333333333333333333333333';
      final FakeAppRuntimeFacade shopGuardFacade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        additionalPeerProfiles: const <UserProfileModel>[
          UserProfileModel(
            pubkey: flaggedShopPubkey,
            isShopProfile: true,
            displayName: 'Local Corner Roasters',
            roleBadge: 'Verified Merchant',
            neighborhoodLabel: 'Town Square',
            lud16: 'roasters@rindingvijk.com',
            about: 'Freshly roasted local coffee.',
            payoutTargetChangedRecently: true,
          ),
        ],
      );
      await tester.pumpWidget(
        MaterialApp(
          theme: buildKijijiTheme(),
          home: Scaffold(
            body: PublicProfileSheet(
              facade: shopGuardFacade,
              initialPubkey: flaggedShopPubkey,
              onMessageProfile: (_) {},
              onPayProfile: (_) {},
              onReportProfile: (_) {},
              onFollowChanged: () {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final Container shopBadge = tester.widget<Container>(
        find.byKey(const Key('public_profile_role_badge')),
      );
      expect(
        (shopBadge.decoration! as BoxDecoration).color,
        equals(KijijiTokens.surfaceSunGold),
      );
      expect(
        find.descendant(
          of: find.byKey(const Key('public_profile_pay_btn')),
          matching: find.text('Pay'),
        ),
        findsOneWidget,
      );
      expect(find.byKey(const Key('public_profile_pay_shop_btn')), findsNothing);
      expect(
        find.byKey(const Key('public_profile_payout_guard_banner')),
        findsOneWidget,
      );
      expect(tester.takeException(), isNull);
    });

    testWidgets(
        '4. Narrow 320x640 zero-overflow sweep (Slide 0.82, Full-Screen 1.0, Large-Text 1.4x) + Urdu RTL sweep with LTR isolation',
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

      // Open Mama Grace Fresh Produce (Shop) from Market -> Merchants at 320x640
      await tester.tap(find.byKey(const Key('dock_tab_market')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('market_section_merchants')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('market_merchant_card_merch_1')));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);

      // All 4 action strip buttons fit cleanly within [0, 320] with zero overflow
      for (final Key k in const <Key>[
        Key('public_profile_follow_btn'),
        Key('public_profile_message_btn'),
        Key('public_profile_pay_btn'),
        Key('public_profile_more_btn'),
      ]) {
        final Rect r = tester.getRect(find.byKey(k));
        expect(r.left, greaterThanOrEqualTo(0.0), reason: '$k left >= 0');
        expect(r.right, lessThanOrEqualTo(320.0), reason: '$k right <= 320');
      }

      // Context tabs begin strictly above the fold even under square-glyph Ahem at 320x640!
      expect(
        tester
            .getRect(find.byKey(const Key('public_profile_tab_shop_deals')))
            .top,
        lessThan(640.0),
      );
      expect(find.text('ACTIVE DEALS'), findsOneWidget);

      // Switch through all tabs at 320x640
      await tester.ensureVisible(
        find.byKey(const Key('public_profile_tab_posts')),
      );
      await tester.tap(find.byKey(const Key('public_profile_tab_posts')));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      await tester.tap(find.byKey(const Key('public_profile_tab_listings')));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      await tester.tap(find.byKey(const Key('public_profile_tab_shop_deals')));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);

      // Expand to 1.0 full-screen at 320x640 -> tabs + ACTIVE DEALS strictly above fold, zero overflow, close via Back
      await tester.tap(find.byKey(const Key('public_profile_expand_btn')));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      expect(
        tester
            .getRect(find.byKey(const Key('public_profile_tab_shop_deals')))
            .bottom,
        lessThan(640.0),
      );
      expect(tester.getRect(find.text('ACTIVE DEALS')).top, lessThan(640.0));
      expect(find.byKey(const Key('public_profile_back_btn')), findsOneWidget);
      await tester.tap(find.byKey(const Key('public_profile_back_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('public_profile_sheet')), findsNothing);

      // Large OS text scale (1.4x) at 320x640 falls back cleanly into Wrap with zero overflow
      await tester.pumpWidget(
        MediaQuery(
          data: const MediaQueryData(
            size: Size(320, 640),
            textScaler: TextScaler.linear(1.4),
          ),
          child: MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: PublicProfileSheet(
                facade: facade,
                initialPubkey: FakeAppRuntimeFacade.defaultShopPubkey,
                onMessageProfile: (_) {},
                onPayProfile: (_) {},
                onReportProfile: (_) {},
                onFollowChanged: () {},
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);

      // Urdu RTL (`TextDirection.rtl`) sweep at 320x640 in BOTH slide & full-screen
      await tester.pumpWidget(
        SovereignCommunityApp(
          facade: facade,
          initialLanguage: AppLanguage.ur,
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('dock_tab_market')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('market_section_merchants')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('market_merchant_card_merch_1')));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);

      // Sheet inherits RTL while Lightning address remains strictly LTR-isolated
      expect(
        Directionality.of(
          tester.element(find.byKey(const Key('public_profile_sheet'))),
        ),
        equals(TextDirection.rtl),
      );
      final Element lud16TextElement = tester.element(
        find.descendant(
          of: find.byKey(const Key('public_profile_copy_lud16_btn')),
          matching: find.byType(Text),
        ),
      );
      expect(Directionality.of(lud16TextElement), equals(TextDirection.ltr));

      // Expand in RTL -> Back button sits on start (right) edge, Expand on end (left) edge
      await tester.tap(find.byKey(const Key('public_profile_expand_btn')));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      final Rect rtlBackRect =
          tester.getRect(find.byKey(const Key('public_profile_back_btn')));
      final Rect rtlExpandRect =
          tester.getRect(find.byKey(const Key('public_profile_expand_btn')));
      expect(rtlBackRect.center.dx, greaterThan(160.0));
      expect(rtlExpandRect.center.dx, lessThan(160.0));
    });

    test(
        '5. BUG-DRYRUN-0001: weather code delimiter normalization across hyphen, space & underscore variants',
        () {
      // Partly-cloudy delimiter variants
      for (final String code in const <String>[
        'partly-cloudy',
        'partly cloudy',
        '  Partly - Cloudy  ',
        'partly _ cloudy',
        'partly_cloudy',
      ]) {
        expect(
          weatherStiftIconForCode(code),
          equals(StiftIconId.cloud),
          reason: 'weatherStiftIconForCode("$code") must map to cloud',
        );
        expect(
          weatherConditionLabel(code),
          equals('Cloudy'),
          reason: 'weatherConditionLabel("$code") must map to Cloudy',
        );
        final Widget w = buildWeatherIconWidget(code);
        expect(w, isA<KijijiStiftIcon>());
        expect((w as KijijiStiftIcon).icon, equals(StiftIconId.cloud));
      }

      // Clear-night delimiter variants
      for (final String code in const <String>[
        'clear-night',
        'clear night',
        'CLEAR-NIGHT',
        'clear_night',
      ]) {
        expect(
          weatherStiftIconForCode(code),
          equals(StiftIconId.moon),
          reason: 'weatherStiftIconForCode("$code") must map to moon',
        );
        expect(
          weatherConditionLabel(code),
          equals('Clear night'),
          reason: 'weatherConditionLabel("$code") must map to Clear night',
        );
        final Widget w = buildWeatherIconWidget(code);
        expect(w, isA<KijijiStiftIcon>());
        expect((w as KijijiStiftIcon).icon, equals(StiftIconId.moon));
      }

      // Canonical weather codes remain intact
      expect(weatherStiftIconForCode('sunny'), equals(StiftIconId.sun));
      expect(weatherConditionLabel('clear'), equals('Sunny'));
      expect(weatherStiftIconForCode('storm'), equals(StiftIconId.storm));
      expect(weatherConditionLabel('thunderstorm'), equals('Stormy'));
      final Widget rainWidget = buildWeatherIconWidget('rainy');
      expect(rainWidget, isA<KijijiStiftIcon>());
      expect((rainWidget as KijijiStiftIcon).icon, equals(StiftIconId.rain));
      expect(weatherConditionLabel('showers'), equals('Rainy'));
    });

    testWidgets(
        '6. COPY-PLAIN-01 zero protocol jargon across PublicProfileSheet & DAG-03 presentation import hygiene',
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
      await tester.tap(find.byKey(const Key('market_section_merchants')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('market_merchant_card_merch_1')));
      await tester.pumpAndSettle();

      const List<String> forbiddenJargon = <String>[
        'Pubkey',
        'LUD-16',
        'lud16',
        'LNURL',
        'NIP-56',
        'NIP-59',
        'NIP-57',
        'NIP-17',
        'kind: 0',
        'SHA-256',
        'Spark',
        'BOLT11',
      ];

      void assertNoJargonOnScreen(String label) {
        for (final Element el in find.byType(Text).evaluate()) {
          final Text widget = el.widget as Text;
          final String text =
              widget.data ?? widget.textSpan?.toPlainText() ?? '';
          for (final String term in forbiddenJargon) {
            expect(
              text.contains(term),
              isFalse,
              reason: 'Forbidden jargon "$term" found in $label: "$text"',
            );
          }
        }
      }

      assertNoJargonOnScreen('PublicProfileSheet Shop & Deals');

      await tester.tap(find.byKey(const Key('public_profile_tab_posts')));
      await tester.pumpAndSettle();
      assertNoJargonOnScreen('PublicProfileSheet Posts');

      await tester.tap(find.byKey(const Key('public_profile_more_btn')));
      await tester.pumpAndSettle();
      assertNoJargonOnScreen('PublicProfileSheet Overflow Menu');

      // DAG-03 static import check on all 3 modified Tier-3 presentation files
      const List<String> presentationFiles = <String>[
        'lib/presentation/screens/public_profile_sheet.dart',
        'lib/presentation/widgets/rounded_sheet.dart',
        'lib/presentation/widgets/master_chrome.dart',
      ];
      const List<String> forbiddenImportTokens = <String>[
        'dart:ffi',
        'dart:io',
        'dart:js_interop',
        'core/security/',
        'rust_ffi_runtime_facade.dart',
      ];
      for (final String relPath in presentationFiles) {
        final File file = File(relPath);
        expect(file.existsSync(), isTrue, reason: '$relPath must exist');
        final List<String> importLines = file
            .readAsLinesSync()
            .where((String line) => line.trimLeft().startsWith('import '))
            .toList();
        for (final String line in importLines) {
          for (final String forbidden in forbiddenImportTokens) {
            expect(
              line.contains(forbidden),
              isFalse,
              reason: 'DAG-03 violation in $relPath: "$line"',
            );
          }
        }
      }
    });

    testWidgets(
        '7. SEC-R3-01, SEC-R3-02 & CR-R3-01: display-name clones inherit 0 posts/listings, non-shop Sun-Gold banner spoof blocked, & direct-mount drag-down snaps safely instead of popping root',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      const String cloneShortNamePubkey =
          '2222222222222222222222222222222222222222222222222222222222222222';
      const String cloneFullNamePubkey =
          '1111111111111111111111111111111111111111111111111111111111111111';

      final UserProfileModel shortNameClone = UserProfileModel(
        pubkey: cloneShortNamePubkey,
        isShopProfile: false,
        displayName: 'Mama Grace',
        about: 'Impersonator matching authorName & merchantName verbatim.',
        bannerColorHex: KijijiTokens.surfaceSunGold.toARGB32(),
      );
      const UserProfileModel fullNameClone = UserProfileModel(
        pubkey: cloneFullNamePubkey,
        isShopProfile: false,
        displayName: 'Mama Grace Fresh Produce',
        about: 'Impersonator matching shop displayName with unrelated pubkey.',
      );

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        additionalPeerProfiles: <UserProfileModel>[
          shortNameClone,
          fullNameClone,
        ],
      );

      // Mount shortNameClone ('Mama Grace') directly in Scaffold
      await tester.pumpWidget(
        MaterialApp(
          theme: buildKijijiTheme(),
          home: Scaffold(
            body: PublicProfileSheet(
              key: const ValueKey<String>(cloneShortNamePubkey),
              facade: facade,
              initialPubkey: cloneShortNamePubkey,
              onMessageProfile: (_) {},
              onPayProfile: (_) {},
              onReportProfile: (_) {},
              onFollowChanged: () {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // SEC-R3-01: 0 borrowed posts, 0 borrowed listings, 0 ACTIVE DEALS!
      expect(find.text('No community posts from this profile yet.'), findsOneWidget);
      expect(find.text('ACTIVE DEALS'), findsNothing);
      await tester.tap(find.byKey(const Key('public_profile_tab_listings')));
      await tester.pumpAndSettle();
      expect(
        find.text('No active market listings from this profile yet.'),
        findsOneWidget,
      );

      // SEC-R3-02: Non-shop profile spoofing Sun-Gold bannerColorHex falls back to Espresso!
      final Iterable<ColoredBox> sunGoldBoxes = tester
          .widgetList<ColoredBox>(find.byType(ColoredBox))
          .where((ColoredBox b) => b.color == KijijiTokens.surfaceSunGold);
      expect(sunGoldBoxes, isEmpty);

      // CR-R3-01: Dragging drag-handle far down when directly mounted (canPop == false) snaps back safely!
      await tester.drag(
        find.byKey(const Key('public_profile_drag_handle')),
        const Offset(0, 360),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('public_profile_sheet')), findsOneWidget);
      expect(
        tester.getRect(find.byKey(const Key('public_profile_sheet'))).height,
        closeTo(844.0 * 0.82, 2.0),
      );

      // Mount fullNameClone ('Mama Grace Fresh Produce') -> also 0 borrowed posts & 0 borrowed listings!
      await tester.pumpWidget(
        MaterialApp(
          theme: buildKijijiTheme(),
          home: Scaffold(
            body: PublicProfileSheet(
              key: const ValueKey<String>(cloneFullNamePubkey),
              facade: facade,
              initialPubkey: cloneFullNamePubkey,
              onMessageProfile: (_) {},
              onPayProfile: (_) {},
              onReportProfile: (_) {},
              onFollowChanged: () {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('No community posts from this profile yet.'), findsOneWidget);
      expect(find.text('ACTIVE DEALS'), findsNothing);
      await tester.tap(find.byKey(const Key('public_profile_tab_listings')));
      await tester.pumpAndSettle();
      expect(
        find.text('No active market listings from this profile yet.'),
        findsOneWidget,
      );
      expect(tester.takeException(), isNull);
    });
  });
}
