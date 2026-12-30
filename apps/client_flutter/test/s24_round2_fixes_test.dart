// Deterministic verification suite for Samsung Galaxy S24+ Round 2 Fixes (Pillars 1-4):
// 1. Onboarding "I Already Have an Account" (`ncryptsec1...` / `nsec1...` + optional 12-word restore)
// 2. Scrollable Settings & Modal Drawers (`enableDrag: false`, `expand: false`, `ValueNotifier`, `AlwaysScrollableScrollPhysics`)
// 3. International Townsquare clean readable notes (`isUnreadableMachinePayload` & `formatReadablePostBody`)
// 4. International profile photos (`picture`) & cover photos (`banner`) respecting `showInternationalImages` & `privateCommunityHosts`

import 'package:flutter/services.dart' show MethodCall, SystemChannels;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/screen_security_controller.dart';
import 'package:project_communty_app/l10n/app_strings.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/onboarding_flow_screen.dart';
import 'package:project_communty_app/presentation/screens/public_profile_sheet.dart';
import 'package:project_communty_app/presentation/screens/townsquare_thread_sheet.dart';
import 'package:project_communty_app/presentation/screens/workshop_drawers.dart';
import 'package:project_communty_app/presentation/tabs/townsquare_tab.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/blossom_image.dart';
import 'package:project_communty_app/presentation/widgets/rounded_sheet.dart';

class _RecordingScreenSecurityTransport implements ScreenSecurityTransport {
  final List<bool> calls = <bool>[];

  @override
  Future<void> setFlagSecure(bool enabled) async {
    calls.add(enabled);
  }
}

class _Round2TestFacade extends FakeAppRuntimeFacade {
  _Round2TestFacade({
    super.walletBackupState,
    this.extraInternationalPosts = const <TownsquarePostItem>[],
    this.extraRepliesByPost = const <String, List<TownsquareReplyItem>>{},
  });

  final List<TownsquarePostItem> extraInternationalPosts;
  final Map<String, List<TownsquareReplyItem>> extraRepliesByPost;

  @override
  List<TownsquarePostItem> loadTownsquareFeed({
    required TownsquareScope scope,
  }) {
    if (scope == TownsquareScope.international &&
        extraInternationalPosts.isNotEmpty) {
      return <TownsquarePostItem>[
        ...extraInternationalPosts,
        ...super.loadTownsquareFeed(scope: scope),
      ];
    }
    return super.loadTownsquareFeed(scope: scope);
  }

  @override
  List<TownsquareReplyItem> loadTownsquareReplies(String postId) {
    final List<TownsquareReplyItem>? extra = extraRepliesByPost[postId];
    if (extra != null) {
      return extra;
    }
    return super.loadTownsquareReplies(postId);
  }
}

const String _syntheticNsec =
    'nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq';
const String _syntheticNcryptsec =
    'ncryptsec1qgg9947rlpvke76zyf93y84v4n87r8f34s47r8f34s47r8f34s47r8f34s47r8';
const String _syntheticNpub =
    'npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq';
const String _synthetic12Words =
    'abandon ability able about above absent absorb abstract absurd abuse access accident';

Future<void> _scrollAndTap(WidgetTester tester, Key key) async {
  final Finder target = find.byKey(key);
  await tester.ensureVisible(target);
  await tester.pumpAndSettle();
  await tester.tap(target);
  await tester.pumpAndSettle();
}

Future<void> _scrollAndEnterText(
  WidgetTester tester,
  Key key,
  String text,
) async {
  final Finder target = find.byKey(key);
  await tester.ensureVisible(target);
  await tester.pumpAndSettle();
  await tester.enterText(target, text);
  await tester.pumpAndSettle();
}

void main() {
  group('Pillar 1 — Onboarding "I Already Have an Account"', () {
    testWidgets(
      'npub1 friendly rejection, ncryptsec1 passphrase auto-reveal, nsec1 import succeeds & lands on Step 3 backup offer, secrets cleared',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingScreenSecurityTransport transport =
            _RecordingScreenSecurityTransport();
        final ScreenSecurityController security = ScreenSecurityController(
          defaultSecure: false,
          transport: transport,
        );
        addTearDown(security.dispose);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.lockedUnbacked,
        );
        addTearDown(facade.dispose);

        bool completed = false;
        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: security,
            child: MaterialApp(
              theme: buildKijijiTheme(),
              home: KijijiOnboardingFlow(
                facade: facade,
                onOnboardingComplete: () => completed = true,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // FLAG_SECURE acquired on onboarding start
        expect(transport.calls, contains(true));
        expect(transport.calls.last, isTrue);

        // Welcome step renders secondary "I Already Have an Account" button >= 48px
        expect(find.byKey(const Key('kijiji_onboard_create_btn')), findsOneWidget);
        expect(find.byKey(const Key('kijiji_onboard_import_btn')), findsOneWidget);
        expect(
          tester.getSize(find.byKey(const Key('kijiji_onboard_import_btn'))).height,
          greaterThanOrEqualTo(48.0),
        );

        await _scrollAndTap(tester, const Key('kijiji_onboard_import_btn'));
        expect(find.byKey(const Key('kijiji_onboard_import_step')), findsOneWidget);
        expect(
          find.byKey(const Key('kijiji_onboard_nostr_passphrase_input')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('kijiji_onboard_wallet_mnemonic_input')),
          findsNothing,
        );

        // 1. Pasting npub1... shows warm friendly inline explanation & disables Continue
        await _scrollAndEnterText(
          tester,
          const Key('kijiji_onboard_nostr_key_input'),
          _syntheticNpub,
        );
        expect(
          find.byKey(const Key('kijiji_onboard_npub_warning_banner')),
          findsOneWidget,
        );
        expect(
          find.textContaining("That's your public npub address"),
          findsOneWidget,
        );
        final FilledButton disabledContinue = tester.widget<FilledButton>(
          find.byKey(const Key('kijiji_onboard_import_continue_btn')),
        );
        expect(disabledContinue.onPressed, isNull);

        // 2. Pasting ncryptsec1... automatically reveals obscured Backup Passphrase field
        await _scrollAndEnterText(
          tester,
          const Key('kijiji_onboard_nostr_key_input'),
          _syntheticNcryptsec,
        );
        expect(
          find.byKey(const Key('kijiji_onboard_npub_warning_banner')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('kijiji_onboard_nostr_passphrase_input')),
          findsOneWidget,
        );
        final TextField passFieldBefore = tester.widget<TextField>(
          find.byKey(const Key('kijiji_onboard_nostr_passphrase_input')),
        );
        expect(passFieldBefore.obscureText, isTrue);

        // Toggle passphrase visibility eye icon
        await _scrollAndTap(
          tester,
          const Key('kijiji_onboard_nostr_passphrase_visibility_btn'),
        );
        final TextField passFieldAfter = tester.widget<TextField>(
          find.byKey(const Key('kijiji_onboard_nostr_passphrase_input')),
        );
        expect(passFieldAfter.obscureText, isFalse);

        // 3. Switch to valid nsec1... -> passphrase field hides automatically
        await _scrollAndEnterText(
          tester,
          const Key('kijiji_onboard_nostr_key_input'),
          _syntheticNsec,
        );
        expect(
          find.byKey(const Key('kijiji_onboard_nostr_passphrase_input')),
          findsNothing,
        );

        // Toggle key visibility eye icon
        final TextField keyFieldBefore = tester.widget<TextField>(
          find.byKey(const Key('kijiji_onboard_nostr_key_input')),
        );
        expect(keyFieldBefore.obscureText, isTrue);
        await _scrollAndTap(
          tester,
          const Key('kijiji_onboard_nostr_key_visibility_btn'),
        );
        final TextField keyFieldAfter = tester.widget<TextField>(
          find.byKey(const Key('kijiji_onboard_nostr_key_input')),
        );
        expect(keyFieldAfter.obscureText, isFalse);

        // Continue to Spend PIN step
        await _scrollAndTap(tester, const Key('kijiji_onboard_import_continue_btn'));
        expect(
          find.byKey(const Key('kijiji_onboard_spend_pin_input')),
          findsOneWidget,
        );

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
        await _scrollAndTap(
          tester,
          const Key('kijiji_onboard_spend_pin_confirm_btn'),
        );

        // Account imported cleanly; wallet is fresh (LockedUnbacked)
        expect(facade.importAccountCallCount, equals(1));
        expect(facade.lastImportRestoredWallet, isFalse);
        expect(
          facade.loadHomeSnapshot().walletBackupState,
          equals(WalletBackupState.lockedUnbacked),
        );

        // Now on Join Community -> mandatory gate (NO skip button); preview & join shows Step 3 (12-word backup offer)
        expect(
          find.byKey(const Key('kijiji_onboard_skip_join_btn')),
          findsNothing,
        );
        await _scrollAndTap(tester, const Key('kijiji_onboard_enter_code_btn'));
        await _scrollAndEnterText(
          tester,
          const Key('kijiji_onboard_community_address_input'),
          'community.example',
        );
        await _scrollAndTap(
          tester,
          const Key('kijiji_onboard_check_community_btn'),
        );
        await _scrollAndTap(
          tester,
          const Key('kijiji_onboard_join_confirm_btn'),
        );
        expect(
          find.byKey(const Key('kijiji_backup_words_grid')),
          findsOneWidget,
        );
        expect(completed, isFalse);

        await _scrollAndTap(tester, const Key('kijiji_onboard_skip_backup_btn'));
        expect(completed, isTrue);

        // Unmount releases FLAG_SECURE and clears controllers cleanly
        await tester.pumpWidget(const SizedBox.shrink());
        await tester.pumpAndSettle();
        expect(transport.calls.last, isFalse);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'ncryptsec1 + optional 12-word Bitcoin wallet restore toggle unlocks wallet and skips Step 3 backup offer',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.lockedUnbacked,
        );
        addTearDown(facade.dispose);

        bool completed = false;
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: KijijiOnboardingFlow(
              facade: facade,
              onOnboardingComplete: () => completed = true,
            ),
          ),
        );
        await tester.pumpAndSettle();

        await _scrollAndTap(tester, const Key('kijiji_onboard_import_btn'));
        await _scrollAndEnterText(
          tester,
          const Key('kijiji_onboard_nostr_key_input'),
          _syntheticNcryptsec,
        );
        await _scrollAndEnterText(
          tester,
          const Key('kijiji_onboard_nostr_passphrase_input'),
          'correct-horse-battery',
        );

        // Toggle ON "Also restore 12-word Bitcoin wallet"
        await _scrollAndTap(
          tester,
          const Key('kijiji_onboard_restore_wallet_toggle'),
        );
        expect(
          find.byKey(const Key('kijiji_onboard_wallet_mnemonic_input')),
          findsOneWidget,
        );
        await _scrollAndEnterText(
          tester,
          const Key('kijiji_onboard_wallet_mnemonic_input'),
          _synthetic12Words,
        );

        await _scrollAndTap(tester, const Key('kijiji_onboard_import_continue_btn'));
        await _scrollAndEnterText(
          tester,
          const Key('kijiji_onboard_spend_pin_input'),
          '135790',
        );
        await _scrollAndEnterText(
          tester,
          const Key('kijiji_onboard_spend_pin_confirm_input'),
          '135790',
        );
        await _scrollAndTap(
          tester,
          const Key('kijiji_onboard_spend_pin_confirm_btn'),
        );

        expect(facade.importAccountCallCount, equals(1));
        expect(facade.lastImportRestoredWallet, isTrue);
        expect(
          facade.loadHomeSnapshot().walletBackupState,
          equals(WalletBackupState.active),
        );

        // Join Community -> because wallet was ALREADY restored, completes onboarding directly into Kijiji!
        expect(
          find.byKey(const Key('kijiji_onboard_skip_join_btn')),
          findsNothing,
        );
        await _scrollAndTap(tester, const Key('kijiji_onboard_enter_code_btn'));
        await _scrollAndEnterText(
          tester,
          const Key('kijiji_onboard_community_address_input'),
          'community.example',
        );
        await _scrollAndTap(
          tester,
          const Key('kijiji_onboard_check_community_btn'),
        );
        await _scrollAndTap(
          tester,
          const Key('kijiji_onboard_join_confirm_btn'),
        );
        expect(completed, isTrue);
        expect(find.byKey(const Key('kijiji_backup_words_grid')), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Pillar 2 — Scrollable Settings & Modal Drawers on Android', () {
    testWidgets(
      'All 4 Settings drawers scroll smoothly to bottom items via tester.drag without outer BottomSheet stealing gestures',
      (WidgetTester tester) async {
        // Compact Android viewport so every drawer genuinely requires vertical scrolling
        tester.view.physicalSize = const Size(360, 620);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        addTearDown(facade.dispose);

        String? copiedDiagnostics;
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
          SystemChannels.platform,
          (MethodCall call) async {
            if (call.method == 'Clipboard.setData') {
              final Map<dynamic, dynamic>? args =
                  call.arguments as Map<dynamic, dynamic>?;
              copiedDiagnostics = args?['text']?.toString();
            }
            return null;
          },
        );
        addTearDown(() {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(SystemChannels.platform, null);
        });

        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        // Navigate to Settings tab
        await tester.tap(find.byKey(const Key('dock_tab_settings')));
        await tester.pumpAndSettle();

        // Verify outer showExpandableCommunitySheet disables BottomSheet drag hijacking
        // 1. Notifications Drawer -> drag down to Quiet Hours & toggle
        await tester.drag(find.byType(ListView).first, const Offset(0, -280));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_notifications_tile')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('settings_notifications_sheet')),
          findsOneWidget,
        );
        final BottomSheet notifOuterSheet =
            tester.widget<BottomSheet>(find.byType(BottomSheet).last);
        expect(notifOuterSheet.enableDrag, isFalse);

        final DraggableScrollableSheet notifDragSheet = tester
            .widget<DraggableScrollableSheet>(
              find.byType(DraggableScrollableSheet).last,
            );
        expect(notifDragSheet.expand, isFalse);
        expect(notifDragSheet.snap, isFalse);

        final ScrollableState notifScrollState = tester.state<ScrollableState>(
          find.descendant(
            of: find.byKey(const Key('settings_notifications_sheet')),
            matching: find.byType(Scrollable),
          ),
        );
        expect(notifScrollState.position.pixels, equals(0.0));
        // Realistic multi-frame Android finger swipe: smoothly expands 0.85 -> 1.0 AND scrolls ListView!
        await tester.timedDrag(
          find.descendant(
            of: find.byKey(const Key('settings_notifications_sheet')),
            matching: find.byType(ListView),
          ),
          const Offset(0, -520),
          const Duration(milliseconds: 300),
        );
        await tester.pumpAndSettle();
        expect(notifScrollState.position.pixels, greaterThan(100.0));
        expect(
          find.byKey(const Key('settings_notif_quiet_hours')),
          findsOneWidget,
        );
        await tester.tap(find.byKey(const Key('settings_notif_quiet_hours')));
        await tester.pumpAndSettle();
        expect(facade.loadSettingsPreferences().quietHoursEnabled, isTrue);
        await tester.timedDrag(
          find.descendant(
            of: find.byKey(const Key('settings_notifications_sheet')),
            matching: find.byType(ListView),
          ),
          const Offset(0, -240),
          const Duration(milliseconds: 200),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('settings_notif_quiet_start')),
          findsOneWidget,
        );
        await tester.tap(find.byKey(const Key('settings_notifications_close_btn')));
        await tester.pumpAndSettle();

        // 2. Privacy & Safety Drawer -> drag all the way down to Danger Zone -> Reset Device
        await tester.tap(find.byKey(const Key('settings_privacy_safety_tile')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('settings_privacy_safety_sheet')),
          findsOneWidget,
        );
        final ScrollableState privacyScroll = tester.state<ScrollableState>(
          find.descendant(
            of: find.byKey(const Key('settings_privacy_safety_sheet')),
            matching: find.byType(Scrollable),
          ),
        );
        for (int i = 0; i < 3; i++) {
          await tester.timedDrag(
            find.descendant(
              of: find.byKey(const Key('settings_privacy_safety_sheet')),
              matching: find.byType(ListView),
            ),
            const Offset(0, -420),
            const Duration(milliseconds: 240),
          );
          await tester.pumpAndSettle();
        }
        expect(privacyScroll.position.pixels, greaterThan(200.0));
        expect(
          find.byKey(const Key('settings_danger_zone_card')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('settings_reset_device_btn')),
          findsOneWidget,
        );
        // Drag back up cleanly without dismissing the sheet!
        await tester.timedDrag(
          find.descendant(
            of: find.byKey(const Key('settings_privacy_safety_sheet')),
            matching: find.byType(ListView),
          ),
          const Offset(0, 500),
          const Duration(milliseconds: 250),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('settings_privacy_safety_sheet')),
          findsOneWidget,
        );
        await tester.tap(
          find.byKey(const Key('settings_privacy_safety_close_btn')),
        );
        await tester.pumpAndSettle();

        // 3. App & About Drawer -> scroll Settings list so App & About tile is centered, open & drag to Copy Diagnostics
        await tester.drag(find.byType(ListView).first, const Offset(0, -180));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_app_about_tile')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('settings_app_about_sheet')),
          findsOneWidget,
        );
        await tester.timedDrag(
          find.descendant(
            of: find.byKey(const Key('settings_app_about_sheet')),
            matching: find.byType(ListView),
          ),
          const Offset(0, -340),
          const Duration(milliseconds: 250),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('settings_copy_diagnostics_btn')),
          findsOneWidget,
        );
        await tester.tap(find.byKey(const Key('settings_copy_diagnostics_btn')));
        await tester.pumpAndSettle();
        expect(copiedDiagnostics, isNotNull);
        expect(
          find.byKey(const Key('settings_diagnostics_copied_banner')),
          findsOneWidget,
        );
        await tester.tap(find.byKey(const Key('settings_app_about_close_btn')));
        await tester.pumpAndSettle();
        // Let the floating Copy Diagnostics SnackBar auto-dismiss before tapping tiles underneath
        await tester.pump(const Duration(seconds: 5));
        await tester.pumpAndSettle();

        // 4. Wallet Drawer -> drag cleanly to bottom without gesture conflict
        await tester.drag(find.byType(ListView).first, const Offset(0, 260));
        await tester.pumpAndSettle();
        await tester.ensureVisible(find.byKey(const Key('settings_wallet_tile')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_wallet_tile')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('settings_wallet_sheet')), findsOneWidget);
        final ScrollableState walletScroll = tester.state<ScrollableState>(
          find
              .descendant(
                of: find.byKey(const Key('settings_wallet_sheet')),
                matching: find.byType(Scrollable),
              )
              .first,
        );
        await tester.timedDrag(
          find.descendant(
            of: find.byKey(const Key('settings_wallet_sheet')),
            matching: find.byType(ListView),
          ),
          const Offset(0, -450),
          const Duration(milliseconds: 280),
        );
        await tester.pumpAndSettle();
        expect(walletScroll.position.pixels, greaterThan(50.0));
        expect(find.byKey(const Key('settings_wallet_sheet')), findsOneWidget);
        await tester.tap(find.byKey(const Key('settings_wallet_close_btn')));
        await tester.pumpAndSettle();

        // 5. RoundedSheetFrame uses AlwaysScrollableScrollPhysics
        await tester.pumpWidget(
          const MaterialApp(
            home: Scaffold(
              body: RoundedSheetFrame(
                title: 'Scrollable Frame Check',
                child: SizedBox(height: 120, child: Text('Compact body')),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        final SingleChildScrollView frameScroll = tester
            .widget<SingleChildScrollView>(find.byType(SingleChildScrollView));
        expect(frameScroll.physics, isA<AlwaysScrollableScrollPhysics>());
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Workshop drawers keep expand: false, snap: false & AlwaysScrollableScrollPhysics',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(360, 620);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        addTearDown(facade.dispose);

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: Builder(
                builder: (BuildContext ctx) => FilledButton(
                  key: const Key('open_workshop_info_btn'),
                  onPressed: () {
                    showWorkshopCommunityInfoSheet(
                      context: ctx,
                      communityInfo: facade.loadWorkshopTools().communityInfo,
                      onMessageSteward: (_) {},
                    );
                  },
                  child: const Text('Open'),
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('open_workshop_info_btn')));
        await tester.pumpAndSettle();

        final BottomSheet outer =
            tester.widget<BottomSheet>(find.byType(BottomSheet).last);
        expect(outer.enableDrag, isFalse);
        final ListView list = tester.widget<ListView>(find.byType(ListView).last);
        expect(list.physics, isA<AlwaysScrollableScrollPhysics>());
        await tester.drag(find.byType(ListView).last, const Offset(0, -300));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('workshop_community_info_sheet')),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Pillar 3 — International Townsquare Clean Readable Notes', () {
    test(
      'isUnreadableMachinePayload drops JSON, Nostr event JSON, NIP-04, cashu, BOLT11, long hex/base64, & replacement-char junk while preserving multilingual prose',
      () {
        // Drops machine payloads
        expect(
          ExternalMediaLinkSanitizer.isUnreadableMachinePayload(
            '{"p":"brc-20","op":"mint","tick":"sats","amt":"1000"}',
          ),
          isTrue,
        );
        expect(
          ExternalMediaLinkSanitizer.isUnreadableMachinePayload('[1, 2, 3, 4]'),
          isTrue,
        );
        expect(
          ExternalMediaLinkSanitizer.isUnreadableMachinePayload(
            'Note {"id":"abc","pubkey":"deadbeef","sig":"123456"}',
          ),
          isTrue,
        );
        expect(
          ExternalMediaLinkSanitizer.isUnreadableMachinePayload(
            'YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=?iv=MTIzNDU2Nzg5MDEyMzQ1Ng==',
          ),
          isTrue,
        );
        expect(
          ExternalMediaLinkSanitizer.isUnreadableMachinePayload(
            'cashuAeyJ0b2tlbiI6W3sibWludCI6Imh0dHBzOi8vbWludC5leGFtcGxlIn1dfQ==',
          ),
          isTrue,
        );
        expect(
          ExternalMediaLinkSanitizer.isUnreadableMachinePayload(
            'lnbc10u1p0abcdef1234567890abcdef1234567890abcdef1234567890',
          ),
          isTrue,
        );
        expect(
          ExternalMediaLinkSanitizer.isUnreadableMachinePayload('a' * 96),
          isTrue,
        );
        expect(
          ExternalMediaLinkSanitizer.isUnreadableMachinePayload(
            'Broken \uFFFD\uFFFD\uFFFD binary text',
          ),
          isTrue,
        );

        // Preserves human multilingual prose
        expect(
          ExternalMediaLinkSanitizer.isUnreadableMachinePayload(
            'Habari za asubuhi majirani! Fresh mangoes ready at the market #bitcoin',
          ),
          isFalse,
        );
        expect(
          ExternalMediaLinkSanitizer.isUnreadableMachinePayload(
            'مرحبا بكم في مجتمعنا المحلي للبيتكوين',
          ),
          isFalse,
        );
        expect(
          ExternalMediaLinkSanitizer.isUnreadableMachinePayload(
            '今天市场的新鲜水果非常棒！欢迎大家用比特币支付。',
          ),
          isFalse,
        );
        expect(
          ExternalMediaLinkSanitizer.isUnreadableMachinePayload(
            'Buenos días comunidad — el taller empieza a las 10:00!',
          ),
          isFalse,
        );
      },
    );

    test(
      'formatReadablePostBody strips rendered image URLs, formats NIP-27 npub/nprofile/nevent/note/naddr & collapses blank lines',
      () {
        const String imgUrl = 'https://image.nostr.build/market-harvest.jpg';
        const String raw =
            'Fresh harvest today!\n\n\n\n$imgUrl\n\nShoutout to nostr:npub1q8x2345678901234567890abcd and nostr:nprofile1qqsrhuxx8l9ex3quip!\n\nSee nostr:nevent1qqs8x2345678901234567890 and nostr:note1qqs8x2345678901234567890.';

        final String formatted =
            ExternalMediaLinkSanitizer.formatReadablePostBody(
          raw,
          renderedImageUrls: const <String>{imgUrl},
        );

        expect(formatted, isNot(contains(imgUrl)));
        expect(formatted, contains('Fresh harvest today!'));
        expect(formatted, contains('@npub1q8x2…abcd'));
        expect(formatted, contains('@nprofile1…quip'));
        expect(formatted, contains('[Quoted post]'));
        expect(formatted, isNot(contains('nostr:nevent1')));
        expect(formatted, isNot(contains('nostr:note1')));
        expect(formatted, isNot(contains('\n\n\n')));
      },
    );

    testWidgets(
      'International Townsquare filters cached machine payloads and renders formatted prose without duplicate image URLs',
      (WidgetTester tester) async {
        const String imgUrl = 'https://cdn.primal.net/solar-hub.png';
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: TownsquareTabBody(
                scope: TownsquareScope.international,
                filter: TownsquareFilter.all,
                language: AppLanguage.en,
                showInternationalImages: true,
                posts: const <TownsquarePostItem>[
                  TownsquarePostItem(
                    id: 'intl_json_spam',
                    kind: TownsquarePostKind.note,
                    authorName: 'Bot',
                    authorInitials: 'BO',
                    timestampLabel: '1m ago',
                    body: '{"op":"mint","tick":"spam"}',
                    repliesCount: 0,
                    repostsCount: 0,
                    zapsSats: 0,
                    isInternational: true,
                  ),
                  TownsquarePostItem(
                    id: 'intl_human_1',
                    kind: TownsquarePostKind.note,
                    authorName: 'Amina Global',
                    authorInitials: 'AG',
                    timestampLabel: '2m ago',
                    body:
                        'Solar microgrid update with nostr:npub1q8x2345678901234567890abcd & nostr:nevent1qqs8x2345678901234567890\n$imgUrl',
                    externalImageUrls: <String>[imgUrl],
                    repliesCount: 0,
                    repostsCount: 0,
                    zapsSats: 100,
                    isInternational: true,
                  ),
                ],
                savedPostIds: const <String>{},
                rsvpEventIds: const <String>{},
                onZapPost: (_) {},
                onToggleSave: (_) {},
                onToggleRsvp: (_) {},
                onClaimDeal: (_) {},
                onBackToCommunity: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('townsquare_card_note_intl_json_spam')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('townsquare_card_note_intl_human_1')),
          findsOneWidget,
        );
        expect(find.textContaining('@npub1q8x2…abcd'), findsOneWidget);
        // R-14 (`DC-SJ-05`): Literal `[Quoted post]` replaced by calm Warm Paper Quote Card / unavailable fallback!
        expect(find.textContaining('[Quoted post]'), findsNothing);
        expect(
          find.byKey(const Key('townsquare_quote_unavailable_intl_human_1')),
          findsOneWidget,
        );
        expect(find.text('Quoted note unavailable'), findsOneWidget);
        expect(find.textContaining(imgUrl), findsNothing);
        expect(
          find.byKey(const Key('intl_direct_image_intl_human_1_0')),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Pillar 4 — International Profile Photos & Cover Banners + Isolation', () {
    test(
      'AppRuntimeFacade.resolveDisplayImageUrl honors showInternationalImages, blocks privateCommunityHosts & pins LocalCommunity Blossom',
      () {
        const String publicAvatar = 'https://cdn.primal.net/avatars/alice.jpg';
        const String privateBlossom =
            'https://media.kijiji.example/blossom/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

        // International ON -> allows public HTTPS, blocks private community host
        expect(
          AppRuntimeFacade.resolveDisplayImageUrl(
            publicAvatar,
            isInternational: true,
            showInternationalImages: true,
            allowedBlossomOriginUrl: null,
            privateCommunityHosts: const <String>{'media.kijiji.example'},
          ),
          equals(publicAvatar),
        );
        expect(
          AppRuntimeFacade.resolveDisplayImageUrl(
            privateBlossom,
            isInternational: true,
            showInternationalImages: true,
            allowedBlossomOriginUrl: null,
            privateCommunityHosts: const <String>{'media.kijiji.example'},
          ),
          isNull,
        );

        // International OFF -> always null (zero external fetches)
        expect(
          AppRuntimeFacade.resolveDisplayImageUrl(
            publicAvatar,
            isInternational: true,
            showInternationalImages: false,
            allowedBlossomOriginUrl: null,
            privateCommunityHosts: const <String>{'media.kijiji.example'},
          ),
          isNull,
        );

        // LocalCommunity -> strictly Blossom-pinned; rejects arbitrary external HTTPS
        expect(
          AppRuntimeFacade.resolveDisplayImageUrl(
            privateBlossom,
            isInternational: false,
            showInternationalImages: true,
            allowedBlossomOriginUrl: 'https://media.kijiji.example',
          ),
          equals(privateBlossom),
        );
        expect(
          AppRuntimeFacade.resolveDisplayImageUrl(
            publicAvatar,
            isInternational: false,
            showInternationalImages: true,
            allowedBlossomOriginUrl: 'https://media.kijiji.example',
          ),
          isNull,
        );
      },
    );

    testWidgets(
      'TownsquareTabBody, TownsquareThreadSheet & PublicProfileSheet render International avatars/banners when ON, block private hosts, and fall back when OFF',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        const String intlPubkey =
            '9999999999999999999999999999999999999999999999999999999999999999';
        const String intlReplyPubkey =
            '8888888888888888888888888888888888888888888888888888888888888888';
        const String publicAvatar = 'https://cdn.primal.net/alice.png';
        const String publicBanner = 'https://cdn.primal.net/alice-banner.webp';
        const String publicReplyAvatar = 'https://nostr.build/bob-avatar.jpg';
        const String privateBlossomAvatar =
            'https://media.kijiji.example/blossom/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

        const TownsquarePostItem intlPostPublic = TownsquarePostItem(
          id: 'intl_avatar_ok',
          kind: TownsquarePostKind.note,
          authorName: 'Alice Nostr',
          authorInitials: 'AN',
          authorPubkey: intlPubkey,
          authorPictureUrl: publicAvatar,
          timestampLabel: '2m ago',
          body: 'Hello worldwide Bitcoin builders!',
          repliesCount: 1,
          repostsCount: 0,
          zapsSats: 21,
          isInternational: true,
        );
        const TownsquarePostItem intlPostPrivateHost = TownsquarePostItem(
          id: 'intl_avatar_blocked',
          kind: TownsquarePostKind.note,
          authorName: 'Private Leak Attempt',
          authorInitials: 'PL',
          authorPictureUrl: privateBlossomAvatar,
          timestampLabel: '3m ago',
          body: 'Should never fetch private community Blossom host on International.',
          repliesCount: 0,
          repostsCount: 0,
          zapsSats: 0,
          isInternational: true,
        );

        final _Round2TestFacade facade = _Round2TestFacade(
          walletBackupState: WalletBackupState.active,
          extraInternationalPosts: const <TownsquarePostItem>[
            intlPostPublic,
            intlPostPrivateHost,
          ],
          extraRepliesByPost: const <String, List<TownsquareReplyItem>>{
            'intl_avatar_ok': <TownsquareReplyItem>[
              TownsquareReplyItem(
                id: 'reply_intl_1',
                rootPostId: 'intl_avatar_ok',
                authorPubkey: intlReplyPubkey,
                authorName: 'Bob Global',
                authorInitials: 'BG',
                authorPictureUrl: publicReplyAvatar,
                body: 'Great update from nostr:npub1q8x2345678901234567890abcd!',
                timestampLabel: '1m ago',
                createdAtUnix: 1700000200,
              ),
            ],
          },
        );
        addTearDown(facade.dispose);
        facade.registerInternationalProfileForTest(
          const UserProfileModel(
            pubkey: intlPubkey,
            isShopProfile: false,
            displayName: 'Alice Nostr',
            about: 'Global Lightning educator.',
            pictureUrl: publicAvatar,
            bannerUrl: publicBanner,
          ),
        );

        // 1. TownsquareTabBody with showInternationalImages == true
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: TownsquareTabBody(
                scope: TownsquareScope.international,
                filter: TownsquareFilter.all,
                language: AppLanguage.en,
                showInternationalImages: true,
                privateCommunityHosts: facade.privateCommunityHosts,
                posts: const <TownsquarePostItem>[
                  intlPostPublic,
                  intlPostPrivateHost,
                ],
                savedPostIds: const <String>{},
                rsvpEventIds: const <String>{},
                onZapPost: (_) {},
                onToggleSave: (_) {},
                onToggleRsvp: (_) {},
                onClaimDeal: (_) {},
                onBackToCommunity: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('post_author_avatar_intl_avatar_ok')),
          findsOneWidget,
        );
        // Private community Blossom host is strictly blocked on International!
        expect(
          find.byKey(const Key('post_author_avatar_intl_avatar_blocked')),
          findsNothing,
        );
        expect(find.text('PL'), findsOneWidget);

        // 2. TownsquareTabBody with showInternationalImages == false -> falls back to initials (zero network images)
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: TownsquareTabBody(
                scope: TownsquareScope.international,
                filter: TownsquareFilter.all,
                language: AppLanguage.en,
                showInternationalImages: false,
                privateCommunityHosts: facade.privateCommunityHosts,
                posts: const <TownsquarePostItem>[intlPostPublic],
                savedPostIds: const <String>{},
                rsvpEventIds: const <String>{},
                onZapPost: (_) {},
                onToggleSave: (_) {},
                onToggleRsvp: (_) {},
                onClaimDeal: (_) {},
                onBackToCommunity: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('post_author_avatar_intl_avatar_ok')),
          findsNothing,
        );
        expect(find.text('AN'), findsOneWidget);

        // 3. TownsquareThreadSheet renders parent & reply International avatars when ON, falls back when OFF
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: TownsquareThreadSheet(
                facade: facade,
                initialPost: intlPostPublic,
                scope: TownsquareScope.international,
                onStateChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('thread_post_author_avatar_intl_avatar_ok')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('thread_reply_author_avatar_reply_intl_1')),
          findsOneWidget,
        );
        expect(find.textContaining('@npub1q8x2…abcd'), findsOneWidget);

        // 4. PublicProfileSheet (PUBLIC_INTERNATIONAL) renders BOTH cover banner & avatar when ON
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: PublicProfileSheet(
                facade: facade,
                initialPubkey: intlPubkey,
                zapScope: 'PUBLIC_INTERNATIONAL',
                onMessageProfile: (_) {},
                onReportProfile: (_) {},
                onFollowChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('public_profile_avatar_network_image')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('public_profile_banner_network_image')),
          findsOneWidget,
        );

        // 5. Turn OFF showInternationalImages -> PublicProfileSheet falls back to initials & solid cover (0 Image.network!)
        facade.configureInternationalMedia(showInternationalImages: false);
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: PublicProfileSheet(
                key: const ValueKey<String>('intl_profile_off'),
                facade: facade,
                initialPubkey: intlPubkey,
                zapScope: 'PUBLIC_INTERNATIONAL',
                onMessageProfile: (_) {},
                onReportProfile: (_) {},
                onFollowChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('public_profile_avatar_network_image')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('public_profile_banner_network_image')),
          findsNothing,
        );
        expect(find.text('AN'), findsOneWidget);

        // 6. LocalCommunity scope: Shop avatars & private post attachments stay strictly Blossom-pinned
        //    (rejecting external cdn.primal.net), while Personal author avatars render safe public HTTPS
        //    per Sprint D Decision A1/A2 (and still reject insecure http:// and private community hosts!).
        facade.configureInternationalMedia(showInternationalImages: true);
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: TownsquareTabBody(
                scope: TownsquareScope.community,
                filter: TownsquareFilter.all,
                language: AppLanguage.en,
                showInternationalImages: true,
                activeBlossomOriginUrl: facade.activeBlossomOriginUrl,
                privateCommunityHosts: facade.privateCommunityHosts,
                posts: const <TownsquarePostItem>[
                  TownsquarePostItem(
                    id: 'local_shop_unpinned_avatar',
                    kind: TownsquarePostKind.note,
                    authorSlot: ProfileSlot.shop,
                    authorName: 'Local Shop',
                    authorInitials: 'LS',
                    authorPictureUrl: publicAvatar,
                    imageRefs: <String>[publicAvatar],
                    timestampLabel: '1m ago',
                    body: 'Shop avatar and private post attachment must stay Blossom-pinned.',
                    repliesCount: 0,
                    repostsCount: 0,
                    zapsSats: 0,
                    isInternational: false,
                  ),
                  TownsquarePostItem(
                    id: 'local_personal_public_avatar',
                    kind: TownsquarePostKind.note,
                    authorSlot: ProfileSlot.personal,
                    authorName: 'Local Neighbor',
                    authorInitials: 'LN',
                    authorPictureUrl: publicAvatar,
                    timestampLabel: '1m ago',
                    body: 'Personal neighbor with Public Blossom avatar renders safely.',
                    repliesCount: 0,
                    repostsCount: 0,
                    zapsSats: 0,
                    isInternational: false,
                  ),
                  TownsquarePostItem(
                    id: 'local_personal_insecure_avatar',
                    kind: TownsquarePostKind.note,
                    authorSlot: ProfileSlot.personal,
                    authorName: 'Insecure Peer',
                    authorInitials: 'IP',
                    authorPictureUrl: 'http://cdn.primal.net/alice.png',
                    timestampLabel: '1m ago',
                    body: 'Plaintext http avatar stays blocked.',
                    repliesCount: 0,
                    repostsCount: 0,
                    zapsSats: 0,
                    isInternational: false,
                  ),
                ],
                savedPostIds: const <String>{},
                rsvpEventIds: const <String>{},
                onZapPost: (_) {},
                onToggleSave: (_) {},
                onToggleRsvp: (_) {},
                onClaimDeal: (_) {},
                onBackToCommunity: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        // Shop avatar & private post attachment stay strictly Blossom-pinned!
        expect(
          find.byKey(const Key('post_author_avatar_local_shop_unpinned_avatar')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('post_photo_net_local_shop_unpinned_avatar_0')),
          findsNothing,
        );
        expect(find.text('LS'), findsOneWidget);
        // Plaintext http Personal avatar stays blocked!
        expect(
          find.byKey(const Key('post_author_avatar_local_personal_insecure_avatar')),
          findsNothing,
        );
        expect(find.text('IP'), findsOneWidget);
        // Valid public HTTPS Personal avatar renders safely via KijijiBlossomImage(allowPublicHttps: true)!
        final Finder personalAvatarFinder = find.byKey(
          const Key('post_author_avatar_local_personal_public_avatar'),
        );
        expect(personalAvatarFinder, findsOneWidget);
        expect(
          tester.widget<KijijiBlossomImage>(personalAvatarFinder).allowPublicHttps,
          isTrue,
        );
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'CR-R2-01 / SEC-S24R2-03: own pubkey posting on International keeps isInternationalProfile == false, own Blossom avatar/banner render on PublicProfileSheet & International profile posts format cleanly',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _Round2TestFacade baseFacade = _Round2TestFacade();
        final String ownerPubkey = baseFacade.loadOwnProfile(isShop: false).pubkey;
        final String blossomOrigin = baseFacade.activeBlossomOriginUrl!;
        baseFacade.dispose();

        final String ownBlossomAvatar =
            '$blossomOrigin/blossom/${'a' * 64}';
        final String ownBlossomBanner =
            '$blossomOrigin/blossom/${'b' * 64}';

        final _Round2TestFacade facade = _Round2TestFacade(
          extraInternationalPosts: <TownsquarePostItem>[
            TownsquarePostItem(
              id: 'own_intl_post_1',
              kind: TownsquarePostKind.note,
              authorName: 'Amina Owner',
              authorInitials: 'AO',
              authorPubkey: ownerPubkey,
              timestampLabel: '2m ago',
              body:
                  'Hello global neighbors! Mentioning nostr:npub1q8x2345678901234567890abcd and nostr:nevent1qqs8x2345678901234567890',
              repliesCount: 0,
              repostsCount: 0,
              zapsSats: 21,
              isInternational: true,
            ),
          ],
        );
        addTearDown(facade.dispose);

        final ProfileOperationResult upd = facade.updateOwnProfile(
          isShop: false,
          displayName: 'Amina Owner',
          about: 'Local steward sharing updates.',
          pictureAssetPath: ownBlossomAvatar,
          bannerAssetPath: ownBlossomBanner,
        );
        expect(upd.success, isTrue, reason: upd.message);

        // Even if International profile map receives own pubkey, isInternationalProfile MUST stay false!
        facade.registerInternationalProfileForTest(
          UserProfileModel(
            pubkey: ownerPubkey,
            isShopProfile: false,
            displayName: 'Spoofed Intl Owner',
            pictureUrl: 'https://cdn.primal.net/spoof.png',
            bannerUrl: 'https://cdn.primal.net/spoof-banner.png',
          ),
        );
        expect(facade.isInternationalProfile(ownerPubkey), isFalse);

        // Open own PublicProfileSheet in LocalCommunity scope: own pinned Blossom avatar & banner render cleanly,
        // and own International post in Posts tab formats NIP-27 entities cleanly!
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: PublicProfileSheet(
                facade: facade,
                initialPubkey: ownerPubkey,
                zapScope: 'LOCAL_COMMUNITY',
                onMessageProfile: (_) {},
                onReportProfile: (_) {},
                onFollowChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('public_profile_avatar_network_image')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('public_profile_banner_network_image')),
          findsOneWidget,
        );
        expect(find.textContaining('@npub1q8x2…abcd'), findsOneWidget);
        expect(find.textContaining('[Quoted post]'), findsOneWidget);
        expect(find.textContaining('nostr:nevent1'), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'CR-R2-03 & SEC-S24R2-07: NUL-byte paste in Onboarding import does not leave _isBusy stuck, clears PIN & passphrase controllers cleanly',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingScreenSecurityTransport transport =
            _RecordingScreenSecurityTransport();
        final ScreenSecurityController security = ScreenSecurityController(
          defaultSecure: false,
          transport: transport,
        );
        addTearDown(security.dispose);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.lockedUnbacked,
        );
        addTearDown(facade.dispose);

        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: security,
            child: MaterialApp(
              theme: buildKijijiTheme(),
              home: KijijiOnboardingFlow(
                facade: facade,
                onOnboardingComplete: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Step 0 -> Import step
        await _scrollAndTap(tester, const Key('kijiji_onboard_import_btn'));

        // Paste ncryptsec1 containing a NUL control byte + non-empty passphrase
        await _scrollAndEnterText(
          tester,
          const Key('kijiji_onboard_nostr_key_input'),
          '$_syntheticNcryptsec\u0000tail',
        );
        await _scrollAndEnterText(
          tester,
          const Key('kijiji_onboard_nostr_passphrase_input'),
          'sensitive-passphrase-must-clear',
        );
        await _scrollAndTap(
          tester,
          const Key('kijiji_onboard_import_continue_btn'),
        );

        // Step 1 (Spend PIN): submit matching PINs -> must fail closed WITHOUT throwing or sticking _isBusy!
        await _scrollAndEnterText(
          tester,
          const Key('kijiji_onboard_spend_pin_input'),
          '246810',
        );
        await _scrollAndEnterText(
          tester,
          const Key('kijiji_onboard_spend_pin_confirm_input'),
          '246810',
        );
        await _scrollAndTap(
          tester,
          const Key('kijiji_onboard_spend_pin_confirm_btn'),
        );

        expect(tester.takeException(), isNull);
        expect(
          find.textContaining('Invalid control character'),
          findsOneWidget,
        );

        // PIN controllers MUST be cleared and submit button MUST NOT remain stuck disabled (_isBusy == false)!
        final TextField pinField = tester.widget<TextField>(
          find.byKey(const Key('kijiji_onboard_spend_pin_input')),
        );
        final TextField pinConfirmField = tester.widget<TextField>(
          find.byKey(const Key('kijiji_onboard_spend_pin_confirm_input')),
        );
        expect(pinField.controller?.text, isEmpty);
        expect(pinConfirmField.controller?.text, isEmpty);

        final FilledButton submitBtn = tester.widget<FilledButton>(
          find.byKey(const Key('kijiji_onboard_spend_pin_confirm_btn')),
        );
        expect(submitBtn.onPressed, isNotNull);

        // Navigate back to Import step and confirm MED-02 wiped BOTH _nostrKeyController
        // AND _nostrPassphraseController on terminal error (SEC-S24R2-07)!
        final Finder backBtn = find.widgetWithText(TextButton, 'Back');
        await tester.ensureVisible(backBtn);
        await tester.pumpAndSettle();
        await tester.tap(backBtn);
        await tester.pumpAndSettle();
        final TextField keyField = tester.widget<TextField>(
          find.byKey(const Key('kijiji_onboard_nostr_key_input')),
        );
        expect(keyField.controller?.text, isEmpty);
        expect(
          find.byKey(const Key('kijiji_onboard_nostr_passphrase_input')),
          findsNothing,
        );
      },
    );
  });
}
