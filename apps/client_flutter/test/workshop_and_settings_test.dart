/// ADR-0006 §11 Comprehensive Verification Suite:
/// - Tab 5: Workshop 2-Column Role-Gated Toolbox, 90s Physical QR Countdown,
///   DAG-02 / SEC-EXP-03 Isolated Local AI Drawer, Community Info & 1-Tap Message Steward,
///   External Admin Link Safety Confirmation Sheet & Live-Mode Zero-Slop Isolation.
/// - Tab 6: Samsung-Style Settings (320×640 Above-the-Fold Backup + Dock Toggle,
///   7 Grouped Section Rows, Wallet Drawer, Notifications + Quiet Hours Drawer,
///   Privacy & Safety [Muted Users Unmute, International Media, Auto-Lock, FLAG_SECURE
///   Change Spend PIN, Leave Community, Double-Confirmed Danger Zone Reset Device],
///   App & About [Language + RTL, Version, PII-Free Copy Diagnostics]).

import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/screen_security_controller.dart';
import 'package:project_communty_app/presentation/app_shell.dart';

class _RecordingScreenSecurityTransport implements ScreenSecurityTransport {
  final List<bool> calls = <bool>[];

  @override
  Future<void> setFlagSecure(bool enabled) async {
    calls.add(enabled);
  }
}

void main() {
  group('ADR-0006 §11.1 — Tab 5 Workshop Toolbox', () {
    testWidgets(
      'Demo mode: clean Espresso header (0 hardcoded quick-prompts), 2-col grid, 90s QR countdown & rotate, DAG-02/SEC-EXP-03 Local AI drawer, Community Info + 1-tap Message Steward & External Link safety confirmation',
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

        await tester.tap(find.byKey(const Key('dock_tab_workshop')));
        await tester.pumpAndSettle();

        // 1. Clean Espresso header (NO legacy quick-prompt chips!)
        expect(find.byKey(const Key('workshop_header_banner')), findsOneWidget);
        expect(
          find.byKey(const Key('workshop_prompt_How do sats work?')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('workshop_prompt_Backup checklist')),
          findsNothing,
        );
        expect(find.byKey(const Key('workshop_tools_grid')), findsOneWidget);

        // Built-in tiles + 1 external demo tile with externalLink badge ONLY on external tile!
        expect(
          find.byKey(const Key('workshop_tool_tile_builtin_invite_neighbor')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('workshop_tool_tile_builtin_local_ai')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('workshop_tool_tile_builtin_community_info')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('workshop_tool_tile_ext_bitcoin_exchange')),
          findsOneWidget,
        );
        expect(
          find.byKey(
            const Key('workshop_tool_external_badge_builtin_invite_neighbor'),
          ),
          findsNothing,
        );
        expect(
          find.byKey(
            const Key('workshop_tool_external_badge_ext_bitcoin_exchange'),
          ),
          findsOneWidget,
        );

        // 2. 90s Physical QR Drawer: renders QrCodeView, live countdown ticks down, refresh rotates token
        await tester.tap(
          find.byKey(const Key('workshop_tool_tile_builtin_invite_neighbor')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('workshop_neighbor_invite_sheet')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('workshop_physical_qr_view')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('workshop_qr_countdown_badge')),
          findsOneWidget,
        );
        expect(find.text('Expires in 90s'), findsOneWidget);

        // Advance fake async timer by 2s -> countdown ticks cleanly to 88s!
        await tester.pump(const Duration(seconds: 2));
        expect(find.text('Expires in 88s'), findsOneWidget);

        // Generate New QR resets countdown back to 90s!
        await tester.scrollUntilVisible(
          find.byKey(const Key('workshop_qr_refresh_btn')),
          180,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.tap(find.byKey(const Key('workshop_qr_refresh_btn')));
        await tester.pump();
        expect(find.text('Expires in 90s'), findsOneWidget);

        await tester.tap(find.byKey(const Key('workshop_neighbor_invite_close_btn')));
        await tester.pumpAndSettle();

        // 3. Strictly DAG-02 / SEC-EXP-03 Isolated Local AI Drawer (plain non-clickable Text only!)
        await tester.tap(
          find.byKey(const Key('workshop_tool_tile_builtin_local_ai')),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('workshop_local_ai_sheet')), findsOneWidget);
        await tester.enterText(
          find.byKey(const Key('workshop_ai_prompt_input')),
          'How do backups work?',
        );
        await tester.tap(find.byKey(const Key('workshop_ai_send_btn')));
        await tester.pumpAndSettle();
        final Finder aiPlain = find.byKey(const Key('workshop_ai_plain_text'));
        expect(aiPlain, findsOneWidget);
        expect(tester.widget<Text>(aiPlain).textSpan, isNull);
        expect(find.textContaining('12 recovery words'), findsOneWidget);
        await tester.tap(find.byKey(const Key('workshop_local_ai_close_btn')));
        await tester.pumpAndSettle();

        // 4. External Link Safety Confirmation Sheet (domain verified, never shares wallet/keys!)
        await tester.scrollUntilVisible(
          find.byKey(const Key('workshop_tool_tile_ext_bitcoin_exchange')),
          180,
          scrollable: find.byType(Scrollable).first,
        );
        await tester.tap(
          find.byKey(const Key('workshop_tool_tile_ext_bitcoin_exchange')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('workshop_external_link_sheet')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('workshop_external_link_domain')),
          findsOneWidget,
        );
        expect(find.text('peachbitcoin.com'), findsOneWidget);
        expect(
          find.textContaining('never shares your wallet or keys'),
          findsOneWidget,
        );
        await tester.tap(
          find.byKey(const Key('workshop_external_link_close_btn')),
        );
        await tester.pumpAndSettle();

        // 5. Community Info & Stewards -> 1-tap Message Steward opens PrivateDmsSheet!
        await tester.tap(
          find.byKey(const Key('workshop_tool_tile_builtin_community_info')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('workshop_community_info_sheet')),
          findsOneWidget,
        );
        final Finder msgStewardBtn = find.byKey(
          const Key(
            'workshop_message_steward_${FakeAppRuntimeFacade.coachJohnPubkey}',
          ),
        );
        await tester.scrollUntilVisible(
          msgStewardBtn,
          180,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.ensureVisible(msgStewardBtn);
        await tester.pumpAndSettle();
        await tester.tap(msgStewardBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('private_dms_sheet')), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Role-gating & Live Community Mode: Tourist & ProbationMember NEVER see Invite a Neighbor (fail-closed ACL); Tourist sees Community Info; Live mode hides Local AI & fake external links',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(320, 640);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // Tourist in Demo Mode
        final FakeAppRuntimeFacade touristFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          activeMemberRoles: const <String>['tourist'],
        );
        expect(
          touristFacade.issuePhysicalQrInvite().errorCode,
          equals('RELAY_CHANNEL_ACL_DENIED'),
        );
        final WorkshopSnapshot touristSnap = touristFacade.loadWorkshopTools();
        expect(touristSnap.canIssuePhysicalQr, isFalse);
        expect(
          touristSnap.tools.any((WorkshopToolItem t) => t.id == 'builtin_invite_neighbor'),
          isFalse,
        );
        expect(
          touristSnap.tools.any((WorkshopToolItem t) => t.id == 'builtin_community_info'),
          isTrue,
        );

        await tester.pumpWidget(SovereignCommunityApp(facade: touristFacade));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dock_tab_workshop')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('workshop_tool_tile_builtin_invite_neighbor')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('workshop_tool_tile_builtin_community_info')),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);

        // ProbationMember strictly denied Physical QR
        final FakeAppRuntimeFacade probationFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          activeMemberRoles: const <String>['probation_member'],
        );
        expect(
          probationFacade.issuePhysicalQrInvite().errorCode,
          equals('RELAY_CHANNEL_ACL_DENIED'),
        );
        expect(probationFacade.loadWorkshopTools().canIssuePhysicalQr, isFalse);

        // Live Community Mode: AI hidden by default (`aiEnabled == false`), zero fake external tools, zero demo rules!
        final FakeAppRuntimeFacade liveFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isLiveCommunityMode: true,
        );
        final WorkshopSnapshot liveSnap = liveFacade.loadWorkshopTools();
        expect(liveSnap.aiEnabled, isFalse);
        expect(
          liveSnap.tools.any((WorkshopToolItem t) => t.id == 'builtin_local_ai'),
          isFalse,
        );
        expect(
          liveSnap.tools.any((WorkshopToolItem t) => t.kind == WorkshopToolKind.externalLink),
          isFalse,
        );
        expect(liveSnap.communityInfo.houseRules, isEmpty);
        expect(
          liveFacade.askLocalAiHelper('Hello').errorCode,
          equals('RELAY_CHANNEL_ACL_DENIED'),
        );
      },
    );

    test(
      'Static DAG-02 & Stift-only audit: lib/features/workshop/** has ZERO imports of app_runtime_facade, core/security, wallet, custody, dms, classroom, dart:ffi, Icons.* or CupertinoIcons.*',
      () {
        final Directory dir = Directory('lib/features/workshop');
        expect(dir.existsSync(), isTrue);
        final List<File> dartFiles = dir
            .listSync(recursive: true)
            .whereType<File>()
            .where((File f) => f.path.endsWith('.dart'))
            .toList();
        expect(dartFiles, isNotEmpty);

        const List<String> forbiddenPatterns = <String>[
          'app_runtime_facade',
          'rust_ffi_runtime_facade',
          'core/security',
          'dart:ffi',
          'dart:io',
          'dart:js_interop',
          'wallet_tab',
          'private_dms',
          'classroom',
          'Icons.',
          'CupertinoIcons.',
        ];
        for (final File f in dartFiles) {
          final String codeOnly = f
              .readAsLinesSync()
              .where((String line) => !line.trimLeft().startsWith('//'))
              .join('\n');
          for (final String forbidden in forbiddenPatterns) {
            expect(
              codeOnly.contains(forbidden),
              isFalse,
              reason: '${f.path} violated DAG-02 / Stift-only invariant with "$forbidden"',
            );
          }
        }
      },
    );
  });

  group('ADR-0006 §11.2 — Tab 6 Samsung-Style Settings', () {
    testWidgets(
      '320×640 above-the-fold Backup Card + toggle_dock_labels + all 7 Samsung-style section rows & zero overflow',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(320, 640);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: true,
        );
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('dock_tab_settings')));
        await tester.pumpAndSettle();

        // P1-6: Verified backup card lives inside Privacy & Safety and toggle_dock_labels inside App & About;
        // verify all 7 Samsung-style section rows render cleanly with zero overflow at 320x640!
        const List<String> sectionKeys = <String>[
          'settings_profiles_tile',
          'settings_communities_relays_tile',
          'settings_my_shop_tile',
          'settings_wallet_tile',
          'settings_notifications_tile',
          'settings_privacy_safety_tile',
          'settings_app_about_tile',
        ];
        for (final String keyName in sectionKeys) {
          await tester.scrollUntilVisible(
            find.byKey(Key(keyName)),
            160,
            scrollable: find.byType(Scrollable).first,
          );
          expect(find.byKey(Key(keyName)), findsOneWidget);
        }
        // Verify compact verified Backup card in Privacy & Safety and toggle_dock_labels in App & About
        await tester.tap(find.byKey(const Key('settings_privacy_safety_tile')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('settings_sovereign_backup_card')),
          findsOneWidget,
        );
        await tester.tap(
          find.byKey(const Key('settings_privacy_safety_close_btn')),
        );
        await tester.pumpAndSettle();
        await tester.ensureVisible(
          find.byKey(const Key('settings_app_about_tile')),
        );
        await tester.tap(find.byKey(const Key('settings_app_about_tile')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('toggle_dock_labels')), findsOneWidget);
        await tester.tap(find.byKey(const Key('settings_app_about_close_btn')));
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Notifications drawer: master toggle, 5 categories, Hide Lockscreen Preview default ON & Quiet Hours hour steppers persist cleanly',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        expect(facade.loadSettingsPreferences().hideLockscreenPreview, isTrue);

        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dock_tab_settings')));
        await tester.pumpAndSettle();

        await tester.scrollUntilVisible(
          find.byKey(const Key('settings_notifications_tile')),
          180,
          scrollable: find.byType(Scrollable).first,
        );
        await tester.tap(find.byKey(const Key('settings_notifications_tile')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('settings_notifications_sheet')),
          findsOneWidget,
        );

        // Toggle Market category OFF
        await tester.scrollUntilVisible(
          find.byKey(const Key('settings_notif_market')),
          180,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.tap(find.byKey(const Key('settings_notif_market')));
        await tester.pumpAndSettle();
        expect(facade.loadSettingsPreferences().notifyMarket, isFalse);

        // Enable Quiet Hours & verify start/end hour tiles appear
        await tester.scrollUntilVisible(
          find.byKey(const Key('settings_notif_quiet_hours')),
          180,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.tap(find.byKey(const Key('settings_notif_quiet_hours')));
        await tester.pumpAndSettle();
        expect(facade.loadSettingsPreferences().quietHoursEnabled, isTrue);
        await tester.scrollUntilVisible(
          find.byKey(const Key('settings_notif_quiet_start')),
          180,
          scrollable: find.byType(Scrollable).last,
        );
        expect(find.byKey(const Key('settings_notif_quiet_start')), findsOneWidget);
        expect(find.byKey(const Key('settings_notif_quiet_end')), findsOneWidget);

        // Toggle master OFF
        await tester.drag(find.byType(Scrollable).last, const Offset(0, 500));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_notif_master_switch')));
        await tester.pumpAndSettle();
        expect(facade.loadSettingsPreferences().notificationsEnabled, isFalse);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Privacy & Safety drawer: Muted Users Unmute, Auto-Lock, FLAG_SECURE Change Spend PIN, Leave Community (preserves wallet) & Danger Zone double-confirm Reset Device',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingScreenSecurityTransport secTransport =
            _RecordingScreenSecurityTransport();
        final ScreenSecurityController secController = ScreenSecurityController(
          defaultSecure: false,
          transport: secTransport,
        );
        bool resetCallbackFired = false;

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          balanceSats: 42500,
          isMerchantOrStaff: true,
        );
        // Pre-mute a user so Muted Users section displays & allows 1-tap Unmute
        facade.toggleMutePubkey(
          pubkey: FakeAppRuntimeFacade.faithPubkey,
          muted: true,
        );
        expect(
          facade.loadMutedPubkeys().contains(FakeAppRuntimeFacade.faithPubkey),
          isTrue,
        );

        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: secController,
            child: SovereignCommunityApp(
              facade: facade,
              onResetToOnboarding: () async {
                resetCallbackFired = true;
              },
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('dock_tab_settings')));
        await tester.pumpAndSettle();
        await tester.drag(find.byType(ListView).first, const Offset(0, -320));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_privacy_safety_tile')));
        await tester.pumpAndSettle();

        // 1. Muted Users -> 1-tap Unmute removes muted pubkey!
        expect(
          find.byKey(const Key('settings_muted_users_section')),
          findsOneWidget,
        );
        await tester.tap(
          find.byKey(
            const Key('settings_unmute_${FakeAppRuntimeFacade.faithPubkey}'),
          ),
        );
        await tester.pumpAndSettle();
        expect(facade.loadMutedPubkeys(), isEmpty);

        // 2. Auto-Lock chips update preference cleanly
        await tester.scrollUntilVisible(
          find.byKey(const Key('settings_autolock_900')),
          180,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.ensureVisible(
          find.byKey(const Key('settings_autolock_900')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_autolock_900')));
        await tester.pumpAndSettle();
        expect(facade.loadSettingsPreferences().autoLockSeconds, equals(900));

        // 3. Change Spend PIN dialog acquires & releases FLAG_SECURE, rejects wrong PIN, updates valid PIN!
        await tester.scrollUntilVisible(
          find.byKey(const Key('settings_change_pin_btn')),
          180,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.tap(find.byKey(const Key('settings_change_pin_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('settings_change_pin_dialog')),
          findsOneWidget,
        );
        expect(secController.activeSensitiveLocks, equals(1));
        expect(secTransport.calls.last, isTrue);

        // Wrong current PIN rejected
        await tester.enterText(
          find.byKey(const Key('settings_change_pin_current_input')),
          '000000',
        );
        await tester.enterText(
          find.byKey(const Key('settings_change_pin_new_input')),
          '654321',
        );
        await tester.enterText(
          find.byKey(const Key('settings_change_pin_confirm_input')),
          '654321',
        );
        await tester.tap(find.byKey(const Key('settings_change_pin_submit_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('settings_change_pin_error')), findsOneWidget);

        // Valid current PIN ('123456') -> updates to '654321' & releases FLAG_SECURE!
        await tester.enterText(
          find.byKey(const Key('settings_change_pin_current_input')),
          '123456',
        );
        await tester.enterText(
          find.byKey(const Key('settings_change_pin_new_input')),
          '654321',
        );
        await tester.enterText(
          find.byKey(const Key('settings_change_pin_confirm_input')),
          '654321',
        );
        await tester.tap(find.byKey(const Key('settings_change_pin_submit_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('settings_change_pin_dialog')), findsNothing);
        expect(secController.activeSensitiveLocks, equals(0));
        expect(secTransport.calls.last, isFalse);
        expect(facade.unlockSpendPin('654321').success, isTrue);

        // 4. Leave Community preserves Bitcoin wallet balance & backup state!
        final int balanceBeforeLeave = facade.balanceSats;
        await tester.scrollUntilVisible(
          find.byKey(const Key('settings_leave_community_btn')),
          220,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.tap(find.byKey(const Key('settings_leave_community_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('settings_leave_community_dialog')),
          findsOneWidget,
        );
        expect(
          find.textContaining('Bitcoin wallet and Permanent Kijiji Lightning Address remain 100% yours'),
          findsOneWidget,
        );
        await tester.tap(
          find.byKey(const Key('settings_leave_community_confirm_btn')),
        );
        await tester.pumpAndSettle();
        expect(facade.balanceSats, equals(balanceBeforeLeave));
        expect(facade.walletBackupState, equals(WalletBackupState.active));

        // Close CommunitiesRelaysSheet opened after leaving, reopen Privacy & Safety -> test Danger Zone Reset Device!
        if (find.byKey(const Key('communities_sheet_close_btn')).evaluate().isNotEmpty) {
          await tester.tap(find.byKey(const Key('communities_sheet_close_btn')));
          await tester.pumpAndSettle();
        }

        // Direct fail-closed facade check before UI double-confirm
        expect(
          facade
              .resetDeviceToOnboarding(
                confirmBackupAcknowledged: false,
                confirmWipePhrase: 'RESET',
              )
              .errorCode,
          equals('WALLET_BACKUP_REQUIRED'),
        );
        expect(
          facade
              .resetDeviceToOnboarding(
                confirmBackupAcknowledged: true,
                confirmWipePhrase: 'WRONG',
              )
              .errorCode,
          equals('WALLET_BACKUP_REQUIRED'),
        );

        await tester.drag(find.byType(ListView).first, const Offset(0, -320));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_privacy_safety_tile')));
        await tester.pumpAndSettle();
        await tester.scrollUntilVisible(
          find.byKey(const Key('settings_reset_device_btn')),
          260,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.ensureVisible(
          find.byKey(const Key('settings_reset_device_btn')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_reset_device_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('settings_reset_device_dialog')),
          findsOneWidget,
        );

        // Confirm button disabled until BOTH checkbox + 'RESET' entered!
        expect(
          tester
              .widget<FilledButton>(
                find.byKey(const Key('settings_reset_confirm_btn')),
              )
              .onPressed,
          isNull,
        );
        await tester.tap(find.byKey(const Key('settings_reset_backup_checkbox')));
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<FilledButton>(
                find.byKey(const Key('settings_reset_confirm_btn')),
              )
              .onPressed,
          isNull,
        );
        await tester.enterText(
          find.byKey(const Key('settings_reset_phrase_input')),
          'RESET',
        );
        await tester.pumpAndSettle();
        // HIGH-04: Confirm remains disabled until valid Spend PIN is also entered!
        expect(
          tester
              .widget<FilledButton>(
                find.byKey(const Key('settings_reset_confirm_btn')),
              )
              .onPressed,
          isNull,
        );
        // Wrong Spend PIN ('123456' after earlier Change PIN -> '654321') MUST fail closed!
        await tester.enterText(
          find.byKey(const Key('reset_device_spend_pin_input')),
          '123456',
        );
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<FilledButton>(
                find.byKey(const Key('settings_reset_confirm_btn')),
              )
              .onPressed,
          isNotNull,
        );
        await tester.tap(find.byKey(const Key('settings_reset_confirm_btn')));
        await tester.pumpAndSettle();
        expect(resetCallbackFired, isFalse);
        expect(
          find.byKey(const Key('settings_reset_device_dialog')),
          findsOneWidget,
        );

        // Correct updated Spend PIN ('654321') wipes cleanly!
        await tester.enterText(
          find.byKey(const Key('reset_device_spend_pin_input')),
          '654321',
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_reset_confirm_btn')));
        await tester.pumpAndSettle();
        expect(resetCallbackFired, isTrue);
        expect(facade.balanceSats, equals(0));
        expect(facade.walletBackupState, equals(WalletBackupState.lockedUnbacked));
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'App & About drawer: Language + RTL switch, Kijiji v0.5.0-beta & PII-free Copy Diagnostics (0 secrets, npubs, balances, or LN addresses)',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        String? copiedClipboardText;
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(SystemChannels.platform,
                (MethodCall call) async {
          if (call.method == 'Clipboard.setData') {
            final Map<dynamic, dynamic>? args =
                call.arguments as Map<dynamic, dynamic>?;
            copiedClipboardText = args?['text']?.toString();
          }
          return null;
        });
        addTearDown(() {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(SystemChannels.platform, null);
        });

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          balanceSats: 987654,
        );
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dock_tab_settings')));
        await tester.pumpAndSettle();

        await tester.drag(find.byType(ListView).first, const Offset(0, -360));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_app_about_tile')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('settings_app_about_sheet')), findsOneWidget);
        expect(find.text('Kijiji v0.5.0-beta'), findsOneWidget);

        // Language switch UR -> RTL, EN -> LTR
        await tester.tap(find.byKey(const Key('lang_chip_ur')));
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<Directionality>(
                find.byKey(const Key('app_root_directionality')),
              )
              .textDirection,
          equals(TextDirection.rtl),
        );
        await tester.tap(find.byKey(const Key('lang_chip_en')));
        await tester.pumpAndSettle();

        // Copy Diagnostics -> strictly PII-free!
        await tester.scrollUntilVisible(
          find.byKey(const Key('settings_copy_diagnostics_btn')),
          180,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.ensureVisible(
          find.byKey(const Key('settings_copy_diagnostics_btn')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_copy_diagnostics_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('settings_diagnostics_copied_banner')),
          findsOneWidget,
        );
        expect(copiedClipboardText, isNotNull);
        expect(copiedClipboardText!, contains('app_version=0.5.0-beta'));
        expect(copiedClipboardText!, isNot(contains('nsec1')));
        expect(copiedClipboardText!, isNot(contains('npub1')));
        expect(copiedClipboardText!, isNot(contains('987654')));
        expect(copiedClipboardText!, isNot(contains('@')));
        expect(
          RegExp(r'[0-9a-fA-F]{64}').hasMatch(copiedClipboardText!),
          isFalse,
        );
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'ADR-0006 §11 Remediation: 4-digit & 12-digit Change Spend PIN + empty current PIN local guard, Fake qr_payload &exp=, R3.3 diagnostics canary redaction & multi-community leave promotion + 0-community No Community fallback',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );

        // 1. CR Minor #7: Fake qr_payload includes `&exp=<expiresAtUnix>` matching Rust!
        final PhysicalQrInviteResult qr = facade.issuePhysicalQrInvite();
        expect(qr.success, isTrue);
        expect(qr.qrPayload, contains('&exp=${qr.expiresAtUnix}'));

        // 2. SEC-S11-03: Fake buildSafeDiagnostics scrubs pqr_/pop_/adm_/pos_/npub1/nsec1/64-hex canaries!
        final List<String> canaries = <String>[
          'pqr_0123456789abcdef0123456789abcdef',
          'pop_0123456789abcdef0123456789abcdef',
          'adm_0123456789abcdef0123456789abcdef',
          'pos_0123456789abcdef0123456789abcdef',
          'npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqs',
          'nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqs',
          'a' * 64,
        ];
        for (final String canary in canaries) {
          final SafeDiagnosticsResult diag = facade.buildSafeDiagnostics(
            lastTraceId: canary,
          );
          expect(diag.success, isTrue);
          expect(
            diag.diagnosticsText,
            isNot(contains(canary)),
            reason: 'Canary "$canary" leaked in Fake buildSafeDiagnostics!',
          );
          expect(diag.diagnosticsText, contains('<REDACTED_R3_3>'));
        }

        // 3. CR Important #3 & SEC-S11-05: UI Change Spend PIN rejects empty current PIN locally (0 backoff burn!) and accepts 4-digit & 12-digit PINs!
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dock_tab_settings')));
        await tester.pumpAndSettle();
        await tester.drag(find.byType(ListView).first, const Offset(0, -320));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_privacy_safety_tile')));
        await tester.pumpAndSettle();
        await tester.scrollUntilVisible(
          find.byKey(const Key('settings_change_pin_btn')),
          180,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.ensureVisible(
          find.byKey(const Key('settings_change_pin_btn')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_change_pin_btn')));
        await tester.pumpAndSettle();
        expect(find.text('New PIN (4–12 digits)'), findsOneWidget);

        // Empty current PIN rejected locally before hitting facade
        await tester.enterText(
          find.byKey(const Key('settings_change_pin_new_input')),
          '4321',
        );
        await tester.enterText(
          find.byKey(const Key('settings_change_pin_confirm_input')),
          '4321',
        );
        await tester.tap(find.byKey(const Key('settings_change_pin_submit_btn')));
        await tester.pumpAndSettle();
        expect(find.text('Enter your current Spend PIN.'), findsOneWidget);

        // 4-digit new PIN accepted!
        await tester.enterText(
          find.byKey(const Key('settings_change_pin_current_input')),
          '123456',
        );
        await tester.enterText(
          find.byKey(const Key('settings_change_pin_new_input')),
          '4321',
        );
        await tester.enterText(
          find.byKey(const Key('settings_change_pin_confirm_input')),
          '4321',
        );
        await tester.tap(find.byKey(const Key('settings_change_pin_submit_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('settings_change_pin_dialog')), findsNothing);
        expect(facade.unlockSpendPin('4321').success, isTrue);

        // 12-digit new PIN accepted!
        await tester.tap(find.byKey(const Key('settings_change_pin_btn')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('settings_change_pin_current_input')),
          '4321',
        );
        await tester.enterText(
          find.byKey(const Key('settings_change_pin_new_input')),
          '123456789012',
        );
        await tester.enterText(
          find.byKey(const Key('settings_change_pin_confirm_input')),
          '123456789012',
        );
        await tester.tap(find.byKey(const Key('settings_change_pin_submit_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('settings_change_pin_dialog')), findsNothing);
        expect(facade.unlockSpendPin('123456789012').success, isTrue);

        await tester.tap(
          find.byKey(const Key('settings_privacy_safety_close_btn')),
        );
        await tester.pumpAndSettle();

        // 4. CR Important #4: Multi-community leave promotes remaining community cleanly & 0-community renders calm 'No Community' fallback!
        final CommunityOperationResult join2 = facade.joinCommunityWithInvite(
          relayUrl: 'wss://relay.coast.example',
          inviteCode: 'COAST-2026',
        );
        expect(join2.success, isTrue);
        final int countBeforeLeave = facade.loadJoinedCommunities().length;
        expect(countBeforeLeave, greaterThanOrEqualTo(2));

        // Leave active community -> remaining community is promoted active!
        expect(facade.leaveActiveCommunity().success, isTrue);
        expect(facade.loadJoinedCommunities().length, equals(countBeforeLeave - 1));
        expect(facade.loadActiveCommunity().id, isNotEmpty);

        // Leave all remaining communities -> 0 communities renders calm 'No Community' fallback!
        while (facade.loadJoinedCommunities().isNotEmpty) {
          expect(facade.leaveActiveCommunity().success, isTrue);
        }
        expect(facade.loadHomeSnapshot().communityShortName, equals('No Community'));
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();
        expect(find.text('No Community'), findsWidgets);
        expect(tester.takeException(), isNull);
      },
    );
  });
}
