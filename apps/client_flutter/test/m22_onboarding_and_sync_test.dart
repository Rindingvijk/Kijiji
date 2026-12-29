// Slice M2.2 Onboarding, Spend PIN, Live Sync UX, Lock/Re-Unlock, Worker Isolate UAF Barrier
// & Live Host-Dylib FFI Round-Trip Tests (`ARCH-M2S2-001` §5.2 `NEG-M22-07`, `SEC-M22-07`).

import 'dart:async';
import 'dart:convert' show utf8;
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/runtime_bootstrap.dart';
import 'package:project_communty_app/application/rust_ffi_runtime_facade.dart';
import 'package:project_communty_app/application/screen_security_controller.dart';
import 'package:project_communty_app/main.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/locked_session_screen.dart';
import 'package:project_communty_app/presentation/screens/onboarding_flow_screen.dart';
import 'package:project_communty_app/presentation/theme.dart';

class _RecordingScreenSecurityTransport implements ScreenSecurityTransport {
  final List<bool> calls = <bool>[];

  @override
  Future<void> setFlagSecure(bool enabled) async {
    calls.add(enabled);
  }
}

int _m22SandboxCounter = 0;

String _allocateM22TestSandboxDir(String label) {
  final Directory workspaceTarget = Directory('../../target').existsSync()
      ? Directory('../../target')
      : Directory('target');
  workspaceTarget.createSync(recursive: true);
  final String canonicalTarget = workspaceTarget.resolveSymbolicLinksSync();
  final String uniqueId =
      '${label}_${DateTime.now().microsecondsSinceEpoch}_${pid}_${_m22SandboxCounter++}';
  final Directory sandbox = Directory(
    '$canonicalTarget${Platform.pathSeparator}'
    'm22-test-sandboxes${Platform.pathSeparator}$uniqueId',
  );
  sandbox.createSync(recursive: true);
  final String canonicalSandbox = sandbox.resolveSymbolicLinksSync();
  addTearDown(() {
    if (sandbox.existsSync()) {
      try {
        sandbox.deleteSync(recursive: true);
      } on FileSystemException {
        // Best-effort cleanup if host OS retains transient WAL handle briefly.
      }
    }
  });
  return canonicalSandbox;
}

Uint8List _deterministicM22Msk([int xorMask = 0x5C]) {
  return Uint8List.fromList(
    List<int>.generate(32, (int i) => (xorMask ^ (i * 11 + 5)) & 0xFF),
  );
}

final List<RegExp> _bannedOnboardingJargonPatterns = <RegExp>[
  RegExp(r'\bspark\b', caseSensitive: false),
  RegExp(r'\bl1\b', caseSensitive: false),
  RegExp(r'\bnip-?42\b', caseSensitive: false),
  RegExp(r'\bnsec\b', caseSensitive: false),
  RegExp(r'\bnpub\b', caseSensitive: false),
  RegExp(r'\bbip-?39\b', caseSensitive: false),
  RegExp(r'\bstrongbox\b', caseSensitive: false),
  RegExp(r'\brelay\b', caseSensitive: false),
];

final List<RegExp> _bannedPilotBrandPatterns = <RegExp>[
  RegExp(r'bitcoin[\s_-]+babies', caseSensitive: false),
  RegExp(r'\bkimbo\b', caseSensitive: false),
  RegExp(r'\bruiru\b', caseSensitive: false),
  RegExp(r'bitcoinbabies\.(?:org|com)', caseSensitive: false),
  RegExp(r'kijiji\.app', caseSensitive: false),
  RegExp(r'mama\s+grace', caseSensitive: false),
];

void _assertNoBannedJargonOrPilotStrings(WidgetTester tester, String stage) {
  final Iterable<Text> texts = tester.widgetList<Text>(find.byType(Text));
  for (final Text widget in texts) {
    final String? content = widget.data;
    if (content == null || content.isEmpty) continue;
    for (final RegExp pat in _bannedOnboardingJargonPatterns) {
      expect(
        pat.hasMatch(content),
        isFalse,
        reason: 'Banned jargon (${pat.pattern}) found during $stage: "$content"',
      );
    }
    for (final RegExp pat in _bannedPilotBrandPatterns) {
      expect(
        pat.hasMatch(content),
        isFalse,
        reason:
            'NEG-19 pilot string (${pat.pattern}) found during $stage: "$content"',
      );
    }
  }
}

void _assertTouchTargetAtLeast48(WidgetTester tester, Key key) {
  final Finder finder = find.byKey(key);
  expect(finder, findsOneWidget, reason: 'Expected widget with key $key');
  final Size size = tester.getSize(finder);
  expect(
    size.width,
    greaterThanOrEqualTo(48.0),
    reason: '$key width ${size.width} must be >= 48px',
  );
  expect(
    size.height,
    greaterThanOrEqualTo(48.0),
    reason: '$key height ${size.height} must be >= 48px',
  );
}

Future<void> _scrollAndTap(WidgetTester tester, Key key) async {
  final Finder finder = find.byKey(key);
  await tester.ensureVisible(finder);
  await tester.pumpAndSettle();
  await tester.tap(finder);
  await tester.pumpAndSettle();
}

Future<void> _scrollAndEnterText(
  WidgetTester tester,
  Key key,
  String text,
) async {
  final Finder finder = find.byKey(key);
  await tester.ensureVisible(finder);
  await tester.pumpAndSettle();
  await tester.enterText(finder, text);
  await tester.pumpAndSettle();
}

void main() {
  group('NEG-M22-07: URI Hygiene, Spend PIN Validation & Native Onboarding Routing', () {
    test(
        'parseCommunityInviteUri rejects insecure schemes, userinfo, non-443 ports, IP/localhost & extracts zeroizable inviteCodeUtf8',
        () {
      const List<String> rejectedInputs = <String>[
        '',
        '   ',
        'http://community.example',
        'ws://community.example',
        'javascript:alert(1)',
        'file:///etc/passwd',
        'wss://user:pass@community.example',
        'https://admin@community.example',
        'nostr+community://user@community.example?invite=abc',
        'wss://community.example:8443',
        'https://community.example:8080',
        'wss://127.0.0.1',
        'wss://10.0.0.1',
        'wss://node.localhost',
        'wss://node.local',
        'wss://node.internal',
        'wss://hidden.onion',
        'nostr+community://hub.example?relay=http://evil.example&invite=abc',
      ];
      for (final String bad in rejectedInputs) {
        expect(
          parseCommunityInviteUri(bad),
          isNull,
          reason: 'Expected parseCommunityInviteUri("$bad") to reject fail-closed',
        );
      }

      final ParsedCommunityInviteUri? parsedQr = parseCommunityInviteUri(
        'nostr+community://hub.example?invite=inv_secret_9876',
      );
      expect(parsedQr, isNotNull);
      expect(parsedQr!.canonicalWssUrl, equals('wss://hub.example'));
      expect(parsedQr.inviteCodeUtf8, isNotNull);
      expect(utf8.decode(parsedQr.inviteCodeUtf8!), equals('inv_secret_9876'));
      expect(parsedQr.toString(), isNot(contains('inv_secret_9876')));
      parsedQr.wipeInviteBytes();
      expect(parsedQr.inviteCodeUtf8!.every((int b) => b == 0), isTrue);

      final ParsedCommunityInviteUri? parsedRelayParam = parseCommunityInviteUri(
        'nostr+community://open/?relay=https://coast.example&invite=inv_42',
      );
      expect(parsedRelayParam, isNotNull);
      expect(parsedRelayParam!.canonicalWssUrl, equals('wss://coast.example'));
      expect(utf8.decode(parsedRelayParam.inviteCodeUtf8!), equals('inv_42'));
      parsedRelayParam.wipeInviteBytes();
      expect(parsedRelayParam.inviteCodeUtf8!.every((int b) => b == 0), isTrue);

      final ParsedCommunityInviteUri? parsedWss =
          parseCommunityInviteUri('wss://village.example');
      expect(parsedWss, isNotNull);
      expect(parsedWss!.canonicalWssUrl, equals('wss://village.example'));
      expect(parsedWss.inviteCodeUtf8, isNull);
    });

    testWidgets(
        'Native Android !hasPersonalVault routes strictly to KijijiOnboardingFlow (never SovereignCommunityApp)',
        (WidgetTester tester) async {
      final _RecordingScreenSecurityTransport transport =
          _RecordingScreenSecurityTransport();
      final ScreenSecurityController security = ScreenSecurityController(
        transport: transport,
        defaultSecure: true,
      );
      addTearDown(security.dispose);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade();
      addTearDown(facade.dispose);

      await tester.pumpWidget(
        buildRootAppForUri(
          Uri.parse('https://kijiji.example/'),
          isWeb: false,
          bootstrapResult: RuntimeBootstrapResult.ready(
            facade: facade,
            isNativeAndroidRuntime: true,
            hasPersonalVaultOverride: false,
          ),
          screenSecurityController: security,
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('kijiji_onboard_welcome')), findsOneWidget);
      expect(find.byType(SovereignCommunityApp), findsNothing);
      expect(transport.calls, contains(true));
      expect(transport.calls.contains(false), isFalse);
      expect(tester.takeException(), isNull);
    });

    testWidgets(
        'Full 4-step Onboarding at Size(320, 640) + TextScaler(1.3) + RTL + disableAnimations: PIN validation, invite hygiene/zeroization, >=48px targets, 0 overflow, 0 banned jargon & FLAG_SECURE ON',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(320, 640);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final _RecordingScreenSecurityTransport transport =
          _RecordingScreenSecurityTransport();
      final ScreenSecurityController security = ScreenSecurityController(
        transport: transport,
        defaultSecure: true,
      );
      addTearDown(security.dispose);

      Uint8List? capturedInviteBytes;
      String? capturedExpectedBlossom;
      bool rejectInviteFirst = true;

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        joinLiveOverride: ({
          required String relayUrl,
          Uint8List? inviteCodeUtf8,
          String? expectedBlossomUrl,
        }) async {
          capturedInviteBytes = inviteCodeUtf8;
          capturedExpectedBlossom = expectedBlossomUrl;
          if (rejectInviteFirst) {
            rejectInviteFirst = false;
            throw const RuntimeCommandException(
              errorCode: 'ADMISSION_INVITE_INVALID',
              message:
                  "That invite couldn't be used. Ask for a fresh one and try again.",
            );
          }
          return const JoinCommunityLiveResultDto(
            communityId: 'hub_example',
            communityName: 'Valley Circle',
            relayUrl: 'wss://hub.example',
            blossomUrl: 'https://media.hub.example',
            admittedLive: true,
            syncedEventCount: 4,
            role: 'neighbor',
            directoryCard: DirectoryCard7Fields(
              name: 'Valley Circle',
              welcomeSummary: 'Local neighbors and daily savings.',
              approxMemberCount: 140,
              verifiedMerchantCount: 16,
              supportedLanguages: <String>['en', 'sw'],
              localCurrency: 'KES',
              hasPublicClassroomPreview: true,
              publicClassroomPreviewRefs: <String>['lesson-1'],
            ),
          );
        },
      );
      addTearDown(facade.dispose);

      bool completed = false;
      await tester.pumpWidget(
        ScreenSecurityScope(
          controller: security,
          child: MediaQuery(
            data: const MediaQueryData(
              size: Size(320, 640),
              textScaler: TextScaler.linear(1.3),
              disableAnimations: true,
            ),
            child: MaterialApp(
              theme: buildKijijiTheme(),
              home: Directionality(
                textDirection: TextDirection.rtl,
                child: KijijiOnboardingFlow(
                  facade: facade,
                  onOnboardingComplete: () => completed = true,
                ),
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Step 1: Welcome
      expect(find.byKey(const Key('kijiji_onboard_welcome')), findsOneWidget);
      _assertNoBannedJargonOrPilotStrings(tester, 'Step 1 Welcome');
      await tester.ensureVisible(
        find.byKey(const Key('kijiji_onboard_create_btn')),
      );
      await tester.pumpAndSettle();
      _assertTouchTargetAtLeast48(tester, const Key('kijiji_onboard_create_btn'));
      expect(tester.takeException(), isNull);

      await _scrollAndTap(tester, const Key('kijiji_onboard_create_btn'));

      // Step 2: Mandatory User-Chosen Spend PIN (rejects empty, 3-digit, 13-digit, non-digit, mismatch)
      expect(
        find.byKey(const Key('kijiji_backup_flag_secure_badge')),
        findsOneWidget,
      );
      _assertNoBannedJargonOrPilotStrings(tester, 'Step 2 Spend PIN');
      _assertTouchTargetAtLeast48(
        tester,
        const Key('kijiji_onboard_spend_pin_confirm_btn'),
      );

      for (final ({String pin, String confirm}) badPin
          in const <({String pin, String confirm})>[
        (pin: '', confirm: ''),
        (pin: '123', confirm: '123'),
        (pin: '1234567890123', confirm: '1234567890123'),
        (pin: '12ab56', confirm: '12ab56'),
        (pin: '246810', confirm: '246811'),
      ]) {
        await _scrollAndEnterText(
          tester,
          const Key('kijiji_onboard_spend_pin_input'),
          badPin.pin,
        );
        await _scrollAndEnterText(
          tester,
          const Key('kijiji_onboard_spend_pin_confirm_input'),
          badPin.confirm,
        );
        await _scrollAndTap(
          tester,
          const Key('kijiji_onboard_spend_pin_confirm_btn'),
        );
        expect(
          find.byKey(const Key('kijiji_onboard_pin_error_banner')),
          findsOneWidget,
        );
        expect(facade.isAccountProvisioned, isFalse);
      }

      // Valid 6-digit Spend PIN succeeds & advances to Step 3 (Join Community)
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
      expect(facade.isAccountProvisioned, isTrue);
      expect(tester.takeException(), isNull);

      // Step 3: Join Community (P0-3: no dead QR button when onScanQrUri == null; >=48px primary Enter Code CTA, empty address, URI rejection, 7-field preview, invite zeroization)
      _assertNoBannedJargonOrPilotStrings(tester, 'Step 3 Join');
      expect(
        find.byKey(const Key('kijiji_onboard_scan_qr_btn')),
        findsNothing,
      );
      _assertTouchTargetAtLeast48(
        tester,
        const Key('kijiji_onboard_enter_code_btn'),
      );

      await _scrollAndTap(tester, const Key('kijiji_onboard_enter_code_btn'));

      // Community address starts strictly EMPTY (NEG-19: zero hardcoded pilot URLs!)
      final TextField addrField = tester.widget<TextField>(
        find.byKey(const Key('kijiji_onboard_community_address_input')),
      );
      expect(addrField.controller!.text, isEmpty);

      // Insecure http:// rejected fail-closed with error banner
      await _scrollAndEnterText(
        tester,
        const Key('kijiji_onboard_community_address_input'),
        'http://insecure.example',
      );
      await tester.ensureVisible(
        find.byKey(const Key('kijiji_onboard_check_community_btn')),
      );
      await tester.pumpAndSettle();
      _assertTouchTargetAtLeast48(
        tester,
        const Key('kijiji_onboard_check_community_btn'),
      );
      await _scrollAndTap(
        tester,
        const Key('kijiji_onboard_check_community_btn'),
      );
      expect(
        find.byKey(const Key('kijiji_onboard_invite_error_banner')),
        findsOneWidget,
      );

      // Valid wss://hub.example fetches 7-field preview card
      await _scrollAndEnterText(
        tester,
        const Key('kijiji_onboard_community_address_input'),
        'wss://hub.example',
      );
      await _scrollAndEnterText(
        tester,
        const Key('kijiji_onboard_invite_code_input'),
        'inv_first_bad',
      );
      await _scrollAndTap(
        tester,
        const Key('kijiji_onboard_check_community_btn'),
      );
      expect(
        find.byKey(const Key('kijiji_onboard_preview_card')),
        findsOneWidget,
      );
      _assertNoBannedJargonOrPilotStrings(tester, 'Step 3 Preview Card');

      // First join rejects with uniform ADMISSION_INVITE_INVALID, clears invite controller, AND zeroizes inviteCodeUtf8!
      await tester.ensureVisible(
        find.byKey(const Key('kijiji_onboard_join_confirm_btn')),
      );
      await tester.pumpAndSettle();
      _assertTouchTargetAtLeast48(
        tester,
        const Key('kijiji_onboard_join_confirm_btn'),
      );
      await _scrollAndTap(
        tester,
        const Key('kijiji_onboard_join_confirm_btn'),
      );
      expect(
        find.byKey(const Key('kijiji_onboard_invite_error_banner')),
        findsOneWidget,
      );
      expect(
        tester
            .widget<TextField>(
              find.byKey(const Key('kijiji_onboard_invite_code_input')),
            )
            .controller!
            .text,
        isEmpty,
      );
      expect(capturedExpectedBlossom, equals('https://media.hub.example'));
      expect(capturedInviteBytes, isNotNull);
      expect(
        capturedInviteBytes!.every((int b) => b == 0),
        isTrue,
        reason: 'inviteCodeUtf8 MUST be zeroized in finally even on join error',
      );

      // Second join succeeds, clears invite controller, zeroizes inviteCodeUtf8, and enters Step 4 (Backup)
      await _scrollAndEnterText(
        tester,
        const Key('kijiji_onboard_invite_code_input'),
        'inv_valid_2026',
      );
      await _scrollAndTap(
        tester,
        const Key('kijiji_onboard_join_confirm_btn'),
      );
      expect(capturedInviteBytes!.every((int b) => b == 0), isTrue);
      expect(tester.takeException(), isNull);

      // Step 4: 12-Word Backup Grid & 3-Word Quiz
      expect(
        find.byKey(const Key('kijiji_backup_words_grid')),
        findsOneWidget,
      );
      expect(
        find.byKey(const Key('kijiji_backup_flag_secure_badge')),
        findsOneWidget,
      );
      _assertNoBannedJargonOrPilotStrings(tester, 'Step 4 Backup Words');
      await tester.ensureVisible(
        find.byKey(const Key('kijiji_onboard_start_quiz_btn')),
      );
      await tester.pumpAndSettle();
      _assertTouchTargetAtLeast48(
        tester,
        const Key('kijiji_onboard_start_quiz_btn'),
      );
      await _scrollAndTap(tester, const Key('kijiji_onboard_start_quiz_btn'));

      expect(find.byKey(const Key('kijiji_backup_quiz_step')), findsOneWidget);
      _assertNoBannedJargonOrPilotStrings(tester, 'Step 4 Backup Quiz');
      await tester.ensureVisible(
        find.byKey(const Key('kijiji_onboard_skip_backup_btn')),
      );
      await tester.pumpAndSettle();
      _assertTouchTargetAtLeast48(
        tester,
        const Key('kijiji_onboard_skip_backup_btn'),
      );
      await _scrollAndTap(tester, const Key('kijiji_onboard_skip_backup_btn'));

      expect(completed, isTrue);
      expect(transport.calls, contains(true));
      expect(transport.calls.contains(false), isFalse);
      expect(tester.takeException(), isNull);
    });
  });

  group('NEG-M22-07: Live Sync Status Pill, Pull-to-Refresh & Lock/Re-Unlock Flow', () {
    testWidgets(
        'kijiji_sync_status_pill displays Offline · N queued, tapping retries syncActiveCommunity -> Online, and Pull-to-Refresh triggers sync',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        initialSyncStatus: const SyncStatusDto(
          connectivity: SyncConnectivityState.offline,
          activeRelayUrl: 'wss://relay.kijiji.example',
          activeBlossomUrl: 'https://media.kijiji.example',
          pendingOutboxCount: 2,
          revokedOrClosed: false,
          isLiveNetworkEnabled: true,
        ),
      );
      addTearDown(facade.dispose);

      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('kijiji_sync_status_pill')), findsOneWidget);
      expect(find.text('Offline · 2'), findsOneWidget);

      // Tap compact pill when pendingOutboxCount > 0 -> retries syncActiveCommunity & opens Outbox Queue Inspector (`P1-7`);
      // when closed after sync succeeds with 0 queued, pill disappears completely (ZERO 'Online' badge!)
      await tester.tap(find.byKey(const Key('kijiji_sync_status_pill')));
      await tester.pumpAndSettle();
      expect(facade.syncCallCount, equals(1));
      expect(
        find.byKey(const Key('outbox_queue_inspector_sheet')),
        findsOneWidget,
      );
      await tester.tap(
        find.byKey(const Key('outbox_queue_inspector_close_btn')),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('kijiji_sync_status_pill')), findsNothing);
      expect(find.text('Online'), findsNothing);

      // Pull-to-Refresh on Home triggers syncActiveCommunity again
      expect(find.byKey(const Key('kijiji_pull_to_refresh')), findsOneWidget);
      await tester.fling(
        find.byKey(const Key('kijiji_pull_to_refresh')),
        const Offset(0, 320),
        900,
      );
      await tester.pumpAndSettle();
      expect(facade.syncCallCount, greaterThanOrEqualTo(2));
      expect(tester.takeException(), isNull);
    });

    testWidgets(
        'End-to-end Lock App -> Wipe -> disposeAndDrain -> KijijiLockedSessionScreen -> failed PIN stays locked -> valid PIN re-bootstraps & unlocks with FLAG_SECURE ON continuously (CR-M21-N4(b))',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(320, 640);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final _RecordingScreenSecurityTransport transport =
          _RecordingScreenSecurityTransport();
      final ScreenSecurityController security = ScreenSecurityController(
        transport: transport,
        defaultSecure: true,
      );
      addTearDown(security.dispose);

      final FakeAppRuntimeFacade session1 = FakeAppRuntimeFacade(
        configuredSpendPin: '246810',
        walletBackupState: WalletBackupState.active,
      );
      final List<FakeAppRuntimeFacade> reopenedSessions =
          <FakeAppRuntimeFacade>[];

      await tester.pumpWidget(
        KijijiRootBootstrapHost(
          baseUri: Uri.parse('https://kijiji.example/'),
          isWeb: false,
          initialResult: RuntimeBootstrapResult.ready(
            facade: session1,
            isNativeAndroidRuntime: true,
            hasPersonalVaultOverride: true,
          ),
          screenSecurityController: security,
          bootstrapLoader: () async {
            final FakeAppRuntimeFacade fresh = FakeAppRuntimeFacade(
              configuredSpendPin: '246810',
              walletBackupState: WalletBackupState.active,
            );
            reopenedSessions.add(fresh);
            return RuntimeBootstrapResult.ready(
              facade: fresh,
              isNativeAndroidRuntime: true,
              hasPersonalVaultOverride: true,
            );
          },
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byType(SovereignCommunityApp), findsOneWidget);

      // Navigate to Settings -> Privacy & Safety -> scroll to Lock App -> tap Lock App
      await tester.tap(find.byKey(const Key('dock_tab_settings')));
      await tester.pumpAndSettle();
      await tester.drag(find.byType(ListView).first, const Offset(0, -420));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings_privacy_safety_tile')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('settings_lock_app_btn')),
        180,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.ensureVisible(find.byKey(const Key('settings_lock_app_btn')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings_lock_app_btn')));
      await tester.pumpAndSettle();

      // Session 1 was wiped & drained, and KijijiLockedSessionScreen is active!
      expect(session1.disposedAndDrained, isTrue);
      expect(find.byType(KijijiLockedSessionScreen), findsOneWidget);
      expect(
        find.byKey(const Key('kijiji_locked_session_screen')),
        findsOneWidget,
      );
      expect(find.byType(SovereignCommunityApp), findsNothing);
      _assertNoBannedJargonOrPilotStrings(tester, 'Locked Session Screen');
      _assertTouchTargetAtLeast48(tester, const Key('kijiji_unlock_submit_btn'));

      // Wrong Spend PIN via inline 0–9 numpad (`design #2`: input is readOnly) fails closed & drains rejected handle!
      for (final int d in const <int>[9, 9, 9, 9, 9, 9]) {
        await _scrollAndTap(tester, Key('pin_numpad_key_$d'));
      }
      await _scrollAndTap(tester, const Key('kijiji_unlock_submit_btn'));

      expect(
        find.byKey(const Key('kijiji_locked_session_screen')),
        findsOneWidget,
      );
      expect(
        find.byKey(const Key('kijiji_unlock_error_banner')),
        findsOneWidget,
      );
      expect(reopenedSessions.length, equals(1));
      expect(reopenedSessions.first.disposedAndDrained, isTrue);

      // Valid Spend PIN via inline 0–9 numpad re-bootstraps, unlocks, and restores SovereignCommunityApp!
      for (final int d in const <int>[2, 4, 6, 8, 1, 0]) {
        await _scrollAndTap(tester, Key('pin_numpad_key_$d'));
      }
      await _scrollAndTap(tester, const Key('kijiji_unlock_submit_btn'));

      expect(reopenedSessions.length, equals(2));
      expect(reopenedSessions.last.disposedAndDrained, isFalse);
      expect(find.byType(SovereignCommunityApp), findsOneWidget);
      expect(
        find.byKey(const Key('kijiji_locked_session_screen')),
        findsNothing,
      );
      expect(transport.calls, contains(true));
      expect(transport.calls.contains(false), isFalse);
      expect(tester.takeException(), isNull);
    });
  });

  group('NEG-M22-07: Worker Isolate UAF Barrier & Live Host-Dylib M2.2 Round-Trip', () {
    test(
        'disposeAndDrain() UAF barrier awaits in-flight async worker op before pca_runtime_drop and rejects new sync/async calls immediately',
        () async {
      final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openTestHarness(
        initialEpochSeconds: 1700000000,
      );
      final Completer<Map<String, dynamic>> gate =
          Completer<Map<String, dynamic>>();
      facade.workerHookForTest = (Uint8List cmdUtf8, String traceId) => gate.future;

      final Future<SyncActiveCommunityResultDto> inFlight =
          facade.syncActiveCommunity();
      expect(facade.inFlightFfiOpsForTest, equals(1));
      expect(facade.isDisposedForTest, isFalse);

      // Begin graceful drain while op is actively in flight
      final Future<void> drainFuture = facade.disposeAndDrain();
      await Future<void>.microtask(() {});

      expect(facade.isDisposingForTest, isTrue);
      expect(
        facade.isDisposedForTest,
        isFalse,
        reason: 'pca_runtime_drop MUST NOT fire while _inFlightFfiOps > 0',
      );

      // Both sync AND async calls MUST fail closed immediately once _disposing == true
      expect(() => facade.loadHomeSnapshot(), throwsStateError);
      await expectLater(facade.flushOutbox(), throwsStateError);

      // Release in-flight worker op -> drain completes and drops native handle cleanly
      gate.complete(<String, dynamic>{
        'status': 'ok',
        'message': '{"status":{"connectivity":"online","active_relay_url":"wss://relay.kijiji.example","active_blossom_url":"https://media.kijiji.example","last_sync_unix":1700000000,"pending_outbox_count":0,"revoked_or_closed":false,"last_error_code":null,"is_live_network_enabled":false},"pulled_community_events":0,"pulled_public_events":0,"flushed_outbox_count":0}',
      });
      final SyncActiveCommunityResultDto syncRes = await inFlight;
      expect(syncRes.status.connectivity, equals(SyncConnectivityState.online));

      await drainFuture;
      expect(facade.inFlightFfiOpsForTest, equals(0));
      expect(facade.isDisposedForTest, isTrue);

      // Idempotent second disposeAndDrain()
      await facade.disposeAndDrain();
      expect(facade.isDisposedForTest, isTrue);
    });

    test(
        'Live Rust host-dylib + real Worker Isolate M2.2 FFI round-trip (repo-local sandbox, 0 /tmp, 0 sleeps, inviteCodeUtf8 zeroization)',
        () async {
      final String sandboxRoot = _allocateM22TestSandboxDir('neg_m22_07_ffi');
      final String dbPath =
          '$sandboxRoot${Platform.pathSeparator}kijiji_m22.db';

      final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openTestHarness(
        initialEpochSeconds: 1700000000,
      );
      try {
        final Uint8List msk = _deterministicM22Msk();
        final NativeStorageInitResult initRes = facade.configureNativeStorage(
          storageRootDir: sandboxRoot,
          dbPath: dbPath,
          masterStorageKeyBytes: msk,
          traceId: 'm22-ffi-init',
        );
        expect(msk.every((int b) => b == 0), isTrue);
        expect(initRes.success, isTrue);

        // User-chosen 6-digit Spend PIN provisioning through AppRuntimeFacade.provisionSovereignAccount
        expect(facade.provisionSovereignAccount('123').success, isFalse);
        final WalletOperationResult prov =
            facade.provisionSovereignAccount('246810');
        expect(prov.success, isTrue);
        expect(prov.invoiceOrReceipt, isNotNull);
        expect(prov.invoiceOrReceipt!.length, equals(64));

        // 1. querySyncStatus works cleanly on native runtime
        final SyncStatusDto status = await facade.querySyncStatus();
        expect(status.revokedOrClosed, isFalse);
        expect(status.pendingOutboxCount, equals(0));

        // 2. fetchCommunityNip11Preview over real Worker Isolate rejects insecure http:// fail-closed
        await expectLater(
          facade.fetchCommunityNip11Preview('http://insecure.example'),
          throwsA(isA<RuntimeCommandException>()),
        );

        // 3. joinCommunityLive over real Worker Isolate + TransferableTypedData zeroizes inviteCodeUtf8!
        final Uint8List inviteBytes = Uint8List.fromList(
          utf8.encode('inv_20260000000000000000000000000002'),
        );
        final JoinCommunityLiveResultDto joined =
            await facade.joinCommunityLive(
          relayUrl: 'wss://kilifi.circular.example',
          inviteCodeUtf8: inviteBytes,
        );
        expect(
          inviteBytes.every((int b) => b == 0),
          isTrue,
          reason: 'joinCommunityLive MUST zeroize inviteCodeUtf8 in finally',
        );
        expect(joined.relayUrl, equals('wss://kilifi.circular.example'));
        expect(joined.communityId, isNotEmpty);

        // 4. Blossom path-traversal upload & B-1 origin-override fetch reject fail-closed over Worker Isolate
        await expectLater(
          facade.uploadBlossomImageFile(
            stagedFilePath: '../escape.jpg',
            mime: 'image/jpeg',
          ),
          throwsA(isA<RuntimeCommandException>()),
        );
        await expectLater(
          facade.fetchBlossomImageFile(
            sha256: 'a' * 64,
            storageClass: 'B-1',
            blossomUrl: 'https://evil.example',
          ),
          throwsA(isA<RuntimeCommandException>()),
        );

        // 5. syncActiveCommunity & flushOutbox execute cleanly across Worker Isolate
        try {
          final SyncActiveCommunityResultDto syncRes =
              await facade.syncActiveCommunity();
          expect(syncRes.status.pendingOutboxCount, greaterThanOrEqualTo(0));
        } on RuntimeCommandException catch (err) {
          expect(
            err.errorCode,
            anyOf(equals('RELAY_UNREACHABLE'), equals('KEYSTORE_UNAVAILABLE')),
          );
        }

        try {
          final FlushOutboxResultDto flushRes = await facade.flushOutbox();
          expect(flushRes.remainingCount, greaterThanOrEqualTo(0));
        } on RuntimeCommandException catch (err) {
          expect(
            err.errorCode,
            anyOf(equals('RELAY_UNREACHABLE'), equals('KEYSTORE_UNAVAILABLE')),
          );
        }
      } finally {
        await facade.disposeAndDrain();
      }
      expect(facade.isDisposedForTest, isTrue);
    });
  });
}
