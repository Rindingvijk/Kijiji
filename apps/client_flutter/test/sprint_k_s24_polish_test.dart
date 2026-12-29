// Deterministic Verification Suite for Sprint K — Live Samsung S24+ Hardware Fixes
// (Bugs #1-#7 + Townsquare International "Trending" No-Clip Visual Polish).
//
// Zero network, zero real keys/PII, zero new packages, strictly Tier-3 clean.

import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/services.dart' show SystemUiOverlayStyle;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/runtime_bootstrap.dart';
import 'package:project_communty_app/application/screen_security_controller.dart';
import 'package:project_communty_app/core/security/native_security_channels.dart'
    show BiometricUnlockChannelPayload;
import 'package:project_communty_app/l10n/app_strings.dart';
import 'package:project_communty_app/main.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/bitcoin_amount_sheet.dart';
import 'package:project_communty_app/presentation/screens/communities_relays_sheet.dart';
import 'package:project_communty_app/presentation/screens/group_chat_sheet.dart';
import 'package:project_communty_app/presentation/screens/locked_session_screen.dart';
import 'package:project_communty_app/presentation/screens/private_dms_sheet.dart';
import 'package:project_communty_app/presentation/tabs/home_tab.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/kijiji_pin_numpad.dart';
import 'package:project_communty_app/presentation/widgets/master_chrome.dart';
import 'package:project_communty_app/presentation/widgets/pin_numpad_sheet.dart';

class _RecordingSecurityTransport implements ScreenSecurityTransport {
  final List<bool> calls = <bool>[];
  @override
  Future<void> setFlagSecure(bool enabled) async {
    calls.add(enabled);
  }
}

class _FakeBiometricTransport implements BiometricAuthTransport {
  _FakeBiometricTransport({
    this.enrolled = true,
    this.unlockPayloadBuilder,
    this.hasEnrolledCompleter,
  });

  bool enrolled;
  BiometricUnlockChannelPayload Function()? unlockPayloadBuilder;
  Completer<bool>? hasEnrolledCompleter;
  int unlockCalls = 0;
  int wipeCalls = 0;

  @override
  Future<bool> isBiometricAvailable() async => true;

  @override
  Future<bool> hasEnrolledBiometricPin({required String slot}) async {
    if (hasEnrolledCompleter != null) {
      return hasEnrolledCompleter!.future;
    }
    return enrolled;
  }

  @override
  Future<({bool success, String? errorCode})> enrollBiometricPin({
    required String slot,
    required Uint8List pinBytes,
  }) async {
    enrolled = true;
    return (success: true, errorCode: null);
  }

  @override
  Future<BiometricUnlockChannelPayload> unlockBiometricPin({
    required String slot,
  }) async {
    unlockCalls++;
    if (unlockPayloadBuilder != null) {
      return unlockPayloadBuilder!();
    }
    return BiometricUnlockChannelPayload(
      pinBytes: Uint8List.fromList('246810'.codeUnits),
    );
  }

  @override
  Future<bool> wipeBiometricPin({required String slot}) async {
    wipeCalls++;
    enrolled = false;
    return true;
  }
}

class _SpyLifecycleFacade extends FakeAppRuntimeFacade {
  _SpyLifecycleFacade()
      : super(
          configuredSpendPin: '246810',
          walletBackupState: WalletBackupState.active,
        );

  bool lockedAndWiped = false;
  bool drained = false;

  @override
  void lockAndWipeWebSession() {
    lockedAndWiped = true;
    super.lockAndWipeWebSession();
  }

  @override
  Future<void> disposeAndDrain() async {
    drained = true;
    await super.disposeAndDrain();
  }
}

void main() {
  group('Sprint K Bug #1 — Dock Labels Default OFF & Strict SQLite Persistence', () {
    testWidgets(
      'showDockLabels defaults OFF at 360dp & 412dp, and strictly obeys persisted preference across restarts',
      (WidgetTester tester) async {
        for (final Size vp in const <Size>[Size(360, 800), Size(412, 915)]) {
          tester.view.physicalSize = vp;
          tester.view.devicePixelRatio = 1.0;

          final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
          );
          await tester.pumpWidget(SovereignCommunityApp(facade: facade));
          await tester.pumpAndSettle();

          expect(
            tester
                .widget<FloatingCappuccinoDock>(
                  find.byType(FloatingCappuccinoDock),
                )
                .showLabels,
            isFalse,
            reason: 'Default OFF on ${vp.width}px width',
          );
          expect(facade.loadSettingsPreferences().showDockLabels, isFalse);

          // Explicitly enable -> survives rebuild; explicitly disable -> stays OFF on rebuild!
          facade.updateSettingsPreferences(showDockLabels: true);
          await tester.pumpWidget(const SizedBox.shrink());
          await tester.pumpAndSettle();
          await tester.pumpWidget(SovereignCommunityApp(facade: facade));
          await tester.pumpAndSettle();
          expect(
            tester
                .widget<FloatingCappuccinoDock>(
                  find.byType(FloatingCappuccinoDock),
                )
                .showLabels,
            isTrue,
          );

          facade.updateSettingsPreferences(showDockLabels: false);
          await tester.pumpWidget(const SizedBox.shrink());
          await tester.pumpAndSettle();
          await tester.pumpWidget(SovereignCommunityApp(facade: facade));
          await tester.pumpAndSettle();
          expect(
            tester
                .widget<FloatingCappuccinoDock>(
                  find.byType(FloatingCappuccinoDock),
                )
                .showLabels,
            isFalse,
          );
          expect(tester.takeException(), isNull);
        }
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);
      },
    );
  });

  group('Sprint K Bug #2 — Cold-Start Auto-Lock via lastActiveAtUnix & Auto-Biometric Lock Screen', () {
    testWidgets(
      'Stamps lastActiveAtUnix on pause; cold reopen < autoLockSeconds stays unlocked, >= autoLockSeconds locks & wipes cleanly',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingSecurityTransport secTransport =
            _RecordingSecurityTransport();
        final ScreenSecurityController sec =
            ScreenSecurityController(transport: secTransport);
        addTearDown(sec.dispose);

        // 1. Active session pauses -> stamps lastActiveAtUnix = 1700001000
        DateTime fakeNow =
            DateTime.fromMillisecondsSinceEpoch(1700001000 * 1000, isUtc: true);
        final _SpyLifecycleFacade session1 = _SpyLifecycleFacade();
        session1.updateSettingsPreferences(autoLockSeconds: 300);

        await tester.pumpWidget(
          KijijiRootBootstrapHost(
            baseUri: Uri.parse('https://app.getkijiji.com/'),
            isWeb: false,
            screenSecurityController: sec,
            nowProvider: () => fakeNow,
            initialResult: RuntimeBootstrapResult.ready(
              facade: session1,
              isNativeAndroidRuntime: true,
              hasPersonalVaultOverride: true,
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byType(SovereignCommunityApp), findsOneWidget);

        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
        await tester.pump();
        final int? stampedUnix =
            session1.loadSettingsPreferences().lastActiveAtUnix;
        expect(stampedUnix, equals(1700001000));
        // Simulate fresh cold process relaunch in resumed foreground state
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
        addTearDown(
          () => tester.binding
              .handleAppLifecycleStateChanged(AppLifecycleState.resumed),
        );

        // 2. Cold reopen 120s later (< 300s autoLockSeconds) -> stays unlocked!
        final _SpyLifecycleFacade sessionRecent = _SpyLifecycleFacade();
        sessionRecent.updateSettingsPreferences(
          autoLockSeconds: 300,
          lastActiveAtUnix: stampedUnix,
        );
        fakeNow = DateTime.fromMillisecondsSinceEpoch(
          (stampedUnix! + 120) * 1000,
          isUtc: true,
        );
        await tester.pumpWidget(
          KijijiRootBootstrapHost(
            key: const ValueKey<String>('cold_reopen_recent'),
            baseUri: Uri.parse('https://app.getkijiji.com/'),
            isWeb: false,
            screenSecurityController: sec,
            nowProvider: () => fakeNow,
            bootstrapLoader: () async => RuntimeBootstrapResult.ready(
              facade: sessionRecent,
              isNativeAndroidRuntime: true,
              hasPersonalVaultOverride: true,
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byType(SovereignCommunityApp), findsOneWidget);
        expect(find.byType(KijijiLockedSessionScreen), findsNothing);
        expect(sessionRecent.lockedAndWiped, isFalse);

        // 3. Cold reopen 305s later (>= 300s autoLockSeconds) -> locks & wipes + holds FLAG_SECURE!
        final _SpyLifecycleFacade sessionExpired = _SpyLifecycleFacade();
        sessionExpired.updateSettingsPreferences(
          autoLockSeconds: 300,
          lastActiveAtUnix: stampedUnix,
        );
        final _SpyLifecycleFacade sessionUnlocked = _SpyLifecycleFacade();
        fakeNow = DateTime.fromMillisecondsSinceEpoch(
          (stampedUnix + 305) * 1000,
          isUtc: true,
        );
        int loadCount = 0;
        await tester.pumpWidget(
          KijijiRootBootstrapHost(
            key: const ValueKey<String>('cold_reopen_expired'),
            baseUri: Uri.parse('https://app.getkijiji.com/'),
            isWeb: false,
            screenSecurityController: sec,
            nowProvider: () => fakeNow,
            bootstrapLoader: () async {
              loadCount++;
              return RuntimeBootstrapResult.ready(
                facade: loadCount == 1 ? sessionExpired : sessionUnlocked,
                isNativeAndroidRuntime: true,
                hasPersonalVaultOverride: true,
              );
            },
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byType(KijijiLockedSessionScreen), findsOneWidget);
        expect(sessionExpired.lockedAndWiped, isTrue);
        expect(sessionExpired.drained, isTrue);
        expect(sec.activeSensitiveLocks, greaterThan(0));

        // Manual PIN unlock re-bootstraps, stamps fresh lastActiveAtUnix, and unlocks!
        for (final int d in const <int>[2, 4, 6, 8, 1, 0]) {
          await tester.tap(find.byKey(Key('pin_numpad_key_$d')));
        }
        await tester.pump();
        await tester.tap(find.byKey(const Key('kijiji_unlock_submit_btn')));
        await tester.pumpAndSettle();
        expect(find.byType(SovereignCommunityApp), findsOneWidget);
        expect(
          sessionUnlocked.loadSettingsPreferences().lastActiveAtUnix,
          equals(stampedUnix + 305),
        );
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'KijijiLockedSessionScreen auto-triggers Biometrics once on open, zeroizes PIN bytes, shows Fingerprint key on cancel, & handles BIOMETRIC_INVALIDATED calmly',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 1. Enrolled biometrics -> auto-triggers once on open & passes mutable bytes -> zeroized!
        final _FakeBiometricTransport autoBio = _FakeBiometricTransport(
          enrolled: true,
        );
        final BiometricAuthBridge bridgeAuto =
            BiometricAuthBridge(transport: autoBio);
        Uint8List? observedBytesRef;
        String? decodedPin;
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: KijijiLockedSessionScreen(
              biometricBridge: bridgeAuto,
              onUnlockWithPin: (_) async => const WalletOperationResult(
                success: true,
                message: 'OK',
              ),
              onUnlockWithPinBytes: (Uint8List pinBytes) async {
                observedBytesRef = pinBytes;
                decodedPin = String.fromCharCodes(pinBytes);
                return const WalletOperationResult(
                  success: true,
                  message: 'Unlocked via biometrics',
                );
              },
            ),
          ),
        );
        // Standalone screen keeps spinner active while awaiting parent navigation after bio.success
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 50));
        expect(autoBio.unlockCalls, equals(1));
        expect(decodedPin, equals('246810'));
        expect(observedBytesRef, isNotNull);
        expect(
          observedBytesRef!.every((int b) => b == 0),
          isTrue,
          reason: 'SEC-SJ-01: biometric PIN buffer MUST be zeroized in finally',
        );

        // 2. Cancelled auto-biometric prompt stays quiet (no red error banner) & shows Fingerprint key!
        final _FakeBiometricTransport cancelBio = _FakeBiometricTransport(
          enrolled: true,
          unlockPayloadBuilder: () => BiometricUnlockChannelPayload(
            cancelled: true,
            errorCode: 'BIOMETRIC_CANCELLED',
          ),
        );
        final BiometricAuthBridge bridgeCancel =
            BiometricAuthBridge(transport: cancelBio);
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey<String>('bio_cancel_app'),
            theme: buildKijijiTheme(),
            home: KijijiLockedSessionScreen(
              biometricBridge: bridgeCancel,
              onUnlockWithPin: (_) async => const WalletOperationResult(
                success: true,
                message: 'OK',
              ),
              onUnlockWithPinBytes: (_) async => const WalletOperationResult(
                success: true,
                message: 'OK',
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(cancelBio.unlockCalls, equals(1));
        expect(find.byKey(const Key('kijiji_unlock_error_banner')), findsNothing);
        expect(find.byKey(const Key('pin_numpad_biometric_btn')), findsOneWidget);

        // Tapping bottom-left Fingerprint key re-triggers biometric prompt!
        await tester.tap(find.byKey(const Key('pin_numpad_biometric_btn')));
        await tester.pumpAndSettle();
        expect(cancelBio.unlockCalls, equals(2));

        // 3. BIOMETRIC_INVALIDATED wipes enrollment, hides Fingerprint key, & shows calm banner!
        final _FakeBiometricTransport invBio = _FakeBiometricTransport(
          enrolled: true,
          unlockPayloadBuilder: () => BiometricUnlockChannelPayload(
            errorCode: 'BIOMETRIC_INVALIDATED',
          ),
        );
        final BiometricAuthBridge bridgeInv =
            BiometricAuthBridge(transport: invBio);
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey<String>('bio_inv_app'),
            theme: buildKijijiTheme(),
            home: KijijiLockedSessionScreen(
              biometricBridge: bridgeInv,
              onUnlockWithPin: (_) async => const WalletOperationResult(
                success: true,
                message: 'OK',
              ),
              onUnlockWithPinBytes: (_) async => const WalletOperationResult(
                success: true,
                message: 'OK',
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(invBio.wipeCalls, equals(1));
        expect(find.byKey(const Key('pin_numpad_biometric_btn')), findsNothing);
        expect(
          find.byKey(const Key('kijiji_unlock_biometric_invalidated_banner')),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Sprint K Bugs #3 & #7 — Iconic Full-Screen SunGold Lock Screen & Unified Big Numpad Everywhere', () {
    testWidgets(
      'Lock Screen is full-screen SunGold with dark status icons, Kijiji k emblem, zero slop/TextField, >=64px warm-white keys at 320x640; SpendPinNumpadSheet & BitcoinAmountSheet reuse identical SunGold >=64px numpad',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(320, 640);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 1. Lock Screen (onSunGold) at narrow 320x640
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: KijijiLockedSessionScreen(
              isWebSurface: true,
              onUnlockWithPin: (_) async => const WalletOperationResult(
                success: true,
                message: 'OK',
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        final Scaffold lockScaffold = tester.widget<Scaffold>(
          find.byKey(const Key('kijiji_locked_session_screen')),
        );
        expect(lockScaffold.backgroundColor, equals(KijijiTokens.surfaceSunGold));
        final AnnotatedRegion<SystemUiOverlayStyle> overlay =
            tester.widget<AnnotatedRegion<SystemUiOverlayStyle>>(
          find.byKey(const Key('kijiji_locked_overlay_style_region')),
        );
        expect(overlay.value, equals(SystemUiOverlayStyle.dark));
        expect(find.byKey(const Key('kijiji_locked_k_emblem')), findsOneWidget);
        expect(find.text('Unlock your Kijiji'), findsOneWidget);
        expect(find.textContaining('Screenshots paused'), findsNothing);
        expect(find.byType(TextField), findsNothing);
        final Size lockKey1 = tester.getSize(find.byKey(const Key('pin_numpad_key_1')));
        expect(lockKey1.height, greaterThanOrEqualTo(64.0));
        final Material lockKeyMat = tester.widget<Material>(
          find
              .ancestor(
                of: find.byKey(const Key('pin_numpad_key_1')),
                matching: find.byType(Material),
              )
              .first,
        );
        expect(lockKeyMat.color, equals(KijijiUnifiedPinNumpad.warmWhiteKeyColor));
        expect(tester.takeException(), isNull);

        // 2. SpendPinNumpadSheet (onLightSheet) uses SunGold >=64px keys!
        tester.view.physicalSize = const Size(390, 844);
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey<String>('sheet_numpad_app'),
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: SpendPinNumpadSheet(
                facade: facade,
                allowBiometrics: false,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('kijiji_unified_pin_numpad')), findsOneWidget);
        final Size sheetKey1 =
            tester.getSize(find.byKey(const Key('pin_numpad_key_1')));
        expect(sheetKey1.height, greaterThanOrEqualTo(64.0));
        final Material sheetKeyMat = tester.widget<Material>(
          find
              .ancestor(
                of: find.byKey(const Key('pin_numpad_key_1')),
                matching: find.byType(Material),
              )
              .first,
        );
        expect(sheetKeyMat.color, equals(KijijiTokens.surfaceSunGold));
        expect(tester.takeException(), isNull);

        // 3. BitcoinAmountSheet inline Spend PIN step uses identical SunGold >=64px numpad!
        final FakeAppRuntimeFacade pinReqFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          requirePersonalSpendPin: true,
        );
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey<String>('send_numpad_app'),
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: BitcoinAmountSheet(
                mode: BitcoinAmountSheetMode.send,
                facade: pinReqFacade,
                snapshot: pinReqFacade.loadHomeSnapshot(),
                recipientTarget: 'amina@getkijiji.com',
                initialAmountSats: 1000,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('amount_sheet_spend_pin_card')), findsOneWidget);
        expect(find.byKey(const Key('kijiji_unified_pin_numpad')), findsOneWidget);
        final Size sendKey1 =
            tester.getSize(find.byKey(const Key('pin_numpad_key_1')));
        expect(sendKey1.height, greaterThanOrEqualTo(64.0));
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Sprint K Bug #4 — Single Sleek [1D] Cycle Pill (1D -> 1W -> 1M -> 1Y)', () {
    testWidgets(
      'Home Rate card renders single >=44x44 cycle pill beside delta, cycles 1D->1W->1M->1Y->1D, hides in SATS_ONLY, & has 0px overflow at 320x640',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(320, 640);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: true,
        );
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: HomeTabBody(
                snapshot: facade.loadHomeSnapshot(),
                homeTiles: facade.loadHomeTiles(),
                language: AppLanguage.en,
                connectivity: ConnectivityState.online,
                facade: facade,
                onOpenPos: () {},
                onOpenClassroom: () {},
                onOpenTownsquare: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Zero legacy 3-button bottom row!
        expect(find.byKey(const Key('home_rate_timeframe_row')), findsNothing);
        final Finder pill = find.byKey(const Key('home_rate_timeframe_cycle_pill'));
        expect(pill, findsOneWidget);
        expect(tester.getSize(pill).width, greaterThanOrEqualTo(44.0));
        expect(tester.getSize(pill).height, greaterThanOrEqualTo(44.0));

        // Full cycle: 1D -> 1W -> 1M -> 1Y -> 1D
        expect(find.text('1D'), findsOneWidget);
        for (final String expected in const <String>['1W', '1M', '1Y', '1D']) {
          await tester.tap(pill);
          await tester.pumpAndSettle();
          expect(find.text(expected), findsOneWidget);
        }
        expect(tester.takeException(), isNull);

        // SATS_ONLY hides cycle pill cleanly!
        facade.configureFiatPreferences('SATS_ONLY');
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey<String>('sats_only_rate_app'),
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: HomeTabBody(
                snapshot: facade.loadHomeSnapshot(),
                homeTiles: facade.loadHomeTiles(),
                language: AppLanguage.en,
                connectivity: ConnectivityState.online,
                facade: facade,
                onOpenPos: () {},
                onOpenClassroom: () {},
                onOpenTownsquare: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('home_rate_timeframe_cycle_pill')), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Sprint K Bug #5 & Visual Catch — Clean Header, Connections Outbox & Townsquare "Trending"', () {
    testWidgets(
      'Header hides Public·2 text pill when online, shows subtle offline dot only when offline -> opens Connections with Sync & Outbox; Townsquare International renders "Trending" without clipping "Filter"',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(360, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 1. Online with queued public outbox -> 100% clean header!
        final FakeAppRuntimeFacade onlineQueued = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          initialSyncStatus: const SyncStatusDto(
            connectivity: SyncConnectivityState.online,
            activeRelayUrl: 'wss://relay.kijiji.example',
            activeBlossomUrl: 'https://media.kijiji.example',
            pendingOutboxCount: 2,
            pendingLocalOutboxCount: 0,
            pendingPublicOutboxCount: 2,
            revokedOrClosed: false,
            isLiveNetworkEnabled: true,
          ),
        );
        await tester.pumpWidget(SovereignCommunityApp(facade: onlineQueued));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('kijiji_sync_status_pill')), findsNothing);
        expect(find.byKey(const Key('header_offline_dot_btn')), findsNothing);
        expect(find.text('Public · 2'), findsNothing);

        // 2. Townsquare -> International shows "Trending" (NOT "Trending 48h") & full "Filter" unclipped inside 360x800!
        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('townsquare_scope_international')));
        await tester.pumpAndSettle();
        expect(find.text('Trending'), findsOneWidget);
        expect(find.text('Trending 48h'), findsNothing);
        final Finder trendingFinder =
            find.byKey(const Key('townsquare_intl_filter_trending'));
        final Finder filterFinder =
            find.byKey(const Key('townsquare_intl_filter_sheet_btn'));
        expect(trendingFinder, findsOneWidget);
        expect(filterFinder, findsOneWidget);
        expect(
          tester.getRect(trendingFinder).right,
          lessThanOrEqualTo(360.0),
          reason: 'design Blocker #3: Trending pill MUST NOT clip past 360dp',
        );
        expect(
          tester.getRect(filterFinder).right,
          lessThanOrEqualTo(360.0),
          reason: 'design Blocker #3: Filter pill MUST NOT clip past 360dp',
        );
        expect(tester.takeException(), isNull);

        // 3. Offline -> subtle 44x44 offline dot visible -> tapping opens Settings -> Connections with Sync & Outbox card!
        final FakeAppRuntimeFacade offlineFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          initialSyncStatus: const SyncStatusDto(
            connectivity: SyncConnectivityState.offline,
            activeRelayUrl: 'wss://relay.kijiji.example',
            activeBlossomUrl: 'https://media.kijiji.example',
            pendingOutboxCount: 3,
            pendingLocalOutboxCount: 1,
            pendingPublicOutboxCount: 2,
            revokedOrClosed: false,
            isLiveNetworkEnabled: true,
          ),
        );
        await tester.pumpWidget(
          SovereignCommunityApp(
            key: const ValueKey<String>('offline_dot_shell'),
            facade: offlineFacade,
          ),
        );
        await tester.pumpAndSettle();
        final Finder dot = find.byKey(const Key('header_offline_dot_btn'));
        expect(dot, findsOneWidget);
        expect(tester.getSize(dot).width, greaterThanOrEqualTo(44.0));
        expect(tester.getSize(dot).height, greaterThanOrEqualTo(44.0));
        await tester.tap(dot);
        await tester.pumpAndSettle();
        expect(find.byType(CommunityRelaysPage), findsOneWidget);
        await tester.scrollUntilVisible(
          find.byKey(const Key('connections_sync_outbox_card')),
          220,
          scrollable: find.byType(Scrollable).last,
        );
        expect(find.byKey(const Key('connections_sync_outbox_card')), findsOneWidget);
        expect(
          find.byKey(const Key('connections_inspect_outbox_btn')),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Sprint K Bug #6 — Non-Inverted DM & Group Chat Scroll', () {
    testWidgets(
      'PrivateDmsSheet & GroupChatSheet decouple message ListView(reverse: true) controller from DraggableScrollableSheet header controller so scrolling works naturally without inverting & auto-scrolls to newest on send',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 1. PrivateDmsSheet with 25 messages
        final FakeAppRuntimeFacade dmFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        for (int i = 1; i <= 25; i++) {
          dmFacade.sendPrivateDm(
            recipientPubkey: FakeAppRuntimeFacade.aminaPubkey,
            content: 'DM message line #$i for scroll verification',
            protocol: 'nip17',
          );
        }
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: PrivateDmsSheet(
                facade: dmFacade,
                initialPeerPubkey: FakeAppRuntimeFacade.aminaPubkey,
                onMessageSent: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final SingleChildScrollView dmHeaderScroll =
            tester.widget<SingleChildScrollView>(
          find.byKey(const Key('dm_draggable_header_scroll')),
        );
        final ListView dmMsgList = tester.widget<ListView>(
          find.byKey(const Key('dm_messages_list_view')),
        );
        expect(dmMsgList.reverse, isTrue);
        expect(dmMsgList.controller, isNotNull);
        expect(dmHeaderScroll.controller, isNotNull);
        expect(
          identical(dmMsgList.controller, dmHeaderScroll.controller),
          isFalse,
          reason: 'Bug #6: DM messages MUST use a dedicated ScrollController!',
        );
        // Drag finger DOWN on message list -> scrolls toward older messages (offset increases!)
        expect(dmMsgList.controller!.offset, equals(0.0));
        await tester.drag(
          find.byKey(const Key('dm_messages_list_view')),
          const Offset(0, 300),
        );
        await tester.pumpAndSettle();
        expect(dmMsgList.controller!.offset, greaterThan(0.0));

        // Sending a new DM jumps cleanly back to newest (offset == 0.0)!
        await tester.enterText(
          find.byKey(const Key('dm_message_input')),
          'Newest DM ping!',
        );
        await tester.tap(find.byKey(const Key('dm_send_btn')));
        await tester.pumpAndSettle();
        expect(dmMsgList.controller!.offset, equals(0.0));
        expect(find.text('Newest DM ping!'), findsOneWidget);

        // 2. GroupChatSheet with 25 messages
        final ChatGroupModel group = dmFacade.loadChatGroups().first;
        for (int i = 1; i <= 25; i++) {
          dmFacade.sendGroupChatMessage(
            groupId: group.id,
            content: 'Group message #$i for scroll verification',
          );
        }
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey<String>('group_scroll_app'),
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: GroupChatSheet(
                facade: dmFacade,
                initialGroup: group,
                onStateChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final SingleChildScrollView grpHeaderScroll =
            tester.widget<SingleChildScrollView>(
          find.byKey(const Key('group_draggable_header_scroll')),
        );
        final ListView grpMsgList = tester.widget<ListView>(
          find.byKey(const Key('group_messages_list_view')),
        );
        expect(grpMsgList.reverse, isTrue);
        expect(grpMsgList.controller, isNotNull);
        expect(grpHeaderScroll.controller, isNotNull);
        expect(
          identical(grpMsgList.controller, grpHeaderScroll.controller),
          isFalse,
          reason: 'Bug #6: Group messages MUST use a dedicated ScrollController!',
        );
        expect(grpMsgList.controller!.offset, equals(0.0));
        await tester.drag(
          find.byKey(const Key('group_messages_list_view')),
          const Offset(0, 300),
        );
        await tester.pumpAndSettle();
        expect(grpMsgList.controller!.offset, greaterThan(0.0));

        // Sending a new group message jumps cleanly back to newest (offset == 0.0)!
        await tester.enterText(
          find.byKey(const Key('group_chat_input')),
          'Newest Group ping!',
        );
        await tester.tap(find.byKey(const Key('group_chat_send_btn')));
        await tester.pumpAndSettle();
        expect(grpMsgList.controller!.offset, equals(0.0));
        expect(find.text('Newest Group ping!'), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Sprint K Remediation — SEC-SK-01, CR-SK-B1, & Design Blockers #1–#4', () {
    testWidgets(
      'SEC-SK-01 & CR-SK-B1: Manual Lock App persists expired sentinel (+5s reopen stays locked), _retryBootstrap() enforces elapsed timeout, and clock rollback (> 60s) fails closed',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingSecurityTransport secTransport =
            _RecordingSecurityTransport();
        final ScreenSecurityController sec =
            ScreenSecurityController(transport: secTransport);
        addTearDown(sec.dispose);

        // (a) Manual Lock App persists lastActiveAtUnix == 1 BEFORE wipe -> immediate +5s cold reopen stays locked!
        DateTime fakeNow = DateTime.fromMillisecondsSinceEpoch(
          1700002000 * 1000,
          isUtc: true,
        );
        final _SpyLifecycleFacade liveSession = _SpyLifecycleFacade();
        liveSession.updateSettingsPreferences(autoLockSeconds: 300);

        await tester.pumpWidget(
          KijijiRootBootstrapHost(
            key: const ValueKey<String>('manual_lock_host'),
            baseUri: Uri.parse('https://app.getkijiji.com/'),
            isWeb: false,
            screenSecurityController: sec,
            nowProvider: () => fakeNow,
            initialResult: RuntimeBootstrapResult.ready(
              facade: liveSession,
              isNativeAndroidRuntime: true,
              hasPersonalVaultOverride: true,
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dock_tab_settings')));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const Key('settings_privacy_safety_tile')),
        );
        await tester.pumpAndSettle();
        await tester.ensureVisible(
          find.byKey(const Key('settings_lock_app_btn')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_lock_app_btn')));
        await tester.pumpAndSettle();
        expect(find.byType(KijijiLockedSessionScreen), findsOneWidget);
        expect(liveSession.lockedAndWiped, isTrue);
        expect(
          liveSession.loadSettingsPreferences().lastActiveAtUnix,
          equals(1),
          reason: 'SEC-SK-01: Lock App MUST persist expired sentinel (1)',
        );

        // Immediate cold reopen +5s later with persisted sentinel (even if autoLockSeconds == 0) stays locked!
        fakeNow = DateTime.fromMillisecondsSinceEpoch(
          1700002005 * 1000,
          isUtc: true,
        );
        final _SpyLifecycleFacade reopenAfterManualLock = _SpyLifecycleFacade();
        reopenAfterManualLock.updateSettingsPreferences(
          autoLockSeconds: 0,
          lastActiveAtUnix: 1,
        );
        await tester.pumpWidget(
          KijijiRootBootstrapHost(
            key: const ValueKey<String>('reopen_after_manual_lock'),
            baseUri: Uri.parse('https://app.getkijiji.com/'),
            isWeb: false,
            screenSecurityController: sec,
            nowProvider: () => fakeNow,
            bootstrapLoader: () async => RuntimeBootstrapResult.ready(
              facade: reopenAfterManualLock,
              isNativeAndroidRuntime: true,
              hasPersonalVaultOverride: true,
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byType(KijijiLockedSessionScreen), findsOneWidget);
        expect(find.byType(SovereignCommunityApp), findsNothing);
        expect(reopenAfterManualLock.lockedAndWiped, isTrue);
        expect(reopenAfterManualLock.drained, isTrue);

        // (b) _retryBootstrap() on elapsed timeout fails closed into KijijiLockedSessionScreen!
        int retryAttempt = 0;
        final _SpyLifecycleFacade retryExpiredFacade = _SpyLifecycleFacade();
        retryExpiredFacade.updateSettingsPreferences(
          autoLockSeconds: 300,
          lastActiveAtUnix: 1700001000, // 1005s ago (>= 300s)
        );
        await tester.pumpWidget(
          KijijiRootBootstrapHost(
            key: const ValueKey<String>('retry_bootstrap_expired'),
            baseUri: Uri.parse('https://app.getkijiji.com/'),
            isWeb: false,
            screenSecurityController: sec,
            nowProvider: () => fakeNow,
            bootstrapLoader: () async {
              retryAttempt++;
              if (retryAttempt == 1) {
                return const RuntimeBootstrapResult.failure(
                  errorCode: 'KEYSTORE_UNAVAILABLE',
                  safeMessage: 'Transient keystore busy.',
                );
              }
              return RuntimeBootstrapResult.ready(
                facade: retryExpiredFacade,
                isNativeAndroidRuntime: true,
                hasPersonalVaultOverride: true,
              );
            },
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('runtime_bootstrap_error_screen')),
          findsOneWidget,
        );
        await tester.tap(find.byKey(const Key('runtime_bootstrap_retry_btn')));
        await tester.pumpAndSettle();
        expect(find.byType(KijijiLockedSessionScreen), findsOneWidget);
        expect(find.byType(SovereignCommunityApp), findsNothing);
        expect(retryExpiredFacade.lockedAndWiped, isTrue);
        expect(retryExpiredFacade.drained, isTrue);

        // (c) Clock rollback ((lastActive - nowUnix) > 60) fails closed into KijijiLockedSessionScreen!
        final _SpyLifecycleFacade rollbackFacade = _SpyLifecycleFacade();
        rollbackFacade.updateSettingsPreferences(
          autoLockSeconds: 300,
          lastActiveAtUnix: 1700002005 + 120, // 120s in the future (> 60s skew)
        );
        await tester.pumpWidget(
          KijijiRootBootstrapHost(
            key: const ValueKey<String>('clock_rollback_host'),
            baseUri: Uri.parse('https://app.getkijiji.com/'),
            isWeb: false,
            screenSecurityController: sec,
            nowProvider: () => fakeNow,
            bootstrapLoader: () async => RuntimeBootstrapResult.ready(
              facade: rollbackFacade,
              isNativeAndroidRuntime: true,
              hasPersonalVaultOverride: true,
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byType(KijijiLockedSessionScreen), findsOneWidget);
        expect(rollbackFacade.lockedAndWiped, isTrue);
        expect(rollbackFacade.drained, isTrue);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Design Blockers #1 & #2 & CR-SK-NB3: Shop SunGold offline dot uses statusDanger, Lock Screen disabled CTA & reduced-motion text honor AA/a11y, active PIN typing suppresses late auto-biometrics',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        const SyncStatusDto offlineStatus = SyncStatusDto(
          connectivity: SyncConnectivityState.offline,
          activeRelayUrl: 'wss://relay.kijiji.example',
          activeBlossomUrl: 'https://media.kijiji.example',
          pendingOutboxCount: 1,
          revokedOrClosed: false,
          isLiveNetworkEnabled: true,
        );

        // Blocker #1: Shop SunGold header uses statusDanger dot (NOT SunGold-on-SunGold!)
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: EspressoMasterHeader(
                activeTab: AppTab.wallet,
                snapshot: facade.loadHomeSnapshot(),
                language: AppLanguage.en,
                onNotificationsPressed: () {},
                syncStatus: offlineStatus,
                onTapSyncStatus: () {},
                isShopWalletTheme: true,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        final Container dotContainer = tester.widget<Container>(
          find.byKey(const Key('header_offline_dot_indicator')),
        );
        final BoxDecoration dotDeco = dotContainer.decoration! as BoxDecoration;
        expect(dotDeco.color, equals(KijijiTokens.statusDanger));

        // Blocker #2 + CR-SK-NB3: Lock Screen AA disabled contrast, reduced motion static text,
        // and typing a digit before async biometric probe completes suppresses auto-prompt!
        final Completer<bool> delayedProbe = Completer<bool>();
        final _FakeBiometricTransport lateBio = _FakeBiometricTransport(
          enrolled: true,
          hasEnrolledCompleter: delayedProbe,
        );
        final BiometricAuthBridge lateBridge =
            BiometricAuthBridge(transport: lateBio);
        final Completer<WalletOperationResult> pendingUnlock =
            Completer<WalletOperationResult>();

        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey<String>('lock_a11y_app'),
            theme: buildKijijiTheme(),
            home: MediaQuery(
              data: const MediaQueryData(disableAnimations: true),
              child: KijijiLockedSessionScreen(
                biometricBridge: lateBridge,
                onUnlockWithPin: (_) => pendingUnlock.future,
                onUnlockWithPinBytes: (_) => pendingUnlock.future,
              ),
            ),
          ),
        );
        await tester.pump();

        // Check AA disabled button colors
        final FilledButton submitBtn = tester.widget<FilledButton>(
          find.byKey(const Key('kijiji_unlock_submit_btn')),
        );
        expect(
          submitBtn.style?.backgroundColor?.resolve(<WidgetState>{
            WidgetState.disabled,
          }),
          equals(const Color(0x261E1512)),
        );
        expect(
          submitBtn.style?.foregroundColor?.resolve(<WidgetState>{
            WidgetState.disabled,
          }),
          equals(const Color(0xB31E1512)),
        );

        // User starts entering PIN BEFORE delayed biometric probe resolves -> MUST NOT interrupt!
        await tester.tap(find.byKey(const Key('pin_numpad_key_2')));
        await tester.pump();
        delayedProbe.complete(true);
        await tester.pump();
        expect(
          lateBio.unlockCalls,
          equals(0),
          reason: 'CR-SK-NB3: late biometric probe must not interrupt active PIN entry',
        );

        // Complete 4+ digits and tap Unlock under disableAnimations -> static "Unlocking…" (0 spinners)!
        for (final int d in const <int>[4, 6, 8]) {
          await tester.tap(find.byKey(Key('pin_numpad_key_$d')));
        }
        await tester.pump();
        await tester.tap(find.byKey(const Key('kijiji_unlock_submit_btn')));
        await tester.pump();
        expect(find.text('Unlocking…'), findsOneWidget);
        expect(find.byType(CircularProgressIndicator), findsNothing);
        pendingUnlock.complete(
          const WalletOperationResult(success: true, message: 'OK'),
        );
        await tester.pump();

        // Verify all 4 locales have non-raw translations for the new Sprint K keys
        for (final AppLanguage lang in AppLanguage.values) {
          for (final String key in const <String>[
            'intl_filter_following',
            'intl_filter_discover',
            'intl_filter_trending',
            'pin_digits_entered',
            'unlock_enter_pin_error',
            'unlock_storage_unavailable_error',
          ]) {
            expect(AppStrings.t(lang, key), isNot(equals(key)));
          }
        }
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Design Blocker #4 & CR-SK-NB1: CommunityRelaysPage._syncNow() immediately updates connections_sync_outbox_card from res.status',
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
            pendingLocalOutboxCount: 1,
            pendingPublicOutboxCount: 1,
            revokedOrClosed: false,
            isLiveNetworkEnabled: true,
          ),
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: CommunityRelaysPage(
                facade: facade,
                onCommunityChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.ensureVisible(
          find.byKey(const Key('connections_sync_outbox_card')),
        );
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<Text>(
                find.byKey(const Key('connections_sync_status_text')),
              )
              .data,
          contains('Offline'),
        );

        // Tap Sync Now -> res.status updates card live without reopening Connections!
        await tester.ensureVisible(
          find.byKey(const Key('communities_sync_now_btn')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('communities_sync_now_btn')));
        await tester.pumpAndSettle();

        await tester.ensureVisible(
          find.byKey(const Key('connections_sync_outbox_card')),
        );
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<Text>(
                find.byKey(const Key('connections_sync_status_text')),
              )
              .data,
          contains('Synced'),
        );
        expect(tester.takeException(), isNull);
      },
    );
  });
}
