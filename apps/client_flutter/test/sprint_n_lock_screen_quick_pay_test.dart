// Deterministic Verification Suite for Sprint N — Lock-Screen Quick Pay
// (Settings opt-in toggle, tonal Receive/Scan shortcuts on SunGold Lock Screen,
// static QR + Personal/Shop switcher, local-currency/sats amount keypad, dynamic
// BOLT11 + LUD-21 polling -> Paid!, Scan-to-Send unlock handoff, 320x640 layout).
//
// Zero network, zero real keys/PII, zero new packages, strictly Tier-3 clean.

import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/runtime_bootstrap.dart';
import 'package:project_communty_app/application/screen_security_controller.dart';
import 'package:project_communty_app/l10n/app_strings.dart';
import 'package:project_communty_app/main.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/bitcoin_amount_sheet.dart';
import 'package:project_communty_app/presentation/screens/locked_session_screen.dart';
import 'package:project_communty_app/presentation/screens/settings_sheets.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/qr_code_view.dart';
import 'package:project_communty_app/presentation/widgets/stift_icon.dart';

class _RecordingSecurityTransport implements ScreenSecurityTransport {
  final List<bool> calls = <bool>[];
  @override
  Future<void> setFlagSecure(bool enabled) async {
    calls.add(enabled);
  }
}

class _QuickPayLifecycleFacade extends FakeAppRuntimeFacade {
  _QuickPayLifecycleFacade({
    bool hasShop = false,
  }) : super(
          configuredSpendPin: '246810',
          walletBackupState: WalletBackupState.active,
          hasShopVault: hasShop,
          isMerchantOrStaff: hasShop,
          shopName: hasShop ? 'Mama Mboga' : 'My Shop',
        );

  bool lockedAndWiped = false;

  @override
  void lockAndWipeWebSession() {
    lockedAndWiped = true;
    super.lockAndWipeWebSession();
  }
}

String _validTestBolt11(int amountSats) {
  return encodeBech32(
    'lnbc${amountSats * 10}n',
    const <int>[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
  );
}

void main() {
  group('Sprint N — Settings Toggle & LockScreenQuickPayConfig Math', () {
    test('LockScreenQuickPayConfig rate freshness, fiat<->sats math, & zero-secret surface', () {
      const int nowUnix = 1700010000;
      const LockScreenQuickPayConfig freshCfg = LockScreenQuickPayConfig(
        enabled: true,
        personalLud16: 'ramon@getkijiji.com',
        shopLud16: 'shop@getkijiji.com',
        shopName: 'Mama Mboga',
        fiatCurrency: 'KES',
        satsPerFiatMajorX100: 1000, // 10 sats per 1 KES
        rateFetchedAtUnix: nowUnix - 600,
        fiatDisplaySuppressedByUser: false,
      );
      expect(freshCfg.hasPersonalAddress, isTrue);
      expect(freshCfg.hasShopAddress, isTrue);
      expect(freshCfg.canShowFiatAmount(nowUnix), isTrue);
      expect(freshCfg.fiatMajorToSats(50), equals(500));
      expect(freshCfg.satsToFiatMajor(500, nowUnix: nowUnix), equals(50));

      // Stale (> 24h) suppresses fiat cleanly
      const LockScreenQuickPayConfig staleCfg = LockScreenQuickPayConfig(
        enabled: true,
        personalLud16: 'ramon@getkijiji.com',
        fiatCurrency: 'KES',
        satsPerFiatMajorX100: 1000,
        rateFetchedAtUnix: nowUnix - 90000,
      );
      expect(staleCfg.canShowFiatAmount(nowUnix), isFalse);
      expect(staleCfg.satsToFiatMajor(500, nowUnix: nowUnix), isNull);

      // User-suppressed SATS_ONLY suppresses fiat cleanly
      const LockScreenQuickPayConfig suppressedCfg = LockScreenQuickPayConfig(
        enabled: true,
        personalLud16: 'ramon@getkijiji.com',
        fiatCurrency: 'KES',
        satsPerFiatMajorX100: 1000,
        rateFetchedAtUnix: nowUnix - 60,
        fiatDisplaySuppressedByUser: true,
      );
      expect(suppressedCfg.canShowFiatAmount(nowUnix), isFalse);
      expect(suppressedCfg.satsToFiatMajor(500, nowUnix: nowUnix), isNull);
    });

    testWidgets(
      'Settings toggle defaults OFF, persists ON/OFF on native, and stays hidden on Web',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade nativeFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        expect(
          nativeFacade.loadSettingsPreferences().lockScreenQuickPayEnabled,
          isFalse,
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: SettingsPrivacySafetySheet(
                facade: nativeFacade,
                snapshot: nativeFacade.loadHomeSnapshot(),
                isWebSurface: false,
                onLockAppRequested: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final Finder switchFinder =
            find.byKey(const Key('settings_lock_screen_quick_pay_switch'));
        await tester.ensureVisible(switchFinder);
        await tester.pumpAndSettle();
        expect(switchFinder, findsOneWidget);
        expect(
          tester.widget<SwitchListTile>(switchFinder).value,
          isFalse,
        );

        // Toggle ON -> persists true
        await tester.tap(switchFinder);
        await tester.pumpAndSettle();
        expect(
          nativeFacade.loadSettingsPreferences().lockScreenQuickPayEnabled,
          isTrue,
        );
        expect(
          tester.widget<SwitchListTile>(switchFinder).value,
          isTrue,
        );

        // Toggle OFF -> persists false
        await tester.tap(switchFinder);
        await tester.pumpAndSettle();
        expect(
          nativeFacade.loadSettingsPreferences().lockScreenQuickPayEnabled,
          isFalse,
        );

        // Web surface MUST NOT display the toggle
        final FakeAppRuntimeFacade webFacade = FakeAppRuntimeFacade(
          isWebSurface: true,
          walletBackupState: WalletBackupState.active,
        );
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: SettingsPrivacySafetySheet(
                facade: webFacade,
                snapshot: webFacade.loadHomeSnapshot(),
                isWebSurface: true,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(switchFinder, findsNothing);
      },
    );
  });

  group('Sprint N — SunGold Lock Screen Quick Receive & Amount/LUD-21 Flow', () {
    testWidgets(
      'Lock Screen hides Receive & Scan when quickPayConfig is null/disabled, shows >=44dp tonal buttons when enabled',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final ScreenSecurityController sec = ScreenSecurityController(
          transport: _RecordingSecurityTransport(),
          defaultSecure: false,
        );
        addTearDown(sec.dispose);

        // 1. Null config -> hidden
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: KijijiLockedSessionScreen(
              onUnlockWithPin: (_) async =>
                  const WalletOperationResult(success: true, message: 'ok'),
              screenSecurity: sec,
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('kijiji_locked_quick_receive_btn')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('kijiji_locked_quick_scan_btn')),
          findsNothing,
        );

        // 2. Disabled config -> hidden
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: KijijiLockedSessionScreen(
              onUnlockWithPin: (_) async =>
                  const WalletOperationResult(success: true, message: 'ok'),
              screenSecurity: sec,
              quickPayConfig: const LockScreenQuickPayConfig(
                enabled: false,
                personalLud16: 'ramon@getkijiji.com',
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('kijiji_locked_quick_receive_btn')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('kijiji_locked_quick_scan_btn')),
          findsNothing,
        );

        // 3. Enabled config -> both visible below Unlock with >= 44x44dp tap targets
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: KijijiLockedSessionScreen(
              onUnlockWithPin: (_) async =>
                  const WalletOperationResult(success: true, message: 'ok'),
              screenSecurity: sec,
              quickPayConfig: const LockScreenQuickPayConfig(
                enabled: true,
                personalLud16: 'ramon@getkijiji.com',
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        final Finder receiveBtn =
            find.byKey(const Key('kijiji_locked_quick_receive_btn'));
        final Finder scanBtn =
            find.byKey(const Key('kijiji_locked_quick_scan_btn'));
        final Finder unlockBtn =
            find.byKey(const Key('kijiji_unlock_submit_btn'));
        expect(receiveBtn, findsOneWidget);
        expect(scanBtn, findsOneWidget);
        expect(
          tester.getRect(receiveBtn).top,
          greaterThan(tester.getRect(unlockBtn).bottom),
        );
        expect(tester.getSize(receiveBtn).height, greaterThanOrEqualTo(44));
        expect(tester.getSize(scanBtn).height, greaterThanOrEqualTo(44));
      },
    );

    testWidgets(
      'Static QR renders Lightning Address, Copy feedback, hides slot switcher for non-merchant, switches Personal/Shop for merchant, & handles missing address',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final ScreenSecurityController sec = ScreenSecurityController(
          transport: _RecordingSecurityTransport(),
          defaultSecure: false,
        );
        addTearDown(sec.dispose);

        // Non-merchant: no Personal/Shop switcher
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: KijijiLockedSessionScreen(
              onUnlockWithPin: (_) async =>
                  const WalletOperationResult(success: true, message: 'ok'),
              screenSecurity: sec,
              quickPayConfig: const LockScreenQuickPayConfig(
                enabled: true,
                personalLud16: 'ramon@getkijiji.com',
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(
          find.byKey(const Key('kijiji_locked_quick_receive_btn')),
        );
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('kijiji_locked_receive_qr_card')),
          findsOneWidget,
        );
        final QrCodeView qr = tester.widget<QrCodeView>(
          find.byType(QrCodeView),
        );
        expect(qr.data, equals('lightning:ramon@getkijiji.com'));
        expect(find.text('ramon@getkijiji.com'), findsOneWidget);
        expect(
          find.byKey(const Key('kijiji_locked_receive_slot_shop')),
          findsNothing,
        );

        // Copy button flips to Copied (with leading StiftIconId.check, zero duplicate ✓) and resets after 2s cleanly
        await tester.tap(
          find.byKey(const Key('kijiji_locked_receive_copy_btn')),
        );
        await tester.pump();
        expect(find.text('Copied'), findsOneWidget);
        expect(find.text('Copied ✓'), findsNothing);
        await tester.pump(const Duration(seconds: 3));
        expect(find.text('Copy Address'), findsOneWidget);

        // Merchant with shopLud16: shows Personal | Shop switcher
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: KijijiLockedSessionScreen(
              key: const ValueKey<String>('merchant_locked'),
              onUnlockWithPin: (_) async =>
                  const WalletOperationResult(success: true, message: 'ok'),
              screenSecurity: sec,
              quickPayConfig: const LockScreenQuickPayConfig(
                enabled: true,
                personalLud16: 'ramon@getkijiji.com',
                shopLud16: 'shop@getkijiji.com',
                shopName: 'Mama Mboga',
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(
          find.byKey(const Key('kijiji_locked_quick_receive_btn')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('kijiji_locked_receive_slot_personal')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('kijiji_locked_receive_slot_shop')),
          findsOneWidget,
        );

        await tester.tap(
          find.byKey(const Key('kijiji_locked_receive_slot_shop')),
        );
        await tester.pumpAndSettle();
        expect(find.text('shop@getkijiji.com'), findsOneWidget);
        expect(
          tester.widget<QrCodeView>(find.byType(QrCodeView)).data,
          equals('lightning:shop@getkijiji.com'),
        );

        // Missing address fallback
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: KijijiLockedSessionScreen(
              key: const ValueKey<String>('no_addr_locked'),
              onUnlockWithPin: (_) async =>
                  const WalletOperationResult(success: true, message: 'ok'),
              screenSecurity: sec,
              quickPayConfig: const LockScreenQuickPayConfig(
                enabled: true,
                personalLud16: null,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const Key('kijiji_locked_quick_receive_btn')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('kijiji_locked_receive_no_address')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('kijiji_locked_receive_set_amount_btn')),
          findsNothing,
        );
      },
    );

    testWidgets(
      'Set Amount starts in local currency (KES), swaps cleanly to sats, requests invoice, polls LUD-21 -> Paid! +500 sats, & cancels timer on dispose',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final ScreenSecurityController sec = ScreenSecurityController(
          transport: _RecordingSecurityTransport(),
          defaultSecure: false,
        );
        addTearDown(sec.dispose);

        final DateTime fakeNow = DateTime.fromMillisecondsSinceEpoch(
          1700010000 * 1000,
          isUtc: true,
        );
        final int nowUnix = fakeNow.millisecondsSinceEpoch ~/ 1000;

        String? requestedLud16;
        int? requestedSats;
        int verifyCalls = 0;
        final String fakeBolt11 = _validTestBolt11(500);

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: KijijiLockedSessionScreen(
              onUnlockWithPin: (_) async =>
                  const WalletOperationResult(success: true, message: 'ok'),
              screenSecurity: sec,
              nowProvider: () => fakeNow,
              quickPayConfig: LockScreenQuickPayConfig(
                enabled: true,
                personalLud16: 'ramon@getkijiji.com',
                fiatCurrency: 'KES',
                satsPerFiatMajorX100: 1000, // 10 sats per 1 KES
                rateFetchedAtUnix: nowUnix - 300,
              ),
              onRequestQuickInvoice: ({
                required String lud16,
                required int amountSats,
              }) async {
                requestedLud16 = lud16;
                requestedSats = amountSats;
                return LockedQuickInvoiceResult(
                  success: true,
                  bolt11: fakeBolt11,
                  verifyUrl: 'https://getkijiji.com/lnurlp/verify/inv123',
                  amountSats: amountSats,
                );
              },
              onVerifyQuickPayment: ({required String verifyUrl}) async {
                verifyCalls++;
                return verifyCalls >= 2;
              },
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Enter Receive -> Set Amount
        await tester.tap(
          find.byKey(const Key('kijiji_locked_quick_receive_btn')),
        );
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const Key('kijiji_locked_receive_set_amount_btn')),
        );
        await tester.pumpAndSettle();

        // Starts in KES!
        expect(find.text('0 KES'), findsOneWidget);
        expect(find.text('≈ 0 sats'), findsOneWidget);
        expect(
          find.byKey(const Key('kijiji_locked_amount_unit_swap_btn')),
          findsOneWidget,
        );

        // Type "50" KES -> ≈ 500 sats
        await tester.tap(find.byKey(const Key('pin_numpad_key_5')));
        await tester.tap(find.byKey(const Key('pin_numpad_key_0')));
        await tester.pump();
        expect(find.text('50 KES'), findsOneWidget);
        expect(find.text('≈ 500 sats'), findsOneWidget);

        // Swap to sats via ⇅ -> 500 sats / ≈ 50 KES
        await tester.tap(
          find.byKey(const Key('kijiji_locked_amount_unit_swap_btn')),
        );
        await tester.pump();
        expect(find.text('500 sats'), findsOneWidget);
        expect(find.text('≈ 50 KES'), findsOneWidget);

        // Create Invoice -> shows dynamic BOLT11 QR + Waiting pill
        await tester.tap(
          find.byKey(const Key('kijiji_locked_create_invoice_btn')),
        );
        await tester.pumpAndSettle();
        expect(requestedLud16, equals('ramon@getkijiji.com'));
        expect(requestedSats, equals(500));
        expect(
          find.byKey(const Key('kijiji_locked_invoice_qr_card')),
          findsOneWidget,
        );
        expect(
          tester.widget<QrCodeView>(find.byType(QrCodeView)).data,
          equals('lightning:$fakeBolt11'),
        );
        expect(
          find.byKey(const Key('kijiji_locked_waiting_payment_pill')),
          findsOneWidget,
        );

        // Poll 1 (2.5s): not settled yet
        await tester.pump(const Duration(milliseconds: 2600));
        expect(verifyCalls, equals(1));
        expect(
          find.byKey(const Key('kijiji_locked_paid_confirmation')),
          findsNothing,
        );

        // Poll 2 (next 2.5s): settled == true -> Paid! +500 sats (ZERO balance/history!)
        await tester.pump(const Duration(milliseconds: 2600));
        await tester.pumpAndSettle();
        expect(verifyCalls, equals(2));
        expect(
          find.byKey(const Key('kijiji_locked_paid_confirmation')),
          findsOneWidget,
        );
        expect(find.text('Paid!'), findsOneWidget);
        expect(find.text('+500 sats'), findsOneWidget);
        expect(find.text('≈ 50 KES'), findsOneWidget);
        expect(find.textContaining('Balance'), findsNothing);

        // Timer stopped after settled
        await tester.pump(const Duration(seconds: 6));
        expect(verifyCalls, equals(2));

        // Verify timer cancels cleanly when unmounted mid-poll
        int midPollCalls = 0;
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: KijijiLockedSessionScreen(
              key: const ValueKey<String>('dispose_poll_test'),
              onUnlockWithPin: (_) async =>
                  const WalletOperationResult(success: true, message: 'ok'),
              screenSecurity: sec,
              nowProvider: () => fakeNow,
              quickPayConfig: LockScreenQuickPayConfig(
                enabled: true,
                personalLud16: 'ramon@getkijiji.com',
                fiatCurrency: 'KES',
                satsPerFiatMajorX100: 1000,
                rateFetchedAtUnix: nowUnix - 10,
              ),
              onRequestQuickInvoice: ({
                required String lud16,
                required int amountSats,
              }) async =>
                  LockedQuickInvoiceResult(
                success: true,
                bolt11: fakeBolt11,
                verifyUrl: 'https://getkijiji.com/lnurlp/verify/inv999',
                amountSats: amountSats,
              ),
              onVerifyQuickPayment: ({required String verifyUrl}) async {
                midPollCalls++;
                return false;
              },
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const Key('kijiji_locked_quick_receive_btn')),
        );
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const Key('kijiji_locked_receive_set_amount_btn')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('pin_numpad_key_5')));
        await tester.pump();
        await tester.tap(
          find.byKey(const Key('kijiji_locked_create_invoice_btn')),
        );
        await tester.pumpAndSettle();
        await tester.pump(const Duration(milliseconds: 2600));
        expect(midPollCalls, equals(1));
        await tester.pumpWidget(const SizedBox.shrink());
        await tester.pump(const Duration(seconds: 8));
        expect(midPollCalls, equals(1));
      },
    );

    testWidgets(
      'Stale (>24h) rate and SATS_ONLY user suppression start in sats and hide unit swap button',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final ScreenSecurityController sec = ScreenSecurityController(
          transport: _RecordingSecurityTransport(),
          defaultSecure: false,
        );
        addTearDown(sec.dispose);

        final DateTime fakeNow = DateTime.fromMillisecondsSinceEpoch(
          1700010000 * 1000,
          isUtc: true,
        );
        final int nowUnix = fakeNow.millisecondsSinceEpoch ~/ 1000;

        for (final LockScreenQuickPayConfig cfg in <LockScreenQuickPayConfig>[
          LockScreenQuickPayConfig(
            enabled: true,
            personalLud16: 'ramon@getkijiji.com',
            fiatCurrency: 'KES',
            satsPerFiatMajorX100: 1000,
            rateFetchedAtUnix: nowUnix - 90000, // > 24h stale
          ),
          LockScreenQuickPayConfig(
            enabled: true,
            personalLud16: 'ramon@getkijiji.com',
            fiatCurrency: 'KES',
            satsPerFiatMajorX100: 1000,
            rateFetchedAtUnix: nowUnix - 60,
            fiatDisplaySuppressedByUser: true,
          ),
        ]) {
          await tester.pumpWidget(
            MaterialApp(
              theme: buildKijijiTheme(),
              home: KijijiLockedSessionScreen(
                key: ValueKey<bool>(cfg.fiatDisplaySuppressedByUser),
                onUnlockWithPin: (_) async =>
                    const WalletOperationResult(success: true, message: 'ok'),
                screenSecurity: sec,
                nowProvider: () => fakeNow,
                quickPayConfig: cfg,
              ),
            ),
          );
          await tester.pumpAndSettle();
          await tester.tap(
            find.byKey(const Key('kijiji_locked_quick_receive_btn')),
          );
          await tester.pumpAndSettle();
          await tester.tap(
            find.byKey(const Key('kijiji_locked_receive_set_amount_btn')),
          );
          await tester.pumpAndSettle();
          expect(find.text('0 sats'), findsOneWidget);
          expect(
            find.byKey(const Key('kijiji_locked_amount_unit_swap_btn')),
            findsNothing,
          );
        }
      },
    );
  });

  group('Sprint N — Scan-to-Send Unlock Handoff & Narrow 320x640 Zero Overflow', () {
    testWidgets(
      'End-to-end KijijiRootBootstrapHost: Lock App captures quick-pay config -> Scan shows preview chip & clears -> Scan + PIN unlock opens pre-filled Send BitcoinAmountSheet once',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final ScreenSecurityController sec = ScreenSecurityController(
          transport: _RecordingSecurityTransport(),
          defaultSecure: false,
        );
        addTearDown(sec.dispose);

        final DateTime fakeNow = DateTime.fromMillisecondsSinceEpoch(
          1700010000 * 1000,
          isUtc: true,
        );

        final _QuickPayLifecycleFacade session1 = _QuickPayLifecycleFacade();
        session1.updateSettingsPreferences(lockScreenQuickPayEnabled: true);
        final _QuickPayLifecycleFacade session2 = _QuickPayLifecycleFacade();
        session2.updateSettingsPreferences(lockScreenQuickPayEnabled: true);

        int scanCalls = 0;

        await tester.pumpWidget(
          KijijiRootBootstrapHost(
            key: const ValueKey<String>('sprint_n_scan_unlock_host'),
            baseUri: Uri.parse('https://app.getkijiji.com/'),
            isWeb: false,
            screenSecurityController: sec,
            nowProvider: () => fakeNow,
            initialResult: RuntimeBootstrapResult.ready(
              facade: session1,
              isNativeAndroidRuntime: true,
              hasPersonalVaultOverride: true,
            ),
            bootstrapLoader: () async => RuntimeBootstrapResult.ready(
              facade: session2,
              isNativeAndroidRuntime: true,
              hasPersonalVaultOverride: true,
            ),
            lockedPaymentQrScanner: () async {
              scanCalls++;
              return QrScanResult(
                status: QrScanStatus.success,
                payload: 'mama@getkijiji.com',
              );
            },
          ),
        );
        await tester.pumpAndSettle();

        // Trigger Lock App from Settings -> Privacy & Safety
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

        expect(session1.lockedAndWiped, isTrue);
        expect(find.byType(KijijiLockedSessionScreen), findsOneWidget);
        expect(
          find.byKey(const Key('kijiji_locked_quick_receive_btn')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('kijiji_locked_quick_scan_btn')),
          findsOneWidget,
        );

        // Tap Scan -> preview chip renders above PIN dots
        await tester.tap(find.byKey(const Key('kijiji_locked_quick_scan_btn')));
        await tester.pumpAndSettle();
        expect(scanCalls, equals(1));
        expect(
          find.byKey(const Key('kijiji_locked_scan_preview_chip')),
          findsOneWidget,
        );
        expect(find.text('mama@getkijiji.com'), findsOneWidget);

        // Tap × -> clears chip cleanly
        await tester.tap(
          find.byKey(const Key('kijiji_locked_scan_preview_clear_btn')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('kijiji_locked_scan_preview_chip')),
          findsNothing,
        );

        // Tap Scan again -> unlock with PIN 246810 -> opens pre-filled Send sheet!
        await tester.tap(find.byKey(const Key('kijiji_locked_quick_scan_btn')));
        await tester.pumpAndSettle();
        expect(scanCalls, equals(2));

        for (final int d in <int>[2, 4, 6, 8, 1, 0]) {
          await tester.tap(find.byKey(Key('pin_numpad_key_$d')));
          await tester.pump();
        }
        await tester.tap(find.byKey(const Key('kijiji_unlock_submit_btn')));
        await tester.pumpAndSettle();

        expect(find.byType(SovereignCommunityApp), findsOneWidget);
        expect(find.byType(BitcoinAmountSheet), findsOneWidget);
        expect(find.byKey(const Key('send_step2_amount_flow')), findsOneWidget);
        expect(
          find.byKey(const Key('send_step2_recipient_chip')),
          findsOneWidget,
        );
        expect(find.text('mama@getkijiji.com'), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Narrow 320x640 viewport renders Unlock, Static QR, Amount Keypad, Invoice QR, and Paid views with 0px overflow & KijijiStiftIcon only',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(320, 640);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final ScreenSecurityController sec = ScreenSecurityController(
          transport: _RecordingSecurityTransport(),
          defaultSecure: false,
        );
        addTearDown(sec.dispose);

        final DateTime fakeNow = DateTime.fromMillisecondsSinceEpoch(
          1700010000 * 1000,
          isUtc: true,
        );
        final int nowUnix = fakeNow.millisecondsSinceEpoch ~/ 1000;
        final String fakeBolt11 = _validTestBolt11(250);

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: KijijiLockedSessionScreen(
              onUnlockWithPin: (_) async =>
                  const WalletOperationResult(success: true, message: 'ok'),
              screenSecurity: sec,
              nowProvider: () => fakeNow,
              quickPayConfig: LockScreenQuickPayConfig(
                enabled: true,
                personalLud16: 'ramon@getkijiji.com',
                shopLud16: 'shop@getkijiji.com',
                shopName: 'Mama Mboga',
                fiatCurrency: 'KES',
                satsPerFiatMajorX100: 1000,
                rateFetchedAtUnix: nowUnix - 120,
              ),
              onRequestQuickInvoice: ({
                required String lud16,
                required int amountSats,
              }) async =>
                  LockedQuickInvoiceResult(
                success: true,
                bolt11: fakeBolt11,
                verifyUrl: 'https://getkijiji.com/lnurlp/verify/narrow1',
                amountSats: amountSats,
              ),
              onVerifyQuickPayment: ({required String verifyUrl}) async => true,
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byType(KijijiStiftIcon), findsWidgets);
        expect(tester.takeException(), isNull);

        // Static QR at 320x640
        await tester.ensureVisible(
          find.byKey(const Key('kijiji_locked_quick_receive_btn')),
        );
        await tester.tap(
          find.byKey(const Key('kijiji_locked_quick_receive_btn')),
        );
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);

        // Amount Keypad at 320x640
        await tester.ensureVisible(
          find.byKey(const Key('kijiji_locked_receive_set_amount_btn')),
        );
        await tester.tap(
          find.byKey(const Key('kijiji_locked_receive_set_amount_btn')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('pin_numpad_key_2')));
        await tester.tap(find.byKey(const Key('pin_numpad_key_5')));
        await tester.pump();
        expect(tester.takeException(), isNull);

        // Invoice QR at 320x640
        await tester.ensureVisible(
          find.byKey(const Key('kijiji_locked_create_invoice_btn')),
        );
        await tester.tap(
          find.byKey(const Key('kijiji_locked_create_invoice_btn')),
        );
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);

        // Paid view at 320x640
        await tester.pump(const Duration(milliseconds: 2600));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('kijiji_locked_paid_confirmation')),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
      },
    );

    test('All Sprint N AppStrings keys exist across all 4 locales (en/fr/sw/ur)', () {
      const List<String> keys = <String>[
        'settings_quick_pay_title',
        'settings_quick_pay_subtitle',
        'quick_pay_receive_cta',
        'quick_pay_scan_cta',
        'quick_pay_back_to_unlock',
        'quick_pay_slot_personal',
        'quick_pay_slot_shop',
        'quick_pay_copy_address',
        'quick_pay_copied',
        'quick_pay_set_amount',
        'quick_pay_no_address_hint',
        'quick_pay_back_to_qr',
        'quick_pay_swap_unit',
        'quick_pay_create_invoice',
        'quick_pay_creating_invoice',
        'quick_pay_new_amount',
        'quick_pay_clear_amount',
        'quick_pay_copy_invoice',
        'quick_pay_waiting_payment',
        'quick_pay_paid_title',
        'quick_pay_new_payment',
        'quick_pay_back_unlock_btn',
        'quick_pay_scan_ready_prefix',
        'quick_pay_clear_scan',
      ];
      for (final String key in keys) {
        for (final AppLanguage lang in AppLanguage.values) {
          final String val = AppStrings.t(lang, key);
          expect(val, isNot(equals(key)), reason: 'Missing $lang/$key');
          expect(val.trim(), isNotEmpty);
        }
      }
      // CR-SN-NB1: WALLET_OFFLINE maps to connectivity/unreachable copy in all 4 locales
      for (final AppLanguage lang in AppLanguage.values) {
        expect(
          friendlyWalletErrorMessage(lang, 'WALLET_OFFLINE'),
          equals(AppStrings.t(lang, 'err_wallet_ssp_unreachable')),
        );
      }
    });

    testWidgets(
      'Sprint N Round-2 Polish: AAA surfaceEspresso spinners, PopScope back navigation, 5-min waiting pill timeout, & LOW-SN-01/02 scan sanitization & clear-on-fail',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final ScreenSecurityController sec = ScreenSecurityController(
          transport: _RecordingSecurityTransport(),
          defaultSecure: false,
        );
        addTearDown(sec.dispose);

        DateTime fakeNow = DateTime.fromMillisecondsSinceEpoch(
          1700010000 * 1000,
          isUtc: true,
        );
        final int baseUnix = fakeNow.millisecondsSinceEpoch ~/ 1000;
        final String fakeBolt11 = _validTestBolt11(500);

        final Completer<WalletOperationResult> unlockCompleter =
            Completer<WalletOperationResult>();
        final Completer<LockedQuickInvoiceResult> invoiceCompleter =
            Completer<LockedQuickInvoiceResult>();
        int scanStep = 0;

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: KijijiLockedSessionScreen(
              onUnlockWithPin: (_) => unlockCompleter.future,
              screenSecurity: sec,
              nowProvider: () => fakeNow,
              quickPayConfig: LockScreenQuickPayConfig(
                enabled: true,
                personalLud16: 'ramon@getkijiji.com',
                fiatCurrency: 'KES',
                satsPerFiatMajorX100: 1000,
                rateFetchedAtUnix: baseUnix - 60,
              ),
              onScanPaymentQr: () async {
                scanStep++;
                if (scanStep == 1) {
                  // LOW-SN-01: Non-payment phishing URL injected by scanner MUST fail closed!
                  return QrScanResult(
                    status: QrScanStatus.success,
                    payload: 'https://evil.example/phish',
                  );
                }
                return QrScanResult(
                  status: QrScanStatus.success,
                  payload: 'mama@getkijiji.com',
                );
              },
              onRequestQuickInvoice: ({
                required String lud16,
                required int amountSats,
              }) =>
                  invoiceCompleter.future,
              onVerifyQuickPayment: ({required String verifyUrl}) async => false,
            ),
          ),
        );
        await tester.pumpAndSettle();

        // 1. LOW-SN-01: Injected https:// URL is rejected by QrScannerBridge.sanitizePayloadForMode
        await tester.tap(find.byKey(const Key('kijiji_locked_quick_scan_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('kijiji_locked_scan_preview_chip')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('kijiji_unlock_error_banner')),
          findsOneWidget,
        );

        // 2. Valid scan sets preview chip; Unlock shows AAA surfaceEspresso spinner while in-flight;
        //    failed unlock clears pending scanned target (LOW-SN-02)!
        await tester.tap(find.byKey(const Key('kijiji_locked_quick_scan_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('kijiji_locked_scan_preview_chip')),
          findsOneWidget,
        );
        for (final int d in <int>[1, 2, 3, 4]) {
          await tester.tap(find.byKey(Key('pin_numpad_key_$d')));
          await tester.pump();
        }
        await tester.tap(find.byKey(const Key('kijiji_unlock_submit_btn')));
        await tester.pump();
        final CircularProgressIndicator unlockSpinner =
            tester.widget<CircularProgressIndicator>(
          find.byType(CircularProgressIndicator),
        );
        expect(unlockSpinner.color, equals(KijijiTokens.surfaceEspresso));

        unlockCompleter.complete(
          const WalletOperationResult(
            success: false,
            errorCode: 'PIN_LOCKED_COOLDOWN',
            message: 'Wrong PIN',
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('kijiji_locked_scan_preview_chip')),
          findsNothing,
        );

        // 3. Receive -> Set Amount -> Create Invoice shows AAA surfaceEspresso spinner while in-flight
        await tester.tap(
          find.byKey(const Key('kijiji_locked_quick_receive_btn')),
        );
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const Key('kijiji_locked_receive_set_amount_btn')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('pin_numpad_key_5')));
        await tester.tap(find.byKey(const Key('pin_numpad_key_0')));
        await tester.pump();
        await tester.tap(
          find.byKey(const Key('kijiji_locked_create_invoice_btn')),
        );
        await tester.pump();
        final CircularProgressIndicator invSpinner =
            tester.widget<CircularProgressIndicator>(
          find.byType(CircularProgressIndicator),
        );
        expect(invSpinner.color, equals(KijijiTokens.surfaceEspresso));

        invoiceCompleter.complete(
          LockedQuickInvoiceResult(
            success: true,
            bolt11: fakeBolt11,
            verifyUrl: 'https://getkijiji.com/lnurlp/verify/timeout1',
            amountSats: 500,
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('kijiji_locked_waiting_payment_pill')),
          findsOneWidget,
        );

        // 4. CR-SN-NB3: After 5-min timeout, waiting pill hides cleanly!
        fakeNow = fakeNow.add(const Duration(minutes: 6));
        await tester.pump(const Duration(milliseconds: 2600));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('kijiji_locked_waiting_payment_pill')),
          findsNothing,
        );

        // 5. CR-SN-NB4: PopScope system Back steps Invoice QR -> Static QR -> Unlock!
        await tester.binding.handlePopRoute();
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('kijiji_locked_receive_qr_card')),
          findsOneWidget,
        );
        await tester.binding.handlePopRoute();
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('kijiji_unlock_submit_btn')),
          findsOneWidget,
        );
      },
    );
  });
}
