/// Milestone 2 · Slice M2.3 Deterministic Offline Verification Suite (`ARCH-M2S3-001` §8).
///
/// Covers T2, T4, T5, T6, and T7 strictly offline with injected clock & zero real network/BT I/O.

import 'dart:io' show Directory, File, FileSystemEntity;
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/receipt_printer/receipt_printer_service.dart';
import 'package:project_communty_app/application/screen_security_controller.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/bitcoin_amount_sheet.dart';
import 'package:project_communty_app/presentation/screens/profiles_settings_sheet.dart';
import 'package:project_communty_app/presentation/screens/wallet_receipt_sheet.dart';
import 'package:project_communty_app/presentation/theme.dart';

class _PairedSuccessTransport implements ReceiptPrinterTransport {
  int printCalls = 0;
  Uint8List? lastBytes;

  @override
  bool get isPrinterPaired => true;

  @override
  Future<ReceiptPrintOutcome> sendEscposBytes(Uint8List bytes) async {
    printCalls++;
    lastBytes = Uint8List.fromList(bytes);
    return ReceiptPrintOutcome(
      status: ReceiptPrintStatus.printed,
      message: 'Receipt sent to printer.',
      byteLen: bytes.length,
    );
  }
}

class _ThrowingFaultTransport implements ReceiptPrinterTransport {
  @override
  bool get isPrinterPaired => true;

  @override
  Future<ReceiptPrintOutcome> sendEscposBytes(Uint8List bytes) async {
    throw StateError('Simulated BluetoothDisconnected / PaperOut fault');
  }
}

class _RecordingScreenSecurityTransport implements ScreenSecurityTransport {
  final List<bool> calls = <bool>[];

  @override
  Future<void> setFlagSecure(bool enabled) async {
    calls.add(enabled);
  }
}

void main() {
  group('T2: Single Swappable Platform Domain (INV-M23-06) & Dual-Active Alias', () {
    test(
        'Static guard: zero hardcoded platform domain literals in lib/presentation/** or rust_ffi_runtime_facade.dart',
        () {
      final RegExp forbidden = RegExp(
        r'rindingvijk\.com|getkijiji\.com|kijiji\.app|joinkijiji\.com',
        caseSensitive: false,
      );
      final List<String> violations = <String>[];

      void scanFile(File file) {
        final List<String> lines = file.readAsLinesSync();
        for (int i = 0; i < lines.length; i++) {
          final String trimmed = lines[i].trimLeft();
          if (trimmed.startsWith('//')) continue;
          if (forbidden.hasMatch(lines[i])) {
            violations.add('${file.path}:${i + 1}: ${lines[i].trim()}');
          }
        }
      }

      final Directory presDir = Directory('lib/presentation');
      expect(presDir.existsSync(), isTrue);
      for (final FileSystemEntity e in presDir.listSync(recursive: true)) {
        if (e is File && e.path.endsWith('.dart')) {
          scanFile(e);
        }
      }

      final File ffiFile = File('lib/application/rust_ffi_runtime_facade.dart');
      expect(ffiFile.existsSync(), isTrue);
      scanFile(ffiFile);

      expect(violations, isEmpty, reason: 'Hardcoded platform domains: $violations');
    });

    test('Swapping platformLnurlDomain dynamically updates permanent domain detection & Shop alias requires Shop PIN', () {
      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        isMerchantOrStaff: true,
        platformLnurlDomain: 'future.kijiji.org',
      );
      expect(facade.platformLnurlDomain, equals('future.kijiji.org'));
      expect(
        AppRuntimeFacade.isPermanentPlatformLnurlAddress(
          'grace@future.kijiji.org',
          platformDomain: facade.platformLnurlDomain,
        ),
        isTrue,
      );
      expect(
        AppRuntimeFacade.isPermanentPlatformLnurlAddress(
          'grace@rindingvijk.com',
          platformDomain: facade.platformLnurlDomain,
        ),
        isFalse,
      );

      // Switch to Kilifi (Mode A/B alias domain) and test Shop alias switch PIN enforcement
      facade.joinCommunityWithInvite(
        relayUrl: 'wss://kilifi.circular.example',
        inviteCode: 'KIJIJI-KILIFI-2026',
      );
      facade.switchActiveCommunity('kilifi_circular');
      expect(facade.optionalCommunityAliasDomain, equals('kilifi.circular.example'));

      final ProfileOperationResult shopBlocked = facade.claimCommunityLnurlAlias(
        slot: ProfileSlot.shop,
        handle: 'mamagrace',
        setActive: true,
      );
      expect(shopBlocked.success, isFalse);
      expect(shopBlocked.errorCode, equals('PIN_LOCKED_COOLDOWN'));

      expect(facade.unlockShopSpendPin('998877').success, isTrue);
      final ProfileOperationResult shopClaimed = facade.claimCommunityLnurlAlias(
        slot: ProfileSlot.shop,
        handle: 'mamagrace',
        setActive: true,
      );
      expect(shopClaimed.success, isTrue);
      expect(shopClaimed.lud16, equals('mamagrace@kilifi.circular.example'));
      expect(shopClaimed.profile?.permanentLud16, equals('mamagrace@future.kijiji.org'));
      expect(shopClaimed.profile?.payoutTargetChangedRecently, isTrue);
    });
  });

  group('T4: Primary Spark Fiat Rates, INT-04 Bands, Ring Buffer & Currency Prefs', () {
    test('Ring buffer enforces 24-point cap, 300s cadence, null delta on <2 samples & allowlist', () {
      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        isLiveCommunityMode: true,
        satsPerFiatMajorX100: 1000,
        rateFetchedAtUnix: 1700000000,
        nowUnix: 1700000000,
      );
      expect(facade.rateHistory, isEmpty);
      expect(facade.rateDeltaBps, isNull);

      // 1st sample -> still < 2 points -> rateDeltaBps MUST be null
      facade.refreshFiatRates();
      expect(facade.rateHistory.length, equals(1));
      expect(facade.rateDeltaBps, isNull);

      // Within 300s -> deduplicated (no spam)
      facade.nowUnix += 120;
      facade.refreshFiatRates();
      expect(facade.rateHistory.length, equals(1));

      // After >= 300s with higher BTC price (fewer sats per fiat major: 1000 -> 950)
      facade.nowUnix += 200;
      facade.satsPerFiatMajorX100 = 950;
      facade.refreshFiatRates();
      expect(facade.rateHistory.length, equals(2));
      expect(facade.rateDeltaBps, equals(((1000 - 950) * 10000) ~/ 950));

      // Fill past 24 points -> FIFO cap at 24
      for (int i = 0; i < 30; i++) {
        facade.nowUnix += 400;
        facade.refreshFiatRates();
      }
      expect(facade.rateHistory.length, equals(24));

      // Reject unknown currency override fail-closed
      final WalletOperationResult badCcy =
          facade.configureFiatPreferences('DOGE');
      expect(badCcy.success, isFalse);
      expect(badCcy.errorCode, equals('EXCHANGE_RATE_UNAVAILABLE'));

      // SATS_ONLY suppresses fiat cleanly
      expect(facade.configureFiatPreferences('SATS_ONLY').success, isTrue);
      expect(facade.fiatDisplaySuppressedByUser, isTrue);
      expect(facade.loadHomeSnapshot().fiatMajorFor1000Sats, isNull);
      expect(facade.rateDeltaBps, isNull);
    });

    testWidgets('Home Rate card shows clean price-only view when <2 points, calm Sats only, amber >60m & hard >24h', (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      // A. < 2 points: price-only view, zero fake +2.4%, zero synthetic sparkline
      final FakeAppRuntimeFacade priceOnlyFacade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        isLiveCommunityMode: true,
        isMerchantOrStaff: false,
        satsPerFiatMajorX100: 1000,
        rateFetchedAtUnix: 1700000000,
        nowUnix: 1700000300,
        initialRateHistory: const <RateHistoryPoint>[
          RateHistoryPoint(timestampUnix: 1700000000, satsPerFiatMajorX100: 1000),
        ],
      );
      await tester.pumpWidget(SovereignCommunityApp(facade: priceOnlyFacade));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('home_rate_price_only_view')), findsOneWidget);
      expect(find.byKey(const Key('home_rate_sparkline')), findsNothing);
      expect(find.byKey(const Key('home_rate_delta_pill')), findsNothing);
      expect(find.text('+2.4%'), findsNothing);
      expect(find.byKey(const Key('price_fiat_ltr')), findsOneWidget);

      // B. User SATS_ONLY preference -> calm "Sats only" with zero stale error banner
      priceOnlyFacade.configureFiatPreferences('SATS_ONLY');
      await tester.pumpWidget(SovereignCommunityApp(facade: priceOnlyFacade));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('home_rate_sats_only_user_pref')), findsOneWidget);
      expect(find.text('Sats only'), findsOneWidget);
      expect(find.byKey(const Key('price_sats_only_24h_banner')), findsNothing);

      // C. Stale > 60m amber warning & > 24h hard sats-only suppression
      priceOnlyFacade.configureFiatPreferences(null);
      priceOnlyFacade.nowUnix = 1700000000 + 4000; // > 3600s
      await tester.pumpWidget(SovereignCommunityApp(facade: priceOnlyFacade));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('price_stale_amber_banner')), findsOneWidget);

      priceOnlyFacade.nowUnix = 1700000000 + 90000; // > 86400s
      await tester.pumpWidget(SovereignCommunityApp(facade: priceOnlyFacade));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('price_sats_only_24h_banner')), findsOneWidget);
      expect(find.byKey(const Key('price_fiat_ltr')), findsNothing);
    });
  });

  group('T5: Modular Home Tiles & Zero-Plaintext DM Privacy (INV-M23-04)', () {
    test('HomeTilesSnapshot.fromJson forward-compatibly skips unknown tile_kind & strips DM body', () {
      final HomeTilesSnapshot parsed = HomeTilesSnapshot.fromJson(
        <String, dynamic>{
          'now_unix': 1700000300,
          'tiles': <Map<String, dynamic>>[
            <String, dynamic>{
              'tile_kind': 'future_steward_alert_v99',
              'message': 'ignored cleanly',
            },
            <String, dynamic>{
              'tile_kind': 'unread_dms',
              'unread_count': 2,
              'senders': <Map<String, dynamic>>[
                <String, dynamic>{
                  'pubkey_hex64': FakeAppRuntimeFacade.aminaPubkey,
                  'display_name': 'Amina O.',
                  'latest_timestamp_unix': 1700000200,
                },
              ],
            },
          ],
        },
      );
      expect(parsed.tiles.length, equals(1));
      expect(parsed.tiles.first, isA<UnreadDmsHomeTile>());
      final UnreadDmsHomeTile dmTile = parsed.tiles.first as UnreadDmsHomeTile;
      expect(dmTile.unreadCount, equals(2));
      expect(dmTile.senders.first.displayName, equals('Amina O.'));
    });

    testWidgets('Home renders BackupRequired -> disappears on backup, UnreadDms with ZERO DM plaintext, ClockPort 7-day strip & hides empty Classroom', (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      const String secretDmPlaintext = 'TOP_SECRET_PRIVATE_DM_BODY_98765';
      // 1704067200 = 2024-01-01 00:00:00 UTC (Monday, day 1..7 -> zero hardcoded 10..16!)
      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.lockedUnbacked,
        isLiveCommunityMode: true,
        isMerchantOrStaff: false,
        nowUnix: 1704067200,
        rateFetchedAtUnix: 1704067000,
      );
      facade.injectIncomingDmForTest(
        peerPubkey: FakeAppRuntimeFacade.aminaPubkey,
        peerName: 'Amina O.',
        body: secretDmPlaintext,
      );

      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      // 1. Backup Required tile shown while LockedUnbacked
      expect(find.byKey(const Key('home_backup_required_tile')), findsOneWidget);

      // 2. Unread DMs tile shows count + sender name ONLY — STRICTLY ZERO DM body plaintext!
      expect(find.byKey(const Key('home_unread_dms_tile')), findsOneWidget);
      expect(find.text('1 unread'), findsOneWidget);
      expect(find.textContaining('Amina O.'), findsOneWidget);
      expect(find.textContaining(secretDmPlaintext), findsNothing);

      // 3. 7-day Agenda Strip anchored strictly to ClockPort (Jan 1..7, Mon) with calm empty state
      expect(find.byKey(const Key('home_agenda_strip_card')), findsOneWidget);
      expect(find.text('Mon'), findsOneWidget);
      expect(find.text('Sat'), findsNothing);
      expect(find.text('14'), findsNothing);
      expect(find.text('No upcoming events this week'), findsOneWidget);

      // Tapping day 2 updates selection cleanly
      await tester.tap(find.byKey(const Key('home_agenda_day_2')));
      await tester.pumpAndSettle();
      expect(find.text('Wed'), findsOneWidget);

      // 4. Next Classroom Lesson completely hidden when 0 lessons exist in live mode
      expect(find.byKey(const Key('home_classroom_guide_card')), findsNothing);
      expect(find.textContaining('Weekly Sats Savings'), findsNothing);
      expect(find.textContaining('Offline Lesson · 4 min'), findsNothing);

      // 5. Completing backup immediately removes Backup Required tile
      facade.completeDemoBackupUnlock();
      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('home_backup_required_tile')), findsNothing);

      // 6. Tapping Unread DMs tile navigates to Townsquare -> DMs inbox
      await tester.tap(find.byKey(const Key('home_unread_dms_tile')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('townsquare_dms_btn')), findsOneWidget);
      expect(tester.takeException(), isNull);
    });
  });

  group('T6: Wallet Redesign, Personal/Shop Switcher, Paper Receipt & Zero-GPS Printer (NEG-23)', () {
    testWidgets('Tap-to-hide masks balance, Personal/Shop Switcher enforces Sun-Gold + Shop PIN, and Paper Receipt prints safely', (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        isMerchantOrStaff: true,
        hasShopVault: true,
        balanceSats: 120000,
        shopBalanceSats: 45000,
        initialActivities: const <WalletActivityItem>[
          WalletActivityItem(
            id: 'tx_personal_settled',
            title: 'Groceries',
            counterparty: 'amina@rindingvijk.com',
            amountSats: 2100,
            timestampLabel: '5m ago',
            isIncoming: false,
            status: 'SETTLED',
          ),
          WalletActivityItem(
            id: 'tx_personal_pending',
            title: 'Pending Bus Fare',
            counterparty: 'bus@rindingvijk.com',
            amountSats: 500,
            timestampLabel: '2m ago',
            isIncoming: false,
            status: 'PENDING_VERIFICATION',
          ),
          WalletActivityItem(
            id: 'tx_personal_failed',
            title: 'Expired Invoice',
            counterparty: 'mill@rindingvijk.com',
            amountSats: 900,
            timestampLabel: '1m ago',
            isIncoming: false,
            status: 'DEFINITELY_FAILED',
          ),
        ],
      );

      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('dock_tab_wallet')));
      await tester.pumpAndSettle();

      // A. Tap-to-hide privacy toggle directly on balance masks sats & hides fiat
      expect(find.byKey(const Key('wallet_tab_fiat_ltr')), findsOneWidget);
      await tester.tap(find.byKey(const Key('wallet_balance_privacy_toggle')));
      await tester.pumpAndSettle();
      expect(find.text('•••••• sats'), findsOneWidget);
      expect(find.byKey(const Key('wallet_tab_fiat_ltr')), findsNothing);
      // Unmask again
      await tester.tap(find.byKey(const Key('wallet_balance_privacy_toggle')));
      await tester.pumpAndSettle();
      expect(find.text('120,000 sats'), findsOneWidget);

      // B. Lightning Address Copy & QR quick buttons are >= 44x44
      final Size copySize =
          tester.getSize(find.byKey(const Key('wallet_lud16_copy_btn')));
      final Size qrSize =
          tester.getSize(find.byKey(const Key('wallet_lud16_qr_btn')));
      expect(copySize.width, greaterThanOrEqualTo(44));
      expect(copySize.height, greaterThanOrEqualTo(44));
      expect(qrSize.width, greaterThanOrEqualTo(44));
      expect(qrSize.height, greaterThanOrEqualTo(44));

      // C. Decluttered Activity badges: Settled omits pill; Pending & Failed stay visible
      expect(find.byKey(const Key('wallet_activity_status_tx_personal_settled')), findsNothing);
      expect(find.byKey(const Key('wallet_activity_status_tx_personal_pending')), findsOneWidget);
      expect(find.byKey(const Key('wallet_activity_status_tx_personal_failed')), findsOneWidget);

      // D. Tap activity row -> opens Paper Receipt Sheet with Print Receipt fallback
      await tester.tap(find.byKey(const Key('wallet_activity_tx_personal_settled')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('wallet_receipt_sheet')), findsOneWidget);
      expect(find.byKey(const Key('wallet_receipt_paper_card')), findsOneWidget);
      expect(find.text('Settled'), findsOneWidget);
      await tester.tap(find.byKey(const Key('wallet_receipt_print_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('wallet_receipt_print_status')), findsOneWidget);
      expect(
        find.textContaining('No Bluetooth receipt printer paired'),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('wallet_receipt_done_btn')));
      await tester.pumpAndSettle();

      // E. Switch to Shop Wallet -> Sun-Gold #F9C53D header + Dark Espresso ink + SHOP WALLET badge
      await tester.tap(find.byKey(const Key('wallet_slot_shop_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('wallet_active_shop_badge')), findsOneWidget);
      expect(find.text('45,000 sats'), findsOneWidget);
      final ColoredBox headerBox = tester.widget<ColoredBox>(
        find.byKey(const Key('espresso_master_header')),
      );
      expect(headerBox.color, equals(KijijiTokens.surfaceSunGold));
      final Text balText = tester.widget<Text>(
        find.byKey(const Key('wallet_tab_balance_ltr')),
      );
      expect(balText.style?.color, equals(KijijiTokens.surfaceEspresso));

      // F. Outbound Shop Send: Step 1 recipient -> Step 2 displays confirmation banner & requires Shop PIN
      await tester.tap(find.byKey(const Key('wallet_action_send_btn')));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('amount_sheet_recipient_input')),
        'amina@rindingvijk.com',
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('send_step1_continue_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('send_shop_wallet_confirm_banner')), findsOneWidget);
      expect(find.textContaining('Paying from Shop Wallet'), findsOneWidget);

      // Enter amount; CTA stays disabled until shop checkbox is checked
      await tester.tap(find.byKey(const Key('keypad_digit_5')));
      await tester.tap(find.byKey(const Key('keypad_digit_0')));
      await tester.pumpAndSettle();

      // Confirm checkbox -> submit -> triggers Shop Spend PIN gate!
      await tester.ensureVisible(
        find.byKey(const Key('send_shop_wallet_confirm_checkbox')),
      );
      await tester.tap(find.byKey(const Key('send_shop_wallet_confirm_checkbox')));
      await tester.pumpAndSettle();
      await tester.ensureVisible(
        find.byKey(const Key('amount_sheet_primary_cta')),
      );
      await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
      await tester.pumpAndSettle();
      await tester.ensureVisible(
        find.byKey(const Key('amount_sheet_spend_pin_card')),
      );
      expect(find.byKey(const Key('amount_sheet_spend_pin_card')), findsOneWidget);
      expect(find.text('Enter Shop Spend PIN'), findsOneWidget);

      // Unlock Shop Spend PIN via inline 0–9 numpad (`design #2`: input is readOnly) -> debits shopBalanceSats ONLY!
      for (final int d in const <int>[6, 5, 4, 3, 2, 1]) {
        await tester.ensureVisible(find.byKey(Key('pin_numpad_key_$d')));
        await tester.tap(find.byKey(Key('pin_numpad_key_$d')));
      }
      await tester.pump();
      await tester.ensureVisible(
        find.byKey(const Key('amount_sheet_spend_pin_submit_btn')),
      );
      await tester.tap(find.byKey(const Key('amount_sheet_spend_pin_submit_btn')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('amount_sheet_paid_view')), findsOneWidget);
      expect(find.byKey(const Key('wallet_receipt_paper_card')), findsOneWidget);
      expect(facade.shopBalanceSats, lessThan(45000));
      expect(facade.balanceSats, equals(120000));
      expect(tester.takeException(), isNull);
    });

    test('ESC/POS formatter blocks control-byte injection & PII while ReceiptPrinterService handles Web, paired & faults safely', () async {
      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        balanceSats: 80000,
      );

      // 1. Control byte (0x1B ESC) injection -> RECEIPT_PII_VIOLATION
      final FormattedEscposReceiptResult escInjection = facade.formatEscposReceipt(
        const ReceiptDocumentModel(
          shopOrWalletLabel: 'Shop \x1B@ Evil',
          communityName: 'Kijiji Community',
          receiptRefShort: 'ref-1001',
          settledAtUtcBucket: '2026-12-20 12:00 UTC',
          amountSats: 2100,
        ),
      );
      expect(escInjection.success, isFalse);
      expect(escInjection.errorCode, equals('RECEIPT_PII_VIOLATION'));

      // 2. Secret/PII leak (nsec1 / capability token pos_) -> RECEIPT_PII_VIOLATION
      final FormattedEscposReceiptResult piiLeak = facade.formatEscposReceipt(
        const ReceiptDocumentModel(
          shopOrWalletLabel: 'Personal Wallet',
          communityName: 'Kijiji Community',
          receiptRefShort: 'pos_0123456789abcdef0123456789abcdef',
          settledAtUtcBucket: '2026-12-20 12:00 UTC',
          amountSats: 2100,
        ),
      );
      expect(piiLeak.success, isFalse);
      expect(piiLeak.errorCode, equals('RECEIPT_PII_VIOLATION'));

      // 3. Clean receipt with structured public merchant QR -> succeeds
      const ReceiptDocumentModel cleanDoc = ReceiptDocumentModel(
        shopOrWalletLabel: 'Shop · Mama Grace',
        communityName: 'Kijiji Community',
        receiptRefShort: 'tx_1001',
        settledAtUtcBucket: '2026-12-20 12:00 UTC',
        amountSats: 2100,
        fiatCurrency: 'KES',
        fiatMajorLabel: '210',
        publicMerchantQrText: 'mamagrace@rindingvijk.com',
      );
      final FormattedEscposReceiptResult okFmt = facade.formatEscposReceipt(cleanDoc);
      expect(okFmt.success, isTrue);
      expect(okFmt.escposBytes, isNotNull);
      expect(okFmt.escposBytes!.first, equals(0x1B));

      // 4. Web fallback
      final ReceiptPrinterService webPrinter = ReceiptPrinterService(
        facade: facade,
        isWebOverride: true,
      );
      final ReceiptPrintOutcome webOut = await webPrinter.printReceipt(cleanDoc);
      expect(webOut.status, equals(ReceiptPrintStatus.webUnsupported));
      expect(webOut.message, contains('Android'));

      // 5. Paired Classic BT transport succeeds
      final _PairedSuccessTransport paired = _PairedSuccessTransport();
      final ReceiptPrinterService btPrinter = ReceiptPrinterService(
        facade: facade,
        transport: paired,
        isWebOverride: false,
      );
      expect(btPrinter.isPrinterPaired, isTrue);
      final ReceiptPrintOutcome okOut = await btPrinter.printReceipt(cleanDoc);
      expect(okOut.succeeded, isTrue);
      expect(paired.printCalls, equals(1));

      // 6. Printer fault NEVER throws or rolls back settled balance!
      final ReceiptPrinterService faultPrinter = ReceiptPrinterService(
        facade: facade,
        transport: _ThrowingFaultTransport(),
        isWebOverride: false,
      );
      final ReceiptPrintOutcome faultOut = await faultPrinter.printReceipt(cleanDoc);
      expect(faultOut.status, equals(ReceiptPrintStatus.printerFault));
      expect(facade.balanceSats, equals(80000));
    });
  });

  group('T7: Unified Smart Send, Clean Receive & Quick-Zap Default Setting', () {
    test('Smart Send classifies all 5 rails & blocks http://, cross-network & L1 < 546 sats dust', () {
      final FakeAppRuntimeFacade mainnet = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        bitcoinNetwork: 'mainnet',
      );
      final FakeAppRuntimeFacade regtest = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        bitcoinNetwork: 'regtest',
      );

      // 1. BOLT11 with embedded amount
      final SmartSendClassificationResult bolt11 = mainnet.classifyPaymentTarget(
        'lnbc21000n1p0testinvoicepayload000000',
      );
      expect(bolt11.isValid, isTrue);
      expect(bolt11.targetKind, equals(SmartSendTargetKind.bolt11));
      expect(bolt11.embeddedAmountSats, equals(2100));

      // Cross-network regtest BOLT11 rejected on mainnet
      expect(
        mainnet.classifyPaymentTarget('lnbcrt21000n1p0testinvoicepayload').isValid,
        isFalse,
      );
      expect(
        regtest.classifyPaymentTarget('lnbcrt21000n1p0testinvoicepayload').isValid,
        isTrue,
      );

      // 2. Lightning Address
      final SmartSendClassificationResult lud16 =
          mainnet.classifyPaymentTarget('grace@rindingvijk.com');
      expect(lud16.isValid, isTrue);
      expect(lud16.targetKind, equals(SmartSendTargetKind.lightningAddress));

      // 3. HTTPS LNURL accepted; http:// LNURL hard-blocked (`NEG-03`)
      final SmartSendClassificationResult httpsLnurl = mainnet.classifyPaymentTarget(
        'https://pay.community.org/.well-known/lnurlp/grace',
      );
      expect(httpsLnurl.isValid, isTrue);
      expect(httpsLnurl.targetKind, equals(SmartSendTargetKind.lnurlHttps));

      final SmartSendClassificationResult httpBlocked = mainnet.classifyPaymentTarget(
        'http://pay.community.org/.well-known/lnurlp/grace',
      );
      expect(httpBlocked.isValid, isFalse);
      expect(httpBlocked.errorCode, equals('WALLET_PLAINTEXT_HTTP_LNURL_BLOCKED'));

      // 4. Spark Address
      expect(
        mainnet
            .classifyPaymentTarget('spark1qpersonal0kijiji0mainnet00000000001')
            .targetKind,
        equals(SmartSendTargetKind.sparkAddress),
      );
      expect(
        mainnet
            .classifyPaymentTarget('sparkrt1qpersonal0kijiji0regtest0000000001')
            .isValid,
        isFalse,
      );

      // 5. On-Chain Bitcoin L1 + dust rejection (< 546 sats)
      final SmartSendClassificationResult l1 = mainnet.classifyPaymentTarget(
        'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
      );
      expect(l1.isValid, isTrue);
      expect(l1.targetKind, equals(SmartSendTargetKind.bitcoinL1));
      expect(l1.requiresPin, isTrue);

      final WalletOperationResult dustBlocked = mainnet.executeSendPayment(
        'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
        500,
      );
      expect(dustBlocked.success, isFalse);
      expect(dustBlocked.errorCode, equals('WALLET_ONCHAIN_DUST_BELOW_MIN'));

      // Clean Receive Address Decision A2 gate
      final FakeAppRuntimeFacade locked = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.lockedUnbacked,
      );
      expect(
        locked
            .createReceiveAddress(slot: ProfileSlot.personal, rail: 'bitcoin_l1')
            .errorCode,
        equals('WALLET_BACKUP_REQUIRED'),
      );
      final ReceiveAddressResult regL1 = regtest.createReceiveAddress(
        slot: ProfileSlot.personal,
        rail: 'bitcoin_l1',
      );
      expect(regL1.success, isTrue);
      expect(regL1.address, startsWith('bcrt1'));
    });

    testWidgets('Settings -> Wallet updates Fiat Currency & Quick-Zap default with >1000 PIN note while keeping toggle_dock_labels above fold', (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
      );
      expect(facade.quickZapDefaultSats, equals(21));

      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('dock_tab_settings')));
      await tester.pumpAndSettle();

      await tester.scrollUntilVisible(
        find.byKey(const Key('settings_wallet_tile')),
        200,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings_wallet_tile')));
      await tester.pumpAndSettle();

      // Select EUR currency override
      await tester.ensureVisible(find.byKey(const Key('settings_fiat_chip_EUR')));
      await tester.tap(find.byKey(const Key('settings_fiat_chip_EUR')));
      await tester.pumpAndSettle();
      expect(facade.preferredCurrencyOverride, equals('EUR'));
      expect(facade.loadHomeSnapshot().fiatCurrency, equals('EUR'));

      // Select 100 sats preset
      await tester.ensureVisible(
        find.byKey(const Key('settings_quick_zap_chip_100')),
      );
      await tester.tap(find.byKey(const Key('settings_quick_zap_chip_100')));
      await tester.pumpAndSettle();
      expect(facade.quickZapDefaultSats, equals(100));

      // Enter 2500 (> 1,000) -> PIN note appears & persists cleanly
      await tester.ensureVisible(
        find.byKey(const Key('settings_quick_zap_custom_input')),
      );
      await tester.enterText(
        find.byKey(const Key('settings_quick_zap_custom_input')),
        '2500',
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('settings_quick_zap_pin_note')), findsOneWidget);
      expect(
        find.text('Amounts above 1,000 sats require Spend PIN.'),
        findsOneWidget,
      );
      await tester.ensureVisible(
        find.byKey(const Key('settings_quick_zap_save_btn')),
      );
      await tester.tap(find.byKey(const Key('settings_quick_zap_save_btn')));
      await tester.pumpAndSettle();
      expect(facade.quickZapDefaultSats, equals(2500));

      // Bounds check: > 5,000 rejected
      expect(facade.configureQuickZapDefault(5001).success, isFalse);
      expect(facade.configureQuickZapDefault(0).success, isFalse);
      expect(tester.takeException(), isNull);
    });
  });

  group('SEC-M23-02, CR-M23-03, CR-M23-04 & SEC-M23-06 Gate Remediations', () {
    testWidgets(
      'SEC-M23-02: WalletReceiptSheet & BitcoinAmountSheet inline Paid Receipt acquire FLAG_SECURE from AppTab.home and release cleanly on dismiss',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(412, 915);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingScreenSecurityTransport transport =
            _RecordingScreenSecurityTransport();
        final ScreenSecurityController security = ScreenSecurityController(
          transport: transport,
          defaultSecure: false,
        );
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          balanceSats: 80000,
          nowUnix: 1700000000,
          rateFetchedAtUnix: 1700000000 - 300,
        );

        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: security,
            child: SovereignCommunityApp(facade: facade),
          ),
        );
        await tester.pumpAndSettle();

        // Home tab MUST have FLAG_SECURE = false at rest
        expect(security.isFlagSecureExpected, isFalse);

        // 1. Open standalone WalletReceiptSheet from Home context -> FLAG_SECURE == true
        final BuildContext homeCtx =
            tester.element(find.byKey(const Key('dock_tab_home')));
        showWalletReceiptSheet(
          context: homeCtx,
          receipt: const ReceiptDocumentModel(
            shopOrWalletLabel: 'Personal Wallet',
            communityName: 'Kijiji Community',
            receiptRefShort: 'tx_sec_01',
            settledAtUtcBucket: 'Just now',
            amountSats: 500,
            fiatCurrency: 'KES',
            fiatMajorLabel: '50',
          ),
          facade: facade,
        ).ignore();
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('wallet_receipt_sheet')), findsOneWidget);
        expect(security.isFlagSecureExpected, isTrue);

        // Dismiss WalletReceiptSheet -> returns cleanly to false
        await tester.tap(find.byKey(const Key('wallet_receipt_done_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('wallet_receipt_sheet')), findsNothing);
        expect(security.isFlagSecureExpected, isFalse);

        // 2. Open BitcoinAmountSheet(mode: send) from AppTab.home and complete payment ->
        //    inline _buildInlinePaidReceiptView MUST keep FLAG_SECURE == true until dismissed!
        showBitcoinAmountSheet(
          context: homeCtx,
          mode: BitcoinAmountSheetMode.send,
          facade: facade,
          snapshot: facade.loadHomeSnapshot(),
          recipientTarget: 'grace@rindingvijk.com',
          recipientDisplayName: 'Mama Grace',
          initialAmountSats: 250,
        ).ignore();
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('amount_sheet_paid_view')), findsOneWidget);
        expect(security.isFlagSecureExpected, isTrue);

        await tester.tap(find.byKey(const Key('amount_sheet_close_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('amount_sheet_paid_view')), findsNothing);
        expect(security.isFlagSecureExpected, isFalse);
        expect(transport.calls, contains(true));
        expect(transport.calls.last, isFalse);
      },
    );

    testWidgets(
      'CR-M23-03: SATS_ONLY user preference hides fiat cleanly in BitcoinAmountSheet with ZERO >24h stale warning banner',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(412, 915);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          balanceSats: 80000,
          nowUnix: 1700000000,
          rateFetchedAtUnix: 1700000000 - 300,
        );
        expect(facade.configureFiatPreferences('SATS_ONLY').success, isTrue);

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: BitcoinAmountSheet(
                mode: BitcoinAmountSheetMode.send,
                facade: facade,
                snapshot: facade.loadHomeSnapshot(),
                recipientTarget: 'grace@rindingvijk.com',
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('amount_sheet_sats_only_pill')), findsNothing);
        expect(
          find.text('Sats-only safety mode (rate > 24h old)'),
          findsNothing,
        );
      },
    );

    testWidgets(
      'CR-M23-04 & CR-M23-NB-03: EditProfilePage uses platformLnurlDomain suffix, wires optional Community Alias claim & switch, and enforces >=44x44 Copy button',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(412, 915);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          platformLnurlDomain: 'pay.customdomain.org',
        );
        final CommunityOperationResult joined = facade.joinCommunityWithInvite(
          relayUrl: 'wss://kilifi.circular.example',
          inviteCode: 'KIJIJI-KILIFI-2026',
        );
        expect(joined.success, isTrue);
        expect(joined.community, isNotNull);
        expect(
          facade.switchActiveCommunity(joined.community!.id).success,
          isTrue,
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: EditProfilePage(
              facade: facade,
              onStateChanged: () {},
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Suffix uses swappable platformLnurlDomain (NOT community domain)
        final TextField handleField = tester.widget<TextField>(
          find.byKey(const Key('profile_handle_input')),
        );
        expect(
          handleField.decoration?.suffixText,
          equals('@pay.customdomain.org'),
        );

        // Claim permanent handle -> mints @pay.customdomain.org
        await tester.enterText(
          find.byKey(const Key('profile_handle_input')),
          'amina',
        );
        await tester.ensureVisible(
          find.byKey(const Key('profile_reserve_handle_btn')),
        );
        await tester.tap(find.byKey(const Key('profile_reserve_handle_btn')));
        await tester.pumpAndSettle();
        expect(
          facade.loadOwnProfile(isShop: false).lud16,
          equals('amina@pay.customdomain.org'),
        );

        // Copy button tap target >= 44x44
        final Size copySize =
            tester.getSize(find.byKey(const Key('profile_copy_lud16_btn')));
        expect(copySize.width, greaterThanOrEqualTo(44));
        expect(copySize.height, greaterThanOrEqualTo(44));

        // Optional community alias claim + active address switcher
        expect(
          find.byKey(const Key('profile_alias_handle_input')),
          findsOneWidget,
        );
        await tester.enterText(
          find.byKey(const Key('profile_alias_handle_input')),
          'amina.kilifi',
        );
        await tester.ensureVisible(
          find.byKey(const Key('profile_claim_alias_btn')),
        );
        await tester.tap(find.byKey(const Key('profile_claim_alias_btn')));
        await tester.pumpAndSettle();
        expect(
          facade.loadOwnProfile(isShop: false).activeAddressSource,
          equals(ActiveLightningAddressSource.communityAlias),
        );

        // Switch back to Permanent Address via ChoiceChip
        await tester.ensureVisible(
          find.byKey(const Key('profile_select_addr_permanent')),
        );
        await tester.tap(
          find.byKey(const Key('profile_select_addr_permanent')),
        );
        await tester.pumpAndSettle();
        expect(
          facade.loadOwnProfile(isShop: false).activeAddressSource,
          equals(ActiveLightningAddressSource.permanentKijiji),
        );
        expect(
          facade.loadOwnProfile(isShop: false).lud16,
          equals('amina@pay.customdomain.org'),
        );
      },
    );

    test(
      'SEC-M23-06 & CR-M23-NB-01: Receipt validator rejects NWC, mnemonic, GPS & non-public HTTPS QR while transliterating accented Latin to ASCII without stripping ESC control bytes',
      () {
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );

        // Accented Latin transliterates cleanly to printable ASCII
        final FormattedEscposReceiptResult accentedOk =
            facade.formatEscposReceipt(
          const ReceiptDocumentModel(
            shopOrWalletLabel: 'Café · Mama Élodie',
            communityName: 'Kijiji Community',
            receiptRefShort: 'tx_acc_01',
            settledAtUtcBucket: '2026-12-20 12:00 UTC',
            amountSats: 1000,
          ),
        );
        expect(accentedOk.success, isTrue);

        // ESC control byte still rejected fail-closed!
        expect(
          facade
              .formatEscposReceipt(
                const ReceiptDocumentModel(
                  shopOrWalletLabel: 'Cafe \x1B@ Bad',
                  communityName: 'Kijiji Community',
                  receiptRefShort: 'tx_ctl',
                  settledAtUtcBucket: '2026-12-20 12:00 UTC',
                  amountSats: 1000,
                ),
              )
              .errorCode,
          equals('RECEIPT_PII_VIOLATION'),
        );

        // NWC URI, 12-word mnemonic, GPS, and non-public https://localhost rejected!
        for (final ReceiptDocumentModel bad in <ReceiptDocumentModel>[
          const ReceiptDocumentModel(
            shopOrWalletLabel: 'Wallet',
            communityName: 'Kijiji',
            receiptRefShort: 'tx_nwc',
            settledAtUtcBucket: '2026-12-20 12:00 UTC',
            amountSats: 1000,
            thankYouLine: 'nostr+walletconnect://secret',
          ),
          const ReceiptDocumentModel(
            shopOrWalletLabel: 'Wallet',
            communityName: 'Kijiji',
            receiptRefShort: 'tx_mnem',
            settledAtUtcBucket: '2026-12-20 12:00 UTC',
            amountSats: 1000,
            thankYouLine:
                'abandon ability able about above absent absorb abstract absurd abuse access accident',
          ),
          const ReceiptDocumentModel(
            shopOrWalletLabel: 'Wallet',
            communityName: 'Kijiji',
            receiptRefShort: 'tx_gps',
            settledAtUtcBucket: '2026-12-20 12:00 UTC',
            amountSats: 1000,
            thankYouLine: 'Meet at -3.6305, 39.8499',
          ),
          const ReceiptDocumentModel(
            shopOrWalletLabel: 'Wallet',
            communityName: 'Kijiji',
            receiptRefShort: 'tx_qr_local',
            settledAtUtcBucket: '2026-12-20 12:00 UTC',
            amountSats: 1000,
            publicMerchantQrText: 'https://localhost/pay',
          ),
        ]) {
          final FormattedEscposReceiptResult res =
              facade.formatEscposReceipt(bad);
          expect(res.success, isFalse);
          expect(res.errorCode, equals('RECEIPT_PII_VIOLATION'));
        }
      },
    );
  });
}
