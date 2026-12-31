// Deterministic Verification Suite for Sprint M — Mainnet Live Polish:
// - M3: Hide "Bitcoin Mainnet" pill on Mainnet; keep safety badges on Regtest & Offline Preview
// - M2: Durable once-only yellow "Received!" celebration overlay (zero replay on restart / historical sync)
// - M4: Payment sender / counterparty resolution + avatar + copyable address + memo + View Profile link
//
// Zero network, zero real keys/PII, zero new packages, strictly Tier-3 clean.

import 'package:flutter/services.dart' show SystemUiOverlayStyle;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/screen_security_controller.dart';
import 'package:project_communty_app/l10n/app_strings.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/bitcoin_amount_sheet.dart';
import 'package:project_communty_app/presentation/screens/public_profile_sheet.dart';
import 'package:project_communty_app/presentation/screens/wallet_receipt_sheet.dart';
import 'package:project_communty_app/presentation/screens/zap_sheet.dart';
import 'package:project_communty_app/presentation/tabs/wallet_tab.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/blossom_image.dart';
import 'package:project_communty_app/presentation/widgets/payment_received_celebration_overlay.dart';
import 'package:project_communty_app/presentation/widgets/spark_network_badge.dart';
import 'package:project_communty_app/presentation/widgets/wallet_counterparty_resolver.dart';

class _RecordingSecurityTransport implements ScreenSecurityTransport {
  final List<bool> calls = <bool>[];
  @override
  Future<void> setFlagSecure(bool enabled) async {
    calls.add(enabled);
  }
}

class _IncomingSyncTestFacade extends FakeAppRuntimeFacade {
  _IncomingSyncTestFacade({
    super.initialAcknowledgedIncomingPaymentIds,
    super.initialAcknowledgedIncomingWatermarkUnix,
    List<WalletActivityItem>? incomingOnSync,
    List<List<WalletActivityItem>>? syncWaves,
  })  : _syncWaves = syncWaves != null
            ? List<List<WalletActivityItem>>.of(syncWaves)
            : (incomingOnSync != null
                ? <List<WalletActivityItem>>[
                    List<WalletActivityItem>.of(incomingOnSync),
                  ]
                : <List<WalletActivityItem>>[]),
        super(
          walletBackupState: WalletBackupState.active,
          walletBackendMode: 'live_spark_mainnet',
          initialSyncStatus: const SyncStatusDto(
            connectivity: SyncConnectivityState.online,
            activeRelayUrl: 'wss://relay.kijiji.example',
            activeBlossomUrl: 'https://media.kijiji.example',
            pendingOutboxCount: 0,
            revokedOrClosed: false,
            isLiveNetworkEnabled: true,
          ),
        );

  final List<List<WalletActivityItem>> _syncWaves;
  List<WalletActivityItem> _currentSyncedActivities = <WalletActivityItem>[];
  int _waveIndex = 0;

  @override
  List<WalletActivityItem> loadWalletActivities() {
    return List<WalletActivityItem>.unmodifiable(<WalletActivityItem>[
      ..._currentSyncedActivities,
      ...super.loadWalletActivities(),
    ]);
  }

  @override
  Future<HomeSnapshot> syncWalletBalance({
    ProfileSlot slot = ProfileSlot.personal,
  }) async {
    if (_waveIndex < _syncWaves.length) {
      _currentSyncedActivities = List<WalletActivityItem>.of(
        _syncWaves[_waveIndex],
      );
      _waveIndex++;
    }
    return super.syncWalletBalance(slot: slot);
  }
}

void main() {
  group('Sprint M (M3) — Hide "Bitcoin Mainnet" Pill on Mainnet Only', () {
    test('SparkNetworkBadge.shouldDisplay hides Mainnet and keeps Regtest & Offline Preview', () {
      expect(SparkNetworkBadge.shouldDisplay('live_spark_mainnet'), isFalse);
      expect(SparkNetworkBadge.shouldDisplay(' LIVE_SPARK_MAINNET '), isFalse);
      expect(SparkNetworkBadge.shouldDisplay('live_spark_regtest'), isTrue);
      expect(SparkNetworkBadge.shouldDisplay('offline_pilot_preview'), isTrue);
    });

    testWidgets(
      'WalletTabBody, BitcoinAmountSheet (Send & Receive), and ZapSheet hide network pill on live_spark_mainnet and show it on live_spark_regtest & offline_pilot_preview',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        for (final ({String mode, String network, bool expectVisible}) cfg
            in const <({String mode, String network, bool expectVisible})>[
          (
            mode: 'live_spark_mainnet',
            network: 'mainnet',
            expectVisible: false,
          ),
          (
            mode: 'live_spark_regtest',
            network: 'regtest',
            expectVisible: true,
          ),
          (
            mode: 'offline_pilot_preview',
            network: 'mainnet',
            expectVisible: true,
          ),
        ]) {
          final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
            walletBackendMode: cfg.mode,
            bitcoinNetwork: cfg.network,
          );
          final HomeSnapshot snap = facade.loadHomeSnapshot();
          final Matcher expected =
              cfg.expectVisible ? findsOneWidget : findsNothing;

          // 1. WalletTabBody
          await tester.pumpWidget(
            MaterialApp(
              key: ValueKey<String>('wallet_${cfg.mode}'),
              theme: buildKijijiTheme(),
              home: Scaffold(
                body: WalletTabBody(
                  snapshot: snap,
                  language: AppLanguage.en,
                  lockCode: null,
                  activities: const <WalletActivityItem>[],
                  onGoToBackupKit: () {},
                  onOpenReceive: () {},
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();
          expect(
            find.byKey(const Key('wallet_backend_mode_pill')),
            expected,
            reason: 'WalletTabBody mode=${cfg.mode}',
          );

          // 2. BitcoinAmountSheet (Send)
          await tester.pumpWidget(
            MaterialApp(
              key: ValueKey<String>('send_${cfg.mode}'),
              theme: buildKijijiTheme(),
              home: Scaffold(
                body: BitcoinAmountSheet(
                  mode: BitcoinAmountSheetMode.send,
                  facade: facade,
                  snapshot: snap,
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();
          expect(
            find.byKey(const Key('amount_sheet_network_badge')),
            expected,
            reason: 'BitcoinAmountSheet(send) mode=${cfg.mode}',
          );

          // 3. BitcoinAmountSheet (Receive)
          await tester.pumpWidget(
            MaterialApp(
              key: ValueKey<String>('recv_${cfg.mode}'),
              theme: buildKijijiTheme(),
              home: Scaffold(
                body: BitcoinAmountSheet(
                  mode: BitcoinAmountSheetMode.receive,
                  facade: facade,
                  snapshot: snap,
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();
          expect(
            find.byKey(const Key('amount_sheet_network_badge')),
            expected,
            reason: 'BitcoinAmountSheet(receive) mode=${cfg.mode}',
          );

          // 4. Nip57ZapSheet
          await tester.pumpWidget(
            MaterialApp(
              key: ValueKey<String>('zap_${cfg.mode}'),
              theme: buildKijijiTheme(),
              home: Scaffold(
                body: Nip57ZapSheet(
                  facade: facade,
                  snapshot: snap,
                  recipientName: 'Amina O.',
                  targetPreview: 'amina@getkijiji.com',
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();
          expect(
            find.byKey(const Key('zap_sheet_network_badge')),
            expected,
            reason: 'ZapSheet mode=${cfg.mode}',
          );
          expect(tester.takeException(), isNull);
        }
      },
    );
  });

  group('Sprint M (M2) — Durable Once-Only Yellow Celebration Overlay', () {
    testWidgets(
      'Triggers once for a brand-new incoming payment with resolved sender & memo, persists acknowledgment, and NEVER replays on restart or historical upgrade sync',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final DateTime sessionClock = DateTime.utc(2026, 12, 30, 20, 0, 0);
        final int sessionUnix = sessionClock.millisecondsSinceEpoch ~/ 1000;

        // 1. Fresh incoming payment arrives on sync -> yellow celebration opens ONCE!
        final WalletActivityItem freshIncoming = WalletActivityItem(
          id: 'spark_rx_new_001',
          title: 'Received Bitcoin',
          counterparty: 'Incoming Payment',
          amountSats: 2100,
          timestampLabel: 'Just now',
          isIncoming: true,
          status: 'SETTLED',
          timestampUnix: sessionUnix + 5,
          counterpartyPubkey: FakeAppRuntimeFacade.aminaPubkey,
          counterpartyAddress: 'amina@getkijiji.com',
          memo: 'Fresh mangoes!',
        );

        final _IncomingSyncTestFacade facade1 = _IncomingSyncTestFacade(
          incomingOnSync: <WalletActivityItem>[freshIncoming],
        );

        await tester.pumpWidget(
          SovereignCommunityApp(
            key: const ValueKey<String>('m2_session_1'),
            facade: facade1,
            nowProvider: () => sessionClock,
          ),
        );
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('payment_received_celebration_overlay')),
          findsOneWidget,
        );
        expect(find.text('+2,100 sats'), findsOneWidget);
        expect(find.text('From Amina O.'), findsOneWidget);
        expect(find.text('“Fresh mangoes!”'), findsOneWidget);

        // Persisted durably BEFORE overlay even closes!
        expect(facade1.acknowledgeIncomingPaymentsCallCount, equals(1));
        expect(
          facade1.loadAcknowledgedIncomingPaymentIds(),
          contains('spark_rx_new_001'),
        );
        expect(
          facade1.loadAcknowledgedIncomingWatermarkUnix(),
          equals(sessionUnix + 5),
        );

        await tester.tap(find.byKey(const Key('payment_received_done_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('payment_received_celebration_overlay')),
          findsNothing,
        );

        // 2. Restart with persisted acknowledged IDs & watermark -> NEVER replays!
        final _IncomingSyncTestFacade facadeRestart = _IncomingSyncTestFacade(
          initialAcknowledgedIncomingPaymentIds:
              facade1.loadAcknowledgedIncomingPaymentIds(),
          initialAcknowledgedIncomingWatermarkUnix:
              facade1.loadAcknowledgedIncomingWatermarkUnix(),
          incomingOnSync: <WalletActivityItem>[
            freshIncoming,
            // Also an older payment with a new ID but timestamp <= watermark -> NEVER celebrates!
            WalletActivityItem(
              id: 'spark_rx_older_than_watermark',
              title: 'Received Bitcoin',
              counterparty: 'Incoming Payment',
              amountSats: 900,
              timestampLabel: '2m ago',
              isIncoming: true,
              status: 'SETTLED',
              timestampUnix: sessionUnix,
            ),
          ],
        );

        await tester.pumpWidget(
          SovereignCommunityApp(
            key: const ValueKey<String>('m2_session_restart'),
            facade: facadeRestart,
            nowProvider: () => sessionClock.add(const Duration(minutes: 5)),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('payment_received_celebration_overlay')),
          findsNothing,
        );

        // 3. First-upgrade / wallet-recovery historical sync (no persisted watermark yet,
        //    payment timestamp > 120s before session start) -> baselined & persisted silently!
        final _IncomingSyncTestFacade facadeHistoricalUpgrade =
            _IncomingSyncTestFacade(
          incomingOnSync: <WalletActivityItem>[
            WalletActivityItem(
              id: 'spark_rx_historical_week_ago',
              title: 'Received Bitcoin',
              counterparty: 'Incoming Payment',
              amountSats: 15000,
              timestampLabel: '5d ago',
              isIncoming: true,
              status: 'SETTLED',
              timestampUnix: sessionUnix - 86400,
            ),
          ],
        );

        await tester.pumpWidget(
          SovereignCommunityApp(
            key: const ValueKey<String>('m2_session_historical_upgrade'),
            facade: facadeHistoricalUpgrade,
            nowProvider: () => sessionClock,
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('payment_received_celebration_overlay')),
          findsNothing,
        );
        expect(
          facadeHistoricalUpgrade.loadAcknowledgedIncomingPaymentIds(),
          contains('spark_rx_historical_week_ago'),
        );
        expect(
          facadeHistoricalUpgrade.loadAcknowledgedIncomingWatermarkUnix(),
          equals(sessionUnix - 86400),
        );

        // 4. Generic "Incoming Payment" label is never shown on standalone overlay
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey<String>('m2_generic_sender_check'),
            theme: buildKijijiTheme(),
            home: PaymentReceivedCelebrationOverlay(
              amountSats: 500,
              snapshot: facade1.loadHomeSnapshot(),
              senderLabel: 'Incoming Payment',
              onDone: () {},
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('payment_received_sender_text')),
          findsNothing,
        );
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'CR-SM-B1: DEFINITELY_FAILED and PENDING_VERIFICATION incoming payments do NOT celebrate or prematurely baseline; transitioning PENDING_VERIFICATION -> SETTLED celebrates once and never replays',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        DateTime fakeNow = DateTime.utc(2026, 12, 30, 21, 0, 0);
        final int baseUnix = fakeNow.millisecondsSinceEpoch ~/ 1000;

        // Wave 1: FAILED + PENDING_VERIFICATION incoming rows -> ZERO celebration & ZERO ack!
        // Wave 2: Same pending payment transitions to SETTLED -> celebrates ONCE & persists!
        // Wave 3: Subsequent sync with same SETTLED payment -> NEVER replays!
        final WalletActivityItem failedIncoming = WalletActivityItem(
          id: 'spark_rx_failed_01',
          title: 'Received Bitcoin',
          counterparty: 'Incoming Payment',
          amountSats: 1200,
          timestampLabel: 'Just now',
          isIncoming: true,
          status: 'DEFINITELY_FAILED',
          timestampUnix: baseUnix + 2,
        );
        final WalletActivityItem pendingIncoming = WalletActivityItem(
          id: 'spark_rx_pending_02',
          title: 'Received Bitcoin',
          counterparty: 'Incoming Payment',
          amountSats: 3300,
          timestampLabel: 'Just now',
          isIncoming: true,
          status: 'PENDING_VERIFICATION',
          timestampUnix: baseUnix + 5,
          counterpartyAddress: 'alice@blink.sv',
        );
        final WalletActivityItem settledIncoming = WalletActivityItem(
          id: 'spark_rx_pending_02',
          title: 'Received Bitcoin',
          counterparty: 'Incoming Payment',
          amountSats: 3300,
          timestampLabel: 'Just now',
          isIncoming: true,
          status: 'SETTLED',
          timestampUnix: baseUnix + 5,
          counterpartyAddress: 'alice@blink.sv',
        );

        final _IncomingSyncTestFacade facade = _IncomingSyncTestFacade(
          syncWaves: <List<WalletActivityItem>>[
            <WalletActivityItem>[failedIncoming, pendingIncoming],
            <WalletActivityItem>[failedIncoming, settledIncoming],
            <WalletActivityItem>[failedIncoming, settledIncoming],
          ],
        );

        await tester.pumpWidget(
          SovereignCommunityApp(
            key: const ValueKey<String>('cr_sm_b1_shell'),
            facade: facade,
            nowProvider: () => fakeNow,
          ),
        );
        await tester.pumpAndSettle();

        // After Wave 1: neither FAILED nor PENDING triggered overlay or acknowledgment!
        expect(
          find.byKey(const Key('payment_received_celebration_overlay')),
          findsNothing,
        );
        expect(facade.acknowledgeIncomingPaymentsCallCount, equals(0));
        expect(facade.loadAcknowledgedIncomingPaymentIds(), isEmpty);

        // Advance past 15s auto-sync cooldown & resume -> Wave 2 delivers SETTLED!
        fakeNow = fakeNow.add(const Duration(seconds: 20));
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('payment_received_celebration_overlay')),
          findsOneWidget,
        );
        expect(find.text('+3,300 sats'), findsOneWidget);
        expect(find.text('From alice@blink.sv'), findsOneWidget);
        expect(facade.acknowledgeIncomingPaymentsCallCount, equals(1));
        expect(
          facade.loadAcknowledgedIncomingPaymentIds(),
          equals(<String>{'spark_rx_pending_02'}),
        );

        await tester.tap(find.byKey(const Key('payment_received_done_btn')));
        await tester.pumpAndSettle();

        // Wave 3 resume -> same settled ID MUST NOT replay!
        fakeNow = fakeNow.add(const Duration(seconds: 20));
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('payment_received_celebration_overlay')),
          findsNothing,
        );
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'MED-SM-02 & Design Polish #1: PaymentReceivedCelebrationOverlay acquires/releases FLAG_SECURE, enforces SystemUiOverlayStyle.dark, & never overflows at 2.0x text scale on 320x640',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(320, 640);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingSecurityTransport transport =
            _RecordingSecurityTransport();
        final ScreenSecurityController sec = ScreenSecurityController(
          transport: transport,
          defaultSecure: false,
        );
        addTearDown(sec.dispose);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: MediaQuery(
              data: const MediaQueryData(
                size: Size(320, 640),
                textScaler: TextScaler.linear(2.0),
              ),
              child: PaymentReceivedCelebrationOverlay(
                amountSats: 125000,
                snapshot: facade.loadHomeSnapshot(),
                senderLabel: 'Amina O.',
                senderMemo:
                    'Thank you for the fresh morning bread and solar battery charge!',
                screenSecurity: sec,
                onDone: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(sec.activeSensitiveLocks, equals(1));
        expect(transport.calls, contains(true));
        final AnnotatedRegion<SystemUiOverlayStyle> region = tester.widget(
          find.byKey(const Key('payment_received_overlay_style_region')),
        );
        expect(region.value, equals(SystemUiOverlayStyle.dark));
        expect(tester.takeException(), isNull);

        // Unmount releases FLAG_SECURE cleanly
        await tester.pumpWidget(const SizedBox.shrink());
        await tester.pumpAndSettle();
        expect(sec.activeSensitiveLocks, equals(0));
        expect(transport.calls.last, isFalse);
      },
    );
  });

  group('Sprint M (M4) — Payment Counterparty Resolution, Wallet Rows & Receipt Profile Link', () {
    test('resolveWalletCounterparty matches pubkey, lud16, saved contact, formatted address, & graceful fallback', () {
      const UserProfileModel naomiProfile = UserProfileModel(
        pubkey: FakeAppRuntimeFacade.aminaPubkey,
        isShopProfile: false,
        displayName: 'Naomi K.',
        lud16: 'naomi@getkijiji.com',
        lud16State: Lud16States.activeSparkBound,
        addressRailMode: 'COMMUNITY_SPARK_MANAGED',
        about: 'Neighbor',
      );
      const WalletContactItem savedContact = WalletContactItem(
        id: 'c_juma',
        displayName: 'Juma Hardware',
        roleBadge: 'Merchant',
        lud16: 'juma@blink.sv',
        neighborhoodLabel: 'North Market',
      );

      // 1. Pubkey match
      final ResolvedWalletCounterparty byPubkey = resolveWalletCounterparty(
        const WalletActivityItem(
          id: 'tx1',
          title: 'Received Bitcoin',
          counterparty: 'Incoming Payment',
          amountSats: 1200,
          timestampLabel: '1m ago',
          isIncoming: true,
          counterpartyPubkey: FakeAppRuntimeFacade.aminaPubkey,
          memo: 'Thanks for the bread',
        ),
        knownProfiles: const <UserProfileModel>[naomiProfile],
        walletContacts: const <WalletContactItem>[savedContact],
      );
      expect(byPubkey.matchedProfile?.pubkey, equals(naomiProfile.pubkey));
      expect(byPubkey.displayName, equals('Naomi K.'));
      expect(byPubkey.rawAddress, equals('naomi@getkijiji.com'));
      expect(byPubkey.memo, equals('Thanks for the bread'));

      // 2. Case-insensitive lud16 match
      final ResolvedWalletCounterparty byLud16 = resolveWalletCounterparty(
        const WalletActivityItem(
          id: 'tx2',
          title: 'Paid naomi@getkijiji.com',
          counterparty: 'Outgoing Payment',
          amountSats: 500,
          timestampLabel: '5m ago',
          isIncoming: false,
          counterpartyAddress: 'NAOMI@GETKIJIJI.COM',
        ),
        knownProfiles: const <UserProfileModel>[naomiProfile],
      );
      expect(byLud16.matchedProfile?.pubkey, equals(naomiProfile.pubkey));
      expect(byLud16.displayName, equals('Naomi K.'));

      // 3. Saved WalletContactItem match
      final ResolvedWalletCounterparty byContact = resolveWalletCounterparty(
        const WalletActivityItem(
          id: 'tx3',
          title: 'Sent Bitcoin',
          counterparty: 'Outgoing Payment',
          amountSats: 3000,
          timestampLabel: '10m ago',
          isIncoming: false,
          counterpartyAddress: 'juma@blink.sv',
        ),
        walletContacts: const <WalletContactItem>[savedContact],
      );
      expect(byContact.matchedProfile, isNull);
      expect(byContact.matchedContact?.id, equals('c_juma'));
      expect(byContact.displayName, equals('Juma Hardware'));
      expect(byContact.formattedAddress, equals('juma@blink.sv'));

      // 4. Unmatched external Lightning address & truncated Spark address
      final ResolvedWalletCounterparty externalLn = resolveWalletCounterparty(
        const WalletActivityItem(
          id: 'tx4',
          title: 'Received Bitcoin',
          counterparty: 'Incoming Payment',
          amountSats: 750,
          timestampLabel: '1h ago',
          isIncoming: true,
          counterpartyAddress: 'alice@blink.sv',
        ),
      );
      expect(externalLn.matchedProfile, isNull);
      expect(externalLn.displayName, equals('alice@blink.sv'));
      expect(externalLn.formattedAddress, equals('alice@blink.sv'));

      final ResolvedWalletCounterparty longSpark = resolveWalletCounterparty(
        const WalletActivityItem(
          id: 'tx5',
          title: 'Received Bitcoin',
          counterparty: 'Incoming Payment',
          amountSats: 800,
          timestampLabel: '2h ago',
          isIncoming: true,
          counterpartyAddress: 'spark1q9abcdef0123456789xyz4k2m',
        ),
      );
      expect(longSpark.formattedAddress, equals('spark1q9…4k2m'));
      expect(longSpark.rawAddress, equals('spark1q9abcdef0123456789xyz4k2m'));

      // 5. Unknown sender graceful fallback
      final ResolvedWalletCounterparty unknown = resolveWalletCounterparty(
        const WalletActivityItem(
          id: 'tx6',
          title: 'Received Bitcoin',
          counterparty: 'Incoming Payment',
          amountSats: 100,
          timestampLabel: '3h ago',
          isIncoming: true,
        ),
      );
      expect(unknown.matchedProfile, isNull);
      expect(unknown.hasRealCounterparty, isFalse);
      expect(unknown.displayName, equals('Incoming Payment'));
    });

    testWidgets(
      'WalletTab renders matched profile avatar + name + memo, unmatched address, and tapping opens WalletReceiptSheet with copyable Address, Note & View Profile -> PublicProfileSheet',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final List<WalletActivityItem> seededActivities = <WalletActivityItem>[
          const WalletActivityItem(
            id: 'tx_matched_amina',
            title: 'Received Bitcoin',
            counterparty: 'Incoming Payment',
            amountSats: 4200,
            timestampLabel: '5m ago',
            isIncoming: true,
            status: 'SETTLED',
            timestampUnix: 1700000250,
            counterpartyPubkey: FakeAppRuntimeFacade.aminaPubkey,
            counterpartyAddress: 'amina@getkijiji.com',
            memo: 'Weekly harvest box',
          ),
          const WalletActivityItem(
            id: 'tx_external_alice',
            title: 'Sent Bitcoin',
            counterparty: 'Outgoing Payment',
            amountSats: 1500,
            timestampLabel: '1h ago',
            isIncoming: false,
            status: 'SETTLED',
            timestampUnix: 1700000100,
            counterpartyAddress: 'alice@blink.sv',
          ),
          const WalletActivityItem(
            id: 'tx_spark_unknown',
            title: 'Received Bitcoin',
            counterparty: 'Incoming Payment',
            amountSats: 950,
            timestampLabel: '2h ago',
            isIncoming: true,
            status: 'SETTLED',
            timestampUnix: 1700000050,
            counterpartyAddress: 'spark1q9abcdef0123456789xyz4k2m',
          ),
          const WalletActivityItem(
            id: 'tx_no_sender',
            title: 'Received Bitcoin',
            counterparty: 'Incoming Payment',
            amountSats: 300,
            timestampLabel: '1d ago',
            isIncoming: true,
            status: 'SETTLED',
            timestampUnix: 1699990000,
          ),
        ];

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          walletBackendMode: 'live_spark_mainnet',
          initialActivities: seededActivities,
        );

        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('dock_tab_wallet')));
        await tester.pumpAndSettle();

        // Matched profile row renders avatar, profile name, address, and memo!
        expect(
          find.byKey(const Key('wallet_activity_avatar_tx_matched_amina')),
          findsOneWidget,
        );
        expect(find.text('Amina O.'), findsOneWidget);
        expect(
          find.byKey(const Key('wallet_activity_memo_tx_matched_amina')),
          findsOneWidget,
        );
        expect(find.text('“Weekly harvest box”'), findsOneWidget);

        // Unmatched external LN address & truncated Spark address render cleanly
        expect(find.text('alice@blink.sv · 1h ago'), findsOneWidget);
        expect(find.text('spark1q9…4k2m · 2h ago'), findsOneWidget);

        // Unknown sender falls back cleanly
        expect(find.text('Incoming Payment · 1d ago'), findsOneWidget);

        // Tap matched activity -> opens WalletReceiptSheet with From, Address, Note & View Profile!
        await tester.tap(
          find.byKey(const Key('wallet_activity_tx_matched_amina')),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('wallet_receipt_sheet')), findsOneWidget);
        expect(find.text('Amina O.'), findsWidgets);
        expect(
          find.byKey(const Key('wallet_receipt_counterparty_address')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('wallet_receipt_memo_text')),
          findsOneWidget,
        );
        expect(find.text('Weekly harvest box'), findsOneWidget);
        final Finder viewProfileBtn =
            find.byKey(const Key('wallet_receipt_view_profile_btn'));
        expect(viewProfileBtn, findsOneWidget);
        expect(
          tester.getSize(viewProfileBtn).height,
          greaterThanOrEqualTo(44.0),
        );

        // Thermal ReceiptDocumentModel remains strictly zero-PII (no raw pubkey/memo)
        final ReceiptDocumentModel zeroPiiDoc = buildReceiptDocumentFromActivity(
          activity: seededActivities.first,
          snapshot: facade.loadHomeSnapshot(),
        );
        expect(
          zeroPiiDoc.counterpartyLabel,
          isNot(contains(FakeAppRuntimeFacade.aminaPubkey)),
        );

        // Tapping View Profile closes Receipt Sheet and opens PublicProfileSheet for Amina O.!
        await tester.ensureVisible(viewProfileBtn);
        await tester.pumpAndSettle();
        await tester.tap(viewProfileBtn);
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('wallet_receipt_sheet')), findsNothing);
        expect(find.byType(PublicProfileSheet), findsOneWidget);
        expect(find.text('Amina O.'), findsWidgets);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Design Polish #2 (CR-SM-NB2): WalletTabBody renders KijijiBlossomImage for matched profile with remote pictureUrl',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          walletBackendMode: 'live_spark_mainnet',
          initialSyncStatus: const SyncStatusDto(
            connectivity: SyncConnectivityState.online,
            activeRelayUrl: 'wss://relay.community.org',
            activeBlossomUrl: 'https://media.community.org',
            pendingOutboxCount: 0,
            revokedOrClosed: false,
            isLiveNetworkEnabled: true,
          ),
        );
        const UserProfileModel remoteAvatarPeer = UserProfileModel(
          pubkey: '9999999999999999999999999999999999999999999999999999999999999999',
          isShopProfile: false,
          displayName: 'Baraka M.',
          lud16: 'baraka@getkijiji.com',
          lud16State: Lud16States.activeSparkBound,
          pictureUrl:
              'https://media.community.org/blossom/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
          about: 'Community member',
        );
        const WalletActivityItem tx = WalletActivityItem(
          id: 'tx_remote_avatar',
          title: 'Received Bitcoin',
          counterparty: 'Incoming Payment',
          amountSats: 1800,
          timestampLabel: '2m ago',
          isIncoming: true,
          status: 'SETTLED',
          counterpartyPubkey:
              '9999999999999999999999999999999999999999999999999999999999999999',
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: WalletTabBody(
                snapshot: facade.loadHomeSnapshot(),
                language: AppLanguage.en,
                lockCode: null,
                facade: facade,
                activities: const <WalletActivityItem>[tx],
                knownProfiles: const <UserProfileModel>[remoteAvatarPeer],
                onGoToBackupKit: () {},
                onOpenReceive: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('wallet_activity_network_avatar_tx_remote_avatar')),
          findsOneWidget,
        );
        expect(
          find.descendant(
            of: find.byKey(const Key('wallet_activity_tx_remote_avatar')),
            matching: find.byType(KijijiBlossomImage),
          ),
          findsOneWidget,
        );
        expect(find.text('Baraka M.'), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );

    test('All Sprint M AppStrings keys exist across all 4 locales (en/fr/sw/ur)', () {
      const List<String> keys = <String>[
        'payment_received_from',
        'wallet_receipt_view_profile',
        'wallet_receipt_address',
        'wallet_receipt_note',
        'wallet_receipt_copy_address',
        'wallet_receipt_address_copied',
      ];
      for (final String key in keys) {
        for (final AppLanguage lang in AppLanguage.values) {
          final String val = AppStrings.t(lang, key);
          expect(val, isNot(equals(key)), reason: 'Missing $lang/$key');
          expect(val.trim(), isNotEmpty);
        }
      }
    });
  });
}
