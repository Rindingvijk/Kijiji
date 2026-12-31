// Fase C (`ADR-0006 §18.3 #4` & `§18.5`) Flutter Wallet, Profiles, Settings &
// Live NIP-57 Zap UX Tests (`DC-FC3-01`..`DC-FC3-08`, `SEC-FC-04`, & Live FC1 FFI).

import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/runtime_bootstrap.dart';
import 'package:project_communty_app/application/rust_ffi_runtime_facade.dart';
import 'package:project_communty_app/application/screen_security_controller.dart';
import 'package:project_communty_app/l10n/app_strings.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/bitcoin_amount_sheet.dart';
import 'package:project_communty_app/presentation/screens/profiles_settings_sheet.dart';
import 'package:project_communty_app/presentation/screens/settings_sheets.dart';
import 'package:project_communty_app/presentation/screens/zap_sheet.dart';
import 'package:project_communty_app/presentation/tabs/settings_tab.dart';
import 'package:project_communty_app/presentation/tabs/townsquare_tab.dart';
import 'package:project_communty_app/presentation/tabs/wallet_tab.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/empty_state_sticker.dart';
import 'package:project_communty_app/presentation/widgets/qr_code_view.dart';
import 'package:project_communty_app/presentation/widgets/spark_network_badge.dart';
import 'package:project_communty_app/presentation/widgets/stift_icon.dart';

class _RecordingSecurityTransport implements ScreenSecurityTransport {
  final List<bool> calls = <bool>[];

  @override
  Future<void> setFlagSecure(bool enabled) async {
    calls.add(enabled);
  }
}

class _TrackingReceiveRailFacade extends FakeAppRuntimeFacade {
  _TrackingReceiveRailFacade()
      : super(
          walletBackupState: WalletBackupState.active,
          bitcoinNetwork: 'regtest',
          walletBackendMode: 'live_spark_regtest',
          liveSparkEnabledOverride: true,
          liveSparkConnectedOverride: true,
        );

  final List<({ProfileSlot slot, String rail})> receiveAddressCalls =
      <({ProfileSlot slot, String rail})>[];

  @override
  ReceiveAddressResult createReceiveAddress({
    required ProfileSlot slot,
    required String rail,
  }) {
    receiveAddressCalls.add((slot: slot, rail: rail));
    return super.createReceiveAddress(slot: slot, rail: rail);
  }
}

class _FeeSpikeRetryFacade extends FakeAppRuntimeFacade {
  _FeeSpikeRetryFacade() : super(walletBackupState: WalletBackupState.active);

  int quoteCalls = 0;
  final List<int?> sentMaxFees = <int?>[];

  @override
  Future<PaymentQuoteResult> preparePaymentQuote({
    ProfileSlot slot = ProfileSlot.personal,
    required String target,
    int? amountSats,
  }) async {
    quoteCalls++;
    final int fee = quoteCalls == 1 ? 100 : 300;
    final int cap = quoteCalls == 1 ? 120 : 360;
    return PaymentQuoteResult(
      success: true,
      message: 'Quote ready.',
      quote: PaymentQuoteModel(
        rail: 'onchain_l1',
        amountSats: amountSats ?? 5000,
        estimatedFeeSats: fee,
        feeRatioBps: ((fee * 10000) ~/ (amountSats ?? 5000)),
        dustExitWarning: false,
        maxFeeSatsDefault: cap,
        l1AddressChunks: const <String>[
          '1Boa',
          'tSLR',
          'HtKN',
          'ngkd',
          'XEeo',
          'bR76',
          'b53L',
          'ETtp',
          'yT',
        ],
        availableBalanceSats: 48200,
        feeIsUpperBoundEstimate: true,
      ),
    );
  }

  @override
  WalletOperationResult executeSendPayment(
    String target,
    int amountSats, {
    String memo = '',
    String? merchantPubkey,
    int? relayPayoutTargetUpdatedAtUnix,
    String? confirmedTargetSha256,
    String? idempotencyKey,
    ProfileSlot slot = ProfileSlot.personal,
    bool confirmedShopWallet = false,
    int? maxFeeSats,
    bool confirmedDustExitWarning = false,
  }) {
    sentMaxFees.add(maxFeeSats);
    if ((maxFeeSats ?? 0) < 300) {
      return const WalletOperationResult(
        success: false,
        errorCode: 'WALLET_FEE_EXCEEDS_CAP',
        message: 'Network fee spiked above approved cap.',
        traceId: 'trace-toctou-spike',
      );
    }
    return super.executeSendPayment(
      target,
      amountSats,
      memo: memo,
      merchantPubkey: merchantPubkey,
      relayPayoutTargetUpdatedAtUnix: relayPayoutTargetUpdatedAtUnix,
      confirmedTargetSha256: confirmedTargetSha256,
      idempotencyKey: idempotencyKey,
      slot: slot,
      confirmedShopWallet: confirmedShopWallet,
      maxFeeSats: maxFeeSats,
      confirmedDustExitWarning: confirmedDustExitWarning,
    );
  }
}

void main() {
  group(
    'DC-FC3-01: 3 Non-Color-Dependent SparkNetworkBadge States & 320px/4-Locale Parity',
    () {
      testWidgets(
        'Renders distinct icon, AA ink (#0A6E63 statusPositiveInk on Mainnet), Semantics, and maxLines: 2 without truncation at 320x640 across en/fr/sw/ur',
        (WidgetTester tester) async {
          tester.view.physicalSize = const Size(320, 640);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(tester.view.resetPhysicalSize);
          addTearDown(tester.view.resetDevicePixelRatio);

          final List<
              (String mode, StiftIconId icon, Color bg, Color fg, String key)>
              cases = <(String, StiftIconId, Color, Color, String)>[
            (
              'offline_pilot_preview',
              StiftIconId.cloudOff,
              KijijiTokens.surfaceCappuccino,
              KijijiTokens.inkPrimary,
              'preview_wallet_badge',
            ),
            (
              'live_spark_regtest',
              StiftIconId.warning,
              KijijiTokens.surfaceSunGold,
              KijijiTokens.surfaceEspresso,
              'testnet_wallet_badge',
            ),
            (
              'live_spark_mainnet',
              StiftIconId.verified,
              KijijiTokens.statusPositiveTint,
              KijijiTokens.statusPositiveInk,
              'mainnet_wallet_badge',
            ),
          ];

          for (final AppLanguage lang in AppLanguage.values) {
            for (final (
              String mode,
              StiftIconId icon,
              Color bg,
              Color fg,
              String labelKey,
            ) in cases) {
              await tester.pumpWidget(
                MaterialApp(
                  theme: buildKijijiTheme(),
                  home: Directionality(
                    textDirection:
                        lang.isRtl ? TextDirection.rtl : TextDirection.ltr,
                    child: Scaffold(
                      body: Padding(
                        padding: const EdgeInsets.all(12),
                        child: SparkNetworkBadge(
                          key: const Key('test_network_badge'),
                          walletBackendMode: mode,
                          language: lang,
                        ),
                      ),
                    ),
                  ),
                ),
              );
              await tester.pumpAndSettle();

              final KijijiStiftIcon stift = tester.widget<KijijiStiftIcon>(
                find.descendant(
                  of: find.byKey(const Key('test_network_badge')),
                  matching: find.byType(KijijiStiftIcon),
                ),
              );
              expect(stift.icon, equals(icon));
              expect(stift.color, equals(fg));

              final Container pill = tester.widget<Container>(
                find.descendant(
                  of: find.byKey(const Key('test_network_badge')),
                  matching: find.byType(Container),
                ),
              );
              expect((pill.decoration! as BoxDecoration).color, equals(bg));

              final Text labelWidget = tester.widget<Text>(
                find.descendant(
                  of: find.byKey(const Key('test_network_badge')),
                  matching: find.byType(Text),
                ),
              );
              expect(labelWidget.data, equals(AppStrings.t(lang, labelKey)));
              expect(labelWidget.style?.color, equals(fg));
              // Strictly forbid low-contrast statusPositive (#0F9F8F) on Mainnet pill!
              if (mode == 'live_spark_mainnet') {
                expect(
                  labelWidget.style?.color,
                  isNot(equals(KijijiTokens.statusPositive)),
                );
                expect(
                  labelWidget.style?.color,
                  equals(KijijiTokens.statusPositiveInk),
                );
              }
              // Zero ellipsis truncation of "(No Value)" on 320px viewports!
              expect(labelWidget.maxLines, equals(2));
              expect(labelWidget.softWrap, isTrue);
              expect(
                labelWidget.overflow,
                isNot(equals(TextOverflow.ellipsis)),
              );

              expect(
                find.descendant(
                  of: find.byKey(const Key('test_network_badge')),
                  matching: find.byType(Semantics),
                ),
                findsAtLeastNWidgets(1),
              );
              expect(tester.takeException(), isNull);
            }
          }
        },
      );

      testWidgets(
        'Regtest badge ("Spark Regtest — Test Sats (No Value)") renders on WalletTabBody, Send sheet, Receive sheet, AND Zap sheet',
        (WidgetTester tester) async {
          tester.view.physicalSize = const Size(390, 844);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(tester.view.resetPhysicalSize);
          addTearDown(tester.view.resetDevicePixelRatio);

          final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
            walletBackendMode: 'live_spark_regtest',
            liveSparkEnabledOverride: true,
            liveSparkConnectedOverride: true,
          );

          // 1. WalletTabBody
          await tester.pumpWidget(SovereignCommunityApp(facade: facade));
          await tester.pumpAndSettle();
          await tester.tap(find.byKey(const Key('dock_tab_wallet')));
          await tester.pumpAndSettle();
          expect(
            find.byKey(const Key('wallet_backend_mode_pill')),
            findsOneWidget,
          );
          expect(
            find.text('Spark Regtest — Test Sats (No Value)'),
            findsOneWidget,
          );

          // 2. Send BitcoinAmountSheet
          await tester.tap(find.byKey(const Key('wallet_action_send_btn')));
          await tester.pumpAndSettle();
          expect(
            find.byKey(const Key('amount_sheet_network_badge')),
            findsOneWidget,
          );
          expect(
            find.descendant(
              of: find.byKey(const Key('amount_sheet_network_badge')),
              matching: find.text('Spark Regtest — Test Sats (No Value)'),
            ),
            findsOneWidget,
          );
          await tester.tap(find.byKey(const Key('amount_sheet_close_btn')));
          await tester.pumpAndSettle();

          // 3. Receive BitcoinAmountSheet
          await tester.tap(find.byKey(const Key('wallet_action_receive_btn')));
          await tester.pumpAndSettle();
          expect(
            find.byKey(const Key('amount_sheet_network_badge')),
            findsOneWidget,
          );
          await tester.tap(find.byKey(const Key('amount_sheet_close_btn')));
          await tester.pumpAndSettle();

          // 4. Nip57ZapSheet
          await tester.pumpWidget(
            MaterialApp(
              theme: buildKijijiTheme(),
              home: Scaffold(
                body: Nip57ZapSheet(
                  facade: facade,
                  snapshot: facade.loadHomeSnapshot(),
                  recipientName: 'Amina Otieno',
                  targetPreview: 'amina@getkijiji.com',
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();
          expect(
            find.byKey(const Key('zap_sheet_network_badge')),
            findsOneWidget,
          );
          expect(
            find.text('Spark Regtest — Test Sats (No Value)'),
            findsOneWidget,
          );
          expect(tester.takeException(), isNull);
        },
      );
    },
  );

  group(
    'DC-FC3-02: Honest Amber SSP Outage Banner, RefreshIndicator & — sats Header',
    () {
      testWidgets(
        'Strictly hidden on LockedUnbacked; visible when unlocked live Spark is unreachable with — sats header, 44x44 Retry -> Retrying…, RefreshIndicator, and paused Send/Zap',
        (WidgetTester tester) async {
          tester.view.physicalSize = const Size(390, 844);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(tester.view.resetPhysicalSize);
          addTearDown(tester.view.resetDevicePixelRatio);

          // A. LockedUnbacked + liveSparkEnabled + disconnected -> ZERO outage banner!
          final FakeAppRuntimeFacade lockedFacade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.lockedUnbacked,
            walletBackendMode: 'live_spark_regtest',
            liveSparkEnabledOverride: true,
            liveSparkConnectedOverride: false,
            initialSparkSyncError: 'WALLET_SSP_UNREACHABLE',
          );
          await tester.pumpWidget(SovereignCommunityApp(facade: lockedFacade));
          await tester.pumpAndSettle();
          await tester.tap(find.byKey(const Key('dock_tab_wallet')));
          await tester.pumpAndSettle();
          expect(find.byKey(const Key('wallet_ssp_outage_banner')), findsNothing);
          expect(find.byKey(const Key('wallet_tab_a2_lock')), findsOneWidget);

          // B. Unlocked + liveSparkEnabled + unreachable -> Honest amber outage banner + — sats header!
          final Completer<HomeSnapshot> syncCompleter =
              Completer<HomeSnapshot>();
          final FakeAppRuntimeFacade outageFacade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
            walletBackendMode: 'live_spark_regtest',
            liveSparkEnabledOverride: true,
            liveSparkConnectedOverride: false,
            initialSparkSyncError: 'WALLET_SSP_UNREACHABLE',
          );
          outageFacade.syncWalletBalanceOverride =
              ({required ProfileSlot slot}) {
            return syncCompleter.future;
          };

          await tester.pumpWidget(SovereignCommunityApp(facade: outageFacade));
          await tester.pumpAndSettle();
          await tester.tap(find.byKey(const Key('dock_tab_wallet')));
          await tester.pumpAndSettle();

          // Header shows "— sats" + "Balance paused" (NOT alarming fake "0 sats"!)
          expect(
            find.byKey(const Key('wallet_tab_balance_paused_label')),
            findsOneWidget,
          );
          expect(find.text('— sats'), findsOneWidget);
          expect(find.text('Balance paused'), findsOneWidget);

          // Outage banner visible with calm copy (zero raw WALLET_SSP_UNREACHABLE or SSP jargon!)
          expect(
            find.byKey(const Key('wallet_ssp_outage_banner')),
            findsOneWidget,
          );
          expect(find.text('Wallet network unreachable'), findsOneWidget);
          expect(find.textContaining('WALLET_SSP_UNREACHABLE'), findsNothing);
          expect(find.textContaining('SSP'), findsNothing);

          // Retry CTA >= 44x44
          final Finder retryBtn =
              find.byKey(const Key('wallet_ssp_outage_retry_btn'));
          expect(retryBtn, findsOneWidget);
          final Size retrySize = tester.getSize(retryBtn);
          expect(retrySize.width, greaterThanOrEqualTo(44.0));
          expect(retrySize.height, greaterThanOrEqualTo(44.0));

          // RefreshIndicator present on WalletTabBody
          expect(
            find.byKey(const Key('wallet_refresh_indicator')),
            findsOneWidget,
          );

          // Send sheet shows calm outage notice on Step 1 and disables confirm cleanly on Step 2
          await tester.tap(find.byKey(const Key('wallet_action_send_btn')));
          await tester.pumpAndSettle();
          expect(
            find.byKey(const Key('amount_sheet_outage_notice')),
            findsOneWidget,
          );
          await tester.enterText(
            find.byKey(const Key('amount_sheet_recipient_input')),
            'alice@getkijiji.com',
          );
          await tester.pumpAndSettle();
          await tester.tap(find.byKey(const Key('send_step1_continue_btn')));
          await tester.pumpAndSettle();
          expect(
            find.byKey(const Key('amount_sheet_outage_notice')),
            findsOneWidget,
          );
          final FilledButton sendCta = tester.widget<FilledButton>(
            find.byKey(const Key('amount_sheet_primary_cta')),
          );
          expect(sendCta.onPressed, isNull);
          await tester.tap(find.byKey(const Key('amount_sheet_close_btn')));
          await tester.pumpAndSettle();

          // Tap Retry -> transitions to "Retrying…" while in-flight, then recovers!
          await tester.tap(retryBtn);
          await tester.pump();
          expect(find.text('Retrying…'), findsOneWidget);

          outageFacade.liveSparkConnectedOverride = true;
          outageFacade.sparkSyncError = null;
          syncCompleter.complete(outageFacade.loadHomeSnapshot());
          await tester.pumpAndSettle();

          expect(
            find.byKey(const Key('wallet_ssp_outage_banner')),
            findsNothing,
          );
          expect(
            find.byKey(const Key('wallet_tab_balance_paused_label')),
            findsNothing,
          );
          // Pull-to-refresh on RefreshIndicator invokes syncWalletBalance cleanly!
          outageFacade.syncWalletBalanceOverride = null;
          final int callsBeforeRefresh = outageFacade.syncWalletBalanceCallCount;
          await tester.fling(
            find.byKey(const Key('wallet_refresh_indicator')),
            const Offset(0, 320),
            1000,
          );
          await tester.pumpAndSettle();
          expect(
            outageFacade.syncWalletBalanceCallCount,
            greaterThan(callsBeforeRefresh),
          );
          expect(tester.takeException(), isNull);

          // Zap sheet disables confirm cleanly during active live outage
          final FakeAppRuntimeFacade zapOutageFacade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
            walletBackendMode: 'live_spark_regtest',
            liveSparkEnabledOverride: true,
            liveSparkConnectedOverride: false,
            initialSparkSyncError: 'WALLET_SSP_UNREACHABLE',
          );
          await tester.pumpWidget(
            MaterialApp(
              theme: buildKijijiTheme(),
              home: Scaffold(
                body: Nip57ZapSheet(
                  facade: zapOutageFacade,
                  snapshot: zapOutageFacade.loadHomeSnapshot(),
                  recipientName: 'Amina Otieno',
                  targetPreview: 'amina@getkijiji.com',
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();
          expect(
            find.byKey(const Key('zap_sheet_outage_notice')),
            findsOneWidget,
          );
          final ButtonStyleButton zapBtn = tester.widget<ButtonStyleButton>(
            find.byKey(const Key('zap_confirm_btn')),
          );
          expect(zapBtn.onPressed, isNull);
        },
      );
    },
  );

  group(
    'DC-FC3-03 & DC-FC3-04: Pre-Broadcast Fee Summary & >20% L1 Cooperative-Exit Modal',
    () {
      testWidgets(
        'Shows loading state -> Fee Summary (tabularFigures, LTR, stale >24h fiat suppression) -> >20% L1 modal in BOTH en and ur RTL with 4-char LTR chunks, unchecked checkbox, Cancel, reset on edit & explicit maxFeeSats',
        (WidgetTester tester) async {
          tester.view.physicalSize = const Size(390, 844);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(tester.view.resetPhysicalSize);
          addTearDown(tester.view.resetDevicePixelRatio);

          // 1. Loading state disables CTA -> resolves to Fee Summary -> stale >24h suppresses fiat!
          final Completer<PaymentQuoteResult> quoteCompleter =
              Completer<PaymentQuoteResult>();
          final FakeAppRuntimeFacade staleFacade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
            nowUnix: 1700200000,
            rateFetchedAtUnix: 1700000000, // > 24h stale -> sats-only locked!
          );
          staleFacade.preparePaymentQuoteOverride = ({
            required ProfileSlot slot,
            required String target,
            int? amountSats,
          }) {
            return quoteCompleter.future;
          };

          await tester.pumpWidget(
            MaterialApp(
              theme: buildKijijiTheme(),
              home: Scaffold(
                body: BitcoinAmountSheet(
                  key: const ValueKey<String>('stale_quote_sheet'),
                  facade: staleFacade,
                  snapshot: staleFacade.loadHomeSnapshot(),
                  mode: BitcoinAmountSheetMode.send,
                  recipientTarget: 'amina@getkijiji.com',
                  initialAmountSats: 2500,
                ),
              ),
            ),
          );
          await tester.pump();
          expect(
            find.byKey(const Key('amount_sheet_fee_summary_loading')),
            findsOneWidget,
          );
          expect(find.text('Estimating network fee…'), findsOneWidget);
          expect(
            tester
                .widget<FilledButton>(
                  find.byKey(const Key('amount_sheet_primary_cta')),
                )
                .onPressed,
            isNull,
          );

          quoteCompleter.complete(
            const PaymentQuoteResult(
              success: true,
              message: 'Quote ready.',
              quote: PaymentQuoteModel(
                rail: 'lightning',
                amountSats: 2500,
                estimatedFeeSats: 15,
                feeRatioBps: 60,
                dustExitWarning: false,
                maxFeeSatsDefault: 20,
                l1AddressChunks: <String>[],
                availableBalanceSats: 48200,
                feeIsUpperBoundEstimate: true,
              ),
            ),
          );
          await tester.pumpAndSettle();

          expect(
            find.byKey(const Key('amount_sheet_fee_summary_card')),
            findsOneWidget,
          );
          expect(find.byKey(const Key('fee_summary_rail_badge')), findsOneWidget);
          expect(
            find.byKey(const Key('fee_summary_cap_caption')),
            findsOneWidget,
          );
          // Strictly suppress fiat amounts when >24h stale (`DC-FC3-03`)!
          final Text totalText = tester.widget<Text>(
            find.byKey(const Key('fee_summary_total_value')),
          );
          expect(totalText.data, equals('2,515 sats'));
          expect(totalText.data, isNot(contains('KES')));

          // 2. Quote error shows Semantics(liveRegion: true) without raw codes & preserves input!
          final FakeAppRuntimeFacade errFacade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
          );
          errFacade.preparePaymentQuoteOverride = ({
            required ProfileSlot slot,
            required String target,
            int? amountSats,
          }) async {
            return const PaymentQuoteResult(
              success: false,
              errorCode: 'WALLET_SSP_UNREACHABLE',
              message: 'RAW_INTERNAL_SSP_ERR',
              traceId: 'trace-q-1',
            );
          };
          await tester.pumpWidget(
            MaterialApp(
              theme: buildKijijiTheme(),
              home: Scaffold(
                body: BitcoinAmountSheet(
                  key: const ValueKey<String>('error_quote_sheet'),
                  facade: errFacade,
                  snapshot: errFacade.loadHomeSnapshot(),
                  mode: BitcoinAmountSheetMode.send,
                  recipientTarget: 'amina@getkijiji.com',
                  initialAmountSats: 5000,
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();
          expect(
            find.byKey(const Key('amount_sheet_quote_error_banner')),
            findsOneWidget,
          );
          expect(find.textContaining('WALLET_SSP_UNREACHABLE'), findsNothing);
          expect(find.textContaining('RAW_INTERNAL_SSP_ERR'), findsNothing);
          expect(
            tester
                .widget<Text>(
                  find.byKey(const Key('amount_sheet_primary_display')),
                )
                .data,
            isNot(equals('0')),
          );

          // 3. >20% L1 Cooperative-Exit Modal in BOTH `en` LTR AND `ur` RTL (`DC-FC3-04`, `SEC-EXP-05`)!
          const String l1Target = '1BoatSLRHtKNngkdXEeobR76b53LETtpyT';
          for (final AppLanguage lang in <AppLanguage>[
            AppLanguage.en,
            AppLanguage.ur,
          ]) {
            final FakeAppRuntimeFacade l1Facade = FakeAppRuntimeFacade(
              walletBackupState: WalletBackupState.active,
            )..defaultFakeL1FeeSats = 600; // 600 / 1500 = 40.0% (>20%!)

            await tester.pumpWidget(
              MaterialApp(
                theme: buildKijijiTheme(),
                home: Directionality(
                  textDirection:
                      lang.isRtl ? TextDirection.rtl : TextDirection.ltr,
                  child: Scaffold(
                    body: BitcoinAmountSheet(
                      key: ValueKey<String>('l1_dust_sheet_${lang.code}'),
                      facade: l1Facade,
                      snapshot: l1Facade.loadHomeSnapshot(),
                      mode: BitcoinAmountSheetMode.send,
                      recipientTarget: l1Target,
                      initialAmountSats: 1500,
                      language: lang,
                    ),
                  ),
                ),
              ),
            );
            await tester.pumpAndSettle();

            expect(
              find.byKey(const Key('fee_summary_high_fee_pill')),
              findsOneWidget,
            );
            expect(find.text('40.0%'), findsOneWidget);

            // Tap primary CTA -> opens High On-Chain Fee Warning modal!
            await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
            await tester.pumpAndSettle();

            expect(
              find.byKey(const Key('l1_dust_exit_warning_dialog')),
              findsOneWidget,
            );
            // 4-char chunked address wrapped in unconditional LTR Directionality (even in ur RTL!)
            final Finder chunkFinder = find.byKey(
              const Key('l1_dust_exit_address_chunks'),
            );
            expect(chunkFinder, findsOneWidget);
            final Directionality chunkDir = tester.widget<Directionality>(
              find
                  .ancestor(
                    of: chunkFinder,
                    matching: find.byType(Directionality),
                  )
                  .first,
            );
            expect(chunkDir.textDirection, equals(TextDirection.ltr));
            expect(
              tester.widget<Text>(chunkFinder).data,
              equals('1Boa tSLR HtKN ngkd XEeo bR76 b53L ETtp yT'),
            );

            // Checkbox starts unchecked; Confirm & Continue is disabled until checked!
            final CheckboxListTile chk = tester.widget<CheckboxListTile>(
              find.byKey(const Key('l1_dust_exit_confirm_checkbox')),
            );
            expect(chk.value, isFalse);
            expect(
              tester
                  .getSize(
                    find.byKey(const Key('l1_dust_exit_confirm_checkbox')),
                  )
                  .height,
              greaterThanOrEqualTo(44.0),
            );
            expect(
              tester
                  .widget<FilledButton>(
                    find.byKey(const Key('l1_dust_exit_confirm_btn')),
                  )
                  .onPressed,
              isNull,
            );

            // Safe default Cancel aborts with 0 send!
            await tester.tap(find.byKey(const Key('l1_dust_exit_cancel_btn')));
            await tester.pumpAndSettle();
            expect(
              find.byKey(const Key('l1_dust_exit_warning_dialog')),
              findsNothing,
            );
            expect(l1Facade.lastSendMaxFeeSats, isNull);

            // Editing the amount invalidates quote & resets dust confirmation cleanly!
            await tester.tap(find.byKey(const Key('keypad_backspace')));
            await tester.pumpAndSettle();
            await tester.tap(find.byKey(const Key('keypad_digit_0')));
            await tester.pumpAndSettle();

            // Re-open -> check box -> Confirm & Continue settles with explicit maxFeeSats + confirmedDustExitWarning: true!
            await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
            await tester.pumpAndSettle();
            await tester.tap(
              find.byKey(const Key('l1_dust_exit_confirm_checkbox')),
            );
            await tester.pumpAndSettle();
            final FilledButton enabledConfirm = tester.widget<FilledButton>(
              find.byKey(const Key('l1_dust_exit_confirm_btn')),
            );
            expect(enabledConfirm.onPressed, isNotNull);

            await tester.tap(find.byKey(const Key('l1_dust_exit_confirm_btn')));
            await tester.pumpAndSettle();

            expect(
              find.byKey(const Key('amount_sheet_paid_view')),
              findsOneWidget,
            );
            expect(l1Facade.lastSendMaxFeeSats, isNotNull);
            expect(l1Facade.lastSendMaxFeeSats!, greaterThanOrEqualTo(600));
            expect(l1Facade.lastSendConfirmedDustExitWarning, isTrue);
            expect(tester.takeException(), isNull);
          }
        },
      );
    },
  );

  group(
    'DC-FC3-05, DC-FC3-06 & SEC-FC-04: @getkijiji.com Switcher, Opt-In NIP-05, 72h Notice & Dual-Slot FLAG_SECURE Spark Key',
    () {
      testWidgets(
        'EditProfilePage renders @getkijiji.com <-> Alias switcher, LTR handles in ur RTL, opt-in public NIP-05 toggle, Shop PIN 72h pre-announcement & fallback notice LTR',
        (WidgetTester tester) async {
          tester.view.physicalSize = const Size(390, 844);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(tester.view.resetPhysicalSize);
          addTearDown(tester.view.resetDevicePixelRatio);

          final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
            isMerchantOrStaff: true,
          );
          // Join & switch to Kilifi community so optionalCommunityAliasDomain is active!
          facade.joinCommunityWithInvite(
            relayUrl: 'wss://kilifi.circular.example',
            inviteCode: 'KIJIJI-KILIFI-2026',
          );
          facade.switchActiveCommunity('kilifi_circular');
          facade.reserveLightningHandle(isShop: false, handle: 'grace_kimbo');
          facade.claimCommunityLnurlAlias(
            slot: ProfileSlot.personal,
            handle: 'grace_kimbo',
          );

          // Mount EditProfilePage inside Urdu RTL!
          await tester.pumpWidget(
            MaterialApp(
              theme: buildKijijiTheme(),
              home: Directionality(
                textDirection: TextDirection.rtl,
                child: EditProfilePage(
                  facade: facade,
                  onStateChanged: () {},
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();

          // Both handle inputs MUST enforce LTR inside Urdu RTL (`DC-FC3-05`)!
          await tester.scrollUntilVisible(
            find.byKey(const Key('profile_handle_input')),
            180,
            scrollable: find.byType(Scrollable).first,
          );
          await tester.ensureVisible(
            find.byKey(const Key('profile_handle_input')),
          );
          await tester.pumpAndSettle();
          final Directionality permHandleDir = tester.widget<Directionality>(
            find
                .ancestor(
                  of: find.byKey(const Key('profile_handle_input')),
                  matching: find.byType(Directionality),
                )
                .first,
          );
          expect(permHandleDir.textDirection, equals(TextDirection.ltr));

          await tester.scrollUntilVisible(
            find.byKey(const Key('profile_alias_handle_input')),
            180,
            scrollable: find.byType(Scrollable).first,
          );
          await tester.ensureVisible(
            find.byKey(const Key('profile_alias_handle_input')),
          );
          await tester.pumpAndSettle();
          final Directionality aliasHandleDir = tester.widget<Directionality>(
            find
                .ancestor(
                  of: find.byKey(const Key('profile_alias_handle_input')),
                  matching: find.byType(Directionality),
                )
                .first,
          );
          expect(aliasHandleDir.textDirection, equals(TextDirection.ltr));

          // Concrete domain labels on Permanent vs Community Alias chips
          await tester.ensureVisible(
            find.byKey(const Key('profile_select_addr_permanent')),
          );
          await tester.pumpAndSettle();
          expect(
            find.textContaining('@getkijiji.com'),
            findsAtLeastNWidgets(1),
          );
          expect(
            find.byKey(const Key('profile_select_addr_alias')),
            findsOneWidget,
          );

          // Opt-in public NIP-05 switch defaults OFF -> toggle ON calls syncPlatformNip05 -> toggle OFF calls releasePlatformNip05!
          final Finder nip05SwitchFinder = find.byKey(
            const Key('profile_platform_nip05_switch'),
          );
          await tester.ensureVisible(nip05SwitchFinder);
          await tester.pumpAndSettle();
          expect(
            tester.widget<SwitchListTile>(nip05SwitchFinder).value,
            isFalse,
          );
          expect(
            facade.isPlatformNip05PubliclyExposed(isShop: false),
            isFalse,
          );

          await tester.tap(nip05SwitchFinder);
          await tester.pumpAndSettle();
          expect(
            facade.isPlatformNip05PubliclyExposed(isShop: false),
            isTrue,
          );
          expect(
            tester.widget<SwitchListTile>(nip05SwitchFinder).value,
            isTrue,
          );

          await tester.tap(nip05SwitchFinder);
          await tester.pumpAndSettle();
          expect(
            facade.isPlatformNip05PubliclyExposed(isShop: false),
            isFalse,
          );

          // Switch to Shop tab -> reserve + alias -> expire Shop PIN (>300s) -> select alias prompts _ShopPinDialog with 72-hour notice!
          expect(facade.unlockShopSpendPin('998877').success, isTrue);
          expect(
            facade.reserveLightningHandle(isShop: true, handle: 'mamagrace').success,
            isTrue,
          );
          expect(
            facade
                .claimCommunityLnurlAlias(
                  slot: ProfileSlot.shop,
                  handle: 'mamagrace',
                )
                .success,
            isTrue,
          );
          facade.nowUnix += 400;
          await tester.ensureVisible(find.byKey(const Key('profile_tab_shop')));
          await tester.pumpAndSettle();
          await tester.tap(find.byKey(const Key('profile_tab_shop')));
          await tester.pumpAndSettle();
          expect(find.byKey(const Key('profile_header_shop')), findsOneWidget);
          await tester.drag(find.byType(Scrollable).first, const Offset(0, -600));
          await tester.pumpAndSettle();
          await tester.ensureVisible(
            find.byKey(const Key('profile_select_addr_alias')),
          );
          await tester.pumpAndSettle();
          await tester.tap(find.byKey(const Key('profile_select_addr_alias')));
          await tester.pumpAndSettle();
          expect(
            find.byKey(const Key('shop_pin_dialog_72h_notice')),
            findsOneWidget,
          );
          expect(find.textContaining('72'), findsAtLeastNWidgets(1));
          await tester.tap(
            find.byKey(const Key('profile_shop_pin_dialog_cancel_btn')),
          );
          await tester.pumpAndSettle();

          // Fallback notice on WalletTabBody wraps handle in LTR & has Semantics liveRegion
          final FakeAppRuntimeFacade fallbackFacade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
          );
          await tester.pumpWidget(
            MaterialApp(
              theme: buildKijijiTheme(),
              home: Directionality(
                textDirection: TextDirection.rtl,
                child: Scaffold(
                  body: WalletTabBody(
                    snapshot: fallbackFacade.loadHomeSnapshot(),
                    language: AppLanguage.ur,
                    lockCode: null,
                    activities: const <WalletActivityItem>[],
                    onGoToBackupKit: () {},
                    onOpenReceive: () {},
                    fallbackNotice:
                        'Your active Lightning Address switched safely back to grace@getkijiji.com after leaving the community.',
                    onDismissFallbackNotice: () {},
                  ),
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();
          expect(
            find.byKey(const Key('wallet_fallback_notice_card')),
            findsOneWidget,
          );
          final Finder handleLtr = find.byKey(
            const Key('wallet_fallback_notice_handle_ltr'),
          );
          expect(handleLtr, findsOneWidget);
          final Directionality fallbackHandleDir = tester.widget<Directionality>(
            find
                .ancestor(
                  of: handleLtr,
                  matching: find.byType(Directionality),
                )
                .first,
          );
          expect(fallbackHandleDir.textDirection, equals(TextDirection.ltr));
          expect(tester.takeException(), isNull);
        },
      );

      testWidgets(
        'Dual-slot FLAG_SECURE Spark API Key Override (Personal & Shop), zero key echo, LTR masked input, web disabled card, and SEC-FC-04 compile-time key bootstrap/wipe',
        (WidgetTester tester) async {
          tester.view.physicalSize = const Size(390, 844);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(tester.view.resetPhysicalSize);
          addTearDown(tester.view.resetDevicePixelRatio);

          final _RecordingSecurityTransport transport =
              _RecordingSecurityTransport();
          final ScreenSecurityController security = ScreenSecurityController(
            transport: transport,
            defaultSecure: false,
          );
          final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
            isMerchantOrStaff: false, // Personal-only user!
          );

          await tester.pumpWidget(
            MaterialApp(
              theme: buildKijijiTheme(),
              home: ScreenSecurityScope(
                controller: security,
                child: Scaffold(
                  body: SettingsWalletSheet(
                    facade: facade,
                    snapshot: facade.loadHomeSnapshot(),
                    activeCommunityCurrency: 'KES',
                    isWebSurface: false,
                    screenSecurity: security,
                    onStateChanged: () {},
                  ),
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();

          expect(security.activeSensitiveLocks, equals(0));

          // Expand Advanced Wallet Settings on Personal-only slot -> acquires FLAG_SECURE immediately (`DC-FC3-06`)!
          await tester.scrollUntilVisible(
            find.byKey(const Key('settings_advanced_wallet_toggle')),
            180,
            scrollable: find.byType(Scrollable).first,
          );
          await tester.ensureVisible(
            find.byKey(const Key('settings_advanced_wallet_toggle')),
          );
          await tester.pumpAndSettle();
          await tester.tap(
            find.byKey(const Key('settings_advanced_wallet_toggle')),
          );
          await tester.pumpAndSettle();
          expect(security.activeSensitiveLocks, equals(1));
          expect(transport.calls.last, isTrue);

          // Open Spark API Key Override modal dialog
          await tester.scrollUntilVisible(
            find.byKey(const Key('settings_spark_api_key_row')),
            180,
            scrollable: find.byType(Scrollable).first,
          );
          await tester.ensureVisible(
            find.byKey(const Key('settings_spark_api_key_row')),
          );
          await tester.pumpAndSettle();
          await tester.tap(find.byKey(const Key('settings_spark_api_key_row')));
          await tester.pumpAndSettle();

          expect(
            find.byKey(const Key('settings_spark_api_key_dialog')),
            findsOneWidget,
          );
          // Dialog acquires its own FLAG_SECURE lock on top of expanded card (ref-counted = 2)
          expect(security.activeSensitiveLocks, equals(2));

          // Verify masked LTR TextField
          final TextField keyField = tester.widget<TextField>(
            find.byKey(const Key('settings_spark_api_key_input')),
          );
          expect(keyField.obscureText, isTrue);
          expect(keyField.autocorrect, isFalse);
          expect(keyField.enableSuggestions, isFalse);
          final Directionality keyDir = tester.widget<Directionality>(
            find
                .ancestor(
                  of: find.byKey(const Key('settings_spark_api_key_input')),
                  matching: find.byType(Directionality),
                )
                .first,
          );
          expect(keyDir.textDirection, equals(TextDirection.ltr));

          // Save key -> ZERO key echo anywhere, controller wiped, status badge shows "Custom key active (RAM only)"!
          const String syntheticSecret = 'test-synthetic-spark-key-9999';
          await tester.enterText(
            find.byKey(const Key('settings_spark_api_key_input')),
            syntheticSecret,
          );
          await tester.tap(
            find.byKey(const Key('settings_spark_api_key_save_btn')),
          );
          await tester.pumpAndSettle();

          expect(facade.hasCustomSparkApiKeyOverride, isTrue);
          expect(keyField.controller?.text ?? '', isEmpty);
          expect(find.textContaining(syntheticSecret), findsNothing);
          expect(
            find.text('Custom key active (RAM only)'),
            findsAtLeastNWidgets(1),
          );

          // Clear key -> reverts to "Not set"
          await tester.tap(
            find.byKey(const Key('settings_spark_api_key_clear_btn')),
          );
          await tester.pumpAndSettle();
          expect(facade.hasCustomSparkApiKeyOverride, isFalse);
          expect(find.text('Not set'), findsAtLeastNWidgets(1));

          // Close dialog & collapse Advanced Wallet Settings -> releases ALL FLAG_SECURE locks cleanly!
          await tester.tap(
            find.byKey(const Key('settings_spark_api_key_close_btn')),
          );
          await tester.pumpAndSettle();
          expect(security.activeSensitiveLocks, equals(1));

          await tester.drag(find.byType(Scrollable).first, const Offset(0, 260));
          await tester.pumpAndSettle();
          await tester.ensureVisible(
            find.byKey(const Key('settings_advanced_wallet_toggle')),
          );
          await tester.pumpAndSettle();
          await tester.tap(
            find.byKey(const Key('settings_advanced_wallet_toggle')),
          );
          await tester.pumpAndSettle();
          expect(security.activeSensitiveLocks, equals(0));
          expect(transport.calls.last, isFalse);

          // Web surface renders disabled informational card (zero key TextField!)
          final FakeAppRuntimeFacade webFacade = FakeAppRuntimeFacade(
            isWebSurface: true,
            walletBackupState: WalletBackupState.active,
          );
          await tester.pumpWidget(
            MaterialApp(
              theme: buildKijijiTheme(),
              home: ScreenSecurityScope(
                controller: security,
                child: Scaffold(
                  body: SettingsWalletSheet(
                    key: const ValueKey<String>('web_wallet_settings_sheet'),
                    facade: webFacade,
                    snapshot: webFacade.loadHomeSnapshot(),
                    activeCommunityCurrency: 'KES',
                    isWebSurface: true,
                    screenSecurity: security,
                    onStateChanged: () {},
                  ),
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();
          await tester.scrollUntilVisible(
            find.byKey(const Key('settings_advanced_wallet_toggle')),
            180,
            scrollable: find.byType(Scrollable).first,
          );
          await tester.ensureVisible(
            find.byKey(const Key('settings_advanced_wallet_toggle')),
          );
          await tester.pumpAndSettle();
          await tester.tap(
            find.byKey(const Key('settings_advanced_wallet_toggle')),
          );
          await tester.pumpAndSettle();
          await tester.scrollUntilVisible(
            find.byKey(const Key('settings_spark_api_key_row')),
            180,
            scrollable: find.byType(Scrollable).first,
          );
          await tester.ensureVisible(
            find.byKey(const Key('settings_spark_api_key_row')),
          );
          await tester.pumpAndSettle();
          await tester.tap(find.byKey(const Key('settings_spark_api_key_row')));
          await tester.pumpAndSettle();
          expect(
            find.byKey(const Key('settings_spark_api_key_web_disabled')),
            findsOneWidget,
          );
          expect(
            find.byKey(const Key('settings_spark_api_key_input')),
            findsNothing,
          );
          await tester.tap(
            find.byKey(const Key('settings_spark_api_key_close_btn')),
          );
          await tester.pumpAndSettle();

          // SEC-FC-04: applyCompileTimeSparkApiKeyIfNeeded applies on native, skips Web & explicit clear, and Lock wipes RAM!
          final FakeAppRuntimeFacade bootFacade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
          );
          applyCompileTimeSparkApiKeyIfNeeded(
            bootFacade,
            compileTimeKey: 'compile-time-synthetic-key',
          );
          expect(bootFacade.hasCustomSparkApiKeyOverride, isTrue);
          // Lock wipes RAM-only key cleanly
          bootFacade.lockAndWipeWebSession();
          expect(bootFacade.hasCustomSparkApiKeyOverride, isFalse);
          // Explicit user clear prevents compile-time key from auto-reapplying
          bootFacade.configureSparkApiKey('');
          applyCompileTimeSparkApiKeyIfNeeded(
            bootFacade,
            compileTimeKey: 'compile-time-synthetic-key',
          );
          expect(bootFacade.hasCustomSparkApiKeyOverride, isFalse);
          // Web surface is strictly skipped
          applyCompileTimeSparkApiKeyIfNeeded(
            webFacade,
            compileTimeKey: 'compile-time-synthetic-key',
          );
          expect(webFacade.hasCustomSparkApiKeyOverride, isFalse);
        },
      );
    },
  );

  group(
    'DC-FC3-07 & DC-FC3-08: Townsquare Live Zap UX, 4-Locale Shared Error Mapper & RTL Parity',
    () {
      testWidgets(
        'Zap bolt uses accentBitcoinInk (#B45309), >=44x44 _PostActionChip + Semantics, "Custom Zap…" overflow menu, spinner / reduced-motion "Sending…", and "Zapped <N> sats" toast',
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

          final List<TownsquarePostItem> feed = facade.loadTownsquareFeed(
            scope: TownsquareScope.community,
          );
          final TownsquarePostItem zappablePost = feed.firstWhere(
            (TownsquarePostItem p) => !p.isPinned && p.authorPubkey != null,
          );
          final String postId = zappablePost.id;
          final Finder zapChipFinder = find.byKey(Key('zap_post_$postId'));
          await tester.scrollUntilVisible(
            zapChipFinder,
            200,
            scrollable: find.byType(Scrollable).first,
          );
          await tester.ensureVisible(zapChipFinder);
          await tester.pumpAndSettle();
          expect(zapChipFinder, findsOneWidget);

          // >= 44x44 WCAG hit target!
          final Size chipSize = tester.getSize(zapChipFinder);
          expect(chipSize.width, greaterThanOrEqualTo(44.0));
          expect(chipSize.height, greaterThanOrEqualTo(44.0));

          // Zap bolt uses high-contrast KijijiTokens.accentBitcoinInk (#B45309, 5.02:1 AA)!
          final KijijiStiftIcon boltIcon = tester.widget<KijijiStiftIcon>(
            find.descendant(
              of: zapChipFinder,
              matching: find.byType(KijijiStiftIcon),
            ),
          );
          expect(boltIcon.icon, equals(StiftIconId.bolt));
          expect(boltIcon.color, equals(KijijiTokens.accentBitcoinInk));

          // Tap Zap -> emits "Zapped 21 sats" confirmation SnackBar!
          await tester.tap(zapChipFinder);
          await tester.pumpAndSettle();
          expect(
            find.byKey(const Key('post_zap_success_snackbar')),
            findsOneWidget,
          );
          expect(find.text('Zapped 21 sats'), findsOneWidget);

          // Overflow menu includes "Custom Zap…" opening Nip57ZapSheet for keyboard/switch parity!
          final Finder moreBtn = find.byKey(Key('post_more_menu_$postId'));
          await tester.ensureVisible(moreBtn);
          await tester.pumpAndSettle();
          await tester.tap(moreBtn);
          await tester.pumpAndSettle();
          expect(find.text('Custom Zap…'), findsOneWidget);
          await tester.tap(find.byKey(Key('post_menu_custom_zap_$postId')));
          await tester.pumpAndSettle();
          expect(find.byKey(const Key('nip57_zap_sheet')), findsOneWidget);
          // Unselected Zap chip bolt uses accentBitcoinInk (never low-contrast accentBitcoin)!
          final Finder unselectedChip = find.byKey(const Key('zap_preset_100'));
          final KijijiStiftIcon chipBolt = tester.widget<KijijiStiftIcon>(
            find.descendant(
              of: unselectedChip,
              matching: find.byType(KijijiStiftIcon),
            ),
          );
          expect(chipBolt.color, equals(KijijiTokens.accentBitcoinInk));

          // Reduced-motion in-flight zap renders "Sending…" text instead of spinning indicator!
          await tester.pumpWidget(
            MaterialApp(
              theme: buildKijijiTheme(),
              home: MediaQuery(
                data: const MediaQueryData(disableAnimations: true),
                child: Scaffold(
                  body: TownsquareTabBody(
                    facade: facade,
                    scope: TownsquareScope.community,
                    filter: TownsquareFilter.all,
                    language: AppLanguage.en,
                    posts: <TownsquarePostItem>[zappablePost],
                    savedPostIds: const <String>{},
                    rsvpEventIds: const <String>{},
                    zappingPostIds: <String>{postId},
                    onZapPost: (_) {},
                    onToggleSave: (_) {},
                    onToggleRsvp: (_) {},
                    onClaimDeal: (_) {},
                    onBackToCommunity: () {},
                  ),
                ),
              ),
            ),
          );
          await tester.pump();
          expect(find.text('Sending…'), findsOneWidget);
          expect(
            find.descendant(
              of: find.byKey(Key('zap_post_$postId')),
              matching: find.byType(CircularProgressIndicator),
            ),
            findsNothing,
          );
        },
      );

      test(
        'Shared friendlyWalletErrorMessage maps all canonical codes across all 4 locales (en/fr/sw/ur) with ZERO raw WALLET_*/SSP/res.message leaks',
        () {
          const List<String?> codes = <String?>[
            'WALLET_SSP_UNREACHABLE',
            'WALLET_FEE_EXCEEDS_CAP',
            'WALLET_INSUFFICIENT_BALANCE',
            'WALLET_BACKUP_REQUIRED',
            'WALLET_DUST_EXIT_WARNING',
            'WALLET_ONCHAIN_DUST_BELOW_MIN',
            'WALLET_DUPLICATE_PAYMENT_GUARD',
            'WALLET_PAYMENT_TARGET_MISMATCH',
            'WALLET_PENDING_VERIFICATION',
            'MERCHANT_POS_PAYOUT_EDIT_FORBIDDEN',
            'KEYSTORE_UNAVAILABLE',
            'PIN_LOCKED_COOLDOWN',
            'WALLET_PAYOUT_TARGET_RECENTLY_CHANGED',
            'WALLET_LNURL_SSRF_BLOCKED',
            'UNKNOWN_INTERNAL_CODE_999',
            null,
          ];

          for (final AppLanguage lang in AppLanguage.values) {
            for (final String? code in codes) {
              for (final bool isZap in <bool>[false, true]) {
                final String msg = friendlyWalletErrorMessage(
                  lang,
                  code,
                  'RAW_LEAKED_INTERNAL_ERROR WALLET_SECRET_999',
                  isZap,
                );
                expect(msg.trim(), isNotEmpty);
                expect(msg, isNot(contains('WALLET_')));
                expect(msg, isNot(contains('MERCHANT_')));
                expect(msg, isNot(contains('PIN_LOCKED')));
                expect(msg, isNot(contains('KEYSTORE_')));
                expect(msg, isNot(contains('RAW_LEAKED_INTERNAL_ERROR')));
                expect(msg, isNot(contains('SSP')));
              }
            }
          }
        },
      );
    },
  );

  group(
    'Live FC1 Rust cdylib FFI Parity: Fase C Commands & @getkijiji.com Cutover',
    () {
      test(
        'RustFfiRuntimeFacade wires platformLnurlDomain=getkijiji.com, pre-vault configureSparkApiKey + wipe, preparePaymentQuote, syncWalletBalance, syncPlatformNip05 & releasePlatformNip05',
        () async {
          final RustFfiRuntimeFacade facade =
              RustFfiRuntimeFacade.openVirtualForTest(
            initialUnix: 1700000000,
            isMerchantOrStaff: true,
          );
          try {
            // 1. Pre-vault Spark API key override works on native (`SEC-FC-04`), RAM-only!
            final WalletOperationResult preVaultKey =
                facade.configureSparkApiKey('synthetic-ffi-spark-key');
            expect(preVaultKey.success, isTrue);
            expect(facade.hasCustomSparkApiKeyOverride, isTrue);

            // 2. Provision & unlock backup -> platformLnurlDomain is getkijiji.com!
            expect(
              facade.provisionNativeAccount('246810')['status'],
              equals('ok'),
            );
            final BackupWordsResult words = facade.fetchBackupWords();
            final List<int> idx = facade.generateBackupQuizIndices();
            expect(
              facade.submitBackupQuiz(idx, <String>[
                words.words[idx[0]],
                words.words[idx[1]],
                words.words[idx[2]],
              ]).success,
              isTrue,
            );
            expect(facade.platformLnurlDomain, equals('getkijiji.com'));

            // 3. Fund wallet & syncWalletBalance
            expect(
              facade.creditSettledReceiveForTest(
                idempotencyKey: 'fc3-ffi-fund',
                label: 'FC3 FFI Fund',
                amountSats: 25000,
              )['status'],
              equals('ok'),
            );
            final HomeSnapshot synced = await facade.syncWalletBalance();
            expect(synced.balanceSats, equals(25000));
            expect(synced.platformLnurlDomain, equals('getkijiji.com'));
            expect(synced.sparkSyncError, isNull);

            // 4. preparePaymentQuote (Lightning + L1 4-char chunked address)
            final PaymentQuoteResult lnQuote = await facade.preparePaymentQuote(
              target: 'amina@getkijiji.com',
              amountSats: 1000,
            );
            expect(lnQuote.success, isTrue);
            expect(lnQuote.quote, isNotNull);
            expect(lnQuote.quote!.amountSats, equals(1000));

            final PaymentQuoteResult l1Quote = await facade.preparePaymentQuote(
              target: '1BoatSLRHtKNngkdXEeobR76b53LETtpyT',
              amountSats: 1200,
            );
            expect(l1Quote.success, isTrue);
            expect(l1Quote.quote, isNotNull);
            expect(l1Quote.quote!.isOnChainL1, isTrue);
            expect(l1Quote.quote!.l1AddressChunks, isNotEmpty);

            // 5. Opt-in syncPlatformNip05 & releasePlatformNip05 over pca_runtime_dispatch_json
            final PlatformNip05SyncResult nip05On =
                await facade.syncPlatformNip05(
              slot: ProfileSlot.personal,
              handle: 'grace_fc3',
              exposePublicNip05: true,
            );
            expect(nip05On.success, isTrue);
            expect(nip05On.domain, equals('getkijiji.com'));
            expect(nip05On.exposePublicNip05, isTrue);
            expect(
              facade.isPlatformNip05PubliclyExposed(isShop: false),
              isTrue,
            );

            final PlatformNip05SyncResult nip05Off =
                await facade.releasePlatformNip05(slot: ProfileSlot.personal);
            expect(nip05Off.success, isTrue);
            expect(nip05Off.released, isTrue);
            expect(
              facade.isPlatformNip05PubliclyExposed(isShop: false),
              isFalse,
            );

            // 6. Lock wipes volatile RAM-only Spark API key override!
            facade.lockAndWipeWebSession();
            expect(facade.hasCustomSparkApiKeyOverride, isFalse);
          } finally {
            facade.dispose();
          }
        },
      );
    },
  );

  group(
    'Post-Impl Audit Remediations: CR-FC-B6, CR-FC-NB4, FC3-UX-01, FC3-UX-02 & Dialog i18n',
    () {
      testWidgets(
        'CR-FC-B6: WALLET_FEE_EXCEEDS_CAP invalidates stale quote, fetches updated quote & retries cleanly with new maxFeeSats',
        (WidgetTester tester) async {
          tester.view.physicalSize = const Size(390, 844);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(tester.view.resetPhysicalSize);
          addTearDown(tester.view.resetDevicePixelRatio);

          final _FeeSpikeRetryFacade spikeFacade = _FeeSpikeRetryFacade()
            ..defaultFakeL1FeeSats = 300;
          await tester.pumpWidget(
            MaterialApp(
              theme: buildKijijiTheme(),
              home: Scaffold(
                body: BitcoinAmountSheet(
                  key: const ValueKey<String>('cr_fc_b6_toctou_sheet'),
                  facade: spikeFacade,
                  snapshot: spikeFacade.loadHomeSnapshot(),
                  mode: BitcoinAmountSheetMode.send,
                  recipientTarget: '1BoatSLRHtKNngkdXEeobR76b53LETtpyT',
                  initialAmountSats: 5000,
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();

          // 1st quote loaded: 100 sats fee / 120 cap
          expect(spikeFacade.quoteCalls, equals(1));
          expect(
            tester
                .widget<Text>(find.byKey(const Key('fee_summary_fee_value')))
                .data,
            contains('100 sats'),
          );

          // Tap Send -> rejected with WALLET_FEE_EXCEEDS_CAP -> invalidates stale quote & auto-fetches fresh 300-sat quote!
          await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
          await tester.pumpAndSettle();

          expect(spikeFacade.sentMaxFees, equals(<int?>[120]));
          expect(spikeFacade.quoteCalls, equals(2));
          expect(
            find.byKey(const Key('amount_sheet_error_banner')),
            findsOneWidget,
          );
          expect(
            tester
                .widget<Text>(find.byKey(const Key('fee_summary_fee_value')))
                .data,
            contains('300 sats'),
          );

          // 2nd Send tap passes updated maxFeeSats (360) and settles cleanly!
          await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
          await tester.pumpAndSettle();

          expect(spikeFacade.sentMaxFees, equals(<int?>[120, 360]));
          expect(
            find.byKey(const Key('amount_sheet_paid_view')),
            findsOneWidget,
          );
          expect(tester.takeException(), isNull);
        },
      );

      testWidgets(
        'CR-FC-NB4, FC3-UX-01, FC3-UX-02, CR-FC-NB5 & dialog i18n: Home outage — sats, LTR send recipient input, zero raw profile error codes, and Urdu localized dialog strings',
        (WidgetTester tester) async {
          tester.view.physicalSize = const Size(390, 844);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(tester.view.resetPhysicalSize);
          addTearDown(tester.view.resetDevicePixelRatio);

          // 1. CR-FC-NB4: Home header displays "— sats" + "Balance paused" during active live outage!
          final FakeAppRuntimeFacade homeOutageFacade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
            walletBackendMode: 'live_spark_regtest',
            liveSparkEnabledOverride: true,
            liveSparkConnectedOverride: false,
            initialSparkSyncError: 'WALLET_SSP_UNREACHABLE',
          );
          await tester.pumpWidget(SovereignCommunityApp(facade: homeOutageFacade));
          await tester.pumpAndSettle();
          expect(
            tester
                .widget<Text>(find.byKey(const Key('wallet_balance_ltr')))
                .data,
            equals('— sats'),
          );
          expect(
            find.byKey(const Key('home_header_balance_paused_label')),
            findsOneWidget,
          );
          expect(find.text('Balance paused'), findsOneWidget);

          // 2. FC3-UX-02: Send recipient TextField enforces LTR inside Urdu RTL!
          final FakeAppRuntimeFacade rtlFacade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
          );
          await tester.pumpWidget(
            MaterialApp(
              theme: buildKijijiTheme(),
              home: Directionality(
                textDirection: TextDirection.rtl,
                child: Scaffold(
                  body: BitcoinAmountSheet(
                    key: const ValueKey<String>('rtl_recipient_sheet'),
                    facade: rtlFacade,
                    snapshot: rtlFacade.loadHomeSnapshot(),
                    mode: BitcoinAmountSheetMode.send,
                    language: AppLanguage.ur,
                  ),
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();
          final Directionality recipientDir = tester.widget<Directionality>(
            find
                .ancestor(
                  of: find.byKey(const Key('amount_sheet_recipient_input')),
                  matching: find.byType(Directionality),
                )
                .first,
          );
          expect(recipientDir.textDirection, equals(TextDirection.ltr));

          // 3. FC3-UX-01: EditProfilePage strips raw error codes on FC3 flows while keeping trace_id!
          final FakeAppRuntimeFacade profileErrFacade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
          );
          profileErrFacade.reserveLightningHandle(
            isShop: false,
            handle: 'grace_clean',
          );
          profileErrFacade.syncPlatformNip05Override = ({
            required ProfileSlot slot,
            required String handle,
            required bool exposePublicNip05,
          }) async {
            return const PlatformNip05SyncResult(
              success: false,
              slot: ProfileSlot.personal,
              domain: 'getkijiji.com',
              errorCode: 'WALLET_SSP_UNREACHABLE',
              message: 'RAW_SSP_ERROR',
              traceId: 'trace-nip05-clean',
            );
          };
          await tester.pumpWidget(
            MaterialApp(
              theme: buildKijijiTheme(),
              home: EditProfilePage(
                facade: profileErrFacade,
                onStateChanged: () {},
              ),
            ),
          );
          await tester.pumpAndSettle();
          await tester.ensureVisible(
            find.byKey(const Key('profile_platform_nip05_switch')),
          );
          await tester.pumpAndSettle();
          await tester.tap(
            find.byKey(const Key('profile_platform_nip05_switch')),
          );
          await tester.pumpAndSettle();
          expect(find.byKey(const Key('profile_error_banner')), findsOneWidget);
          expect(
            find.byKey(const Key('profile_error_trace_id')),
            findsOneWidget,
          );
          expect(find.textContaining('WALLET_SSP_UNREACHABLE'), findsNothing);
          expect(find.textContaining('RAW_SSP_ERROR'), findsNothing);

          // 4. CR-FC-NB5: spark_api_key_empty_error localized across all 4 locales!
          for (final AppLanguage lang in AppLanguage.values) {
            final String emptyMsg = AppStrings.t(
              lang,
              'spark_api_key_empty_error',
            );
            expect(emptyMsg, isNot(equals('spark_api_key_empty_error')));
            expect(emptyMsg.trim(), isNotEmpty);
          }
          expect(tester.takeException(), isNull);
        },
      );
    },
  );

  group(
    'S24+ Live Regtest APK UI Polish: Spark Receive Tab, Article Markdown, My Shop Dedup & Empty Wallet Clearance',
    () {
      testWidgets(
        '1. Receive Bitcoin sheet shows 3-tab rail (Lightning | Spark | On-Chain) under Regtest badge, calls createReceiveAddress(rail: spark), renders QR + 4-char LTR address + fee note + >=44x44 Copy button cleanly at 320x640',
        (WidgetTester tester) async {
          tester.view.physicalSize = const Size(320, 640);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(tester.view.resetPhysicalSize);
          addTearDown(tester.view.resetDevicePixelRatio);

          final _TrackingReceiveRailFacade facade =
              _TrackingReceiveRailFacade();
          await tester.pumpWidget(
            MaterialApp(
              theme: buildKijijiTheme(),
              home: Directionality(
                textDirection: TextDirection.rtl,
                child: Scaffold(
                  body: BitcoinAmountSheet(
                    key: const ValueKey<String>('s24_spark_receive_sheet'),
                    facade: facade,
                    snapshot: facade.loadHomeSnapshot(),
                    mode: BitcoinAmountSheetMode.receive,
                    language: AppLanguage.en,
                  ),
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();

          // Network badge sits above Instant Receive view (`Sprint O` Pillar 4);
          // "Other ways to receive" opens the clean On-Chain | Spark selector!
          expect(
            find.byKey(const Key('amount_sheet_network_badge')),
            findsOneWidget,
          );
          expect(
            find.text('Spark Regtest — Test Sats (No Value)'),
            findsOneWidget,
          );
          expect(find.byKey(const Key('receive_instant_pill')), findsOneWidget);
          await tester.ensureVisible(
            find.byKey(const Key('receive_other_ways_btn')),
          );
          await tester.tap(find.byKey(const Key('receive_other_ways_btn')));
          await tester.pumpAndSettle();

          expect(
            find.byKey(const Key('receive_mode_spark_btn')),
            findsOneWidget,
          );
          expect(
            find.byKey(const Key('receive_mode_onchain_btn')),
            findsOneWidget,
          );
          expect(
            tester.getTopLeft(find.byKey(const Key('amount_sheet_network_badge'))).dy,
            lessThan(
              tester
                  .getTopLeft(find.byKey(const Key('receive_mode_spark_btn')))
                  .dy,
            ),
          );

          // Tap Spark segment -> invokes createReceiveAddress(rail: 'spark')!
          await tester.tap(find.byKey(const Key('receive_mode_spark_btn')));
          await tester.pumpAndSettle();

          expect(
            facade.receiveAddressCalls.any(
              (c) => c.rail == 'spark' && c.slot == ProfileSlot.personal,
            ),
            isTrue,
          );
          expect(find.byKey(const Key('receive_spark_view')), findsOneWidget);
          expect(
            find.descendant(
              of: find.byKey(const Key('receive_spark_view')),
              matching: find.byType(QrCodeView),
            ),
            findsOneWidget,
          );

          // 4-char chunked Spark regtest address wrapped in unconditional LTR Directionality!
          final Finder chunkFinder =
              find.byKey(const Key('chunked_spark_address_ltr'));
          expect(chunkFinder, findsOneWidget);
          final Directionality chunkDir = tester.widget<Directionality>(
            find
                .ancestor(
                  of: chunkFinder,
                  matching: find.byType(Directionality),
                )
                .first,
          );
          expect(chunkDir.textDirection, equals(TextDirection.ltr));
          expect(
            tester.widget<Text>(chunkFinder).data,
            startsWith('spar krt1 '),
          );

          expect(
            find.text('Instant · 0 sats fee between Spark & Kijiji wallets.'),
            findsOneWidget,
          );

          final Finder copyBtn = find.byKey(const Key('copy_spark_address_btn'));
          await tester.ensureVisible(copyBtn);
          await tester.pumpAndSettle();
          expect(tester.getSize(copyBtn).height, greaterThanOrEqualTo(44.0));
          expect(find.text('Copy Spark Address'), findsOneWidget);
          await tester.tap(copyBtn);
          await tester.pumpAndSettle();
          expect(find.text('Spark Address Copied'), findsOneWidget);
          expect(tester.takeException(), isNull);
        },
      );

      testWidgets(
        '2. Townsquare article card derives headline from leading Markdown ## heading (or omits blank title box) and cleans raw ##/### hashes and - bullets',
        (WidgetTester tester) async {
          tester.view.physicalSize = const Size(390, 844);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(tester.view.resetPhysicalSize);
          addTearDown(tester.view.resetDevicePixelRatio);

          final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
          );
          final List<TownsquarePostItem> articles = <TownsquarePostItem>[
            const TownsquarePostItem(
              id: 'art_md_heading',
              kind: TownsquarePostKind.article,
              authorName: 'Steward Amina',
              authorInitials: 'SA',
              timestampLabel: '2h ago',
              body:
                  '## Welcome to Kimbo Circular Economy\n\n### Community Rules\n- Pay neighbors in sats\n- Share market updates',
              repliesCount: 0,
              repostsCount: 0,
              zapsSats: 0,
              articleMeta: 'ARTICLE · 4 MIN READ',
              articleHeadline: null,
            ),
            const TownsquarePostItem(
              id: 'art_no_heading',
              kind: TownsquarePostKind.article,
              authorName: 'Steward Amina',
              authorInitials: 'SA',
              timestampLabel: '3h ago',
              body: 'Simple guide body without any markdown title.',
              repliesCount: 0,
              repostsCount: 0,
              zapsSats: 0,
              articleMeta: 'ARTICLE · 2 MIN READ',
              articleHeadline: '',
            ),
          ];

          await tester.pumpWidget(
            MaterialApp(
              theme: buildKijijiTheme(),
              home: Scaffold(
                body: TownsquareTabBody(
                  facade: facade,
                  scope: TownsquareScope.community,
                  filter: TownsquareFilter.all,
                  language: AppLanguage.en,
                  posts: articles,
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

          // Leading "## " extracted cleanly as headline & removed from body; "### " stripped; "- " -> "• "!
          expect(
            find.byKey(const Key('article_headline_art_md_heading')),
            findsOneWidget,
          );
          expect(
            find.text('Welcome to Kimbo Circular Economy'),
            findsOneWidget,
          );
          expect(find.textContaining('##'), findsNothing);
          expect(find.textContaining('###'), findsNothing);
          expect(
            find.textContaining('Community Rules\n• Pay neighbors in sats\n• Share market updates'),
            findsOneWidget,
          );

          // Missing/empty headline omits blank title box cleanly (zero empty Text('')!)
          expect(
            find.byKey(const Key('article_headline_art_no_heading')),
            findsNothing,
          );
          expect(
            find.text('Simple guide body without any markdown title.'),
            findsOneWidget,
          );

          // SEC-POLISH-01 / NB-1: Adversarial ReDoS line with 4000 spaces + lone \r/\u2028/\u2029 completes in < 50ms linear O(n)!
          final String adversarialInput =
              '# ${' ' * 4000}\ra\rb\u2028## Heading 2 ###\u2029+ Bullet item';
          final Stopwatch sw = Stopwatch()..start();
          final ({String? headline, String body}) adversarialOut =
              TownsquareTabBody.formatArticleHeadlineAndBody(
            explicitHeadline: null,
            rawBody: adversarialInput,
          );
          sw.stop();
          expect(sw.elapsedMilliseconds, lessThan(50));
          expect(adversarialOut.headline, isNull);
          expect(
            adversarialOut.body,
            equals('#\na\nb\nHeading 2\n• Bullet item'),
          );
          expect(tester.takeException(), isNull);
        },
      );

      testWidgets(
        '3. SettingsTabBody deduplicates default/empty "My Shop · My Shop" to "My Shop" while preserving custom shop names',
        (WidgetTester tester) async {
          tester.view.physicalSize = const Size(390, 844);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(tester.view.resetPhysicalSize);
          addTearDown(tester.view.resetDevicePixelRatio);

          for (final (String shopName, String expectedTitle) in <(String, String)>[
            ('My Shop', 'My Shop'),
            ('   ', 'My Shop'),
            ('Mama Grace', 'My Shop · Mama Grace'),
          ]) {
            final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
              walletBackupState: WalletBackupState.active,
              isMerchantOrStaff: true,
              shopName: shopName,
            );
            await tester.pumpWidget(
              MaterialApp(
                theme: buildKijijiTheme(),
                home: Scaffold(
                  body: SettingsTabBody(
                    key: ValueKey<String>('settings_shop_$shopName'),
                    facade: facade,
                    snapshot: facade.loadHomeSnapshot(),
                    showDockLabels: true,
                    language: AppLanguage.en,
                    onToggleDockLabels: (_) {},
                    onCompleteBackupUnlock: () {},
                    onOpenBackupQuiz: () {},
                    onOpenMerchantPos: () {},
                    onSelectLanguage: (_) {},
                  ),
                ),
              ),
            );
            await tester.pumpAndSettle();

            final Finder tile = find.byKey(const Key('settings_my_shop_tile'));
            await tester.ensureVisible(tile);
            await tester.pumpAndSettle();
            expect(
              find.descendant(
                of: tile,
                matching: find.text(expectedTitle),
              ),
              findsOneWidget,
            );
            expect(find.text('My Shop · My Shop'), findsNothing);
            expect(tester.takeException(), isNull);
          }
        },
      );

      testWidgets(
        '4. Wallet empty-activity uses compact imageSize=108 so "Receive Bitcoin" CTA sits cleanly above floating bottom dock on 360x780 (1080x2340 @ 3x) without scrolling',
        (WidgetTester tester) async {
          // Samsung S24+ logical viewport: 1080x2340 @ 3.0 DPR = 360x780
          tester.view.physicalSize = const Size(360, 780);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(tester.view.resetPhysicalSize);
          addTearDown(tester.view.resetDevicePixelRatio);

          final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
            initialActivities: const <WalletActivityItem>[],
          );
          await tester.pumpWidget(SovereignCommunityApp(facade: facade));
          await tester.pumpAndSettle();
          await tester.tap(find.byKey(const Key('dock_tab_wallet')));
          await tester.pumpAndSettle();

          final Finder emptyFinder =
              find.byKey(const Key('wallet_empty_activity'));
          expect(emptyFinder, findsOneWidget);
          final EmptyStateStickerView emptyWidget =
              tester.widget<EmptyStateStickerView>(emptyFinder);
          expect(emptyWidget.imageSize, lessThanOrEqualTo(108.0));

          final Finder receiveCta = find.descendant(
            of: emptyFinder,
            matching: find.text('Receive Bitcoin'),
          );
          expect(receiveCta, findsOneWidget);

          final Finder dockFinder = find.byKey(const Key('dock_tab_wallet'));
          final double ctaBottom = tester.getBottomLeft(receiveCta).dy;
          final double dockTop = tester.getTopLeft(dockFinder).dy;
          expect(
            ctaBottom,
            lessThan(dockTop),
            reason:
                '"Receive Bitcoin" CTA bottom ($ctaBottom) must clear floating dock top ($dockTop) without scrolling',
          );
          expect(tester.takeException(), isNull);
        },
      );
    },
  );
}
