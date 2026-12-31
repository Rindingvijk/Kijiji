import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/pos_display_session_client_io.dart';
import 'package:project_communty_app/main.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/bitcoin_amount_sheet.dart';
import 'package:project_communty_app/presentation/screens/customer_pos_display_screen.dart';
import 'package:project_communty_app/presentation/theme.dart';

class _RealLoopbackHttpOverrides extends HttpOverrides {}

class _JargonZapErrorFacade extends FakeAppRuntimeFacade {
  _JargonZapErrorFacade({
    required this.results,
  }) : super(walletBackupState: WalletBackupState.active, balanceSats: 50000);

  final List<WalletOperationResult> results;
  int _callIndex = 0;

  @override
  WalletOperationResult sendNip57Zap({
    required String recipientPubkey,
    required String recipientLud16,
    required int amountSats,
    required String scope,
    String? originScope,
    String? targetEventId,
    String? targetAddress,
    String? channelScope,
    String comment = '',
    bool isShopSlot = false,
    int? relayPayoutTargetUpdatedAtUnix,
    String? confirmedTargetSha256,
    String? idempotencyKey,
    int? maxFeeSats,
  }) {
    final int idx =
        _callIndex < results.length ? _callIndex++ : results.length - 1;
    return results[idx];
  }
}

const List<String> _slice6ForbiddenJargon = <String>[
  'SHA-256',
  'sha256',
  'confirm_target_sha256',
  'NIP-57',
  'NIP-11',
  'LNURL',
  'FQDN',
  'LUD-16',
  'lud16',
  'Spark',
  'TOCTOU',
  'BOLT11',
  'NIP-70',
  'Decision A2',
];

void _assertZeroSlice6Jargon(WidgetTester tester, String surface) {
  for (final Element el in find.byType(Text).evaluate()) {
    final Text widget = el.widget as Text;
    final String text = widget.data ?? '';
    for (final String term in _slice6ForbiddenJargon) {
      expect(
        text,
        isNot(contains(term)),
        reason: 'COPY-PLAIN-01 violation on $surface: "$term" in "$text"',
      );
    }
  }
}

void main() {
  group('Slice 6 — SendNip57Zap, 72h Anti-Swap, & Token-Only POS Display', () {
    test(
        '1. SendNip57Zap security invariants: Decision A2, Web read-only, Shop vs Personal Spend PIN & wallet isolation, originScope block, Mode B/C restricted-channel comment strip, SSRF/HTTP block & 120s duplicate guard',
        () {
      // Web read-only fails closed (`KEYSTORE_UNAVAILABLE`)
      final FakeAppRuntimeFacade webFacade = FakeAppRuntimeFacade(
        isWebSurface: true,
        walletBackupState: WalletBackupState.active,
      );
      final WalletOperationResult webZap = webFacade.sendNip57Zap(
        recipientPubkey: FakeAppRuntimeFacade.aminaPubkey,
        recipientLud16: 'amina@rindingvijk.com',
        amountSats: 210,
        scope: 'LOCAL_COMMUNITY',
      );
      expect(webZap.success, isFalse);
      expect(webZap.errorCode, equals('KEYSTORE_UNAVAILABLE'));

      // Decision A2 locked wallet fails closed (`WALLET_BACKUP_REQUIRED`)
      final FakeAppRuntimeFacade lockedFacade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.lockedUnbacked,
      );
      final WalletOperationResult lockedZap = lockedFacade.sendNip57Zap(
        recipientPubkey: FakeAppRuntimeFacade.aminaPubkey,
        recipientLud16: 'amina@rindingvijk.com',
        amountSats: 210,
        scope: 'LOCAL_COMMUNITY',
      );
      expect(lockedZap.success, isFalse);
      expect(lockedZap.errorCode, equals('WALLET_BACKUP_REQUIRED'));

      // Active native facade with Personal Spend PIN enforcement enabled
      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        requirePersonalSpendPin: true,
        balanceSats: 20000,
        shopBalanceSats: 15000,
      );

      // Personal Spend PIN locked -> PIN_LOCKED_COOLDOWN
      final WalletOperationResult noPinZap = facade.sendNip57Zap(
        recipientPubkey: FakeAppRuntimeFacade.aminaPubkey,
        recipientLud16: 'amina@rindingvijk.com',
        amountSats: 500,
        scope: 'LOCAL_COMMUNITY',
      );
      expect(noPinZap.success, isFalse);
      expect(noPinZap.errorCode, equals('PIN_LOCKED_COOLDOWN'));

      // Unlock Personal PIN ONLY -> Shop slot MUST STILL fail closed (`SEC-P4S6-SPEC-02`)!
      expect(facade.unlockSpendPin('246810').success, isTrue);
      final WalletOperationResult shopLockedZap = facade.sendNip57Zap(
        recipientPubkey: FakeAppRuntimeFacade.aminaPubkey,
        recipientLud16: 'amina@rindingvijk.com',
        amountSats: 500,
        scope: 'LOCAL_COMMUNITY',
        isShopSlot: true,
      );
      expect(shopLockedZap.success, isFalse);
      expect(shopLockedZap.errorCode, equals('PIN_LOCKED_COOLDOWN'));
      expect(facade.balanceSats, equals(20000));
      expect(facade.shopBalanceSats, equals(15000));

      // Unlock Shop PIN -> Shop zap debits shopBalanceSats ONLY, leaving Personal balance untouched!
      expect(facade.unlockShopSpendPin('654321').success, isTrue);
      final WalletOperationResult shopZapOk = facade.sendNip57Zap(
        recipientPubkey: FakeAppRuntimeFacade.aminaPubkey,
        recipientLud16: 'amina@rindingvijk.com',
        amountSats: 1000,
        scope: 'LOCAL_COMMUNITY',
        isShopSlot: true,
        comment: 'Thank you from Mama Grace Stall!',
      );
      expect(shopZapOk.success, isTrue);
      expect(facade.shopBalanceSats, equals(14000));
      expect(facade.balanceSats, equals(20000));
      final Map<String, dynamic> shopZapEvt =
          jsonDecode(shopZapOk.zapRequestEventJson!) as Map<String, dynamic>;
      expect(shopZapEvt['kind'], equals(9734));
      expect(shopZapEvt['pubkey'], equals(FakeAppRuntimeFacade.defaultShopPubkey));

      // Dual-Scope Firewall: LocalCommunity origin -> PublicInternational scope blocked!
      final WalletOperationResult crossScopeBlocked = facade.sendNip57Zap(
        recipientPubkey: FakeAppRuntimeFacade.aminaPubkey,
        recipientLud16: 'amina@rindingvijk.com',
        amountSats: 210,
        scope: 'PUBLIC_INTERNATIONAL',
        originScope: 'LOCAL_COMMUNITY',
      );
      expect(crossScopeBlocked.success, isFalse);
      expect(crossScopeBlocked.errorCode, equals('RELAY_SCOPE_LEAK_BLOCKED'));

      // Mode B/C restricted-channel comment strip (`SEC-P4S6-SPEC-03`)
      final WalletOperationResult restrictedZap = facade.sendNip57Zap(
        recipientPubkey: FakeAppRuntimeFacade.aminaPubkey,
        recipientLud16: 'amina@rindingvijk.com',
        amountSats: 250,
        scope: 'LOCAL_COMMUNITY',
        originScope: 'LOCAL_COMMUNITY',
        channelScope: 'maternal_cohort_2026',
        comment: 'Private maternal clinic note must NEVER leave device!',
      );
      expect(restrictedZap.success, isTrue);
      final Map<String, dynamic> restrictedEvt =
          jsonDecode(restrictedZap.zapRequestEventJson!) as Map<String, dynamic>;
      expect(restrictedEvt['content'], isEmpty);
      expect(
        (restrictedEvt['tags'] as List<dynamic>).any(
          (dynamic t) => t is List<dynamic> && t.length == 1 && t.first == '-',
        ),
        isTrue,
      );

      // Plaintext HTTP & private/SSRF LNURL domains blocked fail-closed
      final WalletOperationResult httpZap = facade.sendNip57Zap(
        recipientPubkey: FakeAppRuntimeFacade.aminaPubkey,
        recipientLud16: 'http://evil.example/.well-known/lnurlp/amina',
        amountSats: 100,
        scope: 'LOCAL_COMMUNITY',
      );
      expect(httpZap.success, isFalse);
      expect(httpZap.errorCode, equals('WALLET_PLAINTEXT_HTTP_LNURL_BLOCKED'));

      for (final String badDomain in <String>[
        'amina@router.local',
        'amina@hidden.onion',
        'amina@relay.corp',
        'amina@internal.intranet',
      ]) {
        final WalletOperationResult ssrfZap = facade.sendNip57Zap(
          recipientPubkey: FakeAppRuntimeFacade.aminaPubkey,
          recipientLud16: badDomain,
          amountSats: 100,
          scope: 'LOCAL_COMMUNITY',
        );
        expect(ssrfZap.success, isFalse);
        expect(ssrfZap.errorCode, equals('WALLET_LNURL_SSRF_BLOCKED'));
      }

      // Pre-debit 120s duplicate guard (`WALLET_DUPLICATE_PAYMENT_GUARD`)
      final WalletOperationResult dupZap = facade.sendNip57Zap(
        recipientPubkey: FakeAppRuntimeFacade.aminaPubkey,
        recipientLud16: 'amina@rindingvijk.com',
        amountSats: 250,
        scope: 'LOCAL_COMMUNITY',
      );
      expect(dupZap.success, isFalse);
      expect(dupZap.errorCode, equals('WALLET_DUPLICATE_PAYMENT_GUARD'));

      // Advancing clock past 120s permits new zap cleanly (keep PIN within 300s!)
      facade.nowUnix += 121;
      final WalletOperationResult afterWindowZap = facade.sendNip57Zap(
        recipientPubkey: FakeAppRuntimeFacade.aminaPubkey,
        recipientLud16: 'amina@rindingvijk.com',
        amountSats: 250,
        scope: 'LOCAL_COMMUNITY',
      );
      expect(afterWindowZap.success, isTrue);
    });

    test(
        '2. Target-bound single-use 72h anti-swap engine: unified lud16/HTTPS canonicalization, TOCTOU target-B rejection, replay rejection, TTL expiry, ephemeral BOLT11 isolation & lockAndWipeWebSession durability boundary',
        () {
      // Unified canonicalization: lud16 & https://domain[:443]/.well-known/lnurlp/local[/] hash identically!
      final ClassifiedPayoutTarget c1 = AppRuntimeFacade.classifyAndHashPayoutTargetV1(
        'MamaGrace@RINDINGVIJK.COM',
      );
      final ClassifiedPayoutTarget c2 = AppRuntimeFacade.classifyAndHashPayoutTargetV1(
        'https://rindingvijk.com:443/.well-known/lnurlp/mamagrace/',
      );
      expect(c1.targetClass, equals(PayoutTargetClass.reusableMerchantTarget));
      expect(c2.targetClass, equals(PayoutTargetClass.reusableMerchantTarget));
      expect(c1.targetSha256, equals(c2.targetSha256));
      expect(c1.targetSha256.length, equals(64));

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        balanceSats: 50000,
      );

      // 1. First sighting pins Mama Grace's target hash
      final WalletOperationResult firstPay = facade.executeSendPayment(
        'mamagrace@rindingvijk.com',
        1000,
        merchantPubkey: FakeAppRuntimeFacade.defaultShopPubkey,
      );
      expect(firstPay.success, isTrue);
      final String initialPin = facade
          .pinnedMerchantTargetSha256ForTest(FakeAppRuntimeFacade.defaultShopPubkey)!;
      expect(initialPin, equals(c1.targetSha256));

      // 2. Paying via equivalent HTTPS LNURL form does NOT trigger false swap!
      final WalletOperationResult equivPay = facade.executeSendPayment(
        'https://rindingvijk.com:443/.well-known/lnurlp/mamagrace/',
        1000,
        merchantPubkey: FakeAppRuntimeFacade.defaultShopPubkey,
      );
      expect(equivPay.success, isTrue);

      // 3. Paying an ephemeral mainnet BOLT11 invoice NEVER corrupts or overwrites the pinned merchant address!
      final String ephemeralBolt11 = encodeBech32(
        'lnbc15000n',
        const <int>[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
      );
      final WalletOperationResult bolt11Pay = facade.executeSendPayment(
        ephemeralBolt11,
        1500,
        merchantPubkey: FakeAppRuntimeFacade.defaultShopPubkey,
      );
      expect(bolt11Pay.success, isTrue);
      expect(
        facade.pinnedMerchantTargetSha256ForTest(
          FakeAppRuntimeFacade.defaultShopPubkey,
        ),
        equals(initialPin),
      );

      // 4. Ephemeral BOLT11 still enforces relay-reported 72h warning!
      final WalletOperationResult bolt11Warn = facade.executeSendPayment(
        ephemeralBolt11,
        1500,
        merchantPubkey: FakeAppRuntimeFacade.defaultShopPubkey,
        relayPayoutTargetUpdatedAtUnix: facade.nowUnix - 3600,
      );
      expect(bolt11Warn.requiresPayoutTargetChangeConfirmation, isTrue);

      // 5. Silent swap to target A -> blocked with target-A digest; old pin remains intact!
      final WalletOperationResult swapChallengeA = facade.executeSendPayment(
        'newshop@rindingvijk.com',
        1000,
        merchantPubkey: FakeAppRuntimeFacade.defaultShopPubkey,
      );
      expect(swapChallengeA.success, isFalse);
      expect(swapChallengeA.requiresPayoutTargetChangeConfirmation, isTrue);
      final String targetADigest = swapChallengeA.pendingConfirmTargetSha256!;
      expect(
        facade.pinnedMerchantTargetSha256ForTest(
          FakeAppRuntimeFacade.defaultShopPubkey,
        ),
        equals(initialPin),
      );

      // 6. TOCTOU protection: confirming target A's digest MUST NEVER authorize swapped target B!
      final WalletOperationResult toctouTargetB = facade.executeSendPayment(
        'attacker@evil.example',
        1000,
        merchantPubkey: FakeAppRuntimeFacade.defaultShopPubkey,
        confirmedTargetSha256: targetADigest,
      );
      expect(toctouTargetB.success, isFalse);
      expect(toctouTargetB.requiresPayoutTargetChangeConfirmation, isTrue);
      expect(
        toctouTargetB.pendingConfirmTargetSha256,
        isNot(equals(targetADigest)),
      );
      expect(
        facade.pinnedMerchantTargetSha256ForTest(
          FakeAppRuntimeFacade.defaultShopPubkey,
        ),
        equals(initialPin),
      );

      // 7. Presenting target A's exact digest confirms target A ONCE, updates pin, and consumes challenge!
      final WalletOperationResult swapConfirmOk = facade.executeSendPayment(
        'newshop@rindingvijk.com',
        1000,
        merchantPubkey: FakeAppRuntimeFacade.defaultShopPubkey,
        confirmedTargetSha256: targetADigest,
      );
      expect(swapConfirmOk.success, isTrue);
      expect(
        facade.pinnedMerchantTargetSha256ForTest(
          FakeAppRuntimeFacade.defaultShopPubkey,
        ),
        equals(targetADigest),
      );

      // 8. Replay protection: reusing consumed targetADigest within 72h fails closed (needs fresh confirmation!)
      final WalletOperationResult replayBlocked = facade.executeSendPayment(
        'newshop@rindingvijk.com',
        1000,
        merchantPubkey: FakeAppRuntimeFacade.defaultShopPubkey,
        confirmedTargetSha256: targetADigest,
      );
      expect(replayBlocked.success, isFalse);
      expect(replayBlocked.requiresPayoutTargetChangeConfirmation, isTrue);

      // 9. 120s volatile challenge TTL expiry
      final String freshChallenge = replayBlocked.pendingConfirmTargetSha256!;
      facade.nowUnix += 121;
      final WalletOperationResult expiredConfirm = facade.executeSendPayment(
        'newshop@rindingvijk.com',
        1000,
        merchantPubkey: FakeAppRuntimeFacade.defaultShopPubkey,
        confirmedTargetSha256: freshChallenge,
      );
      expect(expiredConfirm.success, isFalse);
      expect(expiredConfirm.requiresPayoutTargetChangeConfirmation, isTrue);

      // 10. lockAndWipeWebSession() wipes volatile pending confirmations & recent zap attempts,
      //     while PRESERVING durable merchant_payout_pins (`SEC-P4S6-SPEC-04`)!
      expect(facade.pendingPayoutConfirmationsCountForTest, greaterThan(0));
      facade.lockAndWipeWebSession();
      expect(facade.pendingPayoutConfirmationsCountForTest, equals(0));
      expect(facade.recentZapAttemptsCountForTest, equals(0));
      expect(
        facade.pinnedMerchantTargetSha256ForTest(
          FakeAppRuntimeFacade.defaultShopPubkey,
        ),
        equals(targetADigest),
      );
    });

    testWidgets(
        '3. BitcoinAmountSheet & Townsquare Post Zap UI: Profile Zap routes through sendNip57Zap, 72h confirmation card appears on swap, clears immediately on recipient edit, & zero jargon (COPY-PLAIN-01)',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        balanceSats: 100000,
      );

      // First pin Mama Grace's original address
      expect(
        facade
            .executeSendPayment(
              'mamagrace@rindingvijk.com',
              1000,
              merchantPubkey: FakeAppRuntimeFacade.defaultShopPubkey,
            )
            .success,
        isTrue,
      );

      // Mount BitcoinAmountSheet in `send` mode pointing at swapped address for Mama Grace
      await tester.pumpWidget(
        MaterialApp(
          theme: buildKijijiTheme(),
          home: Scaffold(
            body: BitcoinAmountSheet(
              mode: BitcoinAmountSheetMode.send,
              facade: facade,
              snapshot: facade.loadHomeSnapshot(),
              recipientTarget: 'swapped_grace@rindingvijk.com',
              recipientDisplayName: 'Mama Grace Fresh Produce',
              recipientPubkey: FakeAppRuntimeFacade.defaultShopPubkey,
              initialAmountSats: 1500,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Tapping primary CTA triggers 72h confirmation card (NEVER auto-confirms!)
      await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('amount_sheet_payout_change_confirm_card')),
        findsOneWidget,
      );
      expect(
        find.byKey(const Key('amount_sheet_confirm_payout_change_btn')),
        findsOneWidget,
      );
      _assertZeroSlice6Jargon(tester, 'BitcoinAmountSheet 72h confirm card');

      // Editing recipient via Change clears pending confirmation card IMMEDIATELY (`SEC-P4S6-SPEC-04`)!
      await tester.tap(find.byKey(const Key('send_change_recipient_btn')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('amount_sheet_payout_change_confirm_card')),
        findsNothing,
      );
      await tester.enterText(
        find.byKey(const Key('amount_sheet_recipient_input')),
        'another_shop@rindingvijk.com',
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('send_step1_continue_btn')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('amount_sheet_payout_change_confirm_card')),
        findsNothing,
      );

      // Submitting the new swapped address triggers a fresh target-bound 72h confirmation card;
      // tapping Confirm & Pay confirms ONCE for `another_shop@rindingvijk.com` and completes payment!
      await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('amount_sheet_payout_change_confirm_card')),
        findsOneWidget,
      );
      await tester.ensureVisible(
        find.byKey(const Key('amount_sheet_confirm_payout_change_btn')),
      );
      await tester.tap(
        find.byKey(const Key('amount_sheet_confirm_payout_change_btn')),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('amount_sheet_paid_view')), findsOneWidget);
      expect(
        facade.pinnedMerchantTargetSha256ForTest(
          FakeAppRuntimeFacade.defaultShopPubkey,
        ),
        equals(
          AppRuntimeFacade.classifyAndHashPayoutTargetV1(
            'another_shop@rindingvijk.com',
          ).targetSha256,
        ),
      );

      // Now test Profile Zap mode through PublicProfileSheet -> BitcoinAmountSheet -> sendNip57Zap + 72h confirm!
      facade.updatePeerProfileLud16ForTest(
        FakeAppRuntimeFacade.defaultShopPubkey,
        'swapped_shop@rindingvijk.com',
        payoutTargetUpdatedAtUnix: facade.nowUnix - 600,
        payoutTargetChangedRecently: true,
      );
      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      // Townsquare Post Zap on ts_discount_1 (author: Mama Grace whose address swapped!)
      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('zap_post_ts_discount_1')),
        180,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('zap_post_ts_discount_1')));
      await tester.pumpAndSettle();

      // Blocking 72h confirmation dialog renders with zero jargon!
      expect(
        find.byKey(const Key('post_zap_payout_change_dialog')),
        findsOneWidget,
      );
      _assertZeroSlice6Jargon(tester, 'Townsquare Post Zap 72h confirm dialog');

      // Cancel -> post zap counter unchanged (420)
      await tester.tap(
        find.byKey(const Key('post_zap_payout_change_cancel_btn')),
      );
      await tester.pumpAndSettle();
      expect(find.text('420'), findsOneWidget);

      // Re-tap Zap -> Confirm & Zap -> succeeds and increments 420 -> 441!
      await tester.tap(find.byKey(const Key('zap_post_ts_discount_1')));
      await tester.pumpAndSettle();
      await tester.tap(
        find.byKey(const Key('post_zap_payout_change_confirm_btn')),
      );
      await tester.pumpAndSettle();
      expect(find.text('441'), findsOneWidget);

      // Open PublicProfileSheet for Amina O. -> Zap / Pay -> routes through sendNip57Zap -> inline Paid!
      await tester.tap(find.byKey(const Key('post_author_tap_ts_note_1')));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.byKey(const Key('public_profile_pay_btn')));
      await tester.tap(find.byKey(const Key('public_profile_pay_btn')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('amount_sheet_paid_view')), findsOneWidget);
      expect(
        facade.pinnedMerchantTargetSha256ForTest(FakeAppRuntimeFacade.aminaPubkey),
        isNotNull,
      );
      expect(tester.takeException(), isNull);
    });

    testWidgets(
        '4. Token-only 2nd-screen POS Display lifecycle: active -> paid -> clear, active -> 404/not_found -> clear, legacy ?inv= ignored, & client-side BOLT11 mismatch rejected',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      // Token generator & token-only share URL contract
      final String generated =
          AppRuntimeFacade.generateReadOnlyPosDisplayToken();
      expect(isValidPosDisplayToken(generated), isTrue);
      final String shareUrl = AppRuntimeFacade.buildShareUrlForPosDisplay(
        'https://relay.kijiji.example',
        generated,
      );
      expect(shareUrl, equals('https://relay.kijiji.example/?pos_display=$generated'));
      expect(
        () => AppRuntimeFacade.buildShareUrlForPosDisplay(
          'https://relay.kijiji.example',
          'bad_token',
        ),
        throwsArgumentError,
      );

      const String tok = 'pos_00112233445566778899aabbccddeeff';
      final String valid2500Inv = encodeBech32(
        'lnbc25000n',
        const <int>[1, 0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
      );
      final String mismatched5000Inv = encodeBech32(
        'lnbc50000n',
        const <int>[1, 0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
      );

      // A. Legacy ?inv= ignored fail-closed even when ?pos_display= token is valid
      final InMemoryPosDisplaySessionClient client =
          InMemoryPosDisplaySessionClient();
      await tester.pumpWidget(
        buildRootAppForUri(
          Uri.parse(
            'https://pay.kijiji.example/?pos_display=$tok&sats=2500&inv=$valid2500Inv&shop=Spoof',
          ),
          isWeb: true,
          posSessionClient: client,
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byType(CustomerPosDisplayScreen), findsOneWidget);
      expect(find.byKey(const Key('pos_display_idle')), findsOneWidget);
      expect(find.byKey(const Key('pos_display_active_qr')), findsNothing);
      expect(find.text('Spoof'), findsNothing);

      // B. Server pushes mismatched BOLT11 (5000 sats invoice vs 2500 amountSats) -> rejected fail-closed!
      client.putSession(
        PosDisplaySessionSnapshot(
          token: tok,
          status: 'active',
          amountSats: 2500,
          fiatMajor: 250,
          fiatCurrency: 'KES',
          shopName: 'Mama Grace',
          invoice: mismatched5000Inv,
          expiresAtUnix: 1700000900,
        ),
      );
      await tester.pump(const Duration(seconds: 3));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('pos_display_active_qr')), findsNothing);
      expect(find.byKey(const Key('pos_display_idle')), findsOneWidget);

      // C. Server pushes matching 2500 sats BOLT11 -> active QR renders -> 404 delete clears QR immediately!
      client.putSession(
        PosDisplaySessionSnapshot(
          token: tok,
          status: 'active',
          amountSats: 2500,
          fiatMajor: 250,
          fiatCurrency: 'KES',
          shopName: 'Mama Grace',
          invoice: valid2500Inv,
          expiresAtUnix: 1700000900,
        ),
      );
      await tester.pump(const Duration(seconds: 3));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('pos_display_active_qr')), findsOneWidget);
      expect(find.text('250 KES'), findsOneWidget);

      client.removeSession(tok);
      await tester.pump(const Duration(seconds: 3));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('pos_display_active_qr')), findsNothing);
      expect(find.byKey(const Key('pos_display_idle')), findsOneWidget);

      // D. Active -> Paid -> QR cleared + green celebration -> auto-reset to Idle
      client.putSession(
        PosDisplaySessionSnapshot(
          token: tok,
          status: 'active',
          amountSats: 2500,
          fiatMajor: 250,
          fiatCurrency: 'KES',
          shopName: 'Mama Grace',
          invoice: valid2500Inv,
          expiresAtUnix: 1700000900,
        ),
      );
      await tester.pump(const Duration(seconds: 3));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('pos_display_active_qr')), findsOneWidget);

      client.markPaid(tok);
      await tester.pump(const Duration(seconds: 3));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('pos_display_active_qr')), findsNothing);
      expect(find.byKey(const Key('pos_display_paid_green')), findsOneWidget);

      await tester.pump(const Duration(seconds: 5));
      await tester.pumpAndSettle();
      expect(find.byType(CustomerPosDisplayScreen), findsOneWidget);
      expect(find.byKey(const Key('pos_display_idle')), findsOneWidget);
      expect(tester.takeException(), isNull);
    });

    test(
        '5. IoPosDisplaySessionClient real loopback HTTP transport: 200 JSON (<4 KiB), 404, 0 redirects, non-JSON Content-Type, >4 KiB body cap (Content-Length & chunked), invalid token pre-check & offline default',
        () async {
      expect(maxPosDisplayResponseBytes, equals(4 * 1024));
      await HttpOverrides.runWithHttpOverrides(
        () async {
          const String validToken = 'pos_fedcba9876543210fedcba9876543210';

          // Default unconfigured IO client makes ZERO network calls
          const IoPosDisplaySessionClient defaultIo =
              IoPosDisplaySessionClient();
          expect(await defaultIo.fetchSession(validToken), isNull);

          int hits = 0;
          String mode = 'ok';
          final HttpServer server = await HttpServer.bind(
            InternetAddress.loopbackIPv4,
            0,
          );
          addTearDown(() => server.close(force: true));

          server.listen((HttpRequest req) async {
            hits++;
            try {
              if (mode == 'ok') {
                final String okPayload = jsonEncode(<String, dynamic>{
                  'status': 'pending',
                  'amount_sats': 3500,
                  'fiat_major': 350,
                  'fiat_currency': 'KES',
                  'shop_name': 'Mama Grace',
                  'invoice': 'spark1qpzry9x8gf2tvdw0s3jn54khce6mua7l',
                  'expires_at_unix': 1700000900,
                });
                req.response
                  ..statusCode = HttpStatus.ok
                  ..headers.contentType = ContentType.json
                  ..write(okPayload);
              } else if (mode == '404') {
                req.response.statusCode = HttpStatus.notFound;
              } else if (mode == 'redirect') {
                req.response
                  ..statusCode = HttpStatus.found
                  ..headers.set(HttpHeaders.locationHeader, '/other');
              } else if (mode == 'html') {
                req.response
                  ..statusCode = HttpStatus.ok
                  ..headers.contentType = ContentType.html
                  ..write('<html><body>bad</body></html>');
              } else if (mode == 'oversized') {
                final List<int> payloadBytes =
                    utf8.encode('{"pad":"${'a' * (5 * 1024)}"}');
                req.response
                  ..statusCode = HttpStatus.ok
                  ..headers.contentType = ContentType.json
                  ..contentLength = payloadBytes.length
                  ..add(payloadBytes);
              } else if (mode == 'oversized_chunked') {
                req.response
                  ..statusCode = HttpStatus.ok
                  ..headers.contentType = ContentType.json
                  ..bufferOutput = false
                  ..contentLength = -1;
                req.response.write('{"pad":"');
                for (int i = 0; i < 5; i++) {
                  req.response.write('a' * 1024);
                  await req.response.flush();
                }
                req.response.write('"}');
              }
              await req.response.close();
            } on Object {
              // Client intentionally resets socket early on rejected responses.
            }
          });

          final IoPosDisplaySessionClient client = IoPosDisplaySessionClient(
            baseOrigin: Uri.parse('http://127.0.0.1:${server.port}'),
          );

          // Invalid token fails closed BEFORE hitting HTTP server (0 requests!)
          expect(await client.fetchSession('not_a_valid_token'), isNull);
          expect(hits, equals(0));

          // HTTP 200 valid < 4 KiB JSON normalizes "pending" -> "active"
          mode = 'ok';
          final PosDisplaySessionSnapshot? snap =
              await client.fetchSession(validToken);
          expect(snap, isNotNull);
          expect(snap!.status, equals('active'));
          expect(snap.amountSats, equals(3500));
          expect(snap.shopName, equals('Mama Grace'));

          // HTTP 404 -> null
          mode = '404';
          expect(await client.fetchSession(validToken), isNull);

          // HTTP 302 redirect -> fail-closed null (0 redirects followed)
          final int hitsBeforeRedirect = hits;
          mode = 'redirect';
          expect(await client.fetchSession(validToken), isNull);
          expect(hits, equals(hitsBeforeRedirect + 1));

          // Non-JSON Content-Type -> fail-closed null
          mode = 'html';
          expect(await client.fetchSession(validToken), isNull);

          // Oversized > 4 KiB (5 KiB) with Content-Length -> fail-closed null
          mode = 'oversized';
          expect(await client.fetchSession(validToken), isNull);

          // Oversized > 4 KiB (5 KiB) chunked stream -> fail-closed null
          mode = 'oversized_chunked';
          expect(await client.fetchSession(validToken), isNull);
        },
        _RealLoopbackHttpOverrides(),
      );
    });

    test(
        '6. DAG-03 & Web CSP static audit: ZERO forbidden imports in lib/presentation/**, relative same-origin path & abort cleanup in web POS client, zero drain() on IO early returns',
        () {
      final Directory presentationDir = Directory('lib/presentation');
      expect(presentationDir.existsSync(), isTrue);
      final RegExp forbiddenImportRe = RegExp(
        r'''^\s*import\s+['"][^'"]*(dart:ffi|package:ffi|core/security|rust_ffi_runtime_facade\.dart|dart:io|dart:js_interop|dart:html|package:web)''',
        multiLine: true,
      );
      for (final FileSystemEntity entity
          in presentationDir.listSync(recursive: true)) {
        if (entity is File && entity.path.endsWith('.dart')) {
          final String src = entity.readAsStringSync();
          expect(
            forbiddenImportRe.hasMatch(src),
            isFalse,
            reason: 'DAG-03 violation in ${entity.path}: forbidden import',
          );
        }
      }

      // Verify Web POS client uses strictly relative same-origin path, aborts incomplete fetch in finally, & zero dart:html / package:web
      final File webClientFile = File(
        'lib/application/pos_display_session_client_web.dart',
      );
      expect(webClientFile.existsSync(), isTrue);
      final String webSrc = webClientFile.readAsStringSync();
      expect(webSrc, contains("'/api/v1/pos-display/sessions/\$cleanToken'"));
      expect(webSrc, contains('bool completed = false;'));
      expect(webSrc, contains('if (!completed)'));
      expect(webSrc, contains('controller.abort();'));
      expect(webSrc, isNot(contains('dart:html')));
      expect(webSrc, isNot(contains('package:web')));

      // Verify IO POS client resets socket directly without draining hostile early-return responses
      final File ioClientFile = File(
        'lib/application/pos_display_session_client_io.dart',
      );
      expect(ioClientFile.existsSync(), isTrue);
      final String ioSrc = ioClientFile.readAsStringSync();
      expect(ioSrc, isNot(contains('response.drain')));
    });

    testWidgets(
        '7. Townsquare Post Zap error SnackBar: plain-language mapping on known & unknown error codes + retry path with ZERO LNURL/NIP-57/NIP-11/FQDN jargon (COPY-PLAIN-01)',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final _JargonZapErrorFacade facade = _JargonZapErrorFacade(
        results: const <WalletOperationResult>[
          // 1. Known error code carrying raw Rust safe_detail jargon
          WalletOperationResult(
            success: false,
            errorCode: 'WALLET_LNURL_SSRF_BLOCKED',
            message: 'LNURL NIP-57 NIP-11 FQDN callback rejected by SSRF guard',
            traceId: 'trace-zap-ssrf-01',
          ),
          // 2. Unknown error code carrying raw Rust safe_detail jargon
          WalletOperationResult(
            success: false,
            errorCode: 'UNMAPPED_RUST_PROTOCOL_FAULT',
            message: 'Raw LNURL NIP-57 NIP-11 FQDN internal safe_detail',
            traceId: 'trace-zap-unknown-02',
          ),
          // 3. 72h payout change challenge followed by jargon retry failure
          WalletOperationResult(
            success: false,
            errorCode: 'WALLET_PAYOUT_TARGET_RECENTLY_CHANGED',
            message: 'SHA-256 confirm_target_sha256 LNURL mismatch',
            pendingConfirmTargetSha256:
                '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
            traceId: 'trace-zap-challenge-03',
          ),
          WalletOperationResult(
            success: false,
            errorCode: 'WALLET_SSP_UNREACHABLE',
            message: 'LNURL NIP-57 NIP-11 FQDN upstream timeout',
            traceId: 'trace-zap-retry-04',
          ),
        ],
      );

      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();

      // 1. Known error code -> plain-language copy + trace_id, ZERO jargon
      await tester.scrollUntilVisible(
        find.byKey(const Key('zap_post_ts_discount_1')),
        180,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('zap_post_ts_discount_1')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('post_zap_error_snackbar')), findsOneWidget);
      expect(
        find.text(
          'That payment address cannot be reached safely. Please verify the address.',
        ),
        findsOneWidget,
      );
      expect(find.text('trace_id: trace-zap-ssrf-01'), findsOneWidget);
      _assertZeroSlice6Jargon(tester, 'Townsquare Post Zap SSRF SnackBar');

      // 2. Unknown error code -> calm fallback copy + trace_id, ZERO raw jargon
      await tester.tap(find.byKey(const Key('zap_post_ts_discount_1')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('post_zap_error_snackbar')), findsOneWidget);
      expect(
        find.text('Could not complete zap right now. Please try again.'),
        findsOneWidget,
      );
      expect(find.text('trace_id: trace-zap-unknown-02'), findsOneWidget);
      _assertZeroSlice6Jargon(tester, 'Townsquare Post Zap fallback SnackBar');

      // 3. 72h confirmation retry failure -> plain-language copy + trace_id, ZERO jargon
      await tester.tap(find.byKey(const Key('zap_post_ts_discount_1')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('post_zap_payout_change_dialog')),
        findsOneWidget,
      );
      await tester.tap(
        find.byKey(const Key('post_zap_payout_change_confirm_btn')),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('post_zap_error_snackbar')), findsOneWidget);
      expect(
        find.text(
          'Could not reach the recipient payment server right now. Please try again shortly.',
        ),
        findsOneWidget,
      );
      expect(find.text('trace_id: trace-zap-retry-04'), findsOneWidget);
      _assertZeroSlice6Jargon(tester, 'Townsquare Post Zap retry SnackBar');
      expect(tester.takeException(), isNull);
    });
  });
}
