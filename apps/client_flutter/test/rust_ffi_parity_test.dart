// Real Rust `cdylib` <-> Flutter `dart:ffi` Host Parity Test (`ADR-0002` §7 #2, Phase 4 Slices 2–4).
//
// Uses `RustAppRuntimeLibrary` directly from `lib/application/rust_ffi_runtime_facade.dart`
// (`CR-P4S3-09`: zero duplicated FFI bridge code!) and executes real Rust `AppRuntime`
// custody, NIP-49 export, BIP-340 Schnorr signing, NIP-70 Scope Firewall, Spark wallet,
// Base58Check Mainnet L1, Decision A1 Merchant POS/Staff Delegation, and Web Companion parity.

import 'dart:convert';
import 'dart:ffi';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart' as mui;
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/rust_ffi_runtime_facade.dart';
import 'package:project_communty_app/presentation/app_shell.dart';

void main() {
  late RustAppRuntimeLibrary bridge;

  setUpAll(() {
    bridge = RustAppRuntimeLibrary(
      RustAppRuntimeLibrary.openWorkspaceDebugLibrary(),
    );
  });

  test(
      'Native Rust cdylib FFI parity: Decision A2 backup quiz + Spend PIN 299s/301s expiry + PIN-gated word export',
      () {
    final Pointer<Void> handle =
        bridge.newVirtual(isWeb: false, initialUnix: 1700000000);
    try {
      // 1. Provision separated native vault (real OS CSPRNG + Rust core-custody)
      final Map<String, dynamic> prov =
          bridge.provisionNative(handle, '246810', 'ffi-t-prov');
      expect(prov['status'], equals('ok'));
      expect((prov['message'] as String).length, equals(64));

      // 2. Decision A2: Receive blocked until 12-word + 3-word quiz completes!
      final Map<String, dynamic> recvBlocked = bridge.dispatch(
        handle,
        <String, dynamic>{
          'command': 'request_receive_invoice',
          'amount_sats': 1000,
        },
        'ffi-t-recv-blk',
      );
      expect(recvBlocked['status'], equals('err'));
      expect(
        (recvBlocked['error'] as Map<String, dynamic>)['code'],
        equals('WALLET_BACKUP_REQUIRED'),
      );

      // 3. Fetch 12 words during LockedUnbacked onboarding -> wrong quiz fails -> valid quiz unlocks Active!
      final Map<String, dynamic> wordsResp =
          bridge.getBackupWords(handle, 'ffi-t-words-1');
      expect(wordsResp['status'], equals('ok'));
      final List<String> words =
          (wordsResp['words'] as List<dynamic>).cast<String>();
      expect(words.length, equals(12));

      final Map<String, dynamic> badQuiz = bridge.completeBackupQuiz(
        handle,
        <int>[0, 5, 11],
        <String>['wrongword', words[5], words[11]],
        'ffi-t-quiz-bad',
      );
      expect(badQuiz['status'], equals('err'));
      expect(
        (badQuiz['error'] as Map<String, dynamic>)['code'],
        equals('WALLET_BACKUP_REQUIRED'),
      );

      final Map<String, dynamic> okQuiz = bridge.completeBackupQuiz(
        handle,
        <int>[0, 5, 11],
        <String>[words[0], words[5], words[11]],
        'ffi-t-quiz-ok',
      );
      expect(okQuiz['status'], equals('ok'));
      expect(okQuiz['message'], equals('Active'));

      // 4. Receive now allowed; Send & re-exporting words blocked until Spend PIN unlocked (`SEC-P4S1-08`)!
      final Map<String, dynamic> recvOk = bridge.dispatch(
        handle,
        <String, dynamic>{
          'command': 'request_receive_invoice',
          'amount_sats': 1000,
        },
        'ffi-t-recv-ok',
      );
      expect(recvOk['status'], equals('ok'));

      final Map<String, dynamic> sendBlocked = bridge.dispatch(
        handle,
        <String, dynamic>{
          'command': 'request_send_payment',
          'amount_sats': 500,
        },
        'ffi-t-send-blk',
      );
      expect(sendBlocked['status'], equals('err'));
      expect(
        (sendBlocked['error'] as Map<String, dynamic>)['code'],
        equals('PIN_LOCKED_COOLDOWN'),
      );

      final Map<String, dynamic> wordsLocked =
          bridge.getBackupWords(handle, 'ffi-t-words-locked');
      expect(wordsLocked['status'], equals('err'));
      expect(
        (wordsLocked['error'] as Map<String, dynamic>)['code'],
        equals('PIN_LOCKED_COOLDOWN'),
      );

      // 5. Unlock Spend PIN -> Send & word re-export allowed -> `+299s` still active -> `+2s` (`+301s`) expires!
      final Map<String, dynamic> pinOk = bridge.dispatch(
        handle,
        <String, dynamic>{'command': 'unlock_spend_pin', 'pin': '246810'},
        'ffi-t-pin-ok',
      );
      expect(pinOk['status'], equals('ok'));

      final Map<String, dynamic> wordsUnlocked =
          bridge.getBackupWords(handle, 'ffi-t-words-unlocked');
      expect(wordsUnlocked['status'], equals('ok'));
      expect((wordsUnlocked['words'] as List<dynamic>).length, equals(12));

      expect(bridge.advanceClock(handle, 299), equals(1));
      final Map<String, dynamic> sendStillOk = bridge.dispatch(
        handle,
        <String, dynamic>{
          'command': 'request_send_payment',
          'amount_sats': 500,
        },
        'ffi-t-send-299',
      );
      expect(sendStillOk['status'], equals('ok'));

      expect(bridge.advanceClock(handle, 2), equals(1));
      final Map<String, dynamic> sendExpired = bridge.dispatch(
        handle,
        <String, dynamic>{
          'command': 'request_send_payment',
          'amount_sats': 500,
        },
        'ffi-t-send-exp',
      );
      expect(sendExpired['status'], equals('err'));
      expect(
        (sendExpired['error'] as Map<String, dynamic>)['code'],
        equals('PIN_LOCKED_COOLDOWN'),
      );
    } finally {
      bridge.dropHandle(handle);
    }
  });

  test(
      'Web Companion Rust cdylib FFI parity: zero seed custody + receive blocked + NIP-04 rejected + NIP-44 paired + lock_and_wipe',
      () {
    final Pointer<Void> handle =
        bridge.newVirtual(isWeb: true, initialUnix: 1700000000);
    try {
      // Zero native seed custody on Web (`OQ-008` / `DAG-04`)
      final Map<String, dynamic> webProv =
          bridge.provisionNative(handle, '246810', 'ffi-t-web-prov');
      expect(webProv['status'], equals('err'));
      expect(
        (webProv['error'] as Map<String, dynamic>)['code'],
        equals('KEYSTORE_UNAVAILABLE'),
      );

      // Web receive strictly blocked (`KEYSTORE_UNAVAILABLE`)
      final Map<String, dynamic> webRecv = bridge.dispatch(
        handle,
        <String, dynamic>{
          'command': 'request_receive_invoice',
          'amount_sats': 500,
        },
        'ffi-t-web-recv',
      );
      expect(webRecv['status'], equals('err'));
      expect(
        (webRecv['error'] as Map<String, dynamic>)['code'],
        equals('KEYSTORE_UNAVAILABLE'),
      );

      // Legacy NIP-04 strictly rejected (`NEG-01`)
      final Map<String, dynamic> nip04 = bridge.dispatch(
        handle,
        <String, dynamic>{
          'command': 'pair_web_nip46',
          'encryption_scheme': 'nip04',
        },
        'ffi-t-web-nip04',
      );
      expect(nip04['status'], equals('err'));
      expect(
        (nip04['error'] as Map<String, dynamic>)['code'],
        equals('RELAY_NIP04_FORBIDDEN'),
      );

      // NIP-44 pairing succeeds
      final Map<String, dynamic> nip44 = bridge.dispatch(
        handle,
        <String, dynamic>{
          'command': 'pair_web_nip46',
          'encryption_scheme': 'nip44',
        },
        'ffi-t-web-nip44',
      );
      expect(nip44['status'], equals('ok'));
      expect(nip44['message'], equals('Nip46MobileCompanion'));

      // Lock & wipe succeeds
      final Map<String, dynamic> wipe = bridge.dispatch(
        handle,
        <String, dynamic>{'command': 'lock_and_wipe_session'},
        'ffi-t-web-wipe',
      );
      expect(wipe['status'], equals('ok'));
      expect(wipe['message'], equals('session-wiped'));
    } finally {
      bridge.dropHandle(handle);
    }
  });

  test(
      'Slice 3 Spark Wallet Rust cdylib FFI parity: snapshot, invoice, credit, send, 120s duplicate guard, pending reconcile & Bitcoin-only guardrails',
      () {
    final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700000000,
    );
    try {
      // 1. Provision native vault; verify Zero-GPS Kimbo snapshot starts locked at 0 sats
      final Map<String, dynamic> prov = facade.provisionNativeAccount('369258');
      expect(prov['status'], equals('ok'));

      final HomeSnapshot lockedSnap = facade.loadHomeSnapshot();
      expect(lockedSnap.communityName, equals('Bitcoin Babies · Kimbo, Ruiru'));
      expect(lockedSnap.cityWeatherCode, equals('rainy'));
      expect(
        lockedSnap.walletBackupState,
        equals(WalletBackupState.lockedUnbacked),
      );
      expect(lockedSnap.balanceSats, equals(0));
      expect(facade.supportsDemoBackupUnlock, isFalse);
      expect(facade.completeDemoBackupUnlock, throwsStateError);

      // Decision A2 blocks invoice creation & sends + propagates traceId & safe_detail
      final WalletOperationResult invBlocked = facade.createReceiveInvoice(2500);
      expect(invBlocked.success, isFalse);
      expect(invBlocked.errorCode, equals('WALLET_BACKUP_REQUIRED'));
      expect(invBlocked.traceId, startsWith('dart-ffi-'));
      expect(invBlocked.message, isNotEmpty);

      // 2. Complete real 3-word Decision A2 quiz in Rust core-custody
      final List<String> words =
          (facade.getBackupWords()['words'] as List<dynamic>).cast<String>();
      expect(words.length, equals(12));
      final Map<String, dynamic> quizOk = facade.completeBackupQuiz(
        <int>[0, 4, 11],
        <String>[words[0], words[4], words[11]],
      );
      expect(quizOk['status'], equals('ok'));

      // 3. Create real mainnet BOLT11 invoice + credit settled receive via test harness
      final WalletOperationResult invOk = facade.createReceiveInvoice(4200);
      expect(invOk.success, isTrue);
      expect(invOk.invoiceOrReceipt, startsWith('lnbc4200n1p'));

      final Map<String, dynamic> credit = facade.creditSettledReceiveForTest(
        idempotencyKey: 'ffi-in-kimbo-1',
        label: 'Kimbo Market Settlement',
        amountSats: 124500,
      );
      expect(credit['status'], equals('ok'));
      expect(facade.loadHomeSnapshot().balanceSats, equals(124500));

      // 4. Send blocked until Spend PIN unlocked (`PIN_LOCKED_COOLDOWN`)
      final WalletOperationResult sendNoPin = facade.executeSendPayment(
        'mama.grace@kimbo.example',
        2500,
        memo: 'Fresh Mangoes',
        idempotencyKey: 'ffi-send-nopin',
      );
      expect(sendNoPin.success, isFalse);
      expect(sendNoPin.errorCode, equals('PIN_LOCKED_COOLDOWN'));
      expect(sendNoPin.traceId, startsWith('dart-ffi-'));
      expect(sendNoPin.message, isNotEmpty);

      // 5. Unlock Spend PIN -> settled send debits balance & appends activity ledger
      expect(facade.unlockSpendPin('369258').success, isTrue);

      final WalletOperationResult sendOk = facade.executeSendPayment(
        'mama.grace@kimbo.example',
        2500,
        memo: 'Fresh Mangoes',
        idempotencyKey: 'ffi-send-1',
      );
      expect(sendOk.success, isTrue);
      expect(sendOk.traceId, startsWith('dart-ffi-'));
      expect(facade.loadHomeSnapshot().balanceSats, equals(122000));
      expect(facade.loadWalletActivities().length, equals(2));

      // 6. NEG-07 120s duplicate payment guard blocks double-tap with new idempotency key
      facade.advanceVirtualClockForTest(30);
      final WalletOperationResult dupBlocked = facade.executeSendPayment(
        'mama.grace@kimbo.example',
        2500,
        memo: 'Fresh Mangoes',
        idempotencyKey: 'ffi-send-dup',
      );
      expect(dupBlocked.success, isFalse);
      expect(dupBlocked.errorCode, equals('WALLET_DUPLICATE_PAYMENT_GUARD'));
      expect(dupBlocked.traceId, startsWith('dart-ffi-'));
      expect(dupBlocked.message, isNotEmpty);
      expect(dupBlocked.message, isNot(equals(dupBlocked.errorCode)));
      expect(facade.loadHomeSnapshot().balanceSats, equals(122000));

      // 7. Bitcoin-only guardrails: HTTP LNURL, L1 dust < 546 sats & spoofed `:pending` suffix rejected
      final WalletOperationResult badHttp = facade.executeSendPayment(
        'http://evil.example/lnurlp',
        1000,
        idempotencyKey: 'ffi-send-http',
      );
      expect(badHttp.success, isFalse);
      expect(badHttp.errorCode, equals('WALLET_PLAINTEXT_HTTP_LNURL_BLOCKED'));
      expect(badHttp.traceId, startsWith('dart-ffi-'));
      expect(badHttp.message, isNotEmpty);
      expect(badHttp.message, isNot(equals(badHttp.errorCode)));

      final WalletOperationResult badDust = facade.executeSendPayment(
        'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
        545,
        idempotencyKey: 'ffi-send-dust',
      );
      expect(badDust.success, isFalse);
      expect(badDust.errorCode, equals('WALLET_ONCHAIN_DUST_BELOW_MIN'));
      expect(badDust.traceId, startsWith('dart-ffi-'));
      expect(badDust.message, isNotEmpty);
      expect(badDust.message, isNot(equals(badDust.errorCode)));

      final WalletOperationResult badPendingSuffix = facade.executeSendPayment(
        'spark1qpzry9x8gf2tvdw0s3jn54khce6mua7l:pending',
        5000,
        memo: 'Spoofed Pending Suffix',
        idempotencyKey: 'ffi-send-bad-suffix',
      );
      expect(badPendingSuffix.success, isFalse);
      expect(badPendingSuffix.errorCode, equals('WALLET_INVOICE_MALFORMED'));
      expect(badPendingSuffix.traceId, startsWith('dart-ffi-'));
      expect(badPendingSuffix.message, isNotEmpty);
      expect(
        badPendingSuffix.message,
        isNot(equals(badPendingSuffix.errorCode)),
      );

      // 8. PENDING_VERIFICATION via test-harness settlement mode 1 -> idempotent reconcile settles once
      expect(facade.setSettlementModeForTest(1)['status'], equals('ok'));
      final WalletOperationResult pendingRes = facade.executeSendPayment(
        'spark1qpzry9x8gf2tvdw0s3jn54khce6mua7l',
        5000,
        memo: 'Solar Deposit',
        idempotencyKey: 'ffi-send-pend',
      );
      expect(facade.setSettlementModeForTest(0)['status'], equals('ok'));
      expect(pendingRes.success, isTrue);
      expect(pendingRes.traceId, startsWith('dart-ffi-'));
      expect(facade.loadHomeSnapshot().balanceSats, equals(122000));
      expect(
        facade.loadWalletActivities().first.status,
        equals('PENDING_VERIFICATION'),
      );

      final Map<String, dynamic> rec1 =
          facade.reconcilePendingPayment('ffi-send-pend');
      expect(rec1['status'], equals('ok'));
      expect(facade.loadHomeSnapshot().balanceSats, equals(117000));
      expect(facade.loadWalletActivities().first.status, equals('SETTLED'));
      // Second reconcile is idempotent (zero double-debit)
      final Map<String, dynamic> rec2 =
          facade.reconcilePendingPayment('ffi-send-pend');
      expect(rec2['status'], equals('ok'));
      expect(facade.loadHomeSnapshot().balanceSats, equals(117000));

      // 9. PENDING_VERIFICATION via mode 2 (`PendingThenFail`) -> reconcile transitions to DEFINITELY_FAILED without debit
      expect(facade.setSettlementModeForTest(2)['status'], equals('ok'));
      final WalletOperationResult pendingFailRes = facade.executeSendPayment(
        'spark1qpzry9x8gf2tvdw0s3jn54khce6mua7l',
        3000,
        memo: 'Failed Solar Retry',
        idempotencyKey: 'ffi-send-fail',
      );
      expect(facade.setSettlementModeForTest(0)['status'], equals('ok'));
      expect(pendingFailRes.success, isTrue);
      expect(
        facade.loadWalletActivities().first.status,
        equals('PENDING_VERIFICATION'),
      );

      final Map<String, dynamic> recFail =
          facade.reconcilePendingPayment('ffi-send-fail');
      expect(recFail['status'], equals('ok'));
      expect(facade.loadHomeSnapshot().balanceSats, equals(117000));
      expect(
        facade.loadWalletActivities().first.status,
        equals('DEFINITELY_FAILED'),
      );
    } finally {
      facade.dispose();
    }
  });

  test(
      'Slice 3 Rust ClockPort rate-freshness transitions & Dart FFI input safety guards',
      () {
    final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700000000,
    );
    try {
      expect(facade.provisionNativeAccount('246810')['status'], equals('ok'));
      final List<String> words =
          (facade.getBackupWords()['words'] as List<dynamic>).cast<String>();
      expect(
        facade.completeBackupQuiz(
          <int>[0, 3, 11],
          <String>[words[0], words[3], words[11]],
        )['status'],
        equals('ok'),
      );
      expect(
        facade.creditSettledReceiveForTest(
          idempotencyKey: 'clock-in-1',
          label: 'Initial Deposit',
          amountSats: 100000,
        )['status'],
        equals('ok'),
      );

      // Fresh (t = +0s)
      final HomeSnapshot snapFresh = facade.loadHomeSnapshot();
      expect(snapFresh.rateFetchedAtUnix, equals(1700000000));
      expect(snapFresh.nowUnix, equals(1700000000));
      expect(snapFresh.rateFreshness, equals(RateFreshnessBand.fresh));
      expect(snapFresh.balanceFiatMajor, isNotNull);

      // Stale amber warning (t = +3601s)
      facade.advanceVirtualClockForTest(3601);
      final HomeSnapshot snapAmber = facade.loadHomeSnapshot();
      expect(snapAmber.nowUnix, equals(1700003601));
      expect(snapAmber.rateFreshness, equals(RateFreshnessBand.staleAmberWarn));
      expect(snapAmber.balanceFiatMajor, isNotNull);

      // Suppressed sats-only > 24h (t = +86401s)
      facade.advanceVirtualClockForTest(82800);
      final HomeSnapshot snap24h = facade.loadHomeSnapshot();
      expect(snap24h.nowUnix, equals(1700086401));
      expect(
        snap24h.rateFreshness,
        equals(RateFreshnessBand.suppressedSatsOnly24h),
      );
      expect(snap24h.balanceFiatMajor, isNull);

      // FFI safety guards: NUL-byte rejection (both raw C-string & JSON fields) & non-positive amountSats rejection
      expect(
        () => facade.provisionNativeAccount('246\u0000810'),
        throwsArgumentError,
      );
      expect(() => facade.unlockSpendPin('246\u0000810'), throwsArgumentError);
      expect(
        () => facade.exportNostrBackupCard('pass\u0000word123'),
        throwsArgumentError,
      );
      expect(
        () => facade.creditSettledReceiveForTest(
          idempotencyKey: 'neg-1',
          label: 'Neg',
          amountSats: -1,
        ),
        throwsArgumentError,
      );
      expect(
        () => facade.creditSettledReceiveForTest(
          idempotencyKey: 'zero-1',
          label: 'Zero',
          amountSats: 0,
        ),
        throwsArgumentError,
      );
    } finally {
      facade.dispose();
    }
  });

  test(
      'Slice 4 Rust cdylib FFI parity: CSPRNG backup quiz indices, NIP-49 export, BIP-340 Townsquare + NIP-70 firewall, Decision A1 POS/Staff & Base58Check Mainnet L1',
      () {
    final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700000000,
      isMerchantOrStaff: true,
    );
    try {
      // 1. Provision native vault + generate 3 distinct CSPRNG backup quiz indices + verify quiz
      final Map<String, dynamic> prov = facade.provisionNativeAccount('246810');
      expect(prov['status'], equals('ok'));
      final String shopPubkey = facade.activeShopPubkey;
      expect(shopPubkey, equals(prov['message'] as String));
      expect(shopPubkey.length, equals(64));

      final BackupWordsResult wordsRes = facade.fetchBackupWords();
      expect(wordsRes.success, isTrue);
      expect(wordsRes.words.length, equals(12));

      final List<int> indices = facade.generateBackupQuizIndices();
      expect(indices.length, equals(3));
      expect(indices.toSet().length, equals(3));
      expect(indices.every((int i) => i >= 0 && i < 12), isTrue);

      final WalletOperationResult badQuiz = facade.submitBackupQuiz(
        indices,
        <String>[
          'not-the-word',
          wordsRes.words[indices[1]],
          wordsRes.words[indices[2]],
        ],
      );
      expect(badQuiz.success, isFalse);
      expect(badQuiz.errorCode, equals('WALLET_BACKUP_REQUIRED'));

      final WalletOperationResult okQuiz = facade.submitBackupQuiz(
        indices,
        <String>[
          wordsRes.words[indices[0]],
          wordsRes.words[indices[1]],
          wordsRes.words[indices[2]],
        ],
      );
      expect(okQuiz.success, isTrue);
      expect(
        facade.loadHomeSnapshot().walletBackupState,
        equals(WalletBackupState.active),
      );

      // 2. Unlock Spend PIN + export real NIP-49 encrypted Nostr Backup Card (`ncryptsec1...`)
      expect(facade.unlockSpendPin('246810').success, isTrue);
      final WalletOperationResult nip49 =
          facade.exportNostrBackupCard('KimboBackupPass2026!');
      expect(nip49.success, isTrue);
      expect(nip49.invoiceOrReceipt, startsWith('ncryptsec1'));

      // 3. Publish real BIP-340 Schnorr signed Townsquare Community post + verify NIP-70 `["-"]` tag + query feed
      final TownsquarePublishResult pubComm = facade.publishTownsquarePost(
        scope: TownsquareScope.community,
        originScope: TownsquareScope.community,
        channelH: 'general',
        content: 'Fresh mangoes at Mama Grace stall #4!',
        discountPercent: 15,
      );
      expect(pubComm.success, isTrue);
      expect(pubComm.post?.discountBadge, equals('15% OFF · SATS'));
      expect(pubComm.rawEventJson, isNotNull);
      final Map<String, dynamic> signedEnv =
          jsonDecode(pubComm.rawEventJson!) as Map<String, dynamic>;
      expect((signedEnv['id'] as String).length, equals(64));
      expect((signedEnv['pubkey'] as String).length, equals(64));
      expect((signedEnv['sig'] as String).length, equals(128));
      final List<dynamic> tags = signedEnv['tags'] as List<dynamic>;
      expect(
        tags.any(
          (dynamic t) => t is List<dynamic> && t.length == 1 && t.first == '-',
        ),
        isTrue,
        reason: 'Local Community post MUST carry NIP-70 protected ["-"] tag',
      );

      final List<Map<String, dynamic>> liveFeed =
          facade.loadLiveTownsquareEvents(TownsquareScope.community);
      expect(liveFeed, isNotEmpty);
      expect(
        liveFeed.any((Map<String, dynamic> e) => e['id'] == signedEnv['id']),
        isTrue,
      );

      // Zapping a newly Rust-published Townsquare post increments its zapsSats immediately (`QA-P4S4-02`)
      final String livePostId = signedEnv['id'] as String;
      facade.zapTownsquarePost(livePostId, 21);
      final TownsquarePostItem zappedLivePost = facade
          .loadTownsquareFeed(scope: TownsquareScope.community)
          .firstWhere((TownsquarePostItem p) => p.id == livePostId);
      expect(zappedLivePost.zapsSats, equals(21));
      expect(facade.rustPostZapDeltaCountForTest, equals(1));

      // 4. NIP-70 Scope Firewall blocks Community-origin content targeting Public International relay!
      final TownsquarePublishResult leakBlocked = facade.publishTownsquarePost(
        scope: TownsquareScope.international,
        originScope: TownsquareScope.community,
        channelH: 'general',
        content: 'Private Kimbo member note must NEVER leak worldwide',
      );
      expect(leakBlocked.success, isFalse);
      expect(leakBlocked.errorCode, equals('RELAY_SCOPE_LEAK_BLOCKED'));

      // 5. Decision A1 Merchant Receive-Only Cashier POS pairing, invoice creation & 1-tap instant revocation
      final StaffPairingResult issued = facade.issueStaffPairing(
        shopPubkey: shopPubkey,
        role: 'cashier_pos',
      );
      expect(issued.success, isTrue);
      expect(issued.pairingCode, isNotNull);
      expect(issued.pairingCode, startsWith('pair_'));
      expect(facade.pendingPairingMetaCountForTest, equals(1));

      const String cashierPubkey =
          '11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff';
      final StaffPairingResult claimed = facade.claimStaffPairing(
        pairingCode: issued.pairingCode!,
        staffPubkey: cashierPubkey,
        displayName: 'Kimbo Cashier #1',
      );
      expect(claimed.success, isTrue);
      expect(claimed.delegationToken, isNotNull);
      expect(claimed.delegationToken, startsWith('del_'));
      // Single-use pairing metadata is immediately removed on successful claim (`SEC-P4S4-04`)
      expect(facade.pendingPairingMetaCountForTest, equals(0));
      expect(facade.loadMerchantStaff().length, equals(1));
      expect(facade.loadMerchantStaff().first.delegationToken, isNotNull);

      final WalletOperationResult cashierInvOk =
          facade.createMerchantPosInvoice(
        shopPubkey: shopPubkey,
        actorRole: 'cashier_pos',
        staffPubkey: cashierPubkey,
        amountSats: 2500,
      );
      expect(cashierInvOk.success, isTrue);
      expect(cashierInvOk.invoiceOrReceipt, startsWith('lnbc'));

      final StaffPairingResult revoked = facade.revokeStaffDelegation(
        shopPubkey: shopPubkey,
        staffPubkey: cashierPubkey,
        autoPauseOffers: true,
      );
      expect(revoked.success, isTrue);
      // Revoked staff NEVER retains raw delegationToken in Dart memory (`SEC-P4S4-04`)
      expect(facade.loadMerchantStaff().first.isRevoked, isTrue);
      expect(facade.loadMerchantStaff().first.delegationToken, isNull);

      final WalletOperationResult cashierInvAfterRevoke =
          facade.createMerchantPosInvoice(
        shopPubkey: shopPubkey,
        actorRole: 'cashier_pos',
        staffPubkey: cashierPubkey,
        amountSats: 2500,
      );
      expect(cashierInvAfterRevoke.success, isFalse);
      expect(
        cashierInvAfterRevoke.errorCode,
        equals('MERCHANT_DELEGATION_REVOKED'),
      );

      // 6. Base58Check Mainnet L1 P2PKH (`1...`) & P2SH (`3...`) validation via FFI
      expect(
        facade.creditSettledReceiveForTest(
          idempotencyKey: 'l1-fund-1',
          label: 'L1 Test Funding',
          amountSats: 50000,
        )['status'],
        equals('ok'),
      );

      final WalletOperationResult p2pkhOk = facade.executeSendPayment(
        '1BoatSLRHtKNngkdXEeobR76b53LETtpyT',
        1200,
        memo: 'Mainnet P2PKH Exit',
        idempotencyKey: 'ffi-l1-p2pkh',
      );
      expect(p2pkhOk.success, isTrue);

      final WalletOperationResult p2shOk = facade.executeSendPayment(
        '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy',
        1500,
        memo: 'Mainnet P2SH Exit',
        idempotencyKey: 'ffi-l1-p2sh',
      );
      expect(p2shOk.success, isTrue);

      final WalletOperationResult badChecksum = facade.executeSendPayment(
        '1BoatSLRHtKNngkdXEeobR76b53LETtpyX',
        1200,
        memo: 'Corrupted Base58Check',
        idempotencyKey: 'ffi-l1-bad-chk',
      );
      expect(badChecksum.success, isFalse);
      expect(badChecksum.errorCode, equals('WALLET_ONCHAIN_ADDRESS_INVALID'));

      // 7. Issue one pending pairing code then lockAndWipeWebSession() -> clears staff, pending pairing meta, zap deltas & pubkey (`SEC-P4S4-04`)
      final StaffPairingResult pendingBeforeWipe = facade.issueStaffPairing(
        shopPubkey: shopPubkey,
        role: 'cashier_pos',
      );
      expect(pendingBeforeWipe.success, isTrue);
      expect(facade.pendingPairingMetaCountForTest, equals(1));

      facade.lockAndWipeWebSession();
      expect(facade.loadMerchantStaff(), isEmpty);
      expect(facade.pendingPairingMetaCountForTest, equals(0));
      expect(facade.rustPostZapDeltaCountForTest, equals(0));
      expect(
        facade.activeShopPubkey,
        equals(FakeAppRuntimeFacade.defaultShopPubkey),
      );
    } finally {
      facade.dispose();
    }
  });

  testWidgets(
      'Slice 3/4 Live Rust cdylib <-> Flutter locked UI fails closed on quick Unlock & QR, and unlocks cleanly via Interactive 3-Word Quiz Sheet',
      (WidgetTester tester) async {
    tester.view.physicalSize = const mui.Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final RustFfiRuntimeFacade lockedFacade =
        RustFfiRuntimeFacade.openVirtualForTest(initialUnix: 1700000000);
    addTearDown(lockedFacade.dispose);
    expect(
      lockedFacade.provisionNativeAccount('246810')['status'],
      equals('ok'),
    );

    await tester.pumpWidget(SovereignCommunityApp(facade: lockedFacade));
    await tester.pumpAndSettle();

    // Tapping Settings -> quick Unlock under live FFI MUST NOT throw StateError; prompts 3-word quiz
    await tester.tap(find.byKey(const mui.Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const mui.Key('settings_complete_backup_btn')));
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    expect(
      find.byKey(const mui.Key('settings_backup_quiz_required_snackbar')),
      findsOneWidget,
    );
    expect(
      lockedFacade.loadHomeSnapshot().walletBackupState,
      equals(WalletBackupState.lockedUnbacked),
    );

    // Tapping Wallet -> QR while locked MUST fail closed (no L1 deposit QR sheet opens!)
    await tester.tap(find.byKey(const mui.Key('dock_tab_wallet')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const mui.Key('wallet_action_qr_btn')));
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    expect(
      find.byKey(const mui.Key('wallet_qr_deposit_sheet')),
      findsNothing,
    );
    expect(find.byIcon(mui.Icons.qr_code_2), findsNothing);
    expect(
      find.byKey(const mui.Key('wallet_qr_locked_snackbar')),
      findsOneWidget,
    );

    // Tapping Settings -> 3-Word Quiz opens real SovereignBackupSheet backed by Rust CSPRNG + unlocks Active!
    await tester.tap(find.byKey(const mui.Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    final List<String> rustWords = lockedFacade.fetchBackupWords().words;
    await tester.tap(find.byKey(const mui.Key('open_backup_quiz_btn')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const mui.Key('sovereign_backup_sheet')),
      findsOneWidget,
    );
    await tester.tap(find.byKey(const mui.Key('backup_proceed_quiz_btn')));
    await tester.pumpAndSettle();

    // Read the 1-based word numbers requested by Rust CSPRNG from the 3 input labels
    for (int i = 0; i < 3; i++) {
      final mui.TextField tf = tester.widget<mui.TextField>(
        find.byKey(mui.Key('backup_quiz_input_$i')),
      );
      final String label = tf.decoration!.labelText!;
      final int oneBasedIdx = int.parse(label.replaceAll(RegExp(r'[^0-9]'), ''));
      await tester.enterText(
        find.byKey(mui.Key('backup_quiz_input_$i')),
        rustWords[oneBasedIdx - 1],
      );
    }
    await tester.tap(find.byKey(const mui.Key('backup_quiz_submit_btn')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const mui.Key('backup_quiz_success_banner')),
      findsOneWidget,
    );
    expect(
      lockedFacade.loadHomeSnapshot().walletBackupState,
      equals(WalletBackupState.active),
    );
  });

  testWidgets(
      'Slice 3 Live Rust cdylib <-> Flutter Master-Shell v2 UI widget parity',
      (WidgetTester tester) async {
    tester.view.physicalSize = const mui.Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700000000,
    );
    addTearDown(facade.dispose);

    // Provision, pass 3-word quiz, fund with 124,500 sats, unlock PIN & send 4,500 sats -> 120,000 sats
    expect(facade.provisionNativeAccount('246810')['status'], equals('ok'));
    final List<String> words =
        (facade.getBackupWords()['words'] as List<dynamic>).cast<String>();
    expect(
      facade.completeBackupQuiz(
        <int>[1, 5, 10],
        <String>[words[1], words[5], words[10]],
      )['status'],
      equals('ok'),
    );
    expect(
      facade.creditSettledReceiveForTest(
        idempotencyKey: 'ui-in-1',
        label: 'Kimbo Savings Deposit',
        amountSats: 124500,
      )['status'],
      equals('ok'),
    );
    expect(facade.unlockSpendPin('246810').success, isTrue);
    expect(
      facade
          .executeSendPayment(
            'mama.grace@kimbo.example',
            4500,
            memo: 'Mama Grace Produce',
            idempotencyKey: 'ui-out-1',
          )
          .success,
      isTrue,
    );

    // Record one PENDING_VERIFICATION and one DEFINITELY_FAILED send via live Rust settlement modes
    expect(facade.setSettlementModeForTest(1)['status'], equals('ok'));
    expect(
      facade
          .executeSendPayment(
            'spark1qpzry9x8gf2tvdw0s3jn54khce6mua7l',
            2000,
            memo: 'Pending Solar Fee',
            idempotencyKey: 'ui-out-pend',
          )
          .success,
      isTrue,
    );
    expect(facade.setSettlementModeForTest(2)['status'], equals('ok'));
    expect(
      facade
          .executeSendPayment(
            'spark1qpzry9x8gf2tvdw0s3jn54khce6mua7l',
            1000,
            memo: 'Failed Mill Transfer',
            idempotencyKey: 'ui-out-fail',
          )
          .success,
      isTrue,
    );
    expect(facade.setSettlementModeForTest(0)['status'], equals('ok'));
    expect(
      facade.reconcilePendingPayment('ui-out-fail')['status'],
      equals('ok'),
    );

    // Mount real Flutter Master-Shell v2 backed directly by live Rust cdylib!
    await tester.pumpWidget(SovereignCommunityApp(facade: facade));
    await tester.pumpAndSettle();

    expect(find.text('Bitcoin Babies · Kimbo, Ruiru'), findsOneWidget);
    expect(find.byKey(const mui.Key('wallet_balance_ltr')), findsOneWidget);
    expect(
      tester
          .widget<mui.Text>(find.byKey(const mui.Key('wallet_balance_ltr')))
          .data,
      contains('120,000'),
    );

    // Switch to Wallet tab -> real Rust ledger items & explicit non-color status badges render cleanly!
    await tester.tap(find.byKey(const mui.Key('dock_tab_wallet')));
    await tester.pumpAndSettle();
    expect(find.text('Failed Mill Transfer'), findsOneWidget);
    expect(find.text('Failed'), findsOneWidget);
    expect(find.text('Pending Solar Fee'), findsOneWidget);
    expect(find.text('Pending Verification'), findsOneWidget);

    await tester.scrollUntilVisible(
      find.text('Kimbo Savings Deposit'),
      200,
      scrollable: find.byType(mui.Scrollable).last,
    );
    await tester.pumpAndSettle();
    expect(find.text('Mama Grace Produce'), findsOneWidget);
    expect(find.text('Kimbo Savings Deposit'), findsOneWidget);
    expect(find.text('Settled'), findsWidgets);
  });

  testWidgets(
      'Slice 4 Mounted SovereignBackupSheet & MerchantPosSheet backed by LIVE RustFfiRuntimeFacade: wrong-word rejection + trace_id -> 3-word unlock -> Spend PIN + NIP-49 export -> owner-bound POS & live staff 64-hex pairing',
      (WidgetTester tester) async {
    tester.view.physicalSize = const mui.Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700000000,
      isMerchantOrStaff: true,
    );
    addTearDown(facade.dispose);

    final Map<String, dynamic> prov = facade.provisionNativeAccount('246810');
    expect(prov['status'], equals('ok'));
    expect(facade.activeShopPubkey, equals(prov['message'] as String));
    final List<String> rustWords = facade.fetchBackupWords().words;
    expect(rustWords.length, equals(12));

    await tester.pumpWidget(SovereignCommunityApp(facade: facade));
    await tester.pumpAndSettle();

    // 1. Open SovereignBackupSheet directly from Home locked banner
    await tester.tap(find.byKey(const mui.Key('wallet_locked_a2_banner')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const mui.Key('sovereign_backup_sheet')),
      findsOneWidget,
    );
    await tester.tap(find.byKey(const mui.Key('backup_proceed_quiz_btn')));
    await tester.pumpAndSettle();

    // Parse Rust CSPRNG 1-based requested word numbers
    final List<int> requestedZeroBased = <int>[];
    for (int i = 0; i < 3; i++) {
      final mui.TextField tf = tester.widget<mui.TextField>(
        find.byKey(mui.Key('backup_quiz_input_$i')),
      );
      final int oneBased =
          int.parse(tf.decoration!.labelText!.replaceAll(RegExp(r'[^0-9]'), ''));
      requestedZeroBased.add(oneBased - 1);
    }

    // Wrong word -> stays LockedUnbacked & surfaces error banner + trace_id (`CR-P4S4-01`, `QA-P4S4-02`)
    await tester.enterText(
      find.byKey(const mui.Key('backup_quiz_input_0')),
      'notcorrectword',
    );
    await tester.enterText(
      find.byKey(const mui.Key('backup_quiz_input_1')),
      rustWords[requestedZeroBased[1]],
    );
    await tester.enterText(
      find.byKey(const mui.Key('backup_quiz_input_2')),
      rustWords[requestedZeroBased[2]],
    );
    await tester.tap(find.byKey(const mui.Key('backup_quiz_submit_btn')));
    await tester.pumpAndSettle();

    expect(
      facade.loadHomeSnapshot().walletBackupState,
      equals(WalletBackupState.lockedUnbacked),
    );
    expect(
      find.byKey(const mui.Key('backup_quiz_error_banner')),
      findsOneWidget,
    );
    expect(
      find.byKey(const mui.Key('backup_quiz_error_trace_id')),
      findsOneWidget,
    );
    expect(
      tester
          .widget<mui.Text>(
            find.byKey(const mui.Key('backup_quiz_error_trace_id')),
          )
          .data,
      startsWith('trace_id: dart-ffi-'),
    );

    // Correct 3 words -> unlocks Active!
    await tester.enterText(
      find.byKey(const mui.Key('backup_quiz_input_0')),
      rustWords[requestedZeroBased[0]],
    );
    await tester.tap(find.byKey(const mui.Key('backup_quiz_submit_btn')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const mui.Key('backup_quiz_success_banner')),
      findsOneWidget,
    );
    expect(
      facade.loadHomeSnapshot().walletBackupState,
      equals(WalletBackupState.active),
    );

    // 2. Step 3 on live FFI renders inline Spend PIN field (`CR-P4S4-06`)
    expect(
      find.byKey(const mui.Key('nip49_spend_pin_input')),
      findsOneWidget,
    );

    // Wrong Spend PIN rejected with error + trace_id
    await tester.enterText(
      find.byKey(const mui.Key('nip49_spend_pin_input')),
      '999999',
    );
    await tester.enterText(
      find.byKey(const mui.Key('nip49_passphrase_input')),
      'KimboStrongPass2026!',
    );
    await tester.ensureVisible(find.byKey(const mui.Key('nip49_export_btn')));
    await tester.tap(find.byKey(const mui.Key('nip49_export_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const mui.Key('nip49_export_error')), findsOneWidget);
    expect(
      find.byKey(const mui.Key('nip49_export_error_trace_id')),
      findsOneWidget,
    );
    expect(
      find.byKey(const mui.Key('nip49_exported_card_text')),
      findsNothing,
    );

    // Advance virtual clock past Rust core-custody's 30s 1st-failure Spend PIN backoff,
    // then submit correct Spend PIN + passphrase -> live Rust NIP-49 `ncryptsec1...` export!
    facade.advanceVirtualClockForTest(31);
    await tester.enterText(
      find.byKey(const mui.Key('nip49_spend_pin_input')),
      '246810',
    );
    await tester.ensureVisible(find.byKey(const mui.Key('nip49_export_btn')));
    await tester.tap(find.byKey(const mui.Key('nip49_export_btn')));
    await tester.pumpAndSettle();
    final Finder cardFinder =
        find.byKey(const mui.Key('nip49_exported_card_text'));
    expect(cardFinder, findsOneWidget);
    expect(tester.widget<mui.Text>(cardFinder).data, startsWith('ncryptsec1'));

    await tester.tap(find.byKey(const mui.Key('backup_sheet_close_btn')));
    await tester.pumpAndSettle();

    // 3. MerchantPosSheet on live FFI uses facade.activeShopPubkey & requires real 64-hex cashier pubkey (`SEC-P4S4-02`, `SEC-P4S4-05`)
    await tester.tap(find.byKey(const mui.Key('home_open_till_btn')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const mui.Key('pos_generate_invoice_btn')));
    await tester.pumpAndSettle();
    expect(
      tester
          .widget<mui.Text>(find.byKey(const mui.Key('pos_invoice_text')))
          .data,
      startsWith('lnbc'),
    );

    await tester.tap(find.byKey(const mui.Key('pos_tab_staff')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const mui.Key('pos_issue_staff_code_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const mui.Key('pos_staff_pubkey_input')), findsOneWidget);
    expect(find.text('Pair Staff Device'), findsOneWidget);

    // Malformed pubkey fails closed without calling Rust with synthetic key
    await tester.enterText(
      find.byKey(const mui.Key('pos_staff_pubkey_input')),
      'not-hex',
    );
    await tester.ensureVisible(find.byKey(const mui.Key('pos_claim_pairing_btn')));
    await tester.tap(find.byKey(const mui.Key('pos_claim_pairing_btn')));
    await tester.pumpAndSettle();
    expect(facade.loadMerchantStaff(), isEmpty);

    // Valid 64-hex cashier pubkey pairs & revokes cleanly
    const String liveCashierKey =
        'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';
    await tester.enterText(
      find.byKey(const mui.Key('pos_staff_pubkey_input')),
      liveCashierKey,
    );
    await tester.ensureVisible(find.byKey(const mui.Key('pos_claim_pairing_btn')));
    await tester.tap(find.byKey(const mui.Key('pos_claim_pairing_btn')));
    await tester.pumpAndSettle();
    expect(facade.loadMerchantStaff().length, equals(1));
    expect(facade.loadMerchantStaff().first.staffPubkey, equals(liveCashierKey));

    await tester.ensureVisible(
      find.byKey(const mui.Key('pos_revoke_staff_$liveCashierKey')),
    );
    await tester.tap(
      find.byKey(const mui.Key('pos_revoke_staff_$liveCashierKey')),
    );
    await tester.pumpAndSettle();
    expect(facade.loadMerchantStaff().first.isRevoked, isTrue);
    expect(facade.loadMerchantStaff().first.delegationToken, isNull);
    expect(tester.takeException(), isNull);
  });
}
