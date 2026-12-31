// Real Rust `cdylib` <-> Flutter `dart:ffi` Host Parity Test (`ADR-0002` §7 #2, Phase 4 Slices 2–4).
//
// Uses `RustAppRuntimeLibrary` directly from `lib/application/rust_ffi_runtime_facade.dart`
// (`CR-P4S3-09`: zero duplicated FFI bridge code!) and executes real Rust `AppRuntime`
// custody, NIP-49 export, BIP-340 Schnorr signing, NIP-70 Scope Firewall, Spark wallet,
// Base58Check Mainnet L1, Decision A1 Merchant POS/Staff Delegation, and Web Companion parity.

import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart' as mui;
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/rust_ffi_runtime_facade.dart';
import 'package:project_communty_app/presentation/app_shell.dart';

int _m21SandboxCounter = 0;

String _allocateM21TestSandboxDir(String label) {
  final Directory workspaceTarget = Directory('../../target').existsSync()
      ? Directory('../../target')
      : Directory('target');
  workspaceTarget.createSync(recursive: true);
  final String canonicalTarget = workspaceTarget.resolveSymbolicLinksSync();
  final String uniqueId =
      '${label}_${DateTime.now().microsecondsSinceEpoch}_${pid}_${_m21SandboxCounter++}';
  final Directory sandbox = Directory(
    '$canonicalTarget${Platform.pathSeparator}'
    'm21-test-sandboxes${Platform.pathSeparator}$uniqueId',
  );
  sandbox.createSync(recursive: true);
  final String canonicalSandbox = sandbox.resolveSymbolicLinksSync();
  addTearDown(() {
    if (sandbox.existsSync()) {
      try {
        sandbox.deleteSync(recursive: true);
      } on FileSystemException {
        // Best-effort cleanup if host OS retains transient handle briefly.
      }
    }
  });
  return canonicalSandbox;
}

Uint8List _deterministicTestMsk({int xorMask = 0xA5}) {
  return Uint8List.fromList(
    List<int>.generate(32, (int i) => (xorMask ^ (i * 7 + 3)) & 0xFF),
  );
}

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
      expect(lockedSnap.communityName, equals('Kijiji Community'));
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

      // 3. Create real mainnet BIP-173-checksummed BOLT11 invoice + credit settled receive via test harness
      final WalletOperationResult invOk = facade.createReceiveInvoice(4200);
      expect(invOk.success, isTrue);
      expect(invOk.invoiceOrReceipt, startsWith('lnbc42000n1'));
      expect(decodeMainnetBolt11Sats(invOk.invoiceOrReceipt!), equals(4200));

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
        () => facade.provisionShopAccount('357\u0000911'),
        throwsArgumentError,
      );
      expect(
        () => facade.unlockShopSpendPin('357\u0000911'),
        throwsArgumentError,
      );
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
      () async {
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

      // 3. ADR-0006 §10 RBAC: Neighbor MUST fail closed on Merchant discount posts (`QA-TAB4-01`)
      final TownsquarePublishResult neighborDiscountBlocked =
          facade.publishTownsquarePost(
        scope: TownsquareScope.community,
        originScope: TownsquareScope.community,
        channelH: 'discounts',
        content: 'Unauthorized neighbor discount attempt',
        discountPercent: 15,
      );
      expect(neighborDiscountBlocked.success, isFalse);
      expect(
        neighborDiscountBlocked.errorCode,
        equals('RELAY_CHANNEL_ACL_DENIED'),
      );

      // Publish real BIP-340 Schnorr signed Townsquare Community note + verify NIP-70 `["-"]` tag + query feed
      final TownsquarePublishResult pubComm = facade.publishTownsquarePost(
        scope: TownsquareScope.community,
        originScope: TownsquareScope.community,
        channelH: 'general',
        content: 'Fresh mangoes at Mama Grace stall #4!',
      );
      expect(pubComm.success, isTrue);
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

      // Slice 6 (`SEC-P4S5-CODE-06` (a)): Townsquare post zap routes strictly through Rust `send_nip57_zap`
      // (ZERO Dart-only fake counter bypass when author lacks lud16 or offline live-tls is disabled!)
      final String livePostId = signedEnv['id'] as String;
      final WalletOperationResult livePostZapRes =
          facade.zapTownsquarePost(livePostId, 21);
      expect(livePostZapRes.success, isFalse);
      expect(livePostZapRes.errorCode, isNotNull);
      final TownsquarePostItem zappedLivePost = facade
          .loadTownsquareFeed(scope: TownsquareScope.community)
          .firstWhere((TownsquarePostItem p) => p.id == livePostId);
      expect(zappedLivePost.zapsSats, equals(0));
      expect(facade.rustPostZapDeltaCountForTest, equals(0));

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
      //    plus SEC-FC-06 fail-closed maxFeeSats enforcement on on-chain L1 sends.
      expect(
        facade.creditSettledReceiveForTest(
          idempotencyKey: 'l1-fund-1',
          label: 'L1 Test Funding',
          amountSats: 50000,
        )['status'],
        equals('ok'),
      );

      final WalletOperationResult p2pkhNoCap = facade.executeSendPayment(
        '1BoatSLRHtKNngkdXEeobR76b53LETtpyT',
        1200,
        memo: 'Mainnet P2PKH Missing Cap',
        idempotencyKey: 'ffi-l1-p2pkh-nocap',
      );
      expect(p2pkhNoCap.success, isFalse);
      expect(p2pkhNoCap.errorCode, equals('WALLET_FEE_EXCEEDS_CAP'));

      final PaymentQuoteResult p2pkhQuote = await facade.preparePaymentQuote(
        target: '1BoatSLRHtKNngkdXEeobR76b53LETtpyT',
        amountSats: 1200,
      );
      expect(p2pkhQuote.success, isTrue);
      expect(p2pkhQuote.quote, isNotNull);
      expect(p2pkhQuote.quote!.isOnChainL1, isTrue);

      final WalletOperationResult p2pkhOk = facade.executeSendPayment(
        '1BoatSLRHtKNngkdXEeobR76b53LETtpyT',
        1200,
        memo: 'Mainnet P2PKH Exit',
        idempotencyKey: 'ffi-l1-p2pkh',
        maxFeeSats: p2pkhQuote.quote!.recommendedMaxFeeSats,
        confirmedDustExitWarning: p2pkhQuote.quote!.dustExitWarning,
      );
      expect(p2pkhOk.success, isTrue);

      final PaymentQuoteResult p2shQuote = await facade.preparePaymentQuote(
        target: '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy',
        amountSats: 1500,
      );
      expect(p2shQuote.success, isTrue);
      expect(p2shQuote.quote, isNotNull);

      final WalletOperationResult p2shOk = facade.executeSendPayment(
        '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy',
        1500,
        memo: 'Mainnet P2SH Exit',
        idempotencyKey: 'ffi-l1-p2sh',
        maxFeeSats: p2shQuote.quote!.recommendedMaxFeeSats,
        confirmedDustExitWarning: p2shQuote.quote!.dustExitWarning,
      );
      expect(p2shOk.success, isTrue);

      final WalletOperationResult badChecksum = facade.executeSendPayment(
        '1BoatSLRHtKNngkdXEeobR76b53LETtpyX',
        1200,
        memo: 'Corrupted Base58Check',
        idempotencyKey: 'ffi-l1-bad-chk',
        maxFeeSats: 2000,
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

    // P0-4: Under live FFI (!supportsDemoBackupUnlock), demo quick Unlock button is cleanly HIDDEN!
    await tester.tap(find.byKey(const mui.Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const mui.Key('settings_complete_backup_btn')),
      findsNothing,
    );
    expect(
      lockedFacade.loadHomeSnapshot().walletBackupState,
      equals(WalletBackupState.lockedUnbacked),
    );

    // P0-4 & P0-7: Wallet header while locked shows 'Wallet Locked' + Start Backup Check
    // and hides misleading live '0 sats' / Send / Receive / QR pills!
    await tester.tap(find.byKey(const mui.Key('dock_tab_wallet')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const mui.Key('wallet_header_locked_banner')),
      findsOneWidget,
    );
    expect(find.byKey(const mui.Key('wallet_action_qr_btn')), findsNothing);
    // Home Receive while locked still fails closed with Backup Gate inside BitcoinAmountSheet
    await tester.tap(find.byKey(const mui.Key('dock_tab_home')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const mui.Key('home_header_receive_btn')));
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    expect(
      find.byKey(const mui.Key('amount_sheet_backup_locked_card')),
      findsOneWidget,
    );
    expect(find.byIcon(mui.Icons.qr_code_2), findsNothing);
    await tester.tap(find.byKey(const mui.Key('amount_sheet_close_btn')));
    await tester.pumpAndSettle();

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

    expect(find.text('Kijiji Community'), findsOneWidget);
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
    // Slice M2.3: noisy Settled pill omitted on settled rows; tap row to view Settled on paper receipt
    expect(find.text('Settled'), findsNothing);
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

    // 3. Home Open Till opens BitcoinAmountSheet(mode: shopPos) using facade.activeShopPubkey
    await tester.tap(find.byKey(const mui.Key('home_open_till_btn')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const mui.Key('keypad_digit_2')));
    await tester.tap(find.byKey(const mui.Key('keypad_digit_5')));
    await tester.tap(find.byKey(const mui.Key('keypad_digit_0')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const mui.Key('amount_sheet_primary_cta')));
    await tester.pumpAndSettle();
    expect(
      tester
          .widget<mui.Text>(find.byKey(const mui.Key('pos_invoice_text')))
          .data,
      startsWith('lnbc'),
    );
    await tester.tap(find.byKey(const mui.Key('amount_sheet_close_btn')));
    await tester.pumpAndSettle();

    // Settings -> My Shop requires real 64-hex cashier pubkey on live FFI (`SEC-P4S4-02`, `SEC-P4S4-05`)
    await tester.tap(find.byKey(const mui.Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(
      find.byKey(const mui.Key('settings_my_shop_tile')),
    );
    await tester.tap(find.byKey(const mui.Key('settings_my_shop_tile')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(
      find.byKey(const mui.Key('pos_issue_staff_code_btn')),
    );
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
    // P0-8: Confirm destructive cashier revoke dialog
    expect(
      find.byKey(const mui.Key('pos_revoke_staff_confirm_dialog')),
      findsOneWidget,
    );
    await tester.tap(
      find.byKey(const mui.Key('pos_revoke_staff_confirm_btn')),
    );
    await tester.pumpAndSettle();
    expect(facade.loadMerchantStaff().first.isRevoked, isTrue);
    expect(facade.loadMerchantStaff().first.delegationToken, isNull);
    expect(tester.takeException(), isNull);
  });

  test(
      'Slice 5 Rust cdylib FFI parity: reserve_lightning_handle -> quiz auto-activation -> BYO + Spend PIN, publish_profile_metadata (kind:0), join/switch community, NIP-17 DM + nip04 ban, double-ephemeral confidential report, query_profile_state/query_private_dms & session wipe',
      () {
    final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700000000,
      isMerchantOrStaff: true,
    );
    try {
      // 1. Provision native account
      final Map<String, dynamic> prov = facade.provisionNativeAccount('246810');
      expect(prov['status'], equals('ok'));
      final String ownerPubkey = prov['message'] as String;
      expect(ownerPubkey.length, equals(64));

      // 2. Reserve Lightning handle while LockedUnbacked -> RESERVED_PENDING_BACKUP
      final ProfileOperationResult reserved = facade.reserveLightningHandle(
        isShop: false,
        handle: 'grace_kimbo',
      );
      expect(reserved.success, isTrue);
      expect(reserved.lud16, equals('grace_kimbo@getkijiji.com'));
      expect(reserved.lud16State, equals(Lud16States.reservedPendingBackup));

      // CR-P4S5-03 / QA-P4S5-01: reserved_lud16 displays cleanly on live FFI while nip05 remains null!
      final UserProfileModel lockedPersonal =
          facade.loadOwnProfile(isShop: false);
      expect(lockedPersonal.lud16, equals('grace_kimbo@getkijiji.com'));
      expect(lockedPersonal.nip05, isNull);
      expect(
        lockedPersonal.lud16State,
        equals(Lud16States.reservedPendingBackup),
      );

      // Custom BYO rejected while LockedUnbacked (Decision A2)
      final ProfileOperationResult byoLocked =
          facade.setCustomByoLightningAddress(
        isShop: false,
        lud16: 'grace@mywallet.example',
      );
      expect(byoLocked.success, isFalse);
      expect(byoLocked.errorCode, equals('WALLET_BACKUP_REQUIRED'));

      // 3. Complete Decision A2 3-word quiz -> reserved handle auto-activates to ACTIVE_SPARK_BOUND
      final BackupWordsResult wordsRes = facade.fetchBackupWords();
      expect(wordsRes.success, isTrue);
      final List<int> indices = facade.generateBackupQuizIndices();
      final WalletOperationResult quizOk = facade.submitBackupQuiz(
        indices,
        <String>[
          wordsRes.words[indices[0]],
          wordsRes.words[indices[1]],
          wordsRes.words[indices[2]],
        ],
      );
      expect(quizOk.success, isTrue);

      final Map<String, dynamic> rawProfileState = facade.queryRawProfileState();
      expect(rawProfileState['status'], equals('ok'));
      expect(rawProfileState['personal_profile'], isNotNull);
      expect(rawProfileState['shop_profile'], isNotNull);
      expect(rawProfileState['active_community'], isNotNull);
      expect(rawProfileState['communities'], isA<List<dynamic>>());

      final UserProfileModel activatedPersonal =
          facade.loadOwnProfile(isShop: false);
      expect(
        activatedPersonal.lud16State,
        equals(Lud16States.activeSparkBound),
      );

      // 4. Dual-Vault Isolation (`SEC-P4S5-CODE-03` / `CR-P4S5-02`):
      // Custom BYO personal succeeds once Active; with ONLY Personal vault provisioned
      // and Personal Spend PIN unlocked, ALL Shop operations MUST fail closed!
      final ProfileOperationResult personalByo =
          facade.setCustomByoLightningAddress(
        isShop: false,
        lud16: 'grace@mywallet.example',
      );
      expect(personalByo.success, isTrue);
      expect(personalByo.lud16, equals('grace@mywallet.example'));

      expect(facade.unlockSpendPin('246810').success, isTrue);

      final ProfileOperationResult shopReserveUnprovisioned =
          facade.reserveLightningHandle(
        isShop: true,
        handle: 'mamagrace',
      );
      expect(shopReserveUnprovisioned.success, isFalse);
      expect(
        shopReserveUnprovisioned.errorCode,
        anyOf('KEYSTORE_UNAVAILABLE', 'WALLET_BACKUP_REQUIRED'),
      );

      final ProfileOperationResult shopByoUnprovisioned =
          facade.setCustomByoLightningAddress(
        isShop: true,
        lud16: 'till@mamagrace.example',
      );
      expect(shopByoUnprovisioned.success, isFalse);
      expect(
        shopByoUnprovisioned.errorCode,
        anyOf('KEYSTORE_UNAVAILABLE', 'WALLET_BACKUP_REQUIRED'),
      );

      final ProfileOperationResult shopPublishUnprovisioned =
          facade.updateOwnProfile(
        isShop: true,
        displayName: 'Mama Grace Stall #4',
        about: 'Fresh Kimbo produce',
      );
      expect(shopPublishUnprovisioned.success, isFalse);
      expect(
        shopPublishUnprovisioned.errorCode,
        anyOf('KEYSTORE_UNAVAILABLE', 'WALLET_BACKUP_REQUIRED'),
      );

      // Provision independent Shop Vault (`357911`) -> distinct pubkey -> reserve -> 3-word Shop quiz
      final Map<String, dynamic> shopProv =
          facade.provisionShopAccount('357911');
      expect(shopProv['status'], equals('ok'));
      final String shopPubkey = shopProv['message'] as String;
      expect(shopPubkey.length, equals(64));
      expect(shopPubkey, isNot(equals(ownerPubkey)));
      expect(facade.activeShopPubkey, equals(shopPubkey));

      final ProfileOperationResult shopReserveLocked =
          facade.reserveLightningHandle(
        isShop: true,
        handle: 'mamagrace',
      );
      expect(shopReserveLocked.success, isTrue);
      expect(shopReserveLocked.lud16, equals('mamagrace@getkijiji.com'));
      expect(
        shopReserveLocked.lud16State,
        equals(Lud16States.reservedPendingBackup),
      );
      final UserProfileModel lockedShopProfile =
          facade.loadOwnProfile(isShop: true);
      expect(lockedShopProfile.lud16, equals('mamagrace@getkijiji.com'));
      expect(lockedShopProfile.nip05, isNull);

      final Map<String, dynamic> shopWordsResp = facade.getShopBackupWords();
      expect(shopWordsResp['status'], equals('ok'));
      final List<String> shopWords =
          (shopWordsResp['words'] as List<dynamic>).cast<String>();
      expect(shopWords.length, equals(12));

      final Map<String, dynamic> shopQuizOk = facade.completeShopBackupQuiz(
        <int>[0, 5, 11],
        <String>[shopWords[0], shopWords[5], shopWords[11]],
      );
      expect(shopQuizOk['status'], equals('ok'));
      expect(shopQuizOk['state'], equals('ACTIVE'));

      // Personal Spend PIN (already unlocked!) STILL cannot unlock Shop active handle rename or Shop BYO!
      final ProfileOperationResult shopRenameNoShopPin =
          facade.reserveLightningHandle(
        isShop: true,
        handle: 'mamagrace_shop',
      );
      expect(shopRenameNoShopPin.success, isFalse);
      expect(shopRenameNoShopPin.errorCode, equals('PIN_LOCKED_COOLDOWN'));

      final ProfileOperationResult shopByoNoShopPin =
          facade.setCustomByoLightningAddress(
        isShop: true,
        lud16: 'till@mamagrace.example',
      );
      expect(shopByoNoShopPin.success, isFalse);
      expect(shopByoNoShopPin.errorCode, equals('PIN_LOCKED_COOLDOWN'));

      // Unlock independent Shop Spend PIN -> Shop active handle rename, Shop BYO & Shop kind:0 all succeed!
      expect(facade.unlockShopSpendPin('357911').success, isTrue);

      final ProfileOperationResult shopRenameOk =
          facade.reserveLightningHandle(
        isShop: true,
        handle: 'mamagrace_shop',
      );
      expect(shopRenameOk.success, isTrue);
      expect(shopRenameOk.lud16, equals('mamagrace_shop@getkijiji.com'));
      expect(shopRenameOk.lud16State, equals(Lud16States.activeSparkBound));

      final ProfileOperationResult shopByoOk =
          facade.setCustomByoLightningAddress(
        isShop: true,
        lud16: 'till@mamagrace.example',
      );
      expect(shopByoOk.success, isTrue);
      expect(shopByoOk.lud16, equals('till@mamagrace.example'));

      final ProfileOperationResult pubShopProfile = facade.updateOwnProfile(
        isShop: true,
        displayName: 'Mama Grace Stall #4',
        about: 'Fresh Kimbo produce accepting instant Spark sats.',
        neighborhoodLabel: 'Kimbo Center · Stall #4',
      );
      expect(pubShopProfile.success, isTrue);
      expect(pubShopProfile.rawEventJson, isNotNull);
      final Map<String, dynamic> shopKind0Env =
          jsonDecode(pubShopProfile.rawEventJson!) as Map<String, dynamic>;
      expect(shopKind0Env['kind'], equals(0));
      expect(shopKind0Env['pubkey'], equals(shopPubkey));
      expect(shopKind0Env['pubkey'], isNot(equals(ownerPubkey)));
      expect((shopKind0Env['id'] as String).length, equals(64));
      expect((shopKind0Env['sig'] as String).length, equals(128));

      // 5. publish_profile_metadata -> signed kind: 0 NostrEventEnvelope JSON
      final ProfileOperationResult pubProfile = facade.updateOwnProfile(
        isShop: false,
        displayName: 'Grace Wanjiku',
        about: 'Kimbo Ruiru circular economy organizer',
        neighborhoodLabel: 'Kimbo Center · Ruiru',
      );
      expect(pubProfile.success, isTrue);
      expect(pubProfile.rawEventJson, isNotNull);
      final Map<String, dynamic> kind0Env =
          jsonDecode(pubProfile.rawEventJson!) as Map<String, dynamic>;
      expect(kind0Env['kind'], equals(0));
      expect((kind0Env['id'] as String).length, equals(64));
      expect((kind0Env['pubkey'] as String).length, equals(64));
      expect((kind0Env['sig'] as String).length, equals(128));

      // 6. join_community_with_invite + switch_active_community
      final CommunityOperationResult joined = facade.joinCommunityWithInvite(
        relayUrl: 'wss://kilifi.circular.example',
        inviteCode: 'KIJIJI-KILIFI-2026',
      );
      expect(joined.success, isTrue);
      expect(joined.community, isNotNull);
      final String joinedId = joined.community!.id;

      final CommunityOperationResult switched =
          facade.switchActiveCommunity(joinedId);
      expect(switched.success, isTrue);
      expect(facade.loadActiveCommunity().id, equals(joinedId));
      expect(
        facade.loadJoinedCommunities().any((CommunitySummaryModel c) => c.id == joinedId),
        isTrue,
      );

      // 7. send_private_dm: nip04 permanently rejected (RELAY_NIP04_FORBIDDEN);
      //    off-curve invalid hex rejected fail-closed; valid secp256k1 nip17 succeeds + query_private_dms
      const String offCurveInvalidPeer =
          'c2d3e4f5061728394a5b6c7d8e9f01a2c2d3e4f5061728394a5b6c7d8e9f01a2';
      const String peerPubkey =
          '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
      final DmOperationResult nip04Blocked = facade.sendPrivateDm(
        recipientPubkey: peerPubkey,
        content: 'Legacy NIP-04 must be blocked',
        protocol: 'nip04',
      );
      expect(nip04Blocked.success, isFalse);
      expect(nip04Blocked.errorCode, equals('RELAY_NIP04_FORBIDDEN'));

      final DmOperationResult offCurveBlocked = facade.sendPrivateDm(
        recipientPubkey: offCurveInvalidPeer,
        content: 'Off-curve secp256k1 pubkey must fail closed',
        protocol: 'nip17',
      );
      expect(offCurveBlocked.success, isFalse);

      final DmOperationResult nip17Sent = facade.sendPrivateDm(
        recipientPubkey: peerPubkey,
        content: 'Encrypted NIP-17 hello from Kimbo!',
        protocol: 'nip17',
      );
      expect(nip17Sent.success, isTrue, reason: nip17Sent.message);

      final Map<String, dynamic> rawDms = facade.queryRawPrivateDms();
      expect(rawDms['status'], equals('ok'));
      expect((rawDms['dms'] as List<dynamic>), isNotEmpty);
      final List<PrivateDmMessage> loadedDms =
          facade.loadPrivateDms(peerPubkey: peerPubkey);
      expect(loadedDms, isNotEmpty);
      expect(
        loadedDms.any(
          (PrivateDmMessage m) =>
              m.body.contains('Encrypted NIP-17 hello from Kimbo!'),
        ),
        isTrue,
      );

      // 8. submit_confidential_report -> double-ephemeral NIP-56/NIP-59 report (0 reporter pubkey!)
      final ReportOperationResult report = facade.submitConfidentialReport(
        category: 'scam_or_phishing',
        targetRef: 'ts_discount_1',
      );
      expect(report.success, isTrue);
      expect(report.rawEventJson, isNotNull);
      expect(
        report.rawEventJson!,
        isNot(contains(ownerPubkey)),
        reason: 'Confidential report MUST NOT contain reporter pubkey',
      );

      // 9. Populate Dart Slice 5 caches -> lockAndWipeWebSession() wipes ALL Slice 5 caches cleanly
      facade.toggleFollowPubkey(peerPubkey);
      facade.addWalletContact(
        displayName: 'Amina O.',
        lud16: 'amina@rindingvijk.com',
      );
      expect(facade.slice5CacheEntryCountForTest, greaterThan(0));

      facade.lockAndWipeWebSession();
      expect(facade.slice5CacheEntryCountForTest, equals(0));
      expect(
        facade.activeShopPubkey,
        equals(FakeAppRuntimeFacade.defaultShopPubkey),
      );
    } finally {
      facade.dispose();
    }
  });

  testWidgets(
      'Slice 5 Mounted ProfilesSettingsSheet backed by LIVE RustFfiRuntimeFacade: displays reserved_lud16 while locked -> Active Spark Wallet Bound after 3-Word Quiz',
      (WidgetTester tester) async {
    tester.view.physicalSize = const mui.Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700000000,
    );
    addTearDown(facade.dispose);

    expect(facade.provisionNativeAccount('246810')['status'], equals('ok'));
    final List<String> rustWords = facade.fetchBackupWords().words;
    expect(rustWords.length, equals(12));

    await tester.pumpWidget(SovereignCommunityApp(facade: facade));
    await tester.pumpAndSettle();

    // Open Settings -> Profiles (Personal & Shop)
    await tester.tap(find.byKey(const mui.Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const mui.Key('settings_profiles_tile')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const mui.Key('profiles_settings_sheet')),
      findsOneWidget,
    );

    // Reserve handle while LockedUnbacked -> UI displays reserved_lud16 + Complete backup to activate!
    await tester.ensureVisible(
      find.byKey(const mui.Key('profile_handle_input')),
    );
    await tester.enterText(
      find.byKey(const mui.Key('profile_handle_input')),
      'grace_kimbo',
    );
    await tester.ensureVisible(
      find.byKey(const mui.Key('profile_reserve_handle_btn')),
    );
    await tester.tap(find.byKey(const mui.Key('profile_reserve_handle_btn')));
    await tester.pumpAndSettle();

    expect(
      tester
          .widget<mui.Text>(find.byKey(const mui.Key('profile_current_lud16')))
          .data,
      equals('grace_kimbo@getkijiji.com'),
    );
    expect(find.text('Complete backup to activate'), findsOneWidget);
    expect(facade.loadOwnProfile(isShop: false).nip05, isNull);

    // Close EditProfilePage & complete real Rust 3-Word Decision A2 Quiz
    await tester.tap(find.byKey(const mui.Key('profiles_sheet_close_btn')));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const mui.Key('open_backup_quiz_btn')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const mui.Key('backup_proceed_quiz_btn')));
    await tester.pumpAndSettle();

    for (int i = 0; i < 3; i++) {
      final mui.TextField tf = tester.widget<mui.TextField>(
        find.byKey(mui.Key('backup_quiz_input_$i')),
      );
      final int oneBasedIdx =
          int.parse(tf.decoration!.labelText!.replaceAll(RegExp(r'[^0-9]'), ''));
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
    await tester.tap(find.byKey(const mui.Key('backup_sheet_close_btn')));
    await tester.pumpAndSettle();

    // Reopen EditProfilePage -> reserved handle is now Ready to receive!
    await tester.tap(find.byKey(const mui.Key('settings_profiles_tile')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(
      find.byKey(const mui.Key('profile_current_lud16')),
    );
    expect(
      tester
          .widget<mui.Text>(find.byKey(const mui.Key('profile_current_lud16')))
          .data,
      equals('grace_kimbo@getkijiji.com'),
    );
    expect(find.text('Ready to receive'), findsOneWidget);
    expect(
      facade.loadOwnProfile(isShop: false).nip05,
      equals('grace_kimbo@getkijiji.com'),
    );
    expect(tester.takeException(), isNull);
  });

  test(
      'SEC-P4S5-CODE-07: Cold-cache RustFfiRuntimeFacade.addPublicRelay blocks private community relay host variants & malformed/userinfo/ws URLs',
      () {
    final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700000000,
    );
    try {
      // Strictly cold cache before addPublicRelay!
      expect(facade.slice5CacheEntryCountForTest, equals(0));

      final CommunityOperationResult portAndSlash =
          facade.addPublicRelay('wss://relay.kijiji.example:443/');
      expect(portAndSlash.success, isFalse);
      expect(portAndSlash.errorCode, equals('RELAY_SCOPE_LEAK_BLOCKED'));

      final CommunityOperationResult fqdnTrailingDot =
          facade.addPublicRelay('wss://RELAY.KIJIJI.EXAMPLE./');
      expect(fqdnTrailingDot.success, isFalse);
      expect(fqdnTrailingDot.errorCode, equals('RELAY_SCOPE_LEAK_BLOCKED'));

      final CommunityOperationResult kilifiRelay =
          facade.addPublicRelay('wss://kilifi.circular.example:443/nostr');
      expect(kilifiRelay.success, isFalse);
      expect(kilifiRelay.errorCode, equals('RELAY_SCOPE_LEAK_BLOCKED'));

      final CommunityOperationResult userInfo =
          facade.addPublicRelay('wss://user:pass@relay.damus.io');
      expect(userInfo.success, isFalse);
      expect(userInfo.errorCode, equals('RELAY_TLS_REQUIRED'));

      final CommunityOperationResult backslash =
          facade.addPublicRelay(r'wss://relay.damus.io\bad');
      expect(backslash.success, isFalse);
      expect(backslash.errorCode, equals('RELAY_TLS_REQUIRED'));

      final CommunityOperationResult plaintextWs =
          facade.addPublicRelay('ws://relay.damus.io');
      expect(plaintextWs.success, isFalse);
      expect(plaintextWs.errorCode, equals('RELAY_TLS_REQUIRED'));

      // SEC-S24-DELTA-01: Unprovisioned vault rejects configure_public_relays fail-closed!
      final CommunityOperationResult unprovisionedPublic =
          facade.addPublicRelay('wss://relay.snort.social');
      expect(unprovisionedPublic.success, isFalse);
      expect(unprovisionedPublic.errorCode, equals('KEYSTORE_UNAVAILABLE'));

      // Provision active vault -> valid public relay persists cleanly!
      expect(facade.provisionNativeAccount('246810')['status'], equals('ok'));
      final CommunityOperationResult validPublic =
          facade.addPublicRelay('wss://relay.snort.social');
      expect(validPublic.success, isTrue);
      expect(facade.loadPublicRelays(), contains('wss://relay.snort.social'));
    } finally {
      facade.dispose();
    }
  });

  test(
      'SEC-FT1-04, SEC-FT1-06 & CR-FT1-05: RustFfiRuntimeFacade zeroizes image bytes & rotates POS token on lockAndWipeWebSession() and dispose(), omits demoInviteCode on live cross-community hint, ignores memo, and smooths copy',
      () {
    final Uint8List validPng = Uint8List.fromList(<int>[
      0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
      0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
      0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
      0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89,
      0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54,
      0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05,
      0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4,
      0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44,
      0xAE, 0x42, 0x60, 0x82,
    ]);

    // 1. Provision & unlock active RustFfiRuntimeFacade -> verify SEC-FT1-06, CR-FT1-05 & lockAndWipeWebSession zeroization
    final RustFfiRuntimeFacade facade1 = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700000000,
      isMerchantOrStaff: true,
    );
    try {
      expect(facade1.provisionNativeAccount('246810')['status'], equals('ok'));
      final List<String> words = facade1.fetchBackupWords().words;
      final List<int> quizIdx = facade1.generateBackupQuizIndices();
      expect(
        facade1
            .submitBackupQuiz(
              quizIdx,
              <String>[words[quizIdx[0]], words[quizIdx[1]], words[quizIdx[2]]],
            )
            .success,
        isTrue,
      );
      expect(
        facade1.creditSettledReceiveForTest(
          idempotencyKey: 'ft1-credit-1',
          label: 'Funding',
          amountSats: 50000,
        )['status'],
        equals('ok'),
      );
      expect(facade1.unlockSpendPin('246810').success, isTrue);

      // CR-FT1-05: smooth user-facing copy on live Rust FFI
      final TownsquarePublishResult postRes = facade1.publishTownsquarePost(
        scope: TownsquareScope.community,
        content: 'Kimbo morning produce update',
      );
      expect(postRes.success, isTrue);
      expect(postRes.post?.timestampLabel, equals('Just now'));
      expect(postRes.post?.timestampLabel, isNot(startsWith('Unix ')));

      final StaffPairingResult staffRes = facade1.issueStaffPairing(
        shopPubkey: facade1.activeShopPubkey,
      );
      expect(staffRes.success, isTrue);
      expect(staffRes.message, equals('5-minute cashier pairing code ready.'));

      // SEC-FT1-06: free-form memo "kilifi" NEVER triggers switch hint on local recipient
      final WalletOperationResult localMemoSend = facade1.executeSendPayment(
        'mama.grace@kimbo.example',
        1000,
        memo: 'kilifi vacation fund',
        idempotencyKey: 'ft1-send-memo-only',
      );
      expect(localMemoSend.success, isTrue);
      expect(localMemoSend.crossCommunitySwitchHint, isNull);

      // SEC-FT1-06: cross-community target on live Rust FFI returns hint with demoInviteCode == null!
      final WalletOperationResult crossSend = facade1.executeSendPayment(
        'mama.amina@kilifi.circular.example',
        1200,
        memo: 'Mangoes',
        idempotencyKey: 'ft1-send-kilifi',
      );
      expect(crossSend.success, isTrue);
      expect(crossSend.crossCommunitySwitchHint, isNotNull);
      expect(
        crossSend.crossCommunitySwitchHint!.communityId,
        equals('kilifi_circular'),
      );
      expect(crossSend.crossCommunitySwitchHint!.demoInviteCode, isNull);

      // SEC-FT1-04: upload image bytes + publish POS -> lockAndWipeWebSession() zeroizes bytes in-place & rotates token!
      final ProfileOperationResult img1 = facade1.updateOwnProfileImageBytes(
        isShop: false,
        pictureBytes: validPng,
        bannerBytes: validPng,
      );
      expect(img1.success, isTrue);
      final UserProfileModel prof1 = facade1.loadOwnProfile(isShop: false);
      final Uint8List picBuf1 = prof1.pictureBytes!;
      final Uint8List banBuf1 = prof1.bannerBytes!;
      expect(picBuf1.any((int b) => b != 0), isTrue);
      expect(banBuf1.any((int b) => b != 0), isTrue);

      final String tok1 = facade1.loadPosDisplayState().displayToken;
      facade1.publishToPosDisplay(
        amountSats: 2500,
        invoice: encodeBech32(
          'lnbc25000n',
          const <int>[1, 0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        ),
      );

      facade1.lockAndWipeWebSession();
      expect(picBuf1.every((int b) => b == 0), isTrue);
      expect(banBuf1.every((int b) => b == 0), isTrue);
      expect(facade1.loadPosDisplayState().hasActiveInvoice, isFalse);
      expect(facade1.loadPosDisplayState().displayToken, isNot(equals(tok1)));
    } finally {
      facade1.dispose();
    }

    // 2. Verify dispose() ALSO zeroizes pictureBytes/bannerBytes in-place & rotates POS displayToken!
    final RustFfiRuntimeFacade facade2 = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700000000,
    );
    expect(facade2.provisionNativeAccount('246810')['status'], equals('ok'));
    final ProfileOperationResult img2 = facade2.updateOwnProfileImageBytes(
      isShop: false,
      pictureBytes: validPng,
      bannerBytes: validPng,
    );
    expect(img2.success, isTrue);
    final UserProfileModel prof2 = facade2.loadOwnProfile(isShop: false);
    final Uint8List picBuf2 = prof2.pictureBytes!;
    final Uint8List banBuf2 = prof2.bannerBytes!;
    expect(picBuf2.any((int b) => b != 0), isTrue);
    expect(banBuf2.any((int b) => b != 0), isTrue);
    final String tok2 = facade2.loadPosDisplayState().displayToken;

    facade2.dispose();
    expect(picBuf2.every((int b) => b == 0), isTrue);
    expect(banBuf2.every((int b) => b == 0), isTrue);
    expect(facade2.loadPosDisplayState().displayToken, isNot(equals(tok2)));
  });

  test(
      'Finetune Round 2 live Rust FFI parity: PublishMarketListing (kind: 30402) + 9th C-ABI query_market_listings_json + photo cache zeroization + ResetToCommunityLightningAddress (Personal & Shop PIN + 72h notice) + real BIP-173 Bech32 invoices',
      () {
    final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700000000,
    );
    try {
      // 1. Provision Personal + Shop vaults and unlock both via real 3-word quizzes
      expect(facade.provisionNativeAccount('369258')['status'], equals('ok'));
      final List<String> personalWords =
          (facade.getBackupWords()['words'] as List<dynamic>).cast<String>();
      expect(
        facade.completeBackupQuiz(
          <int>[0, 4, 11],
          <String>[personalWords[0], personalWords[4], personalWords[11]],
        )['status'],
        equals('ok'),
      );

      expect(facade.provisionShopAccount('654321')['status'], equals('ok'));
      final List<String> shopWords =
          (facade.getShopBackupWords()['words'] as List<dynamic>)
              .cast<String>();
      expect(
        facade.completeShopBackupQuiz(
          <int>[1, 5, 9],
          <String>[shopWords[1], shopWords[5], shopWords[9]],
        )['status'],
        equals('ok'),
      );

      // 2. Real Rust BIP-173 Bech32 invoice checksum verification via pure-Dart decodeMainnetBolt11Sats & parseDmPaymentRequest
      final WalletOperationResult rxInv = facade.createReceiveInvoice(3500);
      expect(rxInv.success, isTrue);
      expect(rxInv.invoiceOrReceipt, isNotNull);
      expect(decodeMainnetBolt11Sats(rxInv.invoiceOrReceipt!), equals(3500));

      final String dmWire = formatDmPaymentRequest(
        amountSats: 3500,
        bolt11Invoice: rxInv.invoiceOrReceipt!,
        fiatAmountDisplay: '350 KES',
        note: 'Fresh mangoes',
      );
      final ParsedDmPaymentRequest? parsedDm = parseDmPaymentRequest(dmWire);
      expect(parsedDm, isNotNull);
      expect(parsedDm!.verifiedAmountSats, equals(3500));
      expect(parsedDm.sanitizedNote, equals('Fresh mangoes'));
      expect(parsedDm.hasAmountMismatchWarning, isFalse);

      // 3. PublishMarketListing (kind: 30402) rejects missing category fail-closed,
      //    then succeeds with EXIF-stripped photo, mandatory category & member discount badge
      final MarketListingPublishResult missingCatReject =
          facade.publishMarketListing(
        title: 'Kimbo Hibiscus Tea',
        description: 'Missing mandatory category',
        priceSats: 2500,
        priceAmountStr: '250',
        currency: 'KES',
        category: null,
      );
      expect(missingCatReject.success, isFalse);

      final Uint8List validPng = Uint8List.fromList(<int>[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
        0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89,
        0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54,
        0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01,
        0x0D, 0x0A, 0x2D, 0xB4,
        0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
      ]);
      final MarketListingPublishResult pubOk = facade.publishMarketListing(
        title: 'Kimbo Hibiscus Tea',
        description: 'Sun-dried Kimbo petals in a 250g pouch.',
        priceSats: 2500,
        priceAmountStr: '250',
        currency: 'KES',
        category: 'Fresh Produce',
        discountLabel: 'Harvest · 5% off',
        photoBytes: validPng,
      );
      expect(pubOk.success, isTrue);
      expect(pubOk.listing, isNotNull);
      expect(facade.cachedListingPhotoCount, equals(1));

      // Query via 9th production C-ABI export `pca_runtime_query_market_listings_json`
      final Map<String, dynamic> rawMkt = facade.queryRawMarketListings();
      expect(rawMkt['status'], equals('ok'));
      final List<dynamic> rawListings = rawMkt['listings'] as List<dynamic>;
      expect(rawListings, isNotEmpty);

      final List<MarketProductItem> loadedListings = facade.loadMarketListings();
      final MarketProductItem liveItem = loadedListings.firstWhere(
        (MarketProductItem p) => p.name == 'Kimbo Hibiscus Tea',
      );
      expect(liveItem.category, equals('Fresh Produce'));
      expect(liveItem.priceSats, equals(2500));
      expect(liveItem.photoBytes, isNotNull);
      final Uint8List cachedPhotoRef = liveItem.photoBytes!;
      expect(cachedPhotoRef.any((int b) => b != 0), isTrue);

      // Reserved trust word in member discount_label & >1 BTC rejected fail-closed in Rust!
      final MarketListingPublishResult reservedReject =
          facade.publishMarketListing(
        title: 'Spoofed Stall',
        description: 'Trying to claim verified status',
        priceSats: 1000,
        priceAmountStr: '100',
        currency: 'KES',
        category: 'Goods',
        discountLabel: 'Verified Official Deal',
      );
      expect(reservedReject.success, isFalse);

      final MarketListingPublishResult overCapReject =
          facade.publishMarketListing(
        title: 'Over Cap',
        description: 'Exceeds 1 BTC',
        priceSats: 100000001,
        priceAmountStr: '100000001',
        currency: 'SATS',
        category: 'Goods',
      );
      expect(overCapReject.success, isFalse);

      // 4. ResetToCommunityLightningAddress (Personal + Shop PIN + prior handle restore + 72h notice)
      final ProfileOperationResult claimPersonal =
          facade.reserveLightningHandle(isShop: false, handle: 'grace_kimbo');
      expect(claimPersonal.success, isTrue);
      final String personalCommunityAddr =
          facade.loadOwnProfile(isShop: false).lud16!;
      expect(personalCommunityAddr, startsWith('grace_kimbo@'));

      final ProfileOperationResult personalByo =
          facade.setCustomByoLightningAddress(
        isShop: false,
        lud16: 'grace@external.example.org',
      );
      expect(personalByo.success, isTrue);
      expect(
        facade.loadOwnProfile(isShop: false).lud16State,
        equals(Lud16States.activeByoOverride),
      );

      final ProfileOperationResult personalReset =
          facade.resetToCommunityLightningAddress(isShop: false);
      expect(personalReset.success, isTrue);
      expect(
        facade.loadOwnProfile(isShop: false).lud16State,
        equals(Lud16States.activeSparkBound),
      );
      expect(
        facade.loadOwnProfile(isShop: false).lud16,
        equals(personalCommunityAddr),
      );

      // Shop: claim handle -> BYO with Shop PIN -> revert with Shop PIN preserves 72h anti-swap notice!
      expect(facade.unlockShopSpendPin('654321').success, isTrue);
      final ProfileOperationResult claimShop =
          facade.reserveLightningHandle(isShop: true, handle: 'mama_grace_shop');
      expect(claimShop.success, isTrue);
      final String shopCommunityAddr =
          facade.loadOwnProfile(isShop: true).lud16!;

      expect(facade.unlockShopSpendPin('654321').success, isTrue);
      final ProfileOperationResult shopByo =
          facade.setCustomByoLightningAddress(
        isShop: true,
        lud16: 'shop@external.example.org',
      );
      expect(shopByo.success, isTrue);
      expect(
        facade.loadOwnProfile(isShop: true).lud16State,
        equals(Lud16States.activeByoOverride),
      );

      // QA-FT2-05: Locked Shop PIN revert MUST fail closed with PIN_LOCKED_COOLDOWN!
      facade.advanceVirtualClockForTest(301);
      final ProfileOperationResult shopResetLocked =
          facade.resetToCommunityLightningAddress(isShop: true);
      expect(shopResetLocked.success, isFalse);
      expect(shopResetLocked.errorCode, equals('PIN_LOCKED_COOLDOWN'));
      expect(
        facade.loadOwnProfile(isShop: true).lud16State,
        equals(Lud16States.activeByoOverride),
      );

      expect(facade.unlockShopSpendPin('654321').success, isTrue);
      final ProfileOperationResult shopReset =
          facade.resetToCommunityLightningAddress(isShop: true);
      expect(shopReset.success, isTrue);
      expect(
        facade.loadOwnProfile(isShop: true).lud16State,
        equals(Lud16States.activeSparkBound),
      );
      expect(
        facade.loadOwnProfile(isShop: true).lud16,
        equals(shopCommunityAddr),
      );
      expect(
        facade.loadOwnProfile(isShop: true).payoutTargetChangedRecently,
        isTrue,
      );

      // 5. lockAndWipeWebSession zeroizes cached listing photo bytes in-place!
      facade.lockAndWipeWebSession();
      expect(facade.cachedListingPhotoCount, equals(0));
      expect(cachedPhotoRef.every((int b) => b == 0), isTrue);
    } finally {
      facade.dispose();
    }
  });

  test(
      'QA-FT2-05 & CR-FT2-03 live Rust FFI parity: SetByoLightningAddress (no prior handle) -> ResetToCommunityLightningAddress (Unclaimed) -> updateOwnProfile (PublishProfileMetadata) succeeds cleanly',
      () {
    final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700000000,
    );
    try {
      expect(facade.provisionNativeAccount('369258')['status'], equals('ok'));
      final List<String> words =
          (facade.getBackupWords()['words'] as List<dynamic>).cast<String>();
      expect(
        facade.completeBackupQuiz(
          <int>[0, 4, 11],
          <String>[words[0], words[4], words[11]],
        )['status'],
        equals('ok'),
      );

      // No prior community handle claimed -> set external BYO address directly
      final ProfileOperationResult setByo = facade.setCustomByoLightningAddress(
        isShop: false,
        lud16: 'fresh@external.example.org',
      );
      expect(setByo.success, isTrue);
      expect(
        facade.loadOwnProfile(isShop: false).lud16State,
        equals(Lud16States.activeByoOverride),
      );

      // Revert with NO prior community handle -> transitions cleanly to Unclaimed (`lud16 == null`)
      final ProfileOperationResult resetUnclaimed =
          facade.resetToCommunityLightningAddress(isShop: false);
      expect(resetUnclaimed.success, isTrue);
      expect(
        facade.loadOwnProfile(isShop: false).lud16State,
        equals(Lud16States.unclaimed),
      );
      expect(facade.loadOwnProfile(isShop: false).lud16, isNull);

      // Subsequent PublishProfileMetadata (`updateOwnProfile`) MUST succeed cleanly with Unclaimed slot!
      final ProfileOperationResult pubProfile = facade.updateOwnProfile(
        isShop: false,
        displayName: 'Grace Fresh',
        about: 'Profile updated cleanly after switching back from external address.',
      );
      expect(pubProfile.success, isTrue);
      expect(
        facade.loadOwnProfile(isShop: false).displayName,
        equals('Grace Fresh'),
      );
      expect(facade.loadOwnProfile(isShop: false).lud16, isNull);
      expect(
        facade.loadOwnProfile(isShop: false).lud16State,
        equals(Lud16States.unclaimed),
      );
    } finally {
      facade.dispose();
    }
  });

  test(
      'Slice 6 live Rust FFI parity: target-bound single-use 72h anti-swap confirmation (executeSendPayment), Rust<->Dart SHA-256 parity, TOCTOU/replay/BOLT11 isolation & SendNip57Zap over pca_runtime_dispatch_json',
      () {
    final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700000000,
    );
    try {
      const String merchantPk =
          'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';

      // 1. Provision Personal vault, verify Decision A2 blocks SendNip57Zap before quiz
      expect(facade.provisionNativeAccount('246810')['status'], equals('ok'));
      final WalletOperationResult zapLockedA2 = facade.sendNip57Zap(
        recipientPubkey: merchantPk,
        recipientLud16: 'mamagrace@rindingvijk.com',
        amountSats: 500,
        scope: 'LOCAL_COMMUNITY',
      );
      expect(zapLockedA2.success, isFalse);
      expect(zapLockedA2.errorCode, equals('WALLET_BACKUP_REQUIRED'));

      final List<String> words =
          (facade.getBackupWords()['words'] as List<dynamic>).cast<String>();
      expect(
        facade.completeBackupQuiz(
          <int>[0, 4, 11],
          <String>[words[0], words[4], words[11]],
        )['status'],
        equals('ok'),
      );
      expect(
        facade.creditSettledReceiveForTest(
          idempotencyKey: 's6-fund-1',
          label: 'Slice 6 Funding',
          amountSats: 100000,
        )['status'],
        equals('ok'),
      );

      // 2. Spend PIN locked -> SendNip57Zap fails closed (`PIN_LOCKED_COOLDOWN`)
      final WalletOperationResult zapNoPin = facade.sendNip57Zap(
        recipientPubkey: merchantPk,
        recipientLud16: 'mamagrace@rindingvijk.com',
        amountSats: 500,
        scope: 'LOCAL_COMMUNITY',
      );
      expect(zapNoPin.success, isFalse);
      expect(zapNoPin.errorCode, equals('PIN_LOCKED_COOLDOWN'));

      // Unlock Personal PIN ONLY -> Shop slot MUST STILL fail closed (`SEC-P4S6-SPEC-02`)!
      expect(facade.unlockSpendPin('246810').success, isTrue);
      final WalletOperationResult zapShopUnprovisioned = facade.sendNip57Zap(
        recipientPubkey: merchantPk,
        recipientLud16: 'mamagrace@rindingvijk.com',
        amountSats: 500,
        scope: 'LOCAL_COMMUNITY',
        isShopSlot: true,
      );
      expect(zapShopUnprovisioned.success, isFalse);
      expect(
        zapShopUnprovisioned.errorCode,
        anyOf(equals('KEYSTORE_UNAVAILABLE'), equals('PIN_LOCKED_COOLDOWN')),
      );

      // 3. Target-bound 72h anti-swap confirmation via Rust execute_send_payment:
      //    First sighting pins `mamagrace@rindingvijk.com` inside Rust persistence.
      final WalletOperationResult firstPay = facade.executeSendPayment(
        'mamagrace@rindingvijk.com',
        1000,
        memo: 'First sighting',
        merchantPubkey: merchantPk,
        idempotencyKey: 's6-pay-1',
      );
      expect(firstPay.success, isTrue);

      // Equivalent HTTPS LNURL form hashes identically -> ZERO false swap!
      facade.advanceVirtualClockForTest(125);
      final WalletOperationResult equivPay = facade.executeSendPayment(
        'https://rindingvijk.com:443/.well-known/lnurlp/mamagrace/',
        1000,
        memo: 'Equivalent HTTPS form',
        merchantPubkey: merchantPk,
        idempotencyKey: 's6-pay-2',
      );
      expect(equivPay.success, isTrue);

      // Ephemeral mainnet BOLT11 invoice NEVER overwrites Rust's merchant pin!
      final String ephemeralBolt11 = encodeBech32(
        'lnbc15000n',
        const <int>[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
      );
      final WalletOperationResult bolt11Pay = facade.executeSendPayment(
        ephemeralBolt11,
        1500,
        memo: 'Ephemeral invoice',
        merchantPubkey: merchantPk,
        idempotencyKey: 's6-pay-bolt11',
      );
      expect(bolt11Pay.success, isTrue);

      // Silent swap to target A (`newshop@rindingvijk.com`) -> Rust fails closed with `WALLET_PAYOUT_TARGET_RECENTLY_CHANGED`
      // and returns `confirm_target_sha256=<64hex>` matching Dart's `classifyAndHashPayoutTargetV1` BIT-FOR-BIT!
      final WalletOperationResult swapBlockedA = facade.executeSendPayment(
        'newshop@rindingvijk.com',
        1200,
        memo: 'Swapped target A',
        merchantPubkey: merchantPk,
        idempotencyKey: 's6-pay-swap-a-1',
      );
      expect(swapBlockedA.success, isFalse);
      expect(swapBlockedA.requiresPayoutTargetChangeConfirmation, isTrue);
      final String rustDigestA = swapBlockedA.pendingConfirmTargetSha256!;
      final String dartDigestA = AppRuntimeFacade.classifyAndHashPayoutTargetV1(
        'newshop@rindingvijk.com',
      ).targetSha256;
      expect(rustDigestA, equals(dartDigestA));
      // Plain-language message must NEVER leak raw confirm_target_sha256=<hex>
      expect(swapBlockedA.message, isNot(contains(rustDigestA)));

      // TOCTOU defense: presenting target A's digest for swapped target B (`attacker@evil.example`) FAILS CLOSED!
      final WalletOperationResult toctouTargetB = facade.executeSendPayment(
        'attacker@evil.example',
        1200,
        memo: 'Swapped target B',
        merchantPubkey: merchantPk,
        confirmedTargetSha256: rustDigestA,
        idempotencyKey: 's6-pay-toctou-b',
      );
      expect(toctouTargetB.success, isFalse);
      expect(toctouTargetB.requiresPayoutTargetChangeConfirmation, isTrue);
      expect(
        toctouTargetB.pendingConfirmTargetSha256,
        isNot(equals(rustDigestA)),
      );

      // Confirming target A with its exact single-use digest succeeds ONCE!
      final WalletOperationResult confirmAOk = facade.executeSendPayment(
        'newshop@rindingvijk.com',
        1200,
        memo: 'Confirmed target A',
        merchantPubkey: merchantPk,
        confirmedTargetSha256: rustDigestA,
        idempotencyKey: 's6-pay-swap-a-ok',
      );
      expect(confirmAOk.success, isTrue);

      // Replaying consumed target A digest within 72h FAILS CLOSED!
      facade.advanceVirtualClockForTest(125);
      final WalletOperationResult replayBlocked = facade.executeSendPayment(
        'newshop@rindingvijk.com',
        1300,
        memo: 'Replay consumed confirm',
        merchantPubkey: merchantPk,
        confirmedTargetSha256: rustDigestA,
        idempotencyKey: 's6-pay-swap-a-replay',
      );
      expect(replayBlocked.success, isFalse);
      expect(replayBlocked.requiresPayoutTargetChangeConfirmation, isTrue);

      // 4. SendNip57Zap over `pca_runtime_dispatch_json`:
      //    SSRF / plaintext HTTP / Dual-Scope Firewall / 72h challenge / offline fail-closed transport!
      expect(facade.unlockSpendPin('246810').success, isTrue);

      final WalletOperationResult zapHttpBlocked = facade.sendNip57Zap(
        recipientPubkey: merchantPk,
        recipientLud16: 'http://evil.example/.well-known/lnurlp/shop',
        amountSats: 500,
        scope: 'LOCAL_COMMUNITY',
      );
      expect(zapHttpBlocked.success, isFalse);
      expect(
        zapHttpBlocked.errorCode,
        equals('WALLET_PLAINTEXT_HTTP_LNURL_BLOCKED'),
      );

      final WalletOperationResult zapSsrfBlocked = facade.sendNip57Zap(
        recipientPubkey: merchantPk,
        recipientLud16: 'shop@hidden.onion',
        amountSats: 500,
        scope: 'LOCAL_COMMUNITY',
      );
      expect(zapSsrfBlocked.success, isFalse);
      expect(zapSsrfBlocked.errorCode, equals('WALLET_LNURL_SSRF_BLOCKED'));

      // Target-bound 72h anti-swap challenge inside Rust `send_nip57_zap` (swapped from pinned `newshop@rindingvijk.com`)
      final WalletOperationResult zapSwapBlocked = facade.sendNip57Zap(
        recipientPubkey: merchantPk,
        recipientLud16: 'another@rindingvijk.com',
        amountSats: 500,
        scope: 'LOCAL_COMMUNITY',
      );
      expect(zapSwapBlocked.success, isFalse);
      expect(zapSwapBlocked.requiresPayoutTargetChangeConfirmation, isTrue);
      final String zapChallengeHash = zapSwapBlocked.pendingConfirmTargetSha256!;
      expect(
        zapChallengeHash,
        equals(
          AppRuntimeFacade.classifyAndHashPayoutTargetV1('another@rindingvijk.com')
              .targetSha256,
        ),
      );

      // Dual-Scope Firewall blocks LOCAL_COMMUNITY origin -> PUBLIC_INTERNATIONAL scope!
      final WalletOperationResult zapCrossScope = facade.sendNip57Zap(
        recipientPubkey: merchantPk,
        recipientLud16: 'another@rindingvijk.com',
        amountSats: 500,
        scope: 'PUBLIC_INTERNATIONAL',
        originScope: 'LOCAL_COMMUNITY',
        confirmedTargetSha256: zapChallengeHash,
      );
      expect(zapCrossScope.success, isFalse);
      expect(zapCrossScope.errorCode, equals('RELAY_SCOPE_LEAK_BLOCKED'));

      // Valid LOCAL_COMMUNITY zap with fresh challenge passes Steps 1–5 (including BIP-340 signing)
      // and fails closed cleanly at Step 6 offline DisabledLiveTlsConnector (`WALLET_SSP_UNREACHABLE`)!
      final WalletOperationResult zapSwapChallenge2 = facade.sendNip57Zap(
        recipientPubkey: merchantPk,
        recipientLud16: 'another@rindingvijk.com',
        amountSats: 500,
        scope: 'LOCAL_COMMUNITY',
      );
      expect(zapSwapChallenge2.requiresPayoutTargetChangeConfirmation, isTrue);
      final WalletOperationResult zapOfflineSsp = facade.sendNip57Zap(
        recipientPubkey: merchantPk,
        recipientLud16: 'another@rindingvijk.com',
        amountSats: 500,
        scope: 'LOCAL_COMMUNITY',
        originScope: 'LOCAL_COMMUNITY',
        channelScope: 'maternal_cohort',
        comment: 'Private note stripped on Mode B/C',
        confirmedTargetSha256: zapSwapChallenge2.pendingConfirmTargetSha256,
      );
      expect(zapOfflineSsp.success, isFalse);
      expect(zapOfflineSsp.errorCode, equals('WALLET_SSP_UNREACHABLE'));
    } finally {
      facade.dispose();
    }
  });

  test(
      'NEG-M21-07 (a): Production pca_runtime_new(0) encrypted SQLite persistence round-trip, zero-string MSK zeroization on Ok/Err, LOCKED reopen hydration, personalNostrBackupConfirmed & overwrite protection',
      () {
    final String sandboxRoot = _allocateM21TestSandboxDir('neg_m21_07_prod');
    final String dbPath =
        '$sandboxRoot${Platform.pathSeparator}kijiji_prod.db';
    final DynamicLibrary dylib =
        RustAppRuntimeLibrary.openWorkspaceDebugLibrary();

    late final String persistedPersonalPubkey;

    // Session 1: configureNativeStorage -> zeroization on Ok & Err -> provision -> 3-word quiz -> NIP-49 export -> drop
    final RustFfiRuntimeFacade session1 = RustFfiRuntimeFacade.openProduction(
      dynamicLibrary: dylib,
    );
    try {
      final Uint8List mskOk = _deterministicTestMsk();
      final NativeStorageInitResult init1 = session1.configureNativeStorage(
        storageRootDir: sandboxRoot,
        dbPath: dbPath,
        masterStorageKeyBytes: mskOk,
        traceId: 'm21-prod-init-1',
      );
      expect(mskOk.every((int b) => b == 0), isTrue);
      expect(init1.success, isTrue);
      expect(init1.storageConfigured, isTrue);
      expect(init1.hasPersonalVault, isFalse);
      expect(init1.hasShopVault, isFalse);
      expect(init1.personalNostrBackupConfirmed, isFalse);

      // Re-init on the same handle MUST fail closed (one-shot lock) AND still zeroize MSK!
      final Uint8List mskReinitErr = _deterministicTestMsk(xorMask: 0x5A);
      final NativeStorageInitResult reinitErr = session1.configureNativeStorage(
        storageRootDir: sandboxRoot,
        dbPath: dbPath,
        masterStorageKeyBytes: mskReinitErr,
        traceId: 'm21-prod-reinit-err',
      );
      expect(mskReinitErr.every((int b) => b == 0), isTrue);
      expect(reinitErr.success, isFalse);
      expect(reinitErr.errorCode, equals('KEYSTORE_UNAVAILABLE'));

      // Provision Personal account, complete 3-word backup quiz, unlock PIN, export NIP-49 card, and save profile
      final Map<String, dynamic> prov = session1.provisionNativeAccount(
        '246810',
        traceId: 'm21-prod-prov',
      );
      expect(prov['status'], equals('ok'));
      persistedPersonalPubkey = prov['message'] as String;
      expect(persistedPersonalPubkey.length, equals(64));

      final BackupWordsResult wordsRes = session1.fetchBackupWords();
      expect(wordsRes.success, isTrue);
      expect(wordsRes.words.length, equals(12));
      final WalletOperationResult quizRes = session1.submitBackupQuiz(
        <int>[0, 5, 11],
        <String>[wordsRes.words[0], wordsRes.words[5], wordsRes.words[11]],
      );
      expect(quizRes.success, isTrue);
      expect(
        session1.loadHomeSnapshot().walletBackupState,
        equals(WalletBackupState.active),
      );

      expect(session1.unlockSpendPin('246810').success, isTrue);
      final WalletOperationResult nip49 =
          session1.exportNostrBackupCard('KijijiBackupPass2026!');
      expect(nip49.success, isTrue);
      expect(nip49.invoiceOrReceipt, startsWith('ncryptsec1'));

      final ProfileOperationResult profileRes = session1.updateOwnProfile(
        isShop: false,
        displayName: 'Grace Persisted',
        about: 'Encrypted SQLite M2.1 round-trip profile.',
      );
      expect(profileRes.success, isTrue);
    } finally {
      session1.dispose();
    }

    // Session 2: reopen fresh pca_runtime_new(0) on same DB + same MSK -> LOCKED hydration + persisted backup flags + overwrite protection
    final RustFfiRuntimeFacade session2 = RustFfiRuntimeFacade.openProduction(
      dynamicLibrary: dylib,
    );
    try {
      final Uint8List mskReopen = _deterministicTestMsk();
      final NativeStorageInitResult init2 = session2.configureNativeStorage(
        storageRootDir: sandboxRoot,
        dbPath: dbPath,
        masterStorageKeyBytes: mskReopen,
        traceId: 'm21-prod-init-2',
      );
      expect(mskReopen.every((int b) => b == 0), isTrue);
      expect(init2.success, isTrue);
      expect(init2.storageConfigured, isTrue);
      expect(init2.hasPersonalVault, isTrue);
      expect(init2.personalBackupState, equals(WalletBackupState.active));
      expect(init2.personalNostrBackupConfirmed, isTrue);

      // Hydrated wallet & profile reflect persisted state
      expect(
        session2.loadHomeSnapshot().walletBackupState,
        equals(WalletBackupState.active),
      );
      final UserProfileModel hydratedProfile =
          session2.loadOwnProfile(isShop: false);
      expect(hydratedProfile.pubkey, equals(persistedPersonalPubkey));
      expect(hydratedProfile.displayName, equals('Grace Persisted'));

      // Vault hydrates strictly LOCKED (PIN session MUST NOT survive restart!)
      expect(
        session2.tryRequestSendPayment('mama.grace@rindingvijk.com', 500),
        equals('PIN_LOCKED_COOLDOWN'),
      );
      final Map<String, dynamic> wordsLocked = session2.getBackupWords();
      expect(wordsLocked['status'], equals('err'));
      expect(
        (wordsLocked['error'] as Map<String, dynamic>)['code'],
        equals('PIN_LOCKED_COOLDOWN'),
      );

      // Duplicate provisionNativeAccount MUST fail closed (zero fund-loss overwrite guard!)
      final Map<String, dynamic> dupProv = session2.provisionNativeAccount(
        '999999',
        traceId: 'm21-prod-dup-prov',
      );
      expect(dupProv['status'], equals('err'));
      expect(
        (dupProv['error'] as Map<String, dynamic>)['code'],
        equals('KEYSTORE_UNAVAILABLE'),
      );

      // Valid Spend PIN unlocks hydrated vault cleanly
      expect(session2.unlockSpendPin('246810').success, isTrue);
      expect(
        session2.tryRequestSendPayment('mama.grace@rindingvijk.com', 500),
        isNull,
      );
      expect(session2.fetchBackupWords().success, isTrue);
    } finally {
      session2.dispose();
    }

    // Session 3: wrong MSK MUST fail closed AND zeroize the rejected MSK bytes
    final RustFfiRuntimeFacade session3 = RustFfiRuntimeFacade.openProduction(
      dynamicLibrary: dylib,
    );
    try {
      final Uint8List wrongMsk = _deterministicTestMsk(xorMask: 0x3C);
      final NativeStorageInitResult wrongInit = session3.configureNativeStorage(
        storageRootDir: sandboxRoot,
        dbPath: dbPath,
        masterStorageKeyBytes: wrongMsk,
        traceId: 'm21-prod-wrong-msk',
      );
      expect(wrongMsk.every((int b) => b == 0), isTrue);
      expect(wrongInit.success, isFalse);
      expect(wrongInit.errorCode, equals('KEYSTORE_UNAVAILABLE'));
    } finally {
      session3.dispose();
    }
  });

  test(
      'NEG-M21-07 (b): Virtual-clock openTestHarness(1700000000) persists failed_pin_attempts & 60s cooldown deterministically across restart with ZERO sleeps',
      () {
    final String sandboxRoot = _allocateM21TestSandboxDir('neg_m21_07_vclock');
    final String dbPath =
        '$sandboxRoot${Platform.pathSeparator}kijiji_vclock.db';

    // Session 1: provision at t=1700000000 -> fail PIN #1 (30s backoff) -> advance +31s -> fail PIN #2 (60s backoff until 1700000091) -> drop
    final RustFfiRuntimeFacade session1 = RustFfiRuntimeFacade.openTestHarness(
      initialEpochSeconds: 1700000000,
    );
    try {
      final Uint8List msk1 = _deterministicTestMsk(xorMask: 0x6B);
      final NativeStorageInitResult init1 = session1.configureNativeStorage(
        storageRootDir: sandboxRoot,
        dbPath: dbPath,
        masterStorageKeyBytes: msk1,
        traceId: 'm21-vc-init-1',
      );
      expect(msk1.every((int b) => b == 0), isTrue);
      expect(init1.success, isTrue);

      expect(session1.provisionNativeAccount('246810')['status'], equals('ok'));

      final WalletOperationResult fail1 = session1.unlockSpendPin('000000');
      expect(fail1.success, isFalse);
      expect(fail1.errorCode, equals('PIN_LOCKED_COOLDOWN'));

      session1.advanceVirtualClockForTest(31); // t = 1700000031 (> 1700000030)
      final WalletOperationResult fail2 = session1.unlockSpendPin('111111');
      expect(fail2.success, isFalse);
      expect(fail2.errorCode, equals('PIN_LOCKED_COOLDOWN'));
    } finally {
      session1.dispose();
    }

    // Session 2: reopen fresh virtual-clock handle at t=1700000031 -> 60s cooldown persists until 1700000091!
    final RustFfiRuntimeFacade session2 = RustFfiRuntimeFacade.openTestHarness(
      initialEpochSeconds: 1700000031,
    );
    try {
      final Uint8List msk2 = _deterministicTestMsk(xorMask: 0x6B);
      final NativeStorageInitResult init2 = session2.configureNativeStorage(
        storageRootDir: sandboxRoot,
        dbPath: dbPath,
        masterStorageKeyBytes: msk2,
        traceId: 'm21-vc-init-2',
      );
      expect(msk2.every((int b) => b == 0), isTrue);
      expect(init2.success, isTrue);
      expect(init2.hasPersonalVault, isTrue);

      // Correct PIN rejected immediately at t=1700000031 (in cooldown)
      final WalletOperationResult blockedStart =
          session2.unlockSpendPin('246810');
      expect(blockedStart.success, isFalse);
      expect(blockedStart.errorCode, equals('PIN_LOCKED_COOLDOWN'));

      // Advance +59s -> t=1700000090 (< 1700000091): proves 2nd-tier 60s failed_pin_attempts persisted!
      session2.advanceVirtualClockForTest(59);
      final WalletOperationResult stillBlocked =
          session2.unlockSpendPin('246810');
      expect(stillBlocked.success, isFalse);
      expect(stillBlocked.errorCode, equals('PIN_LOCKED_COOLDOWN'));

      // Advance +1s -> t=1700000091: cooldown expired; correct PIN now succeeds cleanly!
      session2.advanceVirtualClockForTest(1);
      final WalletOperationResult unlocked = session2.unlockSpendPin('246810');
      expect(unlocked.success, isTrue);
    } finally {
      session2.dispose();
    }
  });

  test(
      'Slice M2.3 live Rust FFI wire parity: all 12 RuntimeCommands (wallet slots, home tiles, fiat rates & prefs, quick-zap, smart send, receive addresses, dual LNURL alias, ESC/POS receipt, drain zaps) & Shop spend confirmation',
      () {
    final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700000000,
      isMerchantOrStaff: true,
    );
    try {
      // 1. Provision Personal + Shop vaults
      expect(facade.provisionNativeAccount('246810')['status'], equals('ok'));
      expect(facade.provisionShopAccount('654321')['status'], equals('ok'));

      // Before backup: BackupRequiredHomeTile MUST appear in query_home_tiles
      final HomeTilesSnapshot tilesLocked = facade.loadHomeTiles();
      expect(tilesLocked.nowUnix, equals(1700000000));
      expect(
        tilesLocked.tiles.whereType<BackupRequiredHomeTile>(),
        hasLength(1),
      );

      // Complete both 3-word backup quizzes
      final List<String> personalWords =
          (facade.getBackupWords()['words'] as List<dynamic>).cast<String>();
      expect(
        facade.completeBackupQuiz(
          <int>[0, 3, 7],
          <String>[personalWords[0], personalWords[3], personalWords[7]],
        )['status'],
        equals('ok'),
      );
      final List<String> shopWords =
          (facade.getShopBackupWords()['words'] as List<dynamic>)
              .cast<String>();
      expect(
        facade.completeShopBackupQuiz(
          <int>[1, 4, 9],
          <String>[shopWords[1], shopWords[4], shopWords[9]],
        )['status'],
        equals('ok'),
      );

      // 2. Single Swappable Platform Domain hydrated from Rust + Personal/Shop slot switching
      final HomeSnapshot snap0 = facade.loadHomeSnapshot();
      expect(snap0.platformLnurlDomain, isNotEmpty);
      expect(facade.platformLnurlDomain, equals(snap0.platformLnurlDomain));
      expect(snap0.hasShopVault, isTrue);
      expect(facade.hasShopVault, isTrue);
      expect(facade.activeWalletSlot, equals(ProfileSlot.personal));

      final WalletOperationResult toShop =
          facade.setActiveWalletSlot(ProfileSlot.shop);
      expect(toShop.success, isTrue);
      expect(facade.activeWalletSlot, equals(ProfileSlot.shop));
      final List<WalletActivityItem> shopActs0 =
          facade.loadWalletActivitiesForSlot(ProfileSlot.shop);
      expect(shopActs0, isEmpty);

      final WalletOperationResult backPersonal =
          facade.setActiveWalletSlot(ProfileSlot.personal);
      expect(backPersonal.success, isTrue);
      expect(facade.activeWalletSlot, equals(ProfileSlot.personal));

      // 3. Modular query_home_tiles wire parity (BackupRequired gone, BentoRow is_merchant_or_staff, 7-day Agenda today_day_index)
      final HomeTilesSnapshot tilesActive = facade.loadHomeTiles();
      expect(tilesActive.tiles.whereType<BackupRequiredHomeTile>(), isEmpty);
      final BentoRowHomeTile bento =
          tilesActive.tiles.whereType<BentoRowHomeTile>().single;
      expect(bento.showShopPos, isTrue);
      expect(bento.fiatCurrency, isNotEmpty);
      final AgendaSevenDayHomeTile agenda =
          tilesActive.tiles.whereType<AgendaSevenDayHomeTile>().single;
      expect(agenda.days, hasLength(7));
      expect(agenda.days.first.isToday, isTrue);
      expect(agenda.days.where((AgendaDayItem d) => d.isToday), hasLength(1));
      expect(
        agenda.days.first.dayIndexUtc,
        equals(1700000000 ~/ 86400),
      );

      // 4. RefreshFiatRates + ConfigureFiatPreferences + ConfigureQuickZapDefault
      final FiatRateRefreshResult refreshRes = facade.refreshFiatRates();
      expect(refreshRes.success, isTrue);
      expect(refreshRes.currency, isNotEmpty);

      final WalletOperationResult eurRes =
          facade.configureFiatPreferences('EUR');
      expect(eurRes.success, isTrue);
      expect(facade.preferredCurrencyOverride, equals('EUR'));
      expect(facade.fiatDisplaySuppressedByUser, isFalse);

      final WalletOperationResult satsOnlyRes =
          facade.configureFiatPreferences('SATS_ONLY');
      expect(satsOnlyRes.success, isTrue);
      expect(facade.fiatDisplaySuppressedByUser, isTrue);

      final WalletOperationResult invalidPref =
          facade.configureFiatPreferences('INVALID_XYZ');
      expect(invalidPref.success, isFalse);

      final WalletOperationResult clearPref =
          facade.configureFiatPreferences(null);
      expect(clearPref.success, isTrue);
      expect(facade.preferredCurrencyOverride, isNull);
      expect(facade.fiatDisplaySuppressedByUser, isFalse);

      final WalletOperationResult qzOk = facade.configureQuickZapDefault(1500);
      expect(qzOk.success, isTrue);
      expect(facade.quickZapDefaultSats, equals(1500));
      final WalletOperationResult qzOver =
          facade.configureQuickZapDefault(5001);
      expect(qzOver.success, isFalse);

      // 5. ClassifyPaymentTarget (all 5 rails + fail-closed http://)
      final WalletOperationResult invShop = facade.createReceiveInvoice(
        2100,
        slot: ProfileSlot.shop,
      );
      expect(invShop.success, isTrue);
      expect(invShop.invoiceOrReceipt, isNotNull);

      final SmartSendClassificationResult clsBolt11 =
          facade.classifyPaymentTarget(invShop.invoiceOrReceipt!);
      expect(clsBolt11.isValid, isTrue);
      expect(clsBolt11.targetKind, equals(SmartSendTargetKind.bolt11));
      expect(clsBolt11.embeddedAmountSats, equals(2100));

      final SmartSendClassificationResult clsLud16 =
          facade.classifyPaymentTarget('mama.grace@${facade.platformLnurlDomain}');
      expect(clsLud16.isValid, isTrue);
      expect(clsLud16.targetKind, equals(SmartSendTargetKind.lightningAddress));

      final SmartSendClassificationResult clsLnurlHttps =
          facade.classifyPaymentTarget(
        'https://${facade.platformLnurlDomain}/.well-known/lnurlp/mama',
      );
      expect(clsLnurlHttps.isValid, isTrue);
      expect(clsLnurlHttps.targetKind, equals(SmartSendTargetKind.lnurlHttps));

      final SmartSendClassificationResult clsHttpBlocked =
          facade.classifyPaymentTarget(
        'http://insecure.example/.well-known/lnurlp/mama',
      );
      expect(clsHttpBlocked.isValid, isFalse);
      expect(
        clsHttpBlocked.errorCode,
        equals('WALLET_PLAINTEXT_HTTP_LNURL_BLOCKED'),
      );

      // 6. CreateReceiveAddress (bitcoin_l1 + spark) + classify returned addresses round-trip!
      final ReceiveAddressResult btcAddr = facade.createReceiveAddress(
        slot: ProfileSlot.personal,
        rail: 'bitcoin_l1',
      );
      expect(btcAddr.success, isTrue);
      expect(btcAddr.address, isNotNull);
      final SmartSendClassificationResult clsBtc =
          facade.classifyPaymentTarget(btcAddr.address!);
      expect(clsBtc.isValid, isTrue);
      expect(clsBtc.targetKind, equals(SmartSendTargetKind.bitcoinL1));

      final ReceiveAddressResult sparkAddr = facade.createReceiveAddress(
        slot: ProfileSlot.shop,
        rail: 'spark',
      );
      expect(sparkAddr.success, isTrue);
      expect(sparkAddr.address, isNotNull);
      final SmartSendClassificationResult clsSpark =
          facade.classifyPaymentTarget(sparkAddr.address!);
      expect(clsSpark.isValid, isTrue);
      expect(clsSpark.targetKind, equals(SmartSendTargetKind.sparkAddress));

      // 7. Dual Lightning Address: permanent handle + optional community alias + selectActiveLightningAddress
      final ProfileOperationResult permHandle = facade.reserveLightningHandle(
        isShop: false,
        handle: 'mama.grace',
      );
      expect(permHandle.success, isTrue);

      final CommunityOperationResult joinKilifi =
          facade.joinCommunityWithInvite(
        relayUrl: 'wss://kilifi.circular.example',
        inviteCode: 'KIJIJI-KILIFI-2026',
      );
      expect(joinKilifi.success, isTrue);
      expect(joinKilifi.community, isNotNull);
      expect(
        facade.switchActiveCommunity(joinKilifi.community!.id).success,
        isTrue,
      );
      expect(
        facade.loadOwnProfile(isShop: false).permanentLud16,
        equals('mama.grace@${facade.platformLnurlDomain}'),
      );

      final ProfileOperationResult aliasClaim = facade.claimCommunityLnurlAlias(
        slot: ProfileSlot.personal,
        handle: 'mama.kilifi',
        setActive: true,
      );
      expect(aliasClaim.success, isTrue);
      expect(
        aliasClaim.profile?.activeAddressSource,
        equals(ActiveLightningAddressSource.communityAlias),
      );
      expect(
        aliasClaim.profile?.communityAliasLud16,
        startsWith('mama.kilifi@'),
      );

      final ProfileOperationResult backPerm =
          facade.selectActiveLightningAddress(
        slot: ProfileSlot.personal,
        source: ActiveLightningAddressSource.permanentKijiji,
      );
      expect(backPerm.success, isTrue);
      expect(
        backPerm.profile?.activeAddressSource,
        equals(ActiveLightningAddressSource.permanentKijiji),
      );

      // 8. Shop Wallet ExecuteSendPayment explicit confirmation + Shop Spend PIN gate
      final WalletOperationResult shopNoConfirm = facade.executeSendPayment(
        'neighbor@${facade.platformLnurlDomain}',
        500,
        slot: ProfileSlot.shop,
        confirmedShopWallet: false,
        idempotencyKey: 'm23-shop-noconfirm',
      );
      expect(shopNoConfirm.success, isFalse);

      // 9. FormatEscposReceipt (valid receipt -> ESC @ 0x1B 0x40 bytes; PII/ESC injection -> RECEIPT_PII_VIOLATION)
      final FormattedEscposReceiptResult escOk = facade.formatEscposReceipt(
        const ReceiptDocumentModel(
          shopOrWalletLabel: 'Shop · Mama Grace',
          communityName: 'Kilifi Circular',
          receiptRefShort: 'M23-8841',
          settledAtUtcBucket: '2026-06-15 14:00 UTC',
          amountSats: 2100,
          fiatCurrency: 'KES',
          fiatMajorLabel: '210.00 KES',
          paymentMethodLabel: 'Lightning',
          thankYouLine: 'Thank you for supporting local trade.',
        ),
      );
      expect(escOk.success, isTrue);
      expect(escOk.escposBytes, isNotNull);
      expect(escOk.byteLen, greaterThan(16));
      expect(escOk.escposBytes![0], equals(0x1B));
      expect(escOk.escposBytes![1], equals(0x40));

      final FormattedEscposReceiptResult escPii = facade.formatEscposReceipt(
        const ReceiptDocumentModel(
          shopOrWalletLabel: 'Shop · Mama Grace',
          communityName: 'Kilifi Circular',
          receiptRefShort: 'M23-BAD1',
          settledAtUtcBucket: '2026-06-15 14:00 UTC',
          amountSats: 2100,
          paymentMethodLabel: 'Lightning',
          thankYouLine: 'nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq',
        ),
      );
      expect(escPii.success, isFalse);
      expect(escPii.errorCode, equals('RECEIPT_PII_VIOLATION'));

      final FormattedEscposReceiptResult escCtl = facade.formatEscposReceipt(
        const ReceiptDocumentModel(
          shopOrWalletLabel: 'Shop \x1B@ Injection',
          communityName: 'Kilifi Circular',
          receiptRefShort: 'M23-CTL1',
          settledAtUtcBucket: '2026-06-15 14:00 UTC',
          amountSats: 2100,
          paymentMethodLabel: 'Lightning',
          thankYouLine: 'Thanks',
        ),
      );
      expect(escCtl.success, isFalse);
      expect(escCtl.errorCode, equals('RECEIPT_PII_VIOLATION'));

      // 10. DrainReceivedZapReceipts
      final Map<String, dynamic> drained =
          facade.drainReceivedZapReceipts(slot: ProfileSlot.personal);
      expect(drained['relayed_count'], equals(0));
      expect(drained['receipt_ids'], isA<List<dynamic>>());
    } finally {
      facade.dispose();
    }
  });

  test(
      'QA-MKT-02 Market Redesign live Rust FFI parity: extended publish_market_listing (tags/pickup_area/stock/fulfillment/payment/Shop slot/Edit preserving image_refs & status), update_market_listing_status, renew_market_listing & delete_market_listing',
      () {
    final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openVirtualForTest(
      isWebSurface: false,
      initialUnix: 1700500000,
      isMerchantOrStaff: true,
    );
    try {
      expect(facade.provisionNativeAccount('123456')['status'], equals('ok'));
      final Map<String, dynamic> wordsResp = facade.getBackupWords();
      final List<String> words = (wordsResp['words'] as List<dynamic>).cast<String>();
      expect(
        facade.completeBackupQuiz(
          <int>[0, 5, 11],
          <String>[words[0], words[5], words[11]],
        )['status'],
        equals('ok'),
      );
      expect(facade.provisionShopAccount('654321')['status'], equals('ok'));
      final Map<String, dynamic> shopWordsResp = facade.getShopBackupWords();
      final List<String> shopWords =
          (shopWordsResp['words'] as List<dynamic>).cast<String>();
      expect(
        facade.completeShopBackupQuiz(
          <int>[0, 5, 11],
          <String>[shopWords[0], shopWords[5], shopWords[11]],
        )['status'],
        equals('ok'),
      );

      final Uint8List validPng = Uint8List.fromList(<int>[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
        0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89,
        0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54,
        0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01,
        0x0D, 0x0A, 0x2D, 0xB4,
        0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
      ]);

      // 1. Publish P2P listing with tags, pickup_area, stock, fulfillment, payment & photo
      final MarketListingPublishResult p2pPub = facade.publishMarketListing(
        title: 'Solar Lantern',
        description: 'Gently used camping lantern.',
        priceSats: 3500,
        priceAmountStr: '350',
        currency: 'KES',
        category: 'Electronics',
        photoBytesList: <Uint8List>[validPng],
        tags: <String>['#solar', 'camping'],
        stockMode: MarketStockMode.singleItem,
        fulfillmentMode: MarketFulfillmentMode.pickupOrDelivery,
        paymentPreference: MarketPaymentPreference.payAtPickup,
        pickupArea: 'Market Square',
        authorSlot: ProfileSlot.personal,
      );
      expect(p2pPub.success, isTrue);
      expect(p2pPub.listing, isNotNull);
      final MarketProductItem p2pItem = p2pPub.listing!;
      final String p2pId = p2pItem.listingId!;
      expect(p2pItem.tags, equals(<String>['solar', 'camping']));
      expect(p2pItem.pickupArea, equals('Market Square'));
      expect(
        p2pItem.fulfillmentMode,
        equals(MarketFulfillmentMode.pickupOrDelivery),
      );
      expect(
        p2pItem.paymentPreference,
        equals(MarketPaymentPreference.payAtPickup),
      );
      expect(p2pItem.effectiveImageRefs.length, equals(1));
      expect(p2pItem.expiresAtUnix, isNotNull);

      // 2. Update status -> Reserved, then Edit preserving retainedImageRefs & status
      final MarketListingPublishResult statusRes =
          facade.updateMarketListingStatus(p2pId, MarketListingStatus.reserved);
      expect(statusRes.success, isTrue);
      expect(statusRes.listing!.status, equals(MarketListingStatus.reserved));

      final MarketListingPublishResult editRes = facade.publishMarketListing(
        listingId: p2pId,
        title: 'Solar Lantern (Edited)',
        description: 'Updated description.',
        priceSats: 3200,
        priceAmountStr: '320',
        currency: 'KES',
        category: 'Electronics',
        retainedImageRefs: p2pItem.effectiveImageRefs,
        tags: <String>['solar', 'camping'],
        fulfillmentMode: MarketFulfillmentMode.pickupOrDelivery,
        paymentPreference: MarketPaymentPreference.payAtPickup,
        pickupArea: 'Market Square',
        authorSlot: ProfileSlot.personal,
      );
      expect(editRes.success, isTrue);
      expect(
        editRes.listing!.effectiveImageRefs,
        equals(p2pItem.effectiveImageRefs),
      );
      expect(editRes.listing!.status, equals(MarketListingStatus.reserved));

      // 3. Renew P2P listing preserves Reserved status & advances expiry
      final int expBefore = editRes.listing!.expiresAtUnix!;
      facade.advanceVirtualClockForTest(3600);
      final MarketListingPublishResult renewRes =
          facade.renewMarketListing(p2pId);
      expect(renewRes.success, isTrue);
      expect(renewRes.listing!.status, equals(MarketListingStatus.reserved));
      expect(renewRes.listing!.expiresAtUnix, greaterThan(expBefore));

      // 4. Shop-slot listing publish + renew rejection
      final MarketListingPublishResult shopPub = facade.publishMarketListing(
        title: 'Fresh Sukuma Bunch',
        description: 'Daily greenhouse harvest.',
        priceSats: 500,
        priceAmountStr: '50',
        currency: 'KES',
        category: 'Food & Groceries',
        stockMode: MarketStockMode.inStock,
        fulfillmentMode: MarketFulfillmentMode.pickup,
        paymentPreference: MarketPaymentPreference.instantBitcoin,
        authorSlot: ProfileSlot.shop,
      );
      expect(shopPub.success, isTrue);
      expect(shopPub.listing!.authorSlot, equals(ProfileSlot.shop));
      expect(shopPub.listing!.stockMode, equals(MarketStockMode.inStock));
      final MarketListingPublishResult shopRenewFail =
          facade.renewMarketListing(shopPub.listing!.listingId!);
      expect(shopRenewFail.success, isFalse);

      // 5. Delete P2P listing removes it from live query
      final MarketListingPublishResult delRes =
          facade.deleteMarketListing(p2pId);
      expect(delRes.success, isTrue);
      expect(
        facade.loadMarketListings().any((MarketProductItem p) => p.listingId == p2pId),
        isFalse,
      );

      // 6. CommunityStateDto.market_categories hydration & 12-default fallback
      final CommunitySummaryModel customComm = facade.parseCommunityMapForTest(
        <String, dynamic>{
          'community_id': 'solar_hub',
          'name': 'Solar Hub',
          'relay_url': 'wss://relay.solar.example',
          'market_categories': <String>['Solar Kits', 'Farm Fresh', 'Other'],
        },
      );
      expect(
        customComm.marketCategories,
        equals(const <String>['Solar Kits', 'Farm Fresh', 'Other']),
      );
      final CommunitySummaryModel defaultComm = facade.parseCommunityMapForTest(
        <String, dynamic>{
          'community_id': 'default_hub',
          'name': 'Default Hub',
          'relay_url': 'wss://relay.default.example',
          'market_categories': <String>[],
        },
      );
      expect(defaultComm.marketCategories, equals(marketListingCategories));
      expect(defaultComm.marketCategories.length, equals(12));
    } finally {
      facade.dispose();
    }
  });

  test(
      'ADR-0006 §9 Classroom Rust cdylib FFI parity: fail-closed SEC-T3-01/SEC-T3-02/CR-TAB3-03 gates via pca_runtime_dispatch_json',
      () {
    final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700000000,
    );
    try {
      expect(facade.provisionNativeAccount('369258')['status'], equals('ok'));
      final String educatorPk = FakeAppRuntimeFacade.faithPubkey;

      // 1. QueryClassroomOverview in an empty community returns courses: [] even when
      //    caller_roles: ['owner'] is supplied (zero role escalation, zero mockups!).
      final Map<String, dynamic> ownerOverviewResp =
          facade.dispatchRuntimeCommandJson(
        <String, dynamic>{
          'command': 'query_classroom_overview',
          'caller_roles': <String>['owner'],
        },
        traceId: 'ffi-classroom-overview-owner',
      );
      expect(ownerOverviewResp['status'], equals('ok'));
      final Map<String, dynamic> ownerOverviewDto =
          jsonDecode(ownerOverviewResp['message'] as String)
              as Map<String, dynamic>;
      expect(ownerOverviewDto['courses'], isEmpty);
      expect(ownerOverviewDto['certificates'], isEmpty);
      expect(ownerOverviewDto['educator_progress_receipts_queued'], equals(0));

      // Fail-closed empty caller_roles also returns empty courses
      expect(
        facade.loadClassroomCourses(callerRolesOverride: const <String>[]),
        isEmpty,
      );

      // 2. SEC-T3-01 / SEC-T3-02: complete_classroom_lesson, submit_classroom_homework,
      //    and toggle_course_offline_saved on an uncached/unknown course MUST fail closed
      //    (zero self-allowlist bypass even when caller supplies educator_pubkeys!).
      final Matcher uncachedCourseErrCode = anyOf(
        equals('CLASSROOM_CURRICULUM_MISSING_LESSON'),
        equals('CLASSROOM_HOMEWORK_RECIPIENT_INVALID'),
      );

      final Map<String, dynamic> uncachedComplete =
          facade.dispatchRuntimeCommandJson(
        <String, dynamic>{
          'command': 'complete_classroom_lesson',
          'course_id': 'uncached_course_999',
          'lesson_id': 'uncached_lesson_1',
          'quiz_answers': <String, String>{'q1': 'a'},
          'educator_pubkeys': <String>[educatorPk],
        },
        traceId: 'ffi-classroom-complete-uncached',
      );
      expect(uncachedComplete['status'], equals('err'));
      expect(
        (uncachedComplete['error'] as Map<String, dynamic>)['code'],
        uncachedCourseErrCode,
      );

      final Map<String, dynamic> uncachedHomework =
          facade.dispatchRuntimeCommandJson(
        <String, dynamic>{
          'command': 'submit_classroom_homework',
          'course_id': 'uncached_course_999',
          'lesson_id': 'uncached_lesson_1',
          'message_plain_text': 'Clean note targeting uncached course',
          'educator_pubkeys': <String>[educatorPk],
        },
        traceId: 'ffi-classroom-hw-uncached',
      );
      expect(uncachedHomework['status'], equals('err'));
      expect(
        (uncachedHomework['error'] as Map<String, dynamic>)['code'],
        uncachedCourseErrCode,
      );

      final Map<String, dynamic> uncachedOfflineToggle =
          facade.dispatchRuntimeCommandJson(
        <String, dynamic>{
          'command': 'toggle_course_offline_saved',
          'course_id': 'uncached_course_999',
          'saved_offline': true,
        },
        traceId: 'ffi-classroom-offline-uncached',
      );
      expect(uncachedOfflineToggle['status'], equals('err'));
      expect(
        (uncachedOfflineToggle['error'] as Map<String, dynamic>)['code'],
        uncachedCourseErrCode,
      );

      // 3. SubmitClassroomHomework input validation: raw HTML & uppercase Zero-GPS blocked fail-closed!
      final Map<String, dynamic> hwHtml = facade.dispatchRuntimeCommandJson(
        <String, dynamic>{
          'command': 'submit_classroom_homework',
          'course_id': 'course_community_tour',
          'lesson_id': 'tour_lesson_1',
          'message_plain_text': '<script>alert(1)</script>',
          'educator_pubkeys': <String>[educatorPk],
        },
        traceId: 'ffi-classroom-hw-html',
      );
      expect(hwHtml['status'], equals('err'));
      expect(
        (hwHtml['error'] as Map<String, dynamic>)['code'],
        equals('CLASSROOM_RAW_HTML_REJECTED'),
      );

      final Map<String, dynamic> hwUpperGeo = facade.dispatchRuntimeCommandJson(
        <String, dynamic>{
          'command': 'submit_classroom_homework',
          'course_id': 'course_community_tour',
          'lesson_id': 'tour_lesson_1',
          'message_plain_text': 'Meet at GEO:1.23,36.8 tomorrow',
          'educator_pubkeys': <String>[educatorPk],
        },
        traceId: 'ffi-classroom-hw-upper-geo',
      );
      expect(hwUpperGeo['status'], equals('err'));
      expect(
        (hwUpperGeo['error'] as Map<String, dynamic>)['code'],
        equals('ZERO_GPS_VIOLATION'),
      );

      final Map<String, dynamic> hwUpperMaps =
          facade.dispatchRuntimeCommandJson(
        <String, dynamic>{
          'command': 'submit_classroom_homework',
          'course_id': 'course_community_tour',
          'lesson_id': 'tour_lesson_1',
          'message_plain_text': 'See https://MAPS.GOOGLE.COM/?q=Home for spot',
          'educator_pubkeys': <String>[educatorPk],
        },
        traceId: 'ffi-classroom-hw-upper-maps',
      );
      expect(hwUpperMaps['status'], equals('err'));
      expect(
        (hwUpperMaps['error'] as Map<String, dynamic>)['code'],
        equals('ZERO_GPS_VIOLATION'),
      );

      // 4. CR-SC-NB-04 / QA-SC-01: ToggleCertificateOnProfile fails closed over
      //    pca_runtime_dispatch_json when certificate_id is absent from the active
      //    community's classroom.certificates cache.
      final Map<String, dynamic> certToggleOn =
          facade.dispatchRuntimeCommandJson(
        <String, dynamic>{
          'command': 'toggle_certificate_on_profile',
          'certificate_id': 'cert-tour-001',
          'show_on_profile': true,
        },
        traceId: 'ffi-classroom-cert-toggle-on',
      );
      expect(certToggleOn['status'], equals('err'));
      expect(
        (certToggleOn['error'] as Map<String, dynamic>)['code'],
        equals('CLASSROOM_CURRICULUM_MISSING_LESSON'),
      );
      final Map<String, dynamic> certToggleOff =
          facade.dispatchRuntimeCommandJson(
        <String, dynamic>{
          'command': 'toggle_certificate_on_profile',
          'certificate_id': 'cert-tour-001',
          'show_on_profile': false,
        },
        traceId: 'ffi-classroom-cert-toggle-off',
      );
      expect(certToggleOff['status'], equals('err'));
      expect(
        (certToggleOff['error'] as Map<String, dynamic>)['code'],
        equals('CLASSROOM_CURRICULUM_MISSING_LESSON'),
      );

      // 5. CR-TAB3-NB-03 & QA-SC-02: Demo fallback symmetry when !isLiveCommunityMode
      //    vs strict fail-closed in Live Mode (for both lesson completion & certificate toggle).
      expect(
        facade
            .completeClassroomLesson(
              courseId: 'course_community_tour',
              lessonId: 'tour_lesson_1',
              quizAnswers: const <String, String>{'q1': 'a', 'q2': 'a'},
            )
            .completed,
        isTrue,
      );
      expect(
        facade
            .completeClassroomLesson(
              courseId: 'course_community_tour',
              lessonId: 'tour_lesson_2',
              quizAnswers: const <String, String>{'q1': 'a'},
            )
            .completed,
        isTrue,
      );
      final ClassroomLessonCompletionResult demoComplete =
          facade.completeClassroomLesson(
        courseId: 'course_community_tour',
        lessonId: 'tour_lesson_3',
      );
      expect(demoComplete.completed, isTrue);
      expect(demoComplete.certificate, isNotNull);
      final String demoCertId = demoComplete.certificate!.certificateId;
      expect(
        facade.toggleCertificateOnProfile(
          certificateId: demoCertId,
          showOnProfile: true,
        ),
        isTrue,
      );
      expect(
        facade.loadClassroomCertificates().first.showOnProfile,
        isTrue,
      );
      expect(
        facade.toggleCertificateOnProfile(
          certificateId: 'cert-tour-001',
          showOnProfile: true,
        ),
        isFalse,
      );

      facade.setLiveNetworkEnabledForTest(true);
      final ClassroomLessonCompletionResult liveFailClosed =
          facade.completeClassroomLesson(
        courseId: 'course_community_tour',
        lessonId: 'tour_lesson_3',
      );
      expect(liveFailClosed.completed, isFalse);
      expect(liveFailClosed.errorCode, uncachedCourseErrCode);
      expect(
        facade.toggleCertificateOnProfile(
          certificateId: demoCertId,
          showOnProfile: false,
        ),
        isFalse,
      );
    } finally {
      facade.dispose();
    }
  });

  test(
      'ADR-0006 §10 live Rust cdylib FFI parity: Townsquare notes/events/replies/reposts/RSVP/saves/deletes/mutes, Hybrid Group Chats, DM direction & community switch wipe',
      () {
    final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700000000,
    );
    try {
      final Map<String, dynamic> prov = facade.provisionNativeAccount('246810');
      expect(prov['status'], equals('ok'));
      final String ownPk = (prov['message'] as String).trim();
      expect(ownPk.length, equals(64));

      // SEC-T4-06: loadActiveMemberRoles() lazily hydrates authoritative role from Rust (`neighbor`)
      expect(facade.loadActiveMemberRoles(), equals(<String>['neighbor']));
      expect(facade.isActiveMemberTourist, isFalse);
      expect(facade.isActiveMemberSteward, isFalse);

      // 1. Publish Community Note, Event (Zero-GPS enforced), Reply & International Note
      final TownsquarePublishResult commNote = facade.publishTownsquarePost(
        scope: TownsquareScope.community,
        content: 'Community tree planting meets at Market Square at 09:00!',
      );
      expect(commNote.success, isTrue, reason: commNote.message);
      final String noteId = commNote.post!.id;

      final TownsquarePublishResult zeroGpsBlocked =
          facade.publishTownsquarePost(
        scope: TownsquareScope.community,
        content: 'Meet at -1.148912, 36.960123 behind the stall',
      );
      expect(zeroGpsBlocked.success, isFalse);
      expect(zeroGpsBlocked.errorCode, equals('ZERO_GPS_VIOLATION'));

      final TownsquarePublishResult eventPost = facade.publishTownsquarePost(
        scope: TownsquareScope.community,
        postKind: TownsquarePostKind.event,
        eventTitle: 'Solar Repair Clinic',
        eventStartUnix: 1700100000,
        eventLocationLabel: 'Community Hall',
        content: 'Bring faulty panels and controllers for free neighborhood help.',
      );
      expect(eventPost.success, isTrue, reason: eventPost.message);
      expect(eventPost.post!.kind, equals(TownsquarePostKind.event));
      final String eventId = eventPost.post!.id;

      // Neighbor denied Announcement & Steward moderation (`RELAY_CHANNEL_ACL_DENIED`)
      expect(
        facade
            .publishTownsquarePost(
              scope: TownsquareScope.community,
              postKind: TownsquarePostKind.announcement,
              content: 'Unauthorized announcement',
            )
            .errorCode,
        equals('RELAY_CHANNEL_ACL_DENIED'),
      );
      expect(
        facade
            .moderateTownsquarePost(postId: noteId, action: 'pin')
            .errorCode,
        equals('RELAY_CHANNEL_ACL_DENIED'),
      );

      // Reply to Community note + cross-scope reply blocked fail-closed!
      final TownsquarePublishResult okReply = facade.replyToTownsquarePost(
        rootPostId: noteId,
        scope: TownsquareScope.community,
        content: 'Count me in with two spades!',
        rootAuthorPubkey: ownPk,
      );
      expect(okReply.success, isTrue, reason: okReply.message);
      final List<TownsquareReplyItem> loadedReplies =
          facade.loadTownsquareReplies(noteId);
      expect(loadedReplies.length, equals(1));
      expect(loadedReplies.first.isOwnReply, isTrue);

      final TownsquarePublishResult crossReply = facade.replyToTownsquarePost(
        rootPostId: noteId,
        scope: TownsquareScope.international,
        content: 'Attempt cross-scope leak',
      );
      expect(crossReply.success, isFalse);
      expect(crossReply.errorCode, equals('RELAY_SCOPE_LEAK_BLOCKED'));

      // 2. Repost (same-scope OK; cross-scope RELAY_SCOPE_LEAK_BLOCKED)
      final TownsquareActionResult okRepost = facade.repostTownsquarePost(
        postId: noteId,
        scope: TownsquareScope.community,
      );
      expect(okRepost.success, isTrue, reason: okRepost.message);
      expect(okRepost.count, equals(1));
      final TownsquareActionResult crossRepost = facade.repostTownsquarePost(
        postId: noteId,
        scope: TownsquareScope.international,
      );
      expect(crossRepost.success, isFalse);
      expect(crossRepost.errorCode, equals('RELAY_SCOPE_LEAK_BLOCKED'));

      // 3. Event RSVP Going / Cancel + Save / Unsave + Mute
      final TownsquareActionResult rsvpOn = facade.toggleEventRsvp(
        eventPostId: eventId,
        going: true,
      );
      expect(rsvpOn.success, isTrue, reason: rsvpOn.message);
      expect(rsvpOn.count, equals(1));
      final TownsquareActionResult rsvpOff = facade.toggleEventRsvp(
        eventPostId: eventId,
        going: false,
      );
      expect(rsvpOff.success, isTrue);
      expect(rsvpOff.count, equals(0));

      expect(
        facade.toggleSaveTownsquarePost(postId: noteId, saved: true),
        isTrue,
      );
      expect(facade.loadSavedTownsquarePostIds(), contains(noteId));
      expect(
        facade.toggleSaveTownsquarePost(postId: noteId, saved: false),
        isFalse,
      );

      final String peerA = '1'.padLeft(64, 'a');
      final String peerB = '2'.padLeft(64, 'b');
      expect(facade.toggleMutePubkey(pubkey: peerA, muted: true), isTrue);
      expect(facade.loadMutedPubkeys(), contains(peerA));
      // Cannot mute own pubkey (Rust fails closed!)
      expect(facade.toggleMutePubkey(pubkey: ownPk, muted: true), isFalse);
      expect(facade.loadMutedPubkeys(), isNot(contains(ownPk)));
      expect(facade.toggleMutePubkey(pubkey: peerA, muted: false), isFalse);

      // 4. Own-post Delete (`NIP-09 kind:5`) removes post from live feed
      final TownsquareActionResult delRes = facade.deleteTownsquarePost(
        postId: noteId,
        scope: TownsquareScope.community,
      );
      expect(delRes.success, isTrue, reason: delRes.message);
      expect(
        facade
            .loadLiveTownsquareEvents(TownsquareScope.community)
            .any((Map<String, dynamic> e) => e['id'] == noteId),
        isFalse,
      );

      // 5. CR Blocking #2 & CR Important #7: Discount without `%` renders `SHOP DEAL` + `blossom://<64hex>` resolves to pinned HTTPS origin
      final String digest64 = 'f' * 64;
      final TownsquarePostItem parsedDiscount = facade.envelopeToPostForTest(
        <String, dynamic>{
          'id': 'evt_discount_no_pct',
          'pubkey': peerA,
          'created_at': 1700000100,
          'kind': 1,
          'content': 'Fresh baked bread at sunset!',
          'tags': <List<String>>[
            <String>['-'],
            <String>['h', 'discounts'],
            <String>['t', 'discount'],
            <String>['image', 'blossom://$digest64'],
          ],
        },
      );
      expect(parsedDiscount.kind, equals(TownsquarePostKind.discount));
      expect(parsedDiscount.discountBadge, equals('SHOP DEAL'));
      expect(parsedDiscount.discountCtaLabel, equals('View Shop'));
      expect(
        parsedDiscount.imageRefs.first,
        startsWith('https://'),
      );
      expect(
        parsedDiscount.imageRefs.first,
        endsWith('/blossom/$digest64'),
      );

      // 6. CR Blocking #1: Incoming vs Outgoing DM direction & peer derivation
      final PrivateDmMessage incomingDm = facade.parseDmMapForTest(
        <String, dynamic>{
          'id': 'dm_in_1',
          'sender_pubkey': peerA,
          'recipient_pubkey': ownPk,
          'content': 'Hello neighbor!',
          'timestamp_unix': 1700000200,
          'protocol': 'nip17',
        },
      );
      expect(incomingDm.isOutgoing, isFalse);
      expect(incomingDm.peerPubkey, equals(peerA));

      final PrivateDmMessage outgoingDm = facade.parseDmMapForTest(
        <String, dynamic>{
          'id': 'dm_out_1',
          'sender_pubkey': ownPk,
          'recipient_pubkey': peerB,
          'content': 'Hi right back!',
          'timestamp_unix': 1700000210,
          'protocol': 'nip17',
        },
      );
      expect(outgoingDm.isOutgoing, isTrue);
      expect(outgoingDm.peerPubkey, equals(peerB));

      // 7. Hybrid Group Chats: Private E2EE (3..=25) & Community NIP-29 (slug + 3/24h rate limit + messages + archive)
      expect(
        facade
            .createChatGroup(
              name: 'Too Small E2EE',
              kind: ChatGroupKind.privateE2ee,
              memberPubkeys: <String>[peerA],
            )
            .errorCode,
        equals('RELAY_CHANNEL_ACL_DENIED'),
      );
      String hex64Peer(int i) => i.toRadixString(16).padLeft(64, 'c');
      expect(
        facade
            .createChatGroup(
              name: 'Too Big E2EE',
              kind: ChatGroupKind.privateE2ee,
              memberPubkeys: List<String>.generate(25, (int i) => hex64Peer(i + 1)),
            )
            .errorCode,
        equals('RELAY_CHANNEL_ACL_DENIED'),
      );
      final ChatGroupOperationResult okE2ee = facade.createChatGroup(
        name: 'Carpool Circle',
        kind: ChatGroupKind.privateE2ee,
        memberPubkeys: <String>[peerA, peerB],
      );
      expect(okE2ee.success, isTrue, reason: okE2ee.message);
      expect(okE2ee.group!.memberCount, equals(3));

      final GroupMessageOperationResult e2eeMsg = facade.sendGroupChatMessage(
        groupId: okE2ee.group!.id,
        content: 'Leaving Market Square at 07:30.',
      );
      expect(e2eeMsg.success, isTrue, reason: e2eeMsg.message);
      expect(
        facade.loadGroupChatMessages(okE2ee.group!.id).length,
        equals(1),
      );

      // Reserved & double-dash community group slugs blocked; 3/24h rate limit enforced!
      expect(
        facade
            .createChatGroup(
              name: 'Reserved Merchants',
              kind: ChatGroupKind.communityNip29,
              slug: 'merchants',
            )
            .errorCode,
        equals('RELAY_CHANNEL_ACL_DENIED'),
      );
      expect(
        facade
            .createChatGroup(
              name: 'Double Dash',
              kind: ChatGroupKind.communityNip29,
              slug: 'group-bad--slug',
            )
            .errorCode,
        equals('RELAY_CHANNEL_ACL_DENIED'),
      );
      final ChatGroupOperationResult c1 = facade.createChatGroup(
        name: 'Garden Club',
        kind: ChatGroupKind.communityNip29,
        slug: 'group-garden',
      );
      final ChatGroupOperationResult c2 = facade.createChatGroup(
        name: 'Solar Team',
        kind: ChatGroupKind.communityNip29,
        slug: 'group-solar',
      );
      final ChatGroupOperationResult c3 = facade.createChatGroup(
        name: 'Choir Circle',
        kind: ChatGroupKind.communityNip29,
        slug: 'group-choir',
      );
      final ChatGroupOperationResult c4 = facade.createChatGroup(
        name: 'Fourth Blocked',
        kind: ChatGroupKind.communityNip29,
        slug: 'group-fourth',
      );
      expect(c1.success, isTrue);
      expect(c2.success, isTrue);
      expect(c3.success, isTrue);
      expect(c4.success, isFalse);
      expect(c4.errorCode, equals('RELAY_RATE_LIMITED'));

      // Leave & rejoin open community group, then archive & verify sends blocked!
      expect(
        facade.joinOrLeaveChatGroup(groupId: c1.group!.id, join: false).success,
        isTrue,
      );
      expect(
        facade.joinOrLeaveChatGroup(groupId: c1.group!.id, join: true).success,
        isTrue,
      );
      final ChatGroupOperationResult archived = facade.archiveChatGroup(
        groupId: c1.group!.id,
        reason: 'Merged into another club',
      );
      expect(archived.success, isTrue, reason: archived.message);
      expect(
        facade
            .sendGroupChatMessage(
              groupId: c1.group!.id,
              content: 'Blocked after archive',
            )
            .errorCode,
        equals('RELAY_CHANNEL_ACL_DENIED'),
      );

      // Mark read + unread count check
      facade.markChatThreadRead(okE2ee.group!.id);
      expect(facade.getUnreadCountForThread(okE2ee.group!.id), equals(0));

      // 8. SEC-T4-01: Community switch wipes previous community's groups, saved posts & cached DMs
      final CommunityOperationResult joinKilifi =
          facade.joinCommunityWithInvite(
        relayUrl: 'wss://kilifi.circular.example',
        inviteCode: 'inv_20260000000000000000000000000002',
      );
      expect(joinKilifi.success, isTrue, reason: joinKilifi.message);
      expect(
        facade
            .loadChatGroups()
            .any((ChatGroupModel g) => g.id == 'group-solar'),
        isFalse,
      );
    } finally {
      facade.dispose();
    }
  });

  test(
      'ADR-0006 §10.6 live Rust cdylib FFI parity: NIP-25 Likes (kind:7), BUD-03 International Media config & image_refs/imeta hydration, and Home Agenda is_going RSVP surfacing',
      () {
    final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700000000,
    );
    try {
      expect(facade.provisionNativeAccount('246810')['status'], equals('ok'));

      // 1. Default International Media settings hydrated cleanly
      expect(
        facade.publicBlossomServerUrl,
        equals(AppRuntimeFacade.defaultPublicBlossomServerUrl),
      );
      expect(facade.showInternationalImages, isTrue);

      // Invalid URL -> WALLET_LNURL_SSRF_BLOCKED; private community relay -> RELAY_SCOPE_LEAK_BLOCKED
      expect(
        facade
            .configureInternationalMedia(
              publicBlossomServerUrl: 'http://blossom.primal.net',
            )
            .errorCode,
        equals('WALLET_LNURL_SSRF_BLOCKED'),
      );
      expect(
        facade
            .configureInternationalMedia(
              publicBlossomServerUrl: 'https://127.0.0.1',
            )
            .errorCode,
        equals('WALLET_LNURL_SSRF_BLOCKED'),
      );
      expect(
        facade
            .configureInternationalMedia(
              publicBlossomServerUrl: 'https://relay.kijiji.example',
            )
            .errorCode,
        equals('RELAY_SCOPE_LEAK_BLOCKED'),
      );
      final TownsquareActionResult cfgOk = facade.configureInternationalMedia(
        publicBlossomServerUrl: 'https://blossom.nostr.build/',
        showInternationalImages: false,
      );
      expect(cfgOk.success, isTrue, reason: cfgOk.message);
      expect(
        facade.publicBlossomServerUrl,
        equals('https://blossom.nostr.build'),
      );
      expect(facade.showInternationalImages, isFalse);

      // 2. Publish LocalCommunity note + Event + PublicInternational note with BUD-03 photo
      final TownsquarePublishResult localNote = facade.publishTownsquarePost(
        scope: TownsquareScope.community,
        content: 'Fresh avocados at Market Square!',
      );
      expect(localNote.success, isTrue, reason: localNote.message);
      final String localId = localNote.post!.id;

      final Uint8List validPng = Uint8List.fromList(<int>[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
        0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89,
        0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54,
        0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01,
        0x0D, 0x0A, 0x2D, 0xB4,
        0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
      ]);
      final TownsquarePublishResult intlPhoto = facade.publishTownsquarePost(
        scope: TownsquareScope.international,
        content: 'Worldwide photo via BUD-03!',
        photoBytesList: <Uint8List>[validPng],
      );
      expect(intlPhoto.success, isTrue, reason: intlPhoto.message);
      final String intlId = intlPhoto.post!.id;
      expect(
        intlPhoto.post!.externalMediaUrls.first,
        startsWith('https://blossom.nostr.build/'),
      );
      expect(intlPhoto.post!.photoBytesList.length, equals(1));

      // 3. NIP-25 Likes (kind:7): Local toggle ON/OFF, Public toggle ON, Cross-scope RELAY_SCOPE_LEAK_BLOCKED
      final TownsquareActionResult likeLocalOn =
          facade.toggleLikeTownsquarePost(
        postId: localId,
        scope: TownsquareScope.community,
      );
      expect(likeLocalOn.success, isTrue, reason: likeLocalOn.message);
      expect(likeLocalOn.active, isTrue);
      expect(likeLocalOn.count, equals(1));

      final TownsquareActionResult likeLocalOff =
          facade.toggleLikeTownsquarePost(
        postId: localId,
        scope: TownsquareScope.community,
      );
      expect(likeLocalOff.success, isTrue);
      expect(likeLocalOff.active, isFalse);
      expect(likeLocalOff.count, equals(0));

      final TownsquareActionResult likeIntlOn = facade.toggleLikeTownsquarePost(
        postId: intlId,
        scope: TownsquareScope.international,
      );
      expect(likeIntlOn.success, isTrue, reason: likeIntlOn.message);
      expect(likeIntlOn.active, isTrue);
      expect(likeIntlOn.count, equals(1));

      expect(
        facade
            .toggleLikeTownsquarePost(
              postId: localId,
              scope: TownsquareScope.international,
            )
            .errorCode,
        equals('RELAY_SCOPE_LEAK_BLOCKED'),
      );

      // 4. Home Agenda 7-day strip flips is_going: false -> true when event is RSVP'd!
      final TownsquarePublishResult evPost = facade.publishTownsquarePost(
        scope: TownsquareScope.community,
        postKind: TownsquarePostKind.event,
        eventTitle: 'Community Harvest Fair',
        eventStartUnix: 1700000000 + 86400, // tomorrow
        eventLocationLabel: 'Town Square',
        content: 'Bring baskets and fresh produce!',
      );
      expect(evPost.success, isTrue, reason: evPost.message);
      final String evId = evPost.post!.id;

      AgendaEventSummary? findAgendaEvent(HomeTilesSnapshot snap, String id) {
        for (final HomeTileModel tile in snap.tiles) {
          if (tile is AgendaSevenDayHomeTile) {
            for (final AgendaDayItem day in tile.days) {
              for (final AgendaEventSummary ev in day.events) {
                if (ev.id == id) return ev;
              }
            }
          }
        }
        return null;
      }

      final AgendaEventSummary? beforeEv =
          findAgendaEvent(facade.loadHomeTiles(), evId);
      expect(beforeEv, isNotNull);
      expect(beforeEv!.isGoing, isFalse);

      expect(
        facade.toggleEventRsvp(eventPostId: evId, going: true).success,
        isTrue,
      );
      final AgendaEventSummary? afterEv =
          findAgendaEvent(facade.loadHomeTiles(), evId);
      expect(afterEv, isNotNull);
      expect(afterEv!.isGoing, isTrue);
      expect(afterEv.eventPostId, equals(evId));

      // 5. SEC-S106-01 & CR Minor #5/#6: Extensionless imeta `m image/jpeg` hydrates into
      //    externalImageUrls + hasPhoto == true while private community Blossom host is blocked!
      final String pubHash = 'e' * 64;
      final TownsquarePostItem parsedImeta = facade.envelopeToPostForTest(
        <String, dynamic>{
          'id': 'evt_intl_imeta_1',
          'pubkey': '1'.padLeft(64, 'a'),
          'created_at': 1700000120,
          'kind': 1,
          'content':
              'Public post with link https://bitcoin.org and leaked https://relay.kijiji.example/hidden.jpg',
          'tags': <List<String>>[
            <String>[
              'imeta',
              'url https://blossom.primal.net/$pubHash',
              'm image/jpeg',
            ],
          ],
        },
        isInternational: true,
      );
      expect(parsedImeta.hasPhoto, isTrue);
      expect(
        parsedImeta.externalImageUrls,
        contains('https://blossom.primal.net/$pubHash'),
      );
      expect(
        parsedImeta.externalMediaUrls,
        contains('https://bitcoin.org'),
      );
      expect(
        parsedImeta.externalMediaUrls,
        isNot(contains('https://relay.kijiji.example/hidden.jpg')),
      );

      // 6. CR Blocking #2: In live network mode, unuploaded International photoBytesList fails closed (0 dead 404 URL fabrication!)
      facade.setLiveNetworkEnabledForTest(true);
      final TownsquarePublishResult liveBlocked = facade.publishTownsquarePost(
        scope: TownsquareScope.international,
        content: 'Must not fabricate unuploaded 404 URL',
        photoBytesList: <Uint8List>[validPng],
      );
      expect(liveBlocked.success, isFalse);
      expect(liveBlocked.errorCode, equals('MEDIA_UPLOAD_FAILED'));
    } finally {
      facade.dispose();
    }
  });

  test(
      'ADR-0006 §11 live Rust cdylib FFI parity: load_workshop_tools, issue_physical_qr_invite (90s + role ACL), ask_local_ai_helper (hidden by default), load/update_settings_preferences, change_spend_pin, build_safe_diagnostics (0 PII), leave_active_community (wallet preserved) & double-confirmed reset_device_to_onboarding',
      () {
    final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700010000,
    );
    try {
      final Map<String, dynamic> prov = facade.provisionNativeAccount('246810');
      expect(prov['status'], equals('ok'));
      final String ownerPubkey = prov['message'] as String;

      // Complete backup quiz so wallet is Active & balance/LN preservation can be verified across leaveActiveCommunity!
      final List<String> rustWords = facade.fetchBackupWords().words;
      final List<int> indices = facade.generateBackupQuizIndices();
      expect(
        facade.submitBackupQuiz(
          indices,
          <String>[
            rustWords[indices[0]],
            rustWords[indices[1]],
            rustWords[indices[2]],
          ],
        ).success,
        isTrue,
      );
      expect(
        facade.reserveLightningHandle(isShop: false, handle: 'grace11').success,
        isTrue,
      );
      final String lnBeforeLeave = facade.loadOwnProfile(isShop: false).lud16!;
      expect(lnBeforeLeave, contains('grace11@'));

      // 1. Default Live Workshop: AI hidden by default, Neighbor+ sees Invite a Neighbor & Community Info!
      final WorkshopSnapshot wsSnap = facade.loadWorkshopTools();
      expect(wsSnap.aiEnabled, isFalse);
      expect(wsSnap.canIssuePhysicalQr, isTrue);
      expect(
        wsSnap.tools.any((WorkshopToolItem t) => t.id == 'builtin_invite_neighbor'),
        isTrue,
      );
      expect(
        wsSnap.tools.any((WorkshopToolItem t) => t.id == 'builtin_community_info'),
        isTrue,
      );
      expect(
        wsSnap.tools.any((WorkshopToolItem t) => t.id == 'builtin_local_ai'),
        isFalse,
      );

      // 2. AskLocalAiHelper fails closed when AI is disabled by default in live Rust!
      final LocalAiHelperResult aiDenied =
          facade.askLocalAiHelper('What are the market hours?');
      expect(aiDenied.success, isFalse);
      expect(aiDenied.errorCode, equals('RELAY_CHANNEL_ACL_DENIED'));

      // 3. IssuePhysicalQrInvite: 90s TTL, pqr_ nonce, virtual-clock rotation!
      final PhysicalQrInviteResult qr1 = facade.issuePhysicalQrInvite();
      expect(qr1.success, isTrue, reason: qr1.message);
      expect(qr1.ttlSeconds, equals(90));
      expect(qr1.qrPayload, contains('token=pqr_'));
      expect(qr1.expiresAtUnix - qr1.issuedAtUnix, equals(90));

      facade.advanceVirtualClockForTest(15);
      final PhysicalQrInviteResult qr2 = facade.issuePhysicalQrInvite();
      expect(qr2.success, isTrue, reason: qr2.message);
      expect(qr2.qrPayload, isNot(equals(qr1.qrPayload)));
      expect(qr2.issuedAtUnix, equals(qr1.issuedAtUnix + 15));

      // 4. Settings Preferences: load defaults -> update categories + Quiet Hours + Auto-Lock -> reload parity!
      final SettingsPreferencesModel defaults = facade.loadSettingsPreferences();
      expect(defaults.notificationsEnabled, isTrue);
      expect(defaults.hideLockscreenPreview, isTrue);
      expect(defaults.quietHoursEnabled, isFalse);
      expect(defaults.autoLockSeconds, equals(300));

      final SettingsPreferencesModel updated = facade.updateSettingsPreferences(
        notifyMarket: false,
        quietHoursEnabled: true,
        quietStartHour: 21,
        quietEndHour: 6,
        autoLockSeconds: 900,
      );
      expect(updated.notifyMarket, isFalse);
      expect(updated.quietHoursEnabled, isTrue);
      expect(updated.quietStartHour, equals(21));
      expect(updated.quietEndHour, equals(6));
      expect(updated.autoLockSeconds, equals(900));
      expect(facade.loadSettingsPreferences().autoLockSeconds, equals(900));

      // 5. ChangeSpendPin: wrong current PIN rejected, valid PIN rotates cleanly (including 4-digit & 12-digit!) & old PIN no longer unlocks!
      final SimpleActionResult badPin = facade.changeSpendPin(
        currentPin: '000000',
        newPin: '135790',
      );
      expect(badPin.success, isFalse);
      // Advance virtual clock past 1st-failure Spend PIN backoff before valid rotation!
      facade.advanceVirtualClockForTest(31);
      final SimpleActionResult goodPin4 = facade.changeSpendPin(
        currentPin: '246810',
        newPin: '4321',
      );
      expect(goodPin4.success, isTrue, reason: goodPin4.message);
      expect(facade.unlockSpendPin('4321').success, isTrue);
      expect(facade.unlockSpendPin('246810').success, isFalse);

      facade.advanceVirtualClockForTest(31);
      final SimpleActionResult goodPin12 = facade.changeSpendPin(
        currentPin: '4321',
        newPin: '123456789012',
      );
      expect(goodPin12.success, isTrue, reason: goodPin12.message);
      expect(facade.unlockSpendPin('123456789012').success, isTrue);

      // 6. BuildSafeDiagnostics: redaction verified + ZERO pubkey/npub/nsec/pqr_/pop_/adm_/pos_/64-hex/LN address!
      final SafeDiagnosticsResult diag = facade.buildSafeDiagnostics(
        appVersion: '0.5.0-beta',
        platform: 'android',
        lastTraceId: 'trace-s11-check',
      );
      expect(diag.success, isTrue);
      expect(diag.redactionVerified, isTrue);
      expect(diag.diagnosticsText, contains('app_version=0.5.0-beta'));
      expect(diag.diagnosticsText, contains('platform=android'));
      expect(diag.diagnosticsText, isNot(contains(ownerPubkey)));
      expect(diag.diagnosticsText, isNot(contains('nsec1')));
      expect(diag.diagnosticsText, isNot(contains('npub1')));
      expect(diag.diagnosticsText, isNot(contains('grace11@')));
      expect(
        RegExp(r'[0-9a-fA-F]{64}').hasMatch(diag.diagnosticsText),
        isFalse,
      );

      final List<String> diagCanaries = <String>[
        'pqr_0123456789abcdef0123456789abcdef',
        'pop_0123456789abcdef0123456789abcdef',
        'adm_0123456789abcdef0123456789abcdef',
        'pos_0123456789abcdef0123456789abcdef',
        'npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqs',
        'nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqs',
        ownerPubkey,
      ];
      for (final String canary in diagCanaries) {
        final SafeDiagnosticsResult scrubbed = facade.buildSafeDiagnostics(
          appVersion: '0.5.0-beta',
          platform: 'android',
          lastTraceId: canary,
        );
        expect(scrubbed.success, isTrue);
        expect(
          scrubbed.diagnosticsText,
          isNot(contains(canary)),
          reason: 'Live Rust build_safe_diagnostics leaked canary "$canary"!',
        );
      }

      // 7. Multi-community LeaveActiveCommunity: promotes remaining community cleanly & 0-community clears active community while preserving wallet!
      final String firstCommunityId = facade.loadActiveCommunity().id;
      expect(firstCommunityId, isNotEmpty);
      final CommunityOperationResult joined2 = facade.joinCommunityWithInvite(
        relayUrl: 'wss://kilifi.circular.example',
        inviteCode: 'KIJIJI-KILIFI-2026',
      );
      expect(joined2.success, isTrue, reason: joined2.message);
      expect(facade.loadJoinedCommunities().length, greaterThanOrEqualTo(2));
      final String secondCommunityId = facade.loadActiveCommunity().id;
      expect(secondCommunityId, isNot(equals(firstCommunityId)));

      // Leave 2nd community -> 1st community is promoted active automatically & cache stays synced!
      final SimpleActionResult leaveFirst = facade.leaveActiveCommunity();
      expect(leaveFirst.success, isTrue, reason: leaveFirst.message);
      expect(facade.loadActiveCommunity().id, equals(firstCommunityId));
      expect(
        facade.loadHomeSnapshot().walletBackupState,
        equals(WalletBackupState.active),
      );

      // Leave remaining community -> 0 communities remain, active id empty, physical QR fails closed, wallet still Active!
      final SimpleActionResult leaveLast = facade.leaveActiveCommunity();
      expect(leaveLast.success, isTrue, reason: leaveLast.message);
      expect(facade.loadJoinedCommunities(), isEmpty);
      expect(facade.loadActiveCommunity().id, isEmpty);
      expect(
        facade.loadHomeSnapshot().walletBackupState,
        equals(WalletBackupState.active),
      );
      expect(facade.issuePhysicalQrInvite().success, isFalse);

      // 8. ResetDeviceToOnboarding (`HIGH-04`, `QA-SPRINTA-01`): fails closed without backup ack,
      //    'RESET' phrase, OR valid Spend PIN while Personal vault is loaded; succeeds with all 3 & wipes vault!
      final SimpleActionResult resetNoAck = facade.resetDeviceToOnboarding(
        confirmBackupAcknowledged: false,
        confirmWipePhrase: 'RESET',
        spendPin: '123456789012',
      );
      expect(resetNoAck.success, isFalse);
      expect(resetNoAck.errorCode, equals('WALLET_BACKUP_REQUIRED'));

      final SimpleActionResult resetBadPhrase = facade.resetDeviceToOnboarding(
        confirmBackupAcknowledged: true,
        confirmWipePhrase: 'NOPE',
        spendPin: '123456789012',
      );
      expect(resetBadPhrase.success, isFalse);
      expect(resetBadPhrase.errorCode, equals('WALLET_BACKUP_REQUIRED'));

      final SimpleActionResult resetMissingPin = facade.resetDeviceToOnboarding(
        confirmBackupAcknowledged: true,
        confirmWipePhrase: 'RESET',
      );
      expect(resetMissingPin.success, isFalse);

      final SimpleActionResult resetWrongPin = facade.resetDeviceToOnboarding(
        confirmBackupAcknowledged: true,
        confirmWipePhrase: 'RESET',
        spendPin: '000000',
      );
      expect(resetWrongPin.success, isFalse);
      expect(resetWrongPin.errorCode, equals('PIN_LOCKED_COOLDOWN'));
      // Advance virtual clock past Rust's legitimate 30s Spend PIN backoff cooldown before valid PIN reset (`QA-SPRINTA-01b`).
      facade.advanceVirtualClockForTest(35);

      final SimpleActionResult resetOk = facade.resetDeviceToOnboarding(
        confirmBackupAcknowledged: true,
        confirmWipePhrase: 'RESET',
        spendPin: '123456789012',
      );
      expect(resetOk.success, isTrue, reason: resetOk.message);
      // Vault wiped: Spend PIN unlock now fails closed cleanly
      expect(facade.unlockSpendPin('123456789012').success, isFalse);
    } finally {
      facade.dispose();
    }
  });

  test(
      'CR-S24-01 & SEC-S24-DELTA-01 Live Rust cdylib FFI parity: auth-gated query/configure_public_relays, lockAndWipeWebSession fail-closed wipe, encrypted SQLite reopen persistence, intentional empty list & NEG-01 private-origin firewall',
      () {
    final String sandboxDir = _allocateM21TestSandboxDir('cr_s24_01_relays');
    final String dbPath = '$sandboxDir${Platform.pathSeparator}kijiji.db';

    // 1. Fresh encrypted SQLite handle: pre-onboarding unprovisioned vault fails closed (`KEYSTORE_UNAVAILABLE`)!
    final RustFfiRuntimeFacade h1 = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700000000,
    );
    try {
      final Map<String, dynamic> preInitQuery =
          h1.queryPublicRelaysRawForTest();
      expect(preInitQuery['status'], equals('err'));
      expect(
        (preInitQuery['error'] as Map<String, dynamic>)['code'],
        equals('KEYSTORE_UNAVAILABLE'),
      );
      final Map<String, dynamic> preInitCfg =
          h1.configurePublicRelaysRawForTest(
        <String>['wss://relay.damus.io'],
      );
      expect(preInitCfg['status'], equals('err'));
      expect(
        (preInitCfg['error'] as Map<String, dynamic>)['code'],
        equals('KEYSTORE_UNAVAILABLE'),
      );
      expect(h1.loadPublicRelays(), isEmpty);

      // Fresh storage init (hasPersonalVault == false) does NOT seed or bypass auth gate!
      final NativeStorageInitResult init1 = h1.configureNativeStorage(
        storageRootDir: sandboxDir,
        dbPath: dbPath,
        masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0x3C),
      );
      expect(init1.success, isTrue, reason: init1.message);
      expect(init1.hasPersonalVault, isFalse);
      expect(h1.loadPublicRelays(), isEmpty);

      // Provisioning personal vault automatically seeds defaults into Rust + encrypted SQLite!
      expect(h1.provisionNativeAccount('246810')['status'], equals('ok'));

      final Map<String, dynamic> seededRaw = h1.queryPublicRelaysRawForTest();
      expect(seededRaw['status'], equals('ok'));
      final Map<String, dynamic> seededDto =
          jsonDecode(seededRaw['message'] as String) as Map<String, dynamic>;
      expect(seededDto['configured'], isTrue);
      expect(
        seededDto['public_relays'],
        equals(<String>['wss://relay.damus.io', 'wss://nos.lol']),
      );
      expect(
        h1.loadPublicRelays(),
        equals(<String>['wss://relay.damus.io', 'wss://nos.lol']),
      );

      // Add a valid public relay -> persisted through Rust FFI!
      final CommunityOperationResult added =
          h1.addPublicRelay('wss://relay.snort.social');
      expect(added.success, isTrue, reason: added.message);
      expect(h1.loadPublicRelays(), contains('wss://relay.snort.social'));

      // Join a private community relay and verify Rust itself blocks NEG-01 scope leak!
      final CommunityOperationResult joined = h1.joinCommunityWithInvite(
        relayUrl: 'wss://kilifi.circular.example',
        inviteCode: 'KIJIJI-KILIFI-2026',
      );
      expect(joined.success, isTrue, reason: joined.message);

      final Map<String, dynamic> rustNeg01Resp =
          h1.configurePublicRelaysRawForTest(<String>[
        'wss://relay.damus.io',
        'wss://kilifi.circular.example',
      ]);
      expect(rustNeg01Resp['status'], equals('err'));
      expect(
        (rustNeg01Resp['error'] as Map<String, dynamic>)['code'],
        equals('RELAY_SCOPE_LEAK_BLOCKED'),
      );

      // Direct Rust validation rejects insecure ws:// URLs too
      final Map<String, dynamic> rustInsecureResp =
          h1.configurePublicRelaysRawForTest(<String>['ws://relay.damus.io']);
      expect(rustInsecureResp['status'], equals('err'));

      // SEC-S24-DELTA-01: lockAndWipeWebSession() wipes RAM relays & locks Rust bridge fail-closed,
      // while leaving encrypted SQLite `public_relays_v1` intact on disk!
      h1.lockAndWipeWebSession();
      expect(h1.loadPublicRelays(), isEmpty);
      final Map<String, dynamic> lockedQuery = h1.queryPublicRelaysRawForTest();
      expect(lockedQuery['status'], equals('err'));
      expect(
        (lockedQuery['error'] as Map<String, dynamic>)['code'],
        equals('KEYSTORE_UNAVAILABLE'),
      );
      final Map<String, dynamic> lockedCfg = h1.configurePublicRelaysRawForTest(
        <String>['wss://relay.damus.io'],
      );
      expect(lockedCfg['status'], equals('err'));
      expect(
        (lockedCfg['error'] as Map<String, dynamic>)['code'],
        equals('KEYSTORE_UNAVAILABLE'),
      );
      expect(h1.loadPublicRelays(), isEmpty);
    } finally {
      h1.dispose();
    }

    // 2. Reopen encrypted SQLite handle -> re-hydrates exact persisted custom relay list & persists intentional empty removal!
    final RustFfiRuntimeFacade h2 = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700000060,
    );
    try {
      final NativeStorageInitResult init2 = h2.configureNativeStorage(
        storageRootDir: sandboxDir,
        dbPath: dbPath,
        masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0x3C),
      );
      expect(init2.success, isTrue, reason: init2.message);
      expect(init2.hasPersonalVault, isTrue);
      expect(
        h2.loadPublicRelays(),
        equals(<String>[
          'wss://relay.damus.io',
          'wss://nos.lol',
          'wss://relay.snort.social',
        ]),
      );

      // Remove ALL public relays -> persists empty list with configured=true
      h2.removePublicRelay('wss://relay.damus.io');
      h2.removePublicRelay('wss://nos.lol');
      h2.removePublicRelay('wss://relay.snort.social');
      expect(h2.loadPublicRelays(), isEmpty);

      final Map<String, dynamic> emptyRaw = h2.queryPublicRelaysRawForTest();
      expect(emptyRaw['status'], equals('ok'));
      final Map<String, dynamic> emptyDto =
          jsonDecode(emptyRaw['message'] as String) as Map<String, dynamic>;
      expect(emptyDto['configured'], isTrue);
      expect(emptyDto['public_relays'], isEmpty);
    } finally {
      h2.dispose();
    }

    // 3. Reopen encrypted SQLite handle again -> intentionally empty list stays empty (NEVER re-seeded)!
    final RustFfiRuntimeFacade h3 = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700000120,
    );
    try {
      final NativeStorageInitResult init3 = h3.configureNativeStorage(
        storageRootDir: sandboxDir,
        dbPath: dbPath,
        masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0x3C),
      );
      expect(init3.success, isTrue, reason: init3.message);
      expect(init3.hasPersonalVault, isTrue);
      expect(h3.loadPublicRelays(), isEmpty);
    } finally {
      h3.dispose();
    }
  });

  test(
      'S24+ Round 2 live Rust cdylib FFI parity: import_sovereign_account (npub1 reject, nsec1 LOCKED_UNBACKED, overwrite fail-closed, ncryptsec1+BIP39 ACTIVE, encrypted SQLite persistence)',
      () async {
    // Official NIP-19 test vector matching Rust m22_live_relay_tests.rs:
    const String testNsec =
        'nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5';
    const String expectedPubkey =
        '7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e';
    const String expectedNpub =
        'npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg';
    const String backupPassphrase = 'KijijiSovImportPass2026!';

    final String sandboxA = _allocateM21TestSandboxDir('s24_r2_import_a');
    final String dbPathA =
        '$sandboxA${Platform.pathSeparator}kijiji_import_a.db';
    late final List<String> generatedWords;
    late final String exportedNcryptsec;

    // 1. Device A: reject npub1 -> import valid nsec1 (fresh wallet LOCKED_UNBACKED) -> reject duplicate overwrite -> export ncryptsec1 + 12 words
    final RustFfiRuntimeFacade hA = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700980000,
    );
    try {
      final NativeStorageInitResult initA = hA.configureNativeStorage(
        storageRootDir: sandboxA,
        dbPath: dbPathA,
        masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0x4E),
      );
      expect(initA.success, isTrue, reason: initA.message);
      expect(initA.hasPersonalVault, isFalse);

      // Public npub1 MUST be rejected fail-closed
      final WalletOperationResult npubReject = await hA.importSovereignAccount(
        spendPin: '246810',
        nostrKey: expectedNpub,
      );
      expect(npubReject.success, isFalse);
      expect(npubReject.errorCode, equals('KEYSTORE_UNAVAILABLE'));

      // Valid nsec1 without walletMnemonic -> fresh wallet (LOCKED_UNBACKED) + hydrated public relays
      final WalletOperationResult nsecOk = await hA.importSovereignAccount(
        spendPin: '246810',
        nostrKey: testNsec,
      );
      expect(nsecOk.success, isTrue, reason: nsecOk.message);
      expect(nsecOk.invoiceOrReceipt, equals(expectedPubkey));
      expect(
        hA.loadHomeSnapshot().walletBackupState,
        equals(WalletBackupState.lockedUnbacked),
      );
      expect(
        hA.loadPublicRelays(),
        equals(<String>['wss://relay.damus.io', 'wss://nos.lol']),
      );
      expect(
        hA.loadOwnProfile(isShop: false).pubkey,
        equals(expectedPubkey),
      );

      // Duplicate import on already-provisioned vault MUST fail closed (refuse overwrite!)
      final WalletOperationResult dupReject = await hA.importSovereignAccount(
        spendPin: '999999',
        nostrKey: testNsec,
      );
      expect(dupReject.success, isFalse);
      expect(dupReject.errorCode, equals('KEYSTORE_UNAVAILABLE'));

      // Capture real Rust-generated 12-word BIP-39 phrase & NIP-49 ncryptsec1 backup card
      final BackupWordsResult wordsRes = hA.fetchBackupWords();
      expect(wordsRes.success, isTrue, reason: wordsRes.message);
      expect(wordsRes.words.length, equals(12));
      generatedWords = wordsRes.words;

      expect(hA.unlockSpendPin('246810').success, isTrue);
      final WalletOperationResult nip49Res =
          hA.exportNostrBackupCard(backupPassphrase);
      expect(nip49Res.success, isTrue, reason: nip49Res.message);
      exportedNcryptsec = nip49Res.invoiceOrReceipt!;
      expect(exportedNcryptsec, startsWith('ncryptsec1'));
    } finally {
      await hA.disposeAndDrain();
    }

    // 2. Cold reopen Device A encrypted SQLite -> imported vault + LOCKED_UNBACKED + relays persist & overwrite still blocked
    final RustFfiRuntimeFacade hAReopen =
        RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700980060,
    );
    try {
      final NativeStorageInitResult initReopen = hAReopen.configureNativeStorage(
        storageRootDir: sandboxA,
        dbPath: dbPathA,
        masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0x4E),
      );
      expect(initReopen.success, isTrue, reason: initReopen.message);
      expect(initReopen.hasPersonalVault, isTrue);
      expect(
        initReopen.personalBackupState,
        equals(WalletBackupState.lockedUnbacked),
      );
      expect(initReopen.personalNostrBackupConfirmed, isTrue);
      expect(
        hAReopen.loadOwnProfile(isShop: false).pubkey,
        equals(expectedPubkey),
      );
      expect(
        hAReopen.loadPublicRelays(),
        equals(<String>['wss://relay.damus.io', 'wss://nos.lol']),
      );

      final WalletOperationResult reopenDupReject =
          await hAReopen.importSovereignAccount(
        spendPin: '888888',
        nostrKey: testNsec,
      );
      expect(reopenDupReject.success, isFalse);
      expect(reopenDupReject.errorCode, equals('KEYSTORE_UNAVAILABLE'));
    } finally {
      await hAReopen.disposeAndDrain();
    }

    // 3. Device B: fresh encrypted SQLite -> wrong passphrase rejected -> ncryptsec1 + passphrase + 12-word BIP-39 restores ACTIVE!
    final String sandboxB = _allocateM21TestSandboxDir('s24_r2_import_b');
    final String dbPathB =
        '$sandboxB${Platform.pathSeparator}kijiji_import_b.db';
    final RustFfiRuntimeFacade hB = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700980120,
    );
    try {
      final NativeStorageInitResult initB = hB.configureNativeStorage(
        storageRootDir: sandboxB,
        dbPath: dbPathB,
        masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0x71),
      );
      expect(initB.success, isTrue, reason: initB.message);
      expect(initB.hasPersonalVault, isFalse);

      // Wrong passphrase fails closed
      final WalletOperationResult wrongPass = await hB.importSovereignAccount(
        spendPin: '135790',
        nostrKey: exportedNcryptsec,
        nostrPassphrase: 'wrong-passphrase-2026',
        walletMnemonic: generatedWords.join(' '),
      );
      expect(wrongPass.success, isFalse);

      // Valid ncryptsec1 + passphrase + 12-word BIP-39 restores ACTIVE unlocked wallet & exact Nostr pubkey
      final WalletOperationResult restoreOk = await hB.importSovereignAccount(
        spendPin: '135790',
        nostrKey: exportedNcryptsec,
        nostrPassphrase: backupPassphrase,
        walletMnemonic: generatedWords.join(' '),
      );
      expect(restoreOk.success, isTrue, reason: restoreOk.message);
      expect(restoreOk.invoiceOrReceipt, equals(expectedPubkey));
      final HomeSnapshot snapB = hB.loadHomeSnapshot();
      expect(snapB.walletBackupState, equals(WalletBackupState.active));
      expect(snapB.isWalletUnlocked, isTrue);
      expect(
        hB.loadPublicRelays(),
        equals(<String>['wss://relay.damus.io', 'wss://nos.lol']),
      );

      // Unlock Spend PIN & verify restored 12-word BIP-39 wallet matches Device A word-for-word!
      expect(hB.unlockSpendPin('135790').success, isTrue);
      final BackupWordsResult restoredWords = hB.fetchBackupWords();
      expect(restoredWords.success, isTrue, reason: restoredWords.message);
      expect(restoredWords.words, equals(generatedWords));
    } finally {
      await hB.disposeAndDrain();
    }

    // 4. Cold reopen Device B encrypted SQLite -> stays ACTIVE with exact restored pubkey!
    final RustFfiRuntimeFacade hBReopen =
        RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700980180,
    );
    try {
      final NativeStorageInitResult initBReopen =
          hBReopen.configureNativeStorage(
        storageRootDir: sandboxB,
        dbPath: dbPathB,
        masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0x71),
      );
      expect(initBReopen.success, isTrue, reason: initBReopen.message);
      expect(initBReopen.hasPersonalVault, isTrue);
      expect(
        initBReopen.personalBackupState,
        equals(WalletBackupState.active),
      );
      expect(
        hBReopen.loadHomeSnapshot().walletBackupState,
        equals(WalletBackupState.active),
      );
      expect(
        hBReopen.loadOwnProfile(isShop: false).pubkey,
        equals(expectedPubkey),
      );
    } finally {
      await hBReopen.disposeAndDrain();
    }
  });

  test(
      'S24+ Round 2 live Rust cdylib FFI parity: query_townsquare_feed (public_international), query_profile_by_pubkey contract & fail-closed validation, and International avatar/banner hydration',
      () {
    final RustFfiRuntimeFacade facade = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700990000,
    );
    try {
      final Map<String, dynamic> prov = facade.provisionNativeAccount('246810');
      expect(prov['status'], equals('ok'));
      final String ownerPubkey = prov['message'] as String;
      expect(ownerPubkey.length, equals(64));

      // 1. Live query_townsquare_feed(public_international) dispatches cleanly & returns graceful empty list before sync
      final Map<String, dynamic> rawIntlFeed =
          facade.queryTownsquareFeedRawForTest('public_international');
      expect(rawIntlFeed['status'], equals('ok'));
      final Map<String, dynamic> feedDto =
          jsonDecode(rawIntlFeed['message'] as String) as Map<String, dynamic>;
      expect(feedDto['scope'], equals('PUBLIC_INTERNATIONAL'));
      expect(feedDto['events'], isA<List<dynamic>>());
      expect(feedDto['events'] as List<dynamic>, isEmpty);
      expect(
        facade.loadLiveTownsquareEvents(TownsquareScope.international),
        isEmpty,
      );

      // 2. Live query_profile_by_pubkey: unknown canonical hex64 -> ok with found=false, profile=null
      final String unknownPk = 'a' * 64;
      final Map<String, dynamic> rawNotFound =
          facade.queryProfileByPubkeyRawForTest(unknownPk);
      expect(rawNotFound['status'], equals('ok'));
      final Map<String, dynamic> notFoundDto =
          jsonDecode(rawNotFound['message'] as String) as Map<String, dynamic>;
      expect(notFoundDto['found'], isFalse);
      expect(notFoundDto['profile'], isNull);
      expect(facade.queryProfileByPubkeyFromRust(unknownPk), isNull);

      // 3. Invalid non-hex64 pubkey MUST fail closed in Rust with PROFILE_METADATA_INVALID
      final Map<String, dynamic> rawInvalid =
          facade.queryProfileByPubkeyRawForTest('not-a-hex64-key!');
      expect(rawInvalid['status'], equals('err'));
      expect(
        (rawInvalid['error'] as Map<String, dynamic>)['code'],
        equals('PROFILE_METADATA_INVALID'),
      );
      expect(facade.queryProfileByPubkeyFromRust('not-a-hex64-key!'), isNull);

      // 4. LocalCommunity own profile lookup via query_profile_by_pubkey returns is_international=false (Blossom isolation preserved!)
      final ProfileOperationResult profUpd = facade.updateOwnProfile(
        isShop: false,
        displayName: 'Steward Amina',
        about: 'Community steward in Kilifi.',
      );
      expect(profUpd.success, isTrue, reason: profUpd.message);

      final Map<String, dynamic> rawOwn =
          facade.queryProfileByPubkeyRawForTest(ownerPubkey);
      expect(rawOwn['status'], equals('ok'));
      final Map<String, dynamic> ownDto =
          jsonDecode(rawOwn['message'] as String) as Map<String, dynamic>;
      expect(ownDto['found'], isTrue);
      final Map<String, dynamic> ownProfileJson =
          ownDto['profile'] as Map<String, dynamic>;
      expect(ownProfileJson['pubkey'], equals(ownerPubkey));
      expect(ownProfileJson['display_name'], equals('Steward Amina'));
      expect(ownProfileJson['is_international'], isFalse);

      final UserProfileModel? resolvedOwn =
          facade.queryProfileByPubkeyFromRust(ownerPubkey);
      expect(resolvedOwn, isNotNull);
      expect(resolvedOwn!.displayName, equals('Steward Amina'));
      expect(facade.isInternationalProfile(ownerPubkey), isFalse);

      // 5. Enriched International TownsquareFeedEntryDto mapping populates authorPictureUrl & _cachedInternationalProfiles
      //    while strictly blocking privateCommunityHosts (NEG-01)!
      final CommunityOperationResult joined = facade.joinCommunityWithInvite(
        relayUrl: 'wss://kilifi.circular.example',
        inviteCode: 'KIJIJI-KILIFI-2026',
      );
      expect(joined.success, isTrue, reason: joined.message);

      final String alicePk = 'b' * 64;
      final String bobLeakyPk = 'c' * 64;
      final TownsquarePostItem alicePost = facade.envelopeToPostForTest(
        <String, dynamic>{
          'id': '1' * 64,
          'pubkey': alicePk,
          'created_at': 1700989990,
          'kind': 1,
          'tags': const <List<String>>[],
          'content': 'Habari za asubuhi kutoka pwani! Sats kwa wote.',
          'sig': '2' * 128,
          'author_name': 'Alice Global',
          'author_picture_url': 'https://nostr.build/i/alice-avatar.jpg',
          'author_banner_url': 'https://nostr.build/i/alice-banner.png',
        },
        isInternational: true,
      );
      expect(alicePost.isInternational, isTrue);
      expect(alicePost.authorName, equals('Alice Global'));
      expect(
        alicePost.authorPictureUrl,
        equals('https://nostr.build/i/alice-avatar.jpg'),
      );
      expect(facade.isInternationalProfile(alicePk), isTrue);
      final UserProfileModel? aliceCached = facade.loadPublicProfile(alicePk);
      expect(aliceCached, isNotNull);
      expect(aliceCached!.displayName, equals('Alice Global'));
      expect(
        aliceCached.pictureUrl,
        equals('https://nostr.build/i/alice-avatar.jpg'),
      );
      expect(
        aliceCached.bannerUrl,
        equals('https://nostr.build/i/alice-banner.png'),
      );
      expect(aliceCached.roleBadge, equals('Nostr Member'));

      // NEG-01: private community Blossom host & plaintext http:// MUST be stripped to null!
      final TownsquarePostItem bobPost = facade.envelopeToPostForTest(
        <String, dynamic>{
          'id': '3' * 64,
          'pubkey': bobLeakyPk,
          'created_at': 1700989995,
          'kind': 1,
          'tags': const <List<String>>[],
          'content': 'Bonjour depuis Marseille!',
          'sig': '4' * 128,
          'author_name': 'Bob Leaky',
          'author_picture_url':
              'https://kilifi.circular.example/blossom/secret.jpg',
          'author_banner_url': 'http://insecure.example/banner.png',
        },
        isInternational: true,
      );
      expect(bobPost.authorName, equals('Bob Leaky'));
      expect(bobPost.authorPictureUrl, isNull);
      final UserProfileModel? bobCached = facade.loadPublicProfile(bobLeakyPk);
      expect(bobCached, isNotNull);
      expect(bobCached!.pictureUrl, isNull);
      expect(bobCached.bannerUrl, isNull);

      // 6. CR-R2-01 & SEC-S24R2-03: International strangers MUST NEVER appear in LocalCommunity
      //    loadKnownProfiles() (DM / E2EE group pickers), and own pubkey posting on International
      //    MUST keep isInternationalProfile(ownerPubkey) == false!
      final List<String> knownPubkeys = facade
          .loadKnownProfiles()
          .map((UserProfileModel p) => p.pubkey)
          .toList(growable: false);
      expect(knownPubkeys, isNot(contains(alicePk)));
      expect(knownPubkeys, isNot(contains(bobLeakyPk)));

      facade.envelopeToPostForTest(
        <String, dynamic>{
          'id': '5' * 64,
          'pubkey': ownerPubkey,
          'created_at': 1700989999,
          'kind': 1,
          'tags': const <List<String>>[],
          'content': 'Own post mirrored to International.',
          'sig': '6' * 128,
          'author_name': 'Spoofed Intl Owner',
          'author_picture_url': 'https://nostr.build/i/spoof.jpg',
          'author_banner_url': 'https://nostr.build/i/spoof-banner.png',
        },
        isInternational: true,
      );
      expect(facade.isInternationalProfile(ownerPubkey), isFalse);

      // Bounded cache cap (256) + lockAndWipeWebSession() zeroes slice5CacheEntryCountForTest cleanly
      expect(facade.slice5CacheEntryCountForTest, greaterThanOrEqualTo(2));
      facade.lockAndWipeWebSession();
      expect(facade.slice5CacheEntryCountForTest, equals(0));
      expect(facade.isInternationalProfile(alicePk), isFalse);

      // SEC-S24R2-01: After lockAndWipeWebSession(), query_townsquare_feed & query_profile_by_pubkey
      // MUST fail closed with KEYSTORE_UNAVAILABLE, and loadLiveTownsquareEvents returns [] cleanly!
      final Map<String, dynamic> lockedFeed =
          facade.queryTownsquareFeedRawForTest('public_international');
      expect(lockedFeed['status'], equals('err'));
      expect(
        (lockedFeed['error'] as Map<String, dynamic>)['code'],
        equals('KEYSTORE_UNAVAILABLE'),
      );
      final Map<String, dynamic> lockedProf =
          facade.queryProfileByPubkeyRawForTest(ownerPubkey);
      expect(lockedProf['status'], equals('err'));
      expect(
        (lockedProf['error'] as Map<String, dynamic>)['code'],
        equals('KEYSTORE_UNAVAILABLE'),
      );
      expect(
        facade.loadLiveTownsquareEvents(TownsquareScope.international),
        isEmpty,
      );
    } finally {
      facade.dispose();
    }
  });

  test(
      'SEC-S24R2-01 & CR-R2-03 live Rust cdylib FFI parity: unprovisioned auth-gate fail-closed & NUL-byte import safety',
      () async {
    final RustFfiRuntimeFacade unprov = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: 1700991000,
    );
    try {
      // 1. SEC-S24R2-01: Before provisioning, BOTH query_townsquare_feed & query_profile_by_pubkey
      //    MUST fail closed with KEYSTORE_UNAVAILABLE, and loadLiveTownsquareEvents returns [] without fallback!
      final Map<String, dynamic> preFeed =
          unprov.queryTownsquareFeedRawForTest('public_international');
      expect(preFeed['status'], equals('err'));
      expect(
        (preFeed['error'] as Map<String, dynamic>)['code'],
        equals('KEYSTORE_UNAVAILABLE'),
      );
      final Map<String, dynamic> preProf =
          unprov.queryProfileByPubkeyRawForTest('a' * 64);
      expect(preProf['status'], equals('err'));
      expect(
        (preProf['error'] as Map<String, dynamic>)['code'],
        equals('KEYSTORE_UNAVAILABLE'),
      );
      expect(
        unprov.loadLiveTownsquareEvents(TownsquareScope.international),
        isEmpty,
      );

      // 2. CR-R2-03 & SEC-S24R2-05: NUL byte in any importSovereignAccount field returns structured
      //    success=false WITHOUT throwing uncaught ArgumentError!
      final WalletOperationResult nulInKey = await unprov.importSovereignAccount(
        spendPin: '246810',
        nostrKey:
            'nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5\u0000',
      );
      expect(nulInKey.success, isFalse);
      expect(nulInKey.errorCode, equals('KEYSTORE_UNAVAILABLE'));

      final WalletOperationResult nulInPass =
          await unprov.importSovereignAccount(
        spendPin: '246810',
        nostrKey: 'ncryptsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq',
        nostrPassphrase: 'pass\u0000word',
      );
      expect(nulInPass.success, isFalse);
      expect(nulInPass.errorCode, equals('KEYSTORE_UNAVAILABLE'));

      final WalletOperationResult nulInMnemonic =
          await unprov.importSovereignAccount(
        spendPin: '246810',
        nostrKey:
            'nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5',
        walletMnemonic: 'abandon\u0000 abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
      );
      expect(nulInMnemonic.success, isFalse);
      expect(nulInMnemonic.errorCode, equals('KEYSTORE_UNAVAILABLE'));
    } finally {
      await unprov.disposeAndDrain();
    }
  });

  test(
      'Sprint B Live Rust cdylib FFI parity: real NIP-44 v2 / NIP-59 gift-wrap DM, double-ephemeral confidential report, encrypted SQLite persistence for follows/contacts/prefs (language_code + show_dock_labels), map cache & non-steward report ACL',
      () async {
    const int kNowUnix = 1700990000;
    // Valid secp256k1 x-only pubkeys (2*G and 3*G) + invalid off-curve hex canary.
    const String peer2G =
        'c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5';
    const String peer3G =
        'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9';
    const String offCurveInvalid =
        'c2d3e4f5061728394a5b6c7d8e9f01a2c2d3e4f5061728394a5b6c7d8e9f01a2';

    final String sandboxDir = _allocateM21TestSandboxDir('sprint_b_ffi_parity');
    final String dbPath = '$sandboxDir${Platform.pathSeparator}kijiji_sb.db';
    late final String ownerPubkey;
    late final String keptContactId;
    late final String removedContactId;

    // 1. Open persistent encrypted SQLite runtime, provision vault, exercise Sprint B2+B3 commands!
    final RustFfiRuntimeFacade h1 = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: kNowUnix,
    );
    try {
      final NativeStorageInitResult init1 = h1.configureNativeStorage(
        storageRootDir: sandboxDir,
        dbPath: dbPath,
        masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0x5B),
      );
      expect(init1.success, isTrue, reason: init1.message);
      expect(init1.hasPersonalVault, isFalse);

      final Map<String, dynamic> prov = h1.provisionNativeAccount('246810');
      expect(prov['status'], equals('ok'));
      ownerPubkey = prov['message'] as String;
      expect(ownerPubkey.length, equals(64));

      // Join a community as a standard member (non-steward)
      final CommunityOperationResult joined = h1.joinCommunityWithInvite(
        relayUrl: 'wss://kilifi.circular.example',
        inviteCode: 'KIJIJI-KILIFI-2026',
      );
      expect(joined.success, isTrue, reason: joined.message);

      // A. Real NIP-44 v2 / NIP-59 DM: off-curve rejected; valid secp256k1 2*G produces real v2 base64 ciphertext!
      final DmOperationResult offCurveRes = h1.sendPrivateDm(
        recipientPubkey: offCurveInvalid,
        content: 'Must fail closed on off-curve pubkey',
        protocol: 'nip17',
      );
      expect(offCurveRes.success, isFalse);

      const String secretDmBody = 'Sprint B real NIP-44 v2 ciphertext test';
      final DmOperationResult dmRes = h1.sendPrivateDm(
        recipientPubkey: peer2G,
        content: secretDmBody,
        protocol: 'nip17',
      );
      expect(dmRes.success, isTrue, reason: dmRes.message);

      final Map<String, dynamic> rawDms = h1.queryRawPrivateDms();
      expect(rawDms['status'], equals('ok'));
      final List<dynamic> dmList = rawDms['dms'] as List<dynamic>;
      expect(dmList, isNotEmpty);
      final Map<String, dynamic> dmRecord =
          dmList.last as Map<String, dynamic>;
      final Map<String, dynamic> giftWrap =
          dmRecord['gift_wrap_event'] as Map<String, dynamic>;
      expect(giftWrap['kind'], equals(1059));
      final String ephemeralPubkey = (giftWrap['pubkey'] as String).trim();
      expect(ephemeralPubkey.length, equals(64));
      expect(
        ephemeralPubkey,
        isNot(equals(ownerPubkey)),
        reason: 'NIP-59 gift wrap MUST use an ephemeral pubkey != sender',
      );
      final int wrapCreatedAt = (giftWrap['created_at'] as num).toInt();
      expect(
        wrapCreatedAt,
        lessThanOrEqualTo(kNowUnix),
        reason: 'NIP-59 gift wrap created_at must be <= now (past-jittered)',
      );
      final String wrapContent = giftWrap['content'] as String;
      expect(wrapContent, isNot(startsWith('nip44v2:sealed:')));
      expect(wrapContent, isNot(contains(secretDmBody)));
      final List<int> decodedNip44 = base64Decode(wrapContent);
      expect(decodedNip44.length, greaterThanOrEqualTo(99));
      expect(
        decodedNip44.first,
        equals(2),
        reason: 'Real NIP-44 v2 payload MUST begin with version byte 0x02',
      );

      // B. Double-ephemeral confidential report: strictly 0 occurrences of reporter pubkey!
      final ReportOperationResult report = h1.submitConfidentialReport(
        category: 'scam_or_phishing',
        targetRef: 'ts_sprint_b_target',
      );
      expect(report.success, isTrue, reason: report.message);
      expect(report.rawEventJson, isNotNull);
      expect(
        report.rawEventJson!,
        isNot(contains(ownerPubkey)),
        reason: 'Double-ephemeral confidential report MUST leak 0 reporter pubkey',
      );

      // C. Non-steward query_received_confidential_reports fails closed (`RELAY_CHANNEL_ACL_DENIED`)!
      final Map<String, dynamic> rawReportsResp =
          h1.dispatchRuntimeCommandJson(
        const <String, dynamic>{
          'command': 'query_received_confidential_reports',
        },
      );
      expect(rawReportsResp['status'], equals('err'));
      expect(
        (rawReportsResp['error'] as Map<String, dynamic>)['code'],
        equals('RELAY_CHANNEL_ACL_DENIED'),
      );
      expect(h1.loadReceivedConfidentialReports(), isEmpty);

      // D. query_cached_map_merchants returns cleanly on empty cache!
      final Map<String, dynamic> rawMapCache = h1.dispatchRuntimeCommandJson(
        const <String, dynamic>{'command': 'query_cached_map_merchants'},
      );
      expect(rawMapCache['status'], equals('ok'));
      expect(rawMapCache['message'], equals('null'));
      h1.setLiveNetworkEnabledForTest(true);
      expect(h1.loadCommunityMapConfig(), isNull);
      expect(h1.loadRegionalMapMerchants(), isEmpty);

      // E. Persistent Follows (`toggle_follow_pubkey`), Wallet Contacts (`add`/`remove`),
      //    and SettingsPreferences (`language_code: 'ur'`, `show_dock_labels: false -> true`)!
      expect(h1.isFollowingPubkey(peer2G), isFalse);
      expect(h1.toggleFollowPubkey(peer2G), isTrue);
      expect(h1.toggleFollowPubkey(peer3G), isTrue);
      expect(h1.toggleFollowPubkey(peer3G), isFalse);
      expect(h1.isFollowingPubkey(peer2G), isTrue);
      expect(h1.isFollowingPubkey(peer3G), isFalse);

      final WalletContactItem cKept = h1.addWalletContact(
        displayName: 'Mama Njeri Bakery',
        lud16: 'njeri@rindingvijk.com',
        roleBadge: 'Verified Merchant',
        pubkey: peer2G,
      );
      final WalletContactItem cRemoved = h1.addWalletContact(
        displayName: 'Temporary Vendor',
        lud16: 'temp@rindingvijk.com',
        roleBadge: 'Neighbor',
      );
      keptContactId = cKept.id;
      removedContactId = cRemoved.id;
      expect(h1.removeWalletContact(removedContactId), isTrue);
      expect(
        h1.loadWalletContacts().map((WalletContactItem c) => c.id),
        contains(keptContactId),
      );
      expect(
        h1.loadWalletContacts().map((WalletContactItem c) => c.id),
        isNot(contains(removedContactId)),
      );

      final SettingsPreferencesModel initialPrefs =
          h1.loadSettingsPreferences();
      expect(initialPrefs.languageCode, equals('en'));
      expect(initialPrefs.showDockLabels, isFalse);

      final SettingsPreferencesModel updatedPrefs =
          h1.updateSettingsPreferences(
        languageCode: 'ur',
        showDockLabels: true,
      );
      expect(updatedPrefs.languageCode, equals('ur'));
      expect(updatedPrefs.showDockLabels, isTrue);
    } finally {
      await h1.disposeAndDrain();
    }

    // 2. Reopen encrypted SQLite handle -> verify Follows, Wallet Contacts & Prefs persist cleanly!
    final RustFfiRuntimeFacade h2 = RustFfiRuntimeFacade.openVirtualForTest(
      initialUnix: kNowUnix + 60,
    );
    try {
      final NativeStorageInitResult init2 = h2.configureNativeStorage(
        storageRootDir: sandboxDir,
        dbPath: dbPath,
        masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0x5B),
      );
      expect(init2.success, isTrue, reason: init2.message);
      expect(init2.hasPersonalVault, isTrue);

      // Follows hydrated from encrypted SQLite
      expect(h2.isFollowingPubkey(peer2G), isTrue);
      expect(h2.isFollowingPubkey(peer3G), isFalse);

      // Wallet contacts hydrated (kept present, removed absent)
      h2.setLiveNetworkEnabledForTest(true);
      final List<WalletContactItem> reopenedContacts = h2.loadWalletContacts();
      expect(reopenedContacts.length, equals(1));
      expect(reopenedContacts.first.id, equals(keptContactId));
      expect(reopenedContacts.first.displayName, equals('Mama Njeri Bakery'));
      expect(reopenedContacts.first.lud16, equals('njeri@rindingvijk.com'));
      expect(reopenedContacts.first.pubkey, equals(peer2G));
      expect(
        reopenedContacts.any((WalletContactItem c) => c.id == removedContactId),
        isFalse,
      );

      // SettingsPreferences (language_code + show_dock_labels) hydrated from encrypted SQLite
      final SettingsPreferencesModel reopenedPrefs =
          h2.loadSettingsPreferences();
      expect(reopenedPrefs.languageCode, equals('ur'));
      expect(reopenedPrefs.showDockLabels, isTrue);

      // F. SEC-SB-01: Spoofed remote kind:0 (`is_shop_profile: true`, `role_badge: "Verified Merchant"` / "Owner")
      //    MUST NOT pass `isAuthoritativeMerchantOrSteward()` or appear in `loadMarketMerchants()`!
      const String spoofedPeerPk =
          '4444444444444444444444444444444444444444444444444444444444444444';
      final UserProfileModel spoofedParsed = h2.parseProfileMapForTest(
        const <String, dynamic>{
          'pubkey': spoofedPeerPk,
          'display_name': 'Spoofed Remote Shop',
          'is_shop_profile': true,
          'role_badge': 'Verified Merchant',
        },
        isOwnProfile: false,
      );
      expect(spoofedParsed.isVerifiedMerchant, isFalse);
      expect(spoofedParsed.isCommunitySteward, isFalse);
      h2.putSyncedProfileForTest(spoofedParsed);
      expect(h2.isAuthoritativeMerchantOrSteward(spoofedParsed), isFalse);
      expect(
        h2.loadMarketMerchants().any(
              (MarketMerchantItem m) => m.merchantPubkey == spoofedPeerPk,
            ),
        isFalse,
      );

      // G. SEC-SB-05: `_applyMapMerchantsPayload("null")` clears previously cached live map config & pins!
      expect(
        h2.applyMapMerchantsPayloadForTest(<String, dynamic>{
          'tile_proxy_enabled': true,
          'tile_url_template': 'https://evil.example/{z}/{x}/{y}.png',
          'bbox': <String, dynamic>{
            'min_lat': -1.19,
            'min_lon': 36.91,
            'max_lat': -1.10,
            'max_lon': 37.01,
            'center_lat': -1.1462,
            'center_lon': 36.9605,
            'min_zoom': 10,
            'max_zoom': 17,
          },
          'merchants': <Map<String, dynamic>>[
            <String, dynamic>{
              'id': 'pin_live_1',
              'name': 'Verified Shop Pin',
              'category': 'Groceries',
              'landmark_label': 'Center',
              'lat': -1.1462,
              'lon': 36.9605,
              'source': 'community_verified',
              'verified_by_community': true,
              'merchant_pubkey': peer2G,
            },
          ],
        }),
        isTrue,
      );
      expect(h2.loadCommunityMapConfig(), isNotNull);
      expect(h2.applyMapMerchantsPayloadForTest('null'), isFalse);
      expect(h2.loadCommunityMapConfig(), isNull);
      expect(h2.loadRegionalMapMerchants(), isEmpty);

      // H. CR-SB-02: Rust error responses (`ZERO_GPS_VIOLATION`, invalid follow pubkey, unknown contact id)
      //    MUST fail closed without mutating RAM caches!
      expect(
        () => h2.addWalletContact(
          displayName: 'Shop at -1.1462, 36.9605',
          lud16: 'gps@rindingvijk.com',
        ),
        throwsA(isA<FormatException>()),
      );
      expect(h2.loadWalletContacts().length, equals(1));
      expect(h2.toggleFollowPubkey('not_a_64_hex_pubkey'), isFalse);
      expect(h2.isFollowingPubkey('not_a_64_hex_pubkey'), isFalse);
      expect(h2.removeWalletContact('wc_nonexistent_id'), isFalse);
    } finally {
      await h2.disposeAndDrain();
    }
  });

  group('QA-SJ-02 — Sprint J Wave 1 Live cdylib FFI Parity (ADR-0006 §19, 0 network)', () {
    test(
      'Exercises all 9 Sprint J commands + unlockSpendPinBytes + issuePhysicalQrInviteAsync + executeSendPaymentAsync + sendNip57ZapAsync against live Rust cdylib',
      () async {
        final String sandbox = _allocateM21TestSandboxDir('kijiji_sj_parity');
        final RustFfiRuntimeFacade rt = RustFfiRuntimeFacade.openVirtualForTest(
          initialUnix: 1700800000,
          executeNetworkInline: true,
        );
        try {
          expect(
            rt
                .configureNativeStorage(
                  storageRootDir: sandbox,
                  dbPath: '$sandbox/vault.db',
                  masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0x5A),
                )
                .success,
            isTrue,
          );

          // 1. A-P0-4 (`SEC-SJ-05`): RestoreWalletOnlyFromMnemonic via mutable UTF-8 Uint8List
          const String testMnemonic =
              'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
          final Uint8List mnemonicBuf =
              Uint8List.fromList(utf8.encode(testMnemonic));
          final Uint8List pinBuf = Uint8List.fromList(utf8.encode('246810'));
          final WalletOnlyRestoreResult restoreRes =
              await rt.restoreWalletOnlyFromMnemonic(
            mnemonicBytes: mnemonicBuf,
            spendPinBytes: pinBuf,
          );
          expect(restoreRes.success, isTrue, reason: restoreRes.message);
          expect(restoreRes.walletOnlyRestore, isTrue);
          expect(restoreRes.walletBackupState.toLowerCase(), equals('active'));
          expect(restoreRes.nostrBackupConfirmed, isFalse);
          expect(restoreRes.hasPersonalVault, isTrue);
          // P1-7 / QA-SJ-01: Default newly restored personal profile stays private-first (`false`)!
          expect(
            rt.loadOwnProfile(isShop: false).syncProfileToPublicNostr,
            isFalse,
          );

          // 2. SEC-SJ-01: unlockSpendPinBytes via mutable UTF-8 Uint8List
          final Uint8List unlockBuf = Uint8List.fromList(utf8.encode('246810'));
          final WalletOperationResult unlockRes = rt.unlockSpendPinBytes(
            unlockBuf,
            slot: ProfileSlot.personal,
          );
          expect(unlockRes.success, isTrue, reason: unlockRes.message);

          // 3. SEC-SJ-05: RevealRecoveryMnemonic NEVER bypasses via active 300s PIN session!
          final RecoveryMnemonicRevealResult wrongReveal =
              await rt.revealRecoveryMnemonic(
            slot: ProfileSlot.personal,
            spendPinBytes: Uint8List.fromList(utf8.encode('999999')),
          );
          expect(wrongReveal.success, isFalse);
          expect(wrongReveal.words, isEmpty);

          // Advance virtual clock past single-attempt PIN cooldown backoff while still inside 300s unlock window.
          rt.advanceVirtualClockForTest(35);

          final RecoveryMnemonicRevealResult okReveal =
              await rt.revealRecoveryMnemonic(
            slot: ProfileSlot.personal,
            spendPinBytes: Uint8List.fromList(utf8.encode('246810')),
          );
          expect(okReveal.success, isTrue, reason: okReveal.message);
          expect(okReveal.words.join(' '), equals(testMnemonic));
          okReveal.wipeWords();
          expect(okReveal.words, isEmpty);

          // 4. R-03 (`NEG-01`): LoadCommunityMemberDirectory
          final CommunityMemberDirectoryResult dirRes =
              await rt.loadCommunityMemberDirectory();
          expect(dirRes.success, isTrue, reason: dirRes.errorCode);
          final String ownPk = rt.loadOwnProfile(isShop: false).pubkey;
          expect(
            dirRes.members.any((CommunityMemberEntry m) => m.pubkey == ownPk),
            isFalse,
          );

          // 5. A-P0-1 & CR-SJ-B2: Non-admin denied IssueAdminRemoteInvite; grantable roles use `educator` (never `tourist`)
          final AdminRemoteInviteResult deniedAdmin =
              await rt.issueAdminRemoteInvite(
            targetRole: 'neighbor',
            ttlSeconds: 86400,
          );
          expect(deniedAdmin.success, isFalse);
          expect(rt.grantableAdminInviteRoles, isNot(contains('tourist')));

          // 6. CR-SJ-B4: Non-blocking worker-isolated issuePhysicalQrInviteAsync
          final PhysicalQrInviteResult pqrRes =
              await rt.issuePhysicalQrInviteAsync();
          expect(pqrRes.success, isTrue, reason: pqrRes.message);
          expect(pqrRes.ttlSeconds, equals(90));
          expect(pqrRes.qrPayload, isNotNull);

          // 7. R-06 (`SEC-SJ-07`): CheckAppUpdate executes cleanly offline
          final AppUpdateCheckResult updRes = await rt.checkAppUpdate(
            currentVersion: '1.0.0',
            currentBuildNumber: 1,
          );
          expect(updRes.updateAvailable, isFalse);

          // 8. R-10 & R-14 (`SEC-SJ-06`): HydrateTownsquareEngagement executes cleanly
          final TownsquareEngagementHydrationResult hydRes =
              await rt.hydrateTownsquareEngagement(
            scope: TownsquareScope.community,
            eventIds: const <String>[],
            quotedEventIds: const <String>[],
          );
          expect(hydRes.success, isTrue);

          // 9. R-11 (`SEC-SJ-08`, `CR-SJ-NB1`): LoadBitcoinRateHistory SATS_ONLY = 0-byte egress + offline fallback
          expect(rt.configureFiatPreferences('SATS_ONLY').success, isTrue);
          final BitcoinRateHistoryResult satsOnlyHist =
              await rt.loadBitcoinRateHistory(
            currency: 'SATS_ONLY',
            timeframe: '1w',
          );
          expect(satsOnlyHist.success, isTrue);
          expect(satsOnlyHist.suppressedSatsOnly, isTrue);
          expect(satsOnlyHist.points, isEmpty);

          expect(rt.configureFiatPreferences('KES').success, isTrue);
          final BitcoinRateHistoryResult kesHist =
              await rt.loadBitcoinRateHistory(
            currency: 'KES',
            timeframe: '1w',
          );
          expect(kesHist.currency, equals('KES'));
          expect(kesHist.timeframe, equals('1w'));

          // 10. P1-7 (`SEC-SJ-09`): InspectOutboxQueue (0 plaintext) + ClearOutboxItem
          final TownsquarePublishResult pubNote = rt.publishTownsquarePost(
            scope: TownsquareScope.community,
            content: 'SECRET_OUTBOX_CANARY_BODY_999',
          );
          expect(pubNote.success, isTrue, reason: pubNote.message);
          final OutboxInspectResult outboxBefore = await rt.inspectOutboxQueue();
          expect(outboxBefore.success, isTrue);
          expect(outboxBefore.items, isNotEmpty);
          for (final OutboxQueueItem item in outboxBefore.items) {
            expect(item.outboxId, isNotEmpty);
            expect(item.outboxId, isNot(contains('SECRET_OUTBOX_CANARY')));
            expect(item.relayHost, isNot(contains('SECRET_OUTBOX_CANARY')));
          }
          final String firstOutboxId = outboxBefore.items.first.outboxId;
          final SimpleActionResult clearRes =
              await rt.clearOutboxItem(firstOutboxId);
          expect(clearRes.success, isTrue, reason: clearRes.message);
          final OutboxInspectResult outboxAfter = await rt.inspectOutboxQueue();
          expect(
            outboxAfter.items
                .any((OutboxQueueItem it) => it.outboxId == firstOutboxId),
            isFalse,
          );

          // 11. R-13 (`SEC-SJ-09`): Non-blocking executeSendPaymentAsync & sendNip57ZapAsync via worker
          final Map<String, dynamic> fundCredit =
              rt.creditSettledReceiveForTest(
            idempotencyKey: 'ffi-sprint-j-fund-1',
            label: 'Sprint J FFI parity fund',
            amountSats: 25000,
          );
          expect(fundCredit['status'], equals('ok'));

          final WalletOperationResult sendAsyncRes =
              await rt.executeSendPaymentAsync(
            'amina@getkijiji.com',
            1000,
            memo: 'Async send parity',
          );
          expect(sendAsyncRes.success, isTrue, reason: sendAsyncRes.message);

          final WalletOperationResult zapAsyncRes =
              await rt.sendNip57ZapAsync(
            recipientPubkey:
                '1111111111111111111111111111111111111111111111111111111111111111',
            recipientLud16: 'amina@getkijiji.com',
            amountSats: 21,
            scope: 'LOCAL_COMMUNITY',
          );
          // Offline DisabledLiveTlsConnector (0 network): passes A2/PIN/SSRF/Dual-Scope
          // over the async worker and fails closed cleanly with WALLET_SSP_UNREACHABLE.
          expect(zapAsyncRes.success, isFalse);
          expect(zapAsyncRes.errorCode, equals('WALLET_SSP_UNREACHABLE'));
        } finally {
          await rt.disposeAndDrain();
        }
      },
    );

    test(
      'Sprint J Wave 2 (`QA-W2-01` & `CR-SJW2-B1`): live cdylib persisted read_notification_ids cold-restart/lock/reset + Market Edit clear_images',
      () async {
        final String sandbox = _allocateM21TestSandboxDir('sprint_j_w2_parity');
        final String dbPath = '$sandbox${Platform.pathSeparator}vault.db';

        // Session 1: provision, persist readNotificationIds, publish listing with photo,
        // edit listing with retainedImageRefs: const [] (`clear_images: true`).
        final RustFfiRuntimeFacade rt1 = RustFfiRuntimeFacade.openVirtualForTest(
          initialUnix: 1700000000,
        );
        late final String createdListingId;
        try {
          expect(
            rt1
                .configureNativeStorage(
                  storageRootDir: sandbox,
                  dbPath: dbPath,
                  masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0x6D),
                )
                .success,
            isTrue,
          );
          expect(rt1.provisionNativeAccount('246810')['status'], equals('ok'));

          // (a) markNotificationRead -> persisted via updateSettingsPreferences(readNotificationIds: ...)
          rt1.markNotificationRead('notif_w2_alpha');
          final SettingsPreferencesModel updatedPrefs =
              rt1.updateSettingsPreferences(
            readNotificationIds: const <String>[
              'notif_w2_alpha',
              'notif_w2_beta',
              'notif_w2_alpha',
            ],
          );
          expect(
            updatedPrefs.readNotificationIds,
            equals(const <String>['notif_w2_beta', 'notif_w2_alpha']),
          );
          expect(rt1.isNotificationRead('notif_w2_alpha'), isTrue);
          expect(rt1.isNotificationRead('notif_w2_beta'), isTrue);

          // (b) CR-SJW2-B1: Publish listing with photo -> Edit with retainedImageRefs: const [] clears photos!
          final Uint8List validPng = Uint8List.fromList(<int>[
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
            0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89,
            0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54,
            0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01,
            0x0D, 0x0A, 0x2D, 0xB4,
            0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
          ]);
          final MarketListingPublishResult created = rt1.publishMarketListing(
            title: 'Mango Basket',
            description: 'Fresh harvest.',
            priceSats: 2500,
            priceAmountStr: '250',
            currency: 'KES',
            category: 'Fresh Produce',
            photoBytes: validPng,
          );
          expect(created.success, isTrue, reason: created.message);
          expect(created.listing, isNotNull);
          expect(created.listing!.effectiveImageRefs, hasLength(1));
          createdListingId = created.listing!.listingId!;

          final MarketListingPublishResult editedClear =
              rt1.publishMarketListing(
            listingId: createdListingId,
            title: 'Mango Basket',
            description: 'Fresh harvest (photo removed).',
            priceSats: 2500,
            priceAmountStr: '250',
            currency: 'KES',
            category: 'Fresh Produce',
            retainedImageRefs: const <String>[],
          );
          expect(editedClear.success, isTrue, reason: editedClear.message);
          expect(editedClear.listing, isNotNull);
          expect(editedClear.listing!.effectiveImageRefs, isEmpty);
          final MarketProductItem reloadedAfterClear = rt1
              .loadMarketListings()
              .firstWhere((MarketProductItem p) => p.listingId == createdListingId);
          expect(reloadedAfterClear.effectiveImageRefs, isEmpty);
        } finally {
          await rt1.disposeAndDrain();
        }

        // Session 2: cold restart on same encrypted SQLite sandbox -> persisted readNotificationIds survive!
        final RustFfiRuntimeFacade rt2 = RustFfiRuntimeFacade.openVirtualForTest(
          initialUnix: 1700000120,
        );
        try {
          expect(
            rt2
                .configureNativeStorage(
                  storageRootDir: sandbox,
                  dbPath: dbPath,
                  masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0x6D),
                )
                .success,
            isTrue,
          );
          final SettingsPreferencesModel coldPrefs =
              rt2.loadSettingsPreferences();
          expect(
            coldPrefs.readNotificationIds,
            equals(const <String>['notif_w2_beta', 'notif_w2_alpha']),
          );
          expect(rt2.isNotificationRead('notif_w2_alpha'), isTrue);
          expect(rt2.isNotificationRead('notif_w2_beta'), isTrue);

          // lockAndWipeWebSession() clears volatile Dart RAM caches
          rt2.lockAndWipeWebSession();
          expect(rt2.isNotificationRead('notif_w2_alpha'), isFalse);
          expect(rt2.isNotificationRead('notif_w2_beta'), isFalse);
        } finally {
          await rt2.disposeAndDrain();
        }

        // Session 3: resetDeviceToOnboarding() wipes persisted readNotificationIds on disk
        final RustFfiRuntimeFacade rt3 = RustFfiRuntimeFacade.openVirtualForTest(
          initialUnix: 1700000240,
        );
        try {
          expect(
            rt3
                .configureNativeStorage(
                  storageRootDir: sandbox,
                  dbPath: dbPath,
                  masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0x6D),
                )
                .success,
            isTrue,
          );
          expect(
            rt3.loadSettingsPreferences().readNotificationIds,
            equals(const <String>['notif_w2_beta', 'notif_w2_alpha']),
          );
          final SimpleActionResult resetRes = rt3.resetDeviceToOnboarding(
            confirmBackupAcknowledged: true,
            confirmWipePhrase: 'RESET',
            spendPin: '246810',
          );
          expect(resetRes.success, isTrue, reason: resetRes.message);
          expect(rt3.isNotificationRead('notif_w2_alpha'), isFalse);
          expect(rt3.loadSettingsPreferences().readNotificationIds, isEmpty);
        } finally {
          await rt3.disposeAndDrain();
        }
      },
    );

    test(
      'Sprint K live cdylib FFI parity: last_active_at_unix SQLite persistence across cold restart & loadBitcoinRateHistory(timeframe: 1d)',
      () async {
        final String sandbox = _allocateM21TestSandboxDir('sprint_k_parity');
        final String dbPath = '$sandbox${Platform.pathSeparator}vault.db';

        // Session 1: persist last_active_at_unix & query 1d Bitcoin rate history
        final RustFfiRuntimeFacade rt1 = RustFfiRuntimeFacade.openVirtualForTest(
          initialUnix: 1700001000,
        );
        try {
          expect(
            rt1
                .configureNativeStorage(
                  storageRootDir: sandbox,
                  dbPath: dbPath,
                  masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0x7A),
                )
                .success,
            isTrue,
          );
          expect(rt1.provisionNativeAccount('246810')['status'], equals('ok'));

          final SettingsPreferencesModel updated =
              rt1.updateSettingsPreferences(
            autoLockSeconds: 300,
            lastActiveAtUnix: 1700001000,
          );
          expect(updated.lastActiveAtUnix, equals(1700001000));

          expect(rt1.configureFiatPreferences('KES').success, isTrue);
          final BitcoinRateHistoryResult hist1d =
              await rt1.loadBitcoinRateHistory(
            currency: 'KES',
            timeframe: '1d',
          );
          expect(hist1d.success, isTrue, reason: hist1d.errorCode);
          expect(hist1d.timeframe, equals('1d'));
          expect(hist1d.currency, equals('KES'));
        } finally {
          await rt1.disposeAndDrain();
        }

        // Session 2: cold restart on same encrypted SQLite sandbox -> last_active_at_unix survives!
        final RustFfiRuntimeFacade rt2 = RustFfiRuntimeFacade.openVirtualForTest(
          initialUnix: 1700001400,
        );
        try {
          expect(
            rt2
                .configureNativeStorage(
                  storageRootDir: sandbox,
                  dbPath: dbPath,
                  masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0x7A),
                )
                .success,
            isTrue,
          );
          final SettingsPreferencesModel coldPrefs =
              rt2.loadSettingsPreferences();
          expect(coldPrefs.lastActiveAtUnix, equals(1700001000));
          expect(coldPrefs.autoLockSeconds, equals(300));
        } finally {
          await rt2.disposeAndDrain();
        }
      },
    );

    test(
      'Sprint M live cdylib FFI parity (QA-SM-01): M1 ActiveSparkBound lud16 survives cold restart, M2 acknowledgeIncomingPayments (>64 chunked batch) persists across cold restart, & M4 activity counterparty/memo fields round-trip',
      () async {
        final String sandbox = _allocateM21TestSandboxDir('sprint_m_parity');
        final String dbPath = '$sandbox${Platform.pathSeparator}vault.db';

        // Session 1: provision account, complete backup quiz, claim permanent Lightning handle,
        // execute a send with target+memo (M4), and acknowledge >64 incoming IDs (M2 + CR-SM-NB1).
        final RustFfiRuntimeFacade rt1 = RustFfiRuntimeFacade.openVirtualForTest(
          initialUnix: 1700005000,
        );
        try {
          expect(
            rt1
                .configureNativeStorage(
                  storageRootDir: sandbox,
                  dbPath: dbPath,
                  masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0x8B),
                )
                .success,
            isTrue,
          );
          expect(rt1.provisionNativeAccount('246810')['status'], equals('ok'));

          // Complete 3-word backup quiz so wallet unlocks & Lightning address binds to ActiveSparkBound
          final BackupWordsResult wordsRes = rt1.fetchBackupWords();
          expect(wordsRes.success, isTrue);
          final List<int> quizIdx = rt1.generateBackupQuizIndices();
          expect(
            rt1
                .submitBackupQuiz(quizIdx, <String>[
                  wordsRes.words[quizIdx[0]],
                  wordsRes.words[quizIdx[1]],
                  wordsRes.words[quizIdx[2]],
                ])
                .success,
            isTrue,
          );

          // M1: Claim personal Lightning Address -> ActiveSparkBound
          final ProfileOperationResult handleRes = rt1.reserveLightningHandle(
            isShop: false,
            handle: 'naomi',
          );
          expect(handleRes.success, isTrue, reason: handleRes.message);
          final UserProfileModel ownBeforeRestart =
              rt1.loadOwnProfile(isShop: false);
          expect(ownBeforeRestart.lud16, equals('naomi@getkijiji.com'));
          expect(
            ownBeforeRestart.lud16State,
            equals(Lud16States.activeSparkBound),
          );

          // M2 + CR-SM-NB1: Persist 70 incoming payment IDs (>64 single-call chunk limit) + watermark
          final List<String> ackBatch = List<String>.generate(
            70,
            (int i) => 'spark_rx_m2_${i.toString().padLeft(3, '0')}',
          );
          rt1.acknowledgeIncomingPayments(
            paymentIds: ackBatch,
            watermarkUnix: 1700005123,
          );
          expect(
            rt1.loadAcknowledgedIncomingPaymentIds(),
            containsAll(<String>['spark_rx_m2_000', 'spark_rx_m2_069']),
          );
          expect(
            rt1.loadAcknowledgedIncomingWatermarkUnix(),
            equals(1700005123),
          );

          // M4: Credit & send to an external Lightning address with peer pubkey + BiDi-tainted memo ->
          // verify WalletActivityItem.{counterpartyAddress, counterpartyPubkey, memo} sanitize & deserialize cleanly
          const String peerPk =
              '1111111111111111111111111111111111111111111111111111111111111111';
          final Map<String, dynamic> credit = rt1.creditSettledReceiveForTest(
            idempotencyKey: 'sprint-m-fund-1',
            label: 'Initial funding',
            amountSats: 10000,
          );
          expect(credit['status'], equals('ok'));
          expect(rt1.unlockSpendPin('246810').success, isTrue);
          final WalletOperationResult sendRes = rt1.executeSendPayment(
            'alice@blink.sv',
            1500,
            memo: 'Fresh \u{202E}mangoes',
            merchantPubkey: peerPk,
            idempotencyKey: 'sprint-m-send-m4',
          );
          expect(sendRes.success, isTrue, reason: sendRes.message);
          final List<WalletActivityItem> acts1 = rt1.loadWalletActivities();
          final WalletActivityItem sentItem = acts1.firstWhere(
            (WalletActivityItem a) => a.id == 'sprint-m-send-m4',
          );
          expect(sentItem.counterpartyAddress, equals('alice@blink.sv'));
          expect(sentItem.counterpartyPubkey, equals(peerPk));
          expect(sentItem.memo, equals('Fresh mangoes'));

          // Lock session cleanly before cold restart -> RAM acks wiped, SQLite preserved
          rt1.lockAndWipeWebSession();
          expect(rt1.loadAcknowledgedIncomingPaymentIds(), isEmpty);
          expect(rt1.loadAcknowledgedIncomingWatermarkUnix(), equals(0));
        } finally {
          await rt1.disposeAndDrain();
        }

        // Session 2: Cold restart on same encrypted SQLite sandbox ->
        // M1 ActiveSparkBound lud16, M2 acknowledged IDs + watermark, & M4 counterparty metadata survive!
        final RustFfiRuntimeFacade rt2 = RustFfiRuntimeFacade.openVirtualForTest(
          initialUnix: 1700005500,
        );
        try {
          expect(
            rt2
                .configureNativeStorage(
                  storageRootDir: sandbox,
                  dbPath: dbPath,
                  masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0x8B),
                )
                .success,
            isTrue,
          );
          final UserProfileModel ownAfterRestart =
              rt2.loadOwnProfile(isShop: false);
          expect(ownAfterRestart.lud16, equals('naomi@getkijiji.com'));
          expect(
            ownAfterRestart.lud16State,
            equals(Lud16States.activeSparkBound),
          );

          final Set<String> coldAckIds =
              rt2.loadAcknowledgedIncomingPaymentIds();
          expect(coldAckIds.length, greaterThanOrEqualTo(70));
          expect(coldAckIds, contains('spark_rx_m2_000'));
          expect(coldAckIds, contains('spark_rx_m2_069'));
          expect(
            rt2.loadAcknowledgedIncomingWatermarkUnix(),
            equals(1700005123),
          );

          // Probe cold-restarted SQLite payment_counterparty_meta enrichment over live FFI:
          // virtual wallet activities are RAM-only across restart, whereas Spark re-syncs
          // payment IDs from SDK and Rust enriches them from persisted payment_counterparty_meta.
          const String peerPk =
              '1111111111111111111111111111111111111111111111111111111111111111';
          final Map<String, dynamic> coldProbe = rt2.creditSettledReceiveForTest(
            idempotencyKey: 'sprint-m-send-m4',
            label: 'Spark Transfer',
            amountSats: 1500,
          );
          expect(coldProbe['status'], equals('ok'));
          final List<WalletActivityItem> acts2 = rt2.loadWalletActivities();
          final WalletActivityItem coldEnriched = acts2.firstWhere(
            (WalletActivityItem a) => a.id == 'sprint-m-send-m4',
          );
          expect(coldEnriched.counterpartyAddress, equals('alice@blink.sv'));
          expect(coldEnriched.counterpartyPubkey, equals(peerPk));
          expect(coldEnriched.memo, equals('Fresh mangoes'));
        } finally {
          await rt2.disposeAndDrain();
        }
      },
    );

    test(
      'Sprint N live cdylib FFI parity: lock_screen_quick_pay_enabled defaults false, persists true/false across cold restarts, and zero-vault locked LNURL commands fail closed on invalid targets',
      () async {
        final String sandbox = _allocateM21TestSandboxDir('sprint_n_qp');
        final String dbPath = '$sandbox${Platform.pathSeparator}kijiji_vault.db';
        addTearDown(() {
          final Directory d = Directory(sandbox);
          if (d.existsSync()) {
            d.deleteSync(recursive: true);
          }
        });

        // Session 1: defaults to false, updates to true, persists before lockAndWipeWebSession()
        final RustFfiRuntimeFacade rt1 = RustFfiRuntimeFacade.openVirtualForTest(
          initialUnix: 1700010000,
        );
        try {
          expect(
            rt1
                .configureNativeStorage(
                  storageRootDir: sandbox,
                  dbPath: dbPath,
                  masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0x9C),
                )
                .success,
            isTrue,
          );
          expect(
            rt1.loadSettingsPreferences().lockScreenQuickPayEnabled,
            isFalse,
          );
          final SettingsPreferencesModel enabled =
              rt1.updateSettingsPreferences(lockScreenQuickPayEnabled: true);
          expect(enabled.lockScreenQuickPayEnabled, isTrue);
          rt1.lockAndWipeWebSession();
        } finally {
          await rt1.disposeAndDrain();
        }

        // Session 2: cold restart hydrates true -> toggles back to false
        final RustFfiRuntimeFacade rt2 = RustFfiRuntimeFacade.openVirtualForTest(
          initialUnix: 1700010300,
        );
        try {
          expect(
            rt2
                .configureNativeStorage(
                  storageRootDir: sandbox,
                  dbPath: dbPath,
                  masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0x9C),
                )
                .success,
            isTrue,
          );
          expect(
            rt2.loadSettingsPreferences().lockScreenQuickPayEnabled,
            isTrue,
          );
          final SettingsPreferencesModel disabled =
              rt2.updateSettingsPreferences(lockScreenQuickPayEnabled: false);
          expect(disabled.lockScreenQuickPayEnabled, isFalse);
          rt2.lockAndWipeWebSession();
        } finally {
          await rt2.disposeAndDrain();
        }

        // Session 3: cold restart hydrates false
        final RustFfiRuntimeFacade rt3 = RustFfiRuntimeFacade.openVirtualForTest(
          initialUnix: 1700010600,
        );
        try {
          expect(
            rt3
                .configureNativeStorage(
                  storageRootDir: sandbox,
                  dbPath: dbPath,
                  masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0x9C),
                )
                .success,
            isTrue,
          );
          expect(
            rt3.loadSettingsPreferences().lockScreenQuickPayEnabled,
            isFalse,
          );
        } finally {
          await rt3.disposeAndDrain();
        }

        // Ephemeral zero-vault locked LNURL helpers fail closed on invalid/SSRF targets
        final String dylibPath = Platform.environment['PCA_APP_RUNTIME_LIB_PATH'] ??
            '../../target/debug/app_runtime.dll';
        final LockedQuickInvoiceResult invalidRes =
            await RustFfiRuntimeFacade.requestLockedLnurlInvoiceZeroVault(
          dynamicLibraryPath: dylibPath,
          lud16: 'invalid-no-at-sign',
          amountSats: 500,
        );
        expect(invalidRes.success, isFalse);
        final bool badVerify =
            await RustFfiRuntimeFacade.verifyLockedLnurlPaymentZeroVault(
          dynamicLibraryPath: dylibPath,
          verifyUrl: 'http://127.0.0.1/lnurlp/verify/ssrf',
        );
        expect(badVerify, isFalse);
      },
    );

    test(
      'Sprint O live cdylib FFI parity: setBalanceDisplayInFiat persists true/false across cold restart & resolveLnurlPayPreview fails closed on invalid/SSRF targets',
      () async {
        final String sandbox = _allocateM21TestSandboxDir('sprint_o_wallet');
        final String dbPath = '$sandbox${Platform.pathSeparator}kijiji_vault.db';
        addTearDown(() {
          final Directory d = Directory(sandbox);
          if (d.existsSync()) {
            d.deleteSync(recursive: true);
          }
        });

        // Session 1: pre-vault fail-closed -> provision vault -> set true -> lock & persist
        final RustFfiRuntimeFacade rt1 = RustFfiRuntimeFacade.openVirtualForTest(
          initialUnix: 1700020000,
        );
        try {
          expect(
            rt1
                .configureNativeStorage(
                  storageRootDir: sandbox,
                  dbPath: dbPath,
                  masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0xA4),
                )
                .success,
            isTrue,
          );
          // Before a vault exists, setBalanceDisplayInFiat fails closed without mutating cached state
          expect(rt1.loadHomeSnapshot().balanceDisplayInFiat, isFalse);
          expect(rt1.setBalanceDisplayInFiat(true), isFalse);
          expect(rt1.loadHomeSnapshot().balanceDisplayInFiat, isFalse);

          // Provision Personal Vault -> setBalanceDisplayInFiat(true) persists to encrypted SQLite
          expect(rt1.provisionNativeAccount('246810')['status'], equals('ok'));
          expect(rt1.setBalanceDisplayInFiat(true), isTrue);
          expect(rt1.loadHomeSnapshot().balanceDisplayInFiat, isTrue);

          // SSRF / plaintext http LNURL preview fails closed
          final LnurlPayPreviewResult ssrfRes = await rt1.resolveLnurlPayPreview(
            'http://127.0.0.1/.well-known/lnurlp/attacker',
          );
          expect(ssrfRes.success, isFalse);
          rt1.lockAndWipeWebSession();
        } finally {
          await rt1.disposeAndDrain();
        }

        // Session 2: cold restart hydrates balanceDisplayInFiat == true -> flip back to false
        final RustFfiRuntimeFacade rt2 = RustFfiRuntimeFacade.openVirtualForTest(
          initialUnix: 1700020300,
        );
        try {
          expect(
            rt2
                .configureNativeStorage(
                  storageRootDir: sandbox,
                  dbPath: dbPath,
                  masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0xA4),
                )
                .success,
            isTrue,
          );
          expect(rt2.loadHomeSnapshot().balanceDisplayInFiat, isTrue);
          expect(rt2.setBalanceDisplayInFiat(false), isFalse);
          expect(rt2.loadHomeSnapshot().balanceDisplayInFiat, isFalse);
          rt2.lockAndWipeWebSession();
        } finally {
          await rt2.disposeAndDrain();
        }

        // Session 3: cold restart hydrates balanceDisplayInFiat == false
        final RustFfiRuntimeFacade rt3 = RustFfiRuntimeFacade.openVirtualForTest(
          initialUnix: 1700020600,
        );
        try {
          expect(
            rt3
                .configureNativeStorage(
                  storageRootDir: sandbox,
                  dbPath: dbPath,
                  masterStorageKeyBytes: _deterministicTestMsk(xorMask: 0xA4),
                )
                .success,
            isTrue,
          );
          expect(rt3.loadHomeSnapshot().balanceDisplayInFiat, isFalse);
        } finally {
          await rt3.disposeAndDrain();
        }
      },
    );
  });
}
