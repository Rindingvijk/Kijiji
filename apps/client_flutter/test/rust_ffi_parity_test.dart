// Real Rust `cdylib` <-> Flutter `dart:ffi` Host Parity Test (`ADR-0002` §7 #2, Phase 4 Slice 2).
//
// Loads the compiled native `app_runtime` shared library directly from `../../target/debug/`
// using pure `dart:ffi` (zero third-party Dart packages, 100% offline!) and executes real
// Rust `AppRuntime` security & custody transitions:
// 1. Native vault provisioning (`getrandom` CSPRNG) -> Decision A2 `WALLET_BACKUP_REQUIRED` block
// 2. 12-word retrieval -> wrong quiz rejected (`WALLET_BACKUP_REQUIRED`) -> valid 3-word quiz unlocks `Active`
// 3. Receive allowed -> Send & post-`Active` word re-export blocked (`PIN_LOCKED_COOLDOWN`)
// 4. `UnlockSpendPin` -> Send & word re-export allowed -> `+299s` still active -> `+301s` expires (`PIN_LOCKED_COOLDOWN`)
// 5. Web Companion surface: zero native seed custody (`KEYSTORE_UNAVAILABLE`), receive disabled
//    (`KEYSTORE_UNAVAILABLE`), `NIP-04` rejected (`RELAY_NIP04_FORBIDDEN`), `NIP-44` pairing succeeds,
//    `LockAndWipeSession` resets cleanly!

import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

typedef _AllocNative = Pointer<Uint8> Function(Size len);
typedef _AllocDart = Pointer<Uint8> Function(int len);
typedef _FreeBytesNative = Void Function(Pointer<Uint8> ptr, Size len);
typedef _FreeBytesDart = void Function(Pointer<Uint8> ptr, int len);
typedef _FreeStrNative = Void Function(Pointer<Uint8> ptr);
typedef _FreeStrDart = void Function(Pointer<Uint8> ptr);

typedef _NewVirtNative = Pointer<Void> Function(Uint8 isWeb, Int64 initUnix);
typedef _NewVirtDart = Pointer<Void> Function(int isWeb, int initUnix);
typedef _AdvClockNative = Int32 Function(Pointer<Void> handle, Int64 deltaSecs);
typedef _AdvClockDart = int Function(Pointer<Void> handle, int deltaSecs);
typedef _DropNative = Void Function(Pointer<Void> handle);
typedef _DropDart = void Function(Pointer<Void> handle);

typedef _ProvisionNative = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Pointer<Uint8> pin,
  Pointer<Uint8> trace,
);
typedef _ProvisionDart = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Pointer<Uint8> pin,
  Pointer<Uint8> trace,
);

typedef _GetWordsNative = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Pointer<Uint8> trace,
);
typedef _GetWordsDart = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Pointer<Uint8> trace,
);

typedef _QuizNative = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Size i0,
  Size i1,
  Size i2,
  Pointer<Uint8> w0,
  Pointer<Uint8> w1,
  Pointer<Uint8> w2,
  Pointer<Uint8> trace,
);
typedef _QuizDart = Pointer<Uint8> Function(
  Pointer<Void> handle,
  int i0,
  int i1,
  int i2,
  Pointer<Uint8> w0,
  Pointer<Uint8> w1,
  Pointer<Uint8> w2,
  Pointer<Uint8> trace,
);

typedef _DispatchNative = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Pointer<Uint8> cmdJson,
  Pointer<Uint8> trace,
);
typedef _DispatchDart = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Pointer<Uint8> cmdJson,
  Pointer<Uint8> trace,
);

class _RustRuntimeBridge {
  _RustRuntimeBridge(DynamicLibrary lib)
      : _alloc = lib.lookupFunction<_AllocNative, _AllocDart>('pca_runtime_alloc_bytes'),
        _freeBytes = lib.lookupFunction<_FreeBytesNative, _FreeBytesDart>('pca_runtime_free_bytes'),
        _freeStr = lib.lookupFunction<_FreeStrNative, _FreeStrDart>('pca_runtime_free_string'),
        _newVirt = lib.lookupFunction<_NewVirtNative, _NewVirtDart>('pca_runtime_new_with_virtual_clock'),
        _advClock = lib.lookupFunction<_AdvClockNative, _AdvClockDart>('pca_runtime_advance_virtual_clock'),
        _drop = lib.lookupFunction<_DropNative, _DropDart>('pca_runtime_drop'),
        _provision = lib.lookupFunction<_ProvisionNative, _ProvisionDart>('pca_runtime_provision_native'),
        _getWords = lib.lookupFunction<_GetWordsNative, _GetWordsDart>('pca_runtime_get_backup_words_json'),
        _quiz = lib.lookupFunction<_QuizNative, _QuizDart>('pca_runtime_complete_backup_quiz'),
        _dispatch = lib.lookupFunction<_DispatchNative, _DispatchDart>('pca_runtime_dispatch_json');

  final _AllocDart _alloc;
  final _FreeBytesDart _freeBytes;
  final _FreeStrDart _freeStr;
  final _NewVirtDart _newVirt;
  final _AdvClockDart _advClock;
  final _DropDart _drop;
  final _ProvisionDart _provision;
  final _GetWordsDart _getWords;
  final _QuizDart _quiz;
  final _DispatchDart _dispatch;

  static DynamicLibrary loadWorkspaceLibrary() {
    final String fileName;
    if (Platform.isWindows) {
      fileName = 'app_runtime.dll';
    } else if (Platform.isMacOS) {
      fileName = 'libapp_runtime.dylib';
    } else {
      fileName = 'libapp_runtime.so';
    }
    final candidates = <String>[
      '../../target/debug/$fileName',
      'target/debug/$fileName',
    ];
    for (final path in candidates) {
      final f = File(path);
      if (f.existsSync()) {
        return DynamicLibrary.open(f.absolute.path);
      }
    }
    throw StateError(
      'Compiled Rust cdylib $fileName not found (run `cargo build -p app-runtime --features test-ffi-harness`)',
    );
  }

  T _withCString<T>(String input, T Function(Pointer<Uint8>) fn) {
    final encoded = utf8.encode(input);
    final len = encoded.length + 1;
    final ptr = _alloc(len);
    if (ptr == nullptr) {
      throw StateError('pca_runtime_alloc_bytes returned nullptr');
    }
    try {
      final buf = ptr.asTypedList(len);
      buf.setRange(0, encoded.length, encoded);
      buf[encoded.length] = 0;
      return fn(ptr);
    } finally {
      _freeBytes(ptr, len);
    }
  }

  Map<String, dynamic> _readAndFreeJson(Pointer<Uint8> ptr) {
    if (ptr == nullptr) {
      throw StateError('FFI returned null JSON pointer');
    }
    try {
      final bytes = <int>[];
      var offset = 0;
      while (true) {
        final b = (ptr + offset).value;
        if (b == 0) {
          break;
        }
        bytes.add(b);
        offset++;
      }
      return jsonDecode(utf8.decode(bytes)) as Map<String, dynamic>;
    } finally {
      _freeStr(ptr);
    }
  }

  Pointer<Void> newVirtual({required bool isWeb, required int initialUnix}) {
    final handle = _newVirt(isWeb ? 1 : 0, initialUnix);
    expect(handle, isNot(equals(nullptr)));
    return handle;
  }

  void advanceClock(Pointer<Void> handle, int deltaSecs) {
    expect(_advClock(handle, deltaSecs), equals(1));
  }

  void dropHandle(Pointer<Void> handle) => _drop(handle);

  Map<String, dynamic> provisionNative(Pointer<Void> handle, String pin, String trace) {
    return _withCString(
      pin,
      (pPtr) => _withCString(
        trace,
        (tPtr) => _readAndFreeJson(_provision(handle, pPtr, tPtr)),
      ),
    );
  }

  Map<String, dynamic> getBackupWords(Pointer<Void> handle, String trace) {
    return _withCString(trace, (tPtr) => _readAndFreeJson(_getWords(handle, tPtr)));
  }

  Map<String, dynamic> completeBackupQuiz(
    Pointer<Void> handle,
    List<int> idx,
    List<String> words,
    String trace,
  ) {
    return _withCString(
      words[0],
      (w0) => _withCString(
        words[1],
        (w1) => _withCString(
          words[2],
          (w2) => _withCString(
            trace,
            (tPtr) => _readAndFreeJson(_quiz(handle, idx[0], idx[1], idx[2], w0, w1, w2, tPtr)),
          ),
        ),
      ),
    );
  }

  Map<String, dynamic> dispatch(Pointer<Void> handle, Map<String, dynamic> cmd, String trace) {
    final encodedCmd = jsonEncode(cmd);
    return _withCString(
      encodedCmd,
      (cPtr) => _withCString(
        trace,
        (tPtr) => _readAndFreeJson(_dispatch(handle, cPtr, tPtr)),
      ),
    );
  }
}

void main() {
  late _RustRuntimeBridge bridge;

  setUpAll(() {
    bridge = _RustRuntimeBridge(_RustRuntimeBridge.loadWorkspaceLibrary());
  });

  test('Native Rust cdylib FFI parity: Decision A2 backup quiz + Spend PIN 299s/301s expiry + PIN-gated word export', () {
    final handle = bridge.newVirtual(isWeb: false, initialUnix: 1700000000);
    try {
      // 1. Provision separated native vault (real OS CSPRNG + Rust core-custody)
      final prov = bridge.provisionNative(handle, '246810', 'ffi-t-prov');
      expect(prov['status'], equals('ok'));
      expect((prov['message'] as String).length, equals(64));

      // 2. Decision A2: Receive blocked until 12-word + 3-word quiz completes!
      final recvBlocked = bridge.dispatch(
        handle,
        {'command': 'request_receive_invoice', 'amount_sats': 1000},
        'ffi-t-recv-blk',
      );
      expect(recvBlocked['status'], equals('err'));
      expect((recvBlocked['error'] as Map<String, dynamic>)['code'], equals('WALLET_BACKUP_REQUIRED'));

      // 3. Fetch 12 words during LockedUnbacked onboarding -> wrong quiz fails -> valid quiz unlocks Active!
      final wordsResp = bridge.getBackupWords(handle, 'ffi-t-words-1');
      expect(wordsResp['status'], equals('ok'));
      final words = (wordsResp['words'] as List<dynamic>).cast<String>();
      expect(words.length, equals(12));

      final badQuiz = bridge.completeBackupQuiz(
        handle,
        [0, 5, 11],
        ['wrongword', words[5], words[11]],
        'ffi-t-quiz-bad',
      );
      expect(badQuiz['status'], equals('err'));
      expect((badQuiz['error'] as Map<String, dynamic>)['code'], equals('WALLET_BACKUP_REQUIRED'));

      final okQuiz = bridge.completeBackupQuiz(
        handle,
        [0, 5, 11],
        [words[0], words[5], words[11]],
        'ffi-t-quiz-ok',
      );
      expect(okQuiz['status'], equals('ok'));
      expect(okQuiz['message'], equals('Active'));

      // 4. Receive now allowed; Send & re-exporting words blocked until Spend PIN unlocked (`SEC-P4S1-08`)!
      final recvOk = bridge.dispatch(
        handle,
        {'command': 'request_receive_invoice', 'amount_sats': 1000},
        'ffi-t-recv-ok',
      );
      expect(recvOk['status'], equals('ok'));

      final sendBlocked = bridge.dispatch(
        handle,
        {'command': 'request_send_payment', 'amount_sats': 500},
        'ffi-t-send-blk',
      );
      expect(sendBlocked['status'], equals('err'));
      expect((sendBlocked['error'] as Map<String, dynamic>)['code'], equals('PIN_LOCKED_COOLDOWN'));

      final wordsLocked = bridge.getBackupWords(handle, 'ffi-t-words-locked');
      expect(wordsLocked['status'], equals('err'));
      expect((wordsLocked['error'] as Map<String, dynamic>)['code'], equals('PIN_LOCKED_COOLDOWN'));

      // 5. Unlock Spend PIN -> Send & word re-export allowed -> `+299s` still active -> `+2s` (`+301s`) expires!
      final pinOk = bridge.dispatch(
        handle,
        {'command': 'unlock_spend_pin', 'pin': '246810'},
        'ffi-t-pin-ok',
      );
      expect(pinOk['status'], equals('ok'));

      final wordsUnlocked = bridge.getBackupWords(handle, 'ffi-t-words-unlocked');
      expect(wordsUnlocked['status'], equals('ok'));
      expect((wordsUnlocked['words'] as List<dynamic>).length, equals(12));

      bridge.advanceClock(handle, 299);
      final sendStillOk = bridge.dispatch(
        handle,
        {'command': 'request_send_payment', 'amount_sats': 500},
        'ffi-t-send-299',
      );
      expect(sendStillOk['status'], equals('ok'));

      bridge.advanceClock(handle, 2);
      final sendExpired = bridge.dispatch(
        handle,
        {'command': 'request_send_payment', 'amount_sats': 500},
        'ffi-t-send-exp',
      );
      expect(sendExpired['status'], equals('err'));
      expect((sendExpired['error'] as Map<String, dynamic>)['code'], equals('PIN_LOCKED_COOLDOWN'));
    } finally {
      bridge.dropHandle(handle);
    }
  });

  test('Web Companion Rust cdylib FFI parity: zero seed custody + receive blocked + NIP-04 rejected + NIP-44 paired + lock_and_wipe', () {
    final handle = bridge.newVirtual(isWeb: true, initialUnix: 1700000000);
    try {
      // Zero native seed custody on Web (`OQ-008` / `DAG-04`)
      final webProv = bridge.provisionNative(handle, '246810', 'ffi-t-web-prov');
      expect(webProv['status'], equals('err'));
      expect((webProv['error'] as Map<String, dynamic>)['code'], equals('KEYSTORE_UNAVAILABLE'));

      // Web receive strictly blocked (`KEYSTORE_UNAVAILABLE`)
      final webRecv = bridge.dispatch(
        handle,
        {'command': 'request_receive_invoice', 'amount_sats': 500},
        'ffi-t-web-recv',
      );
      expect(webRecv['status'], equals('err'));
      expect((webRecv['error'] as Map<String, dynamic>)['code'], equals('KEYSTORE_UNAVAILABLE'));

      // Legacy NIP-04 strictly rejected (`NEG-01`)
      final nip04 = bridge.dispatch(
        handle,
        {'command': 'pair_web_nip46', 'encryption_scheme': 'nip04'},
        'ffi-t-web-nip04',
      );
      expect(nip04['status'], equals('err'));
      expect((nip04['error'] as Map<String, dynamic>)['code'], equals('RELAY_NIP04_FORBIDDEN'));

      // NIP-44 pairing succeeds
      final nip44 = bridge.dispatch(
        handle,
        {'command': 'pair_web_nip46', 'encryption_scheme': 'nip44'},
        'ffi-t-web-nip44',
      );
      expect(nip44['status'], equals('ok'));
      expect(nip44['message'], equals('Nip46MobileCompanion'));

      // Lock & wipe succeeds
      final wipe = bridge.dispatch(
        handle,
        {'command': 'lock_and_wipe_session'},
        'ffi-t-web-wipe',
      );
      expect(wipe['status'], equals('ok'));
      expect(wipe['message'], equals('session-wiped'));
    } finally {
      bridge.dropHandle(handle);
    }
  });
}
