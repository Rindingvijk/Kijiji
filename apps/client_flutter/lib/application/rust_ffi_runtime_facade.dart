/// Tier-2 Live Rust `cdylib` (`crates/app-runtime`) FFI Implementation of `AppRuntimeFacade`.
///
/// Strictly localized inside Tier-2 `lib/application/**` so Tier-3 `lib/presentation/**`
/// retains ZERO direct `dart:ffi` or Tier-1 security imports (`DAG-03`).
///
/// Every native custody, Decision A2 backup quiz, NIP-49 export, Spend PIN, Spark receive
/// invoice, Spark/Lightning/L1 outbound payment, BIP-340 Schnorr Townsquare post, NIP-70
/// Scope Firewall check, Decision A1 Merchant POS / Staff Delegation, duplicate guard
/// (`NEG-07`), and session wipe executes inside compiled Rust `crates/app-runtime` +
/// `crates/core-custody` + `crates/adapter-wallet-spark` + `crates/core-protocol-engine`.

import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show visibleForTesting;

import '../core/security/native_security_channels.dart'
    show KeystoreVaultChannel, ScreenSecurityChannel;
import '../core/security/security_guards.dart';
import 'app_runtime_facade.dart';
import 'runtime_bootstrap.dart'
    show NativeStorageInitResult, applyCompileTimeSparkApiKeyIfNeeded;

export 'runtime_bootstrap.dart' show NativeStorageInitResult;

typedef _AllocNative = Pointer<Uint8> Function(Size len);
typedef _AllocDart = Pointer<Uint8> Function(int len);
typedef _FreeBytesNative = Void Function(Pointer<Uint8> ptr, Size len);
typedef _FreeBytesDart = void Function(Pointer<Uint8> ptr, int len);
typedef _FreeStrNative = Void Function(Pointer<Uint8> ptr);
typedef _FreeStrDart = void Function(Pointer<Uint8> ptr);

typedef _NewProdNative = Pointer<Void> Function(Uint8 isWeb);
typedef _NewProdDart = Pointer<Void> Function(int isWeb);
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

typedef _ShopQuizNative = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Pointer<Uint8> indicesJson,
  Pointer<Uint8> wordsJson,
  Pointer<Uint8> trace,
);
typedef _ShopQuizDart = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Pointer<Uint8> indicesJson,
  Pointer<Uint8> wordsJson,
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

typedef _WalletSnapNative = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Pointer<Uint8> trace,
);
typedef _WalletSnapDart = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Pointer<Uint8> trace,
);

typedef _QueryTownsquareNative = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Pointer<Uint8> scope,
  Pointer<Uint8> trace,
);
typedef _QueryTownsquareDart = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Pointer<Uint8> scope,
  Pointer<Uint8> trace,
);

typedef _QueryProfileStateNative = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Pointer<Uint8> trace,
);
typedef _QueryProfileStateDart = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Pointer<Uint8> trace,
);

typedef _QueryPrivateDmsNative = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Pointer<Uint8> trace,
);
typedef _QueryPrivateDmsDart = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Pointer<Uint8> trace,
);

typedef _QueryMarketListingsNative = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Pointer<Uint8> trace,
);
typedef _QueryMarketListingsDart = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Pointer<Uint8> trace,
);

typedef _CreditTestNative = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Pointer<Uint8> idemKey,
  Pointer<Uint8> label,
  Uint64 amountSats,
  Pointer<Uint8> trace,
);
typedef _CreditTestDart = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Pointer<Uint8> idemKey,
  Pointer<Uint8> label,
  int amountSats,
  Pointer<Uint8> trace,
);

typedef _SetSettlementModeNative = Pointer<Uint8> Function(
  Pointer<Void> handle,
  Uint8 mode,
  Pointer<Uint8> trace,
);
typedef _SetSettlementModeDart = Pointer<Uint8> Function(
  Pointer<Void> handle,
  int mode,
  Pointer<Uint8> trace,
);

/// Low-level C-ABI binding wrapper for `crates/app-runtime` `cdylib`.
class RustAppRuntimeLibrary {
  RustAppRuntimeLibrary(this._lib)
      : _alloc =
            _lib.lookupFunction<_AllocNative, _AllocDart>('pca_runtime_alloc_bytes'),
        _freeBytes = _lib.lookupFunction<_FreeBytesNative, _FreeBytesDart>(
          'pca_runtime_free_bytes',
        ),
        _freeStr = _lib.lookupFunction<_FreeStrNative, _FreeStrDart>(
          'pca_runtime_free_string',
        ),
        _newProd =
            _lib.lookupFunction<_NewProdNative, _NewProdDart>('pca_runtime_new'),
        _drop =
            _lib.lookupFunction<_DropNative, _DropDart>('pca_runtime_drop'),
        _provision = _lib.lookupFunction<_ProvisionNative, _ProvisionDart>(
          'pca_runtime_provision_native',
        ),
        _getWords = _lib.lookupFunction<_GetWordsNative, _GetWordsDart>(
          'pca_runtime_get_backup_words_json',
        ),
        _quiz = _lib.lookupFunction<_QuizNative, _QuizDart>(
          'pca_runtime_complete_backup_quiz',
        ),
        _dispatch = _lib.lookupFunction<_DispatchNative, _DispatchDart>(
          'pca_runtime_dispatch_json',
        ),
        _walletSnap = _lib.lookupFunction<_WalletSnapNative, _WalletSnapDart>(
          'pca_runtime_query_wallet_snapshot_json',
        );

  final DynamicLibrary _lib;
  final _AllocDart _alloc;
  final _FreeBytesDart _freeBytes;
  final _FreeStrDart _freeStr;
  final _NewProdDart _newProd;
  final _DropDart _drop;
  final _ProvisionDart _provision;
  final _GetWordsDart _getWords;
  final _QuizDart _quiz;
  final _DispatchDart _dispatch;
  final _WalletSnapDart _walletSnap;

  _NewVirtDart? _cachedNewVirt;
  _AdvClockDart? _cachedAdvClock;
  _CreditTestDart? _cachedCreditTest;
  _SetSettlementModeDart? _cachedSetSettlementMode;
  _QueryTownsquareDart? _cachedQueryTownsquare;
  _QueryProfileStateDart? _cachedQueryProfileState;
  _QueryPrivateDmsDart? _cachedQueryPrivateDms;
  _QueryMarketListingsDart? _cachedQueryMarketListings;
  _ProvisionDart? _cachedProvisionShop;
  _GetWordsDart? _cachedGetShopWords;
  _ShopQuizDart? _cachedShopQuiz;

  @visibleForTesting
  static String resolveWorkspaceDebugLibraryPath() {
    final String fileName;
    if (Platform.isWindows) {
      fileName = 'app_runtime.dll';
    } else if (Platform.isMacOS) {
      fileName = 'libapp_runtime.dylib';
    } else {
      fileName = 'libapp_runtime.so';
    }
    const List<String> candidates = <String>[
      '../../target/debug/',
      'target/debug/',
    ];
    for (final String dir in candidates) {
      final File f = File('$dir$fileName');
      if (f.existsSync()) {
        return f.absolute.path;
      }
    }
    throw StateError(
      'Compiled Rust cdylib $fileName not found '
      '(run `cargo build -p app-runtime --features test-ffi-harness --offline`)',
    );
  }

  @visibleForTesting
  static DynamicLibrary openWorkspaceDebugLibrary() {
    return DynamicLibrary.open(resolveWorkspaceDebugLibraryPath());
  }

  T _withCString<T>(String input, T Function(Pointer<Uint8>) fn) {
    final List<int> encoded = utf8.encode(input);
    try {
      if (encoded.contains(0)) {
        throw ArgumentError('FFI C-string input must not contain NUL bytes');
      }
      final int len = encoded.length + 1;
      final Pointer<Uint8> ptr = _alloc(len);
      if (ptr == nullptr) {
        throw StateError('pca_runtime_alloc_bytes returned nullptr');
      }
      try {
        final List<int> buf = ptr.asTypedList(len);
        buf.setRange(0, encoded.length, encoded);
        buf[encoded.length] = 0;
        return fn(ptr);
      } finally {
        final List<int> buf = ptr.asTypedList(len);
        buf.fillRange(0, len, 0);
        _freeBytes(ptr, len);
      }
    } finally {
      encoded.fillRange(0, encoded.length, 0);
    }
  }

  Map<String, dynamic> _readAndFreeJson(Pointer<Uint8> ptr) {
    if (ptr == nullptr) {
      throw StateError('Rust FFI returned null JSON pointer');
    }
    final List<int> bytes = <int>[];
    try {
      int offset = 0;
      while (true) {
        final int b = (ptr + offset).value;
        if (b == 0) {
          break;
        }
        bytes.add(b);
        offset++;
      }
      return jsonDecode(utf8.decode(bytes)) as Map<String, dynamic>;
    } finally {
      bytes.fillRange(0, bytes.length, 0);
      _freeStr(ptr);
    }
  }

  Pointer<Void> newProduction({required bool isWeb}) {
    final Pointer<Void> handle = _newProd(isWeb ? 1 : 0);
    if (handle == nullptr) {
      throw StateError('pca_runtime_new returned nullptr');
    }
    return handle;
  }

  /// Test-harness-only virtual clock constructor (`test-ffi-harness` feature).
  @visibleForTesting
  Pointer<Void> newVirtual({required bool isWeb, required int initialUnix}) {
    _cachedNewVirt ??= _lib.lookupFunction<_NewVirtNative, _NewVirtDart>(
      'pca_runtime_new_with_virtual_clock',
    );
    final Pointer<Void> handle = _cachedNewVirt!(isWeb ? 1 : 0, initialUnix);
    if (handle == nullptr) {
      throw StateError('pca_runtime_new_with_virtual_clock returned nullptr');
    }
    return handle;
  }

  /// Test-harness-only virtual clock advance (`test-ffi-harness` feature).
  @visibleForTesting
  int advanceClock(Pointer<Void> handle, int deltaSecs) {
    _cachedAdvClock ??= _lib.lookupFunction<_AdvClockNative, _AdvClockDart>(
      'pca_runtime_advance_virtual_clock',
    );
    return _cachedAdvClock!(handle, deltaSecs);
  }

  /// Test-harness-only settled incoming receive credit (`test-ffi-harness` feature).
  @visibleForTesting
  Map<String, dynamic> creditSettledReceiveForTest(
    Pointer<Void> handle,
    String idempotencyKey,
    String label,
    int amountSats,
    String trace,
  ) {
    if (amountSats <= 0) {
      throw ArgumentError.value(amountSats, 'amountSats', 'must be > 0');
    }
    _cachedCreditTest ??=
        _lib.lookupFunction<_CreditTestNative, _CreditTestDart>(
      'pca_runtime_credit_settled_receive_for_test',
    );
    return _withCString(
      idempotencyKey,
      (Pointer<Uint8> kPtr) => _withCString(
        label,
        (Pointer<Uint8> lPtr) => _withCString(
          trace,
          (Pointer<Uint8> tPtr) => _readAndFreeJson(
            _cachedCreditTest!(handle, kPtr, lPtr, amountSats, tPtr),
          ),
        ),
      ),
    );
  }

  /// Test-harness-only settlement mode setter (`test-ffi-harness` feature).
  /// `0 = Immediate`, `1 = PendingThenSettle`, `2 = PendingThenFail`.
  @visibleForTesting
  Map<String, dynamic> setSettlementModeForTest(
    Pointer<Void> handle,
    int mode,
    String trace,
  ) {
    if (mode < 0 || mode > 255) {
      throw ArgumentError.value(mode, 'mode', 'must fit in u8 (0..255)');
    }
    _cachedSetSettlementMode ??= _lib
        .lookupFunction<_SetSettlementModeNative, _SetSettlementModeDart>(
      'pca_runtime_set_settlement_mode_for_test',
    );
    return _withCString(
      trace,
      (Pointer<Uint8> tPtr) => _readAndFreeJson(
        _cachedSetSettlementMode!(handle, mode, tPtr),
      ),
    );
  }

  void dropHandle(Pointer<Void> handle) => _drop(handle);

  Map<String, dynamic> provisionNative(
    Pointer<Void> handle,
    String pin,
    String trace,
  ) {
    return _withCString(
      pin,
      (Pointer<Uint8> pPtr) => _withCString(
        trace,
        (Pointer<Uint8> tPtr) => _readAndFreeJson(_provision(handle, pPtr, tPtr)),
      ),
    );
  }

  Map<String, dynamic> getBackupWords(Pointer<Void> handle, String trace) {
    return _withCString(
      trace,
      (Pointer<Uint8> tPtr) => _readAndFreeJson(_getWords(handle, tPtr)),
    );
  }

  Map<String, dynamic> completeBackupQuiz(
    Pointer<Void> handle,
    List<int> idx,
    List<String> words,
    String trace,
  ) {
    return _withCString(
      words[0],
      (Pointer<Uint8> w0) => _withCString(
        words[1],
        (Pointer<Uint8> w1) => _withCString(
          words[2],
          (Pointer<Uint8> w2) => _withCString(
            trace,
            (Pointer<Uint8> tPtr) => _readAndFreeJson(
              _quiz(handle, idx[0], idx[1], idx[2], w0, w1, w2, tPtr),
            ),
          ),
        ),
      ),
    );
  }

  /// Provisions the independent Shop vault (`pca_runtime_provision_shop`).
  Map<String, dynamic> provisionShop(
    Pointer<Void> handle,
    String initialShopPin,
    String trace,
  ) {
    _cachedProvisionShop ??= _lib.lookupFunction<_ProvisionNative, _ProvisionDart>(
      'pca_runtime_provision_shop',
    );
    return _withCString(
      initialShopPin,
      (Pointer<Uint8> pPtr) => _withCString(
        trace,
        (Pointer<Uint8> tPtr) =>
            _readAndFreeJson(_cachedProvisionShop!(handle, pPtr, tPtr)),
      ),
    );
  }

  /// Retrieves the independent Shop vault's 12 recovery words (`pca_runtime_get_shop_backup_words_json`).
  Map<String, dynamic> getShopBackupWords(Pointer<Void> handle, String trace) {
    _cachedGetShopWords ??= _lib.lookupFunction<_GetWordsNative, _GetWordsDart>(
      'pca_runtime_get_shop_backup_words_json',
    );
    return _withCString(
      trace,
      (Pointer<Uint8> tPtr) =>
          _readAndFreeJson(_cachedGetShopWords!(handle, tPtr)),
    );
  }

  /// Completes Decision A2 3-word quiz for the independent Shop vault (`pca_runtime_complete_shop_backup_quiz`).
  Map<String, dynamic> completeShopBackupQuiz(
    Pointer<Void> handle,
    List<int> idx,
    List<String> words,
    String trace,
  ) {
    _cachedShopQuiz ??= _lib.lookupFunction<_ShopQuizNative, _ShopQuizDart>(
      'pca_runtime_complete_shop_backup_quiz',
    );
    final String indicesJson = jsonEncode(idx);
    final String wordsJson = jsonEncode(words);
    return _withCString(
      indicesJson,
      (Pointer<Uint8> iPtr) => _withCString(
        wordsJson,
        (Pointer<Uint8> wPtr) => _withCString(
          trace,
          (Pointer<Uint8> tPtr) =>
              _readAndFreeJson(_cachedShopQuiz!(handle, iPtr, wPtr, tPtr)),
        ),
      ),
    );
  }

  Map<String, dynamic> dispatch(
    Pointer<Void> handle,
    Map<String, dynamic> cmd,
    String trace,
  ) {
    final String encoded = jsonEncode(cmd);
    return _withCString(
      encoded,
      (Pointer<Uint8> cPtr) => _withCString(
        trace,
        (Pointer<Uint8> tPtr) => _readAndFreeJson(_dispatch(handle, cPtr, tPtr)),
      ),
    );
  }

  /// Dispatches a mutable UTF-8 JSON command buffer directly through `pca_runtime_dispatch_json`
  /// with ZERO intermediate Dart `String` allocation (`SEC-M21-03`, `0` new C-ABI exports).
  ///
  /// Unconditionally zeroizes BOTH the native FFI buffer (before `pca_runtime_free_bytes`)
  /// AND [cmdUtf8] in `finally` on both `Ok` and `Err`.
  Map<String, dynamic> dispatchUtf8Bytes(
    Pointer<Void> handle,
    Uint8List cmdUtf8,
    String traceId,
  ) {
    try {
      for (int i = 0; i < cmdUtf8.length; i++) {
        if (cmdUtf8[i] == 0) {
          throw ArgumentError('FFI UTF-8 command bytes must not contain NUL');
        }
      }
      final int len = cmdUtf8.length + 1;
      final Pointer<Uint8> cPtr = _alloc(len);
      if (cPtr == nullptr) {
        throw StateError('pca_runtime_alloc_bytes returned nullptr');
      }
      try {
        final Uint8List nativeBuf = cPtr.asTypedList(len);
        nativeBuf.setRange(0, cmdUtf8.length, cmdUtf8);
        nativeBuf[cmdUtf8.length] = 0;
        return _withCString(
          traceId,
          (Pointer<Uint8> tPtr) =>
              _readAndFreeJson(_dispatch(handle, cPtr, tPtr)),
        );
      } finally {
        final Uint8List nativeBuf = cPtr.asTypedList(len);
        nativeBuf.fillRange(0, len, 0);
        _freeBytes(cPtr, len);
      }
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(cmdUtf8);
    }
  }

  Map<String, dynamic> queryWalletSnapshot(Pointer<Void> handle, String trace) {
    return _withCString(
      trace,
      (Pointer<Uint8> tPtr) => _readAndFreeJson(_walletSnap(handle, tPtr)),
    );
  }

  /// Queries live Rust-signed Townsquare Nostr events for `"local_community"` or `"public_international"`.
  Map<String, dynamic> queryTownsquareFeed(
    Pointer<Void> handle,
    String scopeWire,
    String trace,
  ) {
    _cachedQueryTownsquare ??= _lib
        .lookupFunction<_QueryTownsquareNative, _QueryTownsquareDart>(
      'pca_runtime_query_townsquare_feed_json',
    );
    return _withCString(
      scopeWire,
      (Pointer<Uint8> sPtr) => _withCString(
        trace,
        (Pointer<Uint8> tPtr) => _readAndFreeJson(
          _cachedQueryTownsquare!(handle, sPtr, tPtr),
        ),
      ),
    );
  }

  /// Queries live Slice 5 Personal/Shop profile state & multi-community state (`pca_runtime_query_profile_state_json`).
  Map<String, dynamic> queryProfileState(Pointer<Void> handle, String trace) {
    _cachedQueryProfileState ??= _lib
        .lookupFunction<_QueryProfileStateNative, _QueryProfileStateDart>(
      'pca_runtime_query_profile_state_json',
    );
    return _withCString(
      trace,
      (Pointer<Uint8> tPtr) => _readAndFreeJson(
        _cachedQueryProfileState!(handle, tPtr),
      ),
    );
  }

  /// Queries live Slice 5 NIP-17 private DM threads (`pca_runtime_query_private_dms_json`).
  Map<String, dynamic> queryPrivateDms(Pointer<Void> handle, String trace) {
    _cachedQueryPrivateDms ??= _lib
        .lookupFunction<_QueryPrivateDmsNative, _QueryPrivateDmsDart>(
      'pca_runtime_query_private_dms_json',
    );
    return _withCString(
      trace,
      (Pointer<Uint8> tPtr) => _readAndFreeJson(
        _cachedQueryPrivateDms!(handle, tPtr),
      ),
    );
  }

  /// Queries live active-community NIP-99 (`kind: 30402`) Market Listings
  /// (`pca_runtime_query_market_listings_json` — 9th production C-ABI export).
  Map<String, dynamic> queryMarketListings(Pointer<Void> handle, String trace) {
    _cachedQueryMarketListings ??= _lib
        .lookupFunction<_QueryMarketListingsNative, _QueryMarketListingsDart>(
      'pca_runtime_query_market_listings_json',
    );
    return _withCString(
      trace,
      (Pointer<Uint8> tPtr) => _readAndFreeJson(
        _cachedQueryMarketListings!(handle, tPtr),
      ),
    );
  }
}

/// Top-level worker Isolate entrypoint executing live network FFI commands off
/// the Flutter UI thread (`ARCH-M2S2-001` §2, `SEC-M22-SPEC-04`).
///
/// Loads each native `cdylib` once, materializes zero-copy [TransferableTypedData]
/// into a mutable `Uint8List`, invokes `pca_runtime_dispatch_json` via
/// [RustAppRuntimeLibrary.dispatchUtf8Bytes], and unconditionally wipes `cmdBytes`
/// in `finally`.
Future<void> _rustFfiWorkerEntry(SendPort mainPort) async {
  final ReceivePort workerPort = ReceivePort();
  mainPort.send(workerPort.sendPort);
  final Map<String, RustAppRuntimeLibrary> loadedLibs =
      <String, RustAppRuntimeLibrary>{};
  await for (final dynamic message in workerPort) {
    if (message == null) {
      workerPort.close();
      break;
    }
    if (message is! List<Object?> || message.length != 5) {
      continue;
    }
    final SendPort replyPort = message[0]! as SendPort;
    final int handleAddress = message[1]! as int;
    final String dylibPath = message[2]! as String;
    final TransferableTypedData payload = message[3]! as TransferableTypedData;
    final String traceId = message[4]! as String;
    final Uint8List cmdBytes = payload.materialize().asUint8List();
    try {
      final RustAppRuntimeLibrary lib = loadedLibs.putIfAbsent(
        dylibPath,
        () => RustAppRuntimeLibrary(DynamicLibrary.open(dylibPath)),
      );
      final Map<String, dynamic> resp = lib.dispatchUtf8Bytes(
        Pointer<Void>.fromAddress(handleAddress),
        cmdBytes,
        traceId,
      );
      replyPort.send(<String, Object?>{'ok': resp});
    } on Object catch (err) {
      replyPort.send(<String, Object?>{'err': err.toString()});
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(cmdBytes);
    }
  }
}

class _RustFfiWorkerIsolate {
  _RustFfiWorkerIsolate._(this._isolate, this._workerSendPort);

  final Isolate _isolate;
  final SendPort _workerSendPort;
  bool _closed = false;

  static Future<_RustFfiWorkerIsolate> spawn() async {
    final ReceivePort initPort = ReceivePort();
    try {
      final Isolate isolate = await Isolate.spawn<SendPort>(
        _rustFfiWorkerEntry,
        initPort.sendPort,
        debugName: 'kijiji-rust-ffi-worker',
      );
      final Object? first = await initPort.first;
      if (first is! SendPort) {
        isolate.kill(priority: Isolate.immediate);
        throw StateError('Worker isolate failed to return SendPort');
      }
      return _RustFfiWorkerIsolate._(isolate, first);
    } finally {
      initPort.close();
    }
  }

  Future<Map<String, dynamic>> dispatchUtf8Bytes({
    required int handleAddress,
    required String dylibPath,
    required TransferableTypedData payload,
    required String traceId,
  }) async {
    if (_closed) {
      throw StateError('RustFfiWorkerIsolate has been shut down');
    }
    final ReceivePort replyPort = ReceivePort();
    try {
      _workerSendPort.send(<Object?>[
        replyPort.sendPort,
        handleAddress,
        dylibPath,
        payload,
        traceId,
      ]);
      final Object? rawReply = await replyPort.first;
      if (rawReply is Map<Object?, Object?>) {
        final Object? ok = rawReply['ok'];
        if (ok is Map<Object?, Object?>) {
          return Map<String, dynamic>.from(ok);
        }
        final Object? err = rawReply['err'];
        throw StateError('Worker FFI dispatch error: ${err ?? 'unknown'}');
      }
      throw StateError('Worker FFI returned malformed reply');
    } finally {
      replyPort.close();
    }
  }

  Future<void> shutdown() async {
    if (_closed) return;
    _closed = true;
    try {
      _workerSendPort.send(null);
    } on Object {
      // Ignore if isolate already exited.
    }
    _isolate.kill(priority: Isolate.beforeNextEvent);
  }
}

/// Wrapper enforcing `_inFlightFfiOps` / `_disposing` UAF barrier across 100% of
/// synchronous `RustAppRuntimeLibrary` calls (`SEC-M22-SPEC-04`).
class _GuardedSyncLibrary {
  const _GuardedSyncLibrary(this._inner, this._runGuarded);

  final RustAppRuntimeLibrary _inner;
  final T Function<T>(T Function() body) _runGuarded;

  int advanceClock(Pointer<Void> handle, int deltaSecs) =>
      _runGuarded<int>(() => _inner.advanceClock(handle, deltaSecs));

  Map<String, dynamic> creditSettledReceiveForTest(
    Pointer<Void> handle,
    String idempotencyKey,
    String label,
    int amountSats,
    String trace,
  ) =>
      _runGuarded<Map<String, dynamic>>(
        () => _inner.creditSettledReceiveForTest(
          handle,
          idempotencyKey,
          label,
          amountSats,
          trace,
        ),
      );

  Map<String, dynamic> setSettlementModeForTest(
    Pointer<Void> handle,
    int mode,
    String trace,
  ) =>
      _runGuarded<Map<String, dynamic>>(
        () => _inner.setSettlementModeForTest(handle, mode, trace),
      );

  Map<String, dynamic> provisionNative(
    Pointer<Void> handle,
    String pin,
    String trace,
  ) =>
      _runGuarded<Map<String, dynamic>>(
        () => _inner.provisionNative(handle, pin, trace),
      );

  Map<String, dynamic> getBackupWords(Pointer<Void> handle, String trace) =>
      _runGuarded<Map<String, dynamic>>(
        () => _inner.getBackupWords(handle, trace),
      );

  Map<String, dynamic> completeBackupQuiz(
    Pointer<Void> handle,
    List<int> idx,
    List<String> words,
    String trace,
  ) =>
      _runGuarded<Map<String, dynamic>>(
        () => _inner.completeBackupQuiz(handle, idx, words, trace),
      );

  Map<String, dynamic> provisionShop(
    Pointer<Void> handle,
    String initialShopPin,
    String trace,
  ) =>
      _runGuarded<Map<String, dynamic>>(
        () => _inner.provisionShop(handle, initialShopPin, trace),
      );

  Map<String, dynamic> getShopBackupWords(Pointer<Void> handle, String trace) =>
      _runGuarded<Map<String, dynamic>>(
        () => _inner.getShopBackupWords(handle, trace),
      );

  Map<String, dynamic> completeShopBackupQuiz(
    Pointer<Void> handle,
    List<int> idx,
    List<String> words,
    String trace,
  ) =>
      _runGuarded<Map<String, dynamic>>(
        () => _inner.completeShopBackupQuiz(handle, idx, words, trace),
      );

  Map<String, dynamic> dispatch(
    Pointer<Void> handle,
    Map<String, dynamic> cmd,
    String trace,
  ) =>
      _runGuarded<Map<String, dynamic>>(
        () => _inner.dispatch(handle, cmd, trace),
      );

  Map<String, dynamic> dispatchUtf8Bytes(
    Pointer<Void> handle,
    Uint8List cmdUtf8,
    String traceId,
  ) =>
      _runGuarded<Map<String, dynamic>>(
        () => _inner.dispatchUtf8Bytes(handle, cmdUtf8, traceId),
      );

  Map<String, dynamic> queryWalletSnapshot(Pointer<Void> handle, String trace) =>
      _runGuarded<Map<String, dynamic>>(
        () => _inner.queryWalletSnapshot(handle, trace),
      );

  Map<String, dynamic> queryTownsquareFeed(
    Pointer<Void> handle,
    String scopeWire,
    String trace,
  ) =>
      _runGuarded<Map<String, dynamic>>(
        () => _inner.queryTownsquareFeed(handle, scopeWire, trace),
      );

  Map<String, dynamic> queryProfileState(Pointer<Void> handle, String trace) =>
      _runGuarded<Map<String, dynamic>>(
        () => _inner.queryProfileState(handle, trace),
      );

  Map<String, dynamic> queryPrivateDms(Pointer<Void> handle, String trace) =>
      _runGuarded<Map<String, dynamic>>(
        () => _inner.queryPrivateDms(handle, trace),
      );

  Map<String, dynamic> queryMarketListings(Pointer<Void> handle, String trace) =>
      _runGuarded<Map<String, dynamic>>(
        () => _inner.queryMarketListings(handle, trace),
      );
}

/// Live `AppRuntimeFacade` backed directly by compiled Rust `crates/app-runtime` via `dart:ffi`.
///
/// Owns a native `PcaRuntimeHandle`; callers MUST invoke [disposeAndDrain] (or [dispose])
/// when done to drain in-flight worker FFI ops and zeroize all in-memory Rust vault keys
/// and volatile Spark wallet session state (`SEC-M22-SPEC-04`).
class RustFfiRuntimeFacade implements AppRuntimeFacade {
  RustFfiRuntimeFacade._({
    required RustAppRuntimeLibrary library,
    required Pointer<Void> handle,
    required String dylibPath,
    required this.isWebSurface,
    this.isMerchantOrStaff = false,
    this.executeNetworkInline = false,
    int? virtualNowUnixForTest,
  })  : _rawLib = library,
        _handle = handle,
        _dylibPath = dylibPath,
        _virtualNowUnixForTest = virtualNowUnixForTest,
        _contentDelegate = FakeAppRuntimeFacade(
          isMerchantOrStaff: isMerchantOrStaff,
          isWebSurface: isWebSurface,
        ) {
    _lib = _GuardedSyncLibrary(_rawLib, _runSyncFfi);
  }

  /// Opens a production OS-clock Rust runtime handle (`pca_runtime_new`).
  factory RustFfiRuntimeFacade.openProduction({
    required DynamicLibrary dynamicLibrary,
    String? dynamicLibraryPath,
    bool isWebSurface = false,
    bool isMerchantOrStaff = false,
    bool executeNetworkInline = false,
  }) {
    final RustAppRuntimeLibrary lib = RustAppRuntimeLibrary(dynamicLibrary);
    final String resolvedPath = dynamicLibraryPath ??
        (Platform.isAndroid
            ? 'libapp_runtime.so'
            : RustAppRuntimeLibrary.resolveWorkspaceDebugLibraryPath());
    return RustFfiRuntimeFacade._(
      library: lib,
      handle: lib.newProduction(isWeb: isWebSurface),
      dylibPath: resolvedPath,
      isWebSurface: isWebSurface,
      isMerchantOrStaff: isMerchantOrStaff,
      executeNetworkInline: executeNetworkInline,
    );
  }

  /// Opens a deterministic virtual-clock Rust runtime handle (`test-ffi-harness`).
  @visibleForTesting
  factory RustFfiRuntimeFacade.openVirtualForTest({
    DynamicLibrary? dynamicLibrary,
    String? dynamicLibraryPath,
    bool isWebSurface = false,
    int initialUnix = 1700000000,
    bool isMerchantOrStaff = false,
    bool executeNetworkInline = false,
  }) {
    final String resolvedPath =
        dynamicLibraryPath ?? RustAppRuntimeLibrary.resolveWorkspaceDebugLibraryPath();
    final RustAppRuntimeLibrary lib = RustAppRuntimeLibrary(
      dynamicLibrary ?? DynamicLibrary.open(resolvedPath),
    );
    return RustFfiRuntimeFacade._(
      library: lib,
      handle: lib.newVirtual(isWeb: isWebSurface, initialUnix: initialUnix),
      dylibPath: resolvedPath,
      isWebSurface: isWebSurface,
      isMerchantOrStaff: isMerchantOrStaff,
      executeNetworkInline: executeNetworkInline,
      virtualNowUnixForTest: initialUnix,
    );
  }

  /// Opens a deterministic virtual-clock Rust runtime handle (`test-ffi-harness`).
  @visibleForTesting
  factory RustFfiRuntimeFacade.openTestHarness({
    DynamicLibrary? dynamicLibrary,
    String? dynamicLibraryPath,
    bool isWebSurface = false,
    int initialEpochSeconds = 1700000000,
    bool isMerchantOrStaff = false,
    bool executeNetworkInline = false,
  }) {
    return RustFfiRuntimeFacade.openVirtualForTest(
      dynamicLibrary: dynamicLibrary,
      dynamicLibraryPath: dynamicLibraryPath,
      isWebSurface: isWebSurface,
      initialUnix: initialEpochSeconds,
      isMerchantOrStaff: isMerchantOrStaff,
      executeNetworkInline: executeNetworkInline,
    );
  }

  final RustAppRuntimeLibrary _rawLib;
  late final _GuardedSyncLibrary _lib;
  final String _dylibPath;
  Pointer<Void> _handle;
  bool _disposing = false;
  bool _disposed = false;
  int _inFlightFfiOps = 0;
  Completer<void>? _drainCompleter;
  Future<void>? _disposeFuture;
  _RustFfiWorkerIsolate? _worker;
  Future<void> _workerQueueTail = Future<void>.value();
  final bool isMerchantOrStaff;

  /// When `true` in unit tests, executes M2.2 network FFI commands inline instead
  /// of spawning a worker `Isolate` (still enforces `_inFlightFfiOps` barrier).
  @visibleForTesting
  bool executeNetworkInline;

  /// Optional test hook replacing worker-Isolate dispatch to deterministically test
  /// in-flight `_inFlightFfiOps` drain & UAF barrier before `pca_runtime_drop`.
  @visibleForTesting
  Future<Map<String, dynamic>> Function(Uint8List cmdUtf8, String traceId)?
      workerHookForTest;

  /// Optional test hook allowing deterministic inspection/interception of synchronous
  /// JSON commands (e.g., verifying `publish_profile_metadata` Dual-Upload wire fields).
  /// Return `null` to fall through to native Rust dispatch.
  @visibleForTesting
  Map<String, dynamic>? Function(Map<String, dynamic> cmd, String traceId)?
      syncDispatchHookForTest;

  @visibleForTesting
  int get inFlightFfiOpsForTest => _inFlightFfiOps;

  @visibleForTesting
  bool get isDisposingForTest => _disposing;

  @visibleForTesting
  bool get isDisposedForTest => _disposed;
  WebAuthMode _webAuthMode = WebAuthMode.unauthenticatedGate;
  int _cmdCounter = 1;
  int _stagingFileCounter = 0;
  String? _storageRootDir;
  int? _virtualNowUnixForTest;
  String? _provisionedPubkey;
  String? _provisionedShopPubkey;
  final FakeAppRuntimeFacade _contentDelegate;
  final List<MerchantStaffMember> _trackedStaff = <MerchantStaffMember>[];
  final Map<String, ({String shopPubkey, String role})> _issuedPairingMeta =
      <String, ({String shopPubkey, String role})>{};
  final Map<String, int> _rustPostZapDeltas = <String, int>{};

  // Slice 5 volatile Dart projection caches (strictly wiped in BOTH lockAndWipeWebSession() & dispose())
  UserProfileModel? _cachedPersonalProfile;
  UserProfileModel? _cachedShopProfile;
  CommunitySummaryModel? _cachedActiveCommunity;
  String? _cachedActiveCommunityRole;
  List<String>? _cachedActiveCommunityRoles;
  bool _activeMemberRolesHydratedFromRust = false;
  String? _cachedActiveBlossomUrl;
  bool? _cachedLiveNetworkEnabled;
  bool? _liveNetworkEnabledOverrideForTest;
  final Map<String, UserProfileModel> _cachedSyncedProfiles =
      <String, UserProfileModel>{};
  final Map<String, UserProfileModel> _cachedInternationalProfiles =
      <String, UserProfileModel>{};
  final List<CommunitySummaryModel> _cachedCommunities =
      <CommunitySummaryModel>[];
  final List<PrivateDmMessage> _cachedPrivateDms = <PrivateDmMessage>[];
  final Set<String> _followedPubkeys = <String>{};
  final Set<String> _publicFollowedPubkeys = <String>{};
  bool _publicFollowedHydratedFromRust = false;
  final Set<String> _readNotificationIds = <String>{};
  MerchantVerificationClaimModel? _cachedMyMerchantClaim;
  final List<MerchantVerificationClaimModel> _cachedPendingMerchantClaims =
      <MerchantVerificationClaimModel>[];
  final List<PendingAdminSignRequestModel> _cachedPendingAdminSignRequests =
      <PendingAdminSignRequestModel>[];
  final Set<String> _cachedSavedPostIds = <String>{};
  final Set<String> _cachedMutedPubkeys = <String>{};
  final Set<String> _cachedHiddenPostIds = <String>{};
  final Set<String> _cachedPinnedPostIds = <String>{};
  final Set<String> _cachedRepostedPostIds = <String>{};
  final Map<String, int> _cachedRepostCounts = <String, int>{};
  final Set<String> _cachedLikedPostIds = <String>{};
  final Map<String, int> _cachedLikeCounts = <String, int>{};
  final Map<String, int> _cachedTrendingLikeCounts = <String, int>{};
  String _cachedPublicBlossomServerUrl =
      AppRuntimeFacade.defaultPublicBlossomServerUrl;
  bool _cachedShowInternationalImages = true;
  bool? _cachedPersonalSyncProfileToPublicNostr;
  bool? _localSyncProfileToPublicNostrOverride;
  final Map<String, int> _cachedEventRsvpCounts = <String, int>{};
  final Set<String> _cachedEventGoingIds = <String>{};
  final Map<String, List<TownsquareReplyItem>> _cachedRepliesByPost =
      <String, List<TownsquareReplyItem>>{};
  final Map<String, int> _cachedChatReadUnixByThread = <String, int>{};
  final Set<String> _cachedReadDmIds = <String>{};
  final Map<String, int> _cachedRustUnreadCounts = <String, int>{};
  int? _cachedRustTotalUnread;
  bool _cachedTouristCanPostGeneral = false;
  static const List<String> _defaultPublicRelays = <String>[
    'wss://relay.damus.io',
    'wss://nos.lol',
  ];
  final List<String> _publicRelays = <String>[];
  bool _publicRelaysSyncedToRust = false;
  bool _followedHydratedFromRust = false;
  bool _walletContactsHydratedFromRust = false;
  final List<WalletContactItem> _walletContacts = <WalletContactItem>[];
  CommunityMapConfig? _cachedLiveMapConfig;
  final List<MarketMerchantItem> _cachedLiveCommunityMapMerchants =
      <MarketMerchantItem>[];
  final List<MarketMerchantItem> _cachedLiveRegionalMapMerchants =
      <MarketMerchantItem>[];
  final Set<String> _cachedVerifiedDiscountMerchantPubkeys = <String>{};
  bool _liveMapHydratedFromRust = false;
  static final RegExp _canonicalHex64Pattern = RegExp(r'^[0-9a-f]{64}$');
  final Map<String, String> _localProfilePictureAssets = <String, String>{};
  final Map<String, String> _localProfileBannerAssets = <String, String>{};
  SettingsPreferencesModel _cachedSettingsPreferences =
      SettingsPreferencesModel.defaults;
  final Map<String, Uint8List> _localProfilePictureBytes = <String, Uint8List>{};
  final Map<String, Uint8List> _localProfileBannerBytes = <String, Uint8List>{};
  final BoundedListingPhotoCache _listingPhotoCache =
      BoundedListingPhotoCache();
  final BoundedBlossomImageCache _blossomImageCache =
      BoundedBlossomImageCache();
  final Map<String, Future<Uint8List?>> _inFlightBlossomImageFetches =
      <String, Future<Uint8List?>>{};
  int _blossomCacheEpoch = 0;
  final Set<String> _inFlightBlossomHydrations = <String>{};

  @visibleForTesting
  KeystoreVaultChannel? keystoreVaultChannelOverrideForTest;

  @visibleForTesting
  ScreenSecurityChannel? screenSecurityChannelOverrideForTest;
  PosDisplayInvoiceState _posDisplayState = PosDisplayInvoiceState(
    shopName: 'Mama Grace',
    displayToken: AppRuntimeFacade.generateReadOnlyPosDisplayToken(),
    fiatCurrency: 'KES',
  );
  int _contactCounter = 100;

  // Milestone 2 · Slice M2.3 hydrated wallet/profile state caches (`ARCH-M2S3-001` §6)
  String _cachedPlatformLnurlDomain = '';
  String? _cachedOptionalCommunityAliasDomain;
  ProfileSlot _cachedActiveWalletSlot = ProfileSlot.personal;
  bool _cachedHasShopVault = false;
  WalletBackupState _cachedShopBackupState = WalletBackupState.lockedUnbacked;
  int _cachedShopBalanceSats = 0;
  String _cachedBitcoinNetwork = 'mainnet';
  bool _cachedLiveSparkEnabled = false;
  bool _cachedLiveSparkConnected = false;
  String _cachedWalletBackendMode = 'offline_pilot_preview';
  bool _cachedLiveLnurlEnabled = false;
  String? _cachedSparkSyncError;
  String? _cachedSparkLnurlDomain;
  bool _hasCustomSparkApiKeyOverride = false;
  bool _userExplicitlyManagedSparkApiKey = false;
  bool _personalPlatformNip05Exposed = false;
  bool _shopPlatformNip05Exposed = false;
  final Map<String, int> _cachedRustZapTotalsLocal = <String, int>{};
  int? _cachedHomeCompletedLessons;
  int? _cachedHomeTotalLessons;
  bool _cachedFiatDisplaySuppressedByUser = false;
  bool _cachedBalanceDisplayInFiat = false;
  String? _cachedPreferredCurrencyOverride;
  int _cachedQuickZapDefaultSats = defaultQuickZapSats;
  List<RateHistoryPoint> _cachedRateHistory = const <RateHistoryPoint>[];
  int? _cachedRateDeltaBps;
  final Set<String> _cachedAcknowledgedIncomingPaymentIds = <String>{};
  int _cachedAcknowledgedIncomingWatermarkUnix = 0;
  bool _acknowledgedIncomingHydrated = false;
  String? _cachedFallbackNotice;

  @override
  final bool isWebSurface;

  @override
  WebAuthMode get webAuthMode => _webAuthMode;

  static const CommunitySummaryModel _unjoinedLiveCommunity =
      CommunitySummaryModel(
    id: '',
    name: 'Kijiji',
    shortName: 'Kijiji',
    relayUrl: '',
    lnurlDomain: '',
    addressRailMode: 'COMMUNITY_SPARK_MANAGED',
    isMockupFallbackDomain: false,
    approxMemberCount: 0,
    verifiedMerchantCount: 0,
    weatherCode: 'sunny',
    cityTemperatureCelsius: 24,
    localCurrency: 'KES',
    welcomeSummary:
        'Join a community to connect with neighbors and local merchants.',
    isJoined: false,
  );

  @visibleForTesting
  void setLiveNetworkEnabledForTest(bool? value) {
    _liveNetworkEnabledOverrideForTest = value;
  }

  @visibleForTesting
  void setSyncProfileToPublicNostrForTest(bool? value) {
    _localSyncProfileToPublicNostrOverride = value;
    if (_cachedPersonalProfile != null && value != null) {
      _cachedPersonalProfile = _cachedPersonalProfile!.copyWith(
        syncProfileToPublicNostr: value,
      );
    }
  }

  @visibleForTesting
  void setActiveCommunityRoleForTest(String? role) {
    _cachedActiveCommunityRole = role;
    _cachedActiveCommunityRoles = null;
    _activeMemberRolesHydratedFromRust = true;
  }

  @visibleForTesting
  void setActiveCommunityRolesForTest(List<String>? roles) {
    if (roles == null) {
      _cachedActiveCommunityRoles = null;
      _activeMemberRolesHydratedFromRust = false;
    } else {
      final List<String> normalized = _normalizeActiveMemberRolesList(roles);
      _cachedActiveCommunityRoles = normalized;
      _cachedActiveCommunityRole =
          normalized.isNotEmpty ? normalized.first : null;
      _activeMemberRolesHydratedFromRust = true;
    }
  }

  static List<String> _normalizeActiveMemberRolesList(Iterable<dynamic> raw) {
    final List<String> out = <String>[];
    final Set<String> seen = <String>{};
    for (final dynamic item in raw) {
      final String s = item.toString().trim();
      if (s.isEmpty) continue;
      final String norm = _normalizeClassroomRoleWire(s);
      if (seen.add(norm)) {
        out.add(norm);
      }
    }
    return List<String>.unmodifiable(out);
  }

  List<String> _cachedRolesListOrFallback() {
    final List<String> out = <String>[];
    final Set<String> seen = <String>{};
    final List<String>? multi = _cachedActiveCommunityRoles;
    if (multi != null) {
      for (final String r in multi) {
        final String clean = r.trim();
        if (clean.isEmpty) continue;
        final String norm = _normalizeClassroomRoleWire(clean);
        if (seen.add(norm)) out.add(norm);
      }
    }
    final String? single = _cachedActiveCommunityRole?.trim();
    if (single != null && single.isNotEmpty) {
      final String norm = _normalizeClassroomRoleWire(single);
      if (seen.add(norm)) out.add(norm);
    }
    if (out.isEmpty) {
      return const <String>['tourist'];
    }
    return List<String>.unmodifiable(out);
  }

  bool _hasCachedMerchantOrStaffRole() =>
      _cachedRolesListOrFallback().any(_isMerchantOrStaffRole);

  static bool _isMerchantOrStaffRole(String? role) {
    switch ((role ?? '').trim().toLowerCase()) {
      case 'verified_merchant':
      case 'merchant_staff':
      case 'merchant_owner':
      case 'shop_manager':
      case 'cashier_pos':
        return true;
      default:
        return false;
    }
  }

  bool _probeLiveNetworkEnabledSync() {
    final bool? override = _liveNetworkEnabledOverrideForTest;
    if (override != null) return override;
    final bool? cached = _cachedLiveNetworkEnabled;
    if (cached != null) return cached;
    if (_disposing ||
        _disposed ||
        _handle == nullptr ||
        workerHookForTest != null) {
      return false;
    }
    try {
      final String traceId = 'dart-ffi-live-probe-${_cmdCounter++}';
      final Map<String, dynamic> resp = _lib.dispatch(
        _handle,
        <String, dynamic>{'command': 'query_sync_status'},
        traceId,
      );
      if (resp['status'] == 'ok') {
        final Map<String, dynamic>? decoded = _tryDecodeJsonMap(resp['message']);
        if (decoded != null) {
          final bool enabled = decoded['is_live_network_enabled'] == true;
          _cachedLiveNetworkEnabled = enabled;
          return enabled;
        }
      }
    } on Object {
      // Fail safe to false when probing before init or during teardown.
    }
    return false;
  }

  @override
  bool get isLiveNetworkEnabled => _probeLiveNetworkEnabledSync();

  @override
  bool get isLiveCommunityMode {
    if (isLiveNetworkEnabled) return true;
    if (_cachedActiveCommunity == null &&
        !_disposing &&
        !_disposed &&
        _handle != nullptr) {
      try {
        _refreshProfileStateFromRust();
      } on Object {
        // Ignore if runtime is uninitialized or disposing.
      }
    }
    final String? relayUrl = _cachedActiveCommunity?.relayUrl;
    return relayUrl != null && !AppRuntimeFacade.isPlaceholderRelayUrl(relayUrl);
  }

  String? _activeBlossomOriginUrl() {
    final String? cached = _cachedActiveBlossomUrl?.trim();
    if (cached != null && cached.isNotEmpty) {
      return cached;
    }
    if (_cachedActiveCommunity == null &&
        !_disposing &&
        !_disposed &&
        _handle != nullptr) {
      try {
        _refreshProfileStateFromRust();
      } on Object {
        // Ignore if runtime is uninitialized or disposing.
      }
    }
    final String? refreshed = _cachedActiveBlossomUrl?.trim();
    return (refreshed != null && refreshed.isNotEmpty) ? refreshed : null;
  }

  @override
  String? get activeBlossomOriginUrl => _activeBlossomOriginUrl();

  @override
  String? get activeRelayHost {
    if (!isLiveCommunityMode) {
      return _contentDelegate.activeRelayHost;
    }
    final String rawRelay = (_cachedActiveCommunity?.relayUrl ?? '').trim();
    if (rawRelay.isEmpty) return null;
    final Uri? uri = Uri.tryParse(rawRelay);
    final String host = uri?.host.trim().toLowerCase() ?? '';
    return host.isNotEmpty && AppRuntimeFacade.isValidPublicFqdn(host)
        ? host
        : null;
  }

  @override
  String get activeShopPubkey =>
      _provisionedShopPubkey ??
      _provisionedPubkey ??
      (isLiveCommunityMode ? '' : FakeAppRuntimeFacade.defaultShopPubkey);

  @override
  String get platformLnurlDomain {
    if (_cachedPlatformLnurlDomain.isEmpty &&
        !_disposing &&
        !_disposed &&
        _handle != nullptr) {
      try {
        _hydrateWalletMetaFromMap(_queryRawWalletSnapshot());
      } on Object {
        // Ignore if runtime is uninitialized or locked.
      }
    }
    return _cachedPlatformLnurlDomain;
  }

  @override
  String? get optionalCommunityAliasDomain =>
      _cachedOptionalCommunityAliasDomain;

  @override
  ProfileSlot get activeWalletSlot =>
      _cachedHasShopVault ? _cachedActiveWalletSlot : ProfileSlot.personal;

  @override
  bool get hasShopVault => _cachedHasShopVault;

  @override
  WalletBackupState get shopBackupState => _cachedShopBackupState;

  @override
  int get shopBalanceSats => _cachedShopBalanceSats;

  @override
  UserProfileModel? get shopProfile =>
      _cachedHasShopVault ? _cachedShopProfile : null;

  @override
  List<WalletActivityItem> get shopActivities =>
      loadWalletActivitiesForSlot(ProfileSlot.shop);

  @override
  List<RateHistoryPoint> get rateHistory => _cachedRateHistory;

  @override
  int? get rateDeltaBps => _cachedRateDeltaBps;

  @override
  String? get preferredCurrencyOverride => _cachedPreferredCurrencyOverride;

  @override
  bool get fiatDisplaySuppressedByUser => _cachedFiatDisplaySuppressedByUser;

  @override
  int get quickZapDefaultSats => _cachedQuickZapDefaultSats;

  @override
  String? get fallbackNotice => _cachedFallbackNotice;

  @override
  bool get hasCustomSparkApiKeyOverride => _hasCustomSparkApiKeyOverride;

  @override
  bool get userExplicitlyManagedSparkApiKey =>
      _userExplicitlyManagedSparkApiKey;

  @override
  bool isPlatformNip05PubliclyExposed({required bool isShop}) =>
      isShop ? _shopPlatformNip05Exposed : _personalPlatformNip05Exposed;

  @override
  void clearFallbackNotice() {
    _cachedFallbackNotice = null;
  }

  @override
  bool get supportsDemoBackupUnlock => false;

  @visibleForTesting
  int get pendingPairingMetaCountForTest => _issuedPairingMeta.length;

  @visibleForTesting
  int get rustPostZapDeltaCountForTest => _rustPostZapDeltas.length;

  @override
  int get cachedListingPhotoCount => _listingPhotoCache.count;

  static const int _maxCachedInternationalProfiles = 256;

  bool _isOwnProfilePubkey(String pubkey) {
    final String cleanLower = pubkey.trim().toLowerCase();
    if (cleanLower.isEmpty) return false;
    return (_cachedPersonalProfile != null &&
            _cachedPersonalProfile!.pubkey.toLowerCase() == cleanLower) ||
        (_cachedShopProfile != null &&
            _cachedShopProfile!.pubkey.toLowerCase() == cleanLower) ||
        (_provisionedPubkey != null &&
            _provisionedPubkey!.toLowerCase() == cleanLower) ||
        (_provisionedShopPubkey != null &&
            _provisionedShopPubkey!.toLowerCase() == cleanLower);
  }

  void _putInternationalProfileBounded(UserProfileModel profile) {
    final String key = profile.pubkey.trim().toLowerCase();
    if (key.isEmpty || _isOwnProfilePubkey(key)) {
      return;
    }
    _cachedInternationalProfiles.remove(key);
    while (_cachedInternationalProfiles.length >=
        _maxCachedInternationalProfiles) {
      _cachedInternationalProfiles
          .remove(_cachedInternationalProfiles.keys.first);
    }
    _cachedInternationalProfiles[key] = profile;
  }

  @visibleForTesting
  int get cachedInternationalProfileCountForTest =>
      _cachedInternationalProfiles.length;

  @visibleForTesting
  int get slice5CacheEntryCountForTest =>
      (_cachedPersonalProfile != null ? 1 : 0) +
      (_cachedShopProfile != null ? 1 : 0) +
      (_cachedActiveCommunity != null ? 1 : 0) +
      (_cachedActiveBlossomUrl != null ? 1 : 0) +
      _cachedSyncedProfiles.length +
      _cachedInternationalProfiles.length +
      _cachedCommunities.length +
      _cachedPrivateDms.length +
      _followedPubkeys.length +
      _walletContacts.length +
      (_cachedLiveMapConfig != null ? 1 : 0) +
      _cachedLiveCommunityMapMerchants.length +
      _cachedLiveRegionalMapMerchants.length +
      _localProfilePictureAssets.length +
      _localProfileBannerAssets.length +
      _localProfilePictureBytes.length +
      _localProfileBannerBytes.length +
      _listingPhotoCache.count +
      _blossomImageCache.count +
      (_posDisplayState.hasActiveInvoice || _posDisplayState.isPaid ? 1 : 0);

  void _clearCommunityScopedTownsquareAndChatCaches() {
    _blossomCacheEpoch++;
    _blossomImageCache.clearAndZeroize();
    _inFlightBlossomImageFetches.clear();
    _cachedSavedPostIds.clear();
    _cachedHiddenPostIds.clear();
    _cachedPinnedPostIds.clear();
    _cachedRepostedPostIds.clear();
    _cachedRepostCounts.clear();
    _cachedLikedPostIds.clear();
    _cachedLikeCounts.clear();
    _cachedTrendingLikeCounts.clear();
    _cachedEventRsvpCounts.clear();
    _cachedEventGoingIds.clear();
    _cachedRepliesByPost.clear();
    _cachedChatReadUnixByThread.clear();
    _cachedReadDmIds.clear();
    _cachedRustUnreadCounts.clear();
    _cachedRustTotalUnread = null;
    _cachedTouristCanPostGeneral = false;
    _cachedPrivateDms.clear();
    _rustPostZapDeltas.clear();
    _cachedRustZapTotalsLocal.clear();
    _inFlightBlossomHydrations.clear();
    _cachedLiveMapConfig = null;
    _cachedLiveCommunityMapMerchants.clear();
    _cachedLiveRegionalMapMerchants.clear();
    _cachedVerifiedDiscountMerchantPubkeys.clear();
    _liveMapHydratedFromRust = false;
    _followedPubkeys.clear();
    _followedHydratedFromRust = false;
    _activeMemberRolesHydratedFromRust = false;
    _cachedActiveCommunityRoles = null;
    _readNotificationIds.clear();
    _cachedMyMerchantClaim = null;
    _cachedPendingMerchantClaims.clear();
    _cachedPendingAdminSignRequests.clear();
    _cachedHomeCompletedLessons = null;
    _cachedHomeTotalLessons = null;
  }

  /// Test seam exposing community-scoped cache reset (`CR-SC-02`).
  @visibleForTesting
  void clearCommunityScopedCachesForTest() =>
      _clearCommunityScopedTownsquareAndChatCaches();

  /// Test seam seeding cached home classroom progress counts (`CR-SC-02`).
  @visibleForTesting
  void seedCachedHomeLessonCountsForTest({
    required int? completed,
    required int? total,
  }) {
    _cachedHomeCompletedLessons = completed;
    _cachedHomeTotalLessons = total;
  }

  /// Test seam reading cached home classroom progress counts (`CR-SC-02`).
  @visibleForTesting
  ({int? completed, int? total}) get cachedHomeLessonCountsForTest => (
        completed: _cachedHomeCompletedLessons,
        total: _cachedHomeTotalLessons,
      );

  void _clearSlice5Caches() {
    for (final Uint8List b in _localProfilePictureBytes.values) {
      AppRuntimeFacade.zeroizeByteBuffer(b);
    }
    for (final Uint8List b in _localProfileBannerBytes.values) {
      AppRuntimeFacade.zeroizeByteBuffer(b);
    }
    _localProfilePictureBytes.clear();
    _localProfileBannerBytes.clear();
    _listingPhotoCache.clearAndZeroize();
    _blossomCacheEpoch++;
    _blossomImageCache.clearAndZeroize();
    _inFlightBlossomImageFetches.clear();
    _posDisplayState = PosDisplayInvoiceState(
      shopName: 'Mama Grace',
      displayToken: AppRuntimeFacade.generateReadOnlyPosDisplayToken(),
      fiatCurrency: 'KES',
    );
    _cachedPersonalProfile = null;
    _cachedShopProfile = null;
    _cachedActiveCommunity = null;
    _cachedActiveCommunityRole = null;
    _cachedActiveCommunityRoles = null;
    _activeMemberRolesHydratedFromRust = false;
    _cachedActiveBlossomUrl = null;
    _cachedPlatformLnurlDomain = '';
    _cachedOptionalCommunityAliasDomain = null;
    _cachedActiveWalletSlot = ProfileSlot.personal;
    _cachedHasShopVault = false;
    _cachedShopBackupState = WalletBackupState.lockedUnbacked;
    _cachedShopBalanceSats = 0;
    _cachedBitcoinNetwork = 'mainnet';
    _cachedLiveSparkEnabled = false;
    _cachedLiveSparkConnected = false;
    _cachedWalletBackendMode = 'offline_pilot_preview';
    _cachedLiveLnurlEnabled = false;
    _cachedSparkSyncError = null;
    _cachedSparkLnurlDomain = null;
    _hasCustomSparkApiKeyOverride = false;
    _personalPlatformNip05Exposed = false;
    _shopPlatformNip05Exposed = false;
    _cachedRustZapTotalsLocal.clear();
    _cachedHomeCompletedLessons = null;
    _cachedHomeTotalLessons = null;
    _cachedFiatDisplaySuppressedByUser = false;
    _cachedBalanceDisplayInFiat = false;
    _cachedPreferredCurrencyOverride = null;
    _cachedQuickZapDefaultSats = defaultQuickZapSats;
    _cachedRateHistory = const <RateHistoryPoint>[];
    _cachedRateDeltaBps = null;
    _cachedAcknowledgedIncomingPaymentIds.clear();
    _cachedAcknowledgedIncomingWatermarkUnix = 0;
    _acknowledgedIncomingHydrated = false;
    _cachedFallbackNotice = null;
    _cachedSyncedProfiles.clear();
    _cachedInternationalProfiles.clear();
    _cachedCommunities.clear();
    _cachedPrivateDms.clear();
    _followedPubkeys.clear();
    _publicFollowedPubkeys.clear();
    _publicFollowedHydratedFromRust = false;
    _clearCommunityScopedTownsquareAndChatCaches();
    _cachedMutedPubkeys.clear();
    _cachedPublicBlossomServerUrl =
        AppRuntimeFacade.defaultPublicBlossomServerUrl;
    _cachedShowInternationalImages = true;
    _cachedPersonalSyncProfileToPublicNostr = null;
    _localSyncProfileToPublicNostrOverride = null;
    _publicRelays.clear();
    _publicRelaysSyncedToRust = false;
    _followedHydratedFromRust = false;
    _walletContactsHydratedFromRust = false;
    _walletContacts.clear();
    _cachedSettingsPreferences = SettingsPreferencesModel.defaults;
    _localProfilePictureAssets.clear();
    _localProfileBannerAssets.clear();
  }

  void _ensureOpen() {
    if (_disposing || _disposed || _handle == nullptr) {
      throw StateError('RustFfiRuntimeFacade has been disposed');
    }
  }

  T _runSyncFfi<T>(T Function() body) {
    _ensureOpen();
    _inFlightFfiOps++;
    try {
      return body();
    } finally {
      _decrementInFlight();
    }
  }

  void _decrementInFlight() {
    _inFlightFfiOps--;
    if (_inFlightFfiOps <= 0) {
      _inFlightFfiOps = 0;
      final Completer<void>? c = _drainCompleter;
      if (c != null && !c.isCompleted) {
        c.complete();
      }
    }
  }

  static void _guardNoNul(String value, String fieldName) {
    if (value.codeUnits.contains(0)) {
      throw ArgumentError('$fieldName must not contain NUL bytes');
    }
  }

  static final RegExp _confirmTargetSha256Pattern = RegExp(
    r'confirm_target_sha256=([0-9a-f]{64})',
  );

  static ({
    String code,
    String message,
    String? traceId,
    String? pendingConfirmTargetSha256,
  }) _extractError(
    Map<String, dynamic> resp,
  ) {
    final Map<String, dynamic> err = resp['error'] as Map<String, dynamic>;
    final String code = err['code'] as String;
    final String? safeDetail = err['safe_detail'] as String?;
    String? pendingConfirmHash;
    if (safeDetail != null && safeDetail.isNotEmpty) {
      final RegExpMatch? match =
          _confirmTargetSha256Pattern.firstMatch(safeDetail);
      if (match != null) {
        pendingConfirmHash = match.group(1);
      }
    }
    final String message = code == 'WALLET_PAYOUT_TARGET_RECENTLY_CHANGED'
        ? 'This recipient\'s payment address changed within the last 72 hours. Verify directly with them before paying.'
        : ((safeDetail != null && safeDetail.isNotEmpty) ? safeDetail : code);
    return (
      code: code,
      message: message,
      traceId: err['trace_id'] as String?,
      pendingConfirmTargetSha256: pendingConfirmHash,
    );
  }

  static String _scopeToWire(TownsquareScope scope) {
    return scope == TownsquareScope.international
        ? 'public_international'
        : 'local_community';
  }

  void _finalizeDropAndWipe() {
    _issuedPairingMeta.clear();
    _trackedStaff.clear();
    _rustPostZapDeltas.clear();
    _clearSlice5Caches();
    _contentDelegate.lockAndWipeWebSession();
    _provisionedPubkey = null;
    _provisionedShopPubkey = null;
    _storageRootDir = null;
    if (!_disposed && _handle != nullptr) {
      _rawLib.dropHandle(_handle);
      _handle = nullptr;
      _disposed = true;
    }
  }

  /// Gracefully drains all in-flight synchronous and worker-Isolate FFI operations,
  /// shuts down the worker `Isolate`, and ONLY THEN invokes `pca_runtime_drop`
  /// (`SEC-M22-SPEC-04` UAF barrier). Idempotent across repeated calls.
  @override
  Future<void> disposeAndDrain() {
    final Future<void>? existing = _disposeFuture;
    if (existing != null) {
      return existing;
    }
    final Future<void> f = _disposeAndDrainInternal();
    _disposeFuture = f;
    return f;
  }

  Future<void> _disposeAndDrainInternal() async {
    _disposing = true;
    if (_inFlightFfiOps > 0) {
      _drainCompleter ??= Completer<void>();
      await _drainCompleter!.future;
    }
    final _RustFfiWorkerIsolate? worker = _worker;
    _worker = null;
    if (worker != null) {
      await worker.shutdown();
    }
    _finalizeDropAndWipe();
  }

  /// Zeroizes and frees the native Rust `AppRuntime` handle and wipes volatile Dart state.
  ///
  /// When any worker-Isolate FFI operation is actively in flight (`_inFlightFfiOps > 0`),
  /// defers `pca_runtime_drop` via [disposeAndDrain] to prevent native UAF (`SEC-M22-SPEC-04`).
  @override
  void dispose() {
    _disposing = true;
    if (_inFlightFfiOps > 0) {
      disposeAndDrain().ignore();
      return;
    }
    final _RustFfiWorkerIsolate? worker = _worker;
    _worker = null;
    if (worker != null) {
      worker.shutdown().ignore();
    }
    _finalizeDropAndWipe();
  }

  /// Advances the test-harness virtual clock deterministically inside Rust `ClockPort`.
  @visibleForTesting
  void advanceVirtualClockForTest(int deltaSecs) {
    _ensureOpen();
    final int ok = _lib.advanceClock(_handle, deltaSecs);
    if (ok != 1) {
      throw StateError('pca_runtime_advance_virtual_clock failed');
    }
    if (_virtualNowUnixForTest != null) {
      _virtualNowUnixForTest = _virtualNowUnixForTest! + deltaSecs;
    }
  }

  static const List<int> _hexAsciiLower = <int>[
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, // '0'..'7'
    0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, // '8'..'9', 'a'..'f'
  ];

  /// Configures durable encrypted SQLite storage inside Rust `AppRuntime` over
  /// existing `pca_runtime_dispatch_json` (`SEC-M21-03`, `0` new C-ABI exports).
  ///
  /// Serializes `masterStorageKeyBytes` directly as 64 lowercase ASCII hex bytes
  /// inside a mutable [Uint8List] (ZERO `jsonEncode` on the MSK, ZERO Dart `String`
  /// containing the MSK hex) and unconditionally zeroizes BOTH
  /// [masterStorageKeyBytes] and the assembled UTF-8 payload buffer in `finally`
  /// on both `Ok` and `Err`.
  NativeStorageInitResult configureNativeStorage({
    required String storageRootDir,
    required String dbPath,
    required Uint8List masterStorageKeyBytes,
    String traceId = 'm21-storage-init',
  }) {
    List<int>? prefixBytes;
    Uint8List? cmdUtf8;
    try {
      _ensureOpen();
      _guardNoNul(storageRootDir, 'storageRootDir');
      _guardNoNul(dbPath, 'dbPath');
      _guardNoNul(traceId, 'traceId');
      if (masterStorageKeyBytes.length != 32) {
        throw ArgumentError.value(
          masterStorageKeyBytes.length,
          'masterStorageKeyBytes.length',
          'Master storage key must be exactly 32 bytes',
        );
      }

      final String prefixJson =
          '{"command":"configure_native_storage",'
          '"storage_root_dir":${jsonEncode(storageRootDir)},'
          '"db_path":${jsonEncode(dbPath)},'
          '"master_storage_key_hex":"';
      prefixBytes = utf8.encode(prefixJson);
      cmdUtf8 = Uint8List(prefixBytes.length + 64 + 2);
      cmdUtf8.setRange(0, prefixBytes.length, prefixBytes);
      int pos = prefixBytes.length;
      for (int i = 0; i < 32; i++) {
        final int b = masterStorageKeyBytes[i];
        cmdUtf8[pos++] = _hexAsciiLower[(b >> 4) & 0x0F];
        cmdUtf8[pos++] = _hexAsciiLower[b & 0x0F];
      }
      cmdUtf8[pos++] = 0x22; // '"'
      cmdUtf8[pos++] = 0x7D; // '}'

      final Map<String, dynamic> resp = _lib.dispatchUtf8Bytes(
        _handle,
        cmdUtf8,
        traceId,
      );
      final NativeStorageInitResult result =
          NativeStorageInitResult.fromRustResponse(
        resp,
        fallbackTraceId: traceId,
      );
      if (result.success) {
        _storageRootDir = storageRootDir;
        _hydrateFromRustAfterStorageInit(
          hasPersonalVault: result.hasPersonalVault,
        );
      }
      return result;
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(masterStorageKeyBytes);
      AppRuntimeFacade.zeroizeByteBuffer(cmdUtf8);
      if (prefixBytes != null) {
        prefixBytes.fillRange(0, prefixBytes.length, 0);
      }
    }
  }

  void _hydrateFromRustAfterStorageInit({required bool hasPersonalVault}) {
    _probeLiveNetworkEnabledSync();
    _refreshProfileStateFromRust();
    if (hasPersonalVault) {
      _hydrateOrSeedPublicRelaysFromRust();
      try {
        _hydrateFollowedPubkeysFromRust();
      } on Object {
        // Non-fatal; lazy hydration retries on access or sync.
      }
      try {
        _hydrateWalletContactsFromRust();
      } on Object {
        // Non-fatal; lazy hydration retries on access or sync.
      }
      try {
        loadSettingsPreferences();
      } on Object {
        // Non-fatal; defaults remain intact until vault opens.
      }
    }
    try {
      _hydrateCachedMapMerchantsFromRustSync();
    } on Object {
      // Non-fatal; live map sheet refreshes on open.
    }
    _queryRawWalletSnapshot();
  }

  /// Provisions a separated native key vault inside Rust `core-custody`.
  Map<String, dynamic> provisionNativeAccount(
    String initialSpendPin, {
    String traceId = 'dart-ffi-prov',
  }) {
    _ensureOpen();
    _guardNoNul(initialSpendPin, 'initialSpendPin');
    final Map<String, dynamic> resp =
        _lib.provisionNative(_handle, initialSpendPin, traceId);
    if (resp['status'] == 'ok' && resp['message'] is String) {
      _provisionedPubkey = resp['message'] as String;
      _hydrateOrSeedPublicRelaysFromRust();
    }
    return resp;
  }

  /// Retrieves the 12-word recovery phrase subject to Rust `SEC-P4S1-08` PIN gating.
  Map<String, dynamic> getBackupWords({String traceId = 'dart-ffi-words'}) {
    _ensureOpen();
    return _lib.getBackupWords(_handle, traceId);
  }

  /// Completes Decision A2 3-word quiz inside Rust `core-custody`.
  Map<String, dynamic> completeBackupQuiz(
    List<int> indices,
    List<String> words, {
    String traceId = 'dart-ffi-quiz',
  }) {
    _ensureOpen();
    if (indices.length != 3 || words.length != 3) {
      throw ArgumentError('Backup quiz requires exactly 3 indices and 3 words');
    }
    for (int i = 0; i < 3; i++) {
      _guardNoNul(words[i], 'words[$i]');
    }
    return _lib.completeBackupQuiz(_handle, indices, words, traceId);
  }

  /// Provisions a dedicated Shop Treasury vault strictly independent of the Personal vault (`SEC-P4S5-CODE-03`).
  Map<String, dynamic> provisionShopAccount(
    String initialShopPin, {
    String traceId = 'dart-ffi-shop-prov',
  }) {
    _ensureOpen();
    _guardNoNul(initialShopPin, 'initialShopPin');
    _guardNoNul(traceId, 'traceId');
    final Map<String, dynamic> resp =
        _lib.provisionShop(_handle, initialShopPin, traceId);
    if (resp['status'] == 'ok' && resp['message'] is String) {
      _provisionedShopPubkey = resp['message'] as String;
      _cachedHasShopVault = true;
    }
    return resp;
  }

  /// Retrieves the independent Shop vault's 12-word recovery phrase (`SEC-P4S5-CODE-03`).
  Map<String, dynamic> getShopBackupWords({
    String traceId = 'dart-ffi-shop-words',
  }) {
    _ensureOpen();
    _guardNoNul(traceId, 'traceId');
    return _lib.getShopBackupWords(_handle, traceId);
  }

  /// Completes Decision A2 3-word quiz for the independent Shop vault (`SEC-P4S5-CODE-03`).
  Map<String, dynamic> completeShopBackupQuiz(
    List<int> indices,
    List<String> words, {
    String traceId = 'dart-ffi-shop-quiz',
  }) {
    _ensureOpen();
    _guardNoNul(traceId, 'traceId');
    if (indices.length != 3 || words.length != 3) {
      throw ArgumentError(
        'Shop backup quiz requires exactly 3 indices and 3 words',
      );
    }
    for (int i = 0; i < 3; i++) {
      _guardNoNul(words[i], 'words[$i]');
    }
    final Map<String, dynamic> resp =
        _lib.completeShopBackupQuiz(_handle, indices, words, traceId);
    if (resp['status'] == 'ok') {
      _cachedShopBackupState = WalletBackupState.active;
    }
    return resp;
  }

  /// Unlocks the 300s Spend PIN session inside Rust `core-custody` using wipeable
  /// `BytesBuilder` UTF-8 serialization (`MED-02`, zero immutable JSON `String`).
  @override
  WalletOperationResult unlockSpendPin(
    String pin, {
    String? traceId,
  }) {
    _ensureOpen();
    _guardNoNul(pin, 'Spend PIN');
    final String effectiveTraceId = traceId ?? 'dart-ffi-pin-${_cmdCounter++}';
    _guardNoNul(effectiveTraceId, 'traceId');
    Uint8List? cmdUtf8;
    final Map<String, dynamic> resp;
    try {
      cmdUtf8 = _buildSensitiveCommandUtf8Bytes(<String, Object?>{
        'command': 'unlock_spend_pin',
        'pin': pin,
      });
      resp = _lib.dispatchUtf8Bytes(_handle, cmdUtf8, effectiveTraceId);
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(cmdUtf8);
    }
    if (resp['status'] == 'ok') {
      if (!_publicRelaysSyncedToRust) {
        try {
          _hydrateOrSeedPublicRelaysFromRust();
        } on Object {
          // Non-fatal; syncActiveCommunity/loadPublicRelays will retry.
        }
      }
      applyCompileTimeSparkApiKeyIfNeeded(this);
      return WalletOperationResult(
        success: true,
        message: (resp['message'] as String?) ?? 'Spend PIN unlocked.',
        traceId: effectiveTraceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return WalletOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? effectiveTraceId,
    );
  }

  /// Unlocks the independent 300s Shop Spend PIN session inside Rust `core-custody`
  /// (`SEC-P4S5-CODE-03`, `MED-02` wipeable `BytesBuilder` UTF-8 serialization).
  @override
  WalletOperationResult unlockShopSpendPin(
    String pin, {
    String? traceId,
  }) {
    _ensureOpen();
    _guardNoNul(pin, 'Shop Spend PIN');
    final String effectiveTraceId =
        traceId ?? 'dart-ffi-shop-pin-${_cmdCounter++}';
    _guardNoNul(effectiveTraceId, 'traceId');
    Uint8List? cmdUtf8;
    final Map<String, dynamic> resp;
    try {
      cmdUtf8 = _buildSensitiveCommandUtf8Bytes(<String, Object?>{
        'command': 'unlock_shop_spend_pin',
        'pin': pin,
      });
      resp = _lib.dispatchUtf8Bytes(_handle, cmdUtf8, effectiveTraceId);
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(cmdUtf8);
    }
    if (resp['status'] == 'ok') {
      applyCompileTimeSparkApiKeyIfNeeded(this);
      return WalletOperationResult(
        success: true,
        message: (resp['message'] as String?) ?? 'Shop Spend PIN unlocked.',
        traceId: effectiveTraceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return WalletOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? effectiveTraceId,
    );
  }

  /// Computes the exact JSON-escaped UTF-8 byte length for [src] (validating
  /// strict printable ASCII when [asciiPrintableOnly] is true and forbidding NUL).
  static int _escapedSecretUtf8Length(
    Uint8List src, {
    bool asciiPrintableOnly = false,
  }) {
    int total = 0;
    for (int i = 0; i < src.length; i++) {
      final int b = src[i];
      if (b == 0x22 || b == 0x5C) {
        total += 2;
      } else if (asciiPrintableOnly) {
        if (b < 0x20 || b > 0x7E) {
          throw ArgumentError('PIN bytes must be printable ASCII');
        }
        total += 1;
      } else if (b == 0x0A || b == 0x0D || b == 0x09) {
        total += 2;
      } else if (b == 0x00) {
        throw ArgumentError('Secret buffer contains NUL byte');
      } else {
        total += 1;
      }
    }
    return total;
  }

  /// Writes JSON-escaped bytes of [src] directly into pre-sized [dst] at [offset].
  static int _writeEscapedSecretBytes(
    Uint8List dst,
    int offset,
    Uint8List src, {
    bool asciiPrintableOnly = false,
  }) {
    int pos = offset;
    for (int i = 0; i < src.length; i++) {
      final int b = src[i];
      if (b == 0x22) {
        dst[pos++] = 0x5C;
        dst[pos++] = 0x22;
      } else if (b == 0x5C) {
        dst[pos++] = 0x5C;
        dst[pos++] = 0x5C;
      } else if (!asciiPrintableOnly && b == 0x0A) {
        dst[pos++] = 0x5C;
        dst[pos++] = 0x6E;
      } else if (!asciiPrintableOnly && b == 0x0D) {
        dst[pos++] = 0x5C;
        dst[pos++] = 0x72;
      } else if (!asciiPrintableOnly && b == 0x09) {
        dst[pos++] = 0x5C;
        dst[pos++] = 0x74;
      } else {
        dst[pos++] = b;
      }
    }
    return pos;
  }

  /// Directly encodes `{"command":"<cmd>","pin":"<escaped-pin-bytes>"}` into ONE
  /// exact pre-sized mutable [Uint8List] without growable [BytesBuilder] chunks or
  /// immutable Dart `String` PIN copies (`SEC-SJ-01`, `LOW-SJ-W1-03`).
  static Uint8List _buildSinglePinCommandUtf8Bytes({
    required String command,
    required Uint8List pinBytes,
    String? slotWire,
  }) {
    final String prefixStr = slotWire != null
        ? '{"command":${jsonEncode(command)},"slot":${jsonEncode(slotWire)},"spend_pin":"'
        : '{"command":${jsonEncode(command)},"pin":"';
    final Uint8List prefix = Uint8List.fromList(utf8.encode(prefixStr));
    final int escapedPinLen =
        _escapedSecretUtf8Length(pinBytes, asciiPrintableOnly: true);
    final Uint8List out = Uint8List(prefix.length + escapedPinLen + 2);
    int pos = 0;
    out.setRange(pos, pos + prefix.length, prefix);
    pos += prefix.length;
    pos = _writeEscapedSecretBytes(
      out,
      pos,
      pinBytes,
      asciiPrintableOnly: true,
    );
    out[pos++] = 0x22;
    out[pos++] = 0x7D;
    return out;
  }

  /// Directly encodes `restore_wallet_only_from_mnemonic` into ONE exact pre-sized
  /// mutable [Uint8List] with zero growable [BytesBuilder] retention or Dart `String`
  /// secret copies (`SEC-SJ-05`, `LOW-SJ-W1-03`).
  static Uint8List _buildRestoreWalletOnlyUtf8Bytes({
    required Uint8List spendPinBytes,
    required Uint8List mnemonicBytes,
  }) {
    final Uint8List prefix = Uint8List.fromList(
      utf8.encode('{"command":"restore_wallet_only_from_mnemonic","spend_pin":"'),
    );
    final Uint8List mid = Uint8List.fromList(
      utf8.encode('","wallet_mnemonic":"'),
    );
    final int escapedPinLen = _escapedSecretUtf8Length(spendPinBytes);
    final int escapedMnemonicLen = _escapedSecretUtf8Length(mnemonicBytes);
    final Uint8List out = Uint8List(
      prefix.length + escapedPinLen + mid.length + escapedMnemonicLen + 2,
    );
    int pos = 0;
    out.setRange(pos, pos + prefix.length, prefix);
    pos += prefix.length;
    pos = _writeEscapedSecretBytes(out, pos, spendPinBytes);
    out.setRange(pos, pos + mid.length, mid);
    pos += mid.length;
    pos = _writeEscapedSecretBytes(out, pos, mnemonicBytes);
    out[pos++] = 0x22;
    out[pos++] = 0x7D;
    return out;
  }

  /// Unlocks Personal or Shop Spend PIN strictly from mutable UTF-8 [pinBytes] via
  /// `dispatchUtf8Bytes` without ever creating an immutable Dart `String` (`SEC-SJ-01`).
  @override
  WalletOperationResult unlockSpendPinBytes(
    Uint8List pinBytes, {
    ProfileSlot slot = ProfileSlot.personal,
  }) {
    _ensureOpen();
    final String effectiveTraceId = 'dart-ffi-pin-bytes-${_cmdCounter++}';
    Uint8List? cmdUtf8;
    try {
      cmdUtf8 = _buildSinglePinCommandUtf8Bytes(
        command: slot == ProfileSlot.shop
            ? 'unlock_shop_spend_pin'
            : 'unlock_spend_pin',
        pinBytes: pinBytes,
      );
      final Map<String, dynamic> resp = _lib.dispatchUtf8Bytes(
        _handle,
        cmdUtf8,
        effectiveTraceId,
      );
      if (resp['status'] == 'ok') {
        if (slot == ProfileSlot.personal && !_publicRelaysSyncedToRust) {
          try {
            _hydrateOrSeedPublicRelaysFromRust();
          } on Object {
            // Non-fatal; sync will retry.
          }
        }
        applyCompileTimeSparkApiKeyIfNeeded(this);
        return WalletOperationResult(
          success: true,
          message: (resp['message'] as String?) ?? 'Spend PIN unlocked.',
          traceId: effectiveTraceId,
        );
      }
      final ({
        String code,
        String message,
        String? traceId,
        String? pendingConfirmTargetSha256,
      }) err = _extractError(resp);
      return WalletOperationResult(
        success: false,
        errorCode: err.code,
        message: err.message,
        traceId: err.traceId ?? effectiveTraceId,
      );
    } on Object {
      return WalletOperationResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Enter a valid Spend PIN.',
        traceId: effectiveTraceId,
      );
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(pinBytes);
      AppRuntimeFacade.zeroizeByteBuffer(cmdUtf8);
    }
  }

  /// Test-harness-only incoming settled sats credit (`test-ffi-harness`).
  @visibleForTesting
  Map<String, dynamic> creditSettledReceiveForTest({
    required String idempotencyKey,
    required String label,
    required int amountSats,
    String traceId = 'dart-ffi-credit',
  }) {
    _ensureOpen();
    if (amountSats <= 0) {
      throw ArgumentError.value(amountSats, 'amountSats', 'must be > 0');
    }
    return _lib.creditSettledReceiveForTest(
      _handle,
      idempotencyKey,
      label,
      amountSats,
      traceId,
    );
  }

  /// Test-harness-only Spark settlement mode setter (`test-ffi-harness`).
  /// `0 = Immediate`, `1 = PendingThenSettle`, `2 = PendingThenFail`.
  @visibleForTesting
  Map<String, dynamic> setSettlementModeForTest(
    int mode, {
    String traceId = 'dart-ffi-mode',
  }) {
    _ensureOpen();
    if (mode < 0 || mode > 255) {
      throw ArgumentError.value(mode, 'mode', 'must fit in u8 (0..255)');
    }
    return _lib.setSettlementModeForTest(_handle, mode, traceId);
  }

  /// Reconciles a `PENDING_VERIFICATION` payment idempotently via Rust `SparkWalletAdapter`.
  Map<String, dynamic> reconcilePendingPayment(
    String idempotencyKey, {
    String traceId = 'dart-ffi-reconcile',
  }) {
    _ensureOpen();
    _guardNoNul(idempotencyKey, 'idempotencyKey');
    return _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'reconcile_pending_payment',
        'idempotency_key': idempotencyKey,
      },
      traceId,
    );
  }

  void _hydrateWalletMetaFromMap(Map<String, dynamic> w) {
    final String? domain = _nonEmptyString(w['platform_lnurl_domain']);
    if (domain != null) {
      _cachedPlatformLnurlDomain = domain.toLowerCase();
    }
    if (w.containsKey('active_wallet_slot')) {
      _cachedActiveWalletSlot = ProfileSlot.fromWire(w['active_wallet_slot']);
    }
    if (w.containsKey('has_shop_vault')) {
      _cachedHasShopVault = w['has_shop_vault'] == true;
    } else if (_provisionedShopPubkey != null &&
        _provisionedShopPubkey!.isNotEmpty) {
      _cachedHasShopVault = true;
    }
    if (w.containsKey('shop_balance_sats') && w['shop_balance_sats'] is num) {
      _cachedShopBalanceSats = (w['shop_balance_sats'] as num).toInt();
    } else if (ProfileSlot.fromWire(w['slot']) == ProfileSlot.shop &&
        w['balance_sats'] is num) {
      _cachedShopBalanceSats = (w['balance_sats'] as num).toInt();
    }
    if (ProfileSlot.fromWire(w['slot']) == ProfileSlot.shop &&
        w['backup_state'] is String) {
      _cachedShopBackupState = _parseBackupState(w['backup_state'] as String);
    }
    final String? net = _nonEmptyString(w['bitcoin_network']);
    if (net != null) {
      _cachedBitcoinNetwork = net.toLowerCase();
    }
    if (w.containsKey('live_spark_enabled')) {
      _cachedLiveSparkEnabled = w['live_spark_enabled'] == true;
    }
    if (w.containsKey('live_spark_connected')) {
      _cachedLiveSparkConnected = w['live_spark_connected'] == true;
    }
    final String? backendMode = _nonEmptyString(w['wallet_backend_mode']);
    if (backendMode != null) {
      _cachedWalletBackendMode = backendMode.toLowerCase();
    } else {
      // SEC-SC-04 #4: Fail closed — never infer 'live_spark_mainnet' when field is absent.
      _cachedWalletBackendMode = _cachedBitcoinNetwork == 'regtest'
          ? 'live_spark_regtest'
          : 'offline_pilot_preview';
    }
    if (w.containsKey('live_lnurl_enabled')) {
      _cachedLiveLnurlEnabled = w['live_lnurl_enabled'] == true;
    }
    _cachedSparkSyncError = _nonEmptyString(w['spark_sync_error']);
    _cachedSparkLnurlDomain = _nonEmptyString(w['spark_lnurl_domain']);
    if (w.containsKey('fiat_display_suppressed_by_user')) {
      _cachedFiatDisplaySuppressedByUser =
          w['fiat_display_suppressed_by_user'] == true;
    }
    if (w.containsKey('balance_display_in_fiat')) {
      _cachedBalanceDisplayInFiat = w['balance_display_in_fiat'] == true;
    }
    if (w.containsKey('preferred_currency_override')) {
      _cachedPreferredCurrencyOverride =
          _nonEmptyString(w['preferred_currency_override']);
    }
    if (w['quick_zap_default_sats'] is num) {
      final int qz = (w['quick_zap_default_sats'] as num).toInt();
      if (qz >= 1 && qz <= quickZapMaxConfigSats) {
        _cachedQuickZapDefaultSats = qz;
      }
    }
    if (w['rate_history'] is List<dynamic>) {
      final List<RateHistoryPoint> pts = (w['rate_history'] as List<dynamic>)
          .whereType<Map<Object?, Object?>>()
          .map(
            (Map<Object?, Object?> m) =>
                RateHistoryPoint.fromJson(Map<String, dynamic>.from(m)),
          )
          .toList(growable: false);
      _cachedRateHistory = List<RateHistoryPoint>.unmodifiable(pts);
    }
    if (w.containsKey('rate_delta_bps')) {
      _cachedRateDeltaBps = _cachedRateHistory.length >= 2
          ? (w['rate_delta_bps'] as num?)?.toInt()
          : null;
    }
    if (w['acknowledged_incoming_payment_ids'] is List<dynamic>) {
      for (final dynamic raw
          in w['acknowledged_incoming_payment_ids'] as List<dynamic>) {
        final String? clean = _nonEmptyString(raw);
        if (clean != null) {
          _cachedAcknowledgedIncomingPaymentIds.add(clean);
        }
      }
      _acknowledgedIncomingHydrated = true;
    }
    if (w['acknowledged_incoming_watermark_unix'] is num) {
      final int wm =
          (w['acknowledged_incoming_watermark_unix'] as num).toInt();
      if (wm > _cachedAcknowledgedIncomingWatermarkUnix) {
        _cachedAcknowledgedIncomingWatermarkUnix = wm;
      }
      _acknowledgedIncomingHydrated = true;
    }
  }

  Map<String, dynamic> _queryRawWalletSnapshot() {
    _ensureOpen();
    final Map<String, dynamic> resp =
        _lib.queryWalletSnapshot(_handle, 'dart-ffi-snap');
    if (resp['status'] != 'ok') {
      throw StateError('Failed to query Rust wallet snapshot: $resp');
    }
    final Map<String, dynamic> wallet = resp['wallet'] as Map<String, dynamic>;
    _hydrateWalletMetaFromMap(wallet);
    return wallet;
  }

  Map<String, dynamic>? _tryQuerySlotWalletSnapshot(ProfileSlot slot) {
    if (slot == ProfileSlot.personal) {
      return _queryRawWalletSnapshot();
    }
    _ensureOpen();
    final String traceId = 'dart-ffi-slot-snap-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'query_wallet_slot_snapshot',
        'slot': slot.wireName,
      },
      traceId,
    );
    if (resp['status'] != 'ok') {
      return null;
    }
    final Map<String, dynamic>? decoded = _tryDecodeJsonMap(resp['message']);
    if (decoded != null) {
      if (decoded['balance_sats'] is num) {
        _cachedShopBalanceSats = (decoded['balance_sats'] as num).toInt();
      }
      _hydrateWalletMetaFromMap(decoded);
    }
    return decoded;
  }

  WalletBackupState _parseBackupState(String raw) {
    return raw == 'ACTIVE'
        ? WalletBackupState.active
        : WalletBackupState.lockedUnbacked;
  }

  @override
  HomeSnapshot loadHomeSnapshot() {
    final Map<String, dynamic> w = _queryRawWalletSnapshot();
    if (_cachedHasShopVault) {
      _tryQuerySlotWalletSnapshot(ProfileSlot.shop);
    }
    final bool liveMode = isLiveCommunityMode;
    if (liveMode) {
      if (_cachedActiveCommunity == null) {
        try {
          _refreshProfileStateFromRust();
        } on Object {
          // Proceed with wallet snapshot fields if profile query is unavailable.
        }
      }
      final CommunitySummaryModel? activeComm = _cachedActiveCommunity;
      final bool hasJoinedLiveComm = activeComm != null &&
          activeComm.isJoined &&
          !AppRuntimeFacade.isPlaceholderRelayUrl(activeComm.relayUrl);
      final String communityName = hasJoinedLiveComm
          ? activeComm.name
          : (_nonEmptyString(w['community_name']) ??
              activeComm?.name ??
              'Kijiji');
      final String communityShortName = hasJoinedLiveComm
          ? activeComm.shortName
          : (_nonEmptyString(w['community_short_name']) ??
              activeComm?.shortName ??
              _deriveShortName(communityName));
      final String personalDisplayName =
          _nonEmptyString(_cachedPersonalProfile?.displayName) ??
              (_provisionedPubkey != null && _provisionedPubkey!.length >= 8
                  ? 'Member ${_provisionedPubkey!.substring(0, 8)}…'
                  : 'Community Member');
      final String memberNpubShort =
          _cachedPersonalProfile != null && _cachedPersonalProfile!.pubkey.isNotEmpty
              ? _cachedPersonalProfile!.shortNpub
              : (_provisionedPubkey != null && _provisionedPubkey!.length >= 10
                  ? 'npub1${_provisionedPubkey!.substring(0, 6)}…${_provisionedPubkey!.substring(_provisionedPubkey!.length - 4)}'
                  : 'npub1…');
      final String shopDisplayName =
          _nonEmptyString(_cachedShopProfile?.displayName) ?? 'My Shop';
      final int cityTempC = (w['city_temperature_celsius'] as num?)?.toInt() ??
          activeComm?.cityTemperatureCelsius ??
          24;
      final String weatherCode = _nonEmptyString(w['city_weather_code']) ??
          activeComm?.weatherCode ??
          'sunny';
      final bool activeIsMerchantOrStaff =
          loadActiveMemberRoles().any(_isMerchantOrStaffRole);

      String nextEventTitle = 'No upcoming community events yet';
      try {
        final List<TownsquarePostItem> commPosts =
            loadTownsquareFeed(scope: TownsquareScope.community);
        for (final TownsquarePostItem post in commPosts) {
          if (post.kind == TownsquarePostKind.event) {
            final String candidate =
                (post.eventTitle ?? post.body).trim();
            if (candidate.isNotEmpty) {
              nextEventTitle = candidate;
              break;
            }
          }
        }
      } on Object {
        // Keep honest empty-state summary if feed cannot be queried yet.
      }

      final List<String> resolvedMarketCategories = w['market_categories'] != null
          ? CommunitySummaryModel.parseMarketCategories(w['market_categories'])
          : (activeComm?.effectiveMarketCategories ?? marketListingCategories);

      int liveCompletedLessons = 0;
      int liveTotalLessons = 0;
      String liveLatestLessonTitle = 'No community lessons published yet';
      try {
        final List<ClassroomCourseModel> liveCourses =
            _queryClassroomOverviewFromRust().courses;
        if (liveCourses.isEmpty) {
          // CR-SC-02: Explicit zero when active community has 0 courses (never leak prior community).
          liveCompletedLessons = 0;
          liveTotalLessons = 0;
        } else {
          int doneCount = 0;
          int allCount = 0;
          String? nextTitle;
          String? fallbackTitle;
          for (final ClassroomCourseModel course in liveCourses) {
            doneCount += course.completedLessonsCount;
            allCount += course.totalLessonsCount;
            for (final ClassroomLessonModel lesson in course.lessons) {
              fallbackTitle ??= lesson.title;
              if (!lesson.isCompleted && !lesson.isDripLocked) {
                nextTitle ??= lesson.title;
              }
            }
          }
          liveCompletedLessons = doneCount;
          liveTotalLessons = allCount;
          if (nextTitle != null && nextTitle.trim().isNotEmpty) {
            liveLatestLessonTitle = nextTitle.trim();
          } else if (fallbackTitle != null && fallbackTitle.trim().isNotEmpty) {
            liveLatestLessonTitle = fallbackTitle.trim();
          }
        }
      } on Object {
        // Keep cached home-tiles counts strictly when classroom overview throws.
        liveCompletedLessons = _cachedHomeCompletedLessons ?? 0;
        liveTotalLessons = _cachedHomeTotalLessons ?? 0;
      }

      return HomeSnapshot(
        communityName: communityName,
        communityShortName: communityShortName,
        cityWeatherCode: weatherCode,
        cityTemperatureCelsius: cityTempC,
        memberDisplayName: personalDisplayName,
        memberNpubShort: memberNpubShort,
        walletBackupState: _parseBackupState(w['backup_state'] as String),
        balanceSats: (w['balance_sats'] as num).toInt(),
        fiatCurrency: w['fiat_currency'] as String,
        satsPerFiatMajorX100: (w['sats_per_fiat_major_x100'] as num).toInt(),
        rateFetchedAtUnix: (w['rate_fetched_at_unix'] as num).toInt(),
        nowUnix: (w['now_unix'] as num).toInt(),
        isMerchantOrStaff: activeIsMerchantOrStaff,
        shopName: shopDisplayName,
        shopPubkey: _provisionedShopPubkey ?? _provisionedPubkey ?? '',
        nextEventTitle: nextEventTitle,
        latestNewsTitle: liveLatestLessonTitle,
        completedLessons: liveCompletedLessons,
        totalLessons: liveTotalLessons,
        activeWalletSlot: activeWalletSlot,
        hasShopVault: _cachedHasShopVault,
        shopBalanceSats: _cachedShopBalanceSats,
        platformLnurlDomain: _cachedPlatformLnurlDomain,
        bitcoinNetwork: _cachedBitcoinNetwork,
        liveSparkEnabled: _cachedLiveSparkEnabled,
        liveSparkConnected: _cachedLiveSparkConnected,
        walletBackendMode: _cachedWalletBackendMode,
        liveLnurlEnabled: _cachedLiveLnurlEnabled,
        sparkSyncError: _cachedSparkSyncError,
        sparkLnurlDomain: _cachedSparkLnurlDomain,
        fiatDisplaySuppressedByUser: _cachedFiatDisplaySuppressedByUser,
        balanceDisplayInFiat: _cachedBalanceDisplayInFiat,
        preferredCurrencyOverride: _cachedPreferredCurrencyOverride,
        quickZapDefaultSats: _cachedQuickZapDefaultSats,
        rateHistory: _cachedRateHistory,
        rateDeltaBps: _cachedRateDeltaBps,
        marketCategories: resolvedMarketCategories,
      );
    }

    final HomeSnapshot contentSnap = _contentDelegate.loadHomeSnapshot();
    final String communityName = (w['community_name'] as String?) ??
        _cachedActiveCommunity?.name ??
        'Kijiji Community';
    final String communityShortName = (w['community_short_name'] as String?) ??
        _cachedActiveCommunity?.shortName ??
        _deriveShortName(communityName);
    final String memberDisplayName =
        _cachedPersonalProfile?.displayName ?? contentSnap.memberDisplayName;
    final String shopDisplayName =
        _cachedShopProfile?.displayName ?? 'Mama Grace';
    final int cityTempC = (w['city_temperature_celsius'] as num?)?.toInt() ??
        _cachedActiveCommunity?.cityTemperatureCelsius ??
        (communityName.toLowerCase().contains('kilifi') ? 29 : 23);
    final List<String> resolvedMarketCategories = w['market_categories'] != null
        ? CommunitySummaryModel.parseMarketCategories(w['market_categories'])
        : (_cachedActiveCommunity?.effectiveMarketCategories ??
            contentSnap.effectiveMarketCategories);
    int resolvedCompletedLessons = contentSnap.completedLessons;
    int resolvedTotalLessons = contentSnap.totalLessons;
    try {
      final List<ClassroomCourseModel> rustCourses =
          _queryClassroomOverviewFromRust().courses;
      if (rustCourses.isNotEmpty) {
        int doneCount = 0;
        int allCount = 0;
        for (final ClassroomCourseModel c in rustCourses) {
          doneCount += c.completedLessonsCount;
          allCount += c.totalLessonsCount;
        }
        resolvedCompletedLessons = doneCount;
        resolvedTotalLessons = allCount;
      }
    } on Object {
      if (_cachedHomeTotalLessons != null && _cachedHomeTotalLessons! > 0) {
        resolvedCompletedLessons = _cachedHomeCompletedLessons ?? 0;
        resolvedTotalLessons = _cachedHomeTotalLessons!;
      }
    }
    return HomeSnapshot(
      communityName: communityName,
      communityShortName: communityShortName,
      cityWeatherCode: (w['city_weather_code'] as String?) ??
          _cachedActiveCommunity?.weatherCode ??
          'rainy',
      cityTemperatureCelsius: cityTempC,
      memberDisplayName: memberDisplayName,
      memberNpubShort: _cachedPersonalProfile?.shortNpub ??
          (_provisionedPubkey != null && _provisionedPubkey!.length >= 10
              ? 'npub1${_provisionedPubkey!.substring(0, 6)}…${_provisionedPubkey!.substring(_provisionedPubkey!.length - 4)}'
              : contentSnap.memberNpubShort),
      walletBackupState: _parseBackupState(w['backup_state'] as String),
      balanceSats: (w['balance_sats'] as num).toInt(),
      fiatCurrency: w['fiat_currency'] as String,
      satsPerFiatMajorX100: (w['sats_per_fiat_major_x100'] as num).toInt(),
      rateFetchedAtUnix: (w['rate_fetched_at_unix'] as num).toInt(),
      nowUnix: (w['now_unix'] as num).toInt(),
      isMerchantOrStaff: isMerchantOrStaff,
      shopName: shopDisplayName,
      shopPubkey: activeShopPubkey,
      nextEventTitle: '10:00 · Saturday Market · Town Square',
      latestNewsTitle: 'Weekly Sats Savings',
      completedLessons: resolvedCompletedLessons,
      totalLessons: resolvedTotalLessons,
      activeWalletSlot: activeWalletSlot,
      hasShopVault: _cachedHasShopVault,
      shopBalanceSats: _cachedShopBalanceSats,
      platformLnurlDomain: _cachedPlatformLnurlDomain,
      bitcoinNetwork: _cachedBitcoinNetwork,
      liveSparkEnabled: _cachedLiveSparkEnabled,
      liveSparkConnected: _cachedLiveSparkConnected,
      walletBackendMode: _cachedWalletBackendMode,
      liveLnurlEnabled: _cachedLiveLnurlEnabled,
      sparkSyncError: _cachedSparkSyncError,
      sparkLnurlDomain: _cachedSparkLnurlDomain,
      fiatDisplaySuppressedByUser: _cachedFiatDisplaySuppressedByUser,
      balanceDisplayInFiat: _cachedBalanceDisplayInFiat,
      preferredCurrencyOverride: _cachedPreferredCurrencyOverride,
      quickZapDefaultSats: _cachedQuickZapDefaultSats,
      rateHistory: _cachedRateHistory,
      rateDeltaBps: _cachedRateDeltaBps,
      marketCategories: resolvedMarketCategories,
    );
  }

  List<WalletActivityItem> _parseWalletActivitiesFromMap(
    Map<String, dynamic> w, {
    required ProfileSlot slot,
  }) {
    final int? nowUnix = (w['now_unix'] as num?)?.toInt();
    final List<dynamic> rawList =
        (w['activities'] as List<dynamic>?) ?? const <dynamic>[];
    return rawList.map((dynamic entry) {
      final Map<String, dynamic> m = entry as Map<String, dynamic>;
      final bool isIncoming = (m['direction'] as String) == 'receive';
      final String label = (m['label'] as String).isEmpty
          ? (isIncoming ? 'Received Bitcoin' : 'Sent Bitcoin')
          : m['label'] as String;
      final int tsUnix = (m['timestamp_unix'] as num?)?.toInt() ?? 0;
      final String? counterpartyAddress =
          _nonEmptyString(m['counterparty_address']);
      final String? counterpartyPubkey =
          _nonEmptyString(m['counterparty_pubkey'])?.toLowerCase();
      final String? memo = _nonEmptyString(m['memo']);
      return WalletActivityItem(
        id: m['idempotency_key'] as String,
        title: label,
        counterparty: isIncoming ? 'Incoming Payment' : 'Outgoing Payment',
        amountSats: (m['amount_sats'] as num).toInt(),
        timestampLabel: formatFeedTimestamp(tsUnix, nowUnix: nowUnix),
        isIncoming: isIncoming,
        status: m['status'] as String,
        timestampUnix: tsUnix > 0 ? tsUnix : null,
        walletSlot: slot,
        counterpartyAddress: counterpartyAddress,
        counterpartyPubkey: counterpartyPubkey,
        memo: memo,
      );
    }).toList(growable: false);
  }

  @override
  List<WalletActivityItem> loadWalletActivities() =>
      loadWalletActivitiesForSlot(activeWalletSlot);

  @override
  List<WalletActivityItem> loadWalletActivitiesForSlot(ProfileSlot slot) {
    final Map<String, dynamic>? w = _tryQuerySlotWalletSnapshot(slot);
    if (w == null) {
      return const <WalletActivityItem>[];
    }
    return _parseWalletActivitiesFromMap(w, slot: slot);
  }

  @override
  String? tryRequestReceiveInvoice(int amountSats) {
    _ensureOpen();
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'request_receive_invoice',
        'amount_sats': amountSats,
      },
      'dart-ffi-try-recv',
    );
    if (resp['status'] == 'ok') {
      return null;
    }
    return (resp['error'] as Map<String, dynamic>)['code'] as String;
  }

  @override
  String? tryRequestSendPayment(String target, int amountSats) {
    _ensureOpen();
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'request_send_payment',
        'amount_sats': amountSats,
      },
      'dart-ffi-try-send',
    );
    if (resp['status'] == 'ok') {
      return null;
    }
    return (resp['error'] as Map<String, dynamic>)['code'] as String;
  }

  @override
  WalletOperationResult createReceiveInvoice(
    int amountSats, {
    String memo = '',
    ProfileSlot slot = ProfileSlot.personal,
  }) {
    _ensureOpen();
    final String traceId = 'dart-ffi-create-inv-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'create_receive_invoice',
        'amount_sats': amountSats,
        if (slot == ProfileSlot.shop) 'slot': slot.wireName,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final String invoice = resp['message'] as String;
      return WalletOperationResult(
        success: true,
        message:
            'Payment request ready for ${formatGroupedInt(amountSats)} sats.',
        invoiceOrReceipt: invoice,
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return WalletOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  Future<PaymentQuoteResult> preparePaymentQuote({
    ProfileSlot slot = ProfileSlot.personal,
    required String target,
    int? amountSats,
  }) async {
    _ensureOpen();
    _guardNoNul(target, 'target');
    final String traceId = 'dart-ffi-quote-${_cmdCounter++}';
    final Map<String, dynamic> cmd = <String, dynamic>{
      'command': 'prepare_payment_quote',
      'slot': slot.wireName,
      'target': target.trim(),
      if (amountSats != null) 'amount_sats': amountSats,
    };
    final Map<String, dynamic> resp = isLiveNetworkEnabled
        ? await _dispatchAsyncJsonCommand(cmd, traceId)
        : _lib.dispatch(_handle, cmd, traceId);
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      if (dto != null) {
        return PaymentQuoteResult(
          success: true,
          message: 'Quote ready.',
          quote: PaymentQuoteModel.fromJson(dto),
          traceId: traceId,
        );
      }
      return PaymentQuoteResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Could not parse fee quote.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return PaymentQuoteResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  Future<HomeSnapshot> syncWalletBalance({
    ProfileSlot slot = ProfileSlot.personal,
  }) async {
    _ensureOpen();
    final String traceId = 'dart-ffi-sync-bal-${_cmdCounter++}';
    final Map<String, dynamic> cmd = <String, dynamic>{
      'command': 'sync_wallet_balance',
      'slot': slot.wireName,
    };
    // R-13 (`SEC-SJ-09`): Route wallet balance sync off the UI thread through
    // the existing `_RustFfiWorkerIsolate` + `_inFlightFfiOps` barrier!
    final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
      cmd,
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      if (dto != null) {
        _hydrateWalletMetaFromMap(dto);
      }
    }
    return loadHomeSnapshot();
  }

  @override
  Set<String> loadAcknowledgedIncomingPaymentIds() {
    if (!_acknowledgedIncomingHydrated && !_disposed && !_disposing) {
      try {
        _queryRawWalletSnapshot();
      } on Object {
        // Ignore if runtime is uninitialized or locked.
      }
    }
    return Set<String>.unmodifiable(_cachedAcknowledgedIncomingPaymentIds);
  }

  @override
  int loadAcknowledgedIncomingWatermarkUnix() {
    if (!_acknowledgedIncomingHydrated && !_disposed && !_disposing) {
      try {
        _queryRawWalletSnapshot();
      } on Object {
        // Ignore if runtime is uninitialized or locked.
      }
    }
    return _cachedAcknowledgedIncomingWatermarkUnix;
  }

  @override
  void acknowledgeIncomingPayments({
    required List<String> paymentIds,
    required int watermarkUnix,
  }) {
    final List<String> cleanIds = paymentIds
        .map((String id) => id.trim())
        .where((String id) => id.isNotEmpty)
        .toSet()
        .toList(growable: false);
    final int safeWatermark = watermarkUnix > 0 ? watermarkUnix : 0;
    if (cleanIds.isEmpty && safeWatermark <= _cachedAcknowledgedIncomingWatermarkUnix) {
      return;
    }
    _cachedAcknowledgedIncomingPaymentIds.addAll(cleanIds);
    if (safeWatermark > _cachedAcknowledgedIncomingWatermarkUnix) {
      _cachedAcknowledgedIncomingWatermarkUnix = safeWatermark;
    }
    _acknowledgedIncomingHydrated = true;
    if (_disposed || _disposing) return;
    try {
      for (final String id in cleanIds) {
        _guardNoNul(id, 'payment_id');
      }
      // CR-SM-NB1 / QA-SM-02: Chunk payment_ids at <= 64 entries per FFI call
      // so large historical batches never exceed MAX_ACK_INCOMING_IDS_PER_CALL.
      const int maxChunkSize = 64;
      if (cleanIds.isEmpty) {
        final String traceId = 'dart-ffi-ack-incoming-${_cmdCounter++}';
        _lib.dispatch(
          _handle,
          <String, dynamic>{
            'command': 'acknowledge_incoming_payments',
            'payment_ids': const <String>[],
            'watermark_unix': safeWatermark,
          },
          traceId,
        );
      } else {
        for (int start = 0; start < cleanIds.length; start += maxChunkSize) {
          final int end = (start + maxChunkSize < cleanIds.length)
              ? start + maxChunkSize
              : cleanIds.length;
          final List<String> chunk = cleanIds.sublist(start, end);
          final String traceId = 'dart-ffi-ack-incoming-${_cmdCounter++}';
          _lib.dispatch(
            _handle,
            <String, dynamic>{
              'command': 'acknowledge_incoming_payments',
              'payment_ids': chunk,
              'watermark_unix': safeWatermark,
            },
            traceId,
          );
        }
      }
    } on Object {
      // Fail silently if locked/disposed; RAM cache still prevents same-session replay.
    }
  }

  @override
  Future<PlatformNip05SyncResult> syncPlatformNip05({
    required ProfileSlot slot,
    required String handle,
    required bool exposePublicNip05,
  }) async {
    _ensureOpen();
    _guardNoNul(handle, 'handle');
    final String traceId = 'dart-ffi-plat-nip05-${_cmdCounter++}';
    final Map<String, dynamic> cmd = <String, dynamic>{
      'command': 'sync_platform_nip05',
      'slot': slot.wireName,
      'handle': handle.trim(),
      'expose_public_nip05': exposePublicNip05,
    };
    final Map<String, dynamic> resp = isLiveNetworkEnabled
        ? await _dispatchAsyncJsonCommand(cmd, traceId)
        : _lib.dispatch(_handle, cmd, traceId);
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final bool exposed = dto?['expose_public_nip05'] == true;
      final String domain =
          _nonEmptyString(dto?['domain']) ?? _cachedPlatformLnurlDomain;
      if (slot == ProfileSlot.shop) {
        _shopPlatformNip05Exposed = exposed;
      } else {
        _personalPlatformNip05Exposed = exposed;
      }
      try {
        _refreshProfileStateFromRust();
      } on Object {
        // Non-fatal if profile cache refresh races teardown.
      }
      return PlatformNip05SyncResult(
        success: true,
        slot: slot,
        handleNormalized: _nonEmptyString(dto?['handle_normalized']),
        nip05: _nonEmptyString(dto?['nip05']),
        domain: domain,
        exposePublicNip05: exposed,
        syncedLive: dto?['synced_live'] == true,
        message: exposed
            ? 'Public verification badge enabled.'
            : 'Public verification badge hidden.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return PlatformNip05SyncResult(
      success: false,
      slot: slot,
      domain: _cachedPlatformLnurlDomain,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  Future<PlatformNip05SyncResult> releasePlatformNip05({
    required ProfileSlot slot,
  }) async {
    _ensureOpen();
    final String traceId = 'dart-ffi-plat-nip05-del-${_cmdCounter++}';
    final Map<String, dynamic> cmd = <String, dynamic>{
      'command': 'release_platform_nip05',
      'slot': slot.wireName,
    };
    final Map<String, dynamic> resp = isLiveNetworkEnabled
        ? await _dispatchAsyncJsonCommand(cmd, traceId)
        : _lib.dispatch(_handle, cmd, traceId);
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final String domain =
          _nonEmptyString(dto?['domain']) ?? _cachedPlatformLnurlDomain;
      if (slot == ProfileSlot.shop) {
        _shopPlatformNip05Exposed = false;
      } else {
        _personalPlatformNip05Exposed = false;
      }
      try {
        _refreshProfileStateFromRust();
      } on Object {
        // Non-fatal if profile cache refresh races teardown.
      }
      return PlatformNip05SyncResult(
        success: true,
        slot: slot,
        domain: domain,
        exposePublicNip05: false,
        released: dto?['released'] == true,
        syncedLive: dto?['synced_live'] == true,
        message: 'Public verification badge turned off.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return PlatformNip05SyncResult(
      success: false,
      slot: slot,
      domain: _cachedPlatformLnurlDomain,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  WalletOperationResult configureSparkApiKey(
    String apiKey, {
    bool isUserOverride = true,
  }) {
    _ensureOpen();
    final String traceId = 'dart-ffi-spark-key-${_cmdCounter++}';
    if (isWebSurface) {
      return WalletOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Mobile app required.',
        traceId: traceId,
      );
    }
    _guardNoNul(apiKey, 'apiKey');
    Uint8List? cmdUtf8;
    final Map<String, dynamic> resp;
    try {
      cmdUtf8 = _buildSensitiveCommandUtf8Bytes(<String, Object?>{
        'command': 'configure_spark_api_key',
        'api_key': apiKey.trim(),
      });
      resp = _lib.dispatchUtf8Bytes(_handle, cmdUtf8, traceId);
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(cmdUtf8);
    }
    if (resp['status'] == 'ok') {
      if (isUserOverride) {
        _userExplicitlyManagedSparkApiKey = true;
      }
      final bool active = apiKey.trim().isNotEmpty;
      _hasCustomSparkApiKeyOverride = active;
      return WalletOperationResult(
        success: true,
        message: active
            ? 'Custom key saved in RAM.'
            : 'Custom key cleared from RAM.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return WalletOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  ({Map<String, dynamic> cmd, String key, String traceId})
      _prepareExecuteSendPaymentCmd(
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
    _ensureOpen();
    _guardNoNul(target, 'target');
    _guardNoNul(memo, 'memo');
    if (merchantPubkey != null) {
      _guardNoNul(merchantPubkey, 'merchantPubkey');
    }
    if (confirmedTargetSha256 != null) {
      _guardNoNul(confirmedTargetSha256, 'confirmedTargetSha256');
    }
    final String key = idempotencyKey ?? 'dart-send-${_cmdCounter++}';
    _guardNoNul(key, 'idempotencyKey');
    final String traceId = 'dart-ffi-send-$key';
    final Map<String, dynamic> cmd = <String, dynamic>{
      'command': 'execute_send_payment',
      'idempotency_key': key,
      'target': target,
      'amount_sats': amountSats,
      'label': memo.isEmpty ? target : memo,
      if (slot == ProfileSlot.shop) 'slot': slot.wireName,
      if (slot == ProfileSlot.shop) 'confirmed_shop_wallet': confirmedShopWallet,
      if (merchantPubkey != null && merchantPubkey.trim().isNotEmpty)
        'merchant_pubkey': merchantPubkey.trim(),
      if (relayPayoutTargetUpdatedAtUnix != null)
        'relay_payout_target_updated_at_unix': relayPayoutTargetUpdatedAtUnix,
      if (confirmedTargetSha256 != null &&
          confirmedTargetSha256.trim().isNotEmpty)
        'confirmed_target_sha256': confirmedTargetSha256.trim(),
      if (maxFeeSats != null) 'max_fee_sats': maxFeeSats,
      if (confirmedDustExitWarning) 'confirmed_dust_exit_warning': true,
    };
    return (cmd: cmd, key: key, traceId: traceId);
  }

  WalletOperationResult _parseExecuteSendPaymentResp(
    Map<String, dynamic> resp, {
    required String target,
    required String key,
    required String traceId,
  }) {
    if (resp['status'] == 'ok') {
      final String activeCommId = _cachedActiveCommunity?.id ?? 'kijiji-local';
      final CrossCommunitySwitchHint? switchHint =
          AppRuntimeFacade.detectCrossCommunitySwitchHint(
        activeCommunityId: activeCommId,
        target: target,
        allowDemoInviteCode: supportsDemoBackupUnlock,
        knownCommunities: _cachedCommunities,
        platformDomain: _cachedPlatformLnurlDomain,
      );
      final String rawMsg = (resp['message'] as String?) ?? key;
      final Map<String, dynamic>? msgDto = _tryDecodeJsonMap(rawMsg);
      final String cleanReceiptRef = _nonEmptyString(msgDto?['idempotency_key']) ??
          _nonEmptyString(msgDto?['payment_ref']) ??
          (msgDto != null ? key : rawMsg);
      return WalletOperationResult(
        success: true,
        message: 'Payment sent.',
        invoiceOrReceipt: cleanReceiptRef,
        traceId: traceId,
        crossCommunitySwitchHint: switchHint,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return WalletOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      pendingConfirmTargetSha256: err.pendingConfirmTargetSha256,
      traceId: err.traceId ?? traceId,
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
    final ({Map<String, dynamic> cmd, String key, String traceId}) prepared =
        _prepareExecuteSendPaymentCmd(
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
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      prepared.cmd,
      prepared.traceId,
    );
    return _parseExecuteSendPaymentResp(
      resp,
      target: target,
      key: prepared.key,
      traceId: prepared.traceId,
    );
  }

  /// Non-blocking payment dispatch (`R-13`, `SEC-SJ-09`): routes strictly through
  /// `_dispatchAsyncJsonCommand` (existing `_RustFfiWorkerIsolate` + `_inFlightFfiOps` barrier).
  @override
  Future<WalletOperationResult> executeSendPaymentAsync(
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
  }) async {
    final ({Map<String, dynamic> cmd, String key, String traceId}) prepared =
        _prepareExecuteSendPaymentCmd(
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
    final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
      prepared.cmd,
      prepared.traceId,
    );
    return _parseExecuteSendPaymentResp(
      resp,
      target: target,
      key: prepared.key,
      traceId: prepared.traceId,
    );
  }

  ({Map<String, dynamic> cmd, String traceId}) _prepareSendNip57ZapCmd({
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
    _ensureOpen();
    _guardNoNul(recipientPubkey, 'recipientPubkey');
    _guardNoNul(recipientLud16, 'recipientLud16');
    _guardNoNul(scope, 'scope');
    if (originScope != null) _guardNoNul(originScope, 'originScope');
    if (targetEventId != null) _guardNoNul(targetEventId, 'targetEventId');
    if (targetAddress != null) _guardNoNul(targetAddress, 'targetAddress');
    if (channelScope != null) _guardNoNul(channelScope, 'channelScope');
    _guardNoNul(comment, 'comment');
    if (confirmedTargetSha256 != null) {
      _guardNoNul(confirmedTargetSha256, 'confirmedTargetSha256');
    }
    final String key =
        (idempotencyKey != null && idempotencyKey.trim().isNotEmpty)
            ? idempotencyKey.trim()
            : 'dart-zap-${_cmdCounter++}';
    _guardNoNul(key, 'idempotencyKey');
    final String traceId = 'dart-ffi-zap-$key';

    final String scopeWire =
        AppRuntimeFacade.normalizeRelayScopeWire(scope) ?? scope.trim();
    final String? originScopeWire = originScope != null
        ? (AppRuntimeFacade.normalizeRelayScopeWire(originScope) ??
            originScope.trim())
        : null;
    final bool isRestricted =
        AppRuntimeFacade.isRestrictedChannelScope(channelScope);

    final Map<String, dynamic> cmd = <String, dynamic>{
      'command': 'send_nip57_zap',
      'idempotency_key': key,
      'slot': isShopSlot ? 'shop' : 'personal',
      'recipient_pubkey': recipientPubkey.trim(),
      'recipient_lud16': recipientLud16.trim(),
      'amount_sats': amountSats,
      'scope': scopeWire,
      if (originScopeWire != null) 'origin_scope': originScopeWire,
      if (targetEventId != null && targetEventId.trim().isNotEmpty)
        'target_event_id': targetEventId.trim(),
      if (targetAddress != null && targetAddress.trim().isNotEmpty)
        'target_address': targetAddress.trim(),
      'comment': comment,
      'is_restricted_channel': isRestricted,
      if (scopeWire == 'public_international')
        'public_relays': List<String>.of(_publicRelays),
      if (confirmedTargetSha256 != null &&
          confirmedTargetSha256.trim().isNotEmpty)
        'confirmed_target_sha256': confirmedTargetSha256.trim(),
      if (relayPayoutTargetUpdatedAtUnix != null)
        'relay_payout_target_updated_at_unix': relayPayoutTargetUpdatedAtUnix,
      if (maxFeeSats != null) 'max_fee_sats': maxFeeSats,
    };
    return (cmd: cmd, traceId: traceId);
  }

  WalletOperationResult _parseSendNip57ZapResp(
    Map<String, dynamic> resp, {
    required String recipientLud16,
    required int amountSats,
    required String? targetEventId,
    required String traceId,
  }) {
    if (resp['status'] == 'ok') {
      final String? rawPayload = resp['message'] as String?;
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(rawPayload);
      String? zapReqJson;
      String? receiptRef;
      if (dto != null) {
        final Object? rawZapReq = dto['zap_request_event'];
        if (rawZapReq != null) {
          zapReqJson = jsonEncode(rawZapReq);
        }
        final Map<String, dynamic>? payReceipt =
            _tryDecodeJsonMap(dto['payment_receipt']);
        receiptRef = _nonEmptyString(payReceipt?['idempotency_key']) ??
            _nonEmptyString(dto['bolt11_payment_hash']) ??
            rawPayload;
      } else {
        receiptRef = rawPayload;
      }
      if (targetEventId != null && targetEventId.trim().isNotEmpty) {
        final String cleanId = targetEventId.trim();
        _rustPostZapDeltas[cleanId] =
            (_rustPostZapDeltas[cleanId] ?? 0) + amountSats;
      }
      final String activeCommId = _cachedActiveCommunity?.id ?? 'kijiji-local';
      final CrossCommunitySwitchHint? switchHint =
          AppRuntimeFacade.detectCrossCommunitySwitchHint(
        activeCommunityId: activeCommId,
        target: recipientLud16,
        allowDemoInviteCode: supportsDemoBackupUnlock,
        knownCommunities: _cachedCommunities,
      );
      return WalletOperationResult(
        success: true,
        message: 'Payment sent.',
        invoiceOrReceipt: receiptRef,
        zapRequestEventJson: zapReqJson,
        traceId: traceId,
        crossCommunitySwitchHint: switchHint,
      );
    }

    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return WalletOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      pendingConfirmTargetSha256: err.pendingConfirmTargetSha256,
      traceId: err.traceId ?? traceId,
    );
  }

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
    final ({Map<String, dynamic> cmd, String traceId}) prepared =
        _prepareSendNip57ZapCmd(
      recipientPubkey: recipientPubkey,
      recipientLud16: recipientLud16,
      amountSats: amountSats,
      scope: scope,
      originScope: originScope,
      targetEventId: targetEventId,
      targetAddress: targetAddress,
      channelScope: channelScope,
      comment: comment,
      isShopSlot: isShopSlot,
      relayPayoutTargetUpdatedAtUnix: relayPayoutTargetUpdatedAtUnix,
      confirmedTargetSha256: confirmedTargetSha256,
      idempotencyKey: idempotencyKey,
      maxFeeSats: maxFeeSats,
    );
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      prepared.cmd,
      prepared.traceId,
    );
    return _parseSendNip57ZapResp(
      resp,
      recipientLud16: recipientLud16,
      amountSats: amountSats,
      targetEventId: targetEventId,
      traceId: prepared.traceId,
    );
  }

  /// Non-blocking NIP-57 Zap dispatch (`R-13`, `SEC-SJ-09`): routes strictly through
  /// `_dispatchAsyncJsonCommand` (existing `_RustFfiWorkerIsolate` + `_inFlightFfiOps` barrier).
  @override
  Future<WalletOperationResult> sendNip57ZapAsync({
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
  }) async {
    final ({Map<String, dynamic> cmd, String traceId}) prepared =
        _prepareSendNip57ZapCmd(
      recipientPubkey: recipientPubkey,
      recipientLud16: recipientLud16,
      amountSats: amountSats,
      scope: scope,
      originScope: originScope,
      targetEventId: targetEventId,
      targetAddress: targetAddress,
      channelScope: channelScope,
      comment: comment,
      isShopSlot: isShopSlot,
      relayPayoutTargetUpdatedAtUnix: relayPayoutTargetUpdatedAtUnix,
      confirmedTargetSha256: confirmedTargetSha256,
      idempotencyKey: idempotencyKey,
      maxFeeSats: maxFeeSats,
    );
    final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
      prepared.cmd,
      prepared.traceId,
    );
    return _parseSendNip57ZapResp(
      resp,
      recipientLud16: recipientLud16,
      amountSats: amountSats,
      targetEventId: targetEventId,
      traceId: prepared.traceId,
    );
  }

  /// Fail-closed on real Rust FFI: Decision A2 MUST NEVER be bypassed without a real 3-word quiz.
  @override
  void completeDemoBackupUnlock() {
    throw StateError(
      'Decision A2 cannot be bypassed on RustFfiRuntimeFacade; '
      'use submitBackupQuiz() / completeBackupQuiz() with verified words.',
    );
  }

  @override
  BackupWordsResult fetchBackupWords() {
    _ensureOpen();
    final String traceId = 'dart-ffi-words-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.getBackupWords(_handle, traceId);
    if (resp['status'] == 'ok') {
      final List<String> words =
          (resp['words'] as List<dynamic>).cast<String>();
      return BackupWordsResult(
        success: true,
        words: List<String>.unmodifiable(words),
        message: '12-word recovery phrase loaded from hardware vault.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return BackupWordsResult(
      success: false,
      words: const <String>[],
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  List<int> generateBackupQuizIndices() {
    _ensureOpen();
    final String traceId = 'dart-ffi-quiz-idx-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{'command': 'generate_backup_quiz_indices'},
      traceId,
    );
    if (resp['status'] != 'ok') {
      final ({
        String code,
        String message,
        String? traceId,
        String? pendingConfirmTargetSha256,
      }) err = _extractError(resp);
      throw StateError(
        'generate_backup_quiz_indices failed (${err.code}): ${err.message} '
        '[trace_id=${err.traceId ?? traceId}]',
      );
    }
    final List<dynamic> decoded =
        jsonDecode(resp['message'] as String) as List<dynamic>;
    final List<int> indices =
        decoded.map((dynamic v) => (v as num).toInt()).toList(growable: false);
    if (indices.length != 3 ||
        indices.toSet().length != 3 ||
        indices.any((int i) => i < 0 || i >= 12)) {
      throw StateError('Invalid Rust backup quiz indices: $indices');
    }
    return indices;
  }

  @override
  WalletOperationResult submitBackupQuiz(List<int> indices, List<String> words) {
    _ensureOpen();
    final String traceId = 'dart-ffi-quiz-sub-${_cmdCounter++}';
    if (indices.length != 3 || words.length != 3) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_BACKUP_REQUIRED',
        message: 'Enter all 3 requested recovery words.',
        traceId: traceId,
      );
    }
    for (int i = 0; i < 3; i++) {
      _guardNoNul(words[i], 'words[$i]');
    }
    final Map<String, dynamic> resp = _lib.completeBackupQuiz(
      _handle,
      indices,
      words,
      traceId,
    );
    if (resp['status'] == 'ok') {
      return WalletOperationResult(
        success: true,
        message: resp['message'] as String,
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return WalletOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  WalletOperationResult exportNostrBackupCard(String passphrase) {
    _ensureOpen();
    _guardNoNul(passphrase, 'passphrase');
    final String traceId = 'dart-ffi-nip49-${_cmdCounter++}';
    Uint8List? cmdUtf8;
    final Map<String, dynamic> resp;
    try {
      cmdUtf8 = _buildSensitiveCommandUtf8Bytes(<String, Object?>{
        'command': 'export_nostr_backup_card',
        'passphrase': passphrase,
      });
      resp = _lib.dispatchUtf8Bytes(_handle, cmdUtf8, traceId);
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(cmdUtf8);
    }
    if (resp['status'] == 'ok') {
      return WalletOperationResult(
        success: true,
        invoiceOrReceipt: resp['message'] as String,
        message: 'Encrypted recovery card ready to save offline.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return WalletOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  /// Queries live Rust Townsquare events.
  ///
  /// For `TownsquareScope.international`, dispatches `RuntimeCommand::QueryTownsquareFeed`
  /// (`{"command": "query_townsquare_feed", "scope": "public_international"}`) so every
  /// International event carries scope-isolated `author_name`, `author_picture_url`, and
  /// `author_banner_url` without leaking LocalCommunity data.
  /// For `TownsquareScope.community`, uses `pca_runtime_query_townsquare_feed_json` with
  /// strict LocalCommunity Blossom pinning.
  List<Map<String, dynamic>> loadLiveTownsquareEvents(TownsquareScope scope) {
    _ensureOpen();
    if (scope == TownsquareScope.dms) {
      return const <Map<String, dynamic>>[];
    }
    final String scopeWire = _scopeToWire(scope);
    final String traceId = 'dart-ffi-ts-feed-${_cmdCounter++}';
    if (scope == TownsquareScope.international) {
      final Map<String, dynamic> cmdResp = _lib.dispatch(
        _handle,
        <String, dynamic>{
          'command': 'query_townsquare_feed',
          'scope': scopeWire,
        },
        traceId,
      );
      if (cmdResp['status'] == 'ok') {
        final Map<String, dynamic>? dto = _tryDecodeJsonMap(cmdResp['message']);
        final dynamic rawEvents = dto?['events'];
        if (rawEvents is List<dynamic>) {
          return rawEvents
              .whereType<Map<dynamic, dynamic>>()
              .map((Map<dynamic, dynamic> e) => Map<String, dynamic>.from(e))
              .toList(growable: false);
        }
      } else {
        // SEC-S24R2-01: Never bypass Rust auth/lock gate via legacy C-ABI fallback.
        final ({
          String code,
          String message,
          String? traceId,
          String? pendingConfirmTargetSha256,
        }) err = _extractError(cmdResp);
        if (err.code == 'KEYSTORE_UNAVAILABLE') {
          return const <Map<String, dynamic>>[];
        }
      }
    }
    final Map<String, dynamic> resp =
        _lib.queryTownsquareFeed(_handle, scopeWire, traceId);
    if (resp['status'] != 'ok') {
      final ({
        String code,
        String message,
        String? traceId,
        String? pendingConfirmTargetSha256,
      }) err = _extractError(resp);
      throw StateError(
        'pca_runtime_query_townsquare_feed_json failed (${err.code}): '
        '${err.message} [trace_id=${err.traceId ?? traceId}]',
      );
    }
    final List<dynamic> events = resp['events'] as List<dynamic>;
    return events
        .map((dynamic e) => Map<String, dynamic>.from(e as Map<dynamic, dynamic>))
        .toList(growable: false);
  }

  /// Test-only raw dispatch helper for `RuntimeCommand::QueryTownsquareFeed`.
  @visibleForTesting
  Map<String, dynamic> queryTownsquareFeedRawForTest(
    String scopeWire, {
    String? traceId,
  }) {
    _ensureOpen();
    _guardNoNul(scopeWire, 'scopeWire');
    final String effectiveTraceId =
        traceId ?? 'dart-ffi-ts-cmd-raw-${_cmdCounter++}';
    _guardNoNul(effectiveTraceId, 'traceId');
    return _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'query_townsquare_feed',
        'scope': scopeWire,
      },
      effectiveTraceId,
    );
  }

  /// Test-only raw dispatch helper for `RuntimeCommand::QueryProfileByPubkey`.
  @visibleForTesting
  Map<String, dynamic> queryProfileByPubkeyRawForTest(
    String pubkey, {
    String? scope,
    String? traceId,
  }) {
    _ensureOpen();
    _guardNoNul(pubkey, 'pubkey');
    if (scope != null) _guardNoNul(scope, 'scope');
    final String effectiveTraceId =
        traceId ?? 'dart-ffi-prof-pk-raw-${_cmdCounter++}';
    _guardNoNul(effectiveTraceId, 'traceId');
    return _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'query_profile_by_pubkey',
        'pubkey': pubkey,
        'scope': scope,
      },
      effectiveTraceId,
    );
  }

  static bool _isDisplayableTownsquareEvent(Map<String, dynamic> env) {
    final int kind = (env['kind'] as num?)?.toInt() ?? -1;
    switch (kind) {
      case 1:
      case 11:
      case 1111:
      case 30023:
      case 31922:
      case 31923:
        return true;
      case 30402:
        final List<dynamic> rawTags =
            (env['tags'] as List<dynamic>?) ?? const <dynamic>[];
        for (final dynamic rawTag in rawTags) {
          if (rawTag is List<dynamic> &&
              rawTag.length >= 2 &&
              rawTag[0].toString() == 't' &&
              rawTag[1].toString().toLowerCase() == 'discount') {
            return true;
          }
        }
        return false;
      default:
        return false;
    }
  }

  TownsquarePostItem _envelopeToPost(
    Map<String, dynamic> env, {
    required bool isInternational,
  }) {
    final String id = env['id'] as String;
    final String pubkey = (env['pubkey'] as String?) ?? '';
    final String content = (env['content'] as String?) ?? '';
    final int kind = (env['kind'] as num?)?.toInt() ?? 1;
    final int createdAtUnix = (env['created_at'] as num?)?.toInt() ?? 0;
    final List<dynamic> rawTags = (env['tags'] as List<dynamic>?) ?? <dynamic>[];

    String? discountPct;
    String? channelScope;
    String? linkedListingId;
    int? discountExpiresAtUnix;
    String? eventTitle;
    int? eventStartUnix;
    String? eventLocationLabel;
    bool isAnnouncement = false;
    bool isShopSlot = false;
    bool hasDiscountTag = false;
    final List<String> imageRefs = <String>[];
    final List<String> imetaImageHintUrls = <String>[];

    for (final dynamic rawTag in rawTags) {
      if (rawTag is List<dynamic> && rawTag.length >= 2) {
        final String key = rawTag[0].toString();
        final String val = rawTag[1].toString().trim();
        if (key == 'h' && channelScope == null && val.isNotEmpty) {
          channelScope = val;
          if (val.toLowerCase() == 'announcements') {
            isAnnouncement = true;
          }
        }
        if (key == 'discount_pct') {
          discountPct = val;
        } else if (discountPct == null &&
            (key == 'discount_percent' || key == 'discount')) {
          discountPct = val;
        } else if (key == 'listing_id' || key == 'linked_listing_id') {
          if (val.isNotEmpty) linkedListingId = val;
        } else if (key == 'expiration') {
          final int? parsed = int.tryParse(val);
          if (parsed != null && parsed > 0) discountExpiresAtUnix = parsed;
        } else if (key == 'title' && val.isNotEmpty) {
          eventTitle = val;
        } else if (key == 'start') {
          final int? parsed = int.tryParse(val);
          if (parsed != null && parsed > 0) eventStartUnix = parsed;
        } else if (key == 'location' && val.isNotEmpty) {
          eventLocationLabel = val;
        } else if (key == 'image' && val.isNotEmpty && imageRefs.length < 4) {
          if (!imageRefs.contains(val)) imageRefs.add(val);
          if (!imetaImageHintUrls.contains(val)) imetaImageHintUrls.add(val);
        } else if (key == 'imeta' && imageRefs.length < 4) {
          String? imetaUrl;
          bool imetaIsImage = false;
          for (int idx = 1; idx < rawTag.length; idx++) {
            final String entry = rawTag[idx].toString().trim();
            final String lowerEntry = entry.toLowerCase();
            if (lowerEntry.startsWith('url ')) {
              final String urlVal = entry.substring(4).trim();
              if (urlVal.isNotEmpty) {
                imetaUrl = urlVal;
              }
            } else if (lowerEntry.startsWith('m image/')) {
              imetaIsImage = true;
            }
          }
          if (imetaUrl != null && imageRefs.length < 4) {
            if (!imageRefs.contains(imetaUrl)) imageRefs.add(imetaUrl);
            if (imetaIsImage && !imetaImageHintUrls.contains(imetaUrl)) {
              imetaImageHintUrls.add(imetaUrl);
            }
          }
        } else if (key == 't' && val.toLowerCase() == 'announcement') {
          isAnnouncement = true;
        } else if (key == 't' && val.toLowerCase() == 'discount') {
          hasDiscountTag = true;
        } else if (key == 'author_slot' && val.toLowerCase() == 'shop') {
          isShopSlot = true;
        }
      }
    }

    final bool isDiscount = kind == 30402 ||
        discountPct != null ||
        channelScope?.toLowerCase() == 'discounts' ||
        hasDiscountTag;
    final TownsquarePostKind postKind = isAnnouncement
        ? TownsquarePostKind.announcement
        : (isDiscount
            ? TownsquarePostKind.discount
            : (kind == 30023
                ? TownsquarePostKind.article
                : ((kind == 31922 || kind == 31923)
                    ? TownsquarePostKind.event
                    : TownsquarePostKind.note)));

    final List<Uint8List> cachedPhotos = <Uint8List>[];
    final List<String> resolvedImageRefs = <String>[];
    final String? pinnedBlossomOrigin =
        isInternational ? null : _activeBlossomOriginUrl();
    if (!isInternational) {
      for (final String ref in imageRefs) {
        final String? digest = AppRuntimeFacade.extractBlossomSha256(ref);
        final Uint8List? cached =
            digest != null
                ? (_listingPhotoCache.get(digest) ??
                    _blossomImageCache.get(digest))
                : null;
        if (cached != null) {
          cachedPhotos.add(cached);
        } else if (digest != null &&
            isLiveNetworkEnabled &&
            _storageRootDir != null) {
          _hydrateBlossomImageToCacheBackground(digest).ignore();
        }
        final String? resolvedUrl =
            AppRuntimeFacade.resolvePinnedBlossomImageUrl(
          ref,
          allowedBlossomOriginUrl: pinnedBlossomOrigin,
        );
        resolvedImageRefs.add(resolvedUrl ?? ref);
      }
    }

    final String shortKey =
        pubkey.length >= 8 ? '${pubkey.substring(0, 8)}…' : 'Member';
    final Set<String> blockedHosts =
        isInternational ? privateCommunityHosts : const <String>{};
    final String? envAuthorName = _nonEmptyString(env['author_name']);
    final String? envAuthorPictureRaw =
        _nonEmptyString(env['author_picture_url']) ??
            _nonEmptyString(env['author_picture']);
    final String? envAuthorBannerRaw =
        _nonEmptyString(env['author_banner_url']) ??
            _nonEmptyString(env['author_banner']);
    final String? envAuthorPictureSanitized = envAuthorPictureRaw == null
        ? null
        : (isInternational
            ? ExternalMediaLinkSanitizer.sanitizeUrl(
                envAuthorPictureRaw,
                forceImageKind: true,
                blockedHosts: blockedHosts,
              )?.url
            : AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
                envAuthorPictureRaw,
                allowedBlossomOriginUrl: pinnedBlossomOrigin,
              ));
    final String? envAuthorBannerSanitized = envAuthorBannerRaw == null
        ? null
        : (isInternational
            ? ExternalMediaLinkSanitizer.sanitizeUrl(
                envAuthorBannerRaw,
                forceImageKind: true,
                blockedHosts: blockedHosts,
              )?.url
            : AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
                envAuthorBannerRaw,
                allowedBlossomOriginUrl: pinnedBlossomOrigin,
              ));
    if (isInternational &&
        pubkey.isNotEmpty &&
        !_isOwnProfilePubkey(pubkey) &&
        (envAuthorName != null ||
            envAuthorPictureSanitized != null ||
            envAuthorBannerSanitized != null)) {
      final String pkLower = pubkey.toLowerCase();
      final UserProfileModel? existingIntl =
          _cachedInternationalProfiles[pkLower];
      if (existingIntl == null) {
        _putInternationalProfileBounded(
          UserProfileModel(
            pubkey: pubkey,
            isShopProfile: false,
            displayName: envAuthorName ?? 'Member $shortKey',
            pictureUrl: envAuthorPictureSanitized,
            bannerUrl: envAuthorBannerSanitized,
            roleBadge: 'Nostr Member',
            isFollowing: isFollowingPublicPubkey(pubkey),
          ),
        );
      } else {
        _putInternationalProfileBounded(
          existingIntl.copyWith(
            displayName: envAuthorName ?? existingIntl.displayName,
            pictureUrl: envAuthorPictureSanitized ?? existingIntl.pictureUrl,
            bannerUrl: envAuthorBannerSanitized ?? existingIntl.bannerUrl,
            isFollowing: isFollowingPublicPubkey(pubkey),
          ),
        );
      }
    }
    final UserProfileModel? intlProfile = isInternational
        ? _cachedInternationalProfiles[pubkey.toLowerCase()]
        : null;
    String resolvedAuthorName;
    String? resolvedAuthorPictureUrl;
    if (!isInternational &&
        _cachedShopProfile != null &&
        _cachedShopProfile!.pubkey.isNotEmpty &&
        _cachedShopProfile!.pubkey == pubkey &&
        _cachedShopProfile!.displayName.trim().isNotEmpty) {
      resolvedAuthorName = _cachedShopProfile!.displayName;
      resolvedAuthorPictureUrl = _cachedShopProfile!.pictureUrl;
      isShopSlot = true;
    } else if (!isInternational &&
        _provisionedShopPubkey != null &&
        _provisionedShopPubkey!.isNotEmpty &&
        _provisionedShopPubkey == pubkey) {
      resolvedAuthorName = _cachedShopProfile?.displayName.trim().isNotEmpty == true
          ? _cachedShopProfile!.displayName
          : 'Verified Shop ($shortKey)';
      resolvedAuthorPictureUrl = _cachedShopProfile?.pictureUrl;
      isShopSlot = true;
    } else if (_cachedPersonalProfile != null &&
        _cachedPersonalProfile!.pubkey.isNotEmpty &&
        _cachedPersonalProfile!.pubkey == pubkey &&
        _cachedPersonalProfile!.displayName.trim().isNotEmpty) {
      resolvedAuthorName = _cachedPersonalProfile!.displayName;
      resolvedAuthorPictureUrl = isInternational
          ? (envAuthorPictureSanitized ??
              intlProfile?.pictureUrl ??
              ExternalMediaLinkSanitizer.sanitizeUrl(
                _cachedPersonalProfile!.pictureUrl,
                forceImageKind: true,
                blockedHosts: blockedHosts,
              )?.url)
          : _cachedPersonalProfile!.pictureUrl;
    } else if (isInternational &&
        intlProfile != null &&
        intlProfile.displayName.trim().isNotEmpty) {
      resolvedAuthorName = intlProfile.displayName;
      resolvedAuthorPictureUrl =
          envAuthorPictureSanitized ?? intlProfile.pictureUrl;
    } else if (!isInternational &&
        _cachedSyncedProfiles[pubkey] != null &&
        _cachedSyncedProfiles[pubkey]!.displayName.trim().isNotEmpty) {
      final UserProfileModel peerProfile = _cachedSyncedProfiles[pubkey]!;
      resolvedAuthorName = peerProfile.displayName;
      resolvedAuthorPictureUrl =
          peerProfile.pictureUrl ?? envAuthorPictureSanitized;
      if (peerProfile.isShopProfile &&
          _isAuthoritativeMerchantProfile(peerProfile)) {
        isShopSlot = true;
      }
    } else if (envAuthorName != null) {
      resolvedAuthorName = envAuthorName;
      resolvedAuthorPictureUrl = envAuthorPictureSanitized ??
          (isInternational
              ? intlProfile?.pictureUrl
              : _cachedSyncedProfiles[pubkey]?.pictureUrl);
    } else {
      resolvedAuthorName =
          isDiscount ? 'Verified Shop ($shortKey)' : 'Member $shortKey';
      resolvedAuthorPictureUrl = envAuthorPictureSanitized ??
          (isInternational
              ? intlProfile?.pictureUrl
              : _cachedSyncedProfiles[pubkey]?.pictureUrl);
    }
    final String initials = _deriveInitials(resolvedAuthorName, pubkey);
    final bool isOwnPost = pubkey.isNotEmpty &&
        (pubkey == _provisionedPubkey ||
            pubkey == _provisionedShopPubkey ||
            pubkey == _cachedPersonalProfile?.pubkey ||
            pubkey == _cachedShopProfile?.pubkey);
    final List<TownsquareReplyItem> postReplies =
        (_cachedRepliesByPost[id] ?? const <TownsquareReplyItem>[])
            .where(
              (TownsquareReplyItem r) => !_cachedMutedPubkeys
                  .contains(r.authorPubkey.trim().toLowerCase()),
            )
            .toList();
    final bool isEvent = postKind == TownsquarePostKind.event;
    String? eventDayBadge;
    String? eventMeta;
    if (isEvent) {
      if (eventStartUnix != null && eventStartUnix > 0) {
        final DateTime dt = DateTime.fromMillisecondsSinceEpoch(
          eventStartUnix * 1000,
          isUtc: true,
        );
        const List<String> weekdays = <String>[
          'MON',
          'TUE',
          'WED',
          'THU',
          'FRI',
          'SAT',
          'SUN',
        ];
        eventDayBadge = '${weekdays[(dt.weekday - 1).clamp(0, 6)]} ${dt.day}';
      }
      final List<String> parts = <String>[
        if (eventStartUnix != null && eventStartUnix > 0)
          formatDmClockTime(eventStartUnix),
        if (eventTitle != null && eventTitle.isNotEmpty) eventTitle,
        if (eventLocationLabel != null && eventLocationLabel.isNotEmpty)
          eventLocationLabel,
      ];
      if (parts.isNotEmpty) {
        eventMeta = parts.join(' · ');
      }
    }
    final List<String> externalMediaUrls = isInternational
        ? List<String>.unmodifiable(<String>{
            ...ExternalMediaLinkSanitizer.extractSanitizedUrls(
              content,
              blockedHosts: blockedHosts,
            ),
            ...imageRefs
                .map(
                  (String rawRef) => ExternalMediaLinkSanitizer.sanitizeUrl(
                    rawRef,
                    blockedHosts: blockedHosts,
                  ),
                )
                .whereType<SanitizedExternalUrl>()
                .map((SanitizedExternalUrl u) => u.url),
          })
        : const <String>[];
    final List<String> externalImageUrls = isInternational
        ? List<String>.unmodifiable(<String>{
            ...imetaImageHintUrls
                .map(
                  (String rawRef) => ExternalMediaLinkSanitizer.sanitizeUrl(
                    rawRef,
                    blockedHosts: blockedHosts,
                    forceImageKind: true,
                  ),
                )
                .whereType<SanitizedExternalUrl>()
                .map((SanitizedExternalUrl u) => u.url),
            ...externalMediaUrls
                .map(
                  (String rawRef) => ExternalMediaLinkSanitizer.sanitizeUrl(
                    rawRef,
                    blockedHosts: blockedHosts,
                  ),
                )
                .whereType<SanitizedExternalUrl>()
                .where((SanitizedExternalUrl u) => u.kind == ExternalUrlKind.image)
                .map((SanitizedExternalUrl u) => u.url),
          })
        : const <String>[];
    if (isInternational && externalMediaUrls.isNotEmpty) {
      for (final String url in externalMediaUrls) {
        final RegExpMatch? m =
            RegExp(r'([0-9a-f]{64})(?:\.[a-z0-9]+)?$').firstMatch(url);
        final String? digest = m?.group(1);
        final Uint8List? cached =
            digest != null
                ? (_listingPhotoCache.get(digest) ??
                    _blossomImageCache.get(digest))
                : null;
        if (cached != null) {
          cachedPhotos.add(cached);
        }
      }
    }

    final int resolvedLikesCount = _resolvePostLikesCount(
      postId: id,
      isInternational: isInternational,
      cachedLikeCounts: _cachedLikeCounts,
      cachedTrendingLikeCounts: _cachedTrendingLikeCounts,
    );

    final int envZaps = (env['zaps_sats'] as num?)?.toInt() ?? 0;
    final int stateZaps =
        isInternational ? 0 : (_cachedRustZapTotalsLocal[id] ?? 0);
    final int rustZaps = envZaps > stateZaps ? envZaps : stateZaps;
    final int deltaZaps = _rustPostZapDeltas[id] ?? 0;
    final int resolvedZapsSats = rustZaps > deltaZaps ? rustZaps : deltaZaps;

    return TownsquarePostItem(
      id: id,
      kind: postKind,
      authorName: resolvedAuthorName,
      authorInitials: initials,
      authorPubkey: pubkey.isEmpty ? null : pubkey,
      authorPictureUrl: resolvedAuthorPictureUrl,
      timestampLabel: formatFeedTimestamp(
        createdAtUnix,
        nowUnix: _virtualNowUnixForTest,
      ),
      body: content,
      repliesCount: postReplies.length,
      repostsCount: _cachedRepostCounts[id] ?? 0,
      likesCount: resolvedLikesCount,
      zapsSats: resolvedZapsSats,
      hasPhoto: resolvedImageRefs.isNotEmpty ||
          cachedPhotos.isNotEmpty ||
          externalMediaUrls.isNotEmpty ||
          externalImageUrls.isNotEmpty,
      imageRefs: List<String>.unmodifiable(resolvedImageRefs),
      photoBytesList: List<Uint8List>.unmodifiable(cachedPhotos),
      isPinned: _cachedPinnedPostIds.contains(id),
      isAnnouncement: isAnnouncement,
      authorSlot: isShopSlot ? ProfileSlot.shop : ProfileSlot.personal,
      linkedListingId: linkedListingId,
      discountExpiresAtUnix: discountExpiresAtUnix,
      eventStartUnix: eventStartUnix,
      eventLocationLabel: eventLocationLabel,
      eventDayBadge: eventDayBadge,
      eventTitle: eventTitle,
      eventMeta: eventMeta,
      rsvpGoingCount: _cachedEventRsvpCounts[id] ?? 0,
      isGoing: _cachedEventGoingIds.contains(id),
      isRepostedByMe: _cachedRepostedPostIds.contains(id),
      isLikedByMe: _cachedLikedPostIds.contains(id),
      isSaved: _cachedSavedPostIds.contains(id),
      isOwnPost: isOwnPost,
      externalMediaUrls: externalMediaUrls,
      externalImageUrls: externalImageUrls,
      discountBadge: isDiscount
          ? (discountPct != null && discountPct.isNotEmpty
              ? '$discountPct% OFF · SATS'
              : 'SHOP DEAL')
          : null,
      discountCtaLabel: isDiscount
          ? (linkedListingId != null ? 'View Deal' : 'View Shop')
          : null,
      isInternational: isInternational,
      createdAtUnix: createdAtUnix,
      channelScope: channelScope,
    );
  }

  /// Hydrates a community Blossom image by canonical SHA-256 into `_blossomImageCache`
  /// and `_listingPhotoCache` via deduplicated authenticated `fetchAuthenticatedBlossomImage`
  /// (`C2`, `CR Blocking #2`).
  Future<void> _hydrateBlossomImageToCacheBackground(String sha256) async {
    if (!isLiveNetworkEnabled ||
        _disposing ||
        _disposed ||
        _handle == nullptr ||
        _blossomImageCache.get(sha256) != null ||
        _listingPhotoCache.get(sha256) != null ||
        !_inFlightBlossomHydrations.add(sha256)) {
      return;
    }
    try {
      final Uint8List? bytes = await fetchAuthenticatedBlossomImage(sha256);
      if (bytes != null && !_disposing && !_disposed) {
        _listingPhotoCache.putOwnedCopy(sha256, bytes);
      }
    } on Object {
      // Best-effort offline/network-tolerant hydration.
    } finally {
      _inFlightBlossomHydrations.remove(sha256);
    }
  }

  @visibleForTesting
  TownsquarePostItem envelopeToPostForTest(
    Map<String, dynamic> env, {
    bool isInternational = false,
  }) =>
      _envelopeToPost(env, isInternational: isInternational);

  @visibleForTesting
  PrivateDmMessage parseDmMapForTest(Map<String, dynamic> map) =>
      _parseDmMap(map);

  static int _extractTrendingItemLikeCount(Map<String, dynamic> item) {
    final int raw = (item['like_count'] as num?)?.toInt() ??
        (item['likes_count'] as num?)?.toInt() ??
        0;
    return raw < 0 ? 0 : raw;
  }

  static int _resolvePostLikesCount({
    required String postId,
    required bool isInternational,
    required Map<String, int> cachedLikeCounts,
    required Map<String, int> cachedTrendingLikeCounts,
  }) {
    final int? authoritative = cachedLikeCounts[postId];
    if (authoritative != null) {
      return authoritative < 0 ? 0 : authoritative;
    }
    if (isInternational) {
      final int? trending = cachedTrendingLikeCounts[postId];
      if (trending != null) {
        return trending < 0 ? 0 : trending;
      }
    }
    return 0;
  }

  static int _applyTrendingBatchLikeCount({
    required String postId,
    required int wireLikeCount,
    required Map<String, int> cachedLikeCounts,
    required Map<String, int> cachedTrendingLikeCounts,
  }) {
    final int normalized = wireLikeCount < 0 ? 0 : wireLikeCount;
    cachedTrendingLikeCounts[postId] = normalized;
    cachedLikeCounts[postId] = normalized;
    return normalized;
  }

  static int _applyToggleLikeOutcome({
    required String postId,
    required TownsquareScope scope,
    required bool active,
    required bool wasActive,
    int? authoritativeCount,
    required Map<String, int> cachedLikeCounts,
    required Map<String, int> cachedTrendingLikeCounts,
  }) {
    final int nextCount;
    if (authoritativeCount != null) {
      nextCount = authoritativeCount < 0 ? 0 : authoritativeCount;
    } else {
      final int prev = cachedLikeCounts[postId] ??
          (scope == TownsquareScope.international
              ? cachedTrendingLikeCounts[postId]
              : null) ??
          0;
      if (active != wasActive) {
        nextCount = active ? prev + 1 : (prev > 0 ? prev - 1 : 0);
      } else {
        nextCount = prev < 0 ? 0 : prev;
      }
    }
    cachedLikeCounts[postId] = nextCount;
    if (scope == TownsquareScope.international ||
        cachedTrendingLikeCounts.containsKey(postId)) {
      cachedTrendingLikeCounts[postId] = nextCount;
    }
    return nextCount;
  }

  static void _reconcileLikeCountCachesAfterStateRefresh({
    required Map<String, int> rustLikeCounts,
    required Map<String, int> cachedLikeCounts,
    required Map<String, int> cachedTrendingLikeCounts,
  }) {
    cachedLikeCounts
      ..clear()
      ..addAll(rustLikeCounts);
    for (final String postId in cachedTrendingLikeCounts.keys.toList()) {
      final int? rustCount = cachedLikeCounts[postId];
      if (rustCount != null) {
        cachedTrendingLikeCounts[postId] = rustCount < 0 ? 0 : rustCount;
      } else {
        final int preserved = cachedTrendingLikeCounts[postId] ?? 0;
        cachedLikeCounts[postId] = preserved < 0 ? 0 : preserved;
      }
    }
  }

  @visibleForTesting
  static int extractTrendingItemLikeCountForTest(Map<String, dynamic> item) =>
      _extractTrendingItemLikeCount(item);

  @visibleForTesting
  static int resolvePostLikesCountForTest({
    required String postId,
    required bool isInternational,
    required Map<String, int> cachedLikeCounts,
    required Map<String, int> cachedTrendingLikeCounts,
  }) =>
      _resolvePostLikesCount(
        postId: postId,
        isInternational: isInternational,
        cachedLikeCounts: cachedLikeCounts,
        cachedTrendingLikeCounts: cachedTrendingLikeCounts,
      );

  @visibleForTesting
  static int applyTrendingBatchLikeCountForTest({
    required String postId,
    required int wireLikeCount,
    required Map<String, int> cachedLikeCounts,
    required Map<String, int> cachedTrendingLikeCounts,
  }) =>
      _applyTrendingBatchLikeCount(
        postId: postId,
        wireLikeCount: wireLikeCount,
        cachedLikeCounts: cachedLikeCounts,
        cachedTrendingLikeCounts: cachedTrendingLikeCounts,
      );

  @visibleForTesting
  static int applyToggleLikeOutcomeForTest({
    required String postId,
    required TownsquareScope scope,
    required bool active,
    required bool wasActive,
    int? authoritativeCount,
    required Map<String, int> cachedLikeCounts,
    required Map<String, int> cachedTrendingLikeCounts,
  }) =>
      _applyToggleLikeOutcome(
        postId: postId,
        scope: scope,
        active: active,
        wasActive: wasActive,
        authoritativeCount: authoritativeCount,
        cachedLikeCounts: cachedLikeCounts,
        cachedTrendingLikeCounts: cachedTrendingLikeCounts,
      );

  @visibleForTesting
  static void reconcileLikeCountCachesAfterStateRefreshForTest({
    required Map<String, int> rustLikeCounts,
    required Map<String, int> cachedLikeCounts,
    required Map<String, int> cachedTrendingLikeCounts,
  }) =>
      _reconcileLikeCountCachesAfterStateRefresh(
        rustLikeCounts: rustLikeCounts,
        cachedLikeCounts: cachedLikeCounts,
        cachedTrendingLikeCounts: cachedTrendingLikeCounts,
      );

  void _refreshTownsquareStateFromRust() {
    if (_disposed || _disposing || _handle == nullptr) return;
    final Map<String, dynamic> resp = dispatchRuntimeCommandJson(
      const <String, dynamic>{'command': 'load_townsquare_state'},
      traceId: 'dart-ffi-ts-state-${_cmdCounter++}',
    );
    if (resp['status'] != 'ok') return;
    final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
    if (dto == null) return;

    if (dto['tourist_can_post_general'] is bool) {
      _cachedTouristCanPostGeneral = dto['tourist_can_post_general'] as bool;
    }
    if (dto['show_international_images'] is bool) {
      _cachedShowInternationalImages =
          dto['show_international_images'] as bool;
    }
    final String? pubBlossom =
        ExternalMediaLinkSanitizer.sanitizePublicBlossomOriginUrl(
      dto['public_blossom_server_url'] as String?,
    );
    if (pubBlossom != null) {
      _cachedPublicBlossomServerUrl = pubBlossom;
    }
    if (dto['active_member_roles'] is List<dynamic>) {
      final List<String> parsedRoles = _normalizeActiveMemberRolesList(
        dto['active_member_roles'] as List<dynamic>,
      );
      if (parsedRoles.isNotEmpty) {
        _cachedActiveCommunityRoles = parsedRoles;
        _activeMemberRolesHydratedFromRust = true;
      }
    }

    _cachedPinnedPostIds
      ..clear()
      ..addAll(_parseStringList(dto['pinned_post_ids']));
    _cachedSavedPostIds
      ..clear()
      ..addAll(_parseStringList(dto['saved_post_ids']));
    _cachedMutedPubkeys
      ..clear()
      ..addAll(
        _parseStringList(dto['muted_pubkeys'])
            .map((String s) => s.toLowerCase()),
      );
    _cachedHiddenPostIds
      ..clear()
      ..addAll(_parseStringList(dto['hidden_post_ids']));
    _cachedRepostedPostIds
      ..clear()
      ..addAll(_parseStringList(dto['reposted_post_ids']));

    _cachedRepostCounts.clear();
    if (dto['repost_counts'] is Map<dynamic, dynamic>) {
      (dto['repost_counts'] as Map<dynamic, dynamic>).forEach(
        (dynamic k, dynamic v) {
          final String key = k.toString().trim();
          final int? count = (v as num?)?.toInt();
          if (key.isNotEmpty && count != null) {
            _cachedRepostCounts[key] = count;
          }
        },
      );
    }

    _cachedLikedPostIds
      ..clear()
      ..addAll(_parseStringList(dto['liked_post_ids']));
    final Map<String, int> freshRustLikeCounts = <String, int>{};
    if (dto['like_counts'] is Map<dynamic, dynamic>) {
      (dto['like_counts'] as Map<dynamic, dynamic>).forEach(
        (dynamic k, dynamic v) {
          final String key = k.toString().trim();
          final int? count = (v as num?)?.toInt();
          if (key.isNotEmpty && count != null) {
            freshRustLikeCounts[key] = count < 0 ? 0 : count;
          }
        },
      );
    }
    _reconcileLikeCountCachesAfterStateRefresh(
      rustLikeCounts: freshRustLikeCounts,
      cachedLikeCounts: _cachedLikeCounts,
      cachedTrendingLikeCounts: _cachedTrendingLikeCounts,
    );

    _cachedRustZapTotalsLocal.clear();
    if (dto['zap_totals_sats'] is Map<dynamic, dynamic>) {
      (dto['zap_totals_sats'] as Map<dynamic, dynamic>).forEach(
        (dynamic k, dynamic v) {
          final String key = k.toString().trim();
          final int? sats = (v as num?)?.toInt();
          if (key.isNotEmpty && sats != null && sats >= 0) {
            _cachedRustZapTotalsLocal[key] = sats;
          }
        },
      );
    }

    _cachedEventRsvpCounts.clear();
    _cachedEventGoingIds.clear();
    final dynamic rawRsvps = dto['event_rsvps'];
    if (rawRsvps is Map<dynamic, dynamic>) {
      rawRsvps.forEach((dynamic k, dynamic v) {
        final String eventId = k.toString().trim();
        if (eventId.isEmpty) return;
        if (v is Map<dynamic, dynamic>) {
          final int count = (v['going_count'] as num?)?.toInt() ??
              (v['count'] as num?)?.toInt() ??
              0;
          _cachedEventRsvpCounts[eventId] = count;
          if ((v['is_going'] as bool?) == true ||
              (v['going'] as bool?) == true) {
            _cachedEventGoingIds.add(eventId);
          }
        } else if (v is num) {
          _cachedEventRsvpCounts[eventId] = v.toInt();
        }
      });
    }

    _cachedRepliesByPost.clear();
    final dynamic rawReplies = dto['replies'];
    if (rawReplies is Map<dynamic, dynamic>) {
      rawReplies.forEach((dynamic k, dynamic v) {
        final String rootId = k.toString().trim();
        if (rootId.isEmpty || v is! List<dynamic>) return;
        final List<TownsquareReplyItem> parsed = <TownsquareReplyItem>[];
        for (final dynamic item in v) {
          final Map<String, dynamic>? m = _tryDecodeJsonMap(item);
          if (m != null) {
            parsed.add(_parseReplyMap(m, fallbackRootId: rootId));
          }
        }
        _cachedRepliesByPost[rootId] = parsed;
      });
    } else if (rawReplies is List<dynamic>) {
      for (final dynamic item in rawReplies) {
        final Map<String, dynamic>? m = _tryDecodeJsonMap(item);
        if (m == null) continue;
        final TownsquareReplyItem reply = _parseReplyMap(m);
        if (reply.rootPostId.isNotEmpty) {
          _cachedRepliesByPost
              .putIfAbsent(reply.rootPostId, () => <TownsquareReplyItem>[])
              .add(reply);
        }
      }
    }
  }

  static List<String> _parseStringList(dynamic raw) {
    if (raw is! List<dynamic>) return const <String>[];
    final List<String> out = <String>[];
    for (final dynamic item in raw) {
      final String s = (item ?? '').toString().trim();
      if (s.isNotEmpty) out.add(s);
    }
    return out;
  }

  TownsquareReplyItem _parseReplyMap(
    Map<String, dynamic> map, {
    String fallbackRootId = '',
  }) {
    final String id = _nonEmptyString(map['id']) ?? 'reply_ffi_${_cmdCounter++}';
    final String rootPostId =
        _nonEmptyString(map['root_post_id']) ?? fallbackRootId;
    final String pubkey = _nonEmptyString(map['author_pubkey']) ??
        _nonEmptyString(map['pubkey']) ??
        '';
    final int createdAt = (map['created_at_unix'] as num?)?.toInt() ??
        (map['created_at'] as num?)?.toInt() ??
        0;
    final String body = (map['body'] ?? map['content'] ?? '').toString();
    final UserProfileModel? known = pubkey.isNotEmpty
        ? (_cachedSyncedProfiles[pubkey] ??
            _cachedInternationalProfiles[pubkey] ??
            (_cachedPersonalProfile?.pubkey == pubkey
                ? _cachedPersonalProfile
                : (_cachedShopProfile?.pubkey == pubkey
                    ? _cachedShopProfile
                    : null)))
        : null;
    final String authorName = _nonEmptyString(map['author_name']) ??
        known?.displayName ??
        (pubkey.length >= 8 ? 'Member ${pubkey.substring(0, 8)}…' : 'Member');
    final bool isOwn = pubkey.isNotEmpty &&
        (pubkey == _provisionedPubkey ||
            pubkey == _provisionedShopPubkey ||
            pubkey == _cachedPersonalProfile?.pubkey ||
            pubkey == _cachedShopProfile?.pubkey);
    return TownsquareReplyItem(
      id: id,
      rootPostId: rootPostId,
      authorPubkey: pubkey,
      authorName: authorName,
      authorInitials: _deriveInitials(authorName, pubkey),
      authorPictureUrl:
          _nonEmptyString(map['author_picture_url']) ?? known?.pictureUrl,
      body: body,
      timestampLabel: _nonEmptyString(map['timestamp_label']) ??
          formatFeedTimestamp(createdAt, nowUnix: _virtualNowUnixForTest),
      createdAtUnix: createdAt,
      isOwnReply: isOwn,
    );
  }

  @override
  TownsquarePublishResult publishTownsquarePost({
    required TownsquareScope scope,
    TownsquareScope? originScope,
    String channelH = 'general',
    required String content,
    int? discountPercent,
    TownsquarePostKind? postKind,
    ProfileSlot? authorSlot,
    List<Uint8List>? photoBytesList,
    List<String>? imageRefs,
    String? linkedListingId,
    int? discountExpiresAtUnix,
    String? eventTitle,
    int? eventStartUnix,
    String? eventLocationLabel,
    bool pinAnnouncement = false,
    String? replyToPostId,
    String? replyToAuthorPubkey,
  }) {
    _ensureOpen();
    _guardNoNul(channelH, 'channelH');
    _guardNoNul(content, 'content');
    if (linkedListingId != null) _guardNoNul(linkedListingId, 'linkedListingId');
    if (eventTitle != null) _guardNoNul(eventTitle, 'eventTitle');
    if (eventLocationLabel != null) {
      _guardNoNul(eventLocationLabel, 'eventLocationLabel');
    }
    if (replyToPostId != null) _guardNoNul(replyToPostId, 'replyToPostId');
    if (replyToAuthorPubkey != null) {
      _guardNoNul(replyToAuthorPubkey, 'replyToAuthorPubkey');
    }
    final String traceId = 'dart-ffi-pub-post-${_cmdCounter++}';
    if (scope == TownsquareScope.dms) {
      return TownsquarePublishResult(
        success: false,
        errorCode: 'RELAY_KIND_UNSUPPORTED',
        message: 'Switch to Community or International to publish a post.',
        traceId: traceId,
      );
    }

    final List<({String digest, Uint8List bytes, String mimeType})> stagedPhotos =
        <({String digest, Uint8List bytes, String mimeType})>[];
    final List<String> finalImageRefs = <String>[];
    final List<String> providedImageRefs = <String>[
      if (imageRefs != null)
        ...imageRefs.map((String r) => r.trim()).where((String r) => r.isNotEmpty),
    ];

    try {
      // CR Blocking #2: in live network mode on International, NEVER fabricate an
      // unuploaded 404 URL from raw photoBytesList without verified pre-uploaded imageRefs!
      if (scope == TownsquareScope.international &&
          isLiveNetworkEnabled &&
          photoBytesList != null &&
          photoBytesList.isNotEmpty &&
          providedImageRefs.isEmpty) {
        return TownsquarePublishResult(
          success: false,
          errorCode: 'MEDIA_UPLOAD_FAILED',
          message:
              'Upload photos to your public Blossom server before publishing to International.',
          traceId: traceId,
        );
      }
      if (photoBytesList != null && photoBytesList.isNotEmpty) {
        for (final Uint8List rawPhoto in photoBytesList.take(4)) {
          try {
            final PickedProfileImage sanitized =
                sanitizePickedImageBytes(rawPhoto);
            final Uint8List sanitizedBytes = sanitized.bytes;
            final String digest = sha256Hex(sanitizedBytes);
            stagedPhotos.add((
              digest: digest,
              bytes: sanitizedBytes,
              mimeType: sanitized.mimeType,
            ));
            if (scope == TownsquareScope.international) {
              if (!isLiveNetworkEnabled && providedImageRefs.isEmpty) {
                final String ext = sanitized.mimeType == 'image/jpeg'
                    ? 'jpg'
                    : (sanitized.mimeType == 'image/webp' ? 'webp' : 'png');
                finalImageRefs.add('$_cachedPublicBlossomServerUrl/$digest.$ext');
              }
            } else {
              finalImageRefs.add('blossom://$digest');
            }
          } on ImageValidationException catch (e) {
            return TownsquarePublishResult(
              success: false,
              errorCode: e.errorCode,
              message: e.message,
              traceId: traceId,
            );
          } on FormatException catch (e) {
            return TownsquarePublishResult(
              success: false,
              errorCode: 'IMAGE_FORMAT_UNSUPPORTED',
              message: e.message,
              traceId: traceId,
            );
          }
        }
      }
      for (final String cleanRef in providedImageRefs) {
        _guardNoNul(cleanRef, 'imageRefs');
        if (!finalImageRefs.contains(cleanRef) && finalImageRefs.length < 4) {
          finalImageRefs.add(cleanRef);
        }
      }

      final String scopeWire = _scopeToWire(scope);
      final String originWire = _scopeToWire(originScope ?? scope);
      final Map<String, dynamic> cmd = <String, dynamic>{
        'command': 'publish_townsquare_post',
        'scope': scopeWire,
        'origin_scope': originWire,
        'channel_h': channelH,
        'content': content,
        'discount_percent': discountPercent,
        if (postKind != null && postKind != TownsquarePostKind.article)
          'post_kind': postKind.name,
        if (authorSlot != null) 'author_slot': authorSlot.wireName,
        if (finalImageRefs.isNotEmpty) 'image_refs': finalImageRefs,
        if (linkedListingId != null && linkedListingId.trim().isNotEmpty)
          'linked_listing_id': linkedListingId.trim(),
        if (discountExpiresAtUnix != null)
          'discount_expires_at_unix': discountExpiresAtUnix,
        if (eventTitle != null && eventTitle.trim().isNotEmpty)
          'event_title': eventTitle.trim(),
        if (eventStartUnix != null) 'event_start_unix': eventStartUnix,
        if (eventLocationLabel != null && eventLocationLabel.trim().isNotEmpty)
          'event_location_label': eventLocationLabel.trim(),
        if (pinAnnouncement) 'pin_announcement': true,
        if (replyToPostId != null && replyToPostId.trim().isNotEmpty)
          'reply_to_post_id': replyToPostId.trim(),
        if (replyToAuthorPubkey != null &&
            replyToAuthorPubkey.trim().isNotEmpty)
          'reply_to_author_pubkey': replyToAuthorPubkey.trim(),
      };

      final Map<String, dynamic> resp = _lib.dispatch(_handle, cmd, traceId);
      if (resp['status'] == 'ok') {
        for (final ({String digest, Uint8List bytes, String mimeType}) photo
            in stagedPhotos) {
          _listingPhotoCache.putOwnedCopy(photo.digest, photo.bytes);
          // Strictly upload to private community Blossom ONLY for LocalCommunity posts (`ADR-0006` §10.6 #5)!
          if (scope == TownsquareScope.community &&
              isLiveNetworkEnabled &&
              _storageRootDir != null) {
            final Uint8List uploadCopy = Uint8List.fromList(photo.bytes);
            _uploadListingPhotoToBlossomBackground(
              bytes: uploadCopy,
              mimeType: photo.mimeType,
            ).ignore();
          }
        }
        final String rawJson = resp['message'] as String;
        final Map<String, dynamic>? env = _tryDecodeJsonMap(rawJson);
        if (replyToPostId == null &&
            pinAnnouncement &&
            env != null &&
            env['id'] is String) {
          final String pinnedId = env['id'] as String;
          final List<String> updatedPins = <String>[
            pinnedId,
            ..._cachedPinnedPostIds.where((String id) => id != pinnedId),
          ];
          _cachedPinnedPostIds
            ..clear()
            ..addAll(updatedPins.take(2));
        }
        final TownsquarePostItem? post = env != null && env['id'] is String
            ? _envelopeToPost(
                env,
                isInternational: scope == TownsquareScope.international,
              )
            : null;
        return TownsquarePublishResult(
          success: true,
          post: post,
          rawEventJson: rawJson,
          message: 'Signed & published via Rust BIP-340 Schnorr.',
          traceId: traceId,
        );
      }
      final ({
        String code,
        String message,
        String? traceId,
        String? pendingConfirmTargetSha256,
      }) err = _extractError(resp);
      return TownsquarePublishResult(
        success: false,
        errorCode: err.code,
        message: err.message,
        traceId: err.traceId ?? traceId,
      );
    } finally {
      for (final ({String digest, Uint8List bytes, String mimeType}) photo
          in stagedPhotos) {
        AppRuntimeFacade.zeroizeByteBuffer(photo.bytes);
      }
    }
  }

  @override
  Future<TownsquarePublishResult> publishTownsquarePostWithPhotos({
    required TownsquareScope scope,
    TownsquareScope? originScope,
    String channelH = 'general',
    required String content,
    int? discountPercent,
    TownsquarePostKind? postKind,
    ProfileSlot? authorSlot,
    List<Uint8List>? photoBytesList,
    List<String>? imageRefs,
    String? linkedListingId,
    int? discountExpiresAtUnix,
    String? eventTitle,
    int? eventStartUnix,
    String? eventLocationLabel,
    bool pinAnnouncement = false,
    String? replyToPostId,
    String? replyToAuthorPubkey,
  }) async {
    _ensureOpen();
    final List<String> resolvedRefs = <String>[
      if (imageRefs != null)
        ...imageRefs.map((String r) => r.trim()).where((String r) => r.isNotEmpty),
    ];
    if (photoBytesList != null && photoBytesList.isNotEmpty) {
      if (scope == TownsquareScope.international) {
        if (resolvedRefs.isEmpty) {
          final TownsquarePhotoUploadBatchResult uploaded =
              await uploadInternationalPostPhotos(photoBytesList);
          if (!uploaded.success) {
            return TownsquarePublishResult(
              success: false,
              errorCode: uploaded.errorCode,
              message: uploaded.message,
              traceId: uploaded.traceId,
            );
          }
          for (final String url in uploaded.urls) {
            if (!resolvedRefs.contains(url) && resolvedRefs.length < 4) {
              resolvedRefs.add(url);
            }
          }
        }
      } else if (scope == TownsquareScope.community) {
        // C4: Upload to Class B-1 Blossom FIRST so Rust signs the kind:1 event
        // with Rust's authoritative post-EXIF-strip `blossom://<rust_sha256>`.
        final TownsquarePhotoUploadBatchResult uploaded =
            await uploadCommunityPhotos(photoBytesList);
        if (!uploaded.success) {
          return TownsquarePublishResult(
            success: false,
            errorCode: uploaded.errorCode,
            message: uploaded.message,
            traceId: uploaded.traceId,
          );
        }
        for (final String ref in uploaded.urls) {
          if (!resolvedRefs.contains(ref) && resolvedRefs.length < 4) {
            resolvedRefs.add(ref);
          }
        }
      }
    }
    return publishTownsquarePost(
      scope: scope,
      originScope: originScope,
      channelH: channelH,
      content: content,
      discountPercent: discountPercent,
      postKind: postKind,
      authorSlot: authorSlot,
      photoBytesList: null,
      imageRefs: resolvedRefs.isNotEmpty ? resolvedRefs : null,
      linkedListingId: linkedListingId,
      discountExpiresAtUnix: discountExpiresAtUnix,
      eventTitle: eventTitle,
      eventStartUnix: eventStartUnix,
      eventLocationLabel: eventLocationLabel,
      pinAnnouncement: pinAnnouncement,
      replyToPostId: replyToPostId,
      replyToAuthorPubkey: replyToAuthorPubkey,
    );
  }

  static String _deriveInitials(String displayName, String pubkey) {
    final List<String> parts = displayName
        .trim()
        .split(RegExp(r'\s+'))
        .where((String p) => p.isNotEmpty)
        .toList();
    if (parts.length >= 2) {
      return '${parts[0][0]}${parts[1][0]}'.toUpperCase();
    }
    if (parts.length == 1 && parts[0].length >= 2) {
      return parts[0].substring(0, 2).toUpperCase();
    }
    if (pubkey.length >= 2) {
      return pubkey.substring(0, 2).toUpperCase();
    }
    return 'KM';
  }

  @override
  String formatL1AddressChunks(String address) =>
      formatChunkedL1Address(address);

  @override
  List<DirectoryCard7Fields> loadPublicDirectory() => isLiveCommunityMode
      ? const <DirectoryCard7Fields>[]
      : _contentDelegate.loadPublicDirectory();

  @override
  List<TownsquarePostItem> loadTownsquareFeed({
    required TownsquareScope scope,
  }) {
    if (scope == TownsquareScope.dms) {
      return const <TownsquarePostItem>[];
    }
    if (_cachedPersonalProfile == null &&
        _cachedSyncedProfiles.isEmpty &&
        _cachedInternationalProfiles.isEmpty &&
        !_disposed &&
        _handle != nullptr) {
      try {
        _refreshProfileStateFromRust();
      } on StateError {
        // Proceed with feed loading if profile state is not yet initialized.
      }
    }
    _refreshTownsquareStateFromRust();
    final List<Map<String, dynamic>> liveRaw = loadLiveTownsquareEvents(scope);
    final List<TownsquarePostItem> livePosts = liveRaw.reversed
        .where(_isDisplayableTownsquareEvent)
        .map(
          (Map<String, dynamic> env) => _envelopeToPost(
            env,
            isInternational: scope == TownsquareScope.international,
          ),
        )
        .where(
          (TownsquarePostItem p) =>
              !_cachedHiddenPostIds.contains(p.id) &&
              (p.authorPubkey == null ||
                  !_cachedMutedPubkeys
                      .contains(p.authorPubkey!.trim().toLowerCase())) &&
              (scope != TownsquareScope.international ||
                  !ExternalMediaLinkSanitizer.isUnreadableMachinePayload(
                    p.body,
                  )),
        )
        .toList();
    if (isLiveCommunityMode) {
      return List<TownsquarePostItem>.unmodifiable(livePosts);
    }
    final Set<String> liveIds =
        livePosts.map((TownsquarePostItem p) => p.id).toSet();
    final List<TownsquarePostItem> fallback = _contentDelegate
        .loadTownsquareFeed(scope: scope)
        .where(
          (TownsquarePostItem p) =>
              !liveIds.contains(p.id) &&
              !_cachedHiddenPostIds.contains(p.id) &&
              (p.authorPubkey == null ||
                  !_cachedMutedPubkeys
                      .contains(p.authorPubkey!.trim().toLowerCase())),
        )
        .toList();
    return List<TownsquarePostItem>.unmodifiable(
      <TownsquarePostItem>[...livePosts, ...fallback],
    );
  }

  @override
  List<TownsquareReplyItem> loadTownsquareReplies(String postId) {
    _ensureOpen();
    _guardNoNul(postId, 'postId');
    _refreshTownsquareStateFromRust();
    final List<TownsquareReplyItem> live =
        _cachedRepliesByPost[postId.trim()] ?? const <TownsquareReplyItem>[];
    final List<TownsquareReplyItem> filteredLive = live
        .where(
          (TownsquareReplyItem r) =>
              !_cachedMutedPubkeys.contains(r.authorPubkey.trim().toLowerCase()),
        )
        .toList();
    if (filteredLive.isNotEmpty || isLiveCommunityMode) {
      return List<TownsquareReplyItem>.unmodifiable(filteredLive);
    }
    return _contentDelegate.loadTownsquareReplies(postId);
  }

  @override
  TownsquarePublishResult replyToTownsquarePost({
    required String rootPostId,
    required TownsquareScope scope,
    required String content,
    String? rootAuthorPubkey,
  }) {
    return publishTownsquarePost(
      scope: scope,
      originScope: scope,
      content: content,
      replyToPostId: rootPostId,
      replyToAuthorPubkey: rootAuthorPubkey,
    );
  }

  @override
  TownsquareActionResult repostTownsquarePost({
    required String postId,
    required TownsquareScope scope,
  }) {
    _ensureOpen();
    _guardNoNul(postId, 'postId');
    final String traceId = 'dart-ffi-ts-repost-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'repost_townsquare_post',
        'post_id': postId,
        'scope': _scopeToWire(scope),
        'origin_scope': _scopeToWire(scope),
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final int? count = (dto?['count'] as num?)?.toInt() ??
          (dto?['reposts_count'] as num?)?.toInt() ??
          (dto?['repost_count'] as num?)?.toInt();
      final bool wasActive = _cachedRepostedPostIds.contains(postId);
      final bool active = (dto?['reposted'] as bool?) ??
          (dto?['active'] as bool?) ??
          true;
      if (active) {
        _cachedRepostedPostIds.add(postId);
      } else {
        _cachedRepostedPostIds.remove(postId);
      }
      if (count != null) {
        _cachedRepostCounts[postId] = count < 0 ? 0 : count;
      } else if (active != wasActive) {
        final int prev = _cachedRepostCounts[postId] ?? 0;
        _cachedRepostCounts[postId] =
            active ? prev + 1 : (prev > 0 ? prev - 1 : 0);
      }
      return TownsquareActionResult(
        success: true,
        message: active ? 'Reposted.' : 'Repost removed.',
        count: _cachedRepostCounts[postId] ?? count,
        active: active,
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return TownsquareActionResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  TownsquareActionResult toggleLikeTownsquarePost({
    required String postId,
    required TownsquareScope scope,
  }) {
    _ensureOpen();
    _guardNoNul(postId, 'postId');
    final String traceId = 'dart-ffi-ts-like-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'toggle_like_townsquare_post',
        'scope': _scopeToWire(scope),
        'post_id': postId,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final int? count = (dto?['likes_count'] as num?)?.toInt() ??
          (dto?['like_count'] as num?)?.toInt() ??
          (dto?['count'] as num?)?.toInt();
      final bool wasActive = _cachedLikedPostIds.contains(postId);
      final bool active = (dto?['liked'] as bool?) ??
          (dto?['active'] as bool?) ??
          !wasActive;
      if (active) {
        _cachedLikedPostIds.add(postId);
      } else {
        _cachedLikedPostIds.remove(postId);
      }
      final int resolvedCount = _applyToggleLikeOutcome(
        postId: postId,
        scope: scope,
        active: active,
        wasActive: wasActive,
        authoritativeCount: count,
        cachedLikeCounts: _cachedLikeCounts,
        cachedTrendingLikeCounts: _cachedTrendingLikeCounts,
      );
      return TownsquareActionResult(
        success: true,
        message: active ? 'Liked.' : 'Like removed.',
        count: resolvedCount,
        active: active,
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return TownsquareActionResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  String get publicBlossomServerUrl => _cachedPublicBlossomServerUrl;

  @override
  bool get showInternationalImages => _cachedShowInternationalImages;

  @override
  Set<String> get privateCommunityHosts {
    final Set<String> hosts = <String>{};
    void addHostFromUrl(String? rawUrl) {
      if (rawUrl == null || rawUrl.trim().isEmpty) return;
      final Uri? u = Uri.tryParse(rawUrl.trim());
      if (u != null && u.host.trim().isNotEmpty) {
        hosts.add(u.host.trim().toLowerCase());
      }
    }

    if (activeRelayHost != null && activeRelayHost!.trim().isNotEmpty) {
      hosts.add(activeRelayHost!.trim().toLowerCase());
    }
    addHostFromUrl(_cachedActiveCommunity?.relayUrl);
    addHostFromUrl(_cachedActiveCommunity?.blossomUrl);
    addHostFromUrl(_cachedActiveBlossomUrl);
    addHostFromUrl(_activeBlossomOriginUrl());
    for (final CommunitySummaryModel c in _cachedCommunities) {
      addHostFromUrl(c.relayUrl);
      addHostFromUrl(c.blossomUrl);
    }
    return Set<String>.unmodifiable(hosts);
  }

  @override
  TownsquareActionResult configureInternationalMedia({
    String? publicBlossomServerUrl,
    bool? showInternationalImages,
  }) {
    _ensureOpen();
    if (publicBlossomServerUrl != null) {
      _guardNoNul(publicBlossomServerUrl, 'publicBlossomServerUrl');
    }
    final String traceId = 'dart-ffi-intl-media-${_cmdCounter++}';
    String? canonicalUrl;
    if (publicBlossomServerUrl != null) {
      canonicalUrl = ExternalMediaLinkSanitizer.sanitizePublicBlossomOriginUrl(
        publicBlossomServerUrl,
      );
      if (canonicalUrl == null) {
        return TownsquareActionResult(
          success: false,
          errorCode: 'WALLET_LNURL_SSRF_BLOCKED',
          message: 'Enter a valid HTTPS public Blossom server URL.',
          traceId: traceId,
        );
      }
      final String? host = Uri.tryParse(canonicalUrl)?.host.toLowerCase();
      final Set<String> privateHosts = <String>{
        'relay.kijiji.example',
        'kilifi.circular.example',
        ...privateCommunityHosts,
      };
      if (host != null && privateHosts.contains(host)) {
        return TownsquareActionResult(
          success: false,
          errorCode: 'RELAY_SCOPE_LEAK_BLOCKED',
          message:
              'Private community servers cannot be used as your public International media host.',
          traceId: traceId,
        );
      }
    }

    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'configure_international_media',
        if (canonicalUrl != null) 'public_blossom_server_url': canonicalUrl,
        if (showInternationalImages != null)
          'show_international_images': showInternationalImages,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final String? updatedUrl =
          ExternalMediaLinkSanitizer.sanitizePublicBlossomOriginUrl(
        dto?['public_blossom_server_url'] as String?,
      );
      if (updatedUrl != null) {
        _cachedPublicBlossomServerUrl = updatedUrl;
      } else if (canonicalUrl != null) {
        _cachedPublicBlossomServerUrl = canonicalUrl;
      }
      if (dto?['show_international_images'] is bool) {
        _cachedShowInternationalImages =
            dto!['show_international_images'] as bool;
      } else if (showInternationalImages != null) {
        _cachedShowInternationalImages = showInternationalImages;
      }
      return TownsquareActionResult(
        success: true,
        message: 'International media settings updated.',
        active: _cachedShowInternationalImages,
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return TownsquareActionResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  TownsquareActionResult toggleEventRsvp({
    required String eventPostId,
    required bool going,
  }) {
    _ensureOpen();
    _guardNoNul(eventPostId, 'eventPostId');
    final String traceId = 'dart-ffi-ts-rsvp-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'rsvp_townsquare_event',
        'event_post_id': eventPostId,
        'status': going ? 'accepted' : 'declined',
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final int? count = (dto?['going_count'] as num?)?.toInt() ??
          (dto?['count'] as num?)?.toInt();
      if (going) {
        _cachedEventGoingIds.add(eventPostId);
      } else {
        _cachedEventGoingIds.remove(eventPostId);
      }
      if (count != null) {
        _cachedEventRsvpCounts[eventPostId] = count;
      }
      return TownsquareActionResult(
        success: true,
        message: going ? 'Marked as Going.' : 'RSVP cancelled.',
        count: count,
        active: going,
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return TownsquareActionResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  bool toggleSaveTownsquarePost({
    required String postId,
    required bool saved,
  }) {
    _ensureOpen();
    _guardNoNul(postId, 'postId');
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'toggle_save_townsquare_post',
        'post_id': postId,
        'saved': saved,
      },
      'dart-ffi-ts-save-${_cmdCounter++}',
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      if (dto != null && dto['saved_post_ids'] is List<dynamic>) {
        _cachedSavedPostIds
          ..clear()
          ..addAll(_parseStringList(dto['saved_post_ids']));
      } else if (saved) {
        _cachedSavedPostIds.add(postId);
      } else {
        _cachedSavedPostIds.remove(postId);
      }
      if (!isLiveCommunityMode) {
        _contentDelegate.toggleSaveTownsquarePost(postId: postId, saved: saved);
      }
      return saved;
    }
    if (!isLiveCommunityMode) {
      if (saved) {
        _cachedSavedPostIds.add(postId);
      } else {
        _cachedSavedPostIds.remove(postId);
      }
      _contentDelegate.toggleSaveTownsquarePost(postId: postId, saved: saved);
      return saved;
    }
    return _cachedSavedPostIds.contains(postId);
  }

  @override
  Set<String> loadSavedTownsquarePostIds() {
    _ensureOpen();
    _refreshTownsquareStateFromRust();
    if (isLiveCommunityMode) {
      return Set<String>.unmodifiable(_cachedSavedPostIds);
    }
    return Set<String>.unmodifiable(<String>{
      ..._cachedSavedPostIds,
      ..._contentDelegate.loadSavedTownsquarePostIds(),
    });
  }

  @override
  TownsquareActionResult deleteTownsquarePost({
    required String postId,
    required TownsquareScope scope,
  }) {
    _ensureOpen();
    _guardNoNul(postId, 'postId');
    final String traceId = 'dart-ffi-ts-del-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'delete_townsquare_post',
        'post_id': postId,
        'scope': _scopeToWire(scope),
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      _cachedSavedPostIds.remove(postId);
      _cachedPinnedPostIds.remove(postId);
      return TownsquareActionResult(
        success: true,
        message: scope == TownsquareScope.international
            ? 'Deletion request sent to public relays.'
            : 'Post deleted from Townsquare.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return TownsquareActionResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  TownsquareActionResult moderateTownsquarePost({
    required String postId,
    required String action,
    String? reason,
  }) {
    _ensureOpen();
    _guardNoNul(postId, 'postId');
    _guardNoNul(action, 'action');
    if (reason != null) _guardNoNul(reason, 'reason');
    final String traceId = 'dart-ffi-ts-mod-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'moderate_townsquare_post',
        'post_id': postId,
        'action': action,
        if (reason != null && reason.trim().isNotEmpty) 'reason': reason.trim(),
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final String act = action.trim().toLowerCase();
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      if (dto != null && dto['pinned_post_ids'] is List<dynamic>) {
        _cachedPinnedPostIds
          ..clear()
          ..addAll(_parseStringList(dto['pinned_post_ids']));
      } else if (act == 'pin') {
        _cachedPinnedPostIds.add(postId);
      } else if (act == 'unpin' || act == 'hide') {
        _cachedPinnedPostIds.remove(postId);
      }
      if (dto != null && dto['hidden_post_ids'] is List<dynamic>) {
        _cachedHiddenPostIds
          ..clear()
          ..addAll(_parseStringList(dto['hidden_post_ids']));
      } else if (act == 'hide') {
        _cachedHiddenPostIds.add(postId);
      }
      return TownsquareActionResult(
        success: true,
        message: 'Moderation action applied.',
        active: act != 'unpin',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return TownsquareActionResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  bool toggleMutePubkey({
    required String pubkey,
    required bool muted,
  }) {
    _ensureOpen();
    _guardNoNul(pubkey, 'pubkey');
    final String clean = pubkey.trim().toLowerCase();
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'toggle_mute_pubkey',
        'pubkey': clean,
        'muted': muted,
      },
      'dart-ffi-ts-mute-${_cmdCounter++}',
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      if (dto != null && dto['muted_pubkeys'] is List<dynamic>) {
        _cachedMutedPubkeys
          ..clear()
          ..addAll(
            _parseStringList(dto['muted_pubkeys'])
                .map((String s) => s.toLowerCase()),
          );
      } else if (muted) {
        _cachedMutedPubkeys.add(clean);
      } else {
        _cachedMutedPubkeys.remove(clean);
      }
      if (!isLiveCommunityMode) {
        _contentDelegate.toggleMutePubkey(pubkey: clean, muted: muted);
      }
      return muted;
    }
    return _cachedMutedPubkeys.contains(clean);
  }

  @override
  Set<String> loadMutedPubkeys() {
    _ensureOpen();
    _refreshTownsquareStateFromRust();
    if (isLiveCommunityMode) {
      return Set<String>.unmodifiable(_cachedMutedPubkeys);
    }
    return Set<String>.unmodifiable(<String>{
      ..._cachedMutedPubkeys,
      ..._contentDelegate.loadMutedPubkeys(),
    });
  }

  @override
  bool get touristCanPostGeneral => _cachedTouristCanPostGeneral;

  @override
  bool get isActiveMemberTourist {
    final List<String> roles = loadActiveMemberRoles()
        .map((String r) => r.trim().toLowerCase())
        .where((String r) => r.isNotEmpty)
        .toList();
    return roles.isNotEmpty && roles.every((String r) => r == 'tourist');
  }

  @override
  bool get isActiveMemberSteward => loadActiveMemberRoles().any((String r) {
        final String norm = r.trim().toLowerCase();
        return norm == 'owner' || norm == 'board_admin' || norm == 'moderator';
      });

  @override
  bool get canPublishAnnouncements => loadActiveMemberRoles().any((String r) {
        final String norm = r.trim().toLowerCase();
        return norm == 'owner' ||
            norm == 'board_admin' ||
            norm == 'moderator' ||
            norm == 'educator';
      });

  @override
  bool get canPublishMerchantDeals => loadActiveMemberRoles().any((String r) {
        final String norm = r.trim().toLowerCase();
        return norm == 'verified_merchant' ||
            norm == 'merchant_owner' ||
            norm == 'shop_manager';
      });

  ChatGroupModel _parseChatGroupMap(Map<String, dynamic> m) {
    final String id = _nonEmptyString(m['id']) ?? 'grp_ffi_${_cmdCounter++}';
    final List<String> members = _parseStringList(m['member_pubkeys']);
    return ChatGroupModel(
      id: id,
      name: (m['name'] ?? 'Group').toString(),
      kind: ChatGroupKind.fromWire(m['kind']),
      visibility: ChatGroupVisibility.fromWire(m['visibility']),
      description: (m['description'] ?? '').toString(),
      channelSlug: _nonEmptyString(m['channel_slug']),
      memberPubkeys: List<String>.unmodifiable(members),
      memberCount: (m['member_count'] as num?)?.toInt() ?? members.length,
      creatorPubkey: _nonEmptyString(m['creator_pubkey']),
      isJoined: (m['is_joined'] as bool?) ?? false,
      isArchived: (m['is_archived'] as bool?) ?? false,
      canWrite: (m['can_write'] as bool?) ?? true,
      canModerate: (m['can_moderate'] as bool?) ?? false,
      unreadCount: (m['unread_count'] as num?)?.toInt() ?? 0,
      lastMessagePreview: _nonEmptyString(m['last_message_preview']),
      lastMessageUnix: (m['last_message_unix'] as num?)?.toInt(),
    );
  }

  GroupChatMessageModel _parseGroupMessageMap(
    Map<String, dynamic> m, {
    String fallbackGroupId = '',
  }) {
    final String id = _nonEmptyString(m['id']) ?? 'gmsg_ffi_${_cmdCounter++}';
    final String groupId = _nonEmptyString(m['group_id']) ?? fallbackGroupId;
    final String senderPk = _nonEmptyString(m['sender_pubkey']) ?? '';
    final String senderName = _nonEmptyString(m['sender_name']) ??
        _cachedSyncedProfiles[senderPk]?.displayName ??
        (senderPk.length >= 8 ? 'Member ${senderPk.substring(0, 8)}…' : 'Member');
    final int createdAt = (m['created_at_unix'] as num?)?.toInt() ??
        (m['created_at'] as num?)?.toInt() ??
        0;
    final bool isOutgoing = (m['is_outgoing'] as bool?) ??
        (senderPk.isNotEmpty &&
            (senderPk == _provisionedPubkey ||
                senderPk == _cachedPersonalProfile?.pubkey));
    final String? rawImageUrl = _nonEmptyString(m['image_url']);
    final String? pinnedImageUrl = rawImageUrl != null
        ? AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
            rawImageUrl,
            allowedBlossomOriginUrl: activeBlossomOriginUrl,
          )
        : null;
    final String? rawImageSha = _nonEmptyString(m['image_sha256'])?.toLowerCase();
    final String? imageSha = (rawImageSha != null &&
            _canonicalHex64Pattern.hasMatch(rawImageSha))
        ? rawImageSha
        : (pinnedImageUrl != null
            ? AppRuntimeFacade.extractPinnedBlossomSha256(
                pinnedImageUrl,
                allowedBlossomOriginUrl: activeBlossomOriginUrl,
              )
            : null);
    final String? imageMime = _nonEmptyString(m['image_mime'])?.toLowerCase();
    final Uint8List? cachedPhoto = imageSha != null
        ? (_blossomImageCache.get(imageSha) ?? _listingPhotoCache.get(imageSha))
        : null;
    if (cachedPhoto == null &&
        imageSha != null &&
        pinnedImageUrl != null &&
        isLiveNetworkEnabled &&
        _storageRootDir != null) {
      _hydrateBlossomImageToCacheBackground(imageSha).ignore();
    }
    return GroupChatMessageModel(
      id: id,
      groupId: groupId,
      senderPubkey: senderPk,
      senderName: senderName,
      senderInitials: _deriveInitials(senderName, senderPk),
      body: (m['body'] ?? m['content'] ?? '').toString(),
      timestampLabel: _nonEmptyString(m['timestamp_label']) ??
          (createdAt > 0 ? formatDmClockTime(createdAt) : 'Now'),
      createdAtUnix: createdAt,
      isOutgoing: isOutgoing,
      protocolLabel: _nonEmptyString(m['protocol_label']) ?? 'Community Group',
      imageUrl: pinnedImageUrl,
      imageSha256: pinnedImageUrl != null ? imageSha : null,
      imageMime: pinnedImageUrl != null ? imageMime : null,
      localPhotoBytes: cachedPhoto,
    );
  }

  @override
  List<ChatGroupModel> loadChatGroups() {
    _ensureOpen();
    final Map<String, dynamic> resp = dispatchRuntimeCommandJson(
      const <String, dynamic>{'command': 'load_chat_groups'},
      traceId: 'dart-ffi-chat-groups-${_cmdCounter++}',
    );
    final List<ChatGroupModel> live = <ChatGroupModel>[];
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      _syncRustUnreadFromDto(dto);
      final dynamic rawList = dto?['groups'] ??
          (resp['groups'] is List<dynamic> ? resp['groups'] : null);
      if (rawList is List<dynamic>) {
        for (final dynamic item in rawList) {
          final Map<String, dynamic>? m = _tryDecodeJsonMap(item);
          if (m != null) {
            final ChatGroupModel grp = _parseChatGroupMap(m);
            if (!grp.isArchived) {
              live.add(grp);
            }
          }
        }
      }
    }
    if (isActiveMemberTourist) {
      // Unread counts (1-on-1 DMs) synced above; Tourists strictly see 0 groups!
      return const <ChatGroupModel>[];
    }
    if (live.isNotEmpty || isLiveCommunityMode) {
      return List<ChatGroupModel>.unmodifiable(live);
    }
    return _contentDelegate.loadChatGroups();
  }

  @override
  ChatGroupOperationResult createChatGroup({
    required String name,
    required ChatGroupKind kind,
    ChatGroupVisibility visibility = ChatGroupVisibility.openCommunity,
    String description = '',
    List<String> memberPubkeys = const <String>[],
    String? slug,
  }) {
    _ensureOpen();
    _guardNoNul(name, 'name');
    _guardNoNul(description, 'description');
    if (slug != null) _guardNoNul(slug, 'slug');
    for (final String pk in memberPubkeys) {
      _guardNoNul(pk, 'memberPubkeys');
    }
    final String traceId = 'dart-ffi-grp-create-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'create_chat_group',
        'name': name,
        'kind': kind.wireName,
        'visibility': visibility.wireName,
        'description': description,
        'member_pubkeys': memberPubkeys,
        if (slug != null && slug.trim().isNotEmpty) 'slug': slug.trim(),
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final ChatGroupModel? grp =
          dto != null ? _parseChatGroupMap(dto) : null;
      return ChatGroupOperationResult(
        success: true,
        group: grp,
        message: 'Group created.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return ChatGroupOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  ChatGroupOperationResult joinOrLeaveChatGroup({
    required String groupId,
    required bool join,
  }) {
    _ensureOpen();
    _guardNoNul(groupId, 'groupId');
    final String traceId = 'dart-ffi-grp-join-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'join_or_leave_chat_group',
        'group_id': groupId,
        'join': join,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final ChatGroupModel? grp =
          dto != null ? _parseChatGroupMap(dto) : null;
      return ChatGroupOperationResult(
        success: true,
        group: grp,
        message: join ? 'Joined group.' : 'Left group.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return ChatGroupOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  List<GroupChatMessageModel> loadGroupChatMessages(String groupId) {
    _ensureOpen();
    _guardNoNul(groupId, 'groupId');
    if (isActiveMemberTourist) {
      return const <GroupChatMessageModel>[];
    }
    final Map<String, dynamic> resp = dispatchRuntimeCommandJson(
      <String, dynamic>{
        'command': 'load_group_chat_messages',
        'group_id': groupId,
      },
      traceId: 'dart-ffi-grp-msgs-${_cmdCounter++}',
    );
    final List<GroupChatMessageModel> live = <GroupChatMessageModel>[];
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final dynamic rawList = dto?['messages'] ??
          (resp['messages'] is List<dynamic> ? resp['messages'] : null);
      if (rawList is List<dynamic>) {
        for (final dynamic item in rawList) {
          final Map<String, dynamic>? m = _tryDecodeJsonMap(item);
          if (m != null) {
            final GroupChatMessageModel msg =
                _parseGroupMessageMap(m, fallbackGroupId: groupId);
            if (!_cachedMutedPubkeys
                .contains(msg.senderPubkey.trim().toLowerCase())) {
              live.add(msg);
            }
          }
        }
      }
    }
    if (live.isNotEmpty || isLiveCommunityMode) {
      return List<GroupChatMessageModel>.unmodifiable(live);
    }
    return _contentDelegate.loadGroupChatMessages(groupId);
  }

  @override
  GroupMessageOperationResult sendGroupChatMessage({
    required String groupId,
    required String content,
    String? imageUrl,
    String? imageSha256,
    String? imageMime,
    Uint8List? localPhotoBytes,
  }) {
    _ensureOpen();
    _guardNoNul(groupId, 'groupId');
    _guardNoNul(content, 'content');
    if (imageUrl != null) _guardNoNul(imageUrl, 'imageUrl');
    if (imageSha256 != null) _guardNoNul(imageSha256, 'imageSha256');
    if (imageMime != null) _guardNoNul(imageMime, 'imageMime');
    final String traceId = 'dart-ffi-grp-send-${_cmdCounter++}';
    final Map<String, dynamic> cmdPayload = <String, dynamic>{
      'command': 'send_group_chat_message',
      'group_id': groupId,
      'content': content,
      if (imageUrl != null && imageUrl.trim().isNotEmpty)
        'image_url': imageUrl.trim(),
      if (imageSha256 != null && imageSha256.trim().isNotEmpty)
        'image_sha256': imageSha256.trim().toLowerCase(),
      if (imageMime != null && imageMime.trim().isNotEmpty)
        'image_mime': imageMime.trim().toLowerCase(),
    };
    final Map<String, dynamic> resp = dispatchRuntimeCommandJson(
      cmdPayload,
      traceId: traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      GroupChatMessageModel? msg = dto != null
          ? _parseGroupMessageMap(dto, fallbackGroupId: groupId)
          : null;
      if (msg != null && localPhotoBytes != null && localPhotoBytes.isNotEmpty) {
        final String? sha = msg.imageSha256 ?? imageSha256?.trim().toLowerCase();
        if (sha != null && _canonicalHex64Pattern.hasMatch(sha)) {
          _blossomImageCache.putOwnedCopy(sha, localPhotoBytes);
        }
        msg = GroupChatMessageModel(
          id: msg.id,
          groupId: msg.groupId,
          senderPubkey: msg.senderPubkey,
          senderName: msg.senderName,
          senderInitials: msg.senderInitials,
          body: msg.body,
          timestampLabel: msg.timestampLabel,
          createdAtUnix: msg.createdAtUnix,
          isOutgoing: msg.isOutgoing,
          protocolLabel: msg.protocolLabel,
          imageUrl: msg.imageUrl ?? imageUrl?.trim(),
          imageSha256: sha,
          imageMime: msg.imageMime ?? imageMime?.trim().toLowerCase(),
          localPhotoBytes: localPhotoBytes,
        );
      }
      return GroupMessageOperationResult(
        success: true,
        chatMessage: msg,
        message: 'Message sent.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return GroupMessageOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  ChatGroupOperationResult archiveChatGroup({
    required String groupId,
    required String reason,
  }) {
    _ensureOpen();
    _guardNoNul(groupId, 'groupId');
    _guardNoNul(reason, 'reason');
    final String traceId = 'dart-ffi-grp-archive-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'archive_chat_group',
        'group_id': groupId,
        'reason': reason,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final ChatGroupModel? grp =
          dto != null ? _parseChatGroupMap(dto) : null;
      return ChatGroupOperationResult(
        success: true,
        group: grp,
        message: 'Community group archived.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return ChatGroupOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  void _syncRustUnreadFromDto(Map<String, dynamic>? dto) {
    if (dto == null) return;
    if (dto['unread_counts'] is Map<dynamic, dynamic>) {
      _cachedRustUnreadCounts.clear();
      (dto['unread_counts'] as Map<dynamic, dynamic>).forEach(
        (dynamic k, dynamic v) {
          final String key = k.toString().trim();
          final int? count = (v as num?)?.toInt();
          if (key.isNotEmpty && count != null && count >= 0) {
            _cachedRustUnreadCounts[key] = count;
          }
        },
      );
    }
    if (dto['total_unread'] is num) {
      _cachedRustTotalUnread = (dto['total_unread'] as num).toInt();
    }
  }

  @override
  void markChatThreadRead(String threadId) {
    _ensureOpen();
    _guardNoNul(threadId, 'threadId');
    final String clean = threadId.trim();
    if (clean.isEmpty) return;
    final int now = _virtualNowUnixForTest ??
        (DateTime.now().millisecondsSinceEpoch ~/ 1000);
    _cachedChatReadUnixByThread[clean] = now;
    for (final PrivateDmMessage dm in _cachedPrivateDms) {
      if (dm.peerPubkey == clean && !dm.isOutgoing) {
        _cachedReadDmIds.add(dm.id);
      }
    }
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'mark_chat_read',
        'thread_id': clean,
      },
      'dart-ffi-chat-read-${_cmdCounter++}',
    );
    if (resp['status'] == 'ok') {
      _syncRustUnreadFromDto(_tryDecodeJsonMap(resp['message']));
    } else {
      _cachedRustUnreadCounts.remove(clean);
    }
    if (!isLiveCommunityMode) {
      _contentDelegate.markChatThreadRead(clean);
    }
  }

  @override
  int getUnreadCountForThread(String threadId) {
    final String clean = threadId.trim();
    if (clean.isEmpty) return 0;
    if (_cachedRustUnreadCounts.containsKey(clean)) {
      return _cachedRustUnreadCounts[clean] ?? 0;
    }
    if (_cachedRustTotalUnread != null && isLiveCommunityMode) {
      return 0;
    }
    final int readCutoff = _cachedChatReadUnixByThread[clean] ?? -1;
    final int localDmUnread = _cachedPrivateDms.where((PrivateDmMessage dm) {
      if (dm.peerPubkey != clean || dm.isOutgoing) return false;
      if (_cachedReadDmIds.contains(dm.id)) return false;
      final int ts = dm.createdAtUnix ?? 0;
      return readCutoff < 0 || ts > readCutoff;
    }).length;
    if (localDmUnread > 0 || isLiveCommunityMode) {
      return localDmUnread;
    }
    return _contentDelegate.getUnreadCountForThread(clean);
  }

  @override
  int get totalUnreadChatsCount {
    final List<ChatGroupModel> groups =
        _disposed || _disposing ? const <ChatGroupModel>[] : loadChatGroups();
    if (_cachedRustTotalUnread != null &&
        (isLiveCommunityMode || _cachedRustTotalUnread! > 0)) {
      return _cachedRustTotalUnread!;
    }
    final List<PrivateDmMessage> dms =
        _disposed || _disposing ? const <PrivateDmMessage>[] : loadPrivateDms();
    int total = dms.where((PrivateDmMessage dm) {
      if (dm.isOutgoing || _cachedReadDmIds.contains(dm.id)) return false;
      final int readCutoff = _cachedChatReadUnixByThread[dm.peerPubkey] ?? -1;
      final int ts = dm.createdAtUnix ?? 0;
      return readCutoff < 0 || ts > readCutoff;
    }).length;
    for (final ChatGroupModel grp in groups) {
      if (grp.isJoined && !grp.isArchived) {
        total += grp.unreadCount;
      }
    }
    return total;
  }

  @override
  WalletOperationResult zapTownsquarePost(
    String postId,
    int sats, {
    String? confirmedTargetSha256,
    int? relayPayoutTargetUpdatedAtUnix,
  }) {
    _ensureOpen();
    _guardNoNul(postId, 'postId');
    final String traceId = 'dart-ffi-post-zap-${_cmdCounter++}';
    if (sats <= 0) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Enter an amount above 0.',
        traceId: traceId,
      );
    }
    TownsquarePostItem? targetPost;
    for (final TownsquarePostItem p
        in loadTownsquareFeed(scope: TownsquareScope.community)) {
      if (p.id == postId) {
        targetPost = p;
        break;
      }
    }
    if (targetPost == null) {
      for (final TownsquarePostItem p
          in loadTownsquareFeed(scope: TownsquareScope.international)) {
        if (p.id == postId) {
          targetPost = p;
          break;
        }
      }
    }
    if (targetPost == null || targetPost.authorPubkey == null) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_ZAP_RECEIPT_INVALID',
        message: 'Post could not be found.',
        traceId: traceId,
      );
    }
    final UserProfileModel? authorProfile =
        loadPublicProfile(targetPost.authorPubkey!);
    final String recipientLud16 = authorProfile?.lud16 ?? '';
    final String postScope = targetPost.isInternational
        ? 'PUBLIC_INTERNATIONAL'
        : 'LOCAL_COMMUNITY';
    return sendNip57Zap(
      recipientPubkey: targetPost.authorPubkey!,
      recipientLud16: recipientLud16,
      amountSats: sats,
      scope: postScope,
      originScope: postScope,
      targetEventId: targetPost.id,
      channelScope: targetPost.channelScope,
      relayPayoutTargetUpdatedAtUnix:
          relayPayoutTargetUpdatedAtUnix ??
              authorProfile?.payoutTargetUpdatedAtUnix,
      confirmedTargetSha256: confirmedTargetSha256,
    );
  }

  MarketProductItem _parseMarketListingMap(Map<String, dynamic> map) {
    final String id = _nonEmptyString(map['id']) ?? 'mkt_rust_${_cmdCounter++}';
    final String? listingId = _nonEmptyString(map['listing_id']);
    final String authorPubkey = _nonEmptyString(map['author_pubkey']) ?? '';
    final String authorSlotRaw =
        (map['author_slot'] ?? '').toString().toLowerCase();
    final ProfileSlot authorSlot = ProfileSlot.fromWire(authorSlotRaw);
    final String listingType =
        (map['listing_type'] ?? 'member_p2p').toString().toLowerCase();
    final String title = (map['title'] ?? '').toString();
    final String description = (map['description'] ?? '').toString();
    final int priceSats = (map['price_sats'] as num?)?.toInt() ?? 0;
    final String? priceAmountStr = _nonEmptyString(map['price_amount_str']);
    final String currency = _nonEmptyString(map['currency']) ?? 'SAT';
    final String? category = _nonEmptyString(map['category']);
    final String? discountLabel = _nonEmptyString(map['discount_label']);
    final String? imageRef = _nonEmptyString(map['image_ref']);
    final List<String> imageRefs = <String>[];
    if (map['image_refs'] is List<dynamic>) {
      for (final dynamic rawRef in map['image_refs'] as List<dynamic>) {
        final String? cleanRef = _nonEmptyString(rawRef);
        if (cleanRef != null && !imageRefs.contains(cleanRef) && imageRefs.length < 4) {
          imageRefs.add(cleanRef);
        }
      }
    }
    if (imageRefs.isEmpty && imageRef != null) {
      imageRefs.add(imageRef);
    }

    final List<Uint8List> cachedPhotos = <Uint8List>[];
    for (final String ref in imageRefs) {
      final String? digest = AppRuntimeFacade.extractBlossomSha256(ref);
      final Uint8List? cached = digest != null
          ? (_listingPhotoCache.get(digest) ?? _blossomImageCache.get(digest))
          : null;
      if (cached != null) {
        cachedPhotos.add(cached);
      }
    }
    final Uint8List? cachedPhoto =
        cachedPhotos.isNotEmpty ? cachedPhotos.first : null;

    final List<String> tags = <String>[];
    if (map['tags'] is List<dynamic>) {
      for (final dynamic rawTag in map['tags'] as List<dynamic>) {
        final String? cleanTag = _nonEmptyString(rawTag);
        if (cleanTag != null && tags.length < 5) {
          tags.add(cleanTag);
        }
      }
    }
    final MarketStockMode stockMode =
        MarketStockMode.fromWire(map['stock_mode']);
    final MarketFulfillmentMode fulfillmentMode =
        MarketFulfillmentMode.fromWire(map['fulfillment_mode']);
    final MarketPaymentPreference paymentPreference =
        MarketPaymentPreference.fromWire(map['payment_preference']);
    final MarketListingStatus status =
        MarketListingStatus.fromWire(map['status']);
    final String? pickupArea = _nonEmptyString(map['pickup_area']);
    final int? expiresAtUnix = (map['expires_at_unix'] as num?)?.toInt();

    final bool isOwnListing = authorPubkey.isNotEmpty &&
        (authorPubkey == _provisionedPubkey ||
            authorPubkey == _provisionedShopPubkey ||
            authorPubkey == _cachedPersonalProfile?.pubkey ||
            authorPubkey == _cachedShopProfile?.pubkey);
    final bool isVerifiedMerchant = authorSlot == ProfileSlot.shop ||
        listingType == 'verified_merchant' ||
        listingType == 'verified_merchant_discount';

    String merchantName;
    if (authorSlot == ProfileSlot.shop &&
        _cachedShopProfile != null &&
        _cachedShopProfile!.pubkey == authorPubkey) {
      merchantName = _cachedShopProfile!.displayName;
    } else if (_cachedPersonalProfile != null &&
        _cachedPersonalProfile!.pubkey == authorPubkey) {
      merchantName = _cachedPersonalProfile!.displayName;
    } else {
      final UserProfileModel? known = _cachedSyncedProfiles[authorPubkey] ??
          (isLiveCommunityMode
              ? null
              : _contentDelegate.loadPublicProfile(authorPubkey));
      if (known != null) {
        merchantName = known.displayName;
      } else if (authorPubkey.length >= 8) {
        merchantName = authorSlot == ProfileSlot.shop
            ? 'Shop ${authorPubkey.substring(0, 8)}…'
            : 'Member ${authorPubkey.substring(0, 8)}…';
      } else {
        merchantName = authorSlot == ProfileSlot.shop ? 'Community Shop' : 'Neighbor';
      }
    }

    final bool isVerifiedDiscountListing =
        listingType == 'verified_merchant_discount';
    if (isVerifiedDiscountListing) {
      final String authorPkLower = authorPubkey.trim().toLowerCase();
      if (_canonicalHex64Pattern.hasMatch(authorPkLower)) {
        _cachedVerifiedDiscountMerchantPubkeys.add(authorPkLower);
      }
    }
    return MarketProductItem(
      id: id,
      listingId: listingId,
      name: title,
      description: description,
      merchantName: merchantName,
      merchantPubkey: authorPubkey.isEmpty ? null : authorPubkey,
      priceSats: priceSats,
      priceAmountStr: priceAmountStr,
      currency: currency,
      category: category,
      discountTag: discountLabel,
      imageRef: imageRefs.isNotEmpty ? imageRefs.first : imageRef,
      imageRefs: List<String>.unmodifiable(imageRefs),
      photoBytes: cachedPhoto,
      photoBytesList: List<Uint8List>.unmodifiable(cachedPhotos),
      tags: List<String>.unmodifiable(tags),
      stockMode: stockMode,
      fulfillmentMode: fulfillmentMode,
      paymentPreference: paymentPreference,
      status: status,
      pickupArea: pickupArea,
      expiresAtUnix: expiresAtUnix,
      authorSlot: authorSlot,
      isOwnListing: isOwnListing,
      isVerifiedMerchant: isVerifiedMerchant,
      isVerifiedMerchantDiscount: isVerifiedDiscountListing,
    );
  }

  /// Queries raw active-community `kind: 30402` Market Listings JSON via
  /// `pca_runtime_query_market_listings_json`.
  Map<String, dynamic> queryRawMarketListings({String? traceId}) {
    _ensureOpen();
    final String effectiveTraceId =
        traceId ?? 'dart-ffi-mkt-raw-${_cmdCounter++}';
    _guardNoNul(effectiveTraceId, 'traceId');
    return _lib.queryMarketListings(_handle, effectiveTraceId);
  }

  @override
  List<MarketProductItem> loadMarketProducts() => loadMarketListings();

  @override
  List<MarketProductItem> loadMarketListings() {
    _ensureOpen();
    final String traceId = 'dart-ffi-mkt-list-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.queryMarketListings(_handle, traceId);
    final List<MarketProductItem> liveItems = <MarketProductItem>[];
    if (resp['status'] == 'ok' && resp['listings'] is List<dynamic>) {
      for (final dynamic raw in resp['listings'] as List<dynamic>) {
        final Map<String, dynamic>? m = _tryDecodeJsonMap(raw);
        if (m != null) {
          liveItems.add(_parseMarketListingMap(m));
        }
      }
    }
    if (isLiveCommunityMode) {
      return List<MarketProductItem>.unmodifiable(liveItems);
    }
    final Set<String> liveIds = liveItems.map((MarketProductItem p) => p.id).toSet();
    final Set<String> liveListingIds = liveItems
        .map((MarketProductItem p) => p.listingId)
        .whereType<String>()
        .toSet();
    final List<MarketProductItem> fallback = _contentDelegate
        .loadMarketListings()
        .where(
          (MarketProductItem p) =>
              !liveIds.contains(p.id) &&
              (p.listingId == null || !liveListingIds.contains(p.listingId)),
        )
        .toList();
    return List<MarketProductItem>.unmodifiable(
      <MarketProductItem>[...liveItems, ...fallback],
    );
  }

  @override
  MarketListingPublishResult publishMarketListing({
    required String title,
    String description = '',
    required int priceSats,
    String? priceAmountStr,
    String? currency,
    String? category,
    String? discountLabel,
    Uint8List? photoBytes,
    List<Uint8List>? photoBytesList,
    List<String>? retainedImageRefs,
    List<String>? tags,
    MarketStockMode stockMode = MarketStockMode.singleItem,
    MarketFulfillmentMode fulfillmentMode = MarketFulfillmentMode.pickup,
    MarketPaymentPreference paymentPreference =
        MarketPaymentPreference.payAtPickup,
    String? pickupArea,
    String? listingId,
    ProfileSlot? authorSlot,
    bool? isShopSlot,
  }) {
    _ensureOpen();
    _guardNoNul(title, 'title');
    _guardNoNul(description, 'description');
    if (priceAmountStr != null) _guardNoNul(priceAmountStr, 'priceAmountStr');
    if (currency != null) _guardNoNul(currency, 'currency');
    if (category != null) _guardNoNul(category, 'category');
    if (discountLabel != null) _guardNoNul(discountLabel, 'discountLabel');
    if (pickupArea != null) _guardNoNul(pickupArea, 'pickupArea');
    if (listingId != null) _guardNoNul(listingId, 'listingId');
    if (retainedImageRefs != null) {
      for (final String r in retainedImageRefs) {
        _guardNoNul(r, 'retainedImageRefs');
      }
    }
    if (tags != null) {
      for (final String t in tags) {
        _guardNoNul(t, 'tags');
      }
    }

    final String traceId = 'dart-ffi-mkt-pub-${_cmdCounter++}';
    final List<({String digest, Uint8List bytes, String mimeType})> stagedPhotos =
        <({String digest, Uint8List bytes, String mimeType})>[];
    final List<String> imageRefs = <String>[];

    try {
      final List<Uint8List> inputPhotos = <Uint8List>[
        if (photoBytesList != null && photoBytesList.isNotEmpty)
          ...photoBytesList.take(4)
        else if (photoBytes != null)
          photoBytes,
      ];
      for (final Uint8List rawPhoto in inputPhotos) {
        try {
          final PickedProfileImage sanitized =
              sanitizePickedImageBytes(rawPhoto);
          final Uint8List sanitizedBytes = sanitized.bytes;
          final String digest = sha256Hex(sanitizedBytes);
          stagedPhotos.add((
            digest: digest,
            bytes: sanitizedBytes,
            mimeType: sanitized.mimeType,
          ));
          imageRefs.add('blossom://$digest');
        } on ImageValidationException catch (e) {
          return MarketListingPublishResult(
            success: false,
            errorCode: e.errorCode,
            message: e.message,
            traceId: traceId,
          );
        } on FormatException catch (e) {
          return MarketListingPublishResult(
            success: false,
            errorCode: 'IMAGE_FORMAT_UNSUPPORTED',
            message: e.message,
            traceId: traceId,
          );
        }
      }
      if (retainedImageRefs != null) {
        for (final String rawRef in retainedImageRefs) {
          final String cleanRef = rawRef.trim();
          if (cleanRef.isNotEmpty &&
              !imageRefs.contains(cleanRef) &&
              imageRefs.length < 4) {
            imageRefs.add(cleanRef);
          }
        }
      }

      final String? effectiveSlotWire = authorSlot != null
          ? authorSlot.wireName
          : (isShopSlot != null ? (isShopSlot ? 'shop' : 'personal') : null);
      final List<String> cleanTags = <String>[];
      if (tags != null) {
        for (final String raw in tags) {
          if (raw.trim().isEmpty) continue;
          final String? normalized =
              AppRuntimeFacade.normalizeAndValidateMarketTag(raw);
          if (normalized == null) {
            return MarketListingPublishResult(
              success: false,
              errorCode: 'MARKETPLACE_LISTING_TYPE_INVALID',
              message:
                  'Search tags must be 2–24 letters, numbers, or hyphens and cannot use reserved trust words.',
              traceId: traceId,
            );
          }
          if (!cleanTags.contains(normalized)) {
            if (cleanTags.length >= 5) {
              return MarketListingPublishResult(
                success: false,
                errorCode: 'MARKETPLACE_LISTING_TYPE_INVALID',
                message: 'You can add up to 5 search tags.',
                traceId: traceId,
              );
            }
            cleanTags.add(normalized);
          }
        }
      }

      final Map<String, dynamic> cmd = <String, dynamic>{
        'command': 'publish_market_listing',
        if (listingId != null && listingId.trim().isNotEmpty)
          'listing_id': listingId.trim(),
        if (effectiveSlotWire != null) 'slot': effectiveSlotWire,
        'title': title,
        'description': description,
        'price_sats': priceSats,
        if (priceAmountStr != null && priceAmountStr.trim().isNotEmpty)
          'price_amount_str': priceAmountStr.trim(),
        if (currency != null && currency.trim().isNotEmpty)
          'currency': currency.trim().toUpperCase(),
        if (category != null && category.trim().isNotEmpty)
          'category': category.trim(),
        if (discountLabel != null && discountLabel.trim().isNotEmpty)
          'discount_label': discountLabel.trim(),
        if (imageRefs.isNotEmpty) 'image_ref': imageRefs.first,
        if (imageRefs.isNotEmpty) 'image_refs': imageRefs,
        if (retainedImageRefs != null && imageRefs.isEmpty)
          'clear_images': true,
        if (cleanTags.isNotEmpty) 'tags': cleanTags,
        if (stockMode != MarketStockMode.singleItem)
          'stock_mode': stockMode.wireName,
        if (fulfillmentMode != MarketFulfillmentMode.pickup)
          'fulfillment_mode': fulfillmentMode.wireName,
        if (paymentPreference != MarketPaymentPreference.payAtPickup)
          'payment_preference': paymentPreference.wireName,
        if (pickupArea != null && pickupArea.trim().isNotEmpty)
          'pickup_area': pickupArea.trim(),
      };

      final Map<String, dynamic> resp = _lib.dispatch(_handle, cmd, traceId);
      if (resp['status'] == 'ok') {
        for (final ({String digest, Uint8List bytes, String mimeType}) photo
            in stagedPhotos) {
          _listingPhotoCache.putOwnedCopy(photo.digest, photo.bytes);
          if (isLiveNetworkEnabled && _storageRootDir != null) {
            final Uint8List uploadCopy = Uint8List.fromList(photo.bytes);
            _uploadListingPhotoToBlossomBackground(
              bytes: uploadCopy,
              mimeType: photo.mimeType,
            ).ignore();
          }
        }
        final String? rawJson = resp['message'] as String?;
        final Map<String, dynamic>? dto = _tryDecodeJsonMap(rawJson);
        final MarketProductItem? parsed =
            dto != null ? _parseMarketListingMap(dto) : null;
        return MarketListingPublishResult(
          success: true,
          listing: parsed,
          rawEventJson: rawJson,
          message: 'Market listing published.',
          traceId: traceId,
        );
      }

      final ({
        String code,
        String message,
        String? traceId,
        String? pendingConfirmTargetSha256,
      }) err = _extractError(resp);
      return MarketListingPublishResult(
        success: false,
        errorCode: err.code,
        message: err.message,
        traceId: err.traceId ?? traceId,
      );
    } finally {
      for (final ({String digest, Uint8List bytes, String mimeType}) photo
          in stagedPhotos) {
        AppRuntimeFacade.zeroizeByteBuffer(photo.bytes);
      }
    }
  }

  @override
  Future<MarketListingPublishResult> publishMarketListingWithPhotos({
    required String title,
    String description = '',
    required int priceSats,
    String? priceAmountStr,
    String? currency,
    String? category,
    String? discountLabel,
    Uint8List? photoBytes,
    List<Uint8List>? photoBytesList,
    List<String>? retainedImageRefs,
    List<String>? tags,
    MarketStockMode stockMode = MarketStockMode.singleItem,
    MarketFulfillmentMode fulfillmentMode = MarketFulfillmentMode.pickup,
    MarketPaymentPreference paymentPreference =
        MarketPaymentPreference.payAtPickup,
    String? pickupArea,
    String? listingId,
    ProfileSlot? authorSlot,
    bool? isShopSlot,
  }) async {
    _ensureOpen();
    final List<Uint8List> inputPhotos = <Uint8List>[
      if (photoBytesList != null && photoBytesList.isNotEmpty)
        ...photoBytesList.take(4)
      else if (photoBytes != null)
        photoBytes,
    ];
    final List<String> finalRetained = <String>[];
    if (inputPhotos.isNotEmpty) {
      // C4: Upload to Class B-1 Blossom FIRST so Rust signs the kind:30402 event
      // with Rust's authoritative post-EXIF-strip `blossom://<rust_sha256>`.
      final TownsquarePhotoUploadBatchResult uploaded =
          await uploadCommunityPhotos(inputPhotos);
      if (!uploaded.success) {
        return MarketListingPublishResult(
          success: false,
          errorCode: uploaded.errorCode,
          message: uploaded.message,
          traceId: uploaded.traceId,
        );
      }
      finalRetained.addAll(uploaded.urls);
    }
    if (retainedImageRefs != null) {
      for (final String rawRef in retainedImageRefs) {
        final String clean = rawRef.trim();
        if (clean.isNotEmpty &&
            !finalRetained.contains(clean) &&
            finalRetained.length < 4) {
          finalRetained.add(clean);
        }
      }
    }
    return publishMarketListing(
      title: title,
      description: description,
      priceSats: priceSats,
      priceAmountStr: priceAmountStr,
      currency: currency,
      category: category,
      discountLabel: discountLabel,
      photoBytes: null,
      photoBytesList: null,
      retainedImageRefs: finalRetained.isNotEmpty || retainedImageRefs != null
          ? finalRetained
          : null,
      tags: tags,
      stockMode: stockMode,
      fulfillmentMode: fulfillmentMode,
      paymentPreference: paymentPreference,
      pickupArea: pickupArea,
      listingId: listingId,
      authorSlot: authorSlot,
      isShopSlot: isShopSlot,
    );
  }

  Future<void> _uploadListingPhotoToBlossomBackground({
    required Uint8List bytes,
    required String mimeType,
  }) async {
    final String? rootDir = _storageRootDir?.trim();
    if (rootDir == null || rootDir.isEmpty || _disposing || _disposed) {
      AppRuntimeFacade.zeroizeByteBuffer(bytes);
      return;
    }
    final String ext = mimeType == 'image/jpeg'
        ? 'jpg'
        : (mimeType == 'image/webp' ? 'webp' : 'png');
    final Directory stagingDir =
        Directory('$rootDir${Platform.pathSeparator}media_staging');
    final File stagedFile = File(
      '${stagingDir.path}${Platform.pathSeparator}listing_${++_stagingFileCounter}.$ext',
    );
    try {
      await stagingDir.create(recursive: true);
      await stagedFile.writeAsBytes(bytes, flush: true);
      await uploadBlossomImageFile(
        stagedFilePath: stagedFile.path,
        mime: mimeType,
        storageClass: 'B-1',
      );
    } on Object {
      // Best-effort background Blossom upload; local cache remains authoritative.
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(bytes);
      try {
        if (stagedFile.existsSync()) {
          stagedFile.deleteSync();
        }
      } on Object {
        // Ignore cleanup errors.
      }
    }
  }

  @override
  MarketListingPublishResult updateMarketListingStatus(
    String listingId,
    MarketListingStatus status,
  ) {
    _ensureOpen();
    _guardNoNul(listingId, 'listingId');
    final String traceId = 'dart-ffi-mkt-status-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'update_market_listing_status',
        'listing_id': listingId.trim(),
        'status': status.wireName,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final String? rawJson = resp['message'] as String?;
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(rawJson);
      return MarketListingPublishResult(
        success: true,
        listing: dto != null ? _parseMarketListingMap(dto) : null,
        rawEventJson: rawJson,
        message: 'Listing marked ${status.label}.',
        traceId: traceId,
      );
    }
    if (!isLiveCommunityMode) {
      final MarketListingPublishResult fallback =
          _contentDelegate.updateMarketListingStatus(listingId, status);
      if (fallback.success) return fallback;
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return MarketListingPublishResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  MarketListingPublishResult renewMarketListing(String listingId) {
    _ensureOpen();
    _guardNoNul(listingId, 'listingId');
    final String traceId = 'dart-ffi-mkt-renew-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'renew_market_listing',
        'listing_id': listingId.trim(),
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final String? rawJson = resp['message'] as String?;
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(rawJson);
      return MarketListingPublishResult(
        success: true,
        listing: dto != null ? _parseMarketListingMap(dto) : null,
        rawEventJson: rawJson,
        message: 'Listing renewed for 30 days.',
        traceId: traceId,
      );
    }
    if (!isLiveCommunityMode) {
      final MarketListingPublishResult fallback =
          _contentDelegate.renewMarketListing(listingId);
      if (fallback.success) return fallback;
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return MarketListingPublishResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  MarketListingPublishResult deleteMarketListing(String listingId) {
    _ensureOpen();
    _guardNoNul(listingId, 'listingId');
    final String traceId = 'dart-ffi-mkt-delete-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'delete_market_listing',
        'listing_id': listingId.trim(),
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      return MarketListingPublishResult(
        success: true,
        message: 'Listing removed from Market.',
        traceId: traceId,
      );
    }
    if (!isLiveCommunityMode) {
      final MarketListingPublishResult fallback =
          _contentDelegate.deleteMarketListing(listingId);
      if (fallback.success) return fallback;
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return MarketListingPublishResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  MarketProductItem addMarketProduct({
    required String name,
    required int priceSats,
    required String category,
    bool hasTenPercentDeal = false,
  }) {
    if (isLiveCommunityMode) {
      final MarketListingPublishResult pub = publishMarketListing(
        title: name,
        priceSats: priceSats,
        category: category,
        discountLabel: hasTenPercentDeal ? '10% OFF' : null,
      );
      if (pub.success && pub.listing != null) {
        return pub.listing!;
      }
      return MarketProductItem(
        id: 'mkt_live_${_cmdCounter++}',
        name: name,
        merchantName: _cachedPersonalProfile?.displayName ?? 'Neighbor',
        merchantPubkey: _provisionedPubkey,
        priceSats: priceSats,
        category: category,
      );
    }
    return _contentDelegate.addMarketProduct(
      name: name,
      priceSats: priceSats,
      category: category,
      hasTenPercentDeal: hasTenPercentDeal,
    );
  }

  /// Parses a Sprint B2 map merchants payload (`fetch_map_merchants` / `query_cached_map_merchants`).
  ///
  /// Strictly enforces `ADR-0007` `SEC-ADR07-01`: NEVER reads or accepts any
  /// server-supplied `tile_url_template`. Tile URLs are always built locally via `MapTileService`.
  @visibleForTesting
  bool applyMapMerchantsPayloadForTest(Object? rawPayload) =>
      _applyMapMerchantsPayload(rawPayload);

  bool _applyMapMerchantsPayload(Object? rawPayload) {
    final LiveMapMerchantsCache parser = LiveMapMerchantsCache();
    final bool ok = parser.applyPayload(
      rawPayload,
      fallbackNeighborhood: _cachedActiveCommunity?.shortName ?? 'Local Area',
    );
    _liveMapHydratedFromRust = true;
    if (!ok) {
      if (rawPayload == null ||
          (rawPayload is String &&
              (rawPayload.trim().isEmpty || rawPayload.trim() == 'null'))) {
        _cachedLiveMapConfig = null;
        _cachedLiveCommunityMapMerchants.clear();
        _cachedLiveRegionalMapMerchants.clear();
      }
      return false;
    }
    _cachedLiveMapConfig = parser.config;
    _cachedLiveCommunityMapMerchants
      ..clear()
      ..addAll(parser.communityMerchants);
    _cachedLiveRegionalMapMerchants
      ..clear()
      ..addAll(parser.regionalMerchants);
    return true;
  }

  void _hydrateCachedMapMerchantsFromRustSync() {
    if (_disposed || _disposing || _handle == nullptr) return;
    _liveMapHydratedFromRust = true;
    final String traceId = 'dart-ffi-map-cache-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      const <String, dynamic>{'command': 'query_cached_map_merchants'},
      traceId,
    );
    if (resp['status'] == 'ok') {
      _applyMapMerchantsPayload(resp['message']);
    }
  }

  @override
  Future<bool> refreshCommunityMapMerchants() async {
    if (!isLiveCommunityMode) {
      return true;
    }
    _ensureOpen();
    final String traceId = 'dart-ffi-map-fetch-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        const <String, dynamic>{'command': 'fetch_map_merchants'},
        traceId,
      );
      if (resp['status'] == 'ok') {
        _applyMapMerchantsPayload(resp['message']);
        return true;
      }
      _hydrateCachedMapMerchantsFromRustSync();
      return false;
    } on Object {
      try {
        _hydrateCachedMapMerchantsFromRustSync();
      } on Object {
        // Ignore fallback error if handle was disposed concurrently.
      }
      return false;
    }
  }

  UserProfileModel? _findSyncedOrOwnProfileByPubkey(String pubkeyLower) {
    if (_cachedShopProfile != null &&
        _cachedShopProfile!.pubkey.trim().toLowerCase() == pubkeyLower) {
      return _cachedShopProfile;
    }
    if (_cachedPersonalProfile != null &&
        _cachedPersonalProfile!.pubkey.trim().toLowerCase() == pubkeyLower) {
      return _cachedPersonalProfile;
    }
    final UserProfileModel? direct = _cachedSyncedProfiles[pubkeyLower];
    if (direct != null) return direct;
    for (final UserProfileModel p in _cachedSyncedProfiles.values) {
      if (p.pubkey.trim().toLowerCase() == pubkeyLower) {
        return p;
      }
    }
    return null;
  }

  @override
  List<MarketMerchantItem> loadMarketMerchants() {
    if (!isLiveCommunityMode) {
      return _contentDelegate.loadMarketMerchants();
    }
    if (!_liveMapHydratedFromRust) {
      try {
        _hydrateCachedMapMerchantsFromRustSync();
      } on Object {
        // Non-fatal if cache command unavailable.
      }
    }
    final List<MarketProductItem> listings = loadMarketListings();
    int countForPubkey(String pk) {
      final String lower = pk.trim().toLowerCase();
      return listings
          .where(
            (MarketProductItem p) =>
                (p.merchantPubkey ?? '').trim().toLowerCase() == lower,
          )
          .length;
    }

    String? discountForPubkey(String pk) {
      final String lower = pk.trim().toLowerCase();
      for (final MarketProductItem p in listings) {
        if ((p.merchantPubkey ?? '').trim().toLowerCase() == lower &&
            p.discountTag != null &&
            p.discountTag!.trim().isNotEmpty) {
          return p.discountTag!.trim();
        }
      }
      return null;
    }

    final String? blossomOrigin = activeBlossomOriginUrl;
    final List<MarketMerchantItem> liveMerchants = <MarketMerchantItem>[];
    final Set<String> seenPubkeys = <String>{};
    final Set<String> seenIds = <String>{};

    // 1. Verified community storefronts from live map payload (preserving exact coordinates + enriching avatar/listings).
    for (final MarketMerchantItem pin in _cachedLiveCommunityMapMerchants) {
      final String? pkLower = pin.merchantPubkey?.trim().toLowerCase();
      if (pkLower != null && pkLower.isNotEmpty && !seenPubkeys.add(pkLower)) {
        continue;
      }
      if (!seenIds.add(pin.id)) continue;
      final UserProfileModel? linked =
          pkLower != null ? _findSyncedOrOwnProfileByPubkey(pkLower) : null;
      final String? pinnedAvatar = linked != null
          ? AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
              linked.pictureUrl,
              allowedBlossomOriginUrl: blossomOrigin,
            )
          : pin.avatarUrl;
      liveMerchants.add(
        pin.copyWith(
          avatarUrl: pinnedAvatar,
          activeDiscountBadge:
              pkLower != null ? discountForPubkey(pkLower) : null,
          productCount: pkLower != null ? countForPubkey(pkLower) : 0,
          verified: true,
          verifiedByCommunity: true,
        ),
      );
    }

    // 2. Own Shop profile strictly when caller holds an authoritative merchant role
    // AND has a configured storefront/shop vault (`R-07`: `Owner != VerifiedMerchant`).
    final bool hasOwnCreatedShop = _hasCachedMerchantOrStaffRole() &&
        _cachedShopProfile != null &&
        _cachedShopProfile!.pubkey.trim().isNotEmpty &&
        _cachedShopProfile!.pubkey.trim().toLowerCase() !=
            FakeAppRuntimeFacade.defaultShopPubkey &&
        (_cachedHasShopVault ||
            (_provisionedShopPubkey != null &&
                _provisionedShopPubkey!.trim().isNotEmpty));
    if (hasOwnCreatedShop) {
      final UserProfileModel shop = _cachedShopProfile!;
      final String shopPkLower = shop.pubkey.trim().toLowerCase();
      final String shopId =
          'merch_${shopPkLower.substring(0, shopPkLower.length >= 12 ? 12 : shopPkLower.length)}';
      if (seenPubkeys.add(shopPkLower) && seenIds.add(shopId)) {
        liveMerchants.add(
          MarketMerchantItem(
            id: shopId,
            name: shop.displayName,
            merchantPubkey: shop.pubkey,
            specialty: shop.about.trim().isNotEmpty
                ? shop.about.trim()
                : 'Verified Community Merchant',
            neighborhood: shop.neighborhoodLabel ??
                _cachedActiveCommunity?.shortName ??
                'Community',
            acceptsSpark: true,
            verified: true,
            verifiedByCommunity: true,
            avatarUrl: AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
              shop.pictureUrl,
              allowedBlossomOriginUrl: blossomOrigin,
            ),
            activeDiscountBadge: discountForPubkey(shopPkLower),
            hasPublicMapPin: shop.neighborhoodLabel != null &&
                shop.neighborhoodLabel!.trim().isNotEmpty,
            productCount: countForPubkey(shopPkLower),
          ),
        );
      }
    }

    // 3. Synced community profiles corroborated as authoritative merchants (`SEC-SB-01` — NEVER raw `is_shop_profile`!).
    for (final MarketProductItem listing in listings) {
      if (listing.isVerifiedMerchantDiscount) {
        final String? pk = listing.merchantPubkey?.trim().toLowerCase();
        if (pk != null && _canonicalHex64Pattern.hasMatch(pk)) {
          _cachedVerifiedDiscountMerchantPubkeys.add(pk);
        }
      }
    }
    for (final UserProfileModel p in _cachedSyncedProfiles.values) {
      final bool isMerchant = _isAuthoritativeMerchantProfile(p);
      final String pkLower = p.pubkey.trim().toLowerCase();
      if (!isMerchant || pkLower.isEmpty || !seenPubkeys.add(pkLower)) {
        continue;
      }
      final String merchId =
          'merch_${pkLower.substring(0, pkLower.length >= 12 ? 12 : pkLower.length)}';
      if (!seenIds.add(merchId)) continue;
      liveMerchants.add(
        MarketMerchantItem(
          id: merchId,
          name: p.displayName,
          merchantPubkey: p.pubkey,
          specialty: p.about.trim().isNotEmpty
              ? p.about.trim()
              : 'Verified Community Merchant',
          neighborhood: p.neighborhoodLabel ??
              _cachedActiveCommunity?.shortName ??
              'Community',
          acceptsSpark: true,
          verified: true,
          verifiedByCommunity: true,
          avatarUrl: AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
            p.pictureUrl,
            allowedBlossomOriginUrl: blossomOrigin,
          ),
          activeDiscountBadge: discountForPubkey(pkLower),
          hasPublicMapPin: p.neighborhoodLabel != null &&
              p.neighborhoodLabel!.trim().isNotEmpty,
          productCount: countForPubkey(pkLower),
        ),
      );
    }

    // 4. Merchant pubkeys referenced by synced `verified_merchant_discount` Market listings.
    for (final MarketProductItem listing in listings) {
      if (!listing.isVerifiedMerchantDiscount) continue;
      final String? rawPk = listing.merchantPubkey?.trim().toLowerCase();
      if (rawPk == null ||
          !_canonicalHex64Pattern.hasMatch(rawPk) ||
          !seenPubkeys.add(rawPk)) {
        continue;
      }
      final String merchId = 'merch_${rawPk.substring(0, 12)}';
      if (!seenIds.add(merchId)) continue;
      final UserProfileModel? linked = _findSyncedOrOwnProfileByPubkey(rawPk);
      final String merchantName = linked?.displayName.trim().isNotEmpty == true
          ? linked!.displayName
          : (listing.merchantName.trim().isNotEmpty
              ? listing.merchantName.trim()
              : 'Verified Merchant');
      liveMerchants.add(
        MarketMerchantItem(
          id: merchId,
          name: merchantName,
          merchantPubkey: rawPk,
          specialty: linked?.about.trim().isNotEmpty == true
              ? linked!.about.trim()
              : (listing.category?.trim().isNotEmpty == true
                  ? listing.category!.trim()
                  : 'Verified Community Merchant'),
          neighborhood: linked?.neighborhoodLabel ??
              listing.pickupArea ??
              _cachedActiveCommunity?.shortName ??
              'Community',
          acceptsSpark: true,
          verified: true,
          verifiedByCommunity: true,
          avatarUrl: linked != null
              ? AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
                  linked.pictureUrl,
                  allowedBlossomOriginUrl: blossomOrigin,
                )
              : null,
          activeDiscountBadge: discountForPubkey(rawPk) ?? listing.discountTag,
          hasPublicMapPin: false,
          productCount: countForPubkey(rawPk),
        ),
      );
    }

    return List<MarketMerchantItem>.unmodifiable(liveMerchants);
  }

  @override
  List<MarketMerchantItem> loadRegionalMapMerchants() {
    if (!isLiveCommunityMode) {
      return _contentDelegate.loadRegionalMapMerchants();
    }
    if (!_liveMapHydratedFromRust) {
      try {
        _hydrateCachedMapMerchantsFromRustSync();
      } on Object {
        // Non-fatal if cache command unavailable.
      }
    }
    return List<MarketMerchantItem>.unmodifiable(
      _cachedLiveRegionalMapMerchants,
    );
  }

  @override
  List<MarketMerchantItem> loadAllMapMerchants() =>
      AppRuntimeFacade.mergeAndDeduplicateMapMerchants(
        loadMarketMerchants(),
        loadRegionalMapMerchants(),
      );

  @override
  CommunityMapConfig? loadCommunityMapConfig() {
    if (!isLiveCommunityMode) {
      return _contentDelegate.loadCommunityMapConfig();
    }
    if (_cachedLiveMapConfig == null && !_liveMapHydratedFromRust) {
      try {
        _hydrateCachedMapMerchantsFromRustSync();
      } on Object {
        // Non-fatal if cache command unavailable.
      }
    }
    return _cachedLiveMapConfig;
  }

  /// Dispatches an arbitrary structured `RuntimeCommand` JSON object through
  /// `pca_runtime_dispatch_json` (`0` new C-ABI exports).
  Map<String, dynamic> dispatchRuntimeCommandJson(
    Map<String, dynamic> cmd, {
    String? traceId,
  }) {
    _ensureOpen();
    final String effectiveTraceId =
        traceId ?? 'dart-ffi-cmd-${_cmdCounter++}';
    _guardNoNul(effectiveTraceId, 'traceId');
    return syncDispatchHookForTest?.call(cmd, effectiveTraceId) ??
        _lib.dispatch(_handle, cmd, effectiveTraceId);
  }

  static String _normalizeClassroomRoleWire(String raw) {
    final String lower = raw.trim().toLowerCase();
    if (lower == 'merchant_staff') return 'cashier_pos';
    if (lower == 'merchant_owner') return 'verified_merchant';
    return lower.isEmpty ? 'neighbor' : lower;
  }

  static ClassroomQuizModel? _parseClassroomQuizDto(Object? raw) {
    if (raw is! Map<Object?, Object?>) return null;
    final Map<String, dynamic> map = Map<String, dynamic>.from(raw);
    final List<dynamic> rawQuestions =
        (map['questions'] as List<dynamic>?) ?? const <dynamic>[];
    if (rawQuestions.isEmpty) return null;
    final List<ClassroomQuizQuestionModel> questions =
        <ClassroomQuizQuestionModel>[];
    for (final dynamic rq in rawQuestions) {
      if (rq is! Map<Object?, Object?>) continue;
      final Map<String, dynamic> qm = Map<String, dynamic>.from(rq);
      final List<dynamic> rawChoices =
          (qm['choices'] as List<dynamic>?) ?? const <dynamic>[];
      final List<ClassroomQuizChoiceModel> choices =
          <ClassroomQuizChoiceModel>[];
      for (final dynamic rc in rawChoices) {
        if (rc is! Map<Object?, Object?>) continue;
        final Map<String, dynamic> cm = Map<String, dynamic>.from(rc);
        final String cid = (cm['id'] ?? '').toString().trim();
        final String ctext =
            (cm['text_plain_text'] ?? cm['text'] ?? '').toString();
        if (cid.isNotEmpty) {
          choices.add(ClassroomQuizChoiceModel(id: cid, text: ctext));
        }
      }
      final String qid = (qm['id'] ?? '').toString().trim();
      final String prompt =
          (qm['prompt_plain_text'] ?? qm['prompt'] ?? '').toString();
      final String correctId = (qm['correct_choice_id'] ?? '').toString().trim();
      final String explanation =
          (qm['explanation_plain_text'] ?? qm['explanation'] ?? '').toString();
      if (qid.isNotEmpty && choices.length >= 2) {
        questions.add(
          ClassroomQuizQuestionModel(
            id: qid,
            prompt: prompt,
            choices: List<ClassroomQuizChoiceModel>.unmodifiable(choices),
            correctChoiceId: correctId,
            explanation: explanation,
          ),
        );
      }
    }
    if (questions.isEmpty) return null;
    return ClassroomQuizModel(
      quizId: (map['quiz_id'] ?? 'quiz').toString(),
      questions: List<ClassroomQuizQuestionModel>.unmodifiable(questions),
      passThresholdPct:
          ((map['pass_threshold_pct'] as num?)?.toInt() ?? 70).clamp(0, 100),
    );
  }

  static ClassroomLessonModel? _parseClassroomLessonDto(Object? raw) {
    if (raw is! Map<Object?, Object?>) return null;
    final Map<String, dynamic> m = Map<String, dynamic>.from(raw);
    final String id = (m['id'] ?? '').toString().trim();
    if (id.isEmpty) return null;
    final int dripDays =
        (m['drip_unlock_days_remaining'] as num?)?.toInt() ?? 0;
    final int unlockInDays =
        (m['unlock_in_days'] as num?)?.toInt() ?? dripDays;
    final bool isDripLocked = (m['is_drip_locked'] as bool?) ?? false;
    final String lockState = _nonEmptyString(m['lock_state']) ??
        (isDripLocked ? 'locked' : 'unlocked');
    final String lockReason = _nonEmptyString(m['lock_reason']) ??
        (isDripLocked ? 'scheduled_date' : 'unlocked');
    return ClassroomLessonModel(
      id: id,
      courseId: (m['course_id'] ?? '').toString(),
      title: (m['title'] ?? '').toString(),
      summary: (m['summary'] ?? '').toString(),
      durationLabel: (m['duration_label'] ?? '').toString(),
      formatLabel: (m['format_label'] ?? '').toString(),
      markdownBody: (m['markdown_body'] ?? '').toString(),
      isCompleted: (m['is_completed'] as bool?) ?? false,
      isDripLocked: isDripLocked || lockState == 'locked',
      dripUnlockDaysRemaining: dripDays > 0 ? dripDays : null,
      hasAssignment: (m['has_assignment'] as bool?) ?? false,
      audioUrl: _nonEmptyString(m['audio_url']),
      audioDurationLabel: _nonEmptyString(m['audio_duration_label']),
      pdfUrl: _nonEmptyString(m['pdf_url']),
      pdfTitle: _nonEmptyString(m['pdf_title']),
      pdfSizeLabel: _nonEmptyString(m['pdf_size_label']),
      blossomVideoUrl: _nonEmptyString(m['blossom_video_url']),
      quiz: _parseClassroomQuizDto(m['quiz']),
      lastQuizScorePct: (m['last_quiz_score_pct'] as num?)?.toInt(),
      status: _nonEmptyString(m['status']) ?? 'published',
      publishAtUnix: (m['publish_at_unix'] as num?)?.toInt(),
      moduleId: _nonEmptyString(m['module_id']),
      lockState: lockState,
      lockReason: lockReason,
      unlockAtUnix: (m['unlock_at_unix'] as num?)?.toInt(),
      unlockInDays: unlockInDays,
      prerequisiteLessonId: _nonEmptyString(m['prerequisite_lesson_id']),
      prerequisiteTitle: _nonEmptyString(m['prerequisite_title']),
      videoUrl: _nonEmptyString(m['video_url']),
      audioDurationSecs: (m['audio_duration_secs'] as num?)?.toInt(),
      quizRequiredToAdvance: (m['quiz_required_to_advance'] as bool?) ?? false,
      quizPassed: (m['quiz_passed'] as bool?) ?? false,
      bestQuizScorePct: (m['best_quiz_score_pct'] as num?)?.toInt(),
      completedAtUnix: (m['completed_at_unix'] as num?)?.toInt(),
    );
  }

  static ClassroomModuleModel? _parseClassroomModuleDto(Object? raw) {
    if (raw is! Map<Object?, Object?>) return null;
    final Map<String, dynamic> m = Map<String, dynamic>.from(raw);
    final String id = (m['id'] ?? '').toString().trim();
    final String title = (m['title'] ?? '').toString().trim();
    if (id.isEmpty || title.isEmpty) return null;
    final int order = (m['order'] as num?)?.toInt() ?? 0;
    return ClassroomModuleModel(id: id, title: title, order: order);
  }

  static ClassroomCertificateModel? _parseClassroomCertificateDto(Object? raw) {
    if (raw is! Map<Object?, Object?>) return null;
    final Map<String, dynamic> m = Map<String, dynamic>.from(raw);
    final String certId = (m['certificate_id'] ?? '').toString().trim();
    if (certId.isEmpty) return null;
    return ClassroomCertificateModel(
      certificateId: certId,
      courseId: (m['course_id'] ?? '').toString(),
      courseTitle: (m['course_title'] ?? '').toString(),
      communityName: (m['community_name'] ?? '').toString(),
      educatorName: (m['educator_name'] ?? 'Community Educator').toString(),
      issuedAtUnix: (m['issued_at_unix'] as num?)?.toInt() ?? 0,
      showOnProfile: (m['show_on_profile'] as bool?) ?? false,
      rewardSats: (m['reward_sats'] as num?)?.toInt() ?? 0,
      rewardStatus: ClassroomRewardStatus.fromWire(m['reward_status']),
    );
  }

  static ClassroomCourseModel? _parseClassroomCourseDto(Object? raw) {
    if (raw is! Map<Object?, Object?>) return null;
    final Map<String, dynamic> m = Map<String, dynamic>.from(raw);
    final String id = (m['id'] ?? '').toString().trim();
    if (id.isEmpty) return null;
    final List<String> allowedRoles =
        ((m['allowed_roles'] as List<dynamic>?) ?? const <dynamic>[])
            .map((dynamic e) => e.toString().trim().toLowerCase())
            .where((String s) => s.isNotEmpty)
            .toList(growable: false);
    final List<String> educators =
        ((m['educator_pubkeys'] as List<dynamic>?) ?? const <dynamic>[])
            .map((dynamic e) => e.toString().trim().toLowerCase())
            .where((String s) => s.isNotEmpty)
            .toList(growable: false);
    final List<ClassroomModuleModel> modules = <ClassroomModuleModel>[];
    for (final dynamic rm
        in (m['modules'] as List<dynamic>?) ?? const <dynamic>[]) {
      final ClassroomModuleModel? parsed = _parseClassroomModuleDto(rm);
      if (parsed != null) modules.add(parsed);
    }
    final List<ClassroomLessonModel> lessons = <ClassroomLessonModel>[];
    for (final dynamic rl
        in (m['lessons'] as List<dynamic>?) ?? const <dynamic>[]) {
      final ClassroomLessonModel? parsed = _parseClassroomLessonDto(rl);
      if (parsed != null) lessons.add(parsed);
    }
    return ClassroomCourseModel(
      id: id,
      title: (m['title'] ?? '').toString(),
      description: (m['description'] ?? '').toString(),
      coverImageUrl: _nonEmptyString(m['cover_image_url']),
      allowedRoles: List<String>.unmodifiable(allowedRoles),
      provenanceMode: CourseProvenanceMode.fromWire(m['provenance_mode']),
      originCommunity: (m['origin_community'] ?? '').toString(),
      editedByCommunity: _nonEmptyString(m['edited_by_community']),
      educatorPubkeys: List<String>.unmodifiable(educators),
      savedOffline: (m['saved_offline'] as bool?) ?? false,
      rewardSats: (m['reward_sats'] as num?)?.toInt() ?? 0,
      rewardMaxSpots: (m['reward_max_spots'] as num?)?.toInt() ?? 0,
      rewardSpotsClaimed: (m['reward_spots_claimed'] as num?)?.toInt() ?? 0,
      rewardStatus: ClassroomRewardStatus.fromWire(m['reward_status']),
      certificateId: _nonEmptyString(m['certificate_id']),
      certificateShowOnProfile:
          (m['certificate_show_on_profile'] as bool?) ?? false,
      status: _nonEmptyString(m['status']) ?? 'published',
      publishAtUnix: (m['publish_at_unix'] as num?)?.toInt(),
      pacingMode: _nonEmptyString(m['pacing_mode']) ?? 'free',
      requireSequentialOrder:
          (m['require_sequential_order'] as bool?) ?? false,
      requireQuizPass: (m['require_quiz_pass'] as bool?) ?? false,
      cohortStartUnix: (m['cohort_start_unix'] as num?)?.toInt(),
      enrolledAtUnix: (m['enrolled_at_unix'] as num?)?.toInt(),
      modules: List<ClassroomModuleModel>.unmodifiable(modules),
      lessons: List<ClassroomLessonModel>.unmodifiable(lessons),
    );
  }

  ({
    List<ClassroomCourseModel> courses,
    List<ClassroomCertificateModel> certificates,
    int progressReceiptsQueued,
  }) _queryClassroomOverviewFromRust({List<String>? callerRolesOverride}) {
    _ensureOpen();
    final Map<String, dynamic> cmd = <String, dynamic>{
      'command': 'query_classroom_overview',
    };
    if (callerRolesOverride != null) {
      cmd['caller_roles'] = callerRolesOverride
          .map(_normalizeClassroomRoleWire)
          .toList(growable: false);
    }
    final Map<String, dynamic> resp = dispatchRuntimeCommandJson(
      cmd,
      traceId: 'dart-ffi-classroom-overview-${_cmdCounter++}',
    );
    if (resp['status'] != 'ok') {
      return (
        courses: const <ClassroomCourseModel>[],
        certificates: const <ClassroomCertificateModel>[],
        progressReceiptsQueued: 0,
      );
    }
    final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
    if (dto == null) {
      return (
        courses: const <ClassroomCourseModel>[],
        certificates: const <ClassroomCertificateModel>[],
        progressReceiptsQueued: 0,
      );
    }
    final List<ClassroomCourseModel> courses = <ClassroomCourseModel>[];
    for (final dynamic rc
        in (dto['courses'] as List<dynamic>?) ?? const <dynamic>[]) {
      final ClassroomCourseModel? parsed = _parseClassroomCourseDto(rc);
      if (parsed != null) courses.add(parsed);
    }
    final List<ClassroomCertificateModel> certs = <ClassroomCertificateModel>[];
    for (final dynamic rcert
        in (dto['certificates'] as List<dynamic>?) ?? const <dynamic>[]) {
      final ClassroomCertificateModel? parsed =
          _parseClassroomCertificateDto(rcert);
      if (parsed != null) certs.add(parsed);
    }
    final int receipts =
        (dto['educator_progress_receipts_queued'] as num?)?.toInt() ?? 0;
    return (
      courses: List<ClassroomCourseModel>.unmodifiable(courses),
      certificates: List<ClassroomCertificateModel>.unmodifiable(certs),
      progressReceiptsQueued: receipts,
    );
  }

  @override
  List<String> loadActiveMemberRoles() {
    if (!_activeMemberRolesHydratedFromRust &&
        !_disposing &&
        !_disposed &&
        (_handle != nullptr || syncDispatchHookForTest != null)) {
      if (_cachedActiveCommunityRole == null &&
          _handle != nullptr &&
          syncDispatchHookForTest == null) {
        try {
          _refreshProfileStateFromRust();
        } on Object {
          // Fail closed to least-privilege Tourist below if state cannot be loaded.
        }
      }
      if (!_activeMemberRolesHydratedFromRust) {
        try {
          final Map<String, dynamic> ownResp = dispatchRuntimeCommandJson(
            const <String, dynamic>{
              'command': 'query_own_profile',
              'slot': 'personal',
            },
            traceId: 'dart-ffi-qown-roles-${_cmdCounter++}',
          );
          if (ownResp['status'] == 'ok') {
            final Map<String, dynamic>? ownDto =
                _tryDecodeJsonMap(ownResp['message']);
            if (ownDto?['active_member_roles'] is List<dynamic>) {
              final List<String> parsed = _normalizeActiveMemberRolesList(
                ownDto!['active_member_roles'] as List<dynamic>,
              );
              if (parsed.isNotEmpty) {
                _cachedActiveCommunityRoles = parsed;
              }
            }
            _activeMemberRolesHydratedFromRust = true;
          }
        } on Object {
          // Non-fatal fallback to `_cachedActiveCommunityRole` below.
        }
      }
    }
    return _cachedRolesListOrFallback();
  }

  @override
  List<ClassroomCourseModel> loadClassroomCourses({
    List<String>? callerRolesOverride,
  }) {
    final ({
      List<ClassroomCourseModel> courses,
      List<ClassroomCertificateModel> certificates,
      int progressReceiptsQueued,
    }) overview = _queryClassroomOverviewFromRust(
      callerRolesOverride: callerRolesOverride,
    );
    if (overview.courses.isNotEmpty ||
        isLiveCommunityMode ||
        callerRolesOverride != null) {
      return overview.courses;
    }
    return _contentDelegate.loadClassroomCourses();
  }

  @override
  bool recordClassroomCourseOpened(String courseId) {
    _ensureOpen();
    final String cleanId = courseId.trim();
    if (cleanId.isEmpty) return false;
    _guardNoNul(cleanId, 'courseId');
    final Map<String, dynamic> resp = dispatchRuntimeCommandJson(
      <String, dynamic>{
        'command': 'record_classroom_course_opened',
        'course_id': cleanId,
      },
      traceId: 'dart-ffi-classroom-open-${_cmdCounter++}',
    );
    if (resp['status'] == 'ok') {
      return true;
    }
    if (!isLiveCommunityMode) {
      return _contentDelegate.recordClassroomCourseOpened(cleanId);
    }
    return false;
  }

  @override
  List<ClassroomCertificateModel> loadClassroomCertificates() {
    final ({
      List<ClassroomCourseModel> courses,
      List<ClassroomCertificateModel> certificates,
      int progressReceiptsQueued,
    }) overview = _queryClassroomOverviewFromRust();
    if (overview.certificates.isNotEmpty || isLiveCommunityMode) {
      return overview.certificates;
    }
    return _contentDelegate.loadClassroomCertificates();
  }

  @override
  List<ClassroomCertificateModel> loadProfileVisibleCertificates(
    String pubkey,
  ) {
    final String clean = pubkey.trim().toLowerCase();
    final String ownPk = (_provisionedPubkey ??
            (isLiveCommunityMode
                ? ''
                : FakeAppRuntimeFacade.defaultPersonalPubkey))
        .trim()
        .toLowerCase();
    if (clean.isEmpty || ownPk.isEmpty || clean != ownPk) {
      return const <ClassroomCertificateModel>[];
    }
    return List<ClassroomCertificateModel>.unmodifiable(
      loadClassroomCertificates()
          .where((ClassroomCertificateModel c) => c.showOnProfile),
    );
  }

  @override
  ClassroomLessonCompletionResult completeClassroomLesson({
    required String courseId,
    required String lessonId,
    Map<String, String> quizAnswers = const <String, String>{},
  }) {
    _ensureOpen();
    _guardNoNul(courseId, 'courseId');
    _guardNoNul(lessonId, 'lessonId');
    final List<String> educatorPubkeys = <String>[];
    final ({
      List<ClassroomCourseModel> courses,
      List<ClassroomCertificateModel> certificates,
      int progressReceiptsQueued,
    }) current = _queryClassroomOverviewFromRust();
    if (!isLiveCommunityMode && current.courses.isEmpty) {
      return _contentDelegate.completeClassroomLesson(
        courseId: courseId,
        lessonId: lessonId,
        quizAnswers: quizAnswers,
      );
    }
    for (final ClassroomCourseModel c in current.courses) {
      if (c.id == courseId) {
        educatorPubkeys.addAll(c.educatorPubkeys);
        break;
      }
    }
    final Map<String, dynamic> resp = dispatchRuntimeCommandJson(
      <String, dynamic>{
        'command': 'complete_classroom_lesson',
        'course_id': courseId,
        'lesson_id': lessonId,
        'quiz_answers': quizAnswers,
        'educator_pubkeys': educatorPubkeys,
      },
      traceId: 'dart-ffi-classroom-complete-${_cmdCounter++}',
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      if (dto != null) {
        final Map<String, dynamic>? quizRes =
            dto['quiz_result'] is Map<Object?, Object?>
                ? Map<String, dynamic>.from(
                    dto['quiz_result'] as Map<Object?, Object?>,
                  )
                : null;
        final bool completed = (dto['completed'] as bool?) ?? false;
        final bool passed = (quizRes?['passed'] as bool?) ?? completed;
        final int scorePct =
            (quizRes?['score_pct'] as num?)?.toInt() ?? (completed ? 100 : 0);
        return ClassroomLessonCompletionResult(
          courseId: (dto['course_id'] ?? courseId).toString(),
          lessonId: (dto['lesson_id'] ?? lessonId).toString(),
          completed: completed,
          scorePct: scorePct,
          passed: passed,
          progressReceiptEncrypted:
              (dto['progress_receipt_encrypted'] as bool?) ?? false,
          progressRecipientCount:
              (dto['progress_recipient_count'] as num?)?.toInt() ?? 0,
          courseCompletedNow: (dto['course_completed_now'] as bool?) ?? false,
          certificate: _parseClassroomCertificateDto(dto['certificate']),
          message: completed
              ? 'Lesson completed & privately synced with your educator.'
              : 'Review the lesson above and try again.',
        );
      }
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return ClassroomLessonCompletionResult(
      courseId: courseId,
      lessonId: lessonId,
      completed: false,
      scorePct: 0,
      passed: false,
      progressReceiptEncrypted: false,
      progressRecipientCount: 0,
      courseCompletedNow: false,
      errorCode: err.code,
      message: err.message,
    );
  }

  @override
  ClassroomHomeworkResult submitClassroomHomework({
    required String courseId,
    required String lessonId,
    required String messagePlainText,
    String? attachmentSha256,
  }) {
    _ensureOpen();
    _guardNoNul(courseId, 'courseId');
    _guardNoNul(lessonId, 'lessonId');
    _guardNoNul(messagePlainText, 'messagePlainText');
    if (attachmentSha256 != null) {
      _guardNoNul(attachmentSha256, 'attachmentSha256');
    }
    final List<String> educatorPubkeys = <String>[];
    final ({
      List<ClassroomCourseModel> courses,
      List<ClassroomCertificateModel> certificates,
      int progressReceiptsQueued,
    }) current = _queryClassroomOverviewFromRust();
    if (!isLiveCommunityMode && current.courses.isEmpty) {
      return _contentDelegate.submitClassroomHomework(
        courseId: courseId,
        lessonId: lessonId,
        messagePlainText: messagePlainText,
        attachmentSha256: attachmentSha256,
      );
    }
    for (final ClassroomCourseModel c in current.courses) {
      if (c.id == courseId) {
        educatorPubkeys.addAll(c.educatorPubkeys);
        break;
      }
    }
    final Map<String, dynamic> cmd = <String, dynamic>{
      'command': 'submit_classroom_homework',
      'course_id': courseId,
      'lesson_id': lessonId,
      'message_plain_text': messagePlainText,
      'educator_pubkeys': educatorPubkeys,
    };
    if (attachmentSha256 != null && attachmentSha256.trim().isNotEmpty) {
      cmd['attachment_sha256'] = attachmentSha256.trim();
    }
    final Map<String, dynamic> resp = dispatchRuntimeCommandJson(
      cmd,
      traceId: 'dart-ffi-classroom-homework-${_cmdCounter++}',
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final int recipients =
          (dto?['recipient_count'] as num?)?.toInt() ?? educatorPubkeys.length;
      return ClassroomHomeworkResult(
        success: true,
        message: 'Sent privately to your community educator.',
        recipientCount: recipients,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return ClassroomHomeworkResult(
      success: false,
      message: err.message,
      recipientCount: 0,
      errorCode: err.code,
    );
  }

  @override
  bool toggleCourseOfflineSaved({
    required String courseId,
    required bool savedOffline,
  }) {
    _ensureOpen();
    _guardNoNul(courseId, 'courseId');
    if (!isLiveCommunityMode &&
        _queryClassroomOverviewFromRust().courses.isEmpty) {
      return _contentDelegate.toggleCourseOfflineSaved(
        courseId: courseId,
        savedOffline: savedOffline,
      );
    }
    final Map<String, dynamic> resp = dispatchRuntimeCommandJson(
      <String, dynamic>{
        'command': 'toggle_course_offline_saved',
        'course_id': courseId,
        'saved_offline': savedOffline,
      },
      traceId: 'dart-ffi-classroom-offline-${_cmdCounter++}',
    );
    return resp['status'] == 'ok';
  }

  @override
  bool toggleCertificateOnProfile({
    required String certificateId,
    required bool showOnProfile,
  }) {
    _ensureOpen();
    _guardNoNul(certificateId, 'certificateId');
    if (!isLiveCommunityMode &&
        _queryClassroomOverviewFromRust().certificates.isEmpty) {
      return _contentDelegate.toggleCertificateOnProfile(
        certificateId: certificateId,
        showOnProfile: showOnProfile,
      );
    }
    final Map<String, dynamic> resp = dispatchRuntimeCommandJson(
      <String, dynamic>{
        'command': 'toggle_certificate_on_profile',
        'certificate_id': certificateId,
        'show_on_profile': showOnProfile,
      },
      traceId: 'dart-ffi-classroom-cert-profile-${_cmdCounter++}',
    );
    return resp['status'] == 'ok';
  }

  @override
  List<ClassroomTrackItem> loadClassroomTracks() {
    final List<ClassroomCourseModel> courses = loadClassroomCourses();
    final List<ClassroomTrackItem> tracks = <ClassroomTrackItem>[];
    for (final ClassroomCourseModel course in courses) {
      for (final ClassroomLessonModel lesson in course.lessons) {
        tracks.add(lesson.toLegacyTrackItem());
      }
    }
    return List<ClassroomTrackItem>.unmodifiable(tracks);
  }

  @override
  void markClassroomLessonCompleted(String lessonId) {
    final String cleanLessonId = lessonId.trim();
    if (cleanLessonId.isEmpty) return;
    _ensureOpen();
    final List<ClassroomCourseModel> courses =
        _queryClassroomOverviewFromRust().courses;
    String? owningCourseId;
    for (final ClassroomCourseModel course in courses) {
      for (final ClassroomLessonModel lesson in course.lessons) {
        if (lesson.id == cleanLessonId) {
          owningCourseId = course.id;
          break;
        }
      }
      if (owningCourseId != null) break;
    }
    if (owningCourseId != null) {
      completeClassroomLesson(
        courseId: owningCourseId,
        lessonId: cleanLessonId,
      );
      return;
    }
    if (isLiveCommunityMode) {
      completeClassroomLesson(
        courseId: '',
        lessonId: cleanLessonId,
      );
      return;
    }
    _contentDelegate.markClassroomLessonCompleted(cleanLessonId);
  }

  @override
  Future<bool> openExternalHttpsUrl(
    String url, {
    Set<String> blockedHosts = const <String>{},
  }) {
    return ExternalLinkLauncher.openHttpsUrl(
      url,
      blockedHosts: blockedHosts,
    );
  }

  @override
  List<MerchantStaffMember> loadMerchantStaff() =>
      List<MerchantStaffMember>.unmodifiable(_trackedStaff);

  @override
  StaffPairingResult issueStaffPairing({
    required String shopPubkey,
    String role = 'cashier_pos',
  }) {
    _ensureOpen();
    _guardNoNul(shopPubkey, 'shopPubkey');
    _guardNoNul(role, 'role');
    final String traceId = 'dart-ffi-staff-issue-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'issue_staff_pairing',
        'shop_pubkey': shopPubkey,
        'role': role,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final String code = resp['message'] as String;
      _issuedPairingMeta[code] = (shopPubkey: shopPubkey, role: role);
      return StaffPairingResult(
        success: true,
        pairingCode: code,
        message: '5-minute cashier pairing code ready.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return StaffPairingResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  StaffPairingResult claimStaffPairing({
    required String pairingCode,
    required String staffPubkey,
    String displayName = 'Cashier Device',
  }) {
    _ensureOpen();
    _guardNoNul(pairingCode, 'pairingCode');
    _guardNoNul(staffPubkey, 'staffPubkey');
    final String traceId = 'dart-ffi-staff-claim-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'claim_staff_pairing',
        'pairing_code': pairingCode,
        'staff_pubkey': staffPubkey,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final String token = resp['message'] as String;
      final ({String shopPubkey, String role})? meta =
          _issuedPairingMeta.remove(pairingCode);
      _trackedStaff.removeWhere(
        (MerchantStaffMember m) => m.staffPubkey == staffPubkey,
      );
      _trackedStaff.insert(
        0,
        MerchantStaffMember(
          shopPubkey: meta?.shopPubkey ?? activeShopPubkey,
          staffPubkey: staffPubkey,
          displayName: displayName,
          role: meta?.role ?? 'cashier_pos',
          delegationToken: token,
        ),
      );
      return StaffPairingResult(
        success: true,
        delegationToken: token,
        message: 'Receive-Only Cashier paired cleanly.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return StaffPairingResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  StaffPairingResult revokeStaffDelegation({
    required String shopPubkey,
    required String staffPubkey,
    bool autoPauseOffers = true,
  }) {
    _ensureOpen();
    _guardNoNul(shopPubkey, 'shopPubkey');
    _guardNoNul(staffPubkey, 'staffPubkey');
    final String traceId = 'dart-ffi-staff-revoke-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'revoke_staff_delegation',
        'shop_pubkey': shopPubkey,
        'staff_pubkey': staffPubkey,
        'auto_pause_offers': autoPauseOffers,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final int paused = int.tryParse((resp['message'] as String).trim()) ?? 0;
      for (int i = 0; i < _trackedStaff.length; i++) {
        if (_trackedStaff[i].shopPubkey == shopPubkey &&
            _trackedStaff[i].staffPubkey == staffPubkey) {
          _trackedStaff[i] = _trackedStaff[i].copyWith(
            clearDelegationToken: true,
            isRevoked: true,
            pausedOffersCount: paused,
          );
        }
      }
      return StaffPairingResult(
        success: true,
        pausedOffersCount: paused,
        message: 'Staff delegation revoked ($paused offers paused).',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return StaffPairingResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  WalletOperationResult createMerchantPosInvoice({
    required String shopPubkey,
    String actorRole = 'merchant_owner',
    String? staffPubkey,
    required int amountSats,
  }) {
    _ensureOpen();
    _guardNoNul(shopPubkey, 'shopPubkey');
    _guardNoNul(actorRole, 'actorRole');
    if (staffPubkey != null) {
      _guardNoNul(staffPubkey, 'staffPubkey');
    }
    final String traceId = 'dart-ffi-pos-inv-${_cmdCounter++}';
    if (amountSats < 0) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Enter a positive sats amount.',
        traceId: traceId,
      );
    }
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'create_pos_invoice',
        'shop_pubkey': shopPubkey,
        'actor_role': actorRole,
        'staff_pubkey': staffPubkey,
        'amount_sats': amountSats,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      return WalletOperationResult(
        success: true,
        invoiceOrReceipt: resp['message'] as String,
        message:
            'POS invoice created for ${formatGroupedInt(amountSats)} sats.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return WalletOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  PosDisplayInvoiceState loadPosDisplayState() {
    final String shopTitle = _cachedShopProfile?.displayName ??
        (isLiveCommunityMode ? 'My Shop' : 'Mama Grace');
    final String currency =
        _cachedActiveCommunity?.localCurrency ?? _posDisplayState.fiatCurrency;
    return _posDisplayState.copyWith(
      shopName: shopTitle,
      fiatCurrency: currency,
    );
  }

  @override
  void publishToPosDisplay({
    required int amountSats,
    required String invoice,
    String? itemMemo,
  }) {
    final HomeSnapshot snap = loadHomeSnapshot();
    final int? fiatMajor = snap.fiatMajorForSats(amountSats);
    _posDisplayState = PosDisplayInvoiceState(
      shopName: snap.shopName,
      displayToken: _posDisplayState.displayToken,
      amountSats: amountSats,
      fiatMajor: fiatMajor,
      fiatCurrency: snap.fiatCurrency,
      invoice: invoice.trim(),
      isPaid: false,
      createdAtLabel: 'Just now',
      itemMemo: (itemMemo != null && itemMemo.trim().isNotEmpty)
          ? itemMemo.trim()
          : null,
    );
  }

  @override
  void markPosDisplayPaid() {
    _posDisplayState = _posDisplayState.copyWith(isPaid: true);
  }

  @override
  void clearPosDisplay() {
    _posDisplayState = _posDisplayState.copyWith(
      clearAmountSats: true,
      clearFiatMajor: true,
      clearInvoice: true,
      isPaid: false,
      clearCreatedAtLabel: true,
      clearItemMemo: true,
    );
  }

  @override
  String rotatePosDisplayToken() {
    final String nextToken = AppRuntimeFacade.generateReadOnlyPosDisplayToken();
    _posDisplayState = _posDisplayState.copyWith(displayToken: nextToken);
    return nextToken;
  }

  @override
  String buildPosDisplayShareUrl({
    String? baseOrigin,
  }) {
    final CommunitySummaryModel? active = _cachedActiveCommunity;
    final String fallbackDomain =
        (active != null &&
                active.isJoined &&
                active.lnurlDomain.trim().isNotEmpty &&
                AppRuntimeFacade.isValidPublicFqdn(active.lnurlDomain.trim()) &&
                !AppRuntimeFacade.isPlaceholderRelayUrl(active.lnurlDomain))
            ? active.lnurlDomain.trim().toLowerCase()
            : platformLnurlDomain;
    return AppRuntimeFacade.buildShareUrlForPosDisplay(
      baseOrigin ?? 'https://$fallbackDomain',
      loadPosDisplayState().displayToken,
      fallbackDomain: fallbackDomain,
    );
  }

  @override
  void pairWebViaNip46({required String encryptionScheme}) {
    _ensureOpen();
    _guardNoNul(encryptionScheme, 'encryptionScheme');
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'pair_web_nip46',
        'encryption_scheme': encryptionScheme,
      },
      'dart-ffi-nip46',
    );
    if (resp['status'] != 'ok') {
      final Map<String, dynamic> err = resp['error'] as Map<String, dynamic>;
      throw StateError('NIP-46 pairing rejected: ${err['code']}');
    }
    _webAuthMode = WebAuthMode.nip46MobileCompanion;
  }

  @override
  void connectWebNip07({required bool extensionPresent}) {
    _ensureOpen();
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'connect_web_nip07',
        'extension_present': extensionPresent,
      },
      'dart-ffi-nip07',
    );
    if (resp['status'] != 'ok') {
      throw StateError('NIP-07 connect failed: $resp');
    }
    _webAuthMode = extensionPresent
        ? WebAuthMode.nip07BrowserExtension
        : WebAuthMode.unauthenticatedGate;
  }

  @override
  void lockAndWipeWebSession() {
    _ensureOpen();
    try {
      _lib.dispatch(
        _handle,
        <String, dynamic>{'command': 'lock_and_wipe_session'},
        'dart-ffi-wipe',
      );
    } finally {
      _webAuthMode = WebAuthMode.unauthenticatedGate;
      _issuedPairingMeta.clear();
      _trackedStaff.clear();
      _rustPostZapDeltas.clear();
      _clearSlice5Caches();
      _contentDelegate.lockAndWipeWebSession();
      _provisionedPubkey = null;
      _provisionedShopPubkey = null;
    }
  }

  static String _deriveShortName(String fullName) {
    final List<String> parts = fullName.split('·');
    if (parts.length > 1) {
      return parts.last.trim();
    }
    return fullName.trim().isEmpty ? 'Local Hub' : fullName.trim();
  }

  static String _normalizeLud16State(Object? raw) {
    final String s = (raw ?? '').toString().trim();
    switch (s.toUpperCase().replaceAll('-', '_')) {
      case 'RESERVED_PENDING_BACKUP':
      case 'RESERVEDPENDINGBACKUP':
        return Lud16States.reservedPendingBackup;
      case 'ACTIVE_SPARK_BOUND':
      case 'ACTIVESPARKBOUND':
        return Lud16States.activeSparkBound;
      case 'ACTIVE_BYO_OVERRIDE':
      case 'ACTIVEBYOOVERRIDE':
        return Lud16States.activeByoOverride;
      case 'UNCLAIMED':
      default:
        return s.isEmpty ? Lud16States.unclaimed : s;
    }
  }

  static String? _nonEmptyString(Object? value) {
    if (value == null) return null;
    final String s = value.toString().trim();
    return s.isEmpty ? null : s;
  }

  static Map<String, dynamic>? _tryDecodeJsonMap(Object? raw) {
    if (raw is Map<String, dynamic>) {
      return raw;
    }
    if (raw is Map<dynamic, dynamic>) {
      return Map<String, dynamic>.from(raw);
    }
    if (raw is String && raw.trim().startsWith('{')) {
      try {
        final dynamic decoded = jsonDecode(raw);
        if (decoded is Map<dynamic, dynamic>) {
          return Map<String, dynamic>.from(decoded);
        }
      } on FormatException {
        return null;
      }
    }
    return null;
  }

  @visibleForTesting
  UserProfileModel parseProfileMapForTest(
    Map<String, dynamic> map, {
    bool isShopFallback = false,
    bool isOwnProfile = false,
    bool isInternational = false,
  }) =>
      _parseProfileMap(
        map,
        isShopFallback: isShopFallback,
        isOwnProfile: isOwnProfile,
        isInternational: isInternational,
      );

  @visibleForTesting
  void putSyncedProfileForTest(UserProfileModel profile) {
    if (profile.pubkey.trim().isNotEmpty) {
      _cachedSyncedProfiles[profile.pubkey.trim()] = profile;
    }
  }

  /// Pure cache-only private community host collector (ZERO recursive FFI calls).
  /// Safe to invoke inside `_parseProfileMap` and `_refreshProfileStateFromRust`.
  Set<String> _cachedPrivateCommunityHostsSync() {
    final Set<String> hosts = <String>{};
    void addHostFromUrl(String? rawUrl) {
      if (rawUrl == null || rawUrl.trim().isEmpty) return;
      final Uri? u = Uri.tryParse(rawUrl.trim());
      if (u != null && u.host.trim().isNotEmpty) {
        hosts.add(u.host.trim().toLowerCase());
      }
    }

    addHostFromUrl(_cachedActiveCommunity?.relayUrl);
    addHostFromUrl(_cachedActiveCommunity?.blossomUrl);
    addHostFromUrl(_cachedActiveBlossomUrl);
    for (final CommunitySummaryModel c in _cachedCommunities) {
      addHostFromUrl(c.relayUrl);
      addHostFromUrl(c.blossomUrl);
    }
    return Set<String>.unmodifiable(hosts);
  }

  UserProfileModel _parseProfileMap(
    Map<String, dynamic> map, {
    required bool isShopFallback,
    bool isOwnProfile = true,
    bool isInternational = false,
  }) {
    final bool liveMode =
        _liveNetworkEnabledOverrideForTest == true ||
        _cachedLiveNetworkEnabled == true;
    final bool effectiveInternational = isInternational ||
        (map['is_international'] as bool?) == true ||
        (map['scope'] ?? '')
            .toString()
            .trim()
            .toLowerCase()
            .contains('international');
    final String slot = (map['slot'] ?? '').toString().toLowerCase();
    final bool isShop = (map['is_shop_profile'] as bool?) ??
        (slot.isNotEmpty ? slot == 'shop' : isShopFallback);
    final String slotKey = isShop ? 'shop' : 'personal';
    final String pubkey = _nonEmptyString(map['pubkey']) ??
        _nonEmptyString(map['pubkey_hex64']) ??
        _nonEmptyString(map['public_key']) ??
        (isOwnProfile
            ? (isShop
                ? (_provisionedShopPubkey ??
                    (liveMode ? '' : FakeAppRuntimeFacade.defaultShopPubkey))
                : (_provisionedPubkey ??
                    (liveMode ? '' : FakeAppRuntimeFacade.defaultPersonalPubkey)))
            : '');
    final String displayName = _nonEmptyString(map['display_name']) ??
        _nonEmptyString(map['name']) ??
        (isShop ? 'My Shop' : 'Community Member');
    final String? activeLud16 =
        _nonEmptyString(map['lud16']) ?? _nonEmptyString(map['lightning_address']);
    final String? displayLud16 =
        activeLud16 ?? _nonEmptyString(map['reserved_lud16']);
    final String? handle =
        _nonEmptyString(map['handle']) ?? _nonEmptyString(map['username']);
    final String state = _normalizeLud16State(
      map['lud16_state'] ?? map['state'],
    );
    final String railMode = _nonEmptyString(map['address_rail_mode']) ??
        'COMMUNITY_SPARK_MANAGED';
    final int? payoutUpdatedAt =
        (map['payout_target_updated_at_unix'] as num?)?.toInt() ??
            (map['payout_target_changed_at_unix'] as num?)?.toInt();
    final bool payoutChanged =
        (map['payout_target_changed_recently'] as bool?) ??
            (payoutUpdatedAt != null);
    final String? rawPic =
        _nonEmptyString(map['picture_url']) ?? _nonEmptyString(map['picture']);
    final String? rawBanner =
        _nonEmptyString(map['banner_url']) ?? _nonEmptyString(map['banner']);
    final String? allowedBlossomOrigin = _cachedActiveBlossomUrl?.trim();
    final Set<String> blockedHosts = (rawPic != null || rawBanner != null)
        ? _cachedPrivateCommunityHostsSync()
        : const <String>{};
    final String? remotePicUrl = effectiveInternational
        ? ExternalMediaLinkSanitizer.sanitizeUrl(
            rawPic,
            forceImageKind: true,
            blockedHosts: blockedHosts,
          )?.url
        : AppRuntimeFacade.resolveDisplayImageUrl(
            rawPic,
            isInternational: false,
            showInternationalImages: false,
            allowedBlossomOriginUrl: allowedBlossomOrigin,
            privateCommunityHosts: blockedHosts,
            allowPublicHttps: !isShop,
          );
    final String? remoteBannerUrl = effectiveInternational
        ? ExternalMediaLinkSanitizer.sanitizeUrl(
            rawBanner,
            forceImageKind: true,
            blockedHosts: blockedHosts,
          )?.url
        : AppRuntimeFacade.resolveDisplayImageUrl(
            rawBanner,
            isInternational: false,
            showInternationalImages: false,
            allowedBlossomOriginUrl: allowedBlossomOrigin,
            privateCommunityHosts: blockedHosts,
            allowPublicHttps: !isShop,
          );
    final String? safeAssetPic =
        (rawPic != null && rawPic.startsWith('assets/')) ? rawPic : null;
    final String? safeAssetBanner =
        (rawBanner != null && rawBanner.startsWith('assets/'))
            ? rawBanner
            : null;
    final String? picAssetOrUrl = remotePicUrl ??
        safeAssetPic ??
        (isOwnProfile ? _localProfilePictureAssets[slotKey] : null);
    final String? banAssetOrUrl = remoteBannerUrl ??
        safeAssetBanner ??
        (isOwnProfile ? _localProfileBannerAssets[slotKey] : null);
    final String? parsedAuthRole = _nonEmptyString(map['authoritative_role']) ??
        _nonEmptyString(map['community_role']) ??
        _nonEmptyString(map['role']) ??
        (isOwnProfile && !isShop ? _cachedActiveCommunityRole : null);
    final String pkLower = pubkey.trim().toLowerCase();
    final bool ownVerifiedShopSlot = isOwnProfile &&
        isShop &&
        (_cachedHasShopVault ||
            (_provisionedShopPubkey != null &&
                _provisionedShopPubkey!.trim().isNotEmpty) ||
            _hasCachedMerchantOrStaffRole());
    // SEC-SB-01: NEVER trust unverified remote `kind:0` `is_shop_profile` or `role_badge`
    // as authoritative merchant/steward verification!
    final bool parsedIsVerifiedMerchant =
        (map['is_verified_merchant'] as bool?) == true ||
            ownVerifiedShopSlot ||
            AppRuntimeFacade.isAuthoritativeMerchantRoleTag(parsedAuthRole) ||
            (!isOwnProfile &&
                pkLower.isNotEmpty &&
                _isPubkeyCorroboratedVerifiedMerchant(pkLower));
    final bool parsedIsCommunitySteward =
        (map['is_community_steward'] as bool?) == true ||
            AppRuntimeFacade.isAuthoritativeStewardRoleTag(parsedAuthRole);
    return UserProfileModel(
      pubkey: pubkey,
      isShopProfile: isShop,
      displayName: displayName,
      handle: handle,
      lud16: displayLud16,
      lud16State: state,
      addressRailMode: railMode,
      permanentLud16: _nonEmptyString(map['permanent_lud16']),
      communityAliasLud16: _nonEmptyString(map['community_alias_lud16']),
      activeAddressSource: ActiveLightningAddressSource.fromWire(
        map['active_address_source'],
      ),
      fallbackNotice: _nonEmptyString(map['fallback_notice']),
      nip05: _nonEmptyString(map['nip05']) ?? activeLud16,
      about: (map['about'] ?? map['bio'] ?? '').toString(),
      pictureAssetPath: picAssetOrUrl ??
          (isOwnProfile
              ? (isShop
                  ? 'assets/illustrations/market_stall.png'
                  : 'assets/stickers/profile_setup.png')
              : null),
      pictureUrl: remotePicUrl,
      pictureBytes: isOwnProfile ? _localProfilePictureBytes[slotKey] : null,
      bannerColorHex: isShop ? 0xFFF9C53D : 0xFF33251F,
      bannerAssetPath: banAssetOrUrl,
      bannerUrl: remoteBannerUrl,
      bannerBytes: isOwnProfile ? _localProfileBannerBytes[slotKey] : null,
      website: _nonEmptyString(map['website']),
      neighborhoodLabel: _nonEmptyString(map['neighborhood_label']) ??
          _nonEmptyString(map['neighborhood']),
      roleBadge: _nonEmptyString(map['role_badge']) ??
          (parsedIsVerifiedMerchant
              ? 'Verified Merchant'
              : (effectiveInternational ? 'Nostr Member' : 'Community Member')),
      authoritativeRole: parsedAuthRole,
      isVerifiedMerchant: parsedIsVerifiedMerchant,
      isCommunitySteward: parsedIsCommunitySteward,
      linkedShopPubkey: _nonEmptyString(map['linked_shop_pubkey']),
      linkedOwnerPubkey: _nonEmptyString(map['linked_owner_pubkey']),
      payoutTargetChangedRecently: payoutChanged,
      payoutTargetUpdatedAtUnix: payoutUpdatedAt,
      isFollowing: _followedPubkeys.contains(pubkey),
      syncProfileToPublicNostr: isShop
          ? false
          : (isOwnProfile && _localSyncProfileToPublicNostrOverride != null
              ? _localSyncProfileToPublicNostrOverride!
              : ((map['sync_profile_to_public_nostr'] as bool?) ??
                  (isOwnProfile
                      ? (_cachedPersonalSyncProfileToPublicNostr ?? false)
                      : false))),
    );
  }

  @visibleForTesting
  CommunitySummaryModel parseCommunityMapForTest(Map<String, dynamic> map) =>
      _parseCommunityMap(map);

  CommunitySummaryModel _parseCommunityMap(
    Map<String, dynamic> map, {
    bool isJoinedDefault = true,
  }) {
    final String? rawId =
        _nonEmptyString(map['community_id']) ?? _nonEmptyString(map['id']);
    final String? rawRelay = _nonEmptyString(map['relay_url']);
    final List<String> parsedMarketCategories =
        CommunitySummaryModel.parseMarketCategories(map['market_categories']);
    final bool liveMode =
        _liveNetworkEnabledOverrideForTest == true ||
        _cachedLiveNetworkEnabled == true ||
        (rawRelay != null && !AppRuntimeFacade.isPlaceholderRelayUrl(rawRelay));

    if (rawId == null && rawRelay == null) {
      final String unjoinedName = _nonEmptyString(map['name']) ??
          _nonEmptyString(map['community_name']) ??
          'Kijiji';
      return CommunitySummaryModel(
        id: '',
        name: unjoinedName,
        shortName: _deriveShortName(unjoinedName),
        relayUrl: '',
        lnurlDomain: '',
        addressRailMode: _nonEmptyString(map['address_rail_mode']) ??
            'COMMUNITY_SPARK_MANAGED',
        isMockupFallbackDomain: false,
        approxMemberCount: 0,
        verifiedMerchantCount: 0,
        weatherCode: _nonEmptyString(map['weather_code']) ??
            _nonEmptyString(map['city_weather_code']) ??
            'sunny',
        cityTemperatureCelsius:
            ((map['city_temperature_celsius'] ?? map['temperature_celsius'])
                    as num?)
                ?.toInt() ??
                24,
        localCurrency: _nonEmptyString(map['default_currency']) ??
            _nonEmptyString(map['local_currency']) ??
            _nonEmptyString(map['fiat_currency']) ??
            'KES',
        welcomeSummary: _nonEmptyString(map['welcome_message']) ??
            _nonEmptyString(map['welcome_summary']) ??
            'Join a community to connect with neighbors and local merchants.',
        isJoined: false,
        marketCategories: parsedMarketCategories,
        defaultLanguage: _nonEmptyString(map['default_language']),
        touristCanPostGeneral: map['tourist_can_post_general'] == true,
      );
    }

    final String id = rawId ?? (liveMode ? '' : 'kijiji-local');
    final String name = _nonEmptyString(map['name']) ??
        _nonEmptyString(map['community_name']) ??
        (liveMode ? 'Kijiji' : 'Kijiji Community');
    final String shortName = _nonEmptyString(map['short_name']) ??
        _nonEmptyString(map['community_short_name']) ??
        _deriveShortName(name);
    final String relayUrl =
        rawRelay ?? (liveMode ? '' : 'wss://relay.kijiji.example');
    final String hydratedPlatformDomain = _cachedPlatformLnurlDomain;
    final String lnurlDomain = _nonEmptyString(map['lnurl_domain']) ??
        _nonEmptyString(map['domain']) ??
        (liveMode ? '' : hydratedPlatformDomain);
    final bool matchesPlatformDomain = hydratedPlatformDomain.isNotEmpty &&
        lnurlDomain.toLowerCase() == hydratedPlatformDomain;
    final String railMode = _nonEmptyString(map['address_rail_mode']) ??
        (matchesPlatformDomain
            ? 'MOCKUP_FALLBACK_DOMAIN'
            : 'COMMUNITY_SPARK_MANAGED');
    final bool isMockupFallback =
        (map['is_mockup_fallback_domain'] as bool?) ??
            (!liveMode &&
                (matchesPlatformDomain ||
                    railMode.toUpperCase().contains('MOCKUP')));
    final int approxMembers =
        ((map['approx_member_count'] ?? map['member_count']) as num?)?.toInt() ??
            (liveMode ? 0 : 420);
    final int verifiedMerchants =
        ((map['verified_merchant_count'] ?? map['merchant_count']) as num?)
                ?.toInt() ??
            (liveMode ? 0 : 34);
    final String weatherCode = _nonEmptyString(map['weather_code']) ??
        _nonEmptyString(map['city_weather_code']) ??
        (liveMode ? 'sunny' : 'rainy');
    final int cityTempC =
        ((map['city_temperature_celsius'] ?? map['temperature_celsius'])
                as num?)
            ?.toInt() ??
            (liveMode ? 24 : (id.toLowerCase().contains('kilifi') ? 29 : 23));
    final String localCurrency = _nonEmptyString(map['default_currency']) ??
        _nonEmptyString(map['local_currency']) ??
        _nonEmptyString(map['fiat_currency']) ??
        'KES';
    final String welcomeSummary = _nonEmptyString(map['welcome_message']) ??
        _nonEmptyString(map['welcome_summary']) ??
        'Private Bitcoin circular economy community for local neighbors and merchants.';
    final bool isJoined =
        (map['is_joined'] as bool?) ?? (relayUrl.isNotEmpty && isJoinedDefault);

    final String? blossomUrl = _nonEmptyString(map['blossom_url']);
    final String? defaultLanguage = _nonEmptyString(map['default_language']);
    final bool touristCanPostGeneral = map['tourist_can_post_general'] == true;
    String? sanitizeCommunityImage(Object? raw) {
      final String? candidate = _nonEmptyString(raw);
      if (candidate == null) return null;
      final String? viaBlossom = AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
        candidate,
        allowedBlossomOriginUrl: blossomUrl,
      );
      if (viaBlossom != null) return viaBlossom;
      final Uri? relayUri = Uri.tryParse(relayUrl);
      if (relayUri != null && relayUri.host.trim().isNotEmpty) {
        return AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
          candidate,
          allowedBlossomOriginUrl: 'https://${relayUri.host.trim()}',
        );
      }
      return null;
    }

    return CommunitySummaryModel(
      id: id,
      name: name,
      shortName: shortName,
      relayUrl: relayUrl,
      blossomUrl: blossomUrl,
      lnurlDomain: lnurlDomain,
      addressRailMode: railMode,
      isMockupFallbackDomain: isMockupFallback,
      approxMemberCount: approxMembers,
      verifiedMerchantCount: verifiedMerchants,
      weatherCode: weatherCode,
      cityTemperatureCelsius: cityTempC,
      localCurrency: localCurrency,
      welcomeSummary: welcomeSummary,
      isJoined: isJoined,
      marketCategories: parsedMarketCategories,
      defaultLanguage: defaultLanguage,
      touristCanPostGeneral: touristCanPostGeneral,
      avatarImageUrl: sanitizeCommunityImage(map['avatar_image_url']),
      bannerImageUrl: sanitizeCommunityImage(map['banner_image_url']),
    );
  }

  PrivateDmMessage _parseDmMap(Map<String, dynamic> map) {
    final String id = _nonEmptyString(map['id']) ??
        _nonEmptyString(map['dm_id']) ??
        _nonEmptyString(map['event_id']) ??
        'dm_rust_${_cmdCounter++}';
    final String senderPubkey = _nonEmptyString(map['sender_pubkey']) ?? '';
    final String recipientPubkey =
        _nonEmptyString(map['recipient_pubkey']) ?? '';
    final String direction =
        (map['direction'] ?? '').toString().trim().toLowerCase();
    final Set<String> ownPubkeys = <String>{
      if (_provisionedPubkey != null && _provisionedPubkey!.trim().isNotEmpty)
        _provisionedPubkey!.trim().toLowerCase(),
      if (_cachedPersonalProfile?.pubkey.trim().isNotEmpty == true)
        _cachedPersonalProfile!.pubkey.trim().toLowerCase(),
      if (_provisionedShopPubkey != null &&
          _provisionedShopPubkey!.trim().isNotEmpty)
        _provisionedShopPubkey!.trim().toLowerCase(),
      if (_cachedShopProfile?.pubkey.trim().isNotEmpty == true)
        _cachedShopProfile!.pubkey.trim().toLowerCase(),
    };
    final bool isOutgoing;
    if (map['is_outgoing'] is bool) {
      isOutgoing = map['is_outgoing'] as bool;
    } else if (direction == 'outgoing' ||
        direction == 'outbound' ||
        direction == 'sent') {
      isOutgoing = true;
    } else if (direction == 'incoming' ||
        direction == 'inbound' ||
        direction == 'received') {
      isOutgoing = false;
    } else {
      isOutgoing = senderPubkey.isNotEmpty &&
          ownPubkeys.contains(senderPubkey.toLowerCase());
    }
    final String? explicitPeer = _nonEmptyString(map['peer_pubkey']);
    final String peerPubkey = (explicitPeer != null && explicitPeer.isNotEmpty)
        ? explicitPeer
        : (isOutgoing
            ? (recipientPubkey.isNotEmpty ? recipientPubkey : senderPubkey)
            : (senderPubkey.isNotEmpty ? senderPubkey : recipientPubkey));
    final UserProfileModel? known = _cachedSyncedProfiles[peerPubkey] ??
        (_cachedPersonalProfile?.pubkey == peerPubkey
            ? _cachedPersonalProfile
            : null) ??
        (_cachedShopProfile?.pubkey == peerPubkey ? _cachedShopProfile : null) ??
        (isLiveCommunityMode
            ? null
            : _contentDelegate.loadPublicProfile(peerPubkey));
    final String peerName = _nonEmptyString(map['peer_name']) ??
        known?.displayName ??
        (peerPubkey.length >= 8
            ? 'Member ${peerPubkey.substring(0, 8)}…'
            : 'Neighbor');
    final String body =
        (map['content'] ?? map['body'] ?? map['plaintext'] ?? '').toString();
    final Object? tsUnix = map['timestamp_unix'] ?? map['created_at'];
    final int? createdAtUnix = tsUnix is num ? tsUnix.toInt() : null;
    final String? rawTsLabel = _nonEmptyString(map['timestamp_label']);
    final String tsLabel =
        (rawTsLabel != null && !rawTsLabel.startsWith('Unix '))
            ? rawTsLabel
            : (createdAtUnix != null ? formatDmClockTime(createdAtUnix) : 'Now');
    final String protoRaw =
        _nonEmptyString(map['protocol_label']) ??
            _nonEmptyString(map['protocol']) ??
            'nip17';
    final String protoLabel = protoRaw.toLowerCase() == 'nip17'
        ? 'Private · End-to-End Encrypted'
        : protoRaw;

    return PrivateDmMessage(
      id: id,
      peerPubkey: peerPubkey,
      peerName: peerName,
      body: body,
      timestampLabel: tsLabel,
      isOutgoing: isOutgoing,
      protocolLabel: protoLabel,
      createdAtUnix: createdAtUnix,
      peerPictureUrl: known?.pictureUrl,
    );
  }

  void _refreshProfileStateFromRust() {
    _ensureOpen();
    final String traceId = 'dart-ffi-profile-state-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.queryProfileState(_handle, traceId);
    if (resp['status'] != 'ok') {
      final ({
        String code,
        String message,
        String? traceId,
        String? pendingConfirmTargetSha256,
      }) err = _extractError(resp);
      throw StateError(
        'pca_runtime_query_profile_state_json failed (${err.code}): '
        '${err.message} [trace_id=${err.traceId ?? traceId}]',
      );
    }
    final String? statePlatformDomain =
        _nonEmptyString(resp['platform_lnurl_domain']);
    if (statePlatformDomain != null) {
      _cachedPlatformLnurlDomain = statePlatformDomain.toLowerCase();
    }
    _cachedOptionalCommunityAliasDomain =
        _nonEmptyString(resp['optional_community_alias_domain']);
    // Parse active community FIRST so `_cachedActiveBlossomUrl` is populated
    // before `_parseProfileMap` pins own and synced profile image URLs (`SEC-B1-02`).
    final Map<String, dynamic>? activeCommMap =
        _tryDecodeJsonMap(resp['active_community']);
    final String? activeCommId = activeCommMap != null
        ? _nonEmptyString(activeCommMap['community_id']) ??
            _nonEmptyString(activeCommMap['id'])
        : null;
    if (activeCommMap != null && activeCommId != null) {
      final String? parsedRole = _nonEmptyString(activeCommMap['role']);
      _cachedActiveCommunityRole = parsedRole;
      if (activeCommMap['roles'] is List<dynamic>) {
        final List<String> parsedRoles = _normalizeActiveMemberRolesList(
          activeCommMap['roles'] as List<dynamic>,
        );
        if (parsedRoles.isNotEmpty) {
          _cachedActiveCommunityRoles = parsedRoles;
          _activeMemberRolesHydratedFromRust = true;
        }
      }
      _cachedActiveBlossomUrl = _nonEmptyString(activeCommMap['blossom_url']);
      final CommunitySummaryModel parsedActive =
          _parseCommunityMap(activeCommMap);
      _cachedActiveCommunity = parsedActive;
      if (activeCommMap['tourist_can_post_general'] is bool) {
        _cachedTouristCanPostGeneral =
            activeCommMap['tourist_can_post_general'] as bool;
      }
    } else {
      _cachedActiveCommunity = null;
      _cachedActiveBlossomUrl = null;
      _cachedActiveCommunityRole = null;
      _cachedActiveCommunityRoles = null;
      _activeMemberRolesHydratedFromRust = false;
    }
    final Map<String, dynamic>? personalMap =
        _tryDecodeJsonMap(resp['personal_profile']);
    if (personalMap != null) {
      final String? hydratedPersonalPk =
          _nonEmptyString(personalMap['pubkey']) ??
          _nonEmptyString(personalMap['pubkey_hex64']);
      if (hydratedPersonalPk != null) {
        _provisionedPubkey = hydratedPersonalPk;
      }
      if (personalMap['sync_profile_to_public_nostr'] is bool) {
        _cachedPersonalSyncProfileToPublicNostr =
            personalMap['sync_profile_to_public_nostr'] as bool;
      }
      if (hydratedPersonalPk != null &&
          (_cachedPersonalSyncProfileToPublicNostr == null ||
              !_activeMemberRolesHydratedFromRust)) {
        try {
          final Map<String, dynamic> ownResp = dispatchRuntimeCommandJson(
            const <String, dynamic>{
              'command': 'query_own_profile',
              'slot': 'personal',
            },
            traceId: 'dart-ffi-qown-sync-${_cmdCounter++}',
          );
          if (ownResp['status'] == 'ok') {
            final Map<String, dynamic>? ownDto =
                _tryDecodeJsonMap(ownResp['message']);
            if (ownDto?['sync_profile_to_public_nostr'] is bool) {
              _cachedPersonalSyncProfileToPublicNostr =
                  ownDto!['sync_profile_to_public_nostr'] as bool;
            }
            if (ownDto?['active_member_roles'] is List<dynamic>) {
              final List<String> parsed = _normalizeActiveMemberRolesList(
                ownDto!['active_member_roles'] as List<dynamic>,
              );
              if (parsed.isNotEmpty) {
                _cachedActiveCommunityRoles = parsed;
              }
            }
            _activeMemberRolesHydratedFromRust = true;
          }
        } on Object {
          // Non-fatal fallback to Decision A1 default (true).
        }
      }
      _cachedPersonalProfile =
          _parseProfileMap(personalMap, isShopFallback: false);
    }
    final Map<String, dynamic>? shopMap =
        _tryDecodeJsonMap(resp['shop_profile']);
    if (shopMap != null) {
      final String? hydratedShopPk =
          _nonEmptyString(shopMap['pubkey']) ??
          _nonEmptyString(shopMap['pubkey_hex64']);
      if (hydratedShopPk != null) {
        _provisionedShopPubkey = hydratedShopPk;
      }
      _cachedShopProfile = _parseProfileMap(shopMap, isShopFallback: true);
      if (_cachedShopProfile != null && _cachedShopProfile!.pubkey.isNotEmpty) {
        _cachedHasShopVault = true;
      }
      final String? notice = _cachedPersonalProfile?.fallbackNotice ??
          _cachedShopProfile?.fallbackNotice;
      if (notice != null && notice.isNotEmpty) {
        _cachedFallbackNotice = notice;
      }
    } else if (_cachedPersonalProfile?.fallbackNotice != null) {
      _cachedFallbackNotice = _cachedPersonalProfile!.fallbackNotice;
    }
    final List<dynamic>? rawCommunities = resp['communities'] as List<dynamic>?;
    if (rawCommunities != null) {
      _cachedCommunities
        ..clear()
        ..addAll(
          rawCommunities
              .map(_tryDecodeJsonMap)
              .whereType<Map<String, dynamic>>()
              .map(_parseCommunityMap),
        );
    }
    final List<dynamic>? rawSyncedProfiles =
        (resp['synced_profiles'] ?? resp['known_profiles']) as List<dynamic>?;
    final List<dynamic>? rawIntlProfiles =
        (resp['international_profiles'] ??
            resp['public_international_profiles']) as List<dynamic>?;
    if (rawSyncedProfiles != null || rawIntlProfiles != null) {
      if (rawSyncedProfiles != null) {
        _cachedSyncedProfiles.clear();
      }
      if (rawIntlProfiles != null) {
        _cachedInternationalProfiles.clear();
      }
      if (rawSyncedProfiles != null) {
        for (final dynamic rawP in rawSyncedProfiles) {
          final Map<String, dynamic>? pm = _tryDecodeJsonMap(rawP);
          if (pm != null) {
            final bool isIntl = (pm['is_international'] as bool?) == true ||
                (pm['scope'] ?? '')
                    .toString()
                    .trim()
                    .toLowerCase()
                    .contains('international');
            final UserProfileModel parsed = _parseProfileMap(
              pm,
              isShopFallback: false,
              isOwnProfile: false,
              isInternational: isIntl,
            );
            if (parsed.pubkey.isNotEmpty) {
              if (isIntl) {
                _putInternationalProfileBounded(parsed);
              } else {
                _cachedSyncedProfiles[parsed.pubkey] = parsed;
              }
            }
          }
        }
      }
      if (rawIntlProfiles != null) {
        for (final dynamic rawP in rawIntlProfiles) {
          final Map<String, dynamic>? pm = _tryDecodeJsonMap(rawP);
          if (pm != null) {
            final UserProfileModel parsed = _parseProfileMap(
              pm,
              isShopFallback: false,
              isOwnProfile: false,
              isInternational: true,
            );
            if (parsed.pubkey.isNotEmpty) {
              _putInternationalProfileBounded(parsed);
            }
          }
        }
      }
    }
  }

  /// Queries raw Slice 5 Rust profile & community state JSON (`pca_runtime_query_profile_state_json`).
  Map<String, dynamic> queryRawProfileState({String? traceId}) {
    _ensureOpen();
    final String effectiveTraceId =
        traceId ?? 'dart-ffi-profile-raw-${_cmdCounter++}';
    _guardNoNul(effectiveTraceId, 'traceId');
    return _lib.queryProfileState(_handle, effectiveTraceId);
  }

  /// Queries raw Slice 5 Rust NIP-17 private DM JSON (`pca_runtime_query_private_dms_json`).
  Map<String, dynamic> queryRawPrivateDms({String? traceId}) {
    _ensureOpen();
    final String effectiveTraceId =
        traceId ?? 'dart-ffi-dms-raw-${_cmdCounter++}';
    _guardNoNul(effectiveTraceId, 'traceId');
    return _lib.queryPrivateDms(_handle, effectiveTraceId);
  }

  @override
  UserProfileModel loadOwnProfile({required bool isShop}) {
    _refreshProfileStateFromRust();
    final UserProfileModel? cached =
        isShop ? _cachedShopProfile : _cachedPersonalProfile;
    if (cached != null) {
      return cached;
    }
    if (isLiveCommunityMode) {
      return UserProfileModel(
        pubkey: (isShop ? _provisionedShopPubkey : _provisionedPubkey) ?? '',
        isShopProfile: isShop,
        displayName: isShop ? 'My Shop' : 'Community Member',
        lud16State: Lud16States.unclaimed,
        addressRailMode: 'COMMUNITY_SPARK_MANAGED',
        about: '',
        pictureAssetPath: isShop
            ? 'assets/illustrations/market_stall.png'
            : 'assets/stickers/profile_setup.png',
        bannerColorHex: isShop ? 0xFFF9C53D : 0xFF33251F,
        roleBadge: isShop ? 'Shop Profile' : 'Community Member',
      );
    }
    return _contentDelegate.loadOwnProfile(isShop: isShop);
  }

  /// Queries Rust `RuntimeCommand::QueryProfileByPubkey` directly over FFI.
  ///
  /// When `found == true && is_international == true`, caches the sanitized profile
  /// in `_cachedInternationalProfiles[pk]` so `isInternationalProfile(pk)` returns `true`.
  /// When `found == true && is_international == false`, preserves strict LocalCommunity
  /// Blossom pinning in `_cachedSyncedProfiles[pk]`.
  UserProfileModel? queryProfileByPubkeyFromRust(
    String pubkey, {
    TownsquareScope? scope,
  }) {
    if (_disposed || _disposing || _handle == nullptr) return null;
    final String clean = pubkey.trim().toLowerCase();
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(clean)) {
      return null;
    }
    final String? scopeWire = scope == null || scope == TownsquareScope.dms
        ? null
        : _scopeToWire(scope);
    final String traceId = 'dart-ffi-prof-pk-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'query_profile_by_pubkey',
        'pubkey': clean,
        'scope': scopeWire,
      },
      traceId,
    );
    if (resp['status'] != 'ok') {
      return null;
    }
    final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
    if (dto == null || dto['found'] != true) {
      return null;
    }
    final Map<String, dynamic>? pm = _tryDecodeJsonMap(dto['profile']);
    if (pm == null) {
      return null;
    }
    final bool? rawIsIntl = pm['is_international'] as bool?;
    if (scope == TownsquareScope.international && rawIsIntl == false) {
      return null;
    }
    final bool isIntl =
        scope == TownsquareScope.international || rawIsIntl == true;
    final UserProfileModel parsed = _parseProfileMap(
      pm,
      isShopFallback: false,
      isOwnProfile: false,
      isInternational: isIntl,
    );
    if (parsed.pubkey.isEmpty) {
      return null;
    }
    if (isIntl) {
      final UserProfileModel sanitizedIntl = _sanitizeInternationalProfileView(
        parsed,
      );
      _putInternationalProfileBounded(sanitizedIntl);
      return sanitizedIntl.copyWith(
        isFollowing: isFollowingPublicPubkey(sanitizedIntl.pubkey),
      );
    }
    _cachedSyncedProfiles[parsed.pubkey] = parsed;
    return parsed.copyWith(
      isFollowing: _followedPubkeys.contains(parsed.pubkey),
    );
  }

  static UserProfileModel _sanitizeInternationalProfileView(
    UserProfileModel profile,
  ) {
    return profile.copyWith(
      isShopProfile: false,
      clearNeighborhoodLabel: true,
      roleBadge: 'Nostr Member',
      clearAuthoritativeRole: true,
      isVerifiedMerchant: false,
      isCommunitySteward: false,
    );
  }

  @override
  UserProfileModel? loadPublicProfile(
    String pubkey, {
    TownsquareScope? scope,
  }) {
    final String clean = pubkey.trim();
    if (clean.isEmpty) return null;
    final String cleanLower = clean.toLowerCase();
    // SEC-SA-07: Strict International scope isolation — resolve strictly from isolated
    // International sources and NEVER return LocalCommunity neighborhood/role/shop fields.
    if (scope == TownsquareScope.international) {
      final UserProfileModel? cachedIntl =
          _cachedInternationalProfiles[clean] ??
              _cachedInternationalProfiles[cleanLower];
      if (cachedIntl != null) {
        return _sanitizeInternationalProfileView(cachedIntl).copyWith(
          isFollowing: isFollowingPublicPubkey(cachedIntl.pubkey),
        );
      }
      final UserProfileModel? fromRustIntl = queryProfileByPubkeyFromRust(
        cleanLower,
        scope: TownsquareScope.international,
      );
      if (fromRustIntl != null) {
        return _sanitizeInternationalProfileView(fromRustIntl).copyWith(
          isFollowing: isFollowingPublicPubkey(fromRustIntl.pubkey),
        );
      }
      return null;
    }
    // Check own & local community profiles first so LocalCommunity stays strictly Blossom-pinned.
    if (_cachedPersonalProfile != null &&
        _cachedPersonalProfile!.pubkey.toLowerCase() == cleanLower) {
      return _cachedPersonalProfile!;
    }
    if (_cachedShopProfile != null &&
        _cachedShopProfile!.pubkey.toLowerCase() == cleanLower) {
      return _cachedShopProfile!;
    }
    final UserProfileModel? localSynced =
        _cachedSyncedProfiles[clean] ?? _cachedSyncedProfiles[cleanLower];
    if (localSynced != null) {
      return localSynced.copyWith(
        isFollowing: _followedPubkeys.contains(localSynced.pubkey),
      );
    }
    // Live Rust FFI lookup via `query_profile_by_pubkey` (resolves LocalCommunity + isolated International `kind: 0` with full bio/avatar/banner/lud16/nip05/website).
    final UserProfileModel? fromRust = queryProfileByPubkeyFromRust(
      cleanLower,
      scope: scope,
    );
    if (fromRust != null) {
      return fromRust;
    }
    final UserProfileModel? cachedIntl =
        _cachedInternationalProfiles[clean] ??
            _cachedInternationalProfiles[cleanLower];
    if (cachedIntl != null) {
      return cachedIntl.copyWith(
        isFollowing: isFollowingPublicPubkey(cachedIntl.pubkey),
      );
    }
    for (final UserProfileModel p in loadKnownProfiles()) {
      if (p.pubkey.toLowerCase() == cleanLower) return p;
    }
    return null;
  }

  @override
  bool isInternationalProfile(String pubkey) {
    final String clean = pubkey.trim();
    if (clean.isEmpty) return false;
    final String cleanLower = clean.toLowerCase();
    // CR-R2-01 / SEC-S24R2-03: Own Personal/Shop & LocalCommunity pubkeys NEVER classify as International.
    if (_isOwnProfilePubkey(cleanLower)) {
      return false;
    }
    final bool inLocal = _cachedSyncedProfiles.containsKey(clean) ||
        _cachedSyncedProfiles.containsKey(cleanLower);
    if (inLocal) {
      return false;
    }
    return _cachedInternationalProfiles.containsKey(clean) ||
        _cachedInternationalProfiles.containsKey(cleanLower);
  }

  @override
  UserProfileModel? findProfileByLud16OrName(String query) {
    final String clean = query.trim().toLowerCase();
    if (clean.isEmpty) return null;
    for (final UserProfileModel p in loadKnownProfiles()) {
      if (p.lud16?.toLowerCase() == clean ||
          p.displayName.toLowerCase() == clean ||
          p.handle?.toLowerCase() == clean) {
        return p;
      }
    }
    for (final UserProfileModel p in loadKnownProfiles()) {
      if (p.displayName.toLowerCase().contains(clean) ||
          (p.lud16 != null && p.lud16!.toLowerCase().contains(clean))) {
        return p;
      }
    }
    return null;
  }

  @override
  UserProfileModel? loadVerifiedLinkedProfile(UserProfileModel profile) =>
      AppRuntimeFacade.resolveVerifiedLinkedProfile(this, profile);

  @override
  List<UserProfileModel> loadKnownProfiles() {
    if (!_disposed && _handle != nullptr) {
      try {
        _refreshProfileStateFromRust();
      } on StateError {
        // Keep fallback known profiles available if handle is not provisioned yet.
      }
    }
    final Map<String, UserProfileModel> byPubkey = <String, UserProfileModel>{};
    if (!isLiveCommunityMode) {
      for (final UserProfileModel p in _contentDelegate.loadKnownProfiles()) {
        byPubkey[p.pubkey] = p.copyWith(
          isFollowing: _followedPubkeys.contains(p.pubkey),
        );
      }
    }
    // CR-R2-01 / SEC-S24R2-03: Never mix untrusted International profiles into LocalCommunity member/DM/group pickers.
    for (final UserProfileModel p in _cachedSyncedProfiles.values) {
      if (p.pubkey.isNotEmpty) {
        byPubkey[p.pubkey] = p.copyWith(
          isFollowing: _followedPubkeys.contains(p.pubkey),
        );
      }
    }
    if (_cachedPersonalProfile != null &&
        _cachedPersonalProfile!.pubkey.isNotEmpty) {
      byPubkey[_cachedPersonalProfile!.pubkey] = _cachedPersonalProfile!;
    }
    if (_cachedShopProfile != null &&
        _cachedShopProfile!.pubkey.isNotEmpty &&
        (!isLiveCommunityMode || _hasCachedMerchantOrStaffRole())) {
      byPubkey[_cachedShopProfile!.pubkey] = _cachedShopProfile!;
    }
    return List<UserProfileModel>.unmodifiable(byPubkey.values);
  }

  void _hydrateFollowedPubkeysFromRust() {
    if (_disposed || _disposing || _handle == nullptr) return;
    _followedHydratedFromRust = true;
    final String traceId = 'dart-ffi-follows-query-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      const <String, dynamic>{'command': 'query_followed_pubkeys'},
      traceId,
    );
    if (resp['status'] != 'ok') return;
    final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
    if (dto == null) return;
    final dynamic rawList = dto['pubkeys'] ?? dto['followed_pubkeys'];
    if (rawList is List<dynamic>) {
      _followedPubkeys
        ..clear()
        ..addAll(
          rawList
              .map((dynamic e) => e.toString().trim().toLowerCase())
              .where((String s) => s.isNotEmpty),
        );
    }
  }

  @override
  bool isFollowingPubkey(String pubkey) {
    if (!_followedHydratedFromRust &&
        !_disposed &&
        !_disposing &&
        _handle != nullptr) {
      try {
        _hydrateFollowedPubkeysFromRust();
      } on Object {
        // Non-fatal fallback.
      }
    }
    final String clean = pubkey.trim();
    return _followedPubkeys.contains(clean) ||
        _followedPubkeys.contains(clean.toLowerCase());
  }

  static bool _isUnsupportedRustCommandResponse(Map<String, dynamic> resp) {
    if (resp['status'] != 'err') return false;
    final dynamic err = resp['error'];
    final String msg = err is Map<dynamic, dynamic>
        ? '${err['message'] ?? ''} ${err['detail'] ?? ''}'.toLowerCase()
        : (resp['message'] ?? '').toString().toLowerCase();
    return msg.contains('unknown variant');
  }

  @override
  bool toggleFollowPubkey(String pubkey) {
    final String clean = pubkey.trim().toLowerCase();
    if (clean.isEmpty) return false;
    if (!_disposed && !_disposing && _handle != nullptr) {
      try {
        _guardNoNul(clean, 'pubkey');
        final String traceId = 'dart-ffi-follow-toggle-${_cmdCounter++}';
        final Map<String, dynamic> resp = _lib.dispatch(
          _handle,
          <String, dynamic>{
            'command': 'toggle_follow_pubkey',
            'pubkey': clean,
          },
          traceId,
        );
        if (resp['status'] == 'ok') {
          final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
          final dynamic rawList = dto?['followed_pubkeys'] ?? dto?['pubkeys'];
          if (rawList is List<dynamic>) {
            _followedPubkeys
              ..clear()
              ..addAll(
                rawList
                    .map((dynamic e) => e.toString().trim().toLowerCase())
                    .where((String s) => s.isNotEmpty),
              );
          }
          final bool following = (dto?['following'] as bool?) ??
              _followedPubkeys.contains(clean);
          if (following) {
            _followedPubkeys.add(clean);
          } else {
            _followedPubkeys.remove(clean);
          }
          _followedHydratedFromRust = true;
          return following;
        }
        // CR-SB-02: Fail closed on any valid Rust error response — NEVER mutate RAM cache!
        if (resp['status'] == 'err' &&
            !_isUnsupportedRustCommandResponse(resp)) {
          return _followedPubkeys.contains(clean);
        }
      } on ArgumentError {
        // NUL byte or invalid input guard -> fail closed without mutating cache.
        return _followedPubkeys.contains(clean);
      } on Object {
        // Fall through ONLY when FFI command is unavailable on a pre-B2 DLL.
      }
    }
    if (!_followedPubkeys.add(clean)) {
      _followedPubkeys.remove(clean);
      return false;
    }
    return true;
  }

  void _hydratePublicFollowedPubkeysFromRust() {
    if (_disposed ||
        _disposing ||
        (_handle == nullptr && syncDispatchHookForTest == null)) {
      return;
    }
    final Map<String, dynamic> resp = dispatchRuntimeCommandJson(
      const <String, dynamic>{'command': 'load_public_followed_pubkeys'},
      traceId: 'dart-ffi-pub-follows-query-${_cmdCounter++}',
    );
    if (resp['status'] != 'ok') return;
    final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
    if (dto == null) return;
    final dynamic rawList = dto['pubkeys'] ?? dto['followed_pubkeys'];
    if (rawList is List<dynamic>) {
      _publicFollowedPubkeys
        ..clear()
        ..addAll(
          rawList
              .map((dynamic e) => e.toString().trim().toLowerCase())
              .where((String s) => _canonicalHex64Pattern.hasMatch(s)),
        );
      _publicFollowedHydratedFromRust = true;
    }
  }

  @override
  List<String> loadPublicFollowedPubkeys() {
    if (!_publicFollowedHydratedFromRust &&
        !_disposed &&
        !_disposing &&
        (_handle != nullptr || syncDispatchHookForTest != null)) {
      try {
        _hydratePublicFollowedPubkeysFromRust();
      } on Object {
        // Non-fatal fallback to current cache.
      }
    }
    final List<String> out = _publicFollowedPubkeys.toList()..sort();
    return List<String>.unmodifiable(out);
  }

  @override
  bool isFollowingPublicPubkey(String pubkey) {
    final String clean = pubkey.trim().toLowerCase();
    if (clean.isEmpty) return false;
    if (!_publicFollowedHydratedFromRust &&
        !_disposed &&
        !_disposing &&
        (_handle != nullptr || syncDispatchHookForTest != null)) {
      try {
        _hydratePublicFollowedPubkeysFromRust();
      } on Object {
        // Non-fatal fallback.
      }
    }
    return _publicFollowedPubkeys.contains(clean);
  }

  @override
  bool togglePublicFollowPubkey(String pubkey) {
    final String clean = pubkey.trim().toLowerCase();
    if (!_canonicalHex64Pattern.hasMatch(clean)) return false;
    if (!_disposed &&
        !_disposing &&
        (_handle != nullptr || syncDispatchHookForTest != null)) {
      try {
        _guardNoNul(clean, 'pubkey');
        final Map<String, dynamic> resp = dispatchRuntimeCommandJson(
          <String, dynamic>{
            'command': 'toggle_public_follow_pubkey',
            'pubkey': clean,
          },
          traceId: 'dart-ffi-pub-follow-toggle-${_cmdCounter++}',
        );
        if (resp['status'] == 'ok') {
          final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
          final dynamic rawList = dto?['pubkeys'] ?? dto?['followed_pubkeys'];
          if (rawList is List<dynamic>) {
            _publicFollowedPubkeys
              ..clear()
              ..addAll(
                rawList
                    .map((dynamic e) => e.toString().trim().toLowerCase())
                    .where((String s) => _canonicalHex64Pattern.hasMatch(s)),
              );
          }
          final bool following = (dto?['following'] as bool?) ??
              _publicFollowedPubkeys.contains(clean);
          if (following) {
            _publicFollowedPubkeys.add(clean);
          } else {
            _publicFollowedPubkeys.remove(clean);
          }
          _publicFollowedHydratedFromRust = true;
          return following;
        }
        // Fail closed on valid Rust error without mutating cache.
        if (resp['status'] == 'err' &&
            !_isUnsupportedRustCommandResponse(resp)) {
          return _publicFollowedPubkeys.contains(clean);
        }
      } on ArgumentError {
        return _publicFollowedPubkeys.contains(clean);
      } on Object {
        // Fall through ONLY when FFI command is unavailable on a pre-G DLL.
      }
    }
    if (!_publicFollowedPubkeys.add(clean)) {
      _publicFollowedPubkeys.remove(clean);
      return false;
    }
    return true;
  }

  @override
  Future<InternationalTrendingResult> loadInternationalTrending48h({
    bool forceRefresh = false,
  }) async {
    _ensureOpen();
    final String traceId = 'dart-ffi-intl-trending-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        <String, dynamic>{
          'command': 'load_international_trending_48h',
          'force_refresh': forceRefresh,
        },
        traceId,
      );
      if (resp['status'] != 'ok') {
        final ({
          String code,
          String message,
          String? traceId,
          String? pendingConfirmTargetSha256,
        }) err = _extractError(resp);
        return InternationalTrendingResult(
          fetchedAtUnix: 0,
          cached: false,
          items: const <TownsquarePostItem>[],
          success: false,
          errorCode: err.code,
          message: err.message,
          traceId: err.traceId ?? traceId,
        );
      }
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      if (dto == null) {
        return InternationalTrendingResult(
          fetchedAtUnix: 0,
          cached: false,
          items: const <TownsquarePostItem>[],
          traceId: traceId,
        );
      }
      final dynamic rawItems = dto['items'] ?? dto['posts'];
      final List<TownsquarePostItem> posts = <TownsquarePostItem>[];
      if (rawItems is List<dynamic>) {
        for (final dynamic raw in rawItems) {
          final Map<String, dynamic>? item = _tryDecodeJsonMap(raw);
          if (item == null) continue;
          final Map<String, dynamic>? ev = _tryDecodeJsonMap(item['event']);
          if (ev == null) continue;
          final int likeCount = _extractTrendingItemLikeCount(item);
          final Map<String, dynamic> enriched = Map<String, dynamic>.of(ev);
          final String? authorName = _nonEmptyString(item['author_name']);
          final String? authorPic = _nonEmptyString(item['author_picture_url']);
          final String? authorBanner =
              _nonEmptyString(item['author_banner_url']);
          if (authorName != null) enriched['author_name'] = authorName;
          if (authorPic != null) enriched['author_picture_url'] = authorPic;
          if (authorBanner != null) {
            enriched['author_banner_url'] = authorBanner;
          }
          final TownsquarePostItem parsed = _envelopeToPost(
            enriched,
            isInternational: true,
          );
          final String authorPk = (parsed.authorPubkey ?? '').trim().toLowerCase();
          if (_cachedMutedPubkeys.contains(authorPk) ||
              _cachedHiddenPostIds.contains(parsed.id)) {
            continue;
          }
          final int effectiveLikes = _applyTrendingBatchLikeCount(
            postId: parsed.id,
            wireLikeCount: likeCount,
            cachedLikeCounts: _cachedLikeCounts,
            cachedTrendingLikeCounts: _cachedTrendingLikeCounts,
          );
          posts.add(parsed.copyWith(likesCount: effectiveLikes));
        }
      }
      final int fetchedAt = (dto['fetched_at_unix'] as num?)?.toInt() ??
          (dto['cached_at_unix'] as num?)?.toInt() ??
          0;
      final bool fromCache =
          (dto['cached'] as bool?) ?? (dto['from_cache'] as bool?) ?? false;
      return InternationalTrendingResult(
        fetchedAtUnix: fetchedAt,
        cached: fromCache,
        items: List<TownsquarePostItem>.unmodifiable(posts),
        traceId: traceId,
      );
    } on RuntimeCommandException catch (e) {
      return InternationalTrendingResult(
        fetchedAtUnix: 0,
        cached: false,
        items: const <TownsquarePostItem>[],
        success: false,
        errorCode: e.errorCode,
        message: e.message,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return InternationalTrendingResult(
        fetchedAtUnix: 0,
        cached: false,
        items: const <TownsquarePostItem>[],
        success: false,
        errorCode: 'RELAY_UNREACHABLE',
        message: 'Could not load 48h trending posts from public relays.',
        traceId: traceId,
      );
    }
  }

  @override
  Future<InternationalProfileSearchResult> searchInternationalProfiles(
    String query,
  ) async {
    _ensureOpen();
    final String clean = query.trim();
    if (clean.isEmpty) {
      return const InternationalProfileSearchResult(
        success: true,
        profiles: <InternationalProfileSearchItem>[],
      );
    }
    final String lower = clean.toLowerCase();
    if (lower.contains('nsec1') || lower.contains('ncryptsec1')) {
      return const InternationalProfileSearchResult(
        success: false,
        errorCode: 'RELAY_SCOPE_LEAK_BLOCKED',
        message: 'Never enter a secret key (nsec) into search.',
      );
    }
    _guardNoNul(clean, 'query');
    final String traceId = 'dart-ffi-intl-search-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        <String, dynamic>{
          'command': 'search_international_profiles',
          'query': clean,
        },
        traceId,
      );
      if (resp['status'] != 'ok') {
        final ({
          String code,
          String message,
          String? traceId,
          String? pendingConfirmTargetSha256,
        }) err = _extractError(resp);
        return InternationalProfileSearchResult(
          success: false,
          errorCode: err.code,
          message: err.code == 'RELAY_SCOPE_LEAK_BLOCKED'
              ? 'Never enter a secret key (nsec) into search.'
              : err.message,
          traceId: err.traceId ?? traceId,
        );
      }
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final dynamic rawList = dto?['profiles'];
      final List<InternationalProfileSearchItem> out =
          <InternationalProfileSearchItem>[];
      final Set<String> blockedHosts = privateCommunityHosts;
      if (rawList is List<dynamic>) {
        for (final dynamic raw in rawList) {
          final Map<String, dynamic>? m = _tryDecodeJsonMap(raw);
          if (m == null) continue;
          final String pk = (_nonEmptyString(m['pubkey']) ?? '').toLowerCase();
          if (!_canonicalHex64Pattern.hasMatch(pk)) continue;
          final String displayName =
              _nonEmptyString(m['display_name']) ??
                  '${pk.substring(0, 8)}…';
          final String about = (m['about'] as String?)?.trim() ?? '';
          final String? rawPic = _nonEmptyString(m['picture_url']);
          final String? safePic = rawPic != null
              ? ExternalMediaLinkSanitizer.sanitizeUrl(
                  rawPic,
                  forceImageKind: true,
                  blockedHosts: blockedHosts,
                )?.url
              : null;
          final String? nip05 = _nonEmptyString(m['nip05']);
          final String? lud16 = _nonEmptyString(m['lud16']);
          final bool isFollowing =
              (m['is_following'] as bool?) ?? isFollowingPublicPubkey(pk);
          final String npub = _nonEmptyString(m['npub']) ??
              'npub1${pk.substring(0, 6)}…${pk.substring(pk.length - 4)}';
          out.add(
            InternationalProfileSearchItem(
              pubkey: pk,
              npub: npub,
              displayName: displayName,
              about: about,
              pictureUrl: safePic,
              nip05: nip05,
              lud16: lud16,
              isFollowing: isFollowing,
            ),
          );
          // CR-SG-B5 / SEC-SG-02: Never insert own pubkey & enforce 256-entry bounded cache cap!
          if (!_isOwnProfilePubkey(pk)) {
            _putInternationalProfileBounded(
              UserProfileModel(
                pubkey: pk,
                isShopProfile: false,
                displayName: displayName,
                about: about,
                pictureUrl: safePic,
                nip05: nip05,
                lud16: lud16,
                isFollowing: isFollowing,
                isVerifiedMerchant: false,
                isCommunitySteward: false,
              ),
            );
          }
        }
      }
      return InternationalProfileSearchResult(
        success: true,
        profiles: List<InternationalProfileSearchItem>.unmodifiable(out),
        traceId: traceId,
      );
    } on RuntimeCommandException catch (e) {
      return InternationalProfileSearchResult(
        success: false,
        errorCode: e.errorCode,
        message: e.errorCode == 'RELAY_SCOPE_LEAK_BLOCKED'
            ? 'Never enter a secret key (nsec) into search.'
            : e.message,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return InternationalProfileSearchResult(
        success: false,
        errorCode: 'RELAY_UNREACHABLE',
        message: 'Could not reach public Nostr search relays.',
        traceId: traceId,
      );
    }
  }

  @override
  ProfileOperationResult reserveLightningHandle({
    required bool isShop,
    required String handle,
  }) {
    _ensureOpen();
    _guardNoNul(handle, 'handle');
    final String traceId = 'dart-ffi-res-handle-${_cmdCounter++}';
    final String slot = isShop ? 'shop' : 'personal';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'reserve_lightning_handle',
        'slot': slot,
        'handle': handle,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      _refreshProfileStateFromRust();
      final UserProfileModel? updated =
          isShop ? _cachedShopProfile : _cachedPersonalProfile;
      final String? lud16 =
          _nonEmptyString(dto?['lud16']) ?? updated?.lud16;
      final String state = _normalizeLud16State(
        dto?['state'] ?? updated?.lud16State,
      );
      return ProfileOperationResult(
        success: true,
        profile: updated,
        lud16: lud16,
        lud16State: state,
        message: state == Lud16States.activeSparkBound
            ? 'Lightning Address ${lud16 ?? handle} is ready to receive.'
            : 'Name ${lud16 ?? handle} saved — complete your 3-word backup check to activate.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return ProfileOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  ProfileOperationResult setCustomByoLightningAddress({
    required bool isShop,
    required String lud16,
  }) {
    _ensureOpen();
    _guardNoNul(lud16, 'lud16');
    final String traceId = 'dart-ffi-byo-lud16-${_cmdCounter++}';
    final String slot = isShop ? 'shop' : 'personal';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'set_custom_byo_lightning_address',
        'slot': slot,
        'lud16': lud16,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      _refreshProfileStateFromRust();
      final UserProfileModel? updated =
          isShop ? _cachedShopProfile : _cachedPersonalProfile;
      final String? effectiveLud16 =
          _nonEmptyString(dto?['lud16']) ?? updated?.lud16 ?? lud16.trim();
      final String state = _normalizeLud16State(
        dto?['state'] ?? updated?.lud16State ?? Lud16States.activeByoOverride,
      );
      return ProfileOperationResult(
        success: true,
        profile: updated,
        lud16: effectiveLud16,
        lud16State: state,
        message: isShop
            ? 'Your shop\'s Lightning Address updated.'
            : 'Your Lightning Address is ready to receive.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return ProfileOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  ProfileOperationResult resetToCommunityLightningAddress({
    required bool isShop,
  }) {
    _ensureOpen();
    final String traceId = 'dart-ffi-reset-lud16-${_cmdCounter++}';
    final String slot = isShop ? 'shop' : 'personal';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'reset_to_community_lightning_address',
        'slot': slot,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      _refreshProfileStateFromRust();
      final UserProfileModel? updated =
          isShop ? _cachedShopProfile : _cachedPersonalProfile;
      final String? effectiveLud16 =
          _nonEmptyString(dto?['lud16']) ?? updated?.lud16;
      final String state = _normalizeLud16State(
        dto?['state'] ?? updated?.lud16State ?? Lud16States.unclaimed,
      );
      return ProfileOperationResult(
        success: true,
        profile: updated,
        lud16: effectiveLud16,
        lud16State: state,
        message: effectiveLud16 != null
            ? (isShop
                ? 'Switched shop back to $effectiveLud16 (72-hour safety notice active).'
                : 'Switched back to your app wallet ($effectiveLud16).')
            : (isShop
                ? 'External address removed (72-hour safety notice active).'
                : 'External address removed.'),
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return ProfileOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  static String? _wireMediaUrlOrNull(String? pathOrUrl) {
    if (pathOrUrl == null || pathOrUrl.trim().isEmpty) return null;
    final String clean = pathOrUrl.trim();
    if (clean.startsWith('assets/')) return null;
    return clean;
  }

  @override
  ProfileOperationResult updateOwnProfile({
    required bool isShop,
    required String displayName,
    required String about,
    String? pictureAssetPath,
    String? bannerAssetPath,
    String? publicPictureUrl,
    String? publicBannerUrl,
    bool clearPicture = false,
    bool clearBanner = false,
    String? website,
    String? neighborhoodLabel,
    String? linkedShopPubkey,
    String? linkedOwnerPubkey,
  }) {
    _ensureOpen();
    _guardNoNul(displayName, 'displayName');
    _guardNoNul(about, 'about');
    if (pictureAssetPath != null) {
      _guardNoNul(pictureAssetPath, 'pictureAssetPath');
    }
    if (bannerAssetPath != null) {
      _guardNoNul(bannerAssetPath, 'bannerAssetPath');
    }
    if (publicPictureUrl != null) {
      _guardNoNul(publicPictureUrl, 'publicPictureUrl');
    }
    if (publicBannerUrl != null) {
      _guardNoNul(publicBannerUrl, 'publicBannerUrl');
    }
    if (website != null) {
      _guardNoNul(website, 'website');
    }
    if (neighborhoodLabel != null) {
      _guardNoNul(neighborhoodLabel, 'neighborhoodLabel');
    }
    if (linkedShopPubkey != null) {
      _guardNoNul(linkedShopPubkey, 'linkedShopPubkey');
    }
    if (linkedOwnerPubkey != null) {
      _guardNoNul(linkedOwnerPubkey, 'linkedOwnerPubkey');
    }
    final String traceId = 'dart-ffi-pub-profile-${_cmdCounter++}';
    final String slot = isShop ? 'shop' : 'personal';
    final UserProfileModel? cachedOwn =
        isShop ? _cachedShopProfile : _cachedPersonalProfile;
    final String? activeOrigin = _activeBlossomOriginUrl();
    // C3 #1/#5 + Sprint D A2: Preserve existing pinned (or Personal public HTTPS)
    // picture/banner URL when caller leaves pictureAssetPath/bannerAssetPath null
    // and clearPicture/clearBanner is false.
    final String? preservedExistingPic = (!clearPicture && pictureAssetPath == null)
        ? AppRuntimeFacade.resolveDisplayImageUrl(
            cachedOwn?.pictureUrl,
            isInternational: false,
            showInternationalImages: false,
            allowedBlossomOriginUrl: activeOrigin,
            privateCommunityHosts: privateCommunityHosts,
            allowPublicHttps: !isShop,
          )
        : null;
    final String? preservedExistingBanner =
        (!clearBanner && bannerAssetPath == null)
            ? AppRuntimeFacade.resolveDisplayImageUrl(
                cachedOwn?.bannerUrl,
                isInternational: false,
                showInternationalImages: false,
                allowedBlossomOriginUrl: activeOrigin,
                privateCommunityHosts: privateCommunityHosts,
                allowPublicHttps: !isShop,
              )
            : null;
    final String? wirePicture = clearPicture
        ? null
        : (_wireMediaUrlOrNull(pictureAssetPath) ?? preservedExistingPic);
    final String? wireBanner = clearBanner
        ? null
        : (_wireMediaUrlOrNull(bannerAssetPath) ?? preservedExistingBanner);
    final String? wirePublicPicture;
    final String? wirePublicBanner;
    if (isShop) {
      // Shop profiles NEVER publish to PublicInternational (`SEC-B1-02`, Decision A1/A2).
      wirePublicPicture = null;
      wirePublicBanner = null;
    } else {
      final Set<String> blockedPublicHosts = <String>{...privateCommunityHosts};
      final String? activeOriginHost =
          Uri.tryParse(activeOrigin ?? '')?.host.toLowerCase();
      if (activeOriginHost != null && activeOriginHost.isNotEmpty) {
        blockedPublicHosts.add(activeOriginHost);
      }
      wirePublicPicture = (!clearPicture && publicPictureUrl != null)
          ? ExternalMediaLinkSanitizer.sanitizeUrl(
              publicPictureUrl,
              forceImageKind: true,
              blockedHosts: blockedPublicHosts,
            )?.url
          : null;
      wirePublicBanner = (!clearBanner && publicBannerUrl != null)
          ? ExternalMediaLinkSanitizer.sanitizeUrl(
              publicBannerUrl,
              forceImageKind: true,
              blockedHosts: blockedPublicHosts,
            )?.url
          : null;
    }
    final String? wireWebsite =
        (website == null || website.trim().isEmpty) ? null : website.trim();
    final String? wireNeighborhood =
        (neighborhoodLabel == null || neighborhoodLabel.trim().isEmpty)
            ? null
            : neighborhoodLabel.trim();

    final Map<String, dynamic> cmdPayload = <String, dynamic>{
      'command': 'publish_profile_metadata',
      'slot': slot,
      'display_name': displayName,
      'about': about,
      'picture_url': wirePicture,
      'banner_url': wireBanner,
      if (wirePublicPicture != null) 'public_picture_url': wirePublicPicture,
      if (wirePublicBanner != null) 'public_banner_url': wirePublicBanner,
      'clear_picture': clearPicture,
      'clear_banner': clearBanner,
      'website': wireWebsite,
      'neighborhood_label': wireNeighborhood,
      'linked_shop_pubkey': linkedShopPubkey ??
          (isShop ? null : _cachedPersonalProfile?.linkedShopPubkey),
      'linked_owner_pubkey': linkedOwnerPubkey ??
          (isShop ? _cachedShopProfile?.linkedOwnerPubkey : null),
    };
    final Map<String, dynamic> resp =
        syncDispatchHookForTest?.call(cmdPayload, traceId) ??
            _lib.dispatch(_handle, cmdPayload, traceId);
    if (resp['status'] == 'ok') {
      if (clearPicture) {
        _localProfilePictureAssets.remove(slot);
        AppRuntimeFacade.zeroizeByteBuffer(
          _localProfilePictureBytes.remove(slot),
        );
      } else if (pictureAssetPath != null &&
          pictureAssetPath.startsWith('assets/')) {
        _localProfilePictureAssets[slot] = pictureAssetPath;
      } else if (wirePicture != null && wirePicture.startsWith('https://')) {
        _localProfilePictureAssets.remove(slot);
      }
      if (clearBanner) {
        _localProfileBannerAssets.remove(slot);
        AppRuntimeFacade.zeroizeByteBuffer(
          _localProfileBannerBytes.remove(slot),
        );
      } else if (bannerAssetPath != null &&
          bannerAssetPath.startsWith('assets/')) {
        _localProfileBannerAssets[slot] = bannerAssetPath;
      } else if (wireBanner != null && wireBanner.startsWith('https://')) {
        _localProfileBannerAssets.remove(slot);
      }
      final String? rawJson = resp['message'] as String?;
      _refreshProfileStateFromRust();
      final UserProfileModel? updated =
          isShop ? _cachedShopProfile : _cachedPersonalProfile;
      return ProfileOperationResult(
        success: true,
        profile: updated,
        rawEventJson: rawJson,
        lud16: updated?.lud16,
        lud16State: updated?.lud16State,
        message: isShop ? 'Shop profile saved.' : 'Personal profile saved.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return ProfileOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  ProfileOperationResult updateOwnProfileImageBytes({
    required bool isShop,
    Uint8List? pictureBytes,
    Uint8List? bannerBytes,
    bool clearPicture = false,
    bool clearBanner = false,
  }) {
    _ensureOpen();
    final String traceId = 'dart-ffi-profile-img-${_cmdCounter++}';
    final String slot = isShop ? 'shop' : 'personal';
    Uint8List? cleanPic;
    Uint8List? cleanBanner;
    try {
      if (pictureBytes != null) {
        cleanPic = sanitizePickedImageBytes(pictureBytes).bytes;
      }
      if (bannerBytes != null) {
        cleanBanner = sanitizePickedImageBytes(bannerBytes).bytes;
      }
    } on ImageValidationException catch (e) {
      return ProfileOperationResult(
        success: false,
        errorCode: e.errorCode,
        message: e.message,
        traceId: traceId,
      );
    } on FormatException catch (e) {
      return ProfileOperationResult(
        success: false,
        errorCode: 'IMAGE_FORMAT_UNSUPPORTED',
        message: e.message,
        traceId: traceId,
      );
    }

    if (clearPicture || cleanPic != null) {
      AppRuntimeFacade.zeroizeByteBuffer(_localProfilePictureBytes.remove(slot));
      if (cleanPic != null) {
        _localProfilePictureBytes[slot] = cleanPic;
      }
    }
    if (clearBanner || cleanBanner != null) {
      AppRuntimeFacade.zeroizeByteBuffer(_localProfileBannerBytes.remove(slot));
      if (cleanBanner != null) {
        _localProfileBannerBytes[slot] = cleanBanner;
      }
    }

    try {
      _refreshProfileStateFromRust();
    } on StateError {
      // Allow volatile local preview even before profile state query succeeds.
    }
    final UserProfileModel? updated =
        isShop ? _cachedShopProfile : _cachedPersonalProfile;
    return ProfileOperationResult(
      success: true,
      profile: updated,
      lud16: updated?.lud16,
      lud16State: updated?.lud16State,
      message: 'Photo updated with location metadata removed.',
      traceId: traceId,
    );
  }

  static String? _safeImageExtensionForMime(String mimeType) {
    switch (mimeType.trim().toLowerCase()) {
      case 'image/jpeg':
        return 'jpg';
      case 'image/png':
        return 'png';
      case 'image/webp':
        return 'webp';
      default:
        return null;
    }
  }

  @override
  Future<ProfileOperationResult> uploadAndSaveOwnProfilePhoto({
    required bool isShop,
    required PickedProfileImage image,
    required bool isBanner,
    String? displayName,
    String? about,
    String? website,
    String? neighborhoodLabel,
  }) async {
    _ensureOpen();
    final String traceId = 'dart-ffi-profile-upload-${_cmdCounter++}';
    final String slot = isShop ? 'shop' : 'personal';

    // 1. Always apply EXIF-stripped local volatile RAM preview immediately.
    final ProfileOperationResult localRes = updateOwnProfileImageBytes(
      isShop: isShop,
      pictureBytes: isBanner ? null : image.bytes,
      bannerBytes: isBanner ? image.bytes : null,
    );
    if (!localRes.success) {
      return localRes;
    }

    final String? rootDir = _storageRootDir;
    if (!isLiveCommunityMode || rootDir == null || rootDir.trim().isEmpty) {
      return localRes;
    }

    final String? ext = _safeImageExtensionForMime(image.mimeType);
    if (ext == null) {
      return ProfileOperationResult(
        success: false,
        profile: localRes.profile,
        errorCode: 'IMAGE_FORMAT_UNSUPPORTED',
        message: 'Only JPEG, PNG, and WebP photos are supported.',
        traceId: traceId,
      );
    }

    final Uint8List cleanBytes =
        (isBanner ? _localProfileBannerBytes[slot] : _localProfilePictureBytes[slot]) ??
            image.bytes;
    final Directory stagingDir =
        Directory('$rootDir${Platform.pathSeparator}media_staging');
    final List<File> stagedFiles = <File>[];

    final UserProfileModel currentBeforeUpload = loadOwnProfile(isShop: isShop);
    final bool usePublicBlossom =
        !isShop && currentBeforeUpload.syncProfileToPublicNostr && isLiveNetworkEnabled;
    final String? activeOrigin = _activeBlossomOriginUrl();
    final bool hasCommunityBlossom =
        activeOrigin != null && activeOrigin.trim().isNotEmpty;

    Future<File> writeStagedCopy(String suffix) async {
      final String fileName =
          'profile_${slot}_${isBanner ? 'banner' : 'avatar'}_${suffix}_${++_stagingFileCounter}.$ext';
      final File file =
          File('${stagingDir.path}${Platform.pathSeparator}$fileName');
      stagedFiles.add(file);
      await file.writeAsBytes(cleanBytes, flush: true);
      return file;
    }

    try {
      await stagingDir.create(recursive: true);

      final String uploadedUrl;
      String? publicUrlForMetadata;
      if (usePublicBlossom) {
        // Human-approved Option 1 Dual-Upload (`CR-SD-B01`, `SEC-B1-02`):
        // 1. Upload EXIF-stripped image to Public Blossom for global Nostr `kind:0`.
        final File publicStagedFile = await writeStagedCopy('pub');
        final BlossomUploadResultDto publicUploaded =
            await uploadPublicBlossomImageFile(
          stagedFilePath: publicStagedFile.path,
          mime: image.mimeType,
        );
        final Set<String> blockedHosts = <String>{...privateCommunityHosts};
        final String? activeOriginHost =
            Uri.tryParse(activeOrigin ?? '')?.host.toLowerCase();
        if (activeOriginHost != null && activeOriginHost.isNotEmpty) {
          blockedHosts.add(activeOriginHost);
        }
        final SanitizedExternalUrl? verifiedPublic =
            ExternalMediaLinkSanitizer.sanitizeUrl(
          publicUploaded.fullUrl,
          blockedHosts: blockedHosts,
          forceImageKind: true,
        );
        if (verifiedPublic == null) {
          return ProfileOperationResult(
            success: false,
            profile: localRes.profile,
            errorCode: 'MEDIA_UPLOAD_FAILED',
            message:
                'Photo saved locally, but the public media server returned an unverified URL.',
            traceId: traceId,
          );
        }
        publicUrlForMetadata = verifiedPublic.url;

        // 2. If joined to a community with private `B-1` Blossom, ALSO upload the exact
        //    same EXIF-stripped image to Community `B-1` Blossom so community neighbors
        //    fetch it strictly via authenticated `media.<host>` with zero IP leakage!
        if (hasCommunityBlossom) {
          final File communityStagedFile = await writeStagedCopy('comm');
          final BlossomUploadResultDto communityUploaded =
              await uploadBlossomImageFile(
            stagedFilePath: communityStagedFile.path,
            mime: image.mimeType,
            storageClass: 'B-1',
          );
          final String? pinnedCommunityUrl =
              AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
            communityUploaded.fullUrl,
            allowedBlossomOriginUrl: activeOrigin,
          );
          if (pinnedCommunityUrl == null) {
            return ProfileOperationResult(
              success: false,
              profile: localRes.profile,
              errorCode: 'MEDIA_UPLOAD_FAILED',
              message:
                  'Photo saved locally, but the community media server returned an unverified URL.',
              traceId: traceId,
            );
          }
          final String commDigest =
              communityUploaded.sha256.trim().toLowerCase();
          if (RegExp(r'^[0-9a-f]{64}$').hasMatch(commDigest)) {
            _blossomImageCache.putOwnedCopy(commDigest, cleanBytes);
          }
          uploadedUrl = pinnedCommunityUrl;
        } else {
          // Not yet joined to a community with Blossom -> use public URL for both.
          uploadedUrl = verifiedPublic.url;
        }
      } else {
        // Shop OR Personal opted out of Public Nostr sync: strictly Community `B-1` Blossom only!
        final File communityStagedFile = await writeStagedCopy('comm');
        final BlossomUploadResultDto uploaded = await uploadBlossomImageFile(
          stagedFilePath: communityStagedFile.path,
          mime: image.mimeType,
          storageClass: 'B-1',
        );
        final String? pinnedUploadedUrl =
            AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
          uploaded.fullUrl,
          allowedBlossomOriginUrl: activeOrigin,
        );
        if (pinnedUploadedUrl == null) {
          return ProfileOperationResult(
            success: false,
            profile: localRes.profile,
            errorCode: 'MEDIA_UPLOAD_FAILED',
            message:
                'Photo saved locally, but the community media server returned an unverified URL.',
            traceId: traceId,
          );
        }
        // Seed authenticated Class B-1 RAM cache immediately under Rust's authoritative hash (`C2`).
        final String uploadedDigest = uploaded.sha256.trim().toLowerCase();
        if (RegExp(r'^[0-9a-f]{64}$').hasMatch(uploadedDigest)) {
          _blossomImageCache.putOwnedCopy(uploadedDigest, cleanBytes);
        }
        uploadedUrl = pinnedUploadedUrl;
      }

      final UserProfileModel current = loadOwnProfile(isShop: isShop);
      final String effectiveDisplayName =
          (displayName != null && displayName.trim().isNotEmpty)
              ? displayName.trim()
              : current.displayName;
      final String effectiveAbout = about ?? current.about;
      final String? effectiveWebsite = website ?? current.website;
      final String? effectiveNeighborhood =
          neighborhoodLabel ?? current.neighborhoodLabel;
      final String? nextPicture = isBanner
          ? (current.pictureUrl ?? current.pictureAssetPath)
          : uploadedUrl;
      final String? nextBanner = isBanner
          ? uploadedUrl
          : (current.bannerUrl ?? current.bannerAssetPath);
      final ProfileOperationResult saveRes = updateOwnProfile(
        isShop: isShop,
        displayName: effectiveDisplayName,
        about: effectiveAbout,
        pictureAssetPath: nextPicture,
        bannerAssetPath: nextBanner,
        publicPictureUrl: isBanner ? null : publicUrlForMetadata,
        publicBannerUrl: isBanner ? publicUrlForMetadata : null,
        website: effectiveWebsite,
        neighborhoodLabel: effectiveNeighborhood,
        linkedShopPubkey: current.linkedShopPubkey,
        linkedOwnerPubkey: current.linkedOwnerPubkey,
      );
      if (!saveRes.success) {
        return ProfileOperationResult(
          success: false,
          profile: localRes.profile,
          errorCode: saveRes.errorCode,
          message: saveRes.message,
          traceId: saveRes.traceId ?? traceId,
        );
      }
      return ProfileOperationResult(
        success: true,
        profile: saveRes.profile,
        rawEventJson: saveRes.rawEventJson,
        lud16: saveRes.lud16,
        lud16State: saveRes.lud16State,
        message: isBanner
            ? 'Cover photo uploaded and published to your profile.'
            : 'Profile photo uploaded and published to your profile.',
        traceId: saveRes.traceId ?? traceId,
      );
    } on RuntimeCommandException catch (e) {
      return ProfileOperationResult(
        success: false,
        profile: localRes.profile,
        errorCode: e.errorCode,
        message: e.message,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return ProfileOperationResult(
        success: false,
        profile: localRes.profile,
        errorCode: 'MEDIA_UPLOAD_FAILED',
        message:
            'Photo saved locally, but uploading to the community server failed. Please try again when online.',
        traceId: traceId,
      );
    } finally {
      for (final File stagedFile in stagedFiles) {
        try {
          if (await stagedFile.exists()) {
            await stagedFile.delete();
          }
        } on FileSystemException {
          // Best-effort cleanup if Rust RAII guard already unlinked the file.
        }
      }
    }
  }

  @override
  Future<ProfileHydrationResult> hydrateOwnProfileFromPublicRelays() async {
    _ensureOpen();
    if (!_publicRelaysSyncedToRust) {
      try {
        _hydrateOrSeedPublicRelaysFromRust();
      } on Object {
        // Proceed with hydration even if pre-sync public relay hydration fails.
      }
    }
    final String traceId = 'dart-ffi-hydrate-profile-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        <String, dynamic>{
          'command': 'hydrate_own_profile_from_public_relays',
        },
        traceId,
      );
      final Map<String, dynamic> dto = _parseOkJsonPayload(resp, traceId);
      final bool hydrated = (dto['hydrated'] as bool?) == true;
      final String? displayName = _nonEmptyString(dto['display_name']);
      final String? about = dto['about'] is String ? dto['about'] as String : null;
      final String? rawPic = _nonEmptyString(dto['picture']);
      final String? rawBanner = _nonEmptyString(dto['banner']);
      final String? website = _nonEmptyString(dto['website']);
      final String? lud16 = _nonEmptyString(dto['lud16']);
      final String? nip05 = _nonEmptyString(dto['nip05']);
      final bool appliedExternalLud16 =
          (dto['applied_external_lud16'] as bool?) == true;
      final String? safePic = AppRuntimeFacade.resolveDisplayImageUrl(
        rawPic,
        isInternational: false,
        showInternationalImages: false,
        allowedBlossomOriginUrl: _activeBlossomOriginUrl(),
        privateCommunityHosts: privateCommunityHosts,
        allowPublicHttps: true,
      );
      final String? safeBanner = AppRuntimeFacade.resolveDisplayImageUrl(
        rawBanner,
        isInternational: false,
        showInternationalImages: false,
        allowedBlossomOriginUrl: _activeBlossomOriginUrl(),
        privateCommunityHosts: privateCommunityHosts,
        allowPublicHttps: true,
      );
      if (!_disposing && !_disposed) {
        try {
          _refreshProfileStateFromRust();
        } on StateError {
          // Ignore if disposed concurrently.
        }
      }
      final String message = hydrated
          ? (displayName != null
              ? 'Profile refreshed from Nostr for $displayName.'
              : 'Profile refreshed from Nostr.')
          : 'No public Nostr profile found on connected relays.';
      return ProfileHydrationResult(
        success: true,
        hydrated: hydrated,
        displayName: displayName,
        about: about,
        pictureUrl: safePic,
        bannerUrl: safeBanner,
        website: website,
        lud16: lud16,
        nip05: nip05,
        appliedExternalLud16: appliedExternalLud16,
        profile: _cachedPersonalProfile,
        message: message,
        traceId: traceId,
      );
    } on RuntimeCommandException catch (e) {
      return ProfileHydrationResult(
        success: false,
        hydrated: false,
        profile: _cachedPersonalProfile,
        errorCode: e.errorCode,
        message: e.message,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return ProfileHydrationResult(
        success: false,
        hydrated: false,
        profile: _cachedPersonalProfile,
        errorCode: 'RELAY_UNREACHABLE',
        message: 'Could not reach public Nostr relays right now.',
        traceId: traceId,
      );
    }
  }

  @override
  ProfileOperationResult setSyncProfileToPublicNostr(bool enabled) {
    _ensureOpen();
    final String traceId = 'dart-ffi-pub-profile-sync-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'set_sync_profile_to_public_nostr',
        'enabled': enabled,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final bool persisted =
          (dto?['sync_profile_to_public_nostr'] as bool?) ?? enabled;
      _localSyncProfileToPublicNostrOverride = null;
      _cachedPersonalSyncProfileToPublicNostr = persisted;
      _refreshProfileStateFromRust();
      final UserProfileModel? updated = _cachedPersonalProfile?.copyWith(
        syncProfileToPublicNostr: persisted,
      );
      if (updated != null) {
        _cachedPersonalProfile = updated;
      }
      return ProfileOperationResult(
        success: true,
        profile: updated,
        lud16: updated?.lud16,
        lud16State: updated?.lud16State,
        message: persisted
            ? 'Public Nostr profile sync turned on.'
            : 'Public Nostr profile sync turned off. Your profile stays community-only.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return ProfileOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  List<CommunitySummaryModel> loadJoinedCommunities() {
    _refreshProfileStateFromRust();
    if (isLiveCommunityMode) {
      return List<CommunitySummaryModel>.unmodifiable(
        _cachedCommunities.where(
          (CommunitySummaryModel c) =>
              c.isJoined && !AppRuntimeFacade.isPlaceholderRelayUrl(c.relayUrl),
        ),
      );
    }
    return List<CommunitySummaryModel>.unmodifiable(_cachedCommunities);
  }

  @override
  CommunitySummaryModel loadActiveCommunity() {
    _refreshProfileStateFromRust();
    if (isLiveCommunityMode) {
      final CommunitySummaryModel? active = _cachedActiveCommunity;
      if (active == null ||
          !active.isJoined ||
          AppRuntimeFacade.isPlaceholderRelayUrl(active.relayUrl)) {
        return _unjoinedLiveCommunity;
      }
      return active;
    }
    if (_cachedActiveCommunity == null && _cachedCommunities.isEmpty) {
      return _unjoinedLiveCommunity;
    }
    return _cachedActiveCommunity ?? _contentDelegate.loadActiveCommunity();
  }

  @override
  CommunitySummaryModel previewClosedCommunityByInvite(String inviteCode) =>
      _contentDelegate.previewClosedCommunityByInvite(inviteCode);

  @override
  CommunityOperationResult joinCommunityWithInvite({
    required String relayUrl,
    required String inviteCode,
  }) {
    _ensureOpen();
    _guardNoNul(relayUrl, 'relayUrl');
    _guardNoNul(inviteCode, 'inviteCode');
    final String traceId = 'dart-ffi-join-comm-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'join_community_with_invite',
        'relay_url': relayUrl,
        'invite_code': inviteCode,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      _cachedSyncedProfiles.clear();
      _clearCommunityScopedTownsquareAndChatCaches();
      final String? joinedBlossom = _nonEmptyString(dto?['blossom_url']);
      if (joinedBlossom != null) {
        _cachedActiveBlossomUrl = joinedBlossom;
      }
      _refreshProfileStateFromRust();
      final CommunitySummaryModel? joined =
          dto != null ? _parseCommunityMap(dto) : _cachedCommunities.lastOrNull;
      return CommunityOperationResult(
        success: true,
        community: joined,
        relayUrl: joined?.relayUrl ?? relayUrl,
        message: 'Joined ${joined?.name ?? 'community'}.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return CommunityOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  CommunityOperationResult switchActiveCommunity(String communityId) {
    _ensureOpen();
    _guardNoNul(communityId, 'communityId');
    final String traceId = 'dart-ffi-switch-comm-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'switch_active_community',
        'community_id': communityId,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      _cachedSyncedProfiles.clear();
      _clearCommunityScopedTownsquareAndChatCaches();
      final String? switchedBlossom = _nonEmptyString(dto?['blossom_url']);
      if (switchedBlossom != null) {
        _cachedActiveBlossomUrl = switchedBlossom;
      }
      _refreshProfileStateFromRust();
      final CommunitySummaryModel? switched =
          dto != null ? _parseCommunityMap(dto) : _cachedActiveCommunity;
      return CommunityOperationResult(
        success: true,
        community: switched,
        relayUrl: switched?.relayUrl,
        message: 'Switched active community to ${switched?.name ?? communityId}.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return CommunityOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  static List<String> _parsePublicRelayList(Object? raw) {
    if (raw is! List) return const <String>[];
    return raw
        .map((Object? e) => (e ?? '').toString().trim())
        .where((String s) => s.isNotEmpty)
        .toList(growable: false);
  }

  /// Hydrates persisted public International relays from Rust SQLite (`query_public_relays`),
  /// or seeds the canonical default relay list into Rust (`configure_public_relays`) on first run.
  void _hydrateOrSeedPublicRelaysFromRust() {
    if (_disposing || _disposed || _handle == nullptr) {
      return;
    }
    final String queryTraceId = 'dart-ffi-pub-relays-q-${_cmdCounter++}';
    final Map<String, dynamic> queryResp = _lib.dispatch(
      _handle,
      const <String, dynamic>{'command': 'query_public_relays'},
      queryTraceId,
    );
    if (queryResp['status'] != 'ok') {
      return;
    }
    final Map<String, dynamic>? queryDto =
        _tryDecodeJsonMap(queryResp['message']);
    if (queryDto == null) {
      return;
    }
    final bool configured = queryDto['configured'] == true;
    final List<String> rustRelays =
        _parsePublicRelayList(queryDto['public_relays']);
    if (configured) {
      _publicRelays
        ..clear()
        ..addAll(rustRelays);
      _publicRelaysSyncedToRust = true;
      return;
    }
    final String seedTraceId = 'dart-ffi-pub-relays-seed-${_cmdCounter++}';
    final Map<String, dynamic> seedResp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'configure_public_relays',
        'public_relays': List<String>.from(_defaultPublicRelays),
      },
      seedTraceId,
    );
    if (seedResp['status'] == 'ok') {
      final Map<String, dynamic>? seedDto =
          _tryDecodeJsonMap(seedResp['message']);
      if (seedDto != null) {
        final List<String> seeded =
            _parsePublicRelayList(seedDto['public_relays']);
        _publicRelays
          ..clear()
          ..addAll(seeded);
      }
      _publicRelaysSyncedToRust = true;
    }
  }

  /// Test-only direct bridge to `query_public_relays` for FFI parity assertions.
  Map<String, dynamic> queryPublicRelaysRawForTest() {
    _ensureOpen();
    final String traceId = 'dart-ffi-pub-relays-raw-q-${_cmdCounter++}';
    return _lib.dispatch(
      _handle,
      const <String, dynamic>{'command': 'query_public_relays'},
      traceId,
    );
  }

  /// Test-only direct bridge to `configure_public_relays` for FFI parity assertions.
  Map<String, dynamic> configurePublicRelaysRawForTest(
    List<String> publicRelays,
  ) {
    _ensureOpen();
    final String traceId = 'dart-ffi-pub-relays-raw-cfg-${_cmdCounter++}';
    return _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'configure_public_relays',
        'public_relays': publicRelays,
      },
      traceId,
    );
  }

  @override
  List<String> loadPublicRelays() {
    if (!_publicRelaysSyncedToRust &&
        !_disposing &&
        !_disposed &&
        _handle != nullptr) {
      try {
        _hydrateOrSeedPublicRelaysFromRust();
      } on Object {
        // Retain current in-memory fallback list if runtime handle is locked.
      }
    }
    return List<String>.unmodifiable(_publicRelays);
  }

  static String? _canonicalWssHost(String raw) {
    final String clean = raw.trim();
    if (clean.isEmpty ||
        clean.contains(r'\') ||
        RegExp(r'[\s\u0000-\u001F\u007F]').hasMatch(clean)) {
      return null;
    }
    final Uri? uri = Uri.tryParse(clean);
    if (uri == null ||
        uri.scheme.toLowerCase() != 'wss' ||
        !uri.hasAuthority ||
        uri.userInfo.isNotEmpty ||
        uri.authority.contains('@')) {
      return null;
    }
    final String host = uri.host.toLowerCase().replaceAll(RegExp(r'\.+$'), '');
    if (host.isEmpty ||
        !host.contains('.') ||
        host.startsWith('.') ||
        host.contains('..')) {
      return null;
    }
    return host;
  }

  @override
  CommunityOperationResult addPublicRelay(String wssUrl) {
    _ensureOpen();
    _guardNoNul(wssUrl, 'wssUrl');
    final String traceId = 'dart-ffi-relay-add-${_cmdCounter++}';
    if (!_publicRelaysSyncedToRust) {
      _hydrateOrSeedPublicRelaysFromRust();
    }
    if (_cachedCommunities.isEmpty) {
      _refreshProfileStateFromRust();
    }
    final String clean = wssUrl.trim();
    final String? host = _canonicalWssHost(clean);
    if (host == null) {
      return CommunityOperationResult(
        success: false,
        errorCode: 'RELAY_TLS_REQUIRED',
        message: 'Only encrypted wss:// public relay URLs are permitted.',
        traceId: traceId,
      );
    }
    final Set<String> blockedCommunityHosts = <String>{
      'relay.kijiji.example',
      'kilifi.circular.example',
    };
    for (final CommunitySummaryModel c in _cachedCommunities) {
      final String? commHost = _canonicalWssHost(c.relayUrl);
      if (commHost != null) {
        blockedCommunityHosts.add(commHost);
      }
    }
    if (_cachedActiveCommunity != null) {
      final String? activeHost =
          _canonicalWssHost(_cachedActiveCommunity!.relayUrl);
      if (activeHost != null) {
        blockedCommunityHosts.add(activeHost);
      }
    }
    if (blockedCommunityHosts.contains(host)) {
      return CommunityOperationResult(
        success: false,
        errorCode: 'RELAY_SCOPE_LEAK_BLOCKED',
        message:
            'Private Community Relay cannot be added to International Public Relays.',
        traceId: traceId,
      );
    }
    final List<String> nextRelays = List<String>.of(_publicRelays);
    final String lower = clean.toLowerCase();
    if (!nextRelays.any((String r) => r.toLowerCase() == lower)) {
      nextRelays.add(clean);
    }
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'configure_public_relays',
        'public_relays': nextRelays,
      },
      traceId,
    );
    if (resp['status'] != 'ok') {
      final ({
        String code,
        String message,
        String? traceId,
        String? pendingConfirmTargetSha256,
      }) err = _extractError(resp);
      return CommunityOperationResult(
        success: false,
        errorCode: err.code,
        message: err.message,
        traceId: err.traceId ?? traceId,
      );
    }
    final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
    if (dto != null) {
      final List<String> persisted =
          _parsePublicRelayList(dto['public_relays']);
      _publicRelays
        ..clear()
        ..addAll(persisted);
    } else {
      _publicRelays
        ..clear()
        ..addAll(nextRelays);
    }
    _publicRelaysSyncedToRust = true;
    return CommunityOperationResult(
      success: true,
      relayUrl: clean,
      message: 'Added public relay $clean.',
      traceId: traceId,
    );
  }

  @override
  void removePublicRelay(String wssUrl) {
    _ensureOpen();
    _guardNoNul(wssUrl, 'wssUrl');
    if (!_publicRelaysSyncedToRust) {
      _hydrateOrSeedPublicRelaysFromRust();
    }
    final String targetLower = wssUrl.trim().toLowerCase();
    final List<String> nextRelays = _publicRelays
        .where((String r) => r.trim().toLowerCase() != targetLower)
        .toList(growable: false);
    final String traceId = 'dart-ffi-relay-rm-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'configure_public_relays',
        'public_relays': nextRelays,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      if (dto != null) {
        final List<String> persisted =
            _parsePublicRelayList(dto['public_relays']);
        _publicRelays
          ..clear()
          ..addAll(persisted);
      } else {
        _publicRelays
          ..clear()
          ..addAll(nextRelays);
      }
      _publicRelaysSyncedToRust = true;
    }
  }

  @override
  List<PrivateDmMessage> loadPrivateDms({String? peerPubkey}) {
    _ensureOpen();
    final String traceId = 'dart-ffi-dms-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.queryPrivateDms(_handle, traceId);
    if (resp['status'] != 'ok') {
      final ({
        String code,
        String message,
        String? traceId,
        String? pendingConfirmTargetSha256,
      }) err = _extractError(resp);
      throw StateError(
        'pca_runtime_query_private_dms_json failed (${err.code}): '
        '${err.message} [trace_id=${err.traceId ?? traceId}]',
      );
    }
    final List<dynamic> rawDms = (resp['dms'] as List<dynamic>?) ?? <dynamic>[];
    _cachedPrivateDms
      ..clear()
      ..addAll(
        rawDms
            .map(_tryDecodeJsonMap)
            .whereType<Map<String, dynamic>>()
            .map(_parseDmMap)
            .where((PrivateDmMessage m) => !isClassroomProgressEnvelope(m.body)),
      );
    if (peerPubkey == null || peerPubkey.trim().isEmpty) {
      return List<PrivateDmMessage>.unmodifiable(_cachedPrivateDms);
    }
    final String clean = peerPubkey.trim();
    return List<PrivateDmMessage>.unmodifiable(
      _cachedPrivateDms.where((PrivateDmMessage m) => m.peerPubkey == clean),
    );
  }

  @override
  DmOperationResult sendPrivateDm({
    required String recipientPubkey,
    required String content,
    String protocol = 'nip17',
  }) {
    _ensureOpen();
    _guardNoNul(recipientPubkey, 'recipientPubkey');
    _guardNoNul(content, 'content');
    _guardNoNul(protocol, 'protocol');
    final String traceId = 'dart-ffi-dm-send-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'send_private_dm',
        'recipient_pubkey': recipientPubkey,
        'content': content,
        'protocol': protocol,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final PrivateDmMessage dm = dto != null
          ? _parseDmMap(dto)
          : PrivateDmMessage(
              id: 'dm_ffi_${_cmdCounter++}',
              peerPubkey: recipientPubkey,
              peerName: 'Member',
              body: content,
              timestampLabel: 'Just now',
              isOutgoing: true,
            );
      _cachedPrivateDms.add(dm);
      return DmOperationResult(
        success: true,
        dm: dm,
        message: 'Private encrypted message sent.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return DmOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  WalletContactItem? _parseWalletContactMap(Map<String, dynamic> m) {
    final String id = _nonEmptyString(m['id']) ?? '';
    final String displayName = _nonEmptyString(m['display_name']) ?? '';
    final String lud16 = _nonEmptyString(m['lud16']) ?? '';
    if (id.isEmpty || displayName.isEmpty || lud16.isEmpty) return null;
    return WalletContactItem(
      id: id,
      pubkey: _nonEmptyString(m['pubkey']),
      displayName: displayName,
      roleBadge: _nonEmptyString(m['role_badge']) ?? 'Neighbor',
      lud16: lud16.toLowerCase(),
      neighborhoodLabel: _cachedActiveCommunity?.shortName ?? 'Local Hub',
    );
  }

  void _hydrateWalletContactsFromRust() {
    if (_disposed || _disposing || _handle == nullptr) return;
    _walletContactsHydratedFromRust = true;
    final String traceId = 'dart-ffi-contacts-query-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      const <String, dynamic>{'command': 'query_wallet_contacts'},
      traceId,
    );
    if (resp['status'] != 'ok') return;
    final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
    final dynamic rawContacts = dto?['contacts'];
    if (rawContacts is List<dynamic>) {
      final List<WalletContactItem> parsed = <WalletContactItem>[];
      final Set<String> seen = <String>{};
      for (final dynamic raw in rawContacts) {
        final Map<String, dynamic>? m = _tryDecodeJsonMap(raw);
        if (m == null) continue;
        final WalletContactItem? item = _parseWalletContactMap(m);
        if (item != null && seen.add(item.id)) {
          parsed.add(item);
        }
      }
      _walletContacts
        ..clear()
        ..addAll(parsed);
    }
  }

  @override
  List<WalletContactItem> loadWalletContacts() {
    if (!_walletContactsHydratedFromRust &&
        !_disposed &&
        !_disposing &&
        _handle != nullptr) {
      try {
        _hydrateWalletContactsFromRust();
      } on Object {
        // Non-fatal fallback.
      }
    }
    if (isLiveCommunityMode) {
      return List<WalletContactItem>.unmodifiable(_walletContacts);
    }
    final Set<String> seenIds = _walletContacts.map((WalletContactItem c) => c.id).toSet();
    return List<WalletContactItem>.unmodifiable(<WalletContactItem>[
      ..._walletContacts,
      ..._contentDelegate
          .loadWalletContacts()
          .where((WalletContactItem c) => seenIds.add(c.id)),
    ]);
  }

  @override
  WalletContactItem addWalletContact({
    required String displayName,
    required String lud16,
    String roleBadge = 'Neighbor',
    String? pubkey,
  }) {
    final String cleanName = displayName.trim();
    final String cleanLud16 = lud16.trim().toLowerCase();
    final String cleanRole =
        roleBadge.trim().isEmpty ? 'Neighbor' : roleBadge.trim();
    final String? cleanPubkey =
        (pubkey != null && pubkey.trim().isNotEmpty) ? pubkey.trim() : null;

    if (!_disposed && !_disposing && _handle != nullptr) {
      try {
        _guardNoNul(cleanName, 'displayName');
        _guardNoNul(cleanLud16, 'lud16');
        _guardNoNul(cleanRole, 'roleBadge');
        if (cleanPubkey != null) {
          _guardNoNul(cleanPubkey, 'pubkey');
        }
        final String traceId = 'dart-ffi-contact-add-${_cmdCounter++}';
        final Map<String, dynamic> resp = _lib.dispatch(
          _handle,
          <String, dynamic>{
            'command': 'add_wallet_contact',
            'display_name': cleanName,
            'lud16': cleanLud16,
            'role_badge': cleanRole,
            if (cleanPubkey != null) 'pubkey': cleanPubkey,
          },
          traceId,
        );
        if (resp['status'] == 'ok') {
          final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
          final Map<String, dynamic>? contactMap =
              _tryDecodeJsonMap(dto?['contact']) ?? dto;
          final WalletContactItem? parsed =
              contactMap != null ? _parseWalletContactMap(contactMap) : null;
          _hydrateWalletContactsFromRust();
          if (parsed != null) {
            if (!_walletContacts.any((WalletContactItem c) => c.id == parsed.id)) {
              _walletContacts.insert(0, parsed);
            }
            return parsed;
          }
          if (_walletContacts.isNotEmpty) {
            return _walletContacts.first;
          }
        }
        // CR-SB-02: Fail closed on any valid Rust error response — NEVER insert into RAM!
        if (resp['status'] == 'err' &&
            !_isUnsupportedRustCommandResponse(resp)) {
          final ({
            String code,
            String message,
            String? traceId,
            String? pendingConfirmTargetSha256,
          }) err = _extractError(resp);
          throw FormatException(
            err.message.trim().isNotEmpty
                ? err.message.trim()
                : 'Could not save contact (${err.code}).',
          );
        }
      } on FormatException {
        rethrow;
      } on ArgumentError catch (e) {
        throw FormatException(e.message?.toString() ?? 'Invalid contact field.');
      } on Object {
        // Fall through ONLY when FFI command is unavailable on a pre-B2 DLL.
      }
    }

    final WalletContactItem item = WalletContactItem(
      id: 'contact_ffi_${_contactCounter++}',
      pubkey: cleanPubkey,
      displayName: cleanName,
      roleBadge: cleanRole,
      lud16: cleanLud16,
      neighborhoodLabel: _cachedActiveCommunity?.shortName ?? 'Local Hub',
    );
    _walletContacts.insert(0, item);
    return item;
  }

  @override
  bool removeWalletContact(String contactId) {
    final String cleanId = contactId.trim();
    if (cleanId.isEmpty) return false;
    if (!_disposed && !_disposing && _handle != nullptr) {
      try {
        _guardNoNul(cleanId, 'contactId');
        final String traceId = 'dart-ffi-contact-rm-${_cmdCounter++}';
        final Map<String, dynamic> resp = _lib.dispatch(
          _handle,
          <String, dynamic>{
            'command': 'remove_wallet_contact',
            'contact_id': cleanId,
          },
          traceId,
        );
        if (resp['status'] == 'ok') {
          final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
          final bool removed = dto?['removed'] == true;
          _hydrateWalletContactsFromRust();
          return removed;
        } else if (resp['status'] == 'err' &&
            !_isUnsupportedRustCommandResponse(resp)) {
          // CR-SB-02: Fail closed — NEVER mutate local cache when Rust rejects removal!
          return false;
        }
      } on ArgumentError {
        return false;
      } on Object {
        // Fall through ONLY when FFI command is unavailable on a pre-B2 DLL.
      }
    }
    final int before = _walletContacts.length;
    _walletContacts.removeWhere((WalletContactItem c) => c.id == cleanId);
    return _walletContacts.length < before;
  }

  @override
  List<ConfidentialReportSummary> loadReceivedConfidentialReports() {
    if (!isActiveMemberSteward ||
        _disposed ||
        _disposing ||
        _handle == nullptr) {
      return const <ConfidentialReportSummary>[];
    }
    try {
      final String traceId = 'dart-ffi-reports-query-${_cmdCounter++}';
      final Map<String, dynamic> resp = _lib.dispatch(
        _handle,
        const <String, dynamic>{
          'command': 'query_received_confidential_reports',
        },
        traceId,
      );
      if (resp['status'] != 'ok') {
        return const <ConfidentialReportSummary>[];
      }
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final dynamic rawReports = dto?['reports'];
      if (rawReports is! List<dynamic>) {
        return const <ConfidentialReportSummary>[];
      }
      final List<ConfidentialReportSummary> parsed =
          <ConfidentialReportSummary>[];
      final Set<String> seenIds = <String>{};
      for (int i = 0; i < rawReports.length && parsed.length < 40; i++) {
        final Map<String, dynamic>? m = _tryDecodeJsonMap(rawReports[i]);
        if (m == null) continue;
        final String id = _nonEmptyString(m['report_id']) ??
            _nonEmptyString(m['report_nonce']) ??
            'rpt_$i';
        if (!seenIds.add(id)) continue;
        parsed.add(
          ConfidentialReportSummary(
            reportId: id,
            category: _nonEmptyString(m['category']) ?? 'community',
            targetRef: _nonEmptyString(m['target_ref']) ?? '',
            isP0Urgent: (m['is_p0_urgent'] as bool?) ?? false,
            createdAtUnix: (m['received_at_unix'] as num?)?.toInt() ??
                (m['created_at_unix'] as num?)?.toInt() ??
                0,
          ),
        );
      }
      return List<ConfidentialReportSummary>.unmodifiable(parsed);
    } on Object {
      return const <ConfidentialReportSummary>[];
    }
  }

  @override
  void markNotificationRead(String notificationId) {
    final String clean = notificationId.trim();
    if (clean.isEmpty) return;
    _readNotificationIds.add(clean);
    final List<String> merged =
        SettingsPreferencesModel.normalizeReadNotificationIds(
      <String>[
        ..._cachedSettingsPreferences.readNotificationIds,
        ..._readNotificationIds,
      ],
    );
    _readNotificationIds
      ..clear()
      ..addAll(merged);
    if (!_disposed && !_disposing) {
      try {
        updateSettingsPreferences(readNotificationIds: merged);
      } on Object {
        _cachedSettingsPreferences =
            _cachedSettingsPreferences.copyWith(readNotificationIds: merged);
      }
    }
  }

  @override
  bool isNotificationRead(String notificationId) {
    final String clean = notificationId.trim();
    if (clean.isEmpty) return false;
    return _readNotificationIds.contains(clean) ||
        _cachedSettingsPreferences.readNotificationIds.contains(clean);
  }

  @override
  bool isSuppressedSeededNotification(String notificationId) => false;

  @override
  List<MerchantVerificationClaimModel>
      loadCachedPendingMerchantClaimsForNotifications() =>
          List<MerchantVerificationClaimModel>.unmodifiable(
            _cachedPendingMerchantClaims,
          );

  @override
  MerchantVerificationClaimModel?
      loadCachedMyMerchantClaimForNotifications() => _cachedMyMerchantClaim;

  @override
  List<PendingAdminSignRequestModel>
      loadCachedPendingAdminSignRequestsForNotifications() =>
          List<PendingAdminSignRequestModel>.unmodifiable(
            _cachedPendingAdminSignRequests,
          );

  @override
  List<AppNotificationItem> loadNotifications() =>
      AppRuntimeFacade.deriveNotifications(this);

  @override
  ReportOperationResult submitConfidentialReport({
    required String category,
    required String targetRef,
  }) {
    _ensureOpen();
    _guardNoNul(category, 'category');
    _guardNoNul(targetRef, 'targetRef');
    final String traceId = 'dart-ffi-report-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'submit_confidential_report',
        'category': category,
        'target_ref': targetRef,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final String? rawJson = resp['message'] as String?;
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      return ReportOperationResult(
        success: true,
        reportId: _nonEmptyString(dto?['report_id']) ??
            _nonEmptyString(dto?['id']) ??
            'rpt_rust_$traceId',
        category: _nonEmptyString(dto?['category']) ?? category,
        rawEventJson: rawJson,
        message:
            'Sent confidentially to community stewards — your identity is never shared.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return ReportOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  // ---- Slice M2.2 Sovereign Provisioning, Serialized Worker Isolate & Live Relay/Blossom Commands ----

  @override
  WalletOperationResult provisionSovereignAccount(String spendPin) {
    final String traceId = 'dart-ffi-sov-prov-${_cmdCounter++}';
    if (isWebSurface) {
      return WalletOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Account keys are stored only on your phone.',
        traceId: traceId,
      );
    }
    if (!isValidSpendPinFormat(spendPin)) {
      return WalletOperationResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Choose a Spend PIN between 4 and 12 digits.',
        traceId: traceId,
      );
    }
    final Map<String, dynamic> resp = provisionNativeAccount(
      spendPin,
      traceId: traceId,
    );
    if (resp['status'] == 'ok') {
      final String? pubkey = resp['message'] as String?;
      if (!_disposing && !_disposed) {
        try {
          applyCompileTimeSparkApiKeyIfNeeded(this);
          _refreshProfileStateFromRust();
        } on StateError {
          // Ignore if disposed concurrently.
        }
      }
      return WalletOperationResult(
        success: true,
        invoiceOrReceipt: pubkey,
        message: 'Account created cleanly.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return WalletOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  /// Serializes a flat sensitive command JSON object (`String`, `bool`, `int`, `null`)
  /// directly into a mutable UTF-8 [Uint8List] via [BytesBuilder] so NO combined
  /// immutable Dart `String` holds Spend PINs or recovery secrets (`MED-02`, `HIGH-04`).
  static Uint8List _buildSensitiveCommandUtf8Bytes(Map<String, Object?> fields) {
    final BytesBuilder builder = BytesBuilder(copy: false);
    final List<Uint8List> transientChunks = <Uint8List>[];

    void appendAscii(String ascii) {
      final Uint8List chunk = Uint8List.fromList(ascii.codeUnits);
      transientChunks.add(chunk);
      builder.add(chunk);
    }

    void appendJsonEscapedUtf8(String value) {
      final Uint8List raw = Uint8List.fromList(utf8.encode(value));
      try {
        int escapedLen = 0;
        for (int i = 0; i < raw.length; i++) {
          final int b = raw[i];
          if (b == 0x22 ||
              b == 0x5C ||
              b == 0x08 ||
              b == 0x0C ||
              b == 0x0A ||
              b == 0x0D ||
              b == 0x09) {
            escapedLen += 2;
          } else if (b < 0x20) {
            escapedLen += 6;
          } else {
            escapedLen += 1;
          }
        }
        final Uint8List escaped = Uint8List(escapedLen + 2);
        int pos = 0;
        escaped[pos++] = 0x22;
        for (int i = 0; i < raw.length; i++) {
          final int b = raw[i];
          if (b == 0x22) {
            escaped[pos++] = 0x5C;
            escaped[pos++] = 0x22;
          } else if (b == 0x5C) {
            escaped[pos++] = 0x5C;
            escaped[pos++] = 0x5C;
          } else if (b == 0x08) {
            escaped[pos++] = 0x5C;
            escaped[pos++] = 0x62;
          } else if (b == 0x0C) {
            escaped[pos++] = 0x5C;
            escaped[pos++] = 0x66;
          } else if (b == 0x0A) {
            escaped[pos++] = 0x5C;
            escaped[pos++] = 0x6E;
          } else if (b == 0x0D) {
            escaped[pos++] = 0x5C;
            escaped[pos++] = 0x72;
          } else if (b == 0x09) {
            escaped[pos++] = 0x5C;
            escaped[pos++] = 0x74;
          } else if (b < 0x20) {
            escaped[pos++] = 0x5C;
            escaped[pos++] = 0x75;
            escaped[pos++] = 0x30;
            escaped[pos++] = 0x30;
            escaped[pos++] = _hexAsciiLower[(b >> 4) & 0x0F];
            escaped[pos++] = _hexAsciiLower[b & 0x0F];
          } else {
            escaped[pos++] = b;
          }
        }
        escaped[pos++] = 0x22;
        transientChunks.add(escaped);
        builder.add(escaped);
      } finally {
        AppRuntimeFacade.zeroizeByteBuffer(raw);
      }
    }

    try {
      appendAscii('{');
      bool first = true;
      for (final MapEntry<String, Object?> entry in fields.entries) {
        if (!first) {
          appendAscii(',');
        }
        first = false;
        appendJsonEscapedUtf8(entry.key);
        appendAscii(':');
        final Object? val = entry.value;
        if (val == null) {
          appendAscii('null');
        } else if (val is bool) {
          appendAscii(val ? 'true' : 'false');
        } else if (val is int) {
          appendAscii(val.toString());
        } else if (val is String) {
          appendJsonEscapedUtf8(val);
        } else {
          throw ArgumentError('Unsupported sensitive JSON field type: ${val.runtimeType}');
        }
      }
      appendAscii('}');
      return builder.takeBytes();
    } finally {
      for (final Uint8List chunk in transientChunks) {
        AppRuntimeFacade.zeroizeByteBuffer(chunk);
      }
      transientChunks.clear();
    }
  }

  /// Builds `import_sovereign_account` JSON UTF-8 bytes directly via a wipeable
  /// [BytesBuilder] so no combined immutable Dart JSON `String` holds all 4 Tier-1
  /// secrets simultaneously (`SEC-S24R2-05`).
  static Uint8List _buildImportSovereignAccountUtf8Bytes({
    required String spendPin,
    required String nostrKey,
    String? nostrPassphrase,
    String? walletMnemonic,
  }) {
    final BytesBuilder builder = BytesBuilder(copy: false);
    final List<Uint8List> transientChunks = <Uint8List>[];

    void appendAscii(String ascii) {
      final Uint8List chunk = Uint8List.fromList(ascii.codeUnits);
      transientChunks.add(chunk);
      builder.add(chunk);
    }

    void appendJsonEscapedUtf8(String? value) {
      if (value == null) {
        appendAscii('null');
        return;
      }
      final Uint8List raw = Uint8List.fromList(utf8.encode(value));
      try {
        int escapedLen = 0;
        for (int i = 0; i < raw.length; i++) {
          final int b = raw[i];
          if (b == 0x22 ||
              b == 0x5C ||
              b == 0x08 ||
              b == 0x0C ||
              b == 0x0A ||
              b == 0x0D ||
              b == 0x09) {
            escapedLen += 2;
          } else if (b < 0x20) {
            escapedLen += 6;
          } else {
            escapedLen += 1;
          }
        }
        final Uint8List escaped = Uint8List(escapedLen + 2);
        int pos = 0;
        escaped[pos++] = 0x22; // '"'
        for (int i = 0; i < raw.length; i++) {
          final int b = raw[i];
          if (b == 0x22) {
            escaped[pos++] = 0x5C;
            escaped[pos++] = 0x22;
          } else if (b == 0x5C) {
            escaped[pos++] = 0x5C;
            escaped[pos++] = 0x5C;
          } else if (b == 0x08) {
            escaped[pos++] = 0x5C;
            escaped[pos++] = 0x62;
          } else if (b == 0x0C) {
            escaped[pos++] = 0x5C;
            escaped[pos++] = 0x66;
          } else if (b == 0x0A) {
            escaped[pos++] = 0x5C;
            escaped[pos++] = 0x6E;
          } else if (b == 0x0D) {
            escaped[pos++] = 0x5C;
            escaped[pos++] = 0x72;
          } else if (b == 0x09) {
            escaped[pos++] = 0x5C;
            escaped[pos++] = 0x74;
          } else if (b < 0x20) {
            escaped[pos++] = 0x5C;
            escaped[pos++] = 0x75;
            escaped[pos++] = 0x30;
            escaped[pos++] = 0x30;
            escaped[pos++] = _hexAsciiLower[(b >> 4) & 0x0F];
            escaped[pos++] = _hexAsciiLower[b & 0x0F];
          } else {
            escaped[pos++] = b;
          }
        }
        escaped[pos++] = 0x22; // '"'
        transientChunks.add(escaped);
        builder.add(escaped);
      } finally {
        AppRuntimeFacade.zeroizeByteBuffer(raw);
      }
    }

    try {
      appendAscii('{"command":"import_sovereign_account","spend_pin":');
      appendJsonEscapedUtf8(spendPin);
      appendAscii(',"nostr_key":');
      appendJsonEscapedUtf8(nostrKey);
      appendAscii(',"nostr_passphrase":');
      appendJsonEscapedUtf8(nostrPassphrase);
      appendAscii(',"wallet_mnemonic":');
      appendJsonEscapedUtf8(walletMnemonic);
      appendAscii('}');
      return builder.takeBytes();
    } finally {
      for (final Uint8List chunk in transientChunks) {
        AppRuntimeFacade.zeroizeByteBuffer(chunk);
      }
      transientChunks.clear();
    }
  }

  @override
  Future<WalletOperationResult> importSovereignAccount({
    required String spendPin,
    required String nostrKey,
    String? nostrPassphrase,
    String? walletMnemonic,
  }) async {
    final String traceId = 'dart-ffi-sov-import-${_cmdCounter++}';
    if (isWebSurface) {
      return WalletOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Account keys are stored only on your phone.',
        traceId: traceId,
      );
    }
    if (!isValidSpendPinFormat(spendPin)) {
      return WalletOperationResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Choose a Spend PIN between 4 and 12 digits.',
        traceId: traceId,
      );
    }
    final String cleanKey = nostrKey.trim();
    final String? cleanPass =
        (nostrPassphrase != null && nostrPassphrase.isNotEmpty)
            ? nostrPassphrase
            : null;
    final String? cleanMnemonic =
        (walletMnemonic != null && walletMnemonic.trim().isNotEmpty)
            ? walletMnemonic.trim().split(RegExp(r'\s+')).join(' ')
            : null;
    // CR-R2-03: Never throw uncaught ArgumentError on pasted NUL control bytes; fail closed cleanly.
    if (spendPin.contains('\u0000') ||
        cleanKey.contains('\u0000') ||
        (cleanPass != null && cleanPass.contains('\u0000')) ||
        (cleanMnemonic != null && cleanMnemonic.contains('\u0000'))) {
      return WalletOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Invalid control character in key input',
        traceId: traceId,
      );
    }

    Uint8List? cmdUtf8;
    try {
      cmdUtf8 = _buildImportSovereignAccountUtf8Bytes(
        spendPin: spendPin,
        nostrKey: cleanKey,
        nostrPassphrase: cleanPass,
        walletMnemonic: cleanMnemonic,
      );
      final Map<String, dynamic> resp =
          await _dispatchAsyncUtf8Bytes(cmdUtf8, traceId);
      if (resp['status'] == 'ok') {
        final Map<String, dynamic>? payload = _tryDecodeJsonMap(resp['message']);
        final String? pubkeyHex = _nonEmptyString(payload?['pubkey_hex']) ??
            _nonEmptyString(payload?['pubkey']) ??
            (resp['message'] is String &&
                    !(resp['message'] as String).trim().startsWith('{')
                ? _nonEmptyString(resp['message'])
                : null);
        if (pubkeyHex != null) {
          _provisionedPubkey = pubkeyHex;
        }
        if (!_disposing && !_disposed) {
          try {
            applyCompileTimeSparkApiKeyIfNeeded(this);
            _hydrateOrSeedPublicRelaysFromRust();
            _refreshProfileStateFromRust();
            _queryRawWalletSnapshot();
          } on StateError {
            // Ignore if disposed concurrently.
          }
        }
        final String walletState =
            (payload?['wallet_backup_state'] ?? '')
                .toString()
                .trim()
                .toUpperCase();
        final bool restoredWallet = walletState == 'ACTIVE' ||
            walletState == 'BACKED_UP_UNLOCKED' ||
            (walletState != 'LOCKED_UNBACKED' && cleanMnemonic != null);
        return WalletOperationResult(
          success: true,
          invoiceOrReceipt: pubkeyHex,
          message: restoredWallet
              ? 'Account and 12-word Bitcoin wallet restored cleanly.'
              : 'Account imported cleanly.',
          traceId: traceId,
        );
      }
      final ({
        String code,
        String message,
        String? traceId,
        String? pendingConfirmTargetSha256,
      }) err = _extractError(resp);
      return WalletOperationResult(
        success: false,
        errorCode: err.code,
        message: err.message,
        traceId: err.traceId ?? traceId,
      );
    } on Object {
      return WalletOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Unable to import your account right now. Please try again.',
        traceId: traceId,
      );
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(cmdUtf8);
    }
  }

  Future<Map<String, dynamic>> _dispatchAsyncUtf8Bytes(
    Uint8List cmdUtf8,
    String traceId,
  ) {
    if (_disposing || _disposed || _handle == nullptr) {
      AppRuntimeFacade.zeroizeByteBuffer(cmdUtf8);
      return Future<Map<String, dynamic>>.error(
        StateError('RustFfiRuntimeFacade has been disposed'),
      );
    }
    try {
      _guardNoNul(traceId, 'traceId');
    } on Object {
      AppRuntimeFacade.zeroizeByteBuffer(cmdUtf8);
      rethrow;
    }
    _inFlightFfiOps++;

    final Completer<Map<String, dynamic>> resultCompleter =
        Completer<Map<String, dynamic>>();

    Future<void> runSerialized() async {
      try {
        // Ops admitted before `disposeAndDrain()` hold an `_inFlightFfiOps` ref,
        // so `_handle` stays alive until `_decrementInFlight()` in `finally`.
        if (_disposed || _handle == nullptr) {
          throw StateError('RustFfiRuntimeFacade has been disposed');
        }
        final Map<String, dynamic> resp;
        if (workerHookForTest != null) {
          resp = await workerHookForTest!(cmdUtf8, traceId);
        } else if (executeNetworkInline) {
          resp = _rawLib.dispatchUtf8Bytes(_handle, cmdUtf8, traceId);
        } else {
          final TransferableTypedData transferable =
              TransferableTypedData.fromList(<Uint8List>[cmdUtf8]);
          // Wipe caller buffer immediately after copy into zero-copy transferable
          AppRuntimeFacade.zeroizeByteBuffer(cmdUtf8);
          final _RustFfiWorkerIsolate worker =
              _worker ??= await _RustFfiWorkerIsolate.spawn();
          if (_disposed || _handle == nullptr) {
            throw StateError('RustFfiRuntimeFacade has been disposed');
          }
          resp = await worker.dispatchUtf8Bytes(
            handleAddress: _handle.address,
            dylibPath: _dylibPath,
            payload: transferable,
            traceId: traceId,
          );
        }
        resultCompleter.complete(resp);
      } on Object catch (err, st) {
        resultCompleter.completeError(err, st);
      } finally {
        AppRuntimeFacade.zeroizeByteBuffer(cmdUtf8);
        _decrementInFlight();
      }
    }

    _workerQueueTail = _workerQueueTail.then((_) => runSerialized());
    return resultCompleter.future;
  }

  Future<Map<String, dynamic>> _dispatchAsyncJsonCommand(
    Map<String, dynamic> cmd,
    String traceId,
  ) {
    final Uint8List cmdUtf8 = Uint8List.fromList(utf8.encode(jsonEncode(cmd)));
    return _dispatchAsyncUtf8Bytes(cmdUtf8, traceId);
  }

  static Map<String, dynamic> _parseOkJsonPayload(
    Map<String, dynamic> resp,
    String fallbackTraceId,
  ) {
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? decoded = _tryDecodeJsonMap(resp['message']);
      if (decoded != null) {
        return decoded;
      }
      throw RuntimeCommandException(
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Unexpected runtime response format.',
        traceId: fallbackTraceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    throw RuntimeCommandException(
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? fallbackTraceId,
    );
  }

  /// Builds `join_community_live` JSON UTF-8 bytes directly into ONE mutable [Uint8List]
  /// so `inviteCodeUtf8` NEVER becomes an immutable Dart `String` (`SEC-M22-SPEC-04`).
  static Uint8List _buildJoinCommunityLiveUtf8Bytes({
    required String relayUrl,
    Uint8List? inviteCodeUtf8,
    String? expectedBlossomUrl,
  }) {
    final StringBuffer prefix = StringBuffer()
      ..write('{"command":"join_community_live","relay_url":')
      ..write(jsonEncode(relayUrl));
    if (expectedBlossomUrl != null && expectedBlossomUrl.trim().isNotEmpty) {
      prefix
        ..write(',"expected_blossom_url":')
        ..write(jsonEncode(expectedBlossomUrl.trim()));
    }
    if (inviteCodeUtf8 == null || inviteCodeUtf8.isEmpty) {
      prefix.write('}');
      return Uint8List.fromList(utf8.encode(prefix.toString()));
    }
    prefix.write(',"invite_code":"');
    final List<int> prefixBytes = utf8.encode(prefix.toString());
    try {
      int escapedLen = 0;
      for (int i = 0; i < inviteCodeUtf8.length; i++) {
        final int b = inviteCodeUtf8[i];
        if (b == 0x22 || b == 0x5C || b == 0x0A || b == 0x0D || b == 0x09) {
          escapedLen += 2;
        } else if (b < 0x20) {
          escapedLen += 6;
        } else {
          escapedLen += 1;
        }
      }
      final Uint8List buf = Uint8List(prefixBytes.length + escapedLen + 2);
      buf.setRange(0, prefixBytes.length, prefixBytes);
      int pos = prefixBytes.length;
      for (int i = 0; i < inviteCodeUtf8.length; i++) {
        final int b = inviteCodeUtf8[i];
        if (b == 0x22) {
          buf[pos++] = 0x5C;
          buf[pos++] = 0x22;
        } else if (b == 0x5C) {
          buf[pos++] = 0x5C;
          buf[pos++] = 0x5C;
        } else if (b == 0x0A) {
          buf[pos++] = 0x5C;
          buf[pos++] = 0x6E;
        } else if (b == 0x0D) {
          buf[pos++] = 0x5C;
          buf[pos++] = 0x72;
        } else if (b == 0x09) {
          buf[pos++] = 0x5C;
          buf[pos++] = 0x74;
        } else if (b < 0x20) {
          buf[pos++] = 0x5C;
          buf[pos++] = 0x75;
          buf[pos++] = 0x30;
          buf[pos++] = 0x30;
          buf[pos++] = _hexAsciiLower[(b >> 4) & 0x0F];
          buf[pos++] = _hexAsciiLower[b & 0x0F];
        } else {
          buf[pos++] = b;
        }
      }
      buf[pos++] = 0x22; // '"'
      buf[pos++] = 0x7D; // '}'
      return buf;
    } finally {
      prefixBytes.fillRange(0, prefixBytes.length, 0);
    }
  }

  @override
  Future<Nip11CommunityPreviewDto> fetchCommunityNip11Preview(
    String relayUrl,
  ) async {
    _ensureOpen();
    _guardNoNul(relayUrl, 'relayUrl');
    final String traceId = 'dart-ffi-nip11-${_cmdCounter++}';
    final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
      <String, dynamic>{
        'command': 'fetch_community_nip11_preview',
        'relay_url': relayUrl.trim(),
      },
      traceId,
    );
    return Nip11CommunityPreviewDto.fromJson(
      _parseOkJsonPayload(resp, traceId),
    );
  }

  @override
  Future<JoinCommunityLiveResultDto> joinCommunityLive({
    required String relayUrl,
    Uint8List? inviteCodeUtf8,
    String? expectedBlossomUrl,
  }) async {
    Uint8List? cmdUtf8;
    try {
      _ensureOpen();
      _guardNoNul(relayUrl, 'relayUrl');
      if (expectedBlossomUrl != null) {
        _guardNoNul(expectedBlossomUrl, 'expectedBlossomUrl');
      }
      final String traceId = 'dart-ffi-join-live-${_cmdCounter++}';
      cmdUtf8 = _buildJoinCommunityLiveUtf8Bytes(
        relayUrl: relayUrl.trim(),
        inviteCodeUtf8: inviteCodeUtf8,
        expectedBlossomUrl: expectedBlossomUrl,
      );
      // Immediately wipe caller's invite buffer before awaiting worker completion
      AppRuntimeFacade.zeroizeByteBuffer(inviteCodeUtf8);
      final Map<String, dynamic> resp = await _dispatchAsyncUtf8Bytes(
        cmdUtf8,
        traceId,
      );
      final JoinCommunityLiveResultDto dto = JoinCommunityLiveResultDto.fromJson(
        _parseOkJsonPayload(resp, traceId),
      );
      _cachedSyncedProfiles.clear();
      _clearCommunityScopedTownsquareAndChatCaches();
      if (dto.role.trim().isNotEmpty) {
        _cachedActiveCommunityRole = dto.role.trim();
      }
      if (dto.blossomUrl.trim().isNotEmpty) {
        _cachedActiveBlossomUrl = dto.blossomUrl.trim();
      }
      if (!_disposing && !_disposed) {
        try {
          _refreshProfileStateFromRust();
        } on StateError {
          // Ignore if disposed concurrently.
        }
      }
      return dto;
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(inviteCodeUtf8);
      AppRuntimeFacade.zeroizeByteBuffer(cmdUtf8);
    }
  }

  static bool _isRevocationErrorCode(String code) =>
      code == 'RELAY_MEMBERSHIP_DENIED';

  void _teardownRevokedCommunityCaches() {
    _cachedSyncedProfiles.clear();
    _cachedActiveCommunityRole = null;
    _cachedHomeCompletedLessons = null;
    _cachedHomeTotalLessons = null;
    _clearCommunityScopedTownsquareAndChatCaches();
  }

  @override
  Future<SyncActiveCommunityResultDto> syncActiveCommunity({
    bool includePublicInternational = true,
    bool flushOutboxFirst = true,
  }) async {
    _ensureOpen();
    if (includePublicInternational && !_publicRelaysSyncedToRust) {
      try {
        _hydrateOrSeedPublicRelaysFromRust();
      } on Object {
        // Proceed with sync even if pre-sync public relay hydration fails.
      }
    }
    final String traceId = 'dart-ffi-sync-${_cmdCounter++}';
    final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
      <String, dynamic>{
        'command': 'sync_active_community',
        'include_public_international': includePublicInternational,
        'flush_outbox_first': flushOutboxFirst,
      },
      traceId,
    );
    if (resp['status'] == 'err') {
      final ({
        String code,
        String message,
        String? traceId,
        String? pendingConfirmTargetSha256,
      }) err = _extractError(resp);
      if (_isRevocationErrorCode(err.code)) {
        _teardownRevokedCommunityCaches();
      } else if (err.code == 'RELAY_CHANNEL_ACL_DENIED' &&
          !_disposing &&
          !_disposed) {
        // CR-SD-DELTA-B01: Rust's `sync_active_community_with_epoch` may return
        // `RELAY_CHANNEL_ACL_DENIED` while latching `revoked_or_closed: true` on a
        // WebSocket CLOSED revocation. Query Rust's authoritative sync status so
        // real WS CLOSED revocations immediately tear down community-scoped RAM caches
        // (`NEG-13` / `SEC-SB-05`), while per-event channel ACL denials keep caches intact.
        try {
          final SyncStatusDto authoritative = await querySyncStatus();
          if (authoritative.revokedOrClosed) {
            _teardownRevokedCommunityCaches();
          }
        } on Object {
          // Non-fatal; rethrow the original RuntimeCommandException below.
        }
      }
    }
    final SyncActiveCommunityResultDto dto =
        SyncActiveCommunityResultDto.fromJson(
      _parseOkJsonPayload(resp, traceId),
    );
    _cachedLiveNetworkEnabled = dto.status.isLiveNetworkEnabled;
    if (dto.status.activeBlossomUrl.trim().isNotEmpty) {
      _cachedActiveBlossomUrl = dto.status.activeBlossomUrl.trim();
    }
    if (!_disposing && !_disposed) {
      if (dto.status.revokedOrClosed) {
        // SEC-SB-05: Immediately tear down all community-scoped RAM caches on CLOSED/revoked!
        _teardownRevokedCommunityCaches();
        return dto;
      }
      _activeMemberRolesHydratedFromRust = false;
      try {
        _refreshProfileStateFromRust();
      } on StateError {
        // Ignore if disposed concurrently.
      }
      try {
        _refreshTownsquareStateFromRust();
      } on Object {
        // Non-fatal; feed queries still succeed.
      }
      try {
        _hydrateFollowedPubkeysFromRust();
      } on Object {
        // Non-fatal.
      }
      if (includePublicInternational) {
        try {
          _hydratePublicFollowedPubkeysFromRust();
        } on Object {
          // Non-fatal.
        }
      }
      try {
        _hydrateWalletContactsFromRust();
      } on Object {
        // Non-fatal.
      }
      try {
        _hydrateCachedMapMerchantsFromRustSync();
      } on Object {
        // Non-fatal.
      }
      // CR-SB-06: Skip redundant fetch_map_merchants if Rust sync already populated cache.
      if (isLiveCommunityMode &&
          dto.status.isLiveNetworkEnabled &&
          _cachedLiveMapConfig == null) {
        try {
          await refreshCommunityMapMerchants();
        } on Object {
          // Non-fatal; cached map pins remain available.
        }
      }
    }
    return dto;
  }

  @override
  Future<FlushOutboxResultDto> flushOutbox() async {
    _ensureOpen();
    final String traceId = 'dart-ffi-flush-${_cmdCounter++}';
    final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
      <String, dynamic>{'command': 'flush_outbox'},
      traceId,
    );
    if (resp['status'] == 'err') {
      final ({
        String code,
        String message,
        String? traceId,
        String? pendingConfirmTargetSha256,
      }) err = _extractError(resp);
      if (_isRevocationErrorCode(err.code)) {
        _teardownRevokedCommunityCaches();
      }
    }
    return FlushOutboxResultDto.fromJson(_parseOkJsonPayload(resp, traceId));
  }

  @override
  Future<SyncStatusDto> querySyncStatus() async {
    _ensureOpen();
    final String traceId = 'dart-ffi-sync-status-${_cmdCounter++}';
    if (workerHookForTest != null) {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        <String, dynamic>{'command': 'query_sync_status'},
        traceId,
      );
      final SyncStatusDto status =
          SyncStatusDto.fromJson(_parseOkJsonPayload(resp, traceId));
      _cachedLiveNetworkEnabled = status.isLiveNetworkEnabled;
      if (status.activeBlossomUrl.trim().isNotEmpty) {
        _cachedActiveBlossomUrl = status.activeBlossomUrl.trim();
      }
      if (status.revokedOrClosed) {
        _teardownRevokedCommunityCaches();
      }
      return status;
    }
    // Pure in-memory read (zero network/disk I/O); guarded by `_GuardedSyncLibrary`
    // (`_inFlightFfiOps` / `_disposing` UAF barrier) without spawning a worker Isolate.
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{'command': 'query_sync_status'},
      traceId,
    );
    final SyncStatusDto status =
        SyncStatusDto.fromJson(_parseOkJsonPayload(resp, traceId));
    _cachedLiveNetworkEnabled = status.isLiveNetworkEnabled;
    if (status.activeBlossomUrl.trim().isNotEmpty) {
      _cachedActiveBlossomUrl = status.activeBlossomUrl.trim();
    }
    if (status.revokedOrClosed) {
      _teardownRevokedCommunityCaches();
    }
    return status;
  }

  @override
  Future<BlossomUploadResultDto> uploadBlossomImageFile({
    required String stagedFilePath,
    required String mime,
    String storageClass = 'B-1',
  }) async {
    _ensureOpen();
    _guardNoNul(stagedFilePath, 'stagedFilePath');
    _guardNoNul(mime, 'mime');
    _guardNoNul(storageClass, 'storageClass');
    final String traceId = 'dart-ffi-blossom-up-${_cmdCounter++}';
    final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
      <String, dynamic>{
        'command': 'upload_blossom_image_file',
        'staged_file_path': stagedFilePath,
        'mime': mime,
        'storage_class': storageClass,
      },
      traceId,
    );
    return BlossomUploadResultDto.fromJson(_parseOkJsonPayload(resp, traceId));
  }

  @override
  Future<BlossomUploadResultDto> uploadPublicBlossomImageFile({
    required String stagedFilePath,
    required String mime,
  }) async {
    _ensureOpen();
    _guardNoNul(stagedFilePath, 'stagedFilePath');
    _guardNoNul(mime, 'mime');
    final String traceId = 'dart-ffi-pub-blossom-up-${_cmdCounter++}';
    final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
      <String, dynamic>{
        'command': 'upload_public_blossom_image_file',
        'staged_file_path': stagedFilePath,
        'mime': mime,
      },
      traceId,
    );
    return BlossomUploadResultDto.fromJson(_parseOkJsonPayload(resp, traceId));
  }

  @override
  Future<TownsquarePhotoUploadBatchResult> uploadInternationalPostPhotos(
    List<Uint8List> photos,
  ) async {
    _ensureOpen();
    final String traceId = 'dart-ffi-intl-photo-batch-${_cmdCounter++}';
    if (isWebSurface && isLiveNetworkEnabled) {
      return TownsquarePhotoUploadBatchResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message:
            'Public photo uploads to Nostr Blossom servers require the Android/iOS app.',
        traceId: traceId,
      );
    }
    if (photos.isEmpty) {
      return TownsquarePhotoUploadBatchResult(
        success: true,
        urls: const <String>[],
        traceId: traceId,
      );
    }
    final List<({String digest, Uint8List bytes, String mimeType})> sanitizedList =
        <({String digest, Uint8List bytes, String mimeType})>[];
    try {
      for (final Uint8List raw in photos.take(4)) {
        try {
          final PickedProfileImage sanitized = sanitizePickedImageBytes(raw);
          sanitizedList.add((
            digest: sha256Hex(sanitized.bytes),
            bytes: sanitized.bytes,
            mimeType: sanitized.mimeType,
          ));
        } on ImageValidationException catch (e) {
          return TownsquarePhotoUploadBatchResult(
            success: false,
            errorCode: e.errorCode,
            message: e.message,
            traceId: traceId,
          );
        } on FormatException catch (e) {
          return TownsquarePhotoUploadBatchResult(
            success: false,
            errorCode: 'IMAGE_FORMAT_UNSUPPORTED',
            message: e.message,
            traceId: traceId,
          );
        }
      }

      if (!isLiveNetworkEnabled) {
        final List<String> offlineUrls = <String>[];
        for (final ({String digest, Uint8List bytes, String mimeType}) item
            in sanitizedList) {
          _listingPhotoCache.putOwnedCopy(item.digest, item.bytes);
          final String ext = _safeImageExtensionForMime(item.mimeType) ?? 'jpg';
          offlineUrls.add('$_cachedPublicBlossomServerUrl/${item.digest}.$ext');
        }
        return TownsquarePhotoUploadBatchResult(
          success: true,
          urls: List<String>.unmodifiable(offlineUrls),
          message: 'Photos prepared for International preview.',
          traceId: traceId,
        );
      }

      final String? rootDir = _storageRootDir;
      if (rootDir == null || rootDir.trim().isEmpty) {
        return TownsquarePhotoUploadBatchResult(
          success: false,
          errorCode: 'MEDIA_UPLOAD_FAILED',
          message:
              'Local media staging storage is unavailable. Cannot upload public photo.',
          traceId: traceId,
        );
      }

      final Directory stagingDir =
          Directory('$rootDir${Platform.pathSeparator}media_staging');
      await stagingDir.create(recursive: true);
      final Set<String> blockedHosts = privateCommunityHosts;
      final List<String> verifiedUrls = <String>[];

      for (final ({String digest, Uint8List bytes, String mimeType}) item
          in sanitizedList) {
        final String? ext = _safeImageExtensionForMime(item.mimeType);
        if (ext == null) {
          return TownsquarePhotoUploadBatchResult(
            success: false,
            errorCode: 'IMAGE_FORMAT_UNSUPPORTED',
            message: 'Only JPEG, PNG, and WebP photos are supported.',
            traceId: traceId,
          );
        }
        final File stagedFile = File(
          '${stagingDir.path}${Platform.pathSeparator}intl_post_${++_stagingFileCounter}.$ext',
        );
        try {
          await stagedFile.writeAsBytes(item.bytes, flush: true);
          final BlossomUploadResultDto uploaded =
              await uploadPublicBlossomImageFile(
            stagedFilePath: stagedFile.path,
            mime: item.mimeType,
          );
          final SanitizedExternalUrl? verified =
              ExternalMediaLinkSanitizer.sanitizeUrl(
            uploaded.fullUrl,
            blockedHosts: blockedHosts,
            forceImageKind: true,
          );
          if (verified == null) {
            return TownsquarePhotoUploadBatchResult(
              success: false,
              errorCode: 'MEDIA_UPLOAD_FAILED',
              message:
                  'Public Blossom server returned an unverified or restricted URL.',
              traceId: traceId,
            );
          }
          _listingPhotoCache.putOwnedCopy(item.digest, item.bytes);
          if (uploaded.sha256.trim().isNotEmpty &&
              uploaded.sha256.trim().toLowerCase() != item.digest) {
            _listingPhotoCache.putOwnedCopy(
              uploaded.sha256.trim().toLowerCase(),
              item.bytes,
            );
          }
          verifiedUrls.add(verified.url);
        } on RuntimeCommandException catch (e) {
          return TownsquarePhotoUploadBatchResult(
            success: false,
            errorCode: e.errorCode,
            message: e.message,
            traceId: e.traceId ?? traceId,
          );
        } on Object {
          return TownsquarePhotoUploadBatchResult(
            success: false,
            errorCode: 'MEDIA_UPLOAD_FAILED',
            message:
                'Could not upload photo to public Blossom server. Post was not published.',
            traceId: traceId,
          );
        } finally {
          if (await stagedFile.exists()) {
            try {
              await stagedFile.delete();
            } on Object {
              // Best-effort temp cleanup.
            }
          }
        }
      }

      return TownsquarePhotoUploadBatchResult(
        success: true,
        urls: List<String>.unmodifiable(verifiedUrls),
        message: 'Photos uploaded to public Blossom server.',
        traceId: traceId,
      );
    } finally {
      for (final ({String digest, Uint8List bytes, String mimeType}) item
          in sanitizedList) {
        AppRuntimeFacade.zeroizeByteBuffer(item.bytes);
      }
    }
  }

  @override
  Future<BlossomFetchResultDto> fetchBlossomImageFile({
    required String sha256,
    String storageClass = 'B-1',
    String? blossomUrl,
  }) async {
    _ensureOpen();
    _guardNoNul(sha256, 'sha256');
    _guardNoNul(storageClass, 'storageClass');
    if (blossomUrl != null) {
      _guardNoNul(blossomUrl, 'blossomUrl');
    }
    final String traceId = 'dart-ffi-blossom-get-${_cmdCounter++}';
    final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
      <String, dynamic>{
        'command': 'fetch_blossom_image_file',
        'sha256': sha256,
        'storage_class': storageClass,
        if (blossomUrl != null) 'blossom_url': blossomUrl,
      },
      traceId,
    );
    return BlossomFetchResultDto.fromJson(_parseOkJsonPayload(resp, traceId));
  }

  @override
  Future<TownsquarePhotoUploadBatchResult> uploadCommunityPhotos(
    List<Uint8List> photos,
  ) async {
    _ensureOpen();
    final String traceId = 'dart-ffi-comm-photo-batch-${_cmdCounter++}';
    if (isWebSurface && isLiveNetworkEnabled) {
      return TownsquarePhotoUploadBatchResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Uploading community photos requires your phone app.',
        traceId: traceId,
      );
    }
    if (photos.isEmpty) {
      return TownsquarePhotoUploadBatchResult(
        success: true,
        urls: const <String>[],
        traceId: traceId,
      );
    }

    final List<({String digest, Uint8List bytes, String mimeType})> sanitizedList =
        <({String digest, Uint8List bytes, String mimeType})>[];
    try {
      for (final Uint8List raw in photos.take(4)) {
        try {
          final PickedProfileImage sanitized = sanitizePickedImageBytes(raw);
          sanitizedList.add((
            digest: sha256Hex(sanitized.bytes),
            bytes: sanitized.bytes,
            mimeType: sanitized.mimeType,
          ));
        } on ImageValidationException catch (e) {
          return TownsquarePhotoUploadBatchResult(
            success: false,
            errorCode: e.errorCode,
            message: e.message,
            traceId: traceId,
          );
        } on FormatException catch (e) {
          return TownsquarePhotoUploadBatchResult(
            success: false,
            errorCode: 'IMAGE_FORMAT_UNSUPPORTED',
            message: e.message,
            traceId: traceId,
          );
        }
      }

      final String? blossomOrigin = _activeBlossomOriginUrl();
      if (!isLiveNetworkEnabled || blossomOrigin == null) {
        final List<String> offlineRefs = <String>[];
        for (final ({String digest, Uint8List bytes, String mimeType}) item
            in sanitizedList) {
          _listingPhotoCache.putOwnedCopy(item.digest, item.bytes);
          _blossomImageCache.putOwnedCopy(item.digest, item.bytes);
          final String ref = 'blossom://${item.digest}';
          if (!offlineRefs.contains(ref)) {
            offlineRefs.add(ref);
          }
        }
        return TownsquarePhotoUploadBatchResult(
          success: true,
          urls: List<String>.unmodifiable(offlineRefs),
          message: 'Photos prepared for community preview.',
          traceId: traceId,
        );
      }

      final String? rootDir = _storageRootDir;
      if (rootDir == null || rootDir.trim().isEmpty) {
        return TownsquarePhotoUploadBatchResult(
          success: false,
          errorCode: 'MEDIA_UPLOAD_FAILED',
          message:
              'Local media staging storage is unavailable. Cannot upload community photo.',
          traceId: traceId,
        );
      }

      final Directory stagingDir =
          Directory('$rootDir${Platform.pathSeparator}media_staging');
      await stagingDir.create(recursive: true);
      final List<String> verifiedRefs = <String>[];

      for (final ({String digest, Uint8List bytes, String mimeType}) item
          in sanitizedList) {
        final String? ext = _safeImageExtensionForMime(item.mimeType);
        if (ext == null) {
          return TownsquarePhotoUploadBatchResult(
            success: false,
            errorCode: 'IMAGE_FORMAT_UNSUPPORTED',
            message: 'Only JPEG, PNG, and WebP photos are supported.',
            traceId: traceId,
          );
        }
        final File stagedFile = File(
          '${stagingDir.path}${Platform.pathSeparator}comm_media_${++_stagingFileCounter}.$ext',
        );
        try {
          await stagedFile.writeAsBytes(item.bytes, flush: true);
          final BlossomUploadResultDto uploaded = await uploadBlossomImageFile(
            stagedFilePath: stagedFile.path,
            mime: item.mimeType,
            storageClass: 'B-1',
          );
          final String rustSha256 = uploaded.sha256.trim().toLowerCase();
          final String? pinnedUrl =
              AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
            uploaded.fullUrl,
            allowedBlossomOriginUrl: blossomOrigin,
          );
          if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(rustSha256) ||
              pinnedUrl == null) {
            return TownsquarePhotoUploadBatchResult(
              success: false,
              errorCode: 'MEDIA_UPLOAD_FAILED',
              message:
                  'Community media server returned an unverified upload response.',
              traceId: traceId,
            );
          }
          // Cache under Rust's authoritative post-EXIF-strip SHA-256 (`C4`).
          _listingPhotoCache.putOwnedCopy(rustSha256, item.bytes);
          _blossomImageCache.putOwnedCopy(rustSha256, item.bytes);
          final String ref = 'blossom://$rustSha256';
          if (!verifiedRefs.contains(ref)) {
            verifiedRefs.add(ref);
          }
        } on RuntimeCommandException catch (e) {
          return TownsquarePhotoUploadBatchResult(
            success: false,
            errorCode: e.errorCode,
            message: e.message,
            traceId: e.traceId ?? traceId,
          );
        } on Object {
          return TownsquarePhotoUploadBatchResult(
            success: false,
            errorCode: 'MEDIA_UPLOAD_FAILED',
            message:
                'Could not upload photo to your community server. Please try again when online.',
            traceId: traceId,
          );
        } finally {
          if (await stagedFile.exists()) {
            try {
              await stagedFile.delete();
            } on Object {
              // Best-effort cleanup if Rust RAII guard already unlinked the file.
            }
          }
        }
      }

      return TownsquarePhotoUploadBatchResult(
        success: true,
        urls: List<String>.unmodifiable(verifiedRefs),
        message: 'Photos uploaded to community server.',
        traceId: traceId,
      );
    } finally {
      for (final ({String digest, Uint8List bytes, String mimeType}) item
          in sanitizedList) {
        AppRuntimeFacade.zeroizeByteBuffer(item.bytes);
      }
    }
  }

  @override
  Uint8List? peekCachedBlossomImageBytes(String urlOrSha256) {
    if (_disposing || _disposed || _handle == nullptr) {
      return null;
    }
    final String? sha256 = AppRuntimeFacade.extractPinnedBlossomSha256(
      urlOrSha256,
      allowedBlossomOriginUrl: _activeBlossomOriginUrl(),
    );
    if (sha256 == null) {
      return null;
    }
    final Uint8List? hit = _blossomImageCache.get(sha256);
    if (hit != null) return hit;
    final Uint8List? listingHit = _listingPhotoCache.get(sha256);
    return listingHit != null ? Uint8List.fromList(listingHit) : null;
  }

  @override
  Future<Uint8List?> fetchAuthenticatedBlossomImage(String urlOrSha256) async {
    if (_disposing || _disposed || _handle == nullptr || isWebSurface) {
      return null;
    }
    final String? sha256 = AppRuntimeFacade.extractPinnedBlossomSha256(
      urlOrSha256,
      allowedBlossomOriginUrl: _activeBlossomOriginUrl(),
    );
    if (sha256 == null) {
      return null;
    }
    final Uint8List? cached = peekCachedBlossomImageBytes(sha256);
    if (cached != null) {
      return cached;
    }
    final Future<Uint8List?>? existing = _inFlightBlossomImageFetches[sha256];
    if (existing != null) {
      return existing;
    }
    if (!isLiveNetworkEnabled && workerHookForTest == null) {
      return null;
    }

    final int fetchEpoch = _blossomCacheEpoch;
    late final Future<Uint8List?> future;
    future = _fetchAuthenticatedBlossomImageInternal(sha256, fetchEpoch)
        .whenComplete(() {
      if (identical(_inFlightBlossomImageFetches[sha256], future)) {
        _inFlightBlossomImageFetches.remove(sha256);
      }
    });
    _inFlightBlossomImageFetches[sha256] = future;
    return future;
  }

  Future<Uint8List?> _fetchAuthenticatedBlossomImageInternal(
    String sha256,
    int fetchEpoch,
  ) async {
    Uint8List? rawBytes;
    Uint8List? sanitizedBytes;
    try {
      final BlossomFetchResultDto fetched = await fetchBlossomImageFile(
        sha256: sha256,
        storageClass: 'B-1',
      );
      if (_disposing ||
          _disposed ||
          fetchEpoch != _blossomCacheEpoch ||
          fetched.cachedFilePath.trim().isEmpty) {
        return null;
      }
      final File cachedFile = File(fetched.cachedFilePath);
      if (!await cachedFile.exists()) {
        return null;
      }
      rawBytes = await cachedFile.readAsBytes();
      if (rawBytes.isEmpty) {
        return null;
      }
      // CR-A-C1: Class B-1 Blossom fetch allows up to 5 MiB (matching Rust/relay MEDIA_IMAGE_MAX_BYTES).
      final PickedProfileImage sanitized = sanitizePickedImageBytes(
        rawBytes,
        maxBytes: maxBlossomFetchImageBytes,
      );
      sanitizedBytes = sanitized.bytes;
      if (_disposing || _disposed || fetchEpoch != _blossomCacheEpoch) {
        return null;
      }
      return _blossomImageCache.putOwnedCopy(sha256, sanitizedBytes);
    } on Object {
      return null;
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(rawBytes);
      AppRuntimeFacade.zeroizeByteBuffer(sanitizedBytes);
    }
  }

  @override
  Future<bool> copySensitiveToClipboard(
    String text, {
    int autoClearSeconds = 60,
  }) {
    final ScreenSecurityChannel channel =
        screenSecurityChannelOverrideForTest ?? const ScreenSecurityChannel();
    return channel.copySensitiveToClipboard(
      text,
      autoClearSeconds: autoClearSeconds,
    );
  }

  bool _isPubkeyCorroboratedVerifiedMerchant(String pkLower) {
    if (pkLower.isEmpty) return false;
    if (_cachedVerifiedDiscountMerchantPubkeys.contains(pkLower)) {
      return true;
    }
    for (final MarketMerchantItem pin in _cachedLiveCommunityMapMerchants) {
      if (pin.verifiedByCommunity &&
          pin.merchantPubkey != null &&
          pin.merchantPubkey!.trim().toLowerCase() == pkLower) {
        return true;
      }
    }
    return false;
  }

  bool _isAuthoritativeMerchantProfile(UserProfileModel profile) {
    // SEC-SB-01: Strictly trust ONLY authoritative verification flags/roles,
    // own verified shop vault, or corroborated verified community map/discount records.
    // NEVER trust unverified remote `profile.isShopProfile` or `profile.roleBadge`!
    if (profile.isVerifiedMerchant) {
      return true;
    }
    final String pkLower = profile.pubkey.trim().toLowerCase();
    if (pkLower.isNotEmpty) {
      final bool isOwnProvisionedShop = (_provisionedShopPubkey != null &&
              _provisionedShopPubkey!.trim().toLowerCase() == pkLower) ||
          (_cachedHasShopVault &&
              _cachedShopProfile != null &&
              _cachedShopProfile!.pubkey.trim().isNotEmpty &&
              _cachedShopProfile!.pubkey.trim().toLowerCase() == pkLower);
      if (isOwnProvisionedShop) {
        return true;
      }
      if (_isOwnPersonalPubkey(pkLower) &&
          loadActiveMemberRoles().any(_isMerchantOrStaffRole)) {
        return true;
      }
      if (_isPubkeyCorroboratedVerifiedMerchant(pkLower)) {
        return true;
      }
    }
    final String? authRole = profile.authoritativeRole?.trim().toLowerCase();
    if (authRole != null && authRole.isNotEmpty) {
      return AppRuntimeFacade.isAuthoritativeMerchantRoleTag(authRole);
    }
    return false;
  }

  bool _isOwnPersonalPubkey(String pkLower) {
    return (_provisionedPubkey != null &&
            _provisionedPubkey!.toLowerCase() == pkLower) ||
        (_cachedPersonalProfile != null &&
            _cachedPersonalProfile!.pubkey.isNotEmpty &&
            _cachedPersonalProfile!.pubkey.toLowerCase() == pkLower);
  }

  @override
  bool isAuthoritativeMerchantOrSteward(UserProfileModel profile) {
    if (_isAuthoritativeMerchantProfile(profile) ||
        profile.isCommunitySteward) {
      return true;
    }
    final String pkLower = profile.pubkey.trim().toLowerCase();
    if (pkLower.isNotEmpty &&
        _isOwnPersonalPubkey(pkLower) &&
        isActiveMemberSteward) {
      return true;
    }
    return AppRuntimeFacade.isVerifiedMerchantOrStewardProfile(profile);
  }

  // ==========================================================================
  // Milestone 2 · Slice M2.3 RuntimeCommand FFI Dispatch (`0` New C-ABI Exports)
  // ==========================================================================

  @override
  WalletOperationResult setActiveWalletSlot(ProfileSlot slot) {
    _ensureOpen();
    final String traceId = 'dart-ffi-set-slot-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'set_active_wallet_slot',
        'slot': slot.wireName,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      if (dto != null) {
        _hydrateWalletMetaFromMap(dto);
      }
      _cachedActiveWalletSlot = slot;
      return WalletOperationResult(
        success: true,
        message: slot == ProfileSlot.shop
            ? 'Switched to Shop Wallet'
            : 'Switched to Personal Wallet',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return WalletOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  FiatRateRefreshResult _parseFiatRateRefreshResponse(
    Map<String, dynamic> resp,
    String traceId,
  ) {
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final List<RateHistoryPoint> pts = ((dto?['rate_history'] as List<dynamic>?) ??
              const <dynamic>[])
          .whereType<Map<Object?, Object?>>()
          .map(
            (Map<Object?, Object?> m) =>
                RateHistoryPoint.fromJson(Map<String, dynamic>.from(m)),
          )
          .toList(growable: false);
      if (pts.isNotEmpty) {
        _cachedRateHistory = List<RateHistoryPoint>.unmodifiable(pts);
      }
      return FiatRateRefreshResult(
        success: true,
        currency: (dto?['currency'] ?? 'KES').toString(),
        satsPerFiatMajorX100:
            (dto?['sats_per_fiat_major_x100'] as num?)?.toInt() ?? 0,
        fetchedAtUnix: (dto?['fetched_at_unix'] as num?)?.toInt() ?? 0,
        source: (dto?['source'] ?? 'cache').toString(),
        rateHistory: _cachedRateHistory,
        message: 'Fiat rates refreshed.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return FiatRateRefreshResult(
      success: false,
      currency: _cachedPreferredCurrencyOverride ?? 'KES',
      satsPerFiatMajorX100: 0,
      fetchedAtUnix: 0,
      source: 'cache',
      rateHistory: _cachedRateHistory,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  FiatRateRefreshResult refreshFiatRates() {
    _ensureOpen();
    final String traceId = 'dart-ffi-refresh-rates-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{'command': 'refresh_fiat_rates'},
      traceId,
    );
    return _parseFiatRateRefreshResponse(resp, traceId);
  }

  @override
  Future<FiatRateRefreshResult> refreshFiatRatesAsync() async {
    _ensureOpen();
    if (!isLiveNetworkEnabled && workerHookForTest == null) {
      return refreshFiatRates();
    }
    final String traceId = 'dart-ffi-refresh-rates-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        <String, dynamic>{'command': 'refresh_fiat_rates'},
        traceId,
      );
      return _parseFiatRateRefreshResponse(resp, traceId);
    } on RuntimeCommandException catch (e) {
      return FiatRateRefreshResult(
        success: false,
        currency: _cachedPreferredCurrencyOverride ?? 'KES',
        satsPerFiatMajorX100: 0,
        fetchedAtUnix: 0,
        source: 'cache',
        rateHistory: _cachedRateHistory,
        errorCode: e.errorCode,
        message: e.message,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return FiatRateRefreshResult(
        success: false,
        currency: _cachedPreferredCurrencyOverride ?? 'KES',
        satsPerFiatMajorX100: 0,
        fetchedAtUnix: 0,
        source: 'cache',
        rateHistory: _cachedRateHistory,
        errorCode: 'EXCHANGE_RATE_UNAVAILABLE',
        message: 'Live exchange rate refresh unavailable.',
        traceId: traceId,
      );
    }
  }

  @override
  WalletOperationResult configureFiatPreferences(String? currency) {
    _ensureOpen();
    final String? clean =
        (currency == null || currency.trim().isEmpty) ? null : currency.trim().toUpperCase();
    if (clean != null) {
      _guardNoNul(clean, 'preferred_currency');
    }
    final String traceId = 'dart-ffi-fiat-pref-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'configure_fiat_preferences',
        'preferred_currency': clean,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      _cachedPreferredCurrencyOverride = clean;
      _cachedFiatDisplaySuppressedByUser = clean == 'SATS_ONLY';
      return WalletOperationResult(
        success: true,
        message: clean == null
            ? 'Using community default currency.'
            : (clean == 'SATS_ONLY'
                ? 'Showing sats only.'
                : 'Currency preference updated to $clean.'),
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return WalletOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  WalletOperationResult configureQuickZapDefault(int amountSats) {
    _ensureOpen();
    final String traceId = 'dart-ffi-quick-zap-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'configure_quick_zap_default',
        'amount_sats': amountSats,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      _cachedQuickZapDefaultSats = amountSats;
      return WalletOperationResult(
        success: true,
        message:
            'Quick-Zap default set to ${formatGroupedInt(amountSats)} sats.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return WalletOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  SmartSendClassificationResult classifyPaymentTarget(String raw) {
    _ensureOpen();
    _guardNoNul(raw, 'target');
    final String traceId = 'dart-ffi-classify-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'classify_payment_target',
        'target': raw,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final SmartSendTargetKind? kind =
          SmartSendTargetKind.fromWire(dto?['target_kind']);
      if (kind != null) {
        return SmartSendClassificationResult(
          isValid: true,
          targetKind: kind,
          canonicalTarget:
              _nonEmptyString(dto?['canonical_target']) ?? raw.trim(),
          embeddedAmountSats: (dto?['embedded_amount_sats'] as num?)?.toInt(),
          requiresPin: dto?['requires_pin'] == true,
          traceId: traceId,
        );
      }
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return SmartSendClassificationResult(
      isValid: false,
      errorCode: err.code,
      errorMessage: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  ReceiveAddressResult createReceiveAddress({
    required ProfileSlot slot,
    required String rail,
  }) {
    _ensureOpen();
    _guardNoNul(rail, 'rail');
    final String traceId = 'dart-ffi-recv-addr-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'create_receive_address',
        'slot': slot.wireName,
        'rail': rail,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final String? addr = _nonEmptyString(dto?['address']);
      return ReceiveAddressResult(
        success: addr != null,
        slot: slot,
        rail: rail,
        address: addr,
        message: 'Receive address ready.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return ReceiveAddressResult(
      success: false,
      slot: slot,
      rail: rail,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  ProfileOperationResult claimCommunityLnurlAlias({
    required ProfileSlot slot,
    required String handle,
    bool setActive = false,
  }) {
    _ensureOpen();
    _guardNoNul(handle, 'handle');
    final String traceId = 'dart-ffi-claim-alias-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'claim_community_lnurl_alias',
        'slot': slot.wireName,
        'handle': handle,
        'set_active': setActive,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      _refreshProfileStateFromRust();
      final UserProfileModel? updated = slot == ProfileSlot.shop
          ? _cachedShopProfile
          : _cachedPersonalProfile;
      return ProfileOperationResult(
        success: true,
        profile: updated,
        lud16: updated?.lud16,
        lud16State: updated?.lud16State,
        message: 'Community alias claimed.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return ProfileOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  ProfileOperationResult selectActiveLightningAddress({
    required ProfileSlot slot,
    required ActiveLightningAddressSource source,
  }) {
    _ensureOpen();
    final String traceId = 'dart-ffi-select-addr-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'select_active_lightning_address',
        'slot': slot.wireName,
        'source': source.wireName,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      _refreshProfileStateFromRust();
      final UserProfileModel? updated = slot == ProfileSlot.shop
          ? _cachedShopProfile
          : _cachedPersonalProfile;
      return ProfileOperationResult(
        success: true,
        profile: updated,
        lud16: updated?.lud16,
        lud16State: updated?.lud16State,
        message: 'Active Lightning Address updated.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return ProfileOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  HomeTilesSnapshot loadHomeTiles() {
    _ensureOpen();
    final String traceId = 'dart-ffi-home-tiles-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{'command': 'query_home_tiles'},
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      if (dto != null) {
        final String? blossomOrigin = activeBlossomOriginUrl;
        final HomeTilesSnapshot parsed = HomeTilesSnapshot.fromJson(
          dto,
          sanitizeAvatarUrl: (String? raw) =>
              AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
            raw,
            allowedBlossomOriginUrl: blossomOrigin,
          ),
        );
        if (parsed.completedLessonsCount != null) {
          _cachedHomeCompletedLessons = parsed.completedLessonsCount;
        }
        if (parsed.totalLessonsCount != null) {
          _cachedHomeTotalLessons = parsed.totalLessonsCount;
        }
        if (!isLiveCommunityMode && isMerchantOrStaff) {
          final List<HomeTileModel> adjusted = parsed.tiles.map((HomeTileModel t) {
            if (t is BentoRowHomeTile && !t.showShopPos) {
              return BentoRowHomeTile(
                showShopPos: true,
                shopName: t.shopName ?? _cachedShopProfile?.displayName ?? 'Mama Grace',
                shopPubkey: t.shopPubkey ?? activeShopPubkey,
                fiatCurrency: t.fiatCurrency,
                satsPerFiatMajorX100: t.satsPerFiatMajorX100,
                rateFetchedAtUnix: t.rateFetchedAtUnix,
                fiatDisplaySuppressedByUser: t.fiatDisplaySuppressedByUser,
                rateHistory: t.rateHistory,
                rateDeltaBps: t.rateDeltaBps,
              );
            }
            return t;
          }).toList(growable: false);
          return HomeTilesSnapshot(
            nowUnix: parsed.nowUnix,
            tiles: List<HomeTileModel>.unmodifiable(adjusted),
            completedLessonsCount: parsed.completedLessonsCount,
            totalLessonsCount: parsed.totalLessonsCount,
          );
        }
        return parsed;
      }
    }
    // Graceful projection fallback if cdylib predates M2.3 rebuild; strictly ZERO DM plaintext!
    final HomeSnapshot snap = loadHomeSnapshot();
    final List<HomeTileModel> tiles = <HomeTileModel>[];
    if (!snap.isWalletUnlocked) {
      tiles.add(const BackupRequiredHomeTile());
    }
    final List<PrivateDmMessage> incomingDms =
        loadPrivateDms().where((PrivateDmMessage m) => !m.isOutgoing).toList();
    if (incomingDms.isNotEmpty) {
      final Map<String, UnreadDmSenderSummary> senders =
          <String, UnreadDmSenderSummary>{};
      final String? blossomOrigin = activeBlossomOriginUrl;
      for (final PrivateDmMessage dm in incomingDms.reversed) {
        if (senders.containsKey(dm.peerPubkey)) continue;
        senders[dm.peerPubkey] = UnreadDmSenderSummary(
          pubkeyHex64: dm.peerPubkey,
          displayName: dm.peerName,
          avatarUrl: AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
            dm.peerPictureUrl,
            allowedBlossomOriginUrl: blossomOrigin,
          ),
          latestTimestampUnix: dm.createdAtUnix ?? snap.nowUnix,
        );
        if (senders.length >= 5) break;
      }
      tiles.add(
        UnreadDmsHomeTile(
          unreadCount: incomingDms.length,
          senders: List<UnreadDmSenderSummary>.unmodifiable(senders.values),
        ),
      );
    }
    tiles.add(
      BentoRowHomeTile(
        showShopPos: snap.isMerchantOrStaff,
        shopName: snap.shopName,
        shopPubkey: snap.shopPubkey,
        fiatCurrency: snap.fiatCurrency,
        satsPerFiatMajorX100: snap.satsPerFiatMajorX100,
        rateFetchedAtUnix: snap.rateFetchedAtUnix,
        fiatDisplaySuppressedByUser: snap.fiatDisplaySuppressedByUser,
        rateHistory: snap.rateHistory,
        rateDeltaBps: snap.rateDeltaBps,
      ),
    );
    final int todayUtcIndex = snap.nowUnix >= 0 ? (snap.nowUnix ~/ 86400) : 0;
    final List<AgendaDayItem> days = List<AgendaDayItem>.generate(
      7,
      (int offset) => AgendaDayItem.fromUtcDayIndex(
        todayUtcIndex + offset,
        isToday: offset == 0,
      ),
      growable: false,
    );
    tiles.add(AgendaSevenDayHomeTile(days: days));
    if (!isLiveCommunityMode) {
      final List<ClassroomTrackItem> tracks = loadClassroomTracks();
      for (final ClassroomTrackItem t in tracks) {
        if (!t.isCompleted && !t.isDripLocked) {
          tiles.add(
            NextClassroomLessonHomeTile(
              lessonId: t.id,
              title: t.title,
              metaLabel: '${t.formatLabel} · ${t.durationLabel}',
              completedLessons: snap.completedLessons,
              totalLessons: snap.totalLessons,
            ),
          );
          break;
        }
      }
    }
    return HomeTilesSnapshot(
      nowUnix: snap.nowUnix,
      tiles: List<HomeTileModel>.unmodifiable(tiles),
      completedLessonsCount: snap.completedLessons,
      totalLessonsCount: snap.totalLessons,
    );
  }

  @override
  FormattedEscposReceiptResult formatEscposReceipt(
    ReceiptDocumentModel receipt,
  ) {
    _ensureOpen();
    final String traceId = 'dart-ffi-escpos-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'format_escpos_receipt',
        'receipt': receipt.toRustWireJson(),
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final String? b64 = _nonEmptyString(dto?['escpos_base64']);
      if (b64 != null) {
        final Uint8List decoded = base64Decode(b64);
        return FormattedEscposReceiptResult(
          success: true,
          escposBytes: decoded,
          byteLen: (dto?['byte_len'] as num?)?.toInt() ?? decoded.length,
          message: 'Receipt formatted.',
          traceId: traceId,
        );
      }
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return FormattedEscposReceiptResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  /// Drains verified incoming `kind: 9735` zap receipts for `slot` (`drain_received_zap_receipts`).
  Map<String, dynamic> drainReceivedZapReceipts({
    ProfileSlot slot = ProfileSlot.personal,
    String? traceId,
  }) {
    _ensureOpen();
    final String effectiveTraceId =
        traceId ?? 'dart-ffi-drain-zaps-${_cmdCounter++}';
    _guardNoNul(effectiveTraceId, 'traceId');
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'drain_received_zap_receipts',
        'slot': slot.wireName,
      },
      effectiveTraceId,
    );
    if (resp['status'] == 'ok') {
      return _tryDecodeJsonMap(resp['message']) ??
          <String, dynamic>{
            'relayed_count': 0,
            'receipt_ids': const <String>[],
          };
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    throw StateError(
      'drain_received_zap_receipts failed (${err.code}): ${err.message}',
    );
  }

  // ==========================================================================
  // ADR-0006 §11 — Tab 5 Workshop Toolbox & Tab 6 Samsung-Style Settings (FFI)
  // ==========================================================================

  @override
  WorkshopSnapshot loadWorkshopTools() {
    _ensureOpen();
    final String traceId = 'dart-ffi-workshop-load-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      const <String, dynamic>{'command': 'load_workshop_tools'},
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      if (dto != null) {
        return WorkshopSnapshot.fromJson(dto);
      }
    }
    if (!isLiveCommunityMode) {
      return _contentDelegate.loadWorkshopTools();
    }
    return WorkshopSnapshot(
      aiEnabled: false,
      tools: const <WorkshopToolItem>[],
      communityInfo: WorkshopCommunityInfo(
        communityName: _cachedActiveCommunity?.name ?? '',
      ),
      activeRole: _cachedActiveCommunityRole ?? 'tourist',
      canIssuePhysicalQr: false,
    );
  }

  PhysicalQrInviteResult _parsePhysicalQrInviteResponse(
    Map<String, dynamic> resp,
    String traceId,
  ) {
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final String? qrPayload = _nonEmptyString(dto?['qr_payload']);
      return PhysicalQrInviteResult(
        success: true,
        message: _nonEmptyString(dto?['message']) ??
            'Face-to-face neighbor invite ready for 90 seconds.',
        qrPayload: qrPayload,
        tokenPreview: _nonEmptyString(dto?['token_preview']),
        issuedAtUnix: (dto?['issued_at_unix'] as num?)?.toInt() ?? 0,
        expiresAtUnix: (dto?['expires_at_unix'] as num?)?.toInt() ?? 0,
        ttlSeconds: (dto?['ttl_seconds'] as num?)?.toInt() ?? 90,
        activeCommunityName: _nonEmptyString(dto?['active_community_name']) ??
            _cachedActiveCommunity?.name ??
            '',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return PhysicalQrInviteResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  PhysicalQrInviteResult issuePhysicalQrInvite() {
    _ensureOpen();
    final String traceId = 'dart-ffi-workshop-pqr-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      const <String, dynamic>{'command': 'issue_physical_qr_invite'},
      traceId,
    );
    return _parsePhysicalQrInviteResponse(resp, traceId);
  }

  /// Non-blocking worker-isolated physical QR invite issuance (`CR-SJ-B4`) so
  /// live relay admission HTTP round-trips NEVER freeze the Flutter UI thread.
  @override
  Future<PhysicalQrInviteResult> issuePhysicalQrInviteAsync() async {
    _ensureOpen();
    final String traceId = 'dart-ffi-workshop-pqr-async-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        const <String, dynamic>{'command': 'issue_physical_qr_invite'},
        traceId,
      );
      return _parsePhysicalQrInviteResponse(resp, traceId);
    } on RuntimeCommandException catch (e) {
      return PhysicalQrInviteResult(
        success: false,
        errorCode: e.errorCode,
        message: e.message,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return PhysicalQrInviteResult(
        success: false,
        errorCode: 'RELAY_UNREACHABLE',
        message: 'Could not reach the community relay to issue an invite QR.',
        traceId: traceId,
      );
    }
  }

  @override
  LocalAiHelperResult askLocalAiHelper(String prompt) {
    _ensureOpen();
    _guardNoNul(prompt, 'prompt');
    final String traceId = 'dart-ffi-workshop-ai-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'ask_local_ai_helper',
        'prompt': prompt,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      return LocalAiHelperResult(
        success: true,
        answerPlainText: _nonEmptyString(dto?['answer_plain_text']) ??
            (resp['message'] as String? ?? '').trim(),
        disclaimer: _nonEmptyString(dto?['disclaimer']) ??
            'Plain-text helper · Never accesses your wallet, keys, or private messages.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return LocalAiHelperResult(
      success: false,
      errorCode: err.code,
      answerPlainText: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  SettingsPreferencesModel loadSettingsPreferences() {
    _ensureOpen();
    final String traceId = 'dart-ffi-settings-load-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      const <String, dynamic>{'command': 'load_settings_preferences'},
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      if (dto != null) {
        final SettingsPreferencesModel parsed =
            SettingsPreferencesModel.fromJson(dto);
        _cachedSettingsPreferences = parsed.copyWith(
          languageCode: dto.containsKey('language_code')
              ? parsed.languageCode
              : _cachedSettingsPreferences.languageCode,
          showDockLabels: dto.containsKey('show_dock_labels')
              ? parsed.showDockLabels
              : _cachedSettingsPreferences.showDockLabels,
          readNotificationIds: dto.containsKey('read_notification_ids')
              ? parsed.readNotificationIds
              : _cachedSettingsPreferences.readNotificationIds,
          lastActiveAtUnix: dto.containsKey('last_active_at_unix')
              ? parsed.lastActiveAtUnix
              : _cachedSettingsPreferences.lastActiveAtUnix,
        );
        if (dto.containsKey('read_notification_ids')) {
          _readNotificationIds
            ..clear()
            ..addAll(_cachedSettingsPreferences.readNotificationIds);
        } else if (_cachedSettingsPreferences.readNotificationIds.isNotEmpty) {
          _readNotificationIds
              .addAll(_cachedSettingsPreferences.readNotificationIds);
        }
      }
    }
    return _cachedSettingsPreferences;
  }

  @override
  SettingsPreferencesModel updateSettingsPreferences({
    bool? notificationsEnabled,
    bool? notifyChats,
    bool? notifyPayments,
    bool? notifyAnnouncements,
    bool? notifyMarket,
    bool? notifyClassroom,
    bool? hideLockscreenPreview,
    bool? quietHoursEnabled,
    int? quietStartHour,
    int? quietEndHour,
    int? autoLockSeconds,
    String? languageCode,
    bool? showDockLabels,
    List<String>? readNotificationIds,
    int? lastActiveAtUnix,
    bool? lockScreenQuickPayEnabled,
  }) {
    _ensureOpen();
    final String? normalizedLang = languageCode != null
        ? SettingsPreferencesModel.normalizeLanguageCode(languageCode)
        : null;
    final List<String>? normalizedReadIds = readNotificationIds != null
        ? SettingsPreferencesModel.normalizeReadNotificationIds(
            readNotificationIds,
          )
        : null;
    final int? normalizedLastActive =
        lastActiveAtUnix != null && lastActiveAtUnix > 0
            ? lastActiveAtUnix
            : null;
    final String traceId = 'dart-ffi-settings-upd-${_cmdCounter++}';
    final Map<String, dynamic> cmd = <String, dynamic>{
      'command': 'update_settings_preferences',
      if (notificationsEnabled != null)
        'notifications_enabled': notificationsEnabled,
      if (notifyChats != null) 'notify_chats': notifyChats,
      if (notifyPayments != null) 'notify_payments': notifyPayments,
      if (notifyAnnouncements != null)
        'notify_announcements': notifyAnnouncements,
      if (notifyMarket != null) 'notify_market': notifyMarket,
      if (notifyClassroom != null) 'notify_classroom': notifyClassroom,
      if (hideLockscreenPreview != null)
        'hide_lockscreen_preview': hideLockscreenPreview,
      if (quietHoursEnabled != null) 'quiet_hours_enabled': quietHoursEnabled,
      if (quietStartHour != null) 'quiet_start_hour': quietStartHour,
      if (quietEndHour != null) 'quiet_end_hour': quietEndHour,
      if (autoLockSeconds != null) 'auto_lock_seconds': autoLockSeconds,
      if (normalizedLang != null) 'language_code': normalizedLang,
      if (showDockLabels != null) 'show_dock_labels': showDockLabels,
      if (normalizedReadIds != null)
        'read_notification_ids': normalizedReadIds,
      if (normalizedLastActive != null)
        'last_active_at_unix': normalizedLastActive,
      if (lockScreenQuickPayEnabled != null)
        'lock_screen_quick_pay_enabled': lockScreenQuickPayEnabled,
    };
    final Map<String, dynamic> resp = _lib.dispatch(_handle, cmd, traceId);
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      if (dto != null) {
        final SettingsPreferencesModel parsed =
            SettingsPreferencesModel.fromJson(dto);
        _cachedSettingsPreferences = parsed.copyWith(
          languageCode: dto.containsKey('language_code')
              ? parsed.languageCode
              : (normalizedLang ?? _cachedSettingsPreferences.languageCode),
          showDockLabels: dto.containsKey('show_dock_labels')
              ? parsed.showDockLabels
              : (showDockLabels ?? _cachedSettingsPreferences.showDockLabels),
          readNotificationIds: dto.containsKey('read_notification_ids')
              ? parsed.readNotificationIds
              : (normalizedReadIds ??
                  _cachedSettingsPreferences.readNotificationIds),
          lastActiveAtUnix: dto.containsKey('last_active_at_unix')
              ? parsed.lastActiveAtUnix
              : (normalizedLastActive ??
                  _cachedSettingsPreferences.lastActiveAtUnix),
          lockScreenQuickPayEnabled:
              dto.containsKey('lock_screen_quick_pay_enabled')
                  ? parsed.lockScreenQuickPayEnabled
                  : (lockScreenQuickPayEnabled ??
                      _cachedSettingsPreferences.lockScreenQuickPayEnabled),
        );
      }
    } else if (normalizedLang != null ||
        showDockLabels != null ||
        normalizedReadIds != null ||
        normalizedLastActive != null ||
        lockScreenQuickPayEnabled != null) {
      // Graceful compatibility when running against an older DLL that rejects
      // new optional fields via serde(deny_unknown_fields).
      _cachedSettingsPreferences = _cachedSettingsPreferences.copyWith(
        languageCode: normalizedLang,
        showDockLabels: showDockLabels,
        readNotificationIds: normalizedReadIds,
        lastActiveAtUnix: normalizedLastActive,
        lockScreenQuickPayEnabled: lockScreenQuickPayEnabled,
      );
      final Map<String, dynamic> legacyCmd = Map<String, dynamic>.of(cmd)
        ..remove('language_code')
        ..remove('show_dock_labels')
        ..remove('read_notification_ids')
        ..remove('last_active_at_unix')
        ..remove('lock_screen_quick_pay_enabled');
      if (legacyCmd.length > 1) {
        final Map<String, dynamic> legacyResp = _lib.dispatch(
          _handle,
          legacyCmd,
          'dart-ffi-settings-upd-legacy-${_cmdCounter++}',
        );
        if (legacyResp['status'] == 'ok') {
          final Map<String, dynamic>? dto =
              _tryDecodeJsonMap(legacyResp['message']);
          if (dto != null) {
            _cachedSettingsPreferences =
                SettingsPreferencesModel.fromJson(dto).copyWith(
              languageCode: _cachedSettingsPreferences.languageCode,
              showDockLabels: _cachedSettingsPreferences.showDockLabels,
              readNotificationIds:
                  _cachedSettingsPreferences.readNotificationIds,
              lastActiveAtUnix: _cachedSettingsPreferences.lastActiveAtUnix,
              lockScreenQuickPayEnabled:
                  _cachedSettingsPreferences.lockScreenQuickPayEnabled,
            );
          }
        }
      }
    }
    return _cachedSettingsPreferences;
  }

  @override
  SimpleActionResult changeSpendPin({
    required String currentPin,
    required String newPin,
    ProfileSlot slot = ProfileSlot.personal,
  }) {
    _ensureOpen();
    _guardNoNul(currentPin, 'currentPin');
    _guardNoNul(newPin, 'newPin');
    final String traceId = 'dart-ffi-change-pin-${_cmdCounter++}';
    Uint8List? cmdUtf8;
    final Map<String, dynamic> resp;
    try {
      cmdUtf8 = _buildSensitiveCommandUtf8Bytes(<String, Object?>{
        'command': 'change_spend_pin',
        'current_pin': currentPin,
        'new_pin': newPin,
        'slot': slot.wireName,
      });
      resp = _lib.dispatchUtf8Bytes(_handle, cmdUtf8, traceId);
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(cmdUtf8);
    }
    if (resp['status'] == 'ok') {
      return SimpleActionResult(
        success: true,
        message: slot == ProfileSlot.shop
            ? 'Shop Spend PIN updated securely.'
            : 'Spend PIN updated securely.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return SimpleActionResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  SimpleActionResult leaveActiveCommunity() {
    _ensureOpen();
    final String traceId = 'dart-ffi-leave-comm-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      const <String, dynamic>{'command': 'leave_active_community'},
      traceId,
    );
    if (resp['status'] == 'ok') {
      _clearCommunityScopedTownsquareAndChatCaches();
      _cachedCommunities.clear();
      _cachedActiveCommunity = null;
      _cachedActiveBlossomUrl = null;
      _cachedActiveCommunityRole = null;
      _cachedActiveCommunityRoles = null;
      _activeMemberRolesHydratedFromRust = false;
      _cachedSyncedProfiles.clear();
      _refreshProfileStateFromRust();
      return SimpleActionResult(
        success: true,
        message:
            'Left community cleanly. Your Bitcoin wallet and Permanent Kijiji Lightning Address remain yours.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return SimpleActionResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  SimpleActionResult resetDeviceToOnboarding({
    required bool confirmBackupAcknowledged,
    required String confirmWipePhrase,
    String? spendPin,
  }) {
    _ensureOpen();
    _guardNoNul(confirmWipePhrase, 'confirmWipePhrase');
    if (spendPin != null) {
      _guardNoNul(spendPin, 'spendPin');
    }
    final String traceId = 'dart-ffi-reset-device-${_cmdCounter++}';
    Uint8List? cmdUtf8;
    final Map<String, dynamic> resp;
    try {
      cmdUtf8 = _buildSensitiveCommandUtf8Bytes(<String, Object?>{
        'command': 'reset_device_to_onboarding',
        'confirm_backup_acknowledged': confirmBackupAcknowledged,
        'confirm_wipe_phrase': confirmWipePhrase,
        if (spendPin != null && spendPin.isNotEmpty) 'spend_pin': spendPin,
      });
      resp = _lib.dispatchUtf8Bytes(_handle, cmdUtf8, traceId);
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(cmdUtf8);
    }
    if (resp['status'] == 'ok') {
      _clearCommunityScopedTownsquareAndChatCaches();
      _clearSlice5Caches();
      _provisionedPubkey = null;
      _provisionedShopPubkey = null;
      _cachedActiveCommunity = null;
      _cachedCommunities.clear();
      _cachedActiveBlossomUrl = null;
      _cachedActiveCommunityRole = null;
      _cachedActiveCommunityRoles = null;
      _activeMemberRolesHydratedFromRust = false;
      _cachedSyncedProfiles.clear();
      _cachedSettingsPreferences = SettingsPreferencesModel.defaults;
      _cachedPublicBlossomServerUrl =
          AppRuntimeFacade.defaultPublicBlossomServerUrl;
      _cachedShowInternationalImages = true;
      // SEC-SA-02 / CR-A-01: Native Keystore MSK + vault wipe MUST be awaited strictly
      // AFTER `disposeAndDrain()` via `completeNativeDeviceResetStorageWipe()` (no fire-and-forget `.ignore()`).
      return SimpleActionResult(
        success: true,
        message: 'Device keys and local data wiped cleanly.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return SimpleActionResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  Future<bool> completeNativeDeviceResetStorageWipe() async {
    // SEC-SA-02 / CR-A-01: Intentionally omits `_ensureOpen()` so callers can execute
    // `await disposeAndDrain()` FIRST (closing SQLite DB/WAL cleanly) and then await
    // `completeNativeDeviceResetStorageWipe()` without Split-Brain brick or swallowed failure.
    _blossomCacheEpoch++;
    _blossomImageCache.clearAndZeroize();
    _inFlightBlossomImageFetches.clear();
    _listingPhotoCache.clearAndZeroize();
    if (isWebSurface) {
      return true;
    }
    final KeystoreVaultChannel vaultChannel =
        keystoreVaultChannelOverrideForTest ?? const KeystoreVaultChannel();
    return vaultChannel.wipeMasterStorageKey();
  }

  @override
  Future<AdminQrLoginPreview> resolveAdminQrLogin(String input) async {
    _ensureOpen();
    _guardNoNul(input, 'input');
    final String traceId = 'dart-ffi-admin-qr-resolve-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        <String, dynamic>{
          'command': 'resolve_admin_qr_login',
          'input': input,
        },
        traceId,
      );
      final Map<String, dynamic> dto = _parseOkJsonPayload(resp, traceId);
      final String? challengeId = _nonEmptyString(dto['challenge_id']);
      final String? sasCode = _nonEmptyString(dto['sas_code']);
      final String? relayOrigin = _nonEmptyString(dto['relay_origin']);
      final int expiresAtUnix = (dto['expires_at_unix'] as num?)?.toInt() ?? 0;
      if (challengeId == null || sasCode == null || relayOrigin == null) {
        return AdminQrLoginPreview(
          success: false,
          errorCode: 'KEYSTORE_UNAVAILABLE',
          message: 'Incomplete Admin Dashboard challenge response.',
          traceId: traceId,
        );
      }
      return AdminQrLoginPreview(
        success: true,
        challengeId: challengeId,
        sasCode: sasCode,
        relayOrigin: relayOrigin,
        expiresAtUnix: expiresAtUnix,
        message:
            'Confirm this 4-digit code matches your Admin Dashboard browser before approving.',
        traceId: traceId,
      );
    } on RuntimeCommandException catch (e) {
      return AdminQrLoginPreview(
        success: false,
        errorCode: e.errorCode,
        message: e.message,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return AdminQrLoginPreview(
        success: false,
        errorCode: 'RELAY_UNREACHABLE',
        message: 'Could not reach your community server to check that code.',
        traceId: traceId,
      );
    }
  }

  @override
  Future<AdminQrLoginResult> approveAdminQrLogin({
    required String challengeId,
    required String sasCode,
  }) async {
    _ensureOpen();
    _guardNoNul(challengeId, 'challengeId');
    _guardNoNul(sasCode, 'sasCode');
    final String traceId = 'dart-ffi-admin-qr-approve-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        <String, dynamic>{
          'command': 'approve_admin_qr_login',
          'challenge_id': challengeId,
          'sas_code': sasCode,
        },
        traceId,
      );
      final Map<String, dynamic> dto = _parseOkJsonPayload(resp, traceId);
      final bool approved = dto['approved'] == true;
      final int expiresAtUnix = (dto['expires_at_unix'] as num?)?.toInt() ?? 0;
      return AdminQrLoginResult(
        success: approved,
        approved: approved,
        expiresAtUnix: expiresAtUnix,
        message: approved
            ? 'Admin Dashboard sign-in approved. Return to your browser.'
            : 'Admin Dashboard sign-in could not be approved.',
        traceId: traceId,
      );
    } on RuntimeCommandException catch (e) {
      return AdminQrLoginResult(
        success: false,
        approved: false,
        errorCode: e.errorCode,
        message: e.message,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return AdminQrLoginResult(
        success: false,
        approved: false,
        errorCode: 'RELAY_UNREACHABLE',
        message: 'Could not reach your community server to approve sign-in.',
        traceId: traceId,
      );
    }
  }

  @override
  bool get canClaimMerchantShop {
    final Set<String> roles = loadActiveMemberRoles()
        .map((String r) => r.trim().toLowerCase())
        .where((String r) => r.isNotEmpty)
        .toSet();
    if (roles.isEmpty) return false;
    if (roles.every((String r) => r == 'tourist')) return false;
    final bool barredRole = roles.any(
      (String r) =>
          r == 'verified_merchant' ||
          r == 'merchant_owner' ||
          r == 'shop_manager' ||
          r == 'cashier_pos',
    );
    return !barredRole && !hasShopVault;
  }

  @override
  bool get canSignClassroomAdminRequests {
    final Set<String> roles = loadActiveMemberRoles()
        .map((String r) => r.trim().toLowerCase())
        .where((String r) => r.isNotEmpty)
        .toSet();
    return roles.contains('owner') ||
        roles.contains('board_admin') ||
        roles.contains('educator');
  }

  @override
  bool get canSignGovernanceAdminRequests {
    final Set<String> roles = loadActiveMemberRoles()
        .map((String r) => r.trim().toLowerCase())
        .where((String r) => r.isNotEmpty)
        .toSet();
    return roles.contains('owner') || roles.contains('board_admin');
  }

  static String _friendlyMerchantClaimErrorMessage(String code) {
    switch (code) {
      case 'MERCHANT_SHOP_ALREADY_CLAIMED':
        return 'This shop is already verified to an active Kijiji merchant.';
      case 'MERCHANT_CLAIM_ALREADY_PENDING':
        return 'You already have a shop verification request pending steward review.';
      case 'MERCHANT_CLAIM_RATE_LIMITED':
        return 'You have reached the 30-day limit for shop verification requests.';
      case 'RELAY_CHANNEL_ACL_DENIED':
        return 'Community membership is required to request shop verification.';
      default:
        return 'Could not submit your shop verification request right now.';
    }
  }

  @override
  Future<MerchantClaimSubmitResult> submitMerchantClaim({
    int? osmNodeId,
    required String shopName,
    String? shopCategory,
    required String landmarkLabel,
    String? stewardNote,
  }) async {
    _ensureOpen();
    _guardNoNul(shopName, 'shopName');
    if (shopCategory != null) _guardNoNul(shopCategory, 'shopCategory');
    _guardNoNul(landmarkLabel, 'landmarkLabel');
    if (stewardNote != null) _guardNoNul(stewardNote, 'stewardNote');
    final String traceId = 'dart-ffi-merchant-claim-submit-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        <String, dynamic>{
          'command': 'submit_merchant_claim',
          if (osmNodeId != null) 'osm_node_id': osmNodeId,
          'shop_name': shopName,
          if (shopCategory != null && shopCategory.trim().isNotEmpty)
            'shop_category': shopCategory.trim(),
          'landmark_label': landmarkLabel,
          if (stewardNote != null && stewardNote.trim().isNotEmpty)
            'steward_note': stewardNote.trim(),
        },
        traceId,
      );
      final Map<String, dynamic> dto = _parseOkJsonPayload(resp, traceId);
      final String? errCode = _nonEmptyString(dto['error_code']);
      if (errCode != null) {
        return MerchantClaimSubmitResult(
          success: false,
          errorCode: errCode,
          message: _friendlyMerchantClaimErrorMessage(errCode),
          traceId: traceId,
        );
      }
      final MerchantVerificationClaimModel? claim =
          MerchantVerificationClaimModel.fromJson(dto['claim']);
      if (claim == null) {
        return MerchantClaimSubmitResult(
          success: false,
          errorCode: 'RELAY_FAIL_CLOSED_MISCONFIGURED',
          message: 'Incomplete shop verification response from community server.',
          traceId: traceId,
        );
      }
      return MerchantClaimSubmitResult(
        success: true,
        claim: claim,
        message:
            'Verification request submitted. A community steward will confirm your ownership in person.',
        traceId: traceId,
      );
    } on RuntimeCommandException catch (e) {
      return MerchantClaimSubmitResult(
        success: false,
        errorCode: e.errorCode,
        message: e.message,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return MerchantClaimSubmitResult(
        success: false,
        errorCode: 'RELAY_UNREACHABLE',
        message: 'Could not reach your community server to submit your request.',
        traceId: traceId,
      );
    }
  }

  @override
  Future<MerchantVerificationClaimModel?> loadMyMerchantClaim() async {
    _ensureOpen();
    final String traceId = 'dart-ffi-merchant-claim-me-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        const <String, dynamic>{'command': 'load_my_merchant_claim'},
        traceId,
      );
      final Map<String, dynamic> dto = _parseOkJsonPayload(resp, traceId);
      final MerchantVerificationClaimModel? claim =
          MerchantVerificationClaimModel.fromJson(dto['claim']);
      _cachedMyMerchantClaim = claim;
      return claim;
    } on Object {
      return null;
    }
  }

  @override
  Future<MerchantClaimSubmitResult> withdrawMyMerchantClaim() async {
    _ensureOpen();
    final String traceId = 'dart-ffi-merchant-claim-withdraw-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        const <String, dynamic>{'command': 'withdraw_my_merchant_claim'},
        traceId,
      );
      final Map<String, dynamic> dto = _parseOkJsonPayload(resp, traceId);
      final MerchantVerificationClaimModel? claim =
          MerchantVerificationClaimModel.fromJson(dto['claim']);
      return MerchantClaimSubmitResult(
        success: claim != null,
        claim: claim,
        message: claim != null
            ? 'Your shop verification request has been withdrawn.'
            : 'No pending verification request to withdraw.',
        traceId: traceId,
      );
    } on RuntimeCommandException catch (e) {
      return MerchantClaimSubmitResult(
        success: false,
        errorCode: e.errorCode,
        message: e.message,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return MerchantClaimSubmitResult(
        success: false,
        errorCode: 'RELAY_UNREACHABLE',
        message: 'Could not reach your community server to withdraw your request.',
        traceId: traceId,
      );
    }
  }

  @override
  Future<List<PendingAdminSignRequestModel>> loadPendingAdminSignRequests() async {
    _ensureOpen();
    if (!canSignClassroomAdminRequests) {
      return const <PendingAdminSignRequestModel>[];
    }
    final String traceId = 'dart-ffi-admin-sign-pending-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        const <String, dynamic>{'command': 'load_pending_admin_sign_requests'},
        traceId,
      );
      final Map<String, dynamic> dto = _parseOkJsonPayload(resp, traceId);
      final Object? rawList = dto['requests'];
      if (rawList is! List<dynamic>) {
        return const <PendingAdminSignRequestModel>[];
      }
      final List<PendingAdminSignRequestModel> out =
          <PendingAdminSignRequestModel>[];
      for (final dynamic item in rawList) {
        final PendingAdminSignRequestModel? parsed =
            PendingAdminSignRequestModel.fromJson(item);
        if (parsed != null) {
          out.add(parsed);
        }
      }
      _cachedPendingAdminSignRequests
        ..clear()
        ..addAll(out);
      return List<PendingAdminSignRequestModel>.unmodifiable(out);
    } on Object {
      return const <PendingAdminSignRequestModel>[];
    }
  }

  @override
  Future<AdminSignCompleteResult> approveAndSignAdminRequest(
    PendingAdminSignRequestModel request,
  ) async {
    _ensureOpen();
    _guardNoNul(request.reqId, 'reqId');
    _guardNoNul(request.content, 'content');
    for (final List<String> tag in request.tags) {
      for (final String elem in tag) {
        _guardNoNul(elem, 'tags');
      }
    }
    final String traceId = 'dart-ffi-admin-sign-complete-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        <String, dynamic>{
          'command': 'approve_and_sign_admin_request',
          'req_id': request.reqId,
          'kind': request.kind,
          'tags': request.tags,
          'content': request.content,
        },
        traceId,
      );
      final Map<String, dynamic> dto = _parseOkJsonPayload(resp, traceId);
      final String status = _nonEmptyString(dto['status']) ?? '';
      final String? eventId = _nonEmptyString(dto['event_id']);
      final int kind = (dto['kind'] as num?)?.toInt() ?? request.kind;
      final bool ok = status == 'completed' && eventId != null;
      final int? deletedCount = (dto['deleted_count'] as num?)?.toInt();
      final List<String> deletedCoords =
          ((dto['deleted_coords'] as List<dynamic>?) ?? const <dynamic>[])
              .map((dynamic e) => e.toString())
              .where((String s) => s.isNotEmpty)
              .toList(growable: false);
      final List<String> deletedEventIds =
          ((dto['deleted_event_ids'] as List<dynamic>?) ?? const <dynamic>[])
              .map((dynamic e) => e.toString())
              .where((String s) => s.isNotEmpty)
              .toList(growable: false);
      return AdminSignCompleteResult(
        success: ok,
        reqId: _nonEmptyString(dto['req_id']) ?? request.reqId,
        status: status,
        eventId: eventId,
        kind: kind,
        dSlug: _nonEmptyString(dto['d_slug']) ?? request.dSlug,
        deletedCount: deletedCount,
        deletedCoords: List<String>.unmodifiable(deletedCoords),
        deletedEventIds: List<String>.unmodifiable(deletedEventIds),
        message: ok
            ? (kind == 5
                ? 'Permanently deleted from Classroom.'
                : 'Signed & published to Classroom!')
            : 'Could not complete Classroom signature.',
        traceId: traceId,
      );
    } on RuntimeCommandException catch (e) {
      return AdminSignCompleteResult(
        success: false,
        errorCode: e.errorCode,
        message: e.message,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return AdminSignCompleteResult(
        success: false,
        errorCode: 'RELAY_UNREACHABLE',
        message: 'Could not reach your community server to publish signature.',
        traceId: traceId,
      );
    }
  }

  @override
  Future<bool> submitTownsquareReportSignal({
    required String targetEventId,
    required String category,
  }) async {
    _ensureOpen();
    if (isActiveMemberTourist) {
      return false;
    }
    final String cleanTarget = targetEventId.trim().toLowerCase();
    final String cleanCat = category.trim().toLowerCase();
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(cleanTarget) ||
        cleanCat.isEmpty) {
      return false;
    }
    _guardNoNul(cleanTarget, 'targetEventId');
    _guardNoNul(cleanCat, 'category');
    final String traceId = 'dart-ffi-ts-report-signal-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        <String, dynamic>{
          'command': 'submit_townsquare_report_signal',
          'target_event_id': cleanTarget,
          'category': cleanCat,
        },
        traceId,
      );
      return resp['status'] == 'ok';
    } on Object {
      // Strictly best-effort: never fails or surfaces errors over the primary E2EE NIP-59 report!
      return false;
    }
  }

  @override
  Future<List<PendingAdminSignRequestModel>>
      loadPendingGovernanceSignRequests() async {
    _ensureOpen();
    if (!canSignGovernanceAdminRequests) {
      return const <PendingAdminSignRequestModel>[];
    }
    final String traceId = 'dart-ffi-gov-sign-pending-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        const <String, dynamic>{
          'command': 'load_pending_governance_sign_requests',
        },
        traceId,
      );
      final Map<String, dynamic> dto = _parseOkJsonPayload(resp, traceId);
      final Object? rawList = dto['requests'];
      if (rawList is! List<dynamic>) {
        return const <PendingAdminSignRequestModel>[];
      }
      final List<PendingAdminSignRequestModel> out =
          <PendingAdminSignRequestModel>[];
      for (final dynamic item in rawList) {
        final PendingAdminSignRequestModel? parsed =
            PendingAdminSignRequestModel.fromGovernanceJson(item);
        if (parsed != null) {
          out.add(parsed);
        }
      }
      return List<PendingAdminSignRequestModel>.unmodifiable(out);
    } on Object {
      return const <PendingAdminSignRequestModel>[];
    }
  }

  @override
  Future<AdminSignCompleteResult> approveAndSignGovernanceRequest(
    PendingAdminSignRequestModel request,
  ) async {
    _ensureOpen();
    _guardNoNul(request.reqId, 'reqId');
    _guardNoNul(request.content, 'content');
    for (final List<String> tag in request.tags) {
      for (final String elem in tag) {
        _guardNoNul(elem, 'tags');
      }
    }
    final String traceId = 'dart-ffi-gov-sign-complete-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        <String, dynamic>{
          'command': 'approve_and_sign_governance_request',
          'req_id': request.reqId,
          'kind': request.kind,
          'tags': request.tags,
          'content': request.content,
        },
        traceId,
      );
      final Map<String, dynamic> dto = _parseOkJsonPayload(resp, traceId);
      final String status = _nonEmptyString(dto['status']) ?? '';
      final String? eventId = _nonEmptyString(dto['event_id']);
      final bool ok = status == 'completed' && eventId != null;
      return AdminSignCompleteResult(
        success: ok,
        reqId: _nonEmptyString(dto['req_id']) ?? request.reqId,
        status: status,
        eventId: eventId,
        kind: (dto['kind'] as num?)?.toInt() ?? request.kind,
        dSlug: _nonEmptyString(dto['target_slug']) ?? request.targetSlug,
        message: ok
            ? (request.isAnnouncement
                ? 'Announcement signed & published!'
                : 'Community group signed & published!')
            : 'Could not complete governance signature.',
        traceId: traceId,
      );
    } on RuntimeCommandException catch (e) {
      return AdminSignCompleteResult(
        success: false,
        errorCode: e.errorCode,
        message: e.message,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return AdminSignCompleteResult(
        success: false,
        errorCode: 'RELAY_UNREACHABLE',
        message: 'Could not reach your community server to publish signature.',
        traceId: traceId,
      );
    }
  }

  @override
  SafeDiagnosticsResult buildSafeDiagnostics({
    String appVersion = '0.5.0-beta',
    String platform = 'client',
    String? lastTraceId,
  }) {
    _ensureOpen();
    _guardNoNul(appVersion, 'appVersion');
    _guardNoNul(platform, 'platform');
    if (lastTraceId != null) _guardNoNul(lastTraceId, 'lastTraceId');
    final String traceId = 'dart-ffi-diag-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'build_safe_diagnostics',
        'app_version': appVersion,
        'platform': platform,
        if (lastTraceId != null && lastTraceId.trim().isNotEmpty)
          'last_trace_id': lastTraceId.trim(),
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      return SafeDiagnosticsResult(
        success: true,
        diagnosticsText: _nonEmptyString(dto?['diagnostics_text']) ??
            (resp['message'] as String? ?? '').trim(),
        redactionVerified: (dto?['redaction_verified'] as bool?) ?? true,
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return SafeDiagnosticsResult(
      success: false,
      errorCode: err.code,
      diagnosticsText: '',
      redactionVerified: false,
      traceId: err.traceId ?? traceId,
    );
  }

  // ---- Sprint J Wave 1 Commands (`ADR-0006` §19 Amendment 12, `0` New C-ABI Exports) ----

  @override
  bool isAuthoritativeMerchantOnly(UserProfileModel profile) {
    if (profile.isVerifiedMerchant) return true;
    final String pkLower = profile.pubkey.trim().toLowerCase();
    if (pkLower.isNotEmpty) {
      if (_cachedHasShopVault &&
          _hasCachedMerchantOrStaffRole() &&
          _cachedShopProfile != null &&
          _cachedShopProfile!.pubkey.trim().toLowerCase() == pkLower) {
        return true;
      }
      if (_isPubkeyCorroboratedVerifiedMerchant(pkLower)) {
        return true;
      }
    }
    return AppRuntimeFacade.isAuthoritativeMerchantOnlyProfile(profile);
  }

  @override
  bool get canIssueAdminRemoteInvites {
    final Set<String> roles = loadActiveMemberRoles()
        .map((String r) => r.trim().toLowerCase())
        .where((String r) => r.isNotEmpty)
        .toSet();
    return roles.contains('owner') ||
        roles.contains('board_admin') ||
        roles.contains('moderator');
  }

  @override
  List<String> get grantableAdminInviteRoles {
    final Set<String> roles = loadActiveMemberRoles()
        .map((String r) => r.trim().toLowerCase())
        .where((String r) => r.isNotEmpty)
        .toSet();
    if (roles.contains('owner') || roles.contains('board_admin')) {
      return const <String>[
        'neighbor',
        'probation_member',
        'educator',
        'program_member',
        'verified_merchant',
      ];
    }
    if (roles.contains('moderator')) {
      return const <String>['neighbor', 'probation_member'];
    }
    return const <String>[];
  }

  @override
  Future<AdminRemoteInviteResult> issueAdminRemoteInvite({
    required String targetRole,
    required int ttlSeconds,
    int maxUses = 1,
  }) async {
    _ensureOpen();
    _guardNoNul(targetRole, 'targetRole');
    final String traceId = 'dart-ffi-admin-inv-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        <String, dynamic>{
          'command': 'issue_admin_remote_invite',
          'target_role': targetRole.trim().toLowerCase(),
          'ttl_seconds': ttlSeconds,
          'max_uses': maxUses,
        },
        traceId,
      );
      final Map<String, dynamic> dto = _parseOkJsonPayload(resp, traceId);
      return AdminRemoteInviteResult(
        success: true,
        inviteCode: _nonEmptyString(dto['invite_code']),
        inviteUri: _nonEmptyString(dto['invite_uri']),
        targetRole: _nonEmptyString(dto['target_role']) ?? targetRole,
        expiresAtUnix: (dto['expires_at_unix'] as num?)?.toInt() ?? 0,
        maxUses: (dto['max_uses'] as num?)?.toInt() ?? maxUses,
        message: 'Admin invite code generated.',
        traceId: traceId,
      );
    } on RuntimeCommandException catch (e) {
      return AdminRemoteInviteResult(
        success: false,
        errorCode: e.errorCode,
        message: e.message,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return AdminRemoteInviteResult(
        success: false,
        errorCode: 'RELAY_UNREACHABLE',
        message: 'Could not reach your community server to generate an invite code.',
        traceId: traceId,
      );
    }
  }

  @override
  Future<CommunityMemberDirectoryResult> loadCommunityMemberDirectory() async {
    _ensureOpen();
    final String traceId = 'dart-ffi-member-dir-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        const <String, dynamic>{'command': 'load_community_member_directory'},
        traceId,
      );
      final Map<String, dynamic> dto = _parseOkJsonPayload(resp, traceId);
      final List<CommunityMemberEntry> members = <CommunityMemberEntry>[];
      final Object? rawList = dto['members'];
      if (rawList is List<dynamic>) {
        for (final dynamic item in rawList) {
          final CommunityMemberEntry? entry = CommunityMemberEntry.fromJson(item);
          if (entry != null) members.add(entry);
        }
      }
      return CommunityMemberDirectoryResult(
        success: true,
        communityName: _nonEmptyString(dto['community_name']) ??
            (_cachedActiveCommunity?.name ?? 'Community'),
        members: List<CommunityMemberEntry>.unmodifiable(members),
        traceId: traceId,
      );
    } on RuntimeCommandException catch (e) {
      return CommunityMemberDirectoryResult(
        success: false,
        communityName: _cachedActiveCommunity?.name ?? 'Community',
        members: const <CommunityMemberEntry>[],
        errorCode: e.errorCode,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return CommunityMemberDirectoryResult(
        success: false,
        communityName: _cachedActiveCommunity?.name ?? 'Community',
        members: const <CommunityMemberEntry>[],
        errorCode: 'RELAY_UNREACHABLE',
        traceId: traceId,
      );
    }
  }

  @override
  Future<AppUpdateCheckResult> checkAppUpdate({
    required String currentVersion,
    required int currentBuildNumber,
    bool forceRefresh = false,
  }) async {
    _ensureOpen();
    _guardNoNul(currentVersion, 'currentVersion');
    final String traceId = 'dart-ffi-update-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        <String, dynamic>{
          'command': 'check_app_update',
          'current_version': currentVersion.trim(),
          'current_build_number': currentBuildNumber,
          'force_refresh': forceRefresh,
        },
        traceId,
      );
      final Map<String, dynamic> dto = _parseOkJsonPayload(resp, traceId);
      return AppUpdateCheckResult.fromJson(dto, traceId: traceId);
    } on RuntimeCommandException catch (e) {
      return AppUpdateCheckResult(
        success: false,
        errorCode: e.errorCode,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return AppUpdateCheckResult(
        success: false,
        errorCode: 'RELAY_UNREACHABLE',
        traceId: traceId,
      );
    }
  }

  @override
  Future<WalletOnlyRestoreResult> restoreWalletOnlyFromMnemonic({
    required Uint8List mnemonicBytes,
    required Uint8List spendPinBytes,
  }) async {
    _ensureOpen();
    final String traceId = 'dart-ffi-wallet-only-${_cmdCounter++}';
    if (isWebSurface) {
      AppRuntimeFacade.zeroizeByteBuffer(mnemonicBytes);
      AppRuntimeFacade.zeroizeByteBuffer(spendPinBytes);
      return WalletOnlyRestoreResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Wallet recovery is only supported on the mobile app.',
        traceId: traceId,
      );
    }
    Uint8List? cmdUtf8;
    try {
      cmdUtf8 = _buildRestoreWalletOnlyUtf8Bytes(
        spendPinBytes: spendPinBytes,
        mnemonicBytes: mnemonicBytes,
      );
      final Map<String, dynamic> resp = await _dispatchAsyncUtf8Bytes(
        cmdUtf8,
        traceId,
      );
      final Map<String, dynamic> dto = _parseOkJsonPayload(resp, traceId);
      final String? pubkeyHex = _nonEmptyString(dto['pubkey_hex']);
      if (pubkeyHex != null) {
        _provisionedPubkey = pubkeyHex;
      }
      applyCompileTimeSparkApiKeyIfNeeded(this);
      try {
        _refreshProfileStateFromRust();
      } on Object {
        // Non-fatal; next frame refreshes profile state.
      }
      return WalletOnlyRestoreResult(
        success: true,
        message: 'Bitcoin wallet restored with a fresh Kijiji profile.',
        pubkeyHex: pubkeyHex,
        npub: _nonEmptyString(dto['npub']),
        walletBackupState:
            _nonEmptyString(dto['wallet_backup_state']) ?? 'active',
        nostrBackupConfirmed: dto['nostr_backup_confirmed'] == true,
        hasPersonalVault: dto['has_personal_vault'] == true,
        walletOnlyRestore: dto['wallet_only_restore'] != false,
        traceId: traceId,
      );
    } on RuntimeCommandException catch (e) {
      return WalletOnlyRestoreResult(
        success: false,
        errorCode: e.errorCode,
        message: e.message,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return WalletOnlyRestoreResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Could not restore wallet right now. Please try again.',
        traceId: traceId,
      );
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(mnemonicBytes);
      AppRuntimeFacade.zeroizeByteBuffer(spendPinBytes);
      AppRuntimeFacade.zeroizeByteBuffer(cmdUtf8);
    }
  }

  @override
  Future<RecoveryMnemonicRevealResult> revealRecoveryMnemonic({
    ProfileSlot slot = ProfileSlot.personal,
    required Uint8List spendPinBytes,
  }) async {
    _ensureOpen();
    final String traceId = 'dart-ffi-reveal-mnemonic-${_cmdCounter++}';
    if (isWebSurface) {
      AppRuntimeFacade.zeroizeByteBuffer(spendPinBytes);
      return RecoveryMnemonicRevealResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Recovery words are stored only on your mobile device.',
        traceId: traceId,
      );
    }
    Uint8List? cmdUtf8;
    try {
      cmdUtf8 = _buildSinglePinCommandUtf8Bytes(
        command: 'reveal_recovery_mnemonic',
        pinBytes: spendPinBytes,
        slotWire: slot.wireName,
      );
      final Map<String, dynamic> resp = await _dispatchAsyncUtf8Bytes(
        cmdUtf8,
        traceId,
      );
      final Map<String, dynamic> dto = _parseOkJsonPayload(resp, traceId);
      final List<String> words = (dto['words'] is List<dynamic>)
          ? (dto['words'] as List<dynamic>)
              .map((dynamic w) => w.toString().trim())
              .where((String w) => w.isNotEmpty)
              .toList(growable: false)
          : const <String>[];
      if (words.length != 12) {
        return RecoveryMnemonicRevealResult(
          success: false,
          errorCode: 'KEYSTORE_UNAVAILABLE',
          message: 'Recovery words could not be loaded.',
          traceId: traceId,
        );
      }
      return RecoveryMnemonicRevealResult(
        success: true,
        message: 'Recovery words loaded.',
        words: words,
        traceId: traceId,
      );
    } on RuntimeCommandException catch (e) {
      return RecoveryMnemonicRevealResult(
        success: false,
        errorCode: e.errorCode,
        message: e.message,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return RecoveryMnemonicRevealResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Could not verify your Spend PIN.',
        traceId: traceId,
      );
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(spendPinBytes);
      AppRuntimeFacade.zeroizeByteBuffer(cmdUtf8);
    }
  }

  @override
  Future<TownsquareEngagementHydrationResult> hydrateTownsquareEngagement({
    required TownsquareScope scope,
    required List<String> eventIds,
    List<String> quotedEventIds = const <String>[],
  }) async {
    _ensureOpen();
    final String traceId = 'dart-ffi-ts-hydrate-${_cmdCounter++}';
    final String scopeWire = scope == TownsquareScope.international
        ? 'public_international'
        : 'local_community';
    final List<String> cleanIds = eventIds
        .map((String s) => s.trim().toLowerCase())
        .where((String s) => RegExp(r'^[0-9a-f]{64}$').hasMatch(s))
        .take(40)
        .toList(growable: false);
    final List<String> cleanQuoted = quotedEventIds
        .map((String s) => s.trim().toLowerCase())
        .where((String s) => RegExp(r'^[0-9a-f]{64}$').hasMatch(s))
        .take(20)
        .toList(growable: false);
    if (cleanIds.isEmpty && cleanQuoted.isEmpty) {
      return TownsquareEngagementHydrationResult(
        success: true,
        scope: scopeWire,
        traceId: traceId,
      );
    }
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        <String, dynamic>{
          'command': 'hydrate_townsquare_engagement',
          'scope': scopeWire,
          'event_ids': cleanIds,
          'quoted_event_ids': cleanQuoted,
        },
        traceId,
      );
      final Map<String, dynamic> dto = _parseOkJsonPayload(resp, traceId);
      final Map<String, TownsquareNoteEngagement> engagement =
          <String, TownsquareNoteEngagement>{};
      final Object? rawEng = dto['engagement'];
      if (rawEng is Map<Object?, Object?>) {
        for (final MapEntry<Object?, Object?> e in rawEng.entries) {
          final String id = (e.key ?? '').toString().trim().toLowerCase();
          final Map<String, dynamic>? m = _tryDecodeJsonMap(e.value);
          if (id.isNotEmpty && m != null) {
            engagement[id] = TownsquareNoteEngagement.fromJson(m);
          }
        }
      }
      final Map<String, QuotedNotePreview> quoted =
          <String, QuotedNotePreview>{};
      final Object? rawQuoted = dto['quoted_notes'];
      if (rawQuoted is Map<Object?, Object?>) {
        for (final MapEntry<Object?, Object?> e in rawQuoted.entries) {
          final String id = (e.key ?? '').toString().trim().toLowerCase();
          final QuotedNotePreview? preview = QuotedNotePreview.fromJson(e.value);
          if (id.isNotEmpty && preview != null) {
            quoted[id] = preview;
          }
        }
      }
      return TownsquareEngagementHydrationResult(
        success: true,
        scope: _nonEmptyString(dto['scope']) ?? scopeWire,
        engagement:
            Map<String, TownsquareNoteEngagement>.unmodifiable(engagement),
        quotedNotes: Map<String, QuotedNotePreview>.unmodifiable(quoted),
        traceId: traceId,
      );
    } on RuntimeCommandException catch (e) {
      return TownsquareEngagementHydrationResult(
        success: false,
        scope: scopeWire,
        errorCode: e.errorCode,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return TownsquareEngagementHydrationResult(
        success: false,
        scope: scopeWire,
        errorCode: 'RELAY_UNREACHABLE',
        traceId: traceId,
      );
    }
  }

  @override
  Future<BitcoinRateHistoryResult> loadBitcoinRateHistory({
    required String currency,
    required String timeframe,
    bool forceRefresh = false,
  }) async {
    _ensureOpen();
    _guardNoNul(currency, 'currency');
    _guardNoNul(timeframe, 'timeframe');
    final String traceId = 'dart-ffi-rate-hist-${_cmdCounter++}';
    final String cleanCur = currency.trim().toUpperCase();
    final String cleanTf = timeframe.trim().toLowerCase();
    if (_cachedFiatDisplaySuppressedByUser || cleanCur == 'SATS_ONLY') {
      return BitcoinRateHistoryResult(
        success: true,
        currency: 'SATS_ONLY',
        timeframe: cleanTf,
        suppressedSatsOnly: true,
        traceId: traceId,
      );
    }
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        <String, dynamic>{
          'command': 'load_bitcoin_rate_history',
          'currency': cleanCur,
          'timeframe': cleanTf,
          'force_refresh': forceRefresh,
        },
        traceId,
      );
      final Map<String, dynamic> dto = _parseOkJsonPayload(resp, traceId);
      final List<RateHistoryPoint> points = <RateHistoryPoint>[];
      final Object? rawPoints = dto['points'] ?? dto['series'] ?? dto['rate_history'];
      if (rawPoints is List<dynamic>) {
        for (final dynamic entry in rawPoints) {
          final Map<String, dynamic>? m = _tryDecodeJsonMap(entry);
          if (m == null) continue;
          final int ts = (m['timestamp_unix'] as num?)?.toInt() ?? 0;
          final int satsX100 =
              (m['sats_per_fiat_major_x100'] as num?)?.toInt() ?? 0;
          if (ts > 0 && satsX100 > 0) {
            points.add(
              RateHistoryPoint(
                timestampUnix: ts,
                satsPerFiatMajorX100: satsX100,
              ),
            );
          }
        }
      }
      final String resolvedCur = _nonEmptyString(dto['currency']) ?? cleanCur;
      return BitcoinRateHistoryResult(
        success: true,
        currency: resolvedCur,
        timeframe: _nonEmptyString(dto['timeframe']) ?? cleanTf,
        points: List<RateHistoryPoint>.unmodifiable(points),
        deltaBps: (dto['delta_bps'] as num?)?.toInt(),
        isOfflineFallback: dto['is_offline_fallback'] == true,
        suppressedSatsOnly: dto['suppressed_sats_only'] == true ||
            resolvedCur.trim().toUpperCase() == 'SATS_ONLY',
        traceId: traceId,
      );
    } on RuntimeCommandException catch (e) {
      return BitcoinRateHistoryResult(
        success: false,
        currency: cleanCur,
        timeframe: cleanTf,
        isOfflineFallback: true,
        errorCode: e.errorCode,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return BitcoinRateHistoryResult(
        success: false,
        currency: cleanCur,
        timeframe: cleanTf,
        isOfflineFallback: true,
        errorCode: 'RELAY_UNREACHABLE',
        traceId: traceId,
      );
    }
  }

  @override
  WalletOperationResult provisionShopWallet(String initialShopPin) {
    _ensureOpen();
    final String traceId = 'dart-ffi-shop-prov-${_cmdCounter++}';
    if (isWebSurface) {
      return WalletOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Shop wallet setup requires the mobile app.',
        traceId: traceId,
      );
    }
    if (!isValidSpendPinFormat(initialShopPin)) {
      return WalletOperationResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Choose a Shop Spend PIN between 4 and 12 digits.',
        traceId: traceId,
      );
    }
    final Map<String, dynamic> resp = provisionShopAccount(
      initialShopPin,
      traceId: traceId,
    );
    if (resp['status'] == 'ok') {
      try {
        _refreshProfileStateFromRust();
      } on Object {
        // Non-fatal; next frame refreshes profile state.
      }
      return WalletOperationResult(
        success: true,
        invoiceOrReceipt: resp['message']?.toString(),
        message: 'Shop Wallet created cleanly.',
        traceId: traceId,
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return WalletOperationResult(
      success: false,
      errorCode: err.code,
      message: err.message,
      traceId: err.traceId ?? traceId,
    );
  }

  @override
  Future<OutboxInspectResult> inspectOutboxQueue() async {
    _ensureOpen();
    final String traceId = 'dart-ffi-outbox-inspect-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        const <String, dynamic>{'command': 'inspect_outbox_queue'},
        traceId,
      );
      final Map<String, dynamic> dto = _parseOkJsonPayload(resp, traceId);
      final List<OutboxQueueItem> items = <OutboxQueueItem>[];
      final Object? rawItems = dto['items'] ?? dto['outbox_items'];
      if (rawItems is List<dynamic>) {
        for (final dynamic entry in rawItems) {
          final OutboxQueueItem? parsed = OutboxQueueItem.fromJson(entry);
          if (parsed != null) items.add(parsed);
        }
      }
      return OutboxInspectResult(
        success: true,
        items: List<OutboxQueueItem>.unmodifiable(items),
        traceId: traceId,
      );
    } on RuntimeCommandException catch (e) {
      return OutboxInspectResult(
        success: false,
        errorCode: e.errorCode,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return OutboxInspectResult(
        success: false,
        errorCode: 'RELAY_UNREACHABLE',
        traceId: traceId,
      );
    }
  }

  @override
  Future<SimpleActionResult> clearOutboxItem(String outboxId) async {
    _ensureOpen();
    _guardNoNul(outboxId, 'outboxId');
    final String traceId = 'dart-ffi-outbox-clear-${_cmdCounter++}';
    try {
      await _dispatchAsyncJsonCommand(
        <String, dynamic>{
          'command': 'clear_outbox_item',
          'outbox_id': outboxId.trim(),
        },
        traceId,
      );
      return SimpleActionResult(
        success: true,
        message: 'Queued item cleared.',
        traceId: traceId,
      );
    } on RuntimeCommandException catch (e) {
      return SimpleActionResult(
        success: false,
        errorCode: e.errorCode,
        message: e.message,
        traceId: e.traceId ?? traceId,
      );
    } on Object {
      return SimpleActionResult(
        success: false,
        errorCode: 'RELAY_UNREACHABLE',
        message: 'Could not clear queued item right now.',
        traceId: traceId,
      );
    }
  }

  static LockedQuickInvoiceResult _parseLockedQuickInvoiceResponse(
    Map<String, dynamic> resp, {
    required int fallbackAmountSats,
    required String traceId,
  }) {
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      final String bolt11 = (dto?['bolt11'] ?? '').toString().trim();
      final String? rawVerify = dto?['verify_url']?.toString().trim();
      final int amt =
          (dto?['amount_sats'] as num?)?.toInt() ?? fallbackAmountSats;
      if (bolt11.isNotEmpty) {
        return LockedQuickInvoiceResult(
          success: true,
          bolt11: bolt11,
          verifyUrl: (rawVerify != null && rawVerify.isNotEmpty)
              ? rawVerify
              : null,
          amountSats: amt > 0 ? amt : fallbackAmountSats,
        );
      }
      return const LockedQuickInvoiceResult(
        success: false,
        errorCode: 'WALLET_OFFLINE',
        message: 'Could not create Lightning invoice right now.',
      );
    }
    final ({
      String code,
      String message,
      String? traceId,
      String? pendingConfirmTargetSha256,
    }) err = _extractError(resp);
    return LockedQuickInvoiceResult(
      success: false,
      errorCode: err.code,
      message: err.message,
    );
  }

  static bool _parseLockedVerifyResponse(Map<String, dynamic> resp) {
    if (resp['status'] != 'ok') {
      return false;
    }
    final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
    return dto?['settled'] == true;
  }

  /// Sprint N: Opens a strictly ephemeral **zero-vault** native Rust runtime
  /// (`pca_runtime_new(0)`, ZERO `configureNativeStorage`, ZERO SQLite/seeds)
  /// inside a background [Isolate], dispatches a single JSON command, and drops
  /// the handle unconditionally inside `finally`.
  static Future<Map<String, dynamic>> dispatchEphemeralZeroVaultCommand({
    required String dynamicLibraryPath,
    required Map<String, dynamic> command,
    required String traceId,
  }) {
    return Isolate.run<Map<String, dynamic>>(() {
      final DynamicLibrary dylib = DynamicLibrary.open(dynamicLibraryPath);
      final RustAppRuntimeLibrary lib = RustAppRuntimeLibrary(dylib);
      final Pointer<Void> handle = lib.newProduction(isWeb: false);
      try {
        return lib.dispatch(handle, command, traceId);
      } finally {
        lib.dropHandle(handle);
      }
    });
  }

  /// Sprint N: Zero-vault SSRF-pinned LNURL-pay invoice request runnable while locked.
  static Future<LockedQuickInvoiceResult> requestLockedLnurlInvoiceZeroVault({
    required String dynamicLibraryPath,
    required String lud16,
    required int amountSats,
  }) async {
    final String cleanLud16 = lud16.trim().toLowerCase();
    if (cleanLud16.isEmpty ||
        cleanLud16.contains('\u0000') ||
        amountSats <= 0) {
      return const LockedQuickInvoiceResult(
        success: false,
        errorCode: 'WALLET_INVALID_PAYMENT_TARGET',
        message: 'Invalid Lightning address or amount.',
      );
    }
    final String traceId =
        'dart-ffi-locked-lnurl-inv-${DateTime.now().microsecondsSinceEpoch}';
    try {
      final Map<String, dynamic> resp = await dispatchEphemeralZeroVaultCommand(
        dynamicLibraryPath: dynamicLibraryPath,
        command: <String, dynamic>{
          'command': 'request_locked_lnurl_invoice',
          'lud16': cleanLud16,
          'amount_sats': amountSats,
        },
        traceId: traceId,
      );
      return _parseLockedQuickInvoiceResponse(
        resp,
        fallbackAmountSats: amountSats,
        traceId: traceId,
      );
    } on Object {
      return const LockedQuickInvoiceResult(
        success: false,
        errorCode: 'WALLET_OFFLINE',
        message: 'Could not reach Lightning address right now.',
      );
    }
  }

  /// Sprint N: Zero-vault SSRF-pinned LUD-21 payment poll runnable while locked.
  static Future<bool> verifyLockedLnurlPaymentZeroVault({
    required String dynamicLibraryPath,
    required String verifyUrl,
  }) async {
    final String cleanUrl = verifyUrl.trim();
    if (cleanUrl.isEmpty || cleanUrl.contains('\u0000')) {
      return false;
    }
    final String traceId =
        'dart-ffi-locked-lnurl-vfy-${DateTime.now().microsecondsSinceEpoch}';
    try {
      final Map<String, dynamic> resp = await dispatchEphemeralZeroVaultCommand(
        dynamicLibraryPath: dynamicLibraryPath,
        command: <String, dynamic>{
          'command': 'verify_locked_lnurl_payment',
          'verify_url': cleanUrl,
        },
        traceId: traceId,
      );
      return _parseLockedVerifyResponse(resp);
    } on Object {
      return false;
    }
  }

  @override
  Future<LockedQuickInvoiceResult> requestLockedLnurlInvoice({
    required String lud16,
    required int amountSats,
  }) async {
    _ensureOpen();
    _guardNoNul(lud16, 'lud16');
    final String cleanLud16 = lud16.trim().toLowerCase();
    if (cleanLud16.isEmpty || amountSats <= 0) {
      return const LockedQuickInvoiceResult(
        success: false,
        errorCode: 'WALLET_INVALID_PAYMENT_TARGET',
        message: 'Invalid Lightning address or amount.',
      );
    }
    final String traceId = 'dart-ffi-locked-lnurl-inv-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        <String, dynamic>{
          'command': 'request_locked_lnurl_invoice',
          'lud16': cleanLud16,
          'amount_sats': amountSats,
        },
        traceId,
      );
      return _parseLockedQuickInvoiceResponse(
        resp,
        fallbackAmountSats: amountSats,
        traceId: traceId,
      );
    } on RuntimeCommandException catch (e) {
      return LockedQuickInvoiceResult(
        success: false,
        errorCode: e.errorCode,
        message: e.message,
      );
    } on Object {
      return const LockedQuickInvoiceResult(
        success: false,
        errorCode: 'WALLET_OFFLINE',
        message: 'Could not reach Lightning address right now.',
      );
    }
  }

  @override
  Future<bool> verifyLockedLnurlPayment({
    required String verifyUrl,
  }) async {
    _ensureOpen();
    _guardNoNul(verifyUrl, 'verifyUrl');
    final String cleanUrl = verifyUrl.trim();
    if (cleanUrl.isEmpty) {
      return false;
    }
    final String traceId = 'dart-ffi-locked-lnurl-vfy-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        <String, dynamic>{
          'command': 'verify_locked_lnurl_payment',
          'verify_url': cleanUrl,
        },
        traceId,
      );
      return _parseLockedVerifyResponse(resp);
    } on Object {
      return false;
    }
  }

  @override
  bool setBalanceDisplayInFiat(bool displayInFiat) {
    _ensureOpen();
    final String traceId = 'dart-ffi-balance-unit-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'set_balance_display_in_fiat',
        'display_in_fiat': displayInFiat,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
      if (dto != null && dto['balance_display_in_fiat'] is bool) {
        _cachedBalanceDisplayInFiat = dto['balance_display_in_fiat'] as bool;
      } else {
        _cachedBalanceDisplayInFiat = displayInFiat;
      }
      return _cachedBalanceDisplayInFiat;
    }
    // Fail closed without mutating cached Rust state when Rust rejects the command
    // (e.g. Web companion or uninitialized vault).
    return _cachedBalanceDisplayInFiat;
  }

  @override
  Future<LnurlPayPreviewResult> resolveLnurlPayPreview(String target) async {
    _ensureOpen();
    _guardNoNul(target, 'target');
    final String trimmed = target.trim();
    if (trimmed.isEmpty) {
      return const LnurlPayPreviewResult(
        success: false,
        errorCode: 'WALLET_INVALID_PAYMENT_TARGET',
      );
    }
    final String traceId = 'dart-ffi-lnurl-preview-${_cmdCounter++}';
    try {
      final Map<String, dynamic> resp = await _dispatchAsyncJsonCommand(
        <String, dynamic>{
          'command': 'resolve_lnurl_pay_preview',
          'target': trimmed,
        },
        traceId,
      );
      if (resp['status'] == 'ok') {
        final Map<String, dynamic>? dto = _tryDecodeJsonMap(resp['message']);
        final String? canonical = dto?['canonical_lud16']?.toString().trim();
        final int minSats =
            (dto?['min_sendable_sats'] as num?)?.toInt() ?? 0;
        final int maxSats =
            (dto?['max_sendable_sats'] as num?)?.toInt() ?? 0;
        final int? fixedSats =
            (dto?['fixed_amount_sats'] as num?)?.toInt();
        final String? desc = dto?['description']?.toString().trim();
        return LnurlPayPreviewResult(
          success: true,
          canonicalLud16: (canonical != null && canonical.isNotEmpty)
              ? canonical
              : extractLud16FromLnurlTarget(trimmed),
          minSendableSats: minSats,
          maxSendableSats: maxSats,
          fixedAmountSats:
              fixedSats != null && fixedSats > 0 ? fixedSats : null,
          description: (desc != null && desc.isNotEmpty) ? desc : null,
        );
      }
      final ({
        String code,
        String message,
        String? traceId,
        String? pendingConfirmTargetSha256,
      }) err = _extractError(resp);
      return LnurlPayPreviewResult(
        success: false,
        canonicalLud16: extractLud16FromLnurlTarget(trimmed),
        errorCode: err.code,
      );
    } on RuntimeCommandException catch (e) {
      return LnurlPayPreviewResult(
        success: false,
        canonicalLud16: extractLud16FromLnurlTarget(trimmed),
        errorCode: e.errorCode,
      );
    } on Object {
      return LnurlPayPreviewResult(
        success: false,
        canonicalLud16: extractLud16FromLnurlTarget(trimmed),
        errorCode: 'WALLET_OFFLINE',
      );
    }
  }
}
