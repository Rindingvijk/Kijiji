/// Tier-2 Live Rust `cdylib` (`crates/app-runtime`) FFI Implementation of `AppRuntimeFacade`.
///
/// Strictly localized inside Tier-2 `lib/application/**` so Tier-3 `lib/presentation/**`
/// retains ZERO direct `dart:ffi` or Tier-1 security imports (`DAG-03`).
///
/// Every native custody, Decision A2 backup quiz, Spend PIN, Spark receive invoice,
/// Spark/Lightning/L1 outbound payment, duplicate guard (`NEG-07`), and session wipe
/// executes inside compiled Rust `crates/app-runtime` + `crates/core-custody` +
/// `crates/adapter-wallet-spark`.

import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:flutter/foundation.dart' show visibleForTesting;

import '../core/security/security_guards.dart';
import 'app_runtime_facade.dart';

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

  @visibleForTesting
  static DynamicLibrary openWorkspaceDebugLibrary() {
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
        return DynamicLibrary.open(f.absolute.path);
      }
    }
    throw StateError(
      'Compiled Rust cdylib $fileName not found '
      '(run `cargo build -p app-runtime --features test-ffi-harness --offline`)',
    );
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

  Map<String, dynamic> queryWalletSnapshot(Pointer<Void> handle, String trace) {
    return _withCString(
      trace,
      (Pointer<Uint8> tPtr) => _readAndFreeJson(_walletSnap(handle, tPtr)),
    );
  }
}

/// Live `AppRuntimeFacade` backed directly by compiled Rust `crates/app-runtime` via `dart:ffi`.
///
/// Owns a native `PcaRuntimeHandle`; callers MUST invoke [dispose] when done to zeroize
/// all in-memory Rust vault keys and volatile Spark wallet session state.
class RustFfiRuntimeFacade implements AppRuntimeFacade {
  RustFfiRuntimeFacade._({
    required RustAppRuntimeLibrary library,
    required Pointer<Void> handle,
    required this.isWebSurface,
    this.isMerchantOrStaff = false,
  })  : _lib = library,
        _handle = handle,
        _contentDelegate = FakeAppRuntimeFacade(
          isMerchantOrStaff: isMerchantOrStaff,
          isWebSurface: isWebSurface,
        );

  /// Opens a production OS-clock Rust runtime handle (`pca_runtime_new`).
  factory RustFfiRuntimeFacade.openProduction({
    required DynamicLibrary dynamicLibrary,
    bool isWebSurface = false,
    bool isMerchantOrStaff = false,
  }) {
    final RustAppRuntimeLibrary lib = RustAppRuntimeLibrary(dynamicLibrary);
    return RustFfiRuntimeFacade._(
      library: lib,
      handle: lib.newProduction(isWeb: isWebSurface),
      isWebSurface: isWebSurface,
      isMerchantOrStaff: isMerchantOrStaff,
    );
  }

  /// Opens a deterministic virtual-clock Rust runtime handle (`test-ffi-harness`).
  @visibleForTesting
  factory RustFfiRuntimeFacade.openVirtualForTest({
    DynamicLibrary? dynamicLibrary,
    bool isWebSurface = false,
    int initialUnix = 1700000000,
    bool isMerchantOrStaff = false,
  }) {
    final RustAppRuntimeLibrary lib = RustAppRuntimeLibrary(
      dynamicLibrary ?? RustAppRuntimeLibrary.openWorkspaceDebugLibrary(),
    );
    return RustFfiRuntimeFacade._(
      library: lib,
      handle: lib.newVirtual(isWeb: isWebSurface, initialUnix: initialUnix),
      isWebSurface: isWebSurface,
      isMerchantOrStaff: isMerchantOrStaff,
    );
  }

  final RustAppRuntimeLibrary _lib;
  Pointer<Void> _handle;
  bool _disposed = false;
  final bool isMerchantOrStaff;
  WebAuthMode _webAuthMode = WebAuthMode.unauthenticatedGate;
  int _cmdCounter = 1;
  final FakeAppRuntimeFacade _contentDelegate;

  @override
  final bool isWebSurface;

  @override
  WebAuthMode get webAuthMode => _webAuthMode;

  @override
  bool get supportsDemoBackupUnlock => false;

  void _ensureOpen() {
    if (_disposed || _handle == nullptr) {
      throw StateError('RustFfiRuntimeFacade has been disposed');
    }
  }

  /// Zeroizes and frees the native Rust `AppRuntime` handle.
  void dispose() {
    if (!_disposed && _handle != nullptr) {
      _lib.dropHandle(_handle);
      _handle = nullptr;
      _disposed = true;
    }
  }

  /// Advances the test-harness virtual clock deterministically inside Rust `ClockPort`.
  @visibleForTesting
  void advanceVirtualClockForTest(int deltaSecs) {
    _ensureOpen();
    final int ok = _lib.advanceClock(_handle, deltaSecs);
    if (ok != 1) {
      throw StateError('pca_runtime_advance_virtual_clock failed');
    }
  }

  /// Provisions a separated native key vault inside Rust `core-custody`.
  Map<String, dynamic> provisionNativeAccount(
    String initialSpendPin, {
    String traceId = 'dart-ffi-prov',
  }) {
    _ensureOpen();
    return _lib.provisionNative(_handle, initialSpendPin, traceId);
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
    return _lib.completeBackupQuiz(_handle, indices, words, traceId);
  }

  /// Unlocks the 300s Spend PIN session inside Rust `core-custody`.
  Map<String, dynamic> unlockSpendPin(
    String pin, {
    String traceId = 'dart-ffi-pin',
  }) {
    _ensureOpen();
    if (pin.codeUnits.contains(0)) {
      throw ArgumentError('Spend PIN must not contain NUL bytes');
    }
    return _lib.dispatch(
      _handle,
      <String, dynamic>{'command': 'unlock_spend_pin', 'pin': pin},
      traceId,
    );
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
    return _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'reconcile_pending_payment',
        'idempotency_key': idempotencyKey,
      },
      traceId,
    );
  }

  Map<String, dynamic> _queryRawWalletSnapshot() {
    _ensureOpen();
    final Map<String, dynamic> resp =
        _lib.queryWalletSnapshot(_handle, 'dart-ffi-snap');
    if (resp['status'] != 'ok') {
      throw StateError('Failed to query Rust wallet snapshot: $resp');
    }
    return resp['wallet'] as Map<String, dynamic>;
  }

  WalletBackupState _parseBackupState(String raw) {
    return raw == 'ACTIVE'
        ? WalletBackupState.active
        : WalletBackupState.lockedUnbacked;
  }

  @override
  HomeSnapshot loadHomeSnapshot() {
    final Map<String, dynamic> w = _queryRawWalletSnapshot();
    return HomeSnapshot(
      communityName: w['community_name'] as String,
      communityShortName: 'Kimbo, Ruiru',
      cityWeatherCode: w['city_weather_code'] as String,
      walletBackupState: _parseBackupState(w['backup_state'] as String),
      balanceSats: (w['balance_sats'] as num).toInt(),
      fiatCurrency: w['fiat_currency'] as String,
      satsPerFiatMajorX100: (w['sats_per_fiat_major_x100'] as num).toInt(),
      rateFetchedAtUnix: (w['rate_fetched_at_unix'] as num).toInt(),
      nowUnix: (w['now_unix'] as num).toInt(),
      isMerchantOrStaff: isMerchantOrStaff,
      shopName: 'Mama Grace',
      nextEventTitle: '10:00 · Saturday Market · Kimbo Center',
      latestNewsTitle: 'Weekly Sats Savings',
    );
  }

  @override
  List<WalletActivityItem> loadWalletActivities() {
    final Map<String, dynamic> w = _queryRawWalletSnapshot();
    final List<dynamic> rawList = w['activities'] as List<dynamic>;
    return rawList.map((dynamic entry) {
      final Map<String, dynamic> m = entry as Map<String, dynamic>;
      final bool isIncoming = (m['direction'] as String) == 'receive';
      final String label = (m['label'] as String).isEmpty
          ? (isIncoming ? 'Spark Receive' : 'Spark Payment')
          : m['label'] as String;
      return WalletActivityItem(
        id: m['idempotency_key'] as String,
        title: label,
        counterparty: isIncoming ? 'Spark Inbound' : 'Spark Outbound',
        amountSats: (m['amount_sats'] as num).toInt(),
        timestampLabel: 'Unix ${(m['timestamp_unix'] as num).toInt()}',
        isIncoming: isIncoming,
        status: m['status'] as String,
      );
    }).toList(growable: false);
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
  }) {
    _ensureOpen();
    final String traceId = 'dart-ffi-create-inv-${_cmdCounter++}';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'create_receive_invoice',
        'amount_sats': amountSats,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      final String invoice = resp['message'] as String;
      return WalletOperationResult(
        success: true,
        message: 'Created Spark invoice for ${formatGroupedInt(amountSats)} sats.',
        invoiceOrReceipt: invoice,
        traceId: traceId,
      );
    }
    final Map<String, dynamic> err = resp['error'] as Map<String, dynamic>;
    final String code = err['code'] as String;
    final String? safeDetail = err['safe_detail'] as String?;
    return WalletOperationResult(
      success: false,
      errorCode: code,
      message: (safeDetail != null && safeDetail.isNotEmpty) ? safeDetail : code,
      traceId: err['trace_id'] as String?,
    );
  }

  @override
  WalletOperationResult executeSendPayment(
    String target,
    int amountSats, {
    String memo = '',
    String? idempotencyKey,
  }) {
    _ensureOpen();
    final String key = idempotencyKey ?? 'dart-send-${_cmdCounter++}';
    final String traceId = 'dart-ffi-send-$key';
    final Map<String, dynamic> resp = _lib.dispatch(
      _handle,
      <String, dynamic>{
        'command': 'execute_send_payment',
        'idempotency_key': key,
        'target': target,
        'amount_sats': amountSats,
        'label': memo.isEmpty ? target : memo,
      },
      traceId,
    );
    if (resp['status'] == 'ok') {
      return WalletOperationResult(
        success: true,
        message: 'Payment submitted via Rust Spark adapter.',
        invoiceOrReceipt: resp['message'] as String,
        traceId: traceId,
      );
    }
    final Map<String, dynamic> err = resp['error'] as Map<String, dynamic>;
    final String code = err['code'] as String;
    final String? safeDetail = err['safe_detail'] as String?;
    return WalletOperationResult(
      success: false,
      errorCode: code,
      message: (safeDetail != null && safeDetail.isNotEmpty) ? safeDetail : code,
      traceId: err['trace_id'] as String?,
    );
  }

  /// Fail-closed on real Rust FFI: Decision A2 MUST NEVER be bypassed without a real 3-word quiz.
  @override
  void completeDemoBackupUnlock() {
    throw StateError(
      'Decision A2 cannot be bypassed on RustFfiRuntimeFacade; '
      'use completeBackupQuiz() with verified words.',
    );
  }

  @override
  String formatL1AddressChunks(String address) =>
      formatChunkedL1Address(address);

  @override
  List<DirectoryCard7Fields> loadPublicDirectory() =>
      _contentDelegate.loadPublicDirectory();

  @override
  List<TownsquarePostItem> loadTownsquareFeed({
    required TownsquareScope scope,
  }) =>
      _contentDelegate.loadTownsquareFeed(scope: scope);

  @override
  void zapTownsquarePost(String postId, int sats) =>
      _contentDelegate.zapTownsquarePost(postId, sats);

  @override
  List<MarketProductItem> loadMarketProducts() =>
      _contentDelegate.loadMarketProducts();

  @override
  List<MarketMerchantItem> loadMarketMerchants() =>
      _contentDelegate.loadMarketMerchants();

  @override
  List<ClassroomTrackItem> loadClassroomTracks() =>
      _contentDelegate.loadClassroomTracks();

  @override
  void pairWebViaNip46({required String encryptionScheme}) {
    _ensureOpen();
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
    _lib.dispatch(
      _handle,
      <String, dynamic>{'command': 'lock_and_wipe_session'},
      'dart-ffi-wipe',
    );
    _webAuthMode = WebAuthMode.unauthenticatedGate;
  }
}
