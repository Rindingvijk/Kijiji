/// Tier-2 Conditional Native/Web Runtime Bootstrap (`ARCH-M2S1-001` §4 #1, `DAG-04`).
///
/// Uses Dart conditional import (`if (dart.library.ffi)`) so Flutter Web (`kIsWeb`)
/// compiles ZERO `dart:ffi` and ZERO `dart:io` imports.
///
/// Security invariants:
/// - On native Android, Keystore or FFI failures return [RuntimeBootstrapResult.failure]
///   so `main.dart` renders the fail-closed `KijijiRuntimeErrorApp` and NEVER silently
///   degrades to `FakeAppRuntimeFacade`.
/// - `KeystoreBootstrapPayload.masterStorageKeyBytes` is unconditionally zeroized inside
///   `finally` on both success and failure.

import 'dart:convert' show jsonDecode;
import 'dart:typed_data' show Uint8List;

import '../core/security/native_security_channels.dart';
import 'app_runtime_facade.dart';
import 'runtime_bootstrap_stub.dart'
    if (dart.library.ffi) 'runtime_bootstrap_native.dart'
    as platform_bootstrap;

/// Optional compile-time Breez Spark API key injected strictly via
/// `--dart-define=PCA_BREEZ_API_KEY=...` (empty by default for keyless FOSS builds; `SEC-FC-04`).
const String kCompileTimeSparkApiKey =
    String.fromEnvironment('PCA_BREEZ_API_KEY', defaultValue: '');

/// Dispatches [compileTimeKey] into Rust RAM on native surfaces ONLY when non-empty
/// AND the user has not explicitly saved or cleared a custom key override in Settings.
///
/// Security invariant (`SEC-FC-04`): NEVER persists to disk, NEVER logs, and NEVER echoes the key.
void applyCompileTimeSparkApiKeyIfNeeded(
  AppRuntimeFacade facade, {
  String compileTimeKey = kCompileTimeSparkApiKey,
}) {
  if (facade.isWebSurface || facade.userExplicitlyManagedSparkApiKey) {
    return;
  }
  final String trimmed = compileTimeKey.trim();
  if (trimmed.isEmpty) {
    return;
  }
  try {
    facade.configureSparkApiKey(trimmed, isUserOverride: false);
  } on Object {
    // Non-fatal: runtime continues cleanly even if optional key injection fails.
  }
}

/// Typed non-secret result parsed from Rust `configure_native_storage` JSON response
/// (`ARCH-M2S1-001` §1.2 #4 — zero paths, zero key material).
class NativeStorageInitResult {
  const NativeStorageInitResult({
    required this.success,
    this.storageConfigured = false,
    this.hasPersonalVault = false,
    this.hasShopVault = false,
    this.personalBackupState,
    this.shopBackupState,
    this.personalNostrBackupConfirmed = false,
    this.errorCode,
    this.message,
    this.traceId,
  });

  /// Parses the JSON envelope returned by `pca_runtime_dispatch_json` for `configure_native_storage`.
  factory NativeStorageInitResult.fromRustResponse(
    Map<String, dynamic> resp, {
    required String fallbackTraceId,
  }) {
    if (resp['status'] == 'ok') {
      final Object? rawMsg = resp['message'];
      if (rawMsg is String) {
        try {
          final Object? decoded = jsonDecode(rawMsg);
          if (decoded is Map<Object?, Object?>) {
            final bool configured = decoded['storage_configured'] == true;
            if (configured) {
              return NativeStorageInitResult(
                success: true,
                storageConfigured: true,
                hasPersonalVault: decoded['has_personal_vault'] == true,
                hasShopVault: decoded['has_shop_vault'] == true,
                personalBackupState: _parseOptionalBackupState(
                  decoded['personal_backup_state'],
                ),
                shopBackupState: _parseOptionalBackupState(
                  decoded['shop_backup_state'],
                ),
                personalNostrBackupConfirmed:
                    decoded['personal_nostr_backup_confirmed'] == true,
                message: 'Encrypted native storage ready.',
                traceId: fallbackTraceId,
              );
            }
          }
        } on FormatException {
          // Fall through to fail-closed error below.
        }
      }
      return NativeStorageInitResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Encrypted storage response was malformed.',
        traceId: fallbackTraceId,
      );
    }

    final Object? rawErr = resp['error'];
    String code = 'KEYSTORE_UNAVAILABLE';
    String? safeDetail;
    String? errTrace;
    if (rawErr is Map<Object?, Object?>) {
      final Object? c = rawErr['code'];
      if (c is String && c.trim().isNotEmpty) {
        code = c.trim();
      }
      final Object? d = rawErr['safe_detail'];
      if (d is String && d.trim().isNotEmpty) {
        safeDetail = d.trim();
      }
      final Object? t = rawErr['trace_id'];
      if (t is String && t.trim().isNotEmpty) {
        errTrace = t.trim();
      }
    }
    return NativeStorageInitResult(
      success: false,
      errorCode: code,
      message: safeDetail ?? code,
      traceId: errTrace ?? fallbackTraceId,
    );
  }

  final bool success;
  final bool storageConfigured;
  final bool hasPersonalVault;
  final bool hasShopVault;
  final WalletBackupState? personalBackupState;
  final WalletBackupState? shopBackupState;
  final bool personalNostrBackupConfirmed;
  final String? errorCode;
  final String? message;
  final String? traceId;

  static WalletBackupState? _parseOptionalBackupState(Object? raw) {
    if (raw is! String) return null;
    switch (raw.trim().toUpperCase()) {
      case 'ACTIVE':
        return WalletBackupState.active;
      case 'LOCKED_UNBACKED':
        return WalletBackupState.lockedUnbacked;
      default:
        return null;
    }
  }
}

/// Outcome of runtime bootstrap for `main.dart` (`ARCH-M2S1-001` §4 #1, `ARCH-M2S2-001` §3).
class RuntimeBootstrapResult {
  const RuntimeBootstrapResult.ready({
    required AppRuntimeFacade this.facade,
    this.isNativeAndroidRuntime = false,
    this.strongBoxBacked = false,
    this.storageInit,
    bool? hasPersonalVaultOverride,
  })  : _hasPersonalVaultOverride = hasPersonalVaultOverride,
        errorCode = null,
        safeMessage = null;

  const RuntimeBootstrapResult.failure({
    required String this.errorCode,
    required String this.safeMessage,
  })  : facade = null,
        isNativeAndroidRuntime = true,
        strongBoxBacked = false,
        storageInit = null,
        _hasPersonalVaultOverride = false;

  final AppRuntimeFacade? facade;
  final String? errorCode;
  final String? safeMessage;
  final bool isNativeAndroidRuntime;
  final bool strongBoxBacked;
  final NativeStorageInitResult? storageInit;
  final bool? _hasPersonalVaultOverride;

  bool get isReady => facade != null && errorCode == null;

  /// True when a personal sovereign vault already exists on encrypted native storage.
  /// On native Android first launch (`isNativeAndroidRuntime && !hasPersonalVault`),
  /// `main.dart` routes to [KijijiOnboardingFlow] (`ARCH-M2S2-001` §3).
  bool get hasPersonalVault =>
      _hasPersonalVaultOverride ?? (storageInit?.hasPersonalVault ?? false);
}

typedef KeystoreBootstrapLoader = Future<KeystoreBootstrapPayload> Function();
typedef NativeFacadeFactory = AppRuntimeFacade Function();
typedef NativeStorageConfigurer = NativeStorageInitResult Function(
  AppRuntimeFacade facade, {
  required String storageRootDir,
  required String dbPath,
  required Uint8List masterStorageKeyBytes,
});

/// Fail-closed Android Keystore -> FFI -> `configureNativeStorage` bootstrap runner
/// with injectable collaborators for deterministic unit/widget testing (`NEG-M21-08`).
///
/// Guarantees:
/// - `payload.wipeKeyBytes()` executes unconditionally in `finally` on BOTH `Ok` and `Err`.
/// - Any partially opened native [AppRuntimeFacade] is disposed on error.
/// - Never echoes paths, raw MSK bytes, or raw platform exceptions in [RuntimeBootstrapResult.safeMessage].
/// - Never falls back to [FakeAppRuntimeFacade].
Future<RuntimeBootstrapResult> bootstrapAndroidRuntimeWithInjectors({
  required KeystoreBootstrapLoader loadKeystoreBootstrap,
  required NativeFacadeFactory openNativeFacade,
  required NativeStorageConfigurer configureStorage,
  Duration bootstrapTimeout = const Duration(seconds: 15),
}) async {
  KeystoreBootstrapPayload? payload;
  AppRuntimeFacade? nativeFacade;
  bool success = false;
  try {
    payload = await loadKeystoreBootstrap().timeout(bootstrapTimeout);
    if (payload.storageRootDir.trim().isEmpty ||
        payload.dbPath.trim().isEmpty ||
        payload.masterStorageKeyBytes.length !=
            KeystoreVaultChannel.expectedMasterKeyLength ||
        _isAllZero(payload.masterStorageKeyBytes)) {
      return const RuntimeBootstrapResult.failure(
        errorCode: 'KEYSTORE_UNAVAILABLE',
        safeMessage:
            'Secure device storage could not be initialized. Tap Retry to try again.',
      );
    }

    nativeFacade = openNativeFacade();
    final NativeStorageInitResult initRes = configureStorage(
      nativeFacade,
      storageRootDir: payload.storageRootDir,
      dbPath: payload.dbPath,
      masterStorageKeyBytes: payload.masterStorageKeyBytes,
    );
    if (!initRes.success || !initRes.storageConfigured) {
      return RuntimeBootstrapResult.failure(
        errorCode: initRes.errorCode ?? 'KEYSTORE_UNAVAILABLE',
        safeMessage:
            'Encrypted local storage could not be unlocked. Your keys remain protected.',
      );
    }

    // SEC-FC-04: Apply optional compile-time Spark API key into Rust RAM on native startup/re-unlock.
    applyCompileTimeSparkApiKeyIfNeeded(nativeFacade);

    success = true;
    return RuntimeBootstrapResult.ready(
      facade: nativeFacade,
      isNativeAndroidRuntime: true,
      strongBoxBacked: payload.strongBoxBacked,
      storageInit: initRes,
    );
  } on Object {
    return const RuntimeBootstrapResult.failure(
      errorCode: 'KEYSTORE_UNAVAILABLE',
      safeMessage:
          'Secure device storage is unavailable right now. Tap Retry to try again.',
    );
  } finally {
    payload?.wipeKeyBytes();
    if (!success) {
      nativeFacade?.dispose();
    }
  }
}

bool _isAllZero(Uint8List bytes) {
  int acc = 0;
  for (int i = 0; i < bytes.length; i++) {
    acc |= bytes[i];
  }
  return acc == 0;
}

/// Bootstraps the native Rust FFI + Android Keystore + encrypted SQLite runtime
/// on Android, while preserving Web Companion (`FakeAppRuntimeFacade(isWebSurface: true)`)
/// and desktop dev hosts (`FakeAppRuntimeFacade(isWebSurface: false)`).
Future<RuntimeBootstrapResult> bootstrapNativeRuntimeIfAndroid({
  required bool isWeb,
  KeystoreVaultChannel keystoreChannel = const KeystoreVaultChannel(),
}) {
  if (isWeb) {
    return Future<RuntimeBootstrapResult>.value(
      RuntimeBootstrapResult.ready(
        facade: FakeAppRuntimeFacade(isWebSurface: true),
      ),
    );
  }
  return platform_bootstrap.bootstrapPlatformNativeRuntime(
    keystoreChannel: keystoreChannel,
  );
}

/// Sprint N: Requests a zero-vault SSRF-pinned LNURL-pay invoice while locked
/// (opens an ephemeral `pca_runtime_new(0)` without storage/vault on Android;
/// fails closed cleanly on Web / non-Android hosts).
Future<LockedQuickInvoiceResult> requestLockedLnurlInvoiceZeroVault({
  required bool isWeb,
  required String lud16,
  required int amountSats,
}) {
  if (isWeb) {
    return Future<LockedQuickInvoiceResult>.value(
      const LockedQuickInvoiceResult(
        success: false,
        errorCode: 'WALLET_OFFLINE',
        message: 'Quick Pay is available in the phone app.',
      ),
    );
  }
  return platform_bootstrap.requestPlatformLockedLnurlInvoiceZeroVault(
    lud16: lud16,
    amountSats: amountSats,
  );
}

/// Sprint N: Polls an SSRF-pinned LUD-21 `verify_url` inside an ephemeral
/// zero-vault native Rust runtime while locked (`false` on Web / non-Android).
Future<bool> verifyLockedLnurlPaymentZeroVault({
  required bool isWeb,
  required String verifyUrl,
}) {
  if (isWeb) {
    return Future<bool>.value(false);
  }
  return platform_bootstrap.verifyPlatformLockedLnurlPaymentZeroVault(
    verifyUrl: verifyUrl,
  );
}
