/// Tier-2 Native `dart:ffi` Runtime Bootstrap (`ARCH-M2S1-001` §4 #1).
///
/// Imported strictly via `if (dart.library.ffi)` so Web (`kIsWeb`) compiles ZERO
/// `dart:ffi` or `dart:io` symbols (`DAG-04`).

import 'dart:ffi' show DynamicLibrary;
import 'dart:io' show Platform;
import 'dart:typed_data' show Uint8List;

import '../core/security/native_security_channels.dart';
import 'app_runtime_facade.dart';
import 'runtime_bootstrap.dart'
    show
        RuntimeBootstrapResult,
        applyCompileTimeSparkApiKeyIfNeeded,
        bootstrapAndroidRuntimeWithInjectors,
        kCompileTimeSparkApiKey;
import 'rust_ffi_runtime_facade.dart';

/// Compiled Rust `cdylib` bundled inside Android APK `jniLibs/<abi>/libapp_runtime.so`.
const String androidRustRuntimeLibraryName = 'libapp_runtime.so';

/// Bootstraps live Rust FFI + Android Keystore + encrypted SQLite on Android.
///
/// - On Android (`Platform.isAndroid`): loads `libapp_runtime.so`, fetches the
///   32-byte MSK from `KeystoreVaultChannel`, opens `RustFfiRuntimeFacade.openProduction`,
///   executes zero-string `configureNativeStorage`, applies optional compile-time
///   `PCA_BREEZ_API_KEY` into RAM (`SEC-FC-04`), and fails closed to
///   `RuntimeBootstrapResult.failure(...)` on ANY error (NEVER degrades to fake).
/// - On desktop dev hosts (`!Platform.isAndroid`): preserves `FakeAppRuntimeFacade`.
Future<RuntimeBootstrapResult> bootstrapPlatformNativeRuntime({
  KeystoreVaultChannel keystoreChannel = const KeystoreVaultChannel(),
}) async {
  if (!Platform.isAndroid) {
    final FakeAppRuntimeFacade desktopFacade =
        FakeAppRuntimeFacade(isWebSurface: false);
    applyCompileTimeSparkApiKeyIfNeeded(
      desktopFacade,
      compileTimeKey: kCompileTimeSparkApiKey,
    );
    return RuntimeBootstrapResult.ready(facade: desktopFacade);
  }

  return bootstrapAndroidRuntimeWithInjectors(
    loadKeystoreBootstrap: keystoreChannel.getOrCreateStorageBootstrap,
    openNativeFacade: () {
      final DynamicLibrary lib = DynamicLibrary.open(
        androidRustRuntimeLibraryName,
      );
      return RustFfiRuntimeFacade.openProduction(
        dynamicLibrary: lib,
        dynamicLibraryPath: androidRustRuntimeLibraryName,
        isWebSurface: false,
      );
    },
    configureStorage: (
      AppRuntimeFacade facade, {
      required String storageRootDir,
      required String dbPath,
      required Uint8List masterStorageKeyBytes,
    }) {
      final RustFfiRuntimeFacade rustFacade = facade as RustFfiRuntimeFacade;
      return rustFacade.configureNativeStorage(
        storageRootDir: storageRootDir,
        dbPath: dbPath,
        masterStorageKeyBytes: masterStorageKeyBytes,
      );
    },
  );
}

Future<LockedQuickInvoiceResult> requestPlatformLockedLnurlInvoiceZeroVault({
  required String lud16,
  required int amountSats,
}) async {
  if (!Platform.isAndroid) {
    return const LockedQuickInvoiceResult(
      success: false,
      errorCode: 'WALLET_OFFLINE',
      message: 'Live Quick Pay requires Android native runtime.',
    );
  }
  return RustFfiRuntimeFacade.requestLockedLnurlInvoiceZeroVault(
    dynamicLibraryPath: androidRustRuntimeLibraryName,
    lud16: lud16,
    amountSats: amountSats,
  );
}

Future<bool> verifyPlatformLockedLnurlPaymentZeroVault({
  required String verifyUrl,
}) async {
  if (!Platform.isAndroid) {
    return false;
  }
  return RustFfiRuntimeFacade.verifyLockedLnurlPaymentZeroVault(
    dynamicLibraryPath: androidRustRuntimeLibraryName,
    verifyUrl: verifyUrl,
  );
}
