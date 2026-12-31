/// Tier-2 Web / Non-FFI Conditional Runtime Bootstrap Stub (`DAG-04`).
///
/// Compiles ZERO `dart:ffi` and ZERO `dart:io` imports on Flutter Web (`kIsWeb`).

import '../core/security/native_security_channels.dart';
import 'app_runtime_facade.dart';
import 'runtime_bootstrap.dart' show RuntimeBootstrapResult;

Future<RuntimeBootstrapResult> bootstrapPlatformNativeRuntime({
  KeystoreVaultChannel keystoreChannel = const KeystoreVaultChannel(),
}) async {
  return RuntimeBootstrapResult.ready(
    facade: FakeAppRuntimeFacade(isWebSurface: true),
  );
}

Future<LockedQuickInvoiceResult> requestPlatformLockedLnurlInvoiceZeroVault({
  required String lud16,
  required int amountSats,
}) async {
  return const LockedQuickInvoiceResult(
    success: false,
    errorCode: 'WALLET_OFFLINE',
    message: 'Quick Pay is available in the phone app.',
  );
}

Future<bool> verifyPlatformLockedLnurlPaymentZeroVault({
  required String verifyUrl,
}) async {
  return false;
}
