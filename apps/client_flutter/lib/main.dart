import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:material_ui/material_ui.dart';

import 'application/app_runtime_facade.dart';
import 'application/runtime_bootstrap.dart';
import 'application/screen_security_controller.dart';
import 'presentation/app_shell.dart';
import 'presentation/screens/customer_pos_display_screen.dart';
import 'presentation/screens/locked_session_screen.dart';
import 'presentation/screens/onboarding_flow_screen.dart';
import 'presentation/theme.dart';

/// Fail-closed blocking error screen shown on native Android whenever Android
/// Keystore/StrongBox or `libapp_runtime.so` bootstrap fails (`ARCH-M2S1-001` §4 #1).
///
/// Security invariant: native Android MUST NEVER silently degrade to
/// [FakeAppRuntimeFacade]; this screen displays only a neutral Kijiji error
/// notice, canonical error code (zero paths/keys), and a Retry action.
class KijijiRuntimeErrorApp extends StatelessWidget {
  const KijijiRuntimeErrorApp({
    super.key,
    required this.errorCode,
    required this.message,
    this.onRetry,
  });

  final String errorCode;
  final String message;
  final VoidCallback? onRetry;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Kijiji',
      debugShowCheckedModeBanner: false,
      theme: buildKijijiTheme(),
      home: Scaffold(
        key: const Key('runtime_bootstrap_error_screen'),
        backgroundColor: KijijiTokens.surfacePaper,
        body: SafeArea(
          child: Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 420),
              child: Padding(
                padding: const EdgeInsets.all(24),
                child: Container(
                  padding: const EdgeInsets.all(24),
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfaceCardWhite,
                    borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
                    boxShadow: KijijiTokens.cardShadow,
                  ),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      Center(
                        child: Container(
                          width: 56,
                          height: 56,
                          decoration: BoxDecoration(
                            color: KijijiTokens.statusDangerTint,
                            borderRadius: BorderRadius.circular(18),
                          ),
                          child: const Icon(
                            Icons.lock_outline,
                            size: 28,
                            color: KijijiTokens.statusDanger,
                          ),
                        ),
                      ),
                      const SizedBox(height: 16),
                      const Text(
                        'Secure Storage Unavailable',
                        textAlign: TextAlign.center,
                        style: TextStyle(
                          fontSize: 20,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                      const SizedBox(height: 10),
                      Text(
                        message,
                        textAlign: TextAlign.center,
                        style: const TextStyle(
                          fontSize: 14,
                          height: 1.45,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                      const SizedBox(height: 14),
                      Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 8,
                        ),
                        decoration: BoxDecoration(
                          color: KijijiTokens.surfaceEditorialTint,
                          borderRadius: BorderRadius.circular(12),
                        ),
                        child: Directionality(
                          textDirection: TextDirection.ltr,
                          child: Text(
                            errorCode,
                            key: const Key('runtime_bootstrap_error_code'),
                            textAlign: TextAlign.center,
                            style: const TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w700,
                              fontFamily: 'monospace',
                              color: KijijiTokens.inkMuted,
                            ),
                          ),
                        ),
                      ),
                      const SizedBox(height: 20),
                      FilledButton(
                        key: const Key('runtime_bootstrap_retry_btn'),
                        onPressed: onRetry,
                        child: const Text('Retry'),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

/// Builds either the strictly read-only 2nd-screen Customer POS Display (when
/// launched on Web with `?pos_display=pos_<32hex>`), the fail-closed
/// [KijijiRuntimeErrorApp] (when native Android runtime bootstrap fails), or
/// the main [SovereignCommunityApp].
///
/// Security invariant (`SEC-P4S6-SPEC-05`): parses ONLY `pos_display` token and
/// unconditionally ignores legacy `inv`, `sats`, `fiat`, `currency`, `shop`, or `memo`
/// URL query parameters so crafted links can never inject an invoice or amount.
Widget buildRootAppForUri(
  Uri baseUri, {
  required bool isWeb,
  PosDisplaySessionClient? posSessionClient,
  AppRuntimeFacade? facadeOverride,
  RuntimeBootstrapResult? bootstrapResult,
  ScreenSecurityController? screenSecurityController,
  VoidCallback? onRetryBootstrap,
  VoidCallback? onOnboardingComplete,
  Future<void> Function()? onLockRequested,
  bool isSessionLocked = false,
  SpendPinUnlockCallback? onUnlockWithPin,
  bool forceOnboardingComplete = false,
}) {
  if (isWeb && baseUri.queryParameters.containsKey('pos_display')) {
    final String posDisplayToken =
        (baseUri.queryParameters['pos_display'] ?? '').trim();

    return MaterialApp(
      title: 'Kijiji',
      debugShowCheckedModeBanner: false,
      theme: buildKijijiTheme(),
      home: CustomerPosDisplayScreen.readOnlyFromToken(
        displayToken: posDisplayToken,
        sessionClient: posSessionClient,
      ),
    );
  }

  final Widget rootWidget;
  if (facadeOverride != null) {
    rootWidget = SovereignCommunityApp(
      facade: facadeOverride,
      onLockRequested: onLockRequested,
    );
  } else if (isSessionLocked && onUnlockWithPin != null) {
    rootWidget = MaterialApp(
      title: 'Kijiji',
      debugShowCheckedModeBanner: false,
      theme: buildKijijiTheme(),
      home: KijijiLockedSessionScreen(
        onUnlockWithPin: onUnlockWithPin,
        screenSecurity: screenSecurityController,
      ),
    );
  } else if (bootstrapResult != null) {
    if (!bootstrapResult.isReady || bootstrapResult.facade == null) {
      rootWidget = KijijiRuntimeErrorApp(
        errorCode: bootstrapResult.errorCode ?? 'KEYSTORE_UNAVAILABLE',
        message: bootstrapResult.safeMessage ??
            'Secure device storage could not be initialized. Tap Retry to try again.',
        onRetry: onRetryBootstrap,
      );
    } else if (bootstrapResult.isNativeAndroidRuntime &&
        !bootstrapResult.hasPersonalVault &&
        !forceOnboardingComplete) {
      rootWidget = MaterialApp(
        title: 'Kijiji',
        debugShowCheckedModeBanner: false,
        theme: buildKijijiTheme(),
        home: KijijiOnboardingFlow(
          facade: bootstrapResult.facade!,
          onOnboardingComplete: onOnboardingComplete ?? () {},
          screenSecurity: screenSecurityController,
        ),
      );
    } else {
      rootWidget = SovereignCommunityApp(
        facade: bootstrapResult.facade!,
        onLockRequested: onLockRequested,
      );
    }
  } else {
    rootWidget = SovereignCommunityApp(
      facade: FakeAppRuntimeFacade(isWebSurface: isWeb),
      onLockRequested: onLockRequested,
    );
  }

  if (screenSecurityController != null) {
    return ScreenSecurityScope(
      controller: screenSecurityController,
      child: rootWidget,
    );
  }
  return rootWidget;
}

/// Root stateful lifecycle host coordinating native Android first-launch
/// onboarding, live shell, Settings `Lock App` (`lockAndWipeWebSession` ->
/// `disposeAndDrain`), and PIN re-unlock via fresh storage bootstrap (`CR-M21-N4(b)`).
class KijijiRootBootstrapHost extends StatefulWidget {
  const KijijiRootBootstrapHost({
    super.key,
    required this.baseUri,
    required this.isWeb,
    required this.initialResult,
    required this.screenSecurityController,
    this.bootstrapLoader,
  });

  final Uri baseUri;
  final bool isWeb;
  final RuntimeBootstrapResult initialResult;
  final ScreenSecurityController screenSecurityController;
  final Future<RuntimeBootstrapResult> Function()? bootstrapLoader;

  @override
  State<KijijiRootBootstrapHost> createState() =>
      _KijijiRootBootstrapHostState();
}

class _KijijiRootBootstrapHostState extends State<KijijiRootBootstrapHost> {
  late RuntimeBootstrapResult _result = widget.initialResult;
  late bool _hasCompletedOnboarding =
      !widget.initialResult.isNativeAndroidRuntime ||
      widget.initialResult.hasPersonalVault;
  bool _isSessionLocked = false;
  bool _retrying = false;

  Future<RuntimeBootstrapResult> _loadBootstrap() {
    final Future<RuntimeBootstrapResult> Function()? loader =
        widget.bootstrapLoader;
    if (loader != null) {
      return loader();
    }
    return bootstrapNativeRuntimeIfAndroid(isWeb: widget.isWeb);
  }

  Future<void> _retryBootstrap() async {
    if (_retrying) return;
    setState(() => _retrying = true);
    final RuntimeBootstrapResult next = await _loadBootstrap();
    if (!mounted) {
      next.facade?.disposeAndDrain().ignore();
      return;
    }
    final AppRuntimeFacade? previousFacade = _result.facade;
    setState(() {
      _result = next;
      _hasCompletedOnboarding =
          !next.isNativeAndroidRuntime || next.hasPersonalVault;
      _isSessionLocked = false;
      _retrying = false;
    });
    if (previousFacade != null && !identical(previousFacade, next.facade)) {
      await previousFacade.disposeAndDrain();
    }
  }

  Future<void> _handleLockRequested() async {
    final AppRuntimeFacade? current = _result.facade;
    if (current != null) {
      try {
        current.lockAndWipeWebSession();
      } on Object {
        // Proceed to drain and lock even if partially wiped.
      }
      await current.disposeAndDrain();
    }
    if (!mounted) return;
    setState(() {
      _isSessionLocked = true;
      _result = const RuntimeBootstrapResult.failure(
        errorCode: 'PIN_LOCKED_COOLDOWN',
        safeMessage: 'Session locked.',
      );
    });
  }

  Future<WalletOperationResult> _handleUnlockWithPin(String spendPin) async {
    final RuntimeBootstrapResult next = await _loadBootstrap();
    if (!next.isReady || next.facade == null) {
      next.facade?.disposeAndDrain().ignore();
      return WalletOperationResult(
        success: false,
        errorCode: next.errorCode ?? 'KEYSTORE_UNAVAILABLE',
        message: next.safeMessage ??
            'Secure device storage could not be unlocked. Please try again.',
      );
    }
    final AppRuntimeFacade reopened = next.facade!;
    final WalletOperationResult pinRes = reopened.unlockSpendPin(spendPin);
    if (!pinRes.success) {
      await reopened.disposeAndDrain();
      return pinRes;
    }
    if (!mounted) {
      await reopened.disposeAndDrain();
      return pinRes;
    }
    setState(() {
      _result = next;
      _hasCompletedOnboarding = true;
      _isSessionLocked = false;
    });
    return pinRes;
  }

  @override
  void dispose() {
    _result.facade?.disposeAndDrain().ignore();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return buildRootAppForUri(
      widget.baseUri,
      isWeb: widget.isWeb,
      bootstrapResult: _result,
      screenSecurityController: widget.screenSecurityController,
      onRetryBootstrap: _retrying ? null : () => _retryBootstrap().ignore(),
      onOnboardingComplete: () =>
          setState(() => _hasCompletedOnboarding = true),
      onLockRequested: _result.isNativeAndroidRuntime
          ? _handleLockRequested
          : null,
      isSessionLocked: _isSessionLocked,
      onUnlockWithPin: _handleUnlockWithPin,
      forceOnboardingComplete: _hasCompletedOnboarding,
    );
  }
}

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final ScreenSecurityController screenSecurity = ScreenSecurityController(
    defaultSecure: true,
  );
  if (!kIsWeb) {
    await screenSecurity.ensureDefaultProtection();
  }
  final RuntimeBootstrapResult initialResult =
      await bootstrapNativeRuntimeIfAndroid(isWeb: kIsWeb);
  runApp(
    KijijiRootBootstrapHost(
      baseUri: Uri.base,
      isWeb: kIsWeb,
      initialResult: initialResult,
      screenSecurityController: screenSecurity,
    ),
  );
}
