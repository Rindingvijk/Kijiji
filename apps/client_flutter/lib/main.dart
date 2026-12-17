import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:material_ui/material_ui.dart';

import 'application/app_runtime_facade.dart';
import 'application/runtime_bootstrap.dart';
import 'application/screen_security_controller.dart';
import 'presentation/app_shell.dart';
import 'presentation/screens/customer_pos_display_screen.dart';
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
    rootWidget = SovereignCommunityApp(facade: facadeOverride);
  } else if (bootstrapResult != null) {
    if (!bootstrapResult.isReady || bootstrapResult.facade == null) {
      rootWidget = KijijiRuntimeErrorApp(
        errorCode: bootstrapResult.errorCode ?? 'KEYSTORE_UNAVAILABLE',
        message: bootstrapResult.safeMessage ??
            'Secure device storage could not be initialized. Tap Retry to try again.',
        onRetry: onRetryBootstrap,
      );
    } else {
      rootWidget = SovereignCommunityApp(facade: bootstrapResult.facade!);
    }
  } else {
    rootWidget = SovereignCommunityApp(
      facade: FakeAppRuntimeFacade(isWebSurface: isWeb),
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

class _KijijiRootBootstrapHost extends StatefulWidget {
  const _KijijiRootBootstrapHost({
    required this.baseUri,
    required this.isWeb,
    required this.initialResult,
    required this.screenSecurityController,
  });

  final Uri baseUri;
  final bool isWeb;
  final RuntimeBootstrapResult initialResult;
  final ScreenSecurityController screenSecurityController;

  @override
  State<_KijijiRootBootstrapHost> createState() =>
      _KijijiRootBootstrapHostState();
}

class _KijijiRootBootstrapHostState extends State<_KijijiRootBootstrapHost> {
  late RuntimeBootstrapResult _result = widget.initialResult;
  bool _retrying = false;

  Future<void> _retryBootstrap() async {
    if (_retrying) return;
    setState(() => _retrying = true);
    final RuntimeBootstrapResult next =
        await bootstrapNativeRuntimeIfAndroid(isWeb: widget.isWeb);
    if (!mounted) {
      next.facade?.dispose();
      return;
    }
    final AppRuntimeFacade? previousFacade = _result.facade;
    setState(() {
      _result = next;
      _retrying = false;
    });
    if (previousFacade != null && !identical(previousFacade, next.facade)) {
      previousFacade.dispose();
    }
  }

  @override
  void dispose() {
    _result.facade?.dispose();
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
    _KijijiRootBootstrapHost(
      baseUri: Uri.base,
      isWeb: kIsWeb,
      initialResult: initialResult,
      screenSecurityController: screenSecurity,
    ),
  );
}
