import 'dart:typed_data';

import 'package:flutter/foundation.dart' show FlutterErrorDetails, kIsWeb;
import 'package:flutter/services.dart' show SystemChrome, SystemUiOverlayStyle;
import 'package:material_ui/material_ui.dart';

import 'application/app_runtime_facade.dart';
import 'application/runtime_bootstrap.dart';
import 'application/screen_security_controller.dart';
import 'presentation/app_shell.dart';
import 'presentation/screens/customer_pos_display_screen.dart';
import 'presentation/screens/locked_session_screen.dart';
import 'presentation/screens/onboarding_flow_screen.dart';
import 'presentation/theme.dart';
import 'presentation/widgets/stift_icon.dart';

/// Calm Frame-1 Kijiji Yellow splash surface displayed while native Android
/// Keystore/StrongBox + Rust FFI storage bootstrap runs off the main frame.
class KijijiLaunchSplashApp extends StatelessWidget {
  const KijijiLaunchSplashApp({super.key});

  /// Matches Android `kijiji_splash_yellow` and `assets/branding/kijiji_logo.png`.
  static const Color splashYellow = Color(0xFFE4AE2C);

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Kijiji',
      debugShowCheckedModeBanner: false,
      theme: buildKijijiTheme(),
      home: AnnotatedRegion<SystemUiOverlayStyle>(
        value: KijijiTokens.lightSurfaceOverlayStyle,
        child: Scaffold(
          key: const Key('kijiji_launch_splash_screen'),
          backgroundColor: splashYellow,
          body: Center(
            child: Image.asset(
              'assets/branding/kijiji_logo.png',
              width: 220,
              fit: BoxFit.contain,
              semanticLabel: 'Kijiji',
              errorBuilder: (
                BuildContext context,
                Object error,
                StackTrace? stackTrace,
              ) =>
                  const Text(
                'Kijiji',
                style: TextStyle(
                  fontSize: 32,
                  fontWeight: FontWeight.w800,
                  color: KijijiTokens.inkPrimary,
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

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
      home: AnnotatedRegion<SystemUiOverlayStyle>(
        value: KijijiTokens.lightSurfaceOverlayStyle,
        child: Scaffold(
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
                          child: const Center(
                            child: KijijiStiftIcon(
                              StiftIconId.padlock,
                              size: 28,
                              color: KijijiTokens.statusDanger,
                            ),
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
      ),
    );
  }
}

/// Returns `true` strictly when [res] is ready and has a joined active community.
bool _hasJoinedActiveCommunity(RuntimeBootstrapResult? res) {
  if (res == null || !res.isReady || res.facade == null) {
    return false;
  }
  try {
    return res.facade!.loadActiveCommunity().isJoined;
  } on Object {
    return false;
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
  VoidCallback? onCommunityLeft,
  Future<void> Function()? onResetToOnboarding,
  bool isSessionLocked = false,
  SpendPinUnlockCallback? onUnlockWithPin,
  SpendPinBytesUnlockCallback? onUnlockWithPinBytes,
  BiometricAuthBridge? biometricBridge,
  bool forceOnboardingComplete = false,
  String? initialCommunityInviteUri,
  LockScreenQuickPayConfig? lockedQuickPayConfig,
  LockedQuickInvoiceRequester? onRequestQuickInvoice,
  LockedQuickPaymentVerifier? onVerifyQuickPayment,
  Future<QrScanResult> Function()? onScanLockedPaymentQr,
  ValueChanged<String>? onUnlockWithScannedTarget,
  String? initialPaymentTarget,
  VoidCallback? onInitialPaymentTargetConsumed,
  DateTime Function()? nowProvider,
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
      onCommunityLeft: onCommunityLeft,
      onResetToOnboarding: onResetToOnboarding,
      initialPaymentTarget: initialPaymentTarget,
      onInitialPaymentTargetConsumed: onInitialPaymentTargetConsumed,
      nowProvider: nowProvider,
    );
  } else if (isSessionLocked && onUnlockWithPin != null) {
    rootWidget = MaterialApp(
      title: 'Kijiji',
      debugShowCheckedModeBanner: false,
      theme: buildKijijiTheme(),
      home: KijijiLockedSessionScreen(
        onUnlockWithPin: onUnlockWithPin,
        onUnlockWithPinBytes: onUnlockWithPinBytes,
        screenSecurity: screenSecurityController,
        biometricBridge: biometricBridge,
        isWebSurface: isWeb,
        quickPayConfig: lockedQuickPayConfig,
        onRequestQuickInvoice: onRequestQuickInvoice,
        onVerifyQuickPayment: onVerifyQuickPayment,
        onScanPaymentQr: onScanLockedPaymentQr,
        onUnlockWithScannedTarget: onUnlockWithScannedTarget,
        nowProvider: nowProvider,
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
        home: AnnotatedRegion<SystemUiOverlayStyle>(
          value: KijijiTokens.darkHeaderOverlayStyle,
          child: KijijiOnboardingFlow(
            facade: bootstrapResult.facade!,
            onOnboardingComplete: onOnboardingComplete ?? () {},
            screenSecurity: screenSecurityController,
            initialCommunityInviteUri: initialCommunityInviteUri,
            enableNativeQrScanner: !isWeb,
          ),
        ),
      );
    } else if (bootstrapResult.isNativeAndroidRuntime &&
        !_hasJoinedActiveCommunity(bootstrapResult)) {
      // Sprint L Punt 2: Mandatory Community Gate! Even when a personal vault
      // already exists (cold start, PIN unlock, _retryBootstrap, or after
      // Leave Community), native Android MUST join a community before entering
      // SovereignCommunityApp.
      rootWidget = MaterialApp(
        title: 'Kijiji',
        debugShowCheckedModeBanner: false,
        theme: buildKijijiTheme(),
        home: AnnotatedRegion<SystemUiOverlayStyle>(
          value: KijijiTokens.darkHeaderOverlayStyle,
          child: KijijiOnboardingFlow(
            key: const ValueKey<String>('kijiji_mandatory_community_gate'),
            facade: bootstrapResult.facade!,
            requireCommunityOnly: true,
            enableNativeQrScanner: !isWeb,
            onOnboardingComplete: onOnboardingComplete ?? () {},
            screenSecurity: screenSecurityController,
            initialCommunityInviteUri: initialCommunityInviteUri,
          ),
        ),
      );
    } else {
      rootWidget = SovereignCommunityApp(
        facade: bootstrapResult.facade!,
        onLockRequested: onLockRequested,
        onCommunityLeft: onCommunityLeft,
        onResetToOnboarding: onResetToOnboarding,
        initialPaymentTarget: initialPaymentTarget,
        onInitialPaymentTargetConsumed: onInitialPaymentTargetConsumed,
        nowProvider: nowProvider,
      );
    }
  } else {
    rootWidget = SovereignCommunityApp(
      facade: FakeAppRuntimeFacade(isWebSurface: isWeb),
      onLockRequested: onLockRequested,
      onCommunityLeft: onCommunityLeft,
      onResetToOnboarding: onResetToOnboarding,
      initialPaymentTarget: initialPaymentTarget,
      onInitialPaymentTargetConsumed: onInitialPaymentTargetConsumed,
      nowProvider: nowProvider,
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
    this.initialResult,
    required this.screenSecurityController,
    this.bootstrapLoader,
    this.nowProvider,
    this.appDeepLinkBridge,
    this.biometricBridge,
    this.quickInvoiceRequester,
    this.quickPaymentVerifier,
    this.lockedPaymentQrScanner,
  });

  final Uri baseUri;
  final bool isWeb;
  final RuntimeBootstrapResult? initialResult;
  final ScreenSecurityController screenSecurityController;
  final Future<RuntimeBootstrapResult> Function()? bootstrapLoader;
  final DateTime Function()? nowProvider;
  final AppDeepLinkBridge? appDeepLinkBridge;
  final BiometricAuthBridge? biometricBridge;
  final LockedQuickInvoiceRequester? quickInvoiceRequester;
  final LockedQuickPaymentVerifier? quickPaymentVerifier;
  final Future<QrScanResult> Function()? lockedPaymentQrScanner;

  @override
  State<KijijiRootBootstrapHost> createState() =>
      _KijijiRootBootstrapHostState();
}

class _KijijiRootBootstrapHostState extends State<KijijiRootBootstrapHost>
    with WidgetsBindingObserver {
  RuntimeBootstrapResult? _result;
  bool _booting = false;
  bool _hasCompletedOnboarding = false;
  bool _isSessionLocked = false;
  bool _retrying = false;
  bool _bootOrTeardownLockHeld = false;
  bool _backgroundPrivacyLockHeld = false;
  bool _lockingSession = false;
  DateTime? _backgroundedAt;
  String? _pendingOnboardingInviteUri;
  LockScreenQuickPayConfig? _lockedQuickPayConfig;
  String? _pendingUnlockedPaymentTarget;

  /// Sprint N: Captures ONLY strictly non-secret public fields BEFORE locking
  /// & zeroizing the vault (`0` balance, `0` seed, `0` pubkey, `0` history).
  LockScreenQuickPayConfig? _captureQuickPayConfig(AppRuntimeFacade? facade) {
    if (widget.isWeb || facade == null) return null;
    try {
      final SettingsPreferencesModel prefs = facade.loadSettingsPreferences();
      if (!prefs.lockScreenQuickPayEnabled) return null;
      final HomeSnapshot snap = facade.loadHomeSnapshot();
      final UserProfileModel personal = facade.loadOwnProfile(isShop: false);
      // Sprint O Q5: Lock-Screen Quick Pay Receive ALWAYS targets the built-in Kijiji wallet
      // (`permanentLud16` when an external BYO override is active for public profile/zaps).
      final String? personalLud16 =
          personal.lud16State == Lud16States.activeByoOverride
              ? AppRuntimeFacade.validateLud16FormatStrict(
                  personal.permanentLud16 ?? '',
                )
              : (AppRuntimeFacade.validateLud16FormatStrict(
                    personal.lud16 ?? '',
                  ) ??
                  AppRuntimeFacade.validateLud16FormatStrict(
                    personal.permanentLud16 ?? '',
                  ));
      String? shopLud16;
      String? shopName;
      if (snap.hasShopVault) {
        final UserProfileModel shop = facade.loadOwnProfile(isShop: true);
        shopLud16 = shop.lud16State == Lud16States.activeByoOverride
            ? AppRuntimeFacade.validateLud16FormatStrict(
                shop.permanentLud16 ?? '',
              )
            : (AppRuntimeFacade.validateLud16FormatStrict(
                  shop.lud16 ?? '',
                ) ??
                AppRuntimeFacade.validateLud16FormatStrict(
                  shop.permanentLud16 ?? '',
                ));
        final String candidateShopName = snap.shopName.trim().isNotEmpty
            ? snap.shopName.trim()
            : shop.displayName.trim();
        if (candidateShopName.isNotEmpty) {
          shopName = candidateShopName;
        }
      }
      return LockScreenQuickPayConfig(
        enabled: true,
        personalLud16: personalLud16,
        shopLud16: shopLud16,
        shopName: shopName,
        fiatCurrency: snap.fiatCurrency,
        satsPerFiatMajorX100: snap.satsPerFiatMajorX100,
        rateFetchedAtUnix: snap.rateFetchedAtUnix,
        fiatDisplaySuppressedByUser: snap.fiatDisplaySuppressedByUser,
        bitcoinNetwork: snap.bitcoinNetwork,
      );
    } on Object {
      return null;
    }
  }

  AppDeepLinkBridge get _appDeepLinkBridge =>
      widget.appDeepLinkBridge ?? AppDeepLinkBridge.shared;

  void _syncDeepLinkSessionGuard() {
    if (widget.isWeb) return;
    final RuntimeBootstrapResult? res = _result;
    final bool unlocked = _isUnlockedNormalShellReady();
    final bool provisioned =
        res != null && res.isReady && (res.hasPersonalVault || _hasCompletedOnboarding);
    _appDeepLinkBridge.updateSessionGuard(
      isSessionUnlocked: unlocked,
      isDeviceProvisioned: provisioned,
    );
  }

  Future<void> _maybeConsumeOnboardingInviteDeepLink() async {
    if (widget.isWeb || _isSessionLocked || _isUnlockedNormalShellReady()) {
      return;
    }
    final RuntimeBootstrapResult? res = _result;
    if (res == null || !res.isReady || !res.isNativeAndroidRuntime) {
      return;
    }
    final bool needsFullOnboarding =
        !res.hasPersonalVault && !_hasCompletedOnboarding;
    final bool needsCommunityGate = !_hasJoinedActiveCommunity(res);
    if (!needsFullOnboarding && !needsCommunityGate) {
      return;
    }
    try {
      final ParsedAppDeepLink? link =
          await _appDeepLinkBridge.consumePendingUri(
        isSessionUnlocked: false,
        isDeviceProvisioned: res.hasPersonalVault || _hasCompletedOnboarding,
      );
      if (!mounted || link == null || !link.isCommunityInvite) return;
      setState(() => _pendingOnboardingInviteUri = link.rawUri);
    } on Object {
      // Fail-closed: never crash onboarding if deep-link channel is absent.
    }
  }

  DateTime _now() => (widget.nowProvider ?? DateTime.now)();

  bool _isUnlockedNormalShellReady() {
    final RuntimeBootstrapResult? res = _result;
    if (_booting || _isSessionLocked || res == null) {
      return false;
    }
    if (!res.isReady || res.facade == null) {
      return false;
    }
    if (res.isNativeAndroidRuntime &&
        !res.hasPersonalVault &&
        !_hasCompletedOnboarding) {
      return false;
    }
    if (res.isNativeAndroidRuntime && !_hasJoinedActiveCommunity(res)) {
      return false;
    }
    return true;
  }

  Future<void> _acquireBootOrTeardownLock() async {
    if (widget.isWeb || _bootOrTeardownLockHeld) {
      return;
    }
    _bootOrTeardownLockHeld = true;
    await widget.screenSecurityController.acquireSensitiveLock();
  }

  void _acquireBootOrTeardownLockSync() {
    if (widget.isWeb || _bootOrTeardownLockHeld) {
      return;
    }
    _bootOrTeardownLockHeld = true;
    widget.screenSecurityController.acquireSensitiveLock().ignore();
  }

  Future<void> _releaseBootOrTeardownLockIfUnlocked() async {
    if (widget.isWeb || !_bootOrTeardownLockHeld) {
      return;
    }
    if (!mounted || !_isUnlockedNormalShellReady()) {
      return;
    }
    _bootOrTeardownLockHeld = false;
    await widget.screenSecurityController.releaseSensitiveLock();
  }

  void _scheduleReleaseBootLockIfUnlocked() {
    if (widget.isWeb || !_bootOrTeardownLockHeld || !_isUnlockedNormalShellReady()) {
      return;
    }
    WidgetsBinding.instance.addPostFrameCallback((_) {
      _releaseBootOrTeardownLockIfUnlocked().ignore();
    });
  }

  bool _shouldColdStartAutoLock(RuntimeBootstrapResult res) {
    if (widget.isWeb ||
        !res.isReady ||
        res.facade == null ||
        !res.isNativeAndroidRuntime ||
        !res.hasPersonalVault) {
      return false;
    }
    try {
      final SettingsPreferencesModel prefs =
          res.facade!.loadSettingsPreferences();
      final int? lastActive = prefs.lastActiveAtUnix;
      if (lastActive == 1) {
        // SEC-SK-01: Explicit manual Lock App expired sentinel (`lastActiveAtUnix == 1`)
        // always fails closed on cold reopen, even if autoLockSeconds == 0.
        return true;
      }
      if (prefs.autoLockSeconds <= 0 || lastActive == null || lastActive <= 0) {
        return false;
      }
      final int nowUnix = _now().millisecondsSinceEpoch ~/ 1000;
      return (nowUnix - lastActive) >= prefs.autoLockSeconds ||
          (lastActive - nowUnix) > 60;
    } on Object {
      return false;
    }
  }

  void _stampLastActiveUnix(AppRuntimeFacade? facade) {
    if (widget.isWeb || facade == null) return;
    try {
      final int nowUnix = _now().millisecondsSinceEpoch ~/ 1000;
      if (nowUnix > 0) {
        facade.updateSettingsPreferences(lastActiveAtUnix: nowUnix);
      }
    } on Object {
      // Never crash lifecycle hooks if storage is transiently unavailable.
    }
  }

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    final RuntimeBootstrapResult? initial = widget.initialResult;
    if (initial != null) {
      if (_shouldColdStartAutoLock(initial)) {
        _acquireBootOrTeardownLockSync();
        _lockedQuickPayConfig = _captureQuickPayConfig(initial.facade);
        _pendingUnlockedPaymentTarget = null;
        _hasCompletedOnboarding = true;
        _isSessionLocked = true;
        _booting = false;
        _result = const RuntimeBootstrapResult.failure(
          errorCode: 'PIN_LOCKED_COOLDOWN',
          safeMessage: 'Session locked.',
        );
        try {
          initial.facade?.lockAndWipeWebSession();
        } on Object {
          // Proceed to drain even if partially wiped.
        }
        initial.facade?.disposeAndDrain().ignore();
        _syncDeepLinkSessionGuard();
        _appDeepLinkBridge.clearPendingUri().ignore();
        return;
      }
      _result = initial;
      _booting = false;
      _hasCompletedOnboarding =
          !initial.isNativeAndroidRuntime || initial.hasPersonalVault;
      _syncDeepLinkSessionGuard();
      if (!_isUnlockedNormalShellReady()) {
        _acquireBootOrTeardownLockSync();
        _maybeConsumeOnboardingInviteDeepLink().ignore();
      } else if (!widget.isWeb) {
        WidgetsBinding.instance.addPostFrameCallback((_) {
          if (mounted && _isUnlockedNormalShellReady()) {
            widget.screenSecurityController.ensureDefaultProtection().ignore();
          }
        });
      }
    } else {
      _booting = true;
      // SEC-B1-01 #1: Hold explicit ref-counted FLAG_SECURE lock throughout
      // cold-start splash, async bootstrap, error app, and onboarding/locked flows.
      _acquireBootOrTeardownLockSync();
      _syncDeepLinkSessionGuard();
      _runInitialBootstrap().ignore();
    }
  }

  Future<RuntimeBootstrapResult> _loadBootstrap() {
    final Future<RuntimeBootstrapResult> Function()? loader =
        widget.bootstrapLoader;
    if (loader != null) {
      return loader();
    }
    return bootstrapNativeRuntimeIfAndroid(isWeb: widget.isWeb);
  }

  Future<void> _runInitialBootstrap() async {
    RuntimeBootstrapResult res;
    try {
      res = await _loadBootstrap();
    } on Object {
      res = const RuntimeBootstrapResult.failure(
        errorCode: 'KEYSTORE_UNAVAILABLE',
        safeMessage:
            'Secure device storage is unavailable right now. Tap Retry to try again.',
      );
    }
    if (!mounted) {
      res.facade?.disposeAndDrain().ignore();
      return;
    }
    if (_shouldColdStartAutoLock(res)) {
      await _acquireBootOrTeardownLock();
      final LockScreenQuickPayConfig? capturedQuickPay =
          _captureQuickPayConfig(res.facade);
      try {
        res.facade?.lockAndWipeWebSession();
      } on Object {
        // Proceed to drain even if partially wiped.
      }
      await res.facade?.disposeAndDrain();
      if (!mounted) return;
      setState(() {
        _lockedQuickPayConfig = capturedQuickPay;
        _pendingUnlockedPaymentTarget = null;
        _isSessionLocked = true;
        _hasCompletedOnboarding = true;
        _booting = false;
        _result = const RuntimeBootstrapResult.failure(
          errorCode: 'PIN_LOCKED_COOLDOWN',
          safeMessage: 'Session locked.',
        );
      });
      _syncDeepLinkSessionGuard();
      _appDeepLinkBridge.clearPendingUri().ignore();
      return;
    }
    setState(() {
      _result = res;
      _booting = false;
      _hasCompletedOnboarding =
          !res.isNativeAndroidRuntime || res.hasPersonalVault;
    });
    _syncDeepLinkSessionGuard();
    if (_isUnlockedNormalShellReady()) {
      _scheduleReleaseBootLockIfUnlocked();
    } else {
      _maybeConsumeOnboardingInviteDeepLink().ignore();
    }
  }

  Future<void> _retryBootstrap() async {
    if (_retrying) return;
    await _acquireBootOrTeardownLock();
    if (!mounted) return;
    setState(() => _retrying = true);
    RuntimeBootstrapResult next;
    try {
      next = await _loadBootstrap();
    } on Object {
      next = const RuntimeBootstrapResult.failure(
        errorCode: 'KEYSTORE_UNAVAILABLE',
        safeMessage:
            'Secure device storage is unavailable right now. Tap Retry to try again.',
      );
    }
    if (!mounted) {
      next.facade?.disposeAndDrain().ignore();
      return;
    }
    final AppRuntimeFacade? previousFacade = _result?.facade;
    if (_shouldColdStartAutoLock(next)) {
      await _acquireBootOrTeardownLock();
      final LockScreenQuickPayConfig? capturedQuickPay =
          _captureQuickPayConfig(next.facade);
      try {
        next.facade?.lockAndWipeWebSession();
      } on Object {
        // Proceed to drain even if partially wiped.
      }
      await next.facade?.disposeAndDrain();
      if (previousFacade != null && !identical(previousFacade, next.facade)) {
        await previousFacade.disposeAndDrain();
      }
      if (!mounted) return;
      setState(() {
        _lockedQuickPayConfig = capturedQuickPay;
        _pendingUnlockedPaymentTarget = null;
        _isSessionLocked = true;
        _hasCompletedOnboarding = true;
        _booting = false;
        _retrying = false;
        _result = const RuntimeBootstrapResult.failure(
          errorCode: 'PIN_LOCKED_COOLDOWN',
          safeMessage: 'Session locked.',
        );
      });
      _syncDeepLinkSessionGuard();
      _appDeepLinkBridge.clearPendingUri().ignore();
      return;
    }
    setState(() {
      _result = next;
      _booting = false;
      _hasCompletedOnboarding =
          !next.isNativeAndroidRuntime || next.hasPersonalVault;
      _isSessionLocked = false;
      _retrying = false;
    });
    if (previousFacade != null && !identical(previousFacade, next.facade)) {
      await previousFacade.disposeAndDrain();
    }
    _syncDeepLinkSessionGuard();
    if (_isUnlockedNormalShellReady()) {
      _scheduleReleaseBootLockIfUnlocked();
    } else {
      _maybeConsumeOnboardingInviteDeepLink().ignore();
    }
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.inactive ||
        state == AppLifecycleState.paused ||
        state == AppLifecycleState.hidden) {
      if (!widget.isWeb && !_backgroundPrivacyLockHeld) {
        _backgroundPrivacyLockHeld = true;
        widget.screenSecurityController.acquireSensitiveLock().ignore();
      }
      _backgroundedAt ??= _now();
      // Sprint K Bug #2: Persist lastActiveAtUnix on background/pause so cold close
      // + reopen enforces autoLockSeconds across full OS process death!
      final RuntimeBootstrapResult? current = _result;
      if (_isUnlockedNormalShellReady() &&
          current != null &&
          current.isNativeAndroidRuntime &&
          current.facade != null) {
        _stampLastActiveUnix(current.facade);
      }
      return;
    }

    if (state == AppLifecycleState.resumed) {
      final DateTime? bgAt = _backgroundedAt;
      _backgroundedAt = null;
      bool shouldAutoLock = false;
      final RuntimeBootstrapResult? current = _result;
      if (bgAt != null &&
          _isUnlockedNormalShellReady() &&
          current != null &&
          current.isNativeAndroidRuntime &&
          current.facade != null) {
        try {
          final int autoLockSeconds =
              current.facade!.loadSettingsPreferences().autoLockSeconds;
          if (autoLockSeconds > 0 &&
              _now().difference(bgAt) >= Duration(seconds: autoLockSeconds)) {
            shouldAutoLock = true;
          }
        } on Object {
          // Never crash lifecycle resume if preferences are transiently unavailable.
        }
      }
      if (shouldAutoLock) {
        // Acquire teardown lock BEFORE releasing the background lock (zero unprotected gap).
        _acquireBootOrTeardownLockSync();
        _handleLockRequested().ignore();
      }
      if (_backgroundPrivacyLockHeld) {
        _backgroundPrivacyLockHeld = false;
        widget.screenSecurityController.releaseSensitiveLock().ignore();
      }
    }
  }

  Future<void> _handleLockRequested() async {
    if (_lockingSession) return;
    _lockingSession = true;
    try {
      // SEC-B1-01 #1: Re-assert FLAG_SECURE BEFORE async wipe & disposeAndDrain
      // so no sensitive frame can be captured during lock teardown!
      await _acquireBootOrTeardownLock();
      // SEC-SJ-03: Unconditionally clear any buffered deep-link URIs on lock!
      _appDeepLinkBridge.updateSessionGuard(
        isSessionUnlocked: false,
        isDeviceProvisioned: true,
      );
      _appDeepLinkBridge.clearPendingUri().ignore();
      final AppRuntimeFacade? current = _result?.facade;
      final LockScreenQuickPayConfig? capturedQuickPay =
          _captureQuickPayConfig(current);
      if (current != null) {
        // SEC-SK-01: Persist an expired sentinel strictly BEFORE lockAndWipeWebSession()
        // so force-closing & immediately reopening after tapping Lock App stays locked!
        try {
          current.updateSettingsPreferences(lastActiveAtUnix: 1);
        } on Object {
          // Proceed to wipe & lock even if preferences write fails.
        }
        try {
          current.lockAndWipeWebSession();
        } on Object {
          // Proceed to drain and lock even if partially wiped.
        }
        await current.disposeAndDrain();
      }
      if (!mounted) return;
      setState(() {
        _lockedQuickPayConfig = capturedQuickPay;
        _pendingUnlockedPaymentTarget = null;
        _isSessionLocked = true;
        _result = const RuntimeBootstrapResult.failure(
          errorCode: 'PIN_LOCKED_COOLDOWN',
          safeMessage: 'Session locked.',
        );
      });
    } finally {
      _lockingSession = false;
    }
  }

  Future<void> _handleResetToOnboarding() async {
    await _acquireBootOrTeardownLock();
    // SEC-SJ-01 & SEC-SJ-03: Wipe hardware biometric PIN material and buffered deep links on device reset!
    BiometricAuthBridge.shared.wipeAllSlots().ignore();
    _appDeepLinkBridge.clearPendingUri().ignore();
    _pendingOnboardingInviteUri = null;
    _lockedQuickPayConfig = null;
    _pendingUnlockedPaymentTarget = null;
    _appDeepLinkBridge.updateSessionGuard(
      isSessionUnlocked: false,
      isDeviceProvisioned: false,
    );
    final RuntimeBootstrapResult? previous = _result;
    final AppRuntimeFacade? current = previous?.facade;
    final bool isNativeRuntime =
        previous?.isNativeAndroidRuntime ?? !widget.isWeb;
    if (current != null) {
      // SEC-SA-01 / SEC-SA-02: Strictly close SQLite completely BEFORE invoking
      // Kotlin KeystoreVaultBridge.wipeMasterStorageKey (which zeroes & deletes
      // kijiji_vault.db*, deletes KEY_ALIAS, and zeroes & deletes kijiji_msk.bin*).
      await current.disposeAndDrain();
      bool wiped = false;
      try {
        wiped = await current.completeNativeDeviceResetStorageWipe();
      } on Object {
        wiped = false;
      }
      if (!wiped && isNativeRuntime) {
        if (!mounted) return;
        setState(() {
          _result = const RuntimeBootstrapResult.failure(
            errorCode: 'KEYSTORE_UNAVAILABLE',
            safeMessage:
                'Device storage wipe did not complete cleanly. Please retry.',
          );
          _booting = false;
          _isSessionLocked = false;
          _hasCompletedOnboarding = false;
        });
        return;
      }
    }
    RuntimeBootstrapResult next;
    try {
      next = await _loadBootstrap();
    } on Object {
      next = const RuntimeBootstrapResult.failure(
        errorCode: 'KEYSTORE_UNAVAILABLE',
        safeMessage:
            'Secure device storage could not be re-initialized. Tap Retry to continue.',
      );
    }
    if (!mounted) {
      next.facade?.disposeAndDrain().ignore();
      return;
    }
    setState(() {
      _result = next;
      _booting = false;
      _isSessionLocked = false;
      _hasCompletedOnboarding = false;
    });
    if (_isUnlockedNormalShellReady()) {
      _scheduleReleaseBootLockIfUnlocked();
    }
  }

  Future<WalletOperationResult> _handleUnlockWithPin(String spendPin) async {
    RuntimeBootstrapResult next;
    try {
      next = await _loadBootstrap();
    } on Object {
      next = const RuntimeBootstrapResult.failure(
        errorCode: 'KEYSTORE_UNAVAILABLE',
        safeMessage:
            'Secure device storage could not be unlocked. Please try again.',
      );
    }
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
    _stampLastActiveUnix(reopened);
    if (!mounted) {
      await reopened.disposeAndDrain();
      return pinRes;
    }
    setState(() {
      _result = next;
      _hasCompletedOnboarding = true;
      _isSessionLocked = false;
      _lockedQuickPayConfig = null;
    });
    _syncDeepLinkSessionGuard();
    if (_isUnlockedNormalShellReady()) {
      _scheduleReleaseBootLockIfUnlocked();
    } else {
      _maybeConsumeOnboardingInviteDeepLink().ignore();
    }
    return pinRes;
  }

  /// Zeroizable byte-buffer Spend PIN unlock (`SEC-SJ-01`, `Sprint K` Bug #2).
  /// Used by both Biometric Lock Screen auto-unlock and unified PIN numpad unlock.
  Future<WalletOperationResult> _handleUnlockWithPinBytes(
    Uint8List pinBytes,
  ) async {
    try {
      RuntimeBootstrapResult next;
      try {
        next = await _loadBootstrap();
      } on Object {
        next = const RuntimeBootstrapResult.failure(
          errorCode: 'KEYSTORE_UNAVAILABLE',
          safeMessage:
              'Secure device storage could not be unlocked. Please try again.',
        );
      }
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
      final WalletOperationResult pinRes = reopened.unlockSpendPinBytes(
        pinBytes,
        slot: ProfileSlot.personal,
      );
      if (!pinRes.success) {
        await reopened.disposeAndDrain();
        return pinRes;
      }
      _stampLastActiveUnix(reopened);
      if (!mounted) {
        await reopened.disposeAndDrain();
        return pinRes;
      }
      setState(() {
        _result = next;
        _hasCompletedOnboarding = true;
        _isSessionLocked = false;
        _lockedQuickPayConfig = null;
      });
      _syncDeepLinkSessionGuard();
      if (_isUnlockedNormalShellReady()) {
        _scheduleReleaseBootLockIfUnlocked();
      } else {
        _maybeConsumeOnboardingInviteDeepLink().ignore();
      }
      return pinRes;
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(pinBytes);
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _appDeepLinkBridge.clearPendingUri().ignore();
    if (_backgroundPrivacyLockHeld) {
      _backgroundPrivacyLockHeld = false;
      widget.screenSecurityController.releaseSensitiveLock().ignore();
    }
    if (_bootOrTeardownLockHeld) {
      _bootOrTeardownLockHeld = false;
      widget.screenSecurityController.releaseSensitiveLock().ignore();
    }
    _result?.facade?.disposeAndDrain().ignore();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (_booting || _result == null) {
      return ScreenSecurityScope(
        controller: widget.screenSecurityController,
        child: const KijijiLaunchSplashApp(),
      );
    }
    final RuntimeBootstrapResult resolved = _result!;
    return buildRootAppForUri(
      widget.baseUri,
      isWeb: widget.isWeb,
      bootstrapResult: resolved,
      screenSecurityController: widget.screenSecurityController,
      onRetryBootstrap: _retrying ? null : () => _retryBootstrap().ignore(),
      onOnboardingComplete: () {
        _stampLastActiveUnix(_result?.facade);
        setState(() {
          _hasCompletedOnboarding = true;
          _pendingOnboardingInviteUri = null;
        });
        _syncDeepLinkSessionGuard();
        _scheduleReleaseBootLockIfUnlocked();
      },
      onLockRequested: resolved.isNativeAndroidRuntime
          ? _handleLockRequested
          : null,
      onCommunityLeft: () {
        if (!mounted) return;
        if (!_isUnlockedNormalShellReady()) {
          _acquireBootOrTeardownLockSync();
        }
        setState(() {});
        _syncDeepLinkSessionGuard();
        if (!_isUnlockedNormalShellReady()) {
          _maybeConsumeOnboardingInviteDeepLink().ignore();
        }
      },
      onResetToOnboarding: resolved.isNativeAndroidRuntime
          ? _handleResetToOnboarding
          : null,
      isSessionLocked: _isSessionLocked,
      onUnlockWithPin: _handleUnlockWithPin,
      onUnlockWithPinBytes: _handleUnlockWithPinBytes,
      biometricBridge: widget.biometricBridge,
      forceOnboardingComplete: _hasCompletedOnboarding,
      initialCommunityInviteUri: _pendingOnboardingInviteUri,
      lockedQuickPayConfig: _lockedQuickPayConfig,
      onRequestQuickInvoice: widget.quickInvoiceRequester ??
          ({required String lud16, required int amountSats}) =>
              requestLockedLnurlInvoiceZeroVault(
                isWeb: widget.isWeb,
                lud16: lud16,
                amountSats: amountSats,
              ),
      onVerifyQuickPayment: widget.quickPaymentVerifier ??
          ({required String verifyUrl}) => verifyLockedLnurlPaymentZeroVault(
                isWeb: widget.isWeb,
                verifyUrl: verifyUrl,
              ),
      onScanLockedPaymentQr: widget.lockedPaymentQrScanner,
      onUnlockWithScannedTarget: (String scannedTarget) {
        if (!mounted || !_isUnlockedNormalShellReady()) return;
        final String trimmed = scannedTarget.trim();
        if (trimmed.isEmpty) return;
        setState(() => _pendingUnlockedPaymentTarget = trimmed);
      },
      initialPaymentTarget: _pendingUnlockedPaymentTarget,
      onInitialPaymentTargetConsumed: () {
        if (!mounted || _pendingUnlockedPaymentTarget == null) return;
        setState(() => _pendingUnlockedPaymentTarget = null);
      },
      nowProvider: widget.nowProvider,
    );
  }
}

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  SystemChrome.setSystemUIOverlayStyle(KijijiTokens.darkHeaderOverlayStyle);
  ErrorWidget.builder = (FlutterErrorDetails details) {
    return const ColoredBox(
      color: Color(0xFFFBF9F5),
      child: Center(
        child: Padding(
          padding: EdgeInsets.all(24),
          child: Directionality(
            textDirection: TextDirection.ltr,
            child: Text(
              'Kijiji encountered a display issue. Please restart the app.',
              textAlign: TextAlign.center,
              style: TextStyle(
                fontSize: 14,
                fontWeight: FontWeight.w600,
                color: KijijiTokens.inkPrimary,
                decoration: TextDecoration.none,
              ),
            ),
          ),
        ),
      ),
    );
  };
  final ScreenSecurityController screenSecurity = ScreenSecurityController(
    defaultSecure: false,
  );
  runApp(
    KijijiRootBootstrapHost(
      baseUri: Uri.base,
      isWeb: kIsWeb,
      screenSecurityController: screenSecurity,
    ),
  );
}
