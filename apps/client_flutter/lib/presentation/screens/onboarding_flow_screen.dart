/// Tier-3 Neutral Kijiji First-Launch Onboarding Flow (`ARCH-M2S2-001` §3, `MILESTONE_2_KIJIJI_UX_SPEC.md` Surface 1).
///
/// 4-Step Real-Phone Flow:
/// 1. Neutral Welcome (`kijiji_onboard_welcome`, `kijiji_onboard_create_btn`)
/// 2. Mandatory User-Chosen Spend PIN (`4..=12` ASCII digits, `0` defaults) -> `provisionSovereignAccount`
/// 3. Join Community (Scan QR or Enter Invite Code / Community Address -> 7-Field NIP-11 Preview -> `joinCommunityLive`)
/// 4. Decision A2 12-Word Backup Offer & 3-Word Quiz (or Skip to explore in `LOCKED_UNBACKED`)
///
/// Security & Layer Invariants:
/// - Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, or `lib/core/security/**` imports.
/// - Strictly Neutral (`NEG-19`): ZERO pilot strings; Community Address starts EMPTY with RFC 2606 `.example` hint.
/// - Zero banned jargon (`Spark`, `L1`, `NIP-42`, `nsec`, `npub`, `BIP-39`, `StrongBox`, `relay`) in primary UI copy.
/// - Enforces Android `FLAG_SECURE` via Tier-2 `ScreenSecurityController` across Spend PIN and 12-word reveal/quiz.
/// - Extracts invite code directly into a mutable `Uint8List` zeroized in `finally`, and clears PIN/invite inputs immediately.

import 'dart:convert' show utf8;
import 'dart:typed_data' show Uint8List;

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/screen_security_controller.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/blossom_image.dart';
import '../widgets/recovery_mnemonic_reveal_sheet.dart';
import '../widgets/rounded_sheet.dart' show effectiveBottomSafeInset;
import '../widgets/stift_icon.dart';

/// Optional QR scanner hook returning a raw `nostr+community://` or `wss://` URI string.
typedef OnboardingQrScanner = Future<String?> Function();

class KijijiOnboardingFlow extends StatefulWidget {
  const KijijiOnboardingFlow({
    super.key,
    required this.facade,
    required this.onOnboardingComplete,
    this.screenSecurity,
    this.onScanQrUri,
    this.initialCommunityInviteUri,
    this.requireCommunityOnly = false,
    this.enableNativeQrScanner = false,
  });

  final AppRuntimeFacade facade;
  final VoidCallback onOnboardingComplete;
  final ScreenSecurityController? screenSecurity;
  final OnboardingQrScanner? onScanQrUri;
  final String? initialCommunityInviteUri;

  /// When `true` (Sprint L Punt 2 Mandatory Community Gate), opens directly on
  /// Step 2 (Join a Community) for an existing personal vault, exposes the
  /// Spend-PIN-gated 12-word recovery escape hatch, and enters Kijiji right
  /// after joining a community without repeating PIN/Backup/Profile setup.
  final bool requireCommunityOnly;

  /// Enables the live FOSS CameraX QR scanner button even when [onScanQrUri]
  /// is not explicitly overridden (used on native Android).
  final bool enableNativeQrScanner;

  @override
  State<KijijiOnboardingFlow> createState() => _KijijiOnboardingFlowState();
}

class _KijijiOnboardingFlowState extends State<KijijiOnboardingFlow> {
  // 0 = Welcome, 1 = Create & Confirm Spend PIN, 2 = Join Community & 7-Field Preview,
  // 3 = 12-Word Backup Offer / Quiz, 4 = Rich Onboarding Profile & Merchant Claim (`Sprint L`),
  // 10 = Import Existing Account (Full Account Restore OR Bitcoin Wallet Only 12 Words)
  static const int _stepDisplayName = 4;
  static const int _stepImportAccount = 10;
  static const List<({String id, String l10nKey, String canonicalCategory})>
      _shopCategories =
      <({String id, String l10nKey, String canonicalCategory})>[
    (
      id: 'food',
      l10nKey: 'onboarding_shop_cat_food',
      canonicalCategory: 'Food & Market',
    ),
    (
      id: 'services',
      l10nKey: 'onboarding_shop_cat_services',
      canonicalCategory: 'Services',
    ),
    (
      id: 'crafts',
      l10nKey: 'onboarding_shop_cat_crafts',
      canonicalCategory: 'Crafts & Goods',
    ),
    (
      id: 'cafe',
      l10nKey: 'onboarding_shop_cat_cafe',
      canonicalCategory: 'Cafe & Dining',
    ),
    (
      id: 'health',
      l10nKey: 'onboarding_shop_cat_health',
      canonicalCategory: 'Health',
    ),
    (
      id: 'other',
      l10nKey: 'onboarding_shop_cat_other',
      canonicalCategory: 'Other',
    ),
  ];
  late int _step = widget.requireCommunityOnly ? 2 : 0;
  bool _isImportFlow = false;
  bool _walletOnlyRestoreMode = false;
  bool _importedWalletAlreadyBackedUp = false;
  late bool _hasProvisionedPersonalVault = widget.requireCommunityOnly;

  final TextEditingController _pinController = TextEditingController();
  final TextEditingController _pinConfirmController = TextEditingController();
  final TextEditingController _nostrKeyController = TextEditingController();
  final TextEditingController _nostrPassphraseController =
      TextEditingController();
  final TextEditingController _walletMnemonicController =
      TextEditingController();
  final TextEditingController _communityAddressController =
      TextEditingController();
  final TextEditingController _inviteCodeController = TextEditingController();
  final TextEditingController _displayNameController = TextEditingController();
  final TextEditingController _shopNameController = TextEditingController();
  final TextEditingController _shopLandmarkController = TextEditingController();
  String? _displayNameError;
  bool _isUploadingPhoto = false;
  String? _photoUploadError;
  bool _wantsLocalShop = false;
  String? _selectedShopCategory;
  String? _merchantClaimError;
  final List<TextEditingController> _quizControllers = <TextEditingController>[
    TextEditingController(),
    TextEditingController(),
    TextEditingController(),
  ];

  ScreenSecurityController? _activeScreenSecurity;
  bool _obscureSpendPin = true;
  bool _obscureSpendPinConfirm = true;
  bool _obscureNostrKey = true;
  bool _obscureNostrPassphrase = true;
  bool _obscureWalletMnemonic = true;
  bool _restoreWalletMnemonic = false;
  String? _importError;
  bool _showManualJoinFields = false;
  bool _isBusy = false;
  String? _pinError;
  String? _hydrationNotice;
  String? _joinError;
  bool _joinErrorIsOffline = false;
  Nip11CommunityPreviewDto? _preview;
  Uint8List? _pendingQrInviteUtf8;

  // Step 4 Backup Offer & Quiz
  BackupWordsResult? _backupWords;
  bool _inQuizSubstep = false;
  List<int> _quizIndices = const <int>[0, 5, 11];
  String? _backupError;

  @override
  void initState() {
    super.initState();
    _activeScreenSecurity =
        widget.screenSecurity ??
        ScreenSecurityScope.readOf(context) ??
        ScreenSecurityController.shared;
    _activeScreenSecurity!.acquireSensitiveLock().ignore();
    final String? initialInvite = widget.initialCommunityInviteUri?.trim();
    if (initialInvite != null && initialInvite.isNotEmpty) {
      final ParsedCommunityInviteUri? parsed =
          parseCommunityInviteUri(initialInvite);
      if (parsed != null) {
        _communityAddressController.text = parsed.canonicalWssUrl;
        _pendingQrInviteUtf8 = parsed.inviteCodeUtf8;
        _showManualJoinFields = true;
      }
    }
  }

  @override
  void didUpdateWidget(covariant KijijiOnboardingFlow oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!identical(oldWidget.screenSecurity, widget.screenSecurity)) {
      final ScreenSecurityController? previous = _activeScreenSecurity;
      final ScreenSecurityController next =
          widget.screenSecurity ??
          ScreenSecurityScope.readOf(context) ??
          ScreenSecurityController.shared;
      if (!identical(previous, next)) {
        _activeScreenSecurity = next;
        next.acquireSensitiveLock().ignore();
        previous?.releaseSensitiveLock().ignore();
      }
    }
    if (widget.requireCommunityOnly && !oldWidget.requireCommunityOnly) {
      _hasProvisionedPersonalVault = true;
      _step = 2;
    }
    if (widget.initialCommunityInviteUri !=
        oldWidget.initialCommunityInviteUri) {
      final String? nextInvite = widget.initialCommunityInviteUri?.trim();
      if (nextInvite != null && nextInvite.isNotEmpty) {
        final ParsedCommunityInviteUri? parsed =
            parseCommunityInviteUri(nextInvite);
        if (parsed != null) {
          _wipePendingQrInvite();
          _communityAddressController.text = parsed.canonicalWssUrl;
          _pendingQrInviteUtf8 = parsed.inviteCodeUtf8;
          _showManualJoinFields = true;
        }
      }
    }
  }

  @override
  void dispose() {
    _activeScreenSecurity?.releaseSensitiveLock().ignore();
    _activeScreenSecurity = null;
    _wipePendingQrInvite();
    _clearImportSecretControllers();
    _nostrKeyController.dispose();
    _nostrPassphraseController.dispose();
    _walletMnemonicController.dispose();
    _pinController.clear();
    _pinController.dispose();
    _pinConfirmController.clear();
    _pinConfirmController.dispose();
    _communityAddressController.clear();
    _communityAddressController.dispose();
    _inviteCodeController.clear();
    _inviteCodeController.dispose();
    _displayNameController.clear();
    _displayNameController.dispose();
    _shopNameController.clear();
    _shopNameController.dispose();
    _shopLandmarkController.clear();
    _shopLandmarkController.dispose();
    for (final TextEditingController ctrl in _quizControllers) {
      ctrl.clear();
      ctrl.dispose();
    }
    _backupWords = null;
    super.dispose();
  }

  void _clearImportSecretControllers() {
    _nostrKeyController.clear();
    _nostrPassphraseController.clear();
    _walletMnemonicController.clear();
  }

  void _wipePendingQrInvite() {
    AppRuntimeFacade.zeroizeByteBuffer(_pendingQrInviteUtf8);
    _pendingQrInviteUtf8 = null;
  }

  bool get _enteredKeyIsNpub =>
      _nostrKeyController.text.trim().toLowerCase().startsWith('npub1');

  bool get _enteredKeyIsNcryptsec =>
      _nostrKeyController.text.trim().toLowerCase().startsWith('ncryptsec1');

  void _continueFromImportStep() {
    if (_isBusy) return;
    if (_walletOnlyRestoreMode) {
      final List<String> words = _walletMnemonicController.text
          .trim()
          .split(RegExp(r'\s+'))
          .where((String w) => w.isNotEmpty)
          .toList();
      if (words.length != 12) {
        setState(() {
          _importError = 'Enter all 12 recovery words separated by spaces.';
        });
        return;
      }
      setState(() {
        _importError = null;
        _pinError = null;
        _step = 1;
      });
      return;
    }
    final String cleanKey = _nostrKeyController.text.trim();
    final String lowerKey = cleanKey.toLowerCase();
    if (cleanKey.isEmpty) {
      setState(() {
        _importError =
            'Paste your private nsec1... or encrypted ncryptsec1... key to continue.';
      });
      return;
    }
    if (lowerKey.startsWith('npub1')) {
      setState(() {
        _importError =
            "That's your public npub address — to sign in and post, paste your private nsec1... or encrypted ncryptsec1... key.";
      });
      return;
    }
    final bool isNsec = lowerKey.startsWith('nsec1') && lowerKey.length >= 45;
    final bool isNcryptsec =
        lowerKey.startsWith('ncryptsec1') && lowerKey.length >= 50;
    if (!isNsec && !isNcryptsec) {
      setState(() {
        _importError =
            'Enter a valid private nsec1... or encrypted ncryptsec1... key.';
      });
      return;
    }
    if (isNcryptsec && _nostrPassphraseController.text.isEmpty) {
      setState(() {
        _importError =
            'Enter the backup passphrase for your encrypted ncryptsec1... key.';
      });
      return;
    }
    if (_restoreWalletMnemonic) {
      final List<String> words = _walletMnemonicController.text
          .trim()
          .split(RegExp(r'\s+'))
          .where((String w) => w.isNotEmpty)
          .toList();
      if (words.length != 12) {
        setState(() {
          _importError =
              'Enter all 12 recovery words separated by spaces, or switch off wallet restore to create a fresh Bitcoin wallet.';
        });
        return;
      }
    }
    setState(() {
      _importError = null;
      _pinError = null;
      _step = 1;
    });
  }

  static const Set<String> _retryableImportErrorCodes = <String>{
    'INVALID_PASSPHRASE',
    'NIP49_WRONG_PASSPHRASE',
    'NIP49_DECRYPT_FAILED',
    'PIN_INVALID_FORMAT',
    'PIN_LOCKED_COOLDOWN',
  };

  Future<void> _hydrateImportedProfileBestEffort() async {
    try {
      final ProfileHydrationResult hydrated =
          await widget.facade.hydrateOwnProfileFromPublicRelays();
      if (!mounted || !hydrated.success || !hydrated.hydrated) {
        return;
      }
      final String? name = hydrated.displayName?.trim();
      setState(() {
        _hydrationNotice = (name != null && name.isNotEmpty)
            ? 'Loaded your Nostr profile ($name).'
            : 'Loaded your existing Nostr profile.';
      });
    } on Object {
      // Best-effort non-blocking hydration; stay calm if relays are offline.
    }
  }

  Future<void> _submitSpendPin() async {
    if (_isBusy) return;
    final String pin = _pinController.text.trim();
    final String confirm = _pinConfirmController.text.trim();

    if (!isValidSpendPinFormat(pin)) {
      _pinConfirmController.clear();
      setState(() {
        _pinError = 'PIN must be 4 to 12 digits';
      });
      return;
    }
    if (pin != confirm) {
      _pinConfirmController.clear();
      setState(() {
        _pinError = "PINs don't match";
      });
      return;
    }

    setState(() {
      _isBusy = true;
      _pinError = null;
    });

    WalletOperationResult res = WalletOperationResult(
      success: false,
      errorCode: 'KEYSTORE_UNAVAILABLE',
      message: _isImportFlow
          ? 'Unable to import your account right now. Please check your key and try again.'
          : 'Unable to create your account right now. Please try again.',
    );
    bool succeeded = false;
    bool alreadyUnlocked = false;
    bool threwUnexpected = false;
    try {
      if (_isImportFlow && _walletOnlyRestoreMode) {
        final Uint8List mnemonicBytes = Uint8List.fromList(
          utf8.encode(_walletMnemonicController.text.trim()),
        );
        final Uint8List pinBytes = Uint8List.fromList(utf8.encode(pin));
        try {
          final WalletOnlyRestoreResult walletOnlyRes = await widget.facade
              .restoreWalletOnlyFromMnemonic(
            mnemonicBytes: mnemonicBytes,
            spendPinBytes: pinBytes,
          );
          res = WalletOperationResult(
            success: walletOnlyRes.success,
            message: walletOnlyRes.message,
            errorCode: walletOnlyRes.errorCode,
            traceId: walletOnlyRes.traceId,
          );
          if (walletOnlyRes.success) {
            succeeded = true;
            alreadyUnlocked = true;
          }
        } finally {
          AppRuntimeFacade.zeroizeByteBuffer(mnemonicBytes);
          AppRuntimeFacade.zeroizeByteBuffer(pinBytes);
        }
      } else if (_isImportFlow) {
        final String nostrKey = _nostrKeyController.text.trim();
        final String? passphrase =
            _enteredKeyIsNcryptsec ? _nostrPassphraseController.text : null;
        final String? mnemonic = _restoreWalletMnemonic
            ? _walletMnemonicController.text.trim()
            : null;
        res = await widget.facade.importSovereignAccount(
          spendPin: pin,
          nostrKey: nostrKey,
          nostrPassphrase: passphrase,
          walletMnemonic: mnemonic,
        );
      } else {
        res = widget.facade.provisionSovereignAccount(pin);
      }
      if (res.success && !succeeded) {
        succeeded = true;
        try {
          alreadyUnlocked = widget.facade.loadHomeSnapshot().isWalletUnlocked;
        } on Object {
          alreadyUnlocked = false;
        }
      }
    } on Object {
      succeeded = false;
      threwUnexpected = true;
    } finally {
      // MED-02 / CR-R2-03 / SEC-S24R2-07: Always clear PIN inputs, wipe passphrase on
      // all failed submits, wipe nsec & mnemonic on success OR terminal errors, and
      // reset _isBusy even if an unexpected exception occurs.
      _pinController.clear();
      _pinConfirmController.clear();
      if (_isImportFlow) {
        final bool isRetryable = !threwUnexpected &&
            res.errorCode != null &&
            _retryableImportErrorCodes.contains(res.errorCode);
        if (succeeded || !isRetryable) {
          _clearImportSecretControllers();
        } else {
          _nostrPassphraseController.clear();
        }
      }
      if (mounted) {
        if (succeeded) {
          final bool triggerImportHydration = _isImportFlow;
          setState(() {
            _isBusy = false;
            _pinError = null;
            _hydrationNotice = null;
            _hasProvisionedPersonalVault = true;
            _importedWalletAlreadyBackedUp = _isImportFlow && alreadyUnlocked;
            _step = 2;
          });
          if (triggerImportHydration) {
            _hydrateImportedProfileBestEffort().ignore();
          }
        } else {
          setState(() {
            _isBusy = false;
            _pinError = res.message.isNotEmpty
                ? res.message
                : (_isImportFlow
                    ? 'Unable to import your account right now. Please check your key and try again.'
                    : 'Unable to create your account right now. Please try again.');
          });
        }
      }
    }
  }

  Future<void> _handleScanRecoveryKeyQr() async {
    if (_isBusy) return;
    final AppLanguage lang = resolveAppLanguage(context);
    final QrScanResult scan =
        await QrScannerBridge.shared.scanQr(QrScanMode.recoveryKey);
    try {
      if (!mounted || scan.isCancelled) return;
      if (!scan.isSuccess || scan.secretBytes == null) {
        setState(() {
          _importError = friendlyWalletErrorMessage(
            lang,
            scan.errorCode ?? 'QR_PAYLOAD_REJECTED',
          );
        });
        return;
      }
      final String decoded = utf8.decode(
        scan.secretBytes!,
        allowMalformed: false,
      );
      setState(() {
        _nostrKeyController.text = decoded;
        _importError = null;
      });
    } on Object {
      if (!mounted) return;
      setState(() {
        _importError = AppStrings.t(lang, 'qr_payload_rejected');
      });
    } finally {
      scan.wipeSecretBytes();
    }
  }

  Future<void> _handleScanQrTap() async {
    if (_isBusy) return;
    final AppLanguage lang = resolveAppLanguage(context);
    final OnboardingQrScanner? scanner = widget.onScanQrUri;
    String? scanned;
    if (scanner != null) {
      scanned = await scanner();
    } else {
      final QrScanResult qr =
          await QrScannerBridge.shared.scanQr(QrScanMode.join);
      if (!mounted) return;
      if (qr.isCancelled) {
        setState(() {
          _showManualJoinFields = true;
          _joinError = null;
          _joinErrorIsOffline = false;
        });
        return;
      }
      if (!qr.isSuccess || qr.payload == null || qr.payload!.isEmpty) {
        setState(() {
          _showManualJoinFields = true;
          _joinError = friendlyWalletErrorMessage(
            lang,
            qr.errorCode ?? 'CAMERA_UNAVAILABLE',
          );
          _joinErrorIsOffline = false;
        });
        return;
      }
      scanned = qr.payload;
    }
    if (!mounted) return;
    if (scanned == null || scanned.trim().isEmpty) {
      setState(() {
        _showManualJoinFields = true;
        _joinError = null;
        _joinErrorIsOffline = false;
      });
      return;
    }
    final ParsedCommunityInviteUri? parsed = parseCommunityInviteUri(scanned);
    if (parsed == null) {
      setState(() {
        _showManualJoinFields = true;
        _joinError =
            "That invite couldn't be used. Ask for a fresh one and try again.";
        _joinErrorIsOffline = false;
      });
      return;
    }
    _wipePendingQrInvite();
    _communityAddressController.text = parsed.canonicalWssUrl;
    _pendingQrInviteUtf8 = parsed.inviteCodeUtf8;
    setState(() {
      _showManualJoinFields = true;
      _joinError = null;
      _joinErrorIsOffline = false;
    });
    await _checkCommunityPreview();
  }

  Future<void> _checkCommunityPreview() async {
    if (_isBusy) return;
    final String rawInput = _communityAddressController.text.trim();
    final ParsedCommunityInviteUri? parsed = parseCommunityInviteUri(rawInput);
    if (parsed == null) {
      setState(() {
        _preview = null;
        _joinError =
            'Enter a valid encrypted community address (for example wss://community.example).';
        _joinErrorIsOffline = false;
      });
      return;
    }

    if (parsed.inviteCodeUtf8 != null && parsed.inviteCodeUtf8!.isNotEmpty) {
      _wipePendingQrInvite();
      _pendingQrInviteUtf8 = parsed.inviteCodeUtf8;
      // Strip `?invite=...` immediately from the visible TextEditingController (`CR-M22-N2`).
      _communityAddressController.text = parsed.canonicalWssUrl;
    }

    setState(() {
      _isBusy = true;
      _joinError = null;
      _joinErrorIsOffline = false;
    });

    try {
      final Nip11CommunityPreviewDto preview =
          await widget.facade.fetchCommunityNip11Preview(parsed.canonicalWssUrl);
      if (!mounted) return;
      setState(() {
        _isBusy = false;
        _preview = preview;
        _joinError = null;
        _joinErrorIsOffline = false;
      });
    } on RuntimeCommandException catch (err) {
      if (!mounted) return;
      final bool offline = err.errorCode == 'RELAY_UNREACHABLE';
      setState(() {
        _isBusy = false;
        _preview = null;
        _joinErrorIsOffline = offline;
        _joinError = offline
            ? "Couldn't reach this community. Check your internet connection and the address."
            : "That community couldn't be verified right now. Check the address and try again.";
      });
    } on Object {
      if (!mounted) return;
      setState(() {
        _isBusy = false;
        _preview = null;
        _joinErrorIsOffline = true;
        _joinError =
            "Couldn't reach this community. Check your internet connection and the address.";
      });
    }
  }

  Future<void> _confirmJoinCommunity() async {
    final Nip11CommunityPreviewDto? preview = _preview;
    if (_isBusy || preview == null) return;

    Uint8List? inviteBytes;
    final String typedInvite = _inviteCodeController.text.trim();
    if (typedInvite.isNotEmpty) {
      inviteBytes = Uint8List.fromList(utf8.encode(typedInvite));
      _inviteCodeController.clear();
      _wipePendingQrInvite();
    } else if (_pendingQrInviteUtf8 != null) {
      inviteBytes = _pendingQrInviteUtf8;
      _pendingQrInviteUtf8 = null;
    }

    setState(() {
      _isBusy = true;
      _joinError = null;
      _joinErrorIsOffline = false;
    });

    try {
      await widget.facade.joinCommunityLive(
        relayUrl: preview.canonicalWssUrl,
        inviteCodeUtf8: inviteBytes,
        expectedBlossomUrl: preview.blossomUrl,
      );
      if (!mounted) return;
      if (widget.requireCommunityOnly) {
        _wipePendingQrInvite();
        _inviteCodeController.clear();
        setState(() {
          _isBusy = false;
          _joinError = null;
        });
        widget.onOnboardingComplete();
        return;
      }
      if (_needsDisplayNameStep()) {
        setState(() {
          _isBusy = false;
          _displayNameError = null;
          _photoUploadError = null;
          _merchantClaimError = null;
          _step = _stepDisplayName;
        });
      } else {
        _enterBackupStep();
      }
    } on RuntimeCommandException catch (err) {
      if (!mounted) return;
      final String friendly;
      bool offline = false;
      if (err.errorCode == 'ADMISSION_RATE_LIMITED') {
        friendly = 'Too many attempts. Please wait a few minutes.';
      } else if (err.errorCode == 'RELAY_UNREACHABLE') {
        offline = true;
        friendly =
            "Couldn't reach this community. Check your internet connection and the address.";
      } else {
        friendly =
            "That invite couldn't be used. Ask for a fresh one and try again.";
      }
      setState(() {
        _isBusy = false;
        _joinError = friendly;
        _joinErrorIsOffline = offline;
      });
    } on Object {
      if (!mounted) return;
      setState(() {
        _isBusy = false;
        _joinError =
            "That invite couldn't be used. Ask for a fresh one and try again.";
        _joinErrorIsOffline = false;
      });
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(inviteBytes);
    }
  }

  bool _needsDisplayNameStep() {
    try {
      final String name =
          widget.facade.loadOwnProfile(isShop: false).displayName.trim();
      if (name.isEmpty) return true;
      final String lower = name.toLowerCase();
      return lower == 'community member' ||
          lower == 'kijiji member' ||
          lower == 'neighbor' ||
          lower.startsWith('member ');
    } on Object {
      return true;
    }
  }

  bool _canClaimLocalShop() {
    try {
      if (widget.facade.isActiveMemberTourist) return false;
      final Set<String> roles = widget.facade
          .loadActiveMemberRoles()
          .map((String r) => r.trim().toLowerCase())
          .where((String r) => r.isNotEmpty)
          .toSet();
      if (roles.isEmpty || roles.every((String r) => r == 'tourist')) {
        return false;
      }
      if (roles.any(
        (String r) =>
            r == 'shop_manager' ||
            r == 'cashier_pos' ||
            r == 'verified_merchant' ||
            r == 'merchant_owner',
      )) {
        return false;
      }
      return true;
    } on Object {
      return false;
    }
  }

  bool _isSafePlainText(String value, {required int maxLen}) {
    if (value.isEmpty || value.length > maxLen) return false;
    if (value.contains('<') || value.contains('>')) return false;
    return !RegExp(r'[\u0000-\u001F\u007F\u202A-\u202E\u2066-\u2069]')
        .hasMatch(value);
  }

  Future<void> _pickAndUploadOnboardingPhoto() async {
    if (_isUploadingPhoto || _isBusy) return;
    final AppLanguage lang = resolveAppLanguage(context);
    setState(() {
      _isUploadingPhoto = true;
      _photoUploadError = null;
    });
    PickedProfileImage? picked;
    try {
      picked = await ProfileImagePicker.pickImage();
      if (!mounted) return;
      if (picked == null) {
        setState(() => _isUploadingPhoto = false);
        return;
      }
      final UserProfileModel own = widget.facade.loadOwnProfile(isShop: false);
      final String typedName = _displayNameController.text.trim();
      final String effectiveName =
          typedName.isNotEmpty ? typedName : own.displayName;
      final ProfileOperationResult res =
          await widget.facade.uploadAndSaveOwnProfilePhoto(
        isShop: false,
        image: picked,
        isBanner: false,
        displayName: effectiveName.isNotEmpty ? effectiveName : 'Neighbor',
        about: own.about,
        website: own.website,
        neighborhoodLabel: own.neighborhoodLabel,
      );
      if (!mounted) return;
      setState(() {
        _isUploadingPhoto = false;
        _photoUploadError = res.success
            ? null
            : AppStrings.t(lang, 'onboarding_photo_upload_failed');
      });
    } on ImagePickerException {
      if (!mounted) return;
      setState(() {
        _isUploadingPhoto = false;
        _photoUploadError = AppStrings.t(lang, 'onboarding_photo_upload_failed');
      });
    } on ImageValidationException catch (err) {
      if (!mounted) return;
      setState(() {
        _isUploadingPhoto = false;
        _photoUploadError = err.message;
      });
    } on Object {
      if (!mounted) return;
      setState(() {
        _isUploadingPhoto = false;
        _photoUploadError = AppStrings.t(lang, 'onboarding_photo_upload_failed');
      });
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(picked?.bytes);
      if (mounted && _isUploadingPhoto) {
        setState(() => _isUploadingPhoto = false);
      }
    }
  }

  Future<void> _submitDisplayNameStep({required bool skip}) async {
    if (_isBusy || _isUploadingPhoto) return;
    final AppLanguage lang = resolveAppLanguage(context);
    if (!skip) {
      final String clean = _displayNameController.text.trim();
      if (clean.isNotEmpty && !_isSafePlainText(clean, maxLen: 64)) {
        setState(() {
          _displayNameError =
              'Enter a simple display name (1 to 64 characters).';
        });
        return;
      }

      final bool submitClaim = _wantsLocalShop && _canClaimLocalShop();
      final String cleanShopName = _shopNameController.text.trim();
      final String cleanLandmark = _shopLandmarkController.text.trim();
      if (submitClaim) {
        if (!_isSafePlainText(cleanShopName, maxLen: 64)) {
          setState(() {
            _displayNameError = null;
            _merchantClaimError =
                AppStrings.t(lang, 'onboarding_shop_name_required');
          });
          return;
        }
        if (!_isSafePlainText(cleanLandmark, maxLen: 96)) {
          setState(() {
            _displayNameError = null;
            _merchantClaimError =
                AppStrings.t(lang, 'onboarding_shop_landmark_required');
          });
          return;
        }
      }

      setState(() {
        _isBusy = true;
        _displayNameError = null;
        _merchantClaimError = null;
      });

      if (clean.isNotEmpty) {
        try {
          final UserProfileModel own =
              widget.facade.loadOwnProfile(isShop: false);
          widget.facade.updateOwnProfile(
            isShop: false,
            displayName: clean,
            about: own.about,
            website: own.website,
            neighborhoodLabel: own.neighborhoodLabel,
          );
        } on Object {
          // Best-effort profile broadcast; proceed cleanly.
        }
      }

      if (submitClaim) {
        try {
          final MerchantClaimSubmitResult claimRes =
              await widget.facade.submitMerchantClaim(
            shopName: cleanShopName,
            landmarkLabel: cleanLandmark,
            shopCategory: _selectedShopCategory,
          );
          if (!mounted) return;
          if (!claimRes.success) {
            setState(() {
              _isBusy = false;
              _merchantClaimError =
                  AppStrings.t(lang, 'onboarding_merchant_claim_failed');
            });
            return;
          }
        } on Object {
          if (!mounted) return;
          setState(() {
            _isBusy = false;
            _merchantClaimError =
                AppStrings.t(lang, 'onboarding_merchant_claim_failed');
          });
          return;
        }
      }
    }
    if (!mounted) return;
    _enterBackupStep();
  }

  Widget _buildStepDisplayName() {
    final AppLanguage lang = resolveAppLanguage(context);
    final bool disableAnimations = MediaQuery.disableAnimationsOf(context);
    final double bottomSafe = effectiveBottomSafeInset(context);
    final bool showMerchantToggle = _canClaimLocalShop();

    UserProfileModel? ownProfile;
    String? resolvedAvatarUrl;
    try {
      ownProfile = widget.facade.loadOwnProfile(isShop: false);
      final CommunitySummaryModel activeComm =
          widget.facade.loadActiveCommunity();
      final String? allowedBlossom =
          (activeComm.blossomUrl ?? '').trim().isNotEmpty
              ? activeComm.blossomUrl!.trim()
              : null;
      resolvedAvatarUrl = AppRuntimeFacade.resolveDisplayImageUrl(
        ownProfile.pictureUrl,
        isInternational: false,
        showInternationalImages: false,
        allowedBlossomOriginUrl: allowedBlossom,
        privateCommunityHosts: widget.facade.privateCommunityHosts,
        allowPublicHttps: ownProfile.syncProfileToPublicNostr,
      );
    } on Object {
      ownProfile = null;
    }
    final bool hasAvatarBytes = ownProfile?.pictureBytes != null;
    final bool hasAvatarUrl = !hasAvatarBytes && resolvedAvatarUrl != null;
    final bool hasAnyAvatar = hasAvatarBytes || hasAvatarUrl;

    return Padding(
      key: const Key('kijiji_onboard_name_step'),
      padding: EdgeInsets.only(bottom: bottomSafe),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Text(
            AppStrings.t(lang, 'onboarding_profile_title'),
            style: const TextStyle(
              fontSize: 22,
              fontWeight: FontWeight.w800,
              color: KijijiTokens.inkPrimary,
            ),
          ),
          const SizedBox(height: 8),
          Text(
            AppStrings.t(lang, 'onboarding_name_subtitle'),
            style: const TextStyle(
              fontSize: 13.5,
              height: 1.45,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          const SizedBox(height: 16),
          Container(
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: KijijiTokens.surfaceCardWhite,
              borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
              boxShadow: KijijiTokens.cardShadow,
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                // Optional circular avatar preview (72dp) + Add/Change Photo CTA
                Row(
                  children: <Widget>[
                    ClipOval(
                      key: const Key('kijiji_onboard_avatar_preview'),
                      child: Container(
                        width: 72,
                        height: 72,
                        color: KijijiTokens.surfaceSunGold,
                        alignment: Alignment.center,
                        child: hasAvatarBytes
                            ? Image.memory(
                                ownProfile!.pictureBytes!,
                                key: const Key(
                                  'kijiji_onboard_avatar_memory_image',
                                ),
                                width: 72,
                                height: 72,
                                fit: BoxFit.cover,
                                gaplessPlayback: true,
                              )
                            : (hasAvatarUrl
                                ? KijijiBlossomImage(
                                    key: const Key(
                                      'kijiji_onboard_avatar_network_image',
                                    ),
                                    facade: widget.facade,
                                    imageUrl: resolvedAvatarUrl,
                                    allowPublicHttps:
                                        ownProfile?.syncProfileToPublicNostr ??
                                            false,
                                    width: 72,
                                    height: 72,
                                    fit: BoxFit.cover,
                                    fallbackBuilder: (_) =>
                                        const KijijiStiftIcon(
                                      StiftIconId.person,
                                      size: 32,
                                      color: KijijiTokens.surfaceEspresso,
                                    ),
                                  )
                                : const KijijiStiftIcon(
                                    StiftIconId.person,
                                    size: 32,
                                    color: KijijiTokens.surfaceEspresso,
                                  )),
                      ),
                    ),
                    const SizedBox(width: 14),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          FilledButton.tonalIcon(
                            key: const Key('kijiji_onboard_photo_btn'),
                            style: FilledButton.styleFrom(
                              backgroundColor: KijijiTokens.surfacePaper,
                              foregroundColor: KijijiTokens.inkPrimary,
                              minimumSize: const Size(44, 44),
                              padding: const EdgeInsets.symmetric(
                                horizontal: 14,
                                vertical: 10,
                              ),
                              shape: RoundedRectangleBorder(
                                borderRadius: BorderRadius.circular(999),
                              ),
                            ),
                            onPressed: (_isUploadingPhoto || _isBusy)
                                ? null
                                : () =>
                                    _pickAndUploadOnboardingPhoto().ignore(),
                            icon: _isUploadingPhoto
                                ? (disableAnimations
                                    ? const KijijiStiftIcon(
                                        StiftIconId.image,
                                        size: 16,
                                      )
                                    : const SizedBox(
                                        width: 16,
                                        height: 16,
                                        child: CircularProgressIndicator(
                                          strokeWidth: 2,
                                          color: KijijiTokens.surfaceEspresso,
                                        ),
                                      ))
                                : const KijijiStiftIcon(
                                    StiftIconId.image,
                                    size: 16,
                                  ),
                            label: Text(
                              _isUploadingPhoto
                                  ? AppStrings.t(
                                      lang,
                                      'onboarding_photo_uploading',
                                    )
                                  : AppStrings.t(
                                      lang,
                                      hasAnyAvatar
                                          ? 'onboarding_photo_change'
                                          : 'onboarding_photo_add',
                                    ),
                              style: const TextStyle(
                                fontSize: 13,
                                fontWeight: FontWeight.w800,
                              ),
                            ),
                          ),
                          if (_photoUploadError != null) ...<Widget>[
                            const SizedBox(height: 6),
                            Semantics(
                              liveRegion: true,
                              child: Text(
                                _photoUploadError!,
                                key: const Key('kijiji_onboard_photo_error'),
                                style: const TextStyle(
                                  fontSize: 12,
                                  fontWeight: FontWeight.w700,
                                  color: KijijiTokens.statusDanger,
                                ),
                              ),
                            ),
                          ],
                        ],
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 16),
                // Fixed 12px top label (`DC-SJ-07`)
                Text(
                  AppStrings.t(lang, 'onboarding_name_label'),
                  key: const Key('kijiji_onboard_name_top_label'),
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
                const SizedBox(height: 6),
                TextField(
                  key: const Key('kijiji_onboard_name_input'),
                  controller: _displayNameController,
                  maxLength: 64,
                  textInputAction: _wantsLocalShop
                      ? TextInputAction.next
                      : TextInputAction.done,
                  onChanged: (_) {
                    if (_displayNameError != null) {
                      setState(() => _displayNameError = null);
                    }
                  },
                  onSubmitted: (_) {
                    if (!_wantsLocalShop) {
                      _submitDisplayNameStep(skip: false).ignore();
                    }
                  },
                  decoration: InputDecoration(
                    counterText: '',
                    hintText: AppStrings.t(lang, 'onboarding_name_hint'),
                    filled: true,
                    fillColor: KijijiTokens.surfaceEditorialTint,
                    border: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(14),
                      borderSide: BorderSide.none,
                    ),
                  ),
                ),
                if (_displayNameError != null) ...<Widget>[
                  const SizedBox(height: 8),
                  Semantics(
                    liveRegion: true,
                    child: Text(
                      _displayNameError!,
                      style: const TextStyle(
                        fontSize: 12.5,
                        fontWeight: FontWeight.w700,
                        color: KijijiTokens.statusDanger,
                      ),
                    ),
                  ),
                ],
                if (showMerchantToggle) ...<Widget>[
                  const SizedBox(height: 16),
                  const Divider(
                    height: 1,
                    color: KijijiTokens.surfaceCappuccino,
                  ),
                  const SizedBox(height: 6),
                  Material(
                    type: MaterialType.transparency,
                    child: SwitchListTile(
                      key: const Key('kijiji_onboard_merchant_toggle'),
                      contentPadding: EdgeInsets.zero,
                      activeThumbColor: KijijiTokens.surfaceEspresso,
                      activeTrackColor: KijijiTokens.surfaceSunGold,
                      title: Text(
                        AppStrings.t(lang, 'onboarding_merchant_toggle_title'),
                        style: const TextStyle(
                          fontSize: 14,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                      subtitle: Text(
                        AppStrings.t(
                          lang,
                          'onboarding_merchant_toggle_subtitle',
                        ),
                        style: const TextStyle(
                          fontSize: 12,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                      value: _wantsLocalShop,
                      onChanged: _isBusy
                          ? null
                          : (bool next) => setState(() {
                                _wantsLocalShop = next;
                                _merchantClaimError = null;
                              }),
                    ),
                  ),
                  AnimatedSize(
                    duration: disableAnimations
                        ? Duration.zero
                        : const Duration(milliseconds: 180),
                    curve: Curves.easeOutCubic,
                    child: _wantsLocalShop
                        ? Column(
                            crossAxisAlignment: CrossAxisAlignment.stretch,
                            children: <Widget>[
                              const SizedBox(height: 8),
                              Text(
                                AppStrings.t(
                                  lang,
                                  'onboarding_shop_name_label',
                                ),
                                style: const TextStyle(
                                  fontSize: 12,
                                  fontWeight: FontWeight.w700,
                                  color: KijijiTokens.inkSecondary,
                                ),
                              ),
                              const SizedBox(height: 6),
                              TextField(
                                key: const Key(
                                  'kijiji_onboard_shop_name_input',
                                ),
                                controller: _shopNameController,
                                maxLength: 64,
                                textInputAction: TextInputAction.next,
                                onChanged: (_) {
                                  if (_merchantClaimError != null) {
                                    setState(() => _merchantClaimError = null);
                                  }
                                },
                                decoration: InputDecoration(
                                  counterText: '',
                                  hintText: AppStrings.t(
                                    lang,
                                    'onboarding_shop_name_hint',
                                  ),
                                  filled: true,
                                  fillColor: KijijiTokens.surfaceEditorialTint,
                                  border: OutlineInputBorder(
                                    borderRadius: BorderRadius.circular(14),
                                    borderSide: BorderSide.none,
                                  ),
                                ),
                              ),
                              const SizedBox(height: 12),
                              Text(
                                AppStrings.t(
                                  lang,
                                  'onboarding_shop_landmark_label',
                                ),
                                style: const TextStyle(
                                  fontSize: 12,
                                  fontWeight: FontWeight.w700,
                                  color: KijijiTokens.inkSecondary,
                                ),
                              ),
                              const SizedBox(height: 6),
                              TextField(
                                key: const Key(
                                  'kijiji_onboard_shop_landmark_input',
                                ),
                                controller: _shopLandmarkController,
                                maxLength: 96,
                                textInputAction: TextInputAction.done,
                                onChanged: (_) {
                                  if (_merchantClaimError != null) {
                                    setState(() => _merchantClaimError = null);
                                  }
                                },
                                decoration: InputDecoration(
                                  counterText: '',
                                  hintText: AppStrings.t(
                                    lang,
                                    'onboarding_shop_landmark_hint',
                                  ),
                                  filled: true,
                                  fillColor: KijijiTokens.surfaceEditorialTint,
                                  border: OutlineInputBorder(
                                    borderRadius: BorderRadius.circular(14),
                                    borderSide: BorderSide.none,
                                  ),
                                ),
                              ),
                              const SizedBox(height: 12),
                              Text(
                                AppStrings.t(
                                  lang,
                                  'onboarding_shop_category_label',
                                ),
                                style: const TextStyle(
                                  fontSize: 12,
                                  fontWeight: FontWeight.w700,
                                  color: KijijiTokens.inkSecondary,
                                ),
                              ),
                              const SizedBox(height: 8),
                              Wrap(
                                spacing: 6,
                                runSpacing: 6,
                                children: _shopCategories.map((
                                  ({
                                    String id,
                                    String l10nKey,
                                    String canonicalCategory,
                                  }) cat,
                                ) {
                                  final bool selected =
                                      _selectedShopCategory ==
                                          cat.canonicalCategory;
                                  return ChoiceChip(
                                    key: Key('kijiji_onboard_shop_cat_${cat.id}'),
                                    label: Text(
                                      AppStrings.t(lang, cat.l10nKey),
                                      style: const TextStyle(
                                        fontSize: 12,
                                        fontWeight: FontWeight.w700,
                                        color: KijijiTokens.surfaceEspresso,
                                      ),
                                    ),
                                    selected: selected,
                                    selectedColor: KijijiTokens.surfaceSunGold,
                                    backgroundColor: KijijiTokens.surfacePaper,
                                    side: BorderSide.none,
                                    materialTapTargetSize:
                                        MaterialTapTargetSize.padded,
                                    onSelected: _isBusy
                                        ? null
                                        : (bool on) => setState(() {
                                              _selectedShopCategory = on
                                                  ? cat.canonicalCategory
                                                  : null;
                                            }),
                                  );
                                }).toList(growable: false),
                              ),
                              if (_merchantClaimError != null) ...<Widget>[
                                const SizedBox(height: 10),
                                Semantics(
                                  liveRegion: true,
                                  child: Container(
                                    key: const Key(
                                      'kijiji_onboard_merchant_error_banner',
                                    ),
                                    padding: const EdgeInsets.all(12),
                                    decoration: BoxDecoration(
                                      color: KijijiTokens.statusDangerTint,
                                      borderRadius: BorderRadius.circular(14),
                                    ),
                                    child: Row(
                                      crossAxisAlignment:
                                          CrossAxisAlignment.start,
                                      children: <Widget>[
                                        const Padding(
                                          padding: EdgeInsets.only(top: 1),
                                          child: KijijiStiftIcon(
                                            StiftIconId.alertCircle,
                                            size: 18,
                                            color: KijijiTokens.statusDanger,
                                          ),
                                        ),
                                        const SizedBox(width: 8),
                                        Expanded(
                                          child: Text(
                                            _merchantClaimError!,
                                            style: const TextStyle(
                                              fontSize: 12.5,
                                              fontWeight: FontWeight.w700,
                                              color: KijijiTokens.inkPrimary,
                                            ),
                                          ),
                                        ),
                                      ],
                                    ),
                                  ),
                                ),
                              ],
                            ],
                          )
                        : const SizedBox.shrink(),
                  ),
                ],
                const SizedBox(height: 16),
                FilledButton(
                  key: const Key('kijiji_onboard_name_continue_btn'),
                  style: FilledButton.styleFrom(
                    backgroundColor: KijijiTokens.accentBitcoin,
                    foregroundColor: KijijiTokens.surfaceEspresso,
                    minimumSize: const Size(double.infinity, 48),
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(999),
                    ),
                  ),
                  onPressed: (_isBusy || _isUploadingPhoto)
                      ? null
                      : () => _submitDisplayNameStep(skip: false).ignore(),
                  child: _isBusy
                      ? (disableAnimations
                          ? Text(
                              AppStrings.t(lang, 'onboarding_submitting_cta'),
                              style: const TextStyle(
                                fontSize: 15,
                                fontWeight: FontWeight.w800,
                              ),
                            )
                          : const SizedBox(
                              width: 20,
                              height: 20,
                              child: CircularProgressIndicator(
                                strokeWidth: 2.2,
                                color: KijijiTokens.surfaceEspresso,
                              ),
                            ))
                      : Text(
                          AppStrings.t(lang, 'onboarding_name_continue'),
                          style: const TextStyle(
                            fontSize: 15,
                            fontWeight: FontWeight.w800,
                          ),
                        ),
                ),
                const SizedBox(height: 8),
                TextButton(
                  key: const Key('kijiji_onboard_name_skip_btn'),
                  style: TextButton.styleFrom(
                    minimumSize: const Size(double.infinity, 44),
                    foregroundColor: KijijiTokens.inkSecondary,
                  ),
                  onPressed: (_isBusy || _isUploadingPhoto)
                      ? null
                      : () => _submitDisplayNameStep(skip: true).ignore(),
                  child: Text(
                    AppStrings.t(lang, 'onboarding_name_skip'),
                    style: const TextStyle(fontWeight: FontWeight.w700),
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  void _enterBackupStep() {
    _wipePendingQrInvite();
    _inviteCodeController.clear();
    if (_importedWalletAlreadyBackedUp ||
        (_isImportFlow && widget.facade.loadHomeSnapshot().isWalletUnlocked)) {
      if (mounted && _isBusy) {
        setState(() => _isBusy = false);
      } else {
        _isBusy = false;
      }
      _backupWords = null;
      widget.onOnboardingComplete();
      return;
    }
    final BackupWordsResult words = widget.facade.fetchBackupWords();
    setState(() {
      _isBusy = false;
      _backupWords = words;
      _inQuizSubstep = false;
      _backupError = null;
      _step = 3;
    });
  }

  void _startBackupQuiz() {
    try {
      final List<int> indices = widget.facade.generateBackupQuizIndices();
      for (final TextEditingController ctrl in _quizControllers) {
        ctrl.clear();
      }
      setState(() {
        _quizIndices = indices;
        _inQuizSubstep = true;
        _backupError = null;
      });
    } on Object {
      setState(() {
        _backupError = 'Unable to prepare your backup check. Please try again.';
      });
    }
  }

  void _submitBackupQuiz() {
    final List<String> answers = _quizControllers
        .map((TextEditingController c) => c.text.trim().toLowerCase())
        .toList(growable: false);
    final WalletOperationResult res =
        widget.facade.submitBackupQuiz(_quizIndices, answers);
    if (res.success) {
      for (final TextEditingController ctrl in _quizControllers) {
        ctrl.clear();
      }
      _backupWords = null;
      widget.onOnboardingComplete();
      return;
    }
    setState(() {
      _backupError =
          'One or more words did not match. Check your paper copy and try again.';
    });
  }

  void _skipBackupAndEnterApp() {
    for (final TextEditingController ctrl in _quizControllers) {
      ctrl.clear();
    }
    _backupWords = null;
    widget.onOnboardingComplete();
  }

  Widget _buildFlagSecureBadge() {
    return Container(
      key: const Key('kijiji_backup_flag_secure_badge'),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      decoration: BoxDecoration(
        color: KijijiTokens.statusPositiveTint,
        borderRadius: BorderRadius.circular(14),
      ),
      child: const Row(
        children: <Widget>[
          KijijiStiftIcon(
            StiftIconId.shield,
            size: 18,
            color: KijijiTokens.statusPositive,
          ),
          SizedBox(width: 8),
          Expanded(
            child: Text(
              'Screenshots paused for your privacy',
              style: TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w700,
                color: KijijiTokens.inkPrimary,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildStepIndicator() {
    if (widget.requireCommunityOnly) {
      return const SizedBox.shrink();
    }
    final int totalSteps =
        _isImportFlow ? (_restoreWalletMnemonic ? 4 : 5) : 5;
    final int visualIndex;
    if (!_isImportFlow) {
      visualIndex = switch (_step) {
        0 => 0,
        1 => 1,
        2 => 2,
        _stepDisplayName => 3,
        _ => 4,
      };
    } else {
      visualIndex = switch (_step) {
        0 => 0,
        _stepImportAccount => 1,
        1 => 2,
        2 => 3,
        _ => totalSteps - 1,
      };
    }

    return Row(
      children: <Widget>[
        Text(
          'Step ${visualIndex + 1} of $totalSteps',
          style: const TextStyle(
            fontSize: 12.5,
            fontWeight: FontWeight.w700,
            color: KijijiTokens.inkOnEspressoMuted,
            fontFeatures: KijijiTokens.tabularFigures,
          ),
        ),
        const SizedBox(width: 12),
        Expanded(
          child: Row(
            children: List<Widget>.generate(totalSteps, (int idx) {
              final bool active = idx <= visualIndex;
              return Expanded(
                child: Container(
                  height: 5,
                  margin: EdgeInsetsDirectional.only(
                    end: idx < totalSteps - 1 ? 6 : 0,
                  ),
                  decoration: BoxDecoration(
                    color: active
                        ? KijijiTokens.accentBitcoin
                        : KijijiTokens.surfaceEspressoElevated,
                    borderRadius: BorderRadius.circular(999),
                  ),
                ),
              );
            }),
          ),
        ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final bool disableAnimations = MediaQuery.disableAnimationsOf(context);
    final Widget stepBody = switch (_step) {
      0 => _buildStepWelcome(),
      _stepImportAccount => _buildStepImportAccount(),
      1 => _buildStepSpendPin(),
      2 => _buildStepJoinCommunity(),
      _stepDisplayName => _buildStepDisplayName(),
      _ => _buildStepBackupOffer(),
    };

    return Scaffold(
      backgroundColor: KijijiTokens.surfaceEspresso,
      resizeToAvoidBottomInset: true,
      body: Column(
        children: <Widget>[
          SafeArea(
            bottom: false,
            child: Padding(
              padding: const EdgeInsets.fromLTRB(20, 14, 20, 16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  const Text(
                    'Kijiji',
                    style: TextStyle(
                      fontSize: 22,
                      fontWeight: FontWeight.w800,
                      color: Color(0xFFFFFFFF),
                      letterSpacing: -0.3,
                    ),
                  ),
                  const SizedBox(height: 10),
                  _buildStepIndicator(),
                ],
              ),
            ),
          ),
          Expanded(
            child: ClipRRect(
              borderRadius: const BorderRadius.vertical(
                top: Radius.circular(KijijiTokens.sheetTopRadius),
              ),
              child: ColoredBox(
                color: KijijiTokens.surfacePaper,
                child: Padding(
                  key: const Key('onboarding_bottom_safe_inset'),
                  padding: EdgeInsets.only(
                    bottom: effectiveBottomSafeInset(context) + 16,
                  ),
                  child: AnimatedSwitcher(
                    duration: disableAnimations
                        ? Duration.zero
                        : const Duration(milliseconds: 180),
                    child: SingleChildScrollView(
                      key: ValueKey<int>(_step),
                      physics: const AlwaysScrollableScrollPhysics(),
                      keyboardDismissBehavior:
                          ScrollViewKeyboardDismissBehavior.onDrag,
                      padding: const EdgeInsets.fromLTRB(20, 20, 20, 24),
                      child: stepBody,
                    ),
                  ),
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildStepWelcome() {
    return Column(
      key: const Key('kijiji_onboard_welcome'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Center(
          child: Image.asset(
            'assets/stickers/welcome_village.png',
            width: 148,
            height: 148,
            fit: BoxFit.contain,
            semanticLabel: 'Kijiji community village illustration',
          ),
        ),
        const SizedBox(height: 16),
        const Text(
          'Welcome to Kijiji',
          textAlign: TextAlign.center,
          style: TextStyle(
            fontSize: 24,
            fontWeight: FontWeight.w800,
            color: KijijiTokens.inkPrimary,
          ),
        ),
        const SizedBox(height: 10),
        const Text(
          'Your local community and personal Bitcoin wallet in one place.',
          textAlign: TextAlign.center,
          style: TextStyle(
            fontSize: 15,
            height: 1.45,
            color: KijijiTokens.inkSecondary,
          ),
        ),
        const SizedBox(height: 20),
        Container(
          padding: const EdgeInsets.all(16),
          decoration: BoxDecoration(
            color: KijijiTokens.surfaceCardWhite,
            borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
            boxShadow: KijijiTokens.cardShadow,
          ),
          child: const Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              _WelcomeFeatureRow(
                icon: StiftIconId.userShield,
                text: 'Keys stay strictly on your phone — never on our servers.',
              ),
              SizedBox(height: 10),
              _WelcomeFeatureRow(
                icon: StiftIconId.locationOff,
                text: 'Private by design — zero location tracking.',
              ),
              SizedBox(height: 10),
              _WelcomeFeatureRow(
                icon: StiftIconId.marketStall,
                text: 'Trade locally with neighbors, shops, and learning circles.',
              ),
            ],
          ),
        ),
        const SizedBox(height: 24),
        FilledButton(
          key: const Key('kijiji_onboard_create_btn'),
          style: FilledButton.styleFrom(
            backgroundColor: KijijiTokens.accentBitcoin,
            foregroundColor: KijijiTokens.inkPrimary,
            minimumSize: const Size(double.infinity, 52),
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(999),
            ),
          ),
          onPressed: () => setState(() {
            _isImportFlow = false;
            _importedWalletAlreadyBackedUp = false;
            _importError = null;
            _pinError = null;
            _step = 1;
          }),
          child: const Text(
            'Create My Account',
            style: TextStyle(fontSize: 15, fontWeight: FontWeight.w800),
          ),
        ),
        const SizedBox(height: 10),
        OutlinedButton(
          key: const Key('kijiji_onboard_import_btn'),
          style: OutlinedButton.styleFrom(
            foregroundColor: KijijiTokens.inkPrimary,
            side: const BorderSide(
              color: KijijiTokens.surfaceEspresso,
              width: 1.5,
            ),
            minimumSize: const Size(double.infinity, 52),
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(999),
            ),
          ),
          onPressed: () => setState(() {
            _isImportFlow = true;
            _importedWalletAlreadyBackedUp = false;
            _importError = null;
            _pinError = null;
            _step = _stepImportAccount;
          }),
          child: const Text(
            'I Already Have an Account',
            style: TextStyle(fontSize: 15, fontWeight: FontWeight.w800),
          ),
        ),
      ],
    );
  }

  Widget _buildStepImportAccount() {
    final bool isNpub = _enteredKeyIsNpub;
    final bool isNcryptsec = _enteredKeyIsNcryptsec;

    return Column(
      key: const Key('kijiji_onboard_import_step'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        _buildFlagSecureBadge(),
        const SizedBox(height: 16),
        const Text(
          'Import Your Account',
          style: TextStyle(
            fontSize: 20,
            fontWeight: FontWeight.w800,
            color: KijijiTokens.inkPrimary,
          ),
        ),
        const SizedBox(height: 8),
        Text(
          _walletOnlyRestoreMode
              ? AppStrings.t(
                  resolveAppLanguage(context),
                  'restore_option_wallet_only_subtitle',
                )
              : AppStrings.t(
                  resolveAppLanguage(context),
                  'restore_option_full_subtitle',
                ),
          style: const TextStyle(
            fontSize: 13.5,
            height: 1.45,
            color: KijijiTokens.inkSecondary,
          ),
        ),
        const SizedBox(height: 16),
        Container(
          padding: const EdgeInsets.all(16),
          decoration: BoxDecoration(
            color: KijijiTokens.surfaceCardWhite,
            borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
            boxShadow: KijijiTokens.cardShadow,
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              // A-P0-4 (`DC-SJ-07`): Plain-language 2-option Restore picker
              Builder(
                builder: (BuildContext ctx) {
                  final AppLanguage lang = resolveAppLanguage(ctx);
                  return Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      Text(
                        AppStrings.t(lang, 'restore_picker_title'),
                        style: const TextStyle(
                          fontSize: 13.5,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                      const SizedBox(height: 8),
                      Row(
                        children: <Widget>[
                          Expanded(
                            child: ChoiceChip(
                              key: const Key('kijiji_onboard_restore_mode_full'),
                              label: Text(
                                AppStrings.t(lang, 'restore_option_full_title'),
                                maxLines: 2,
                                softWrap: true,
                                style: const TextStyle(
                                  fontSize: 11.5,
                                  fontWeight: FontWeight.w800,
                                ),
                              ),
                              selected: !_walletOnlyRestoreMode,
                              selectedColor: KijijiTokens.surfaceSunGold,
                              backgroundColor: KijijiTokens.surfacePaper,
                              side: BorderSide.none,
                              onSelected: (_) => setState(() {
                                _walletOnlyRestoreMode = false;
                                _importError = null;
                              }),
                            ),
                          ),
                          const SizedBox(width: 8),
                          Expanded(
                            child: ChoiceChip(
                              key: const Key(
                                'kijiji_onboard_restore_mode_wallet_only',
                              ),
                              label: Text(
                                AppStrings.t(
                                  lang,
                                  'restore_option_wallet_only_title',
                                ),
                                maxLines: 2,
                                softWrap: true,
                                style: const TextStyle(
                                  fontSize: 11.5,
                                  fontWeight: FontWeight.w800,
                                ),
                              ),
                              selected: _walletOnlyRestoreMode,
                              selectedColor: KijijiTokens.surfaceSunGold,
                              backgroundColor: KijijiTokens.surfacePaper,
                              side: BorderSide.none,
                              onSelected: (_) => setState(() {
                                _walletOnlyRestoreMode = true;
                                _restoreWalletMnemonic = true;
                                _importError = null;
                              }),
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 8),
                      Text(
                        AppStrings.t(
                          lang,
                          _walletOnlyRestoreMode
                              ? 'restore_option_wallet_only_desc'
                              : 'restore_option_full_desc',
                        ),
                        style: const TextStyle(
                          fontSize: 12,
                          height: 1.38,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                      const SizedBox(height: 12),
                      if (!_walletOnlyRestoreMode) ...<Widget>[
                        OutlinedButton.icon(
                          key: const Key('kijiji_onboard_scan_recovery_qr_btn'),
                          onPressed: _isBusy
                              ? null
                              : () => _handleScanRecoveryKeyQr().ignore(),
                          style: OutlinedButton.styleFrom(
                            minimumSize: const Size(double.infinity, 44),
                            shape: RoundedRectangleBorder(
                              borderRadius: BorderRadius.circular(12),
                            ),
                          ),
                          icon: const KijijiStiftIcon(
                            StiftIconId.qrScan,
                            size: 16,
                          ),
                          label: Text(AppStrings.t(lang, 'qr_scan_button')),
                        ),
                        const SizedBox(height: 10),
                      ],
                    ],
                  );
                },
              ),
              if (!_walletOnlyRestoreMode)
              Directionality(
                textDirection: TextDirection.ltr,
                child: TextField(
                  key: const Key('kijiji_onboard_nostr_key_input'),
                  controller: _nostrKeyController,
                  obscureText: _obscureNostrKey,
                  autocorrect: false,
                  enableSuggestions: false,
                  onChanged: (_) => setState(() {
                    _importError = null;
                  }),
                  decoration: InputDecoration(
                    labelText: 'Private Key (ncryptsec1... or nsec1...)',
                    hintText: 'ncryptsec1... or nsec1...',
                    filled: true,
                    fillColor: KijijiTokens.surfaceEditorialTint,
                    suffixIcon: IconButton(
                      key: const Key('kijiji_onboard_nostr_key_visibility_btn'),
                      tooltip: _obscureNostrKey ? 'Show key' : 'Hide key',
                      onPressed: () => setState(
                        () => _obscureNostrKey = !_obscureNostrKey,
                      ),
                      icon: KijijiStiftIcon(
                        _obscureNostrKey ? StiftIconId.eye : StiftIconId.eyeOff,
                        size: 19,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                    border: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(14),
                      borderSide: BorderSide.none,
                    ),
                  ),
                ),
              ),
              if (!_walletOnlyRestoreMode && isNpub) ...<Widget>[
                const SizedBox(height: 12),
                Container(
                  key: const Key('kijiji_onboard_npub_warning_banner'),
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: KijijiTokens.statusCautionTint,
                    borderRadius: BorderRadius.circular(14),
                  ),
                  child: const Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      KijijiStiftIcon(
                        StiftIconId.alertCircle,
                        size: 18,
                        color: KijijiTokens.statusCaution,
                      ),
                      SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          "That's your public npub address — to sign in and post, paste your private nsec1... or encrypted ncryptsec1... key.",
                          style: TextStyle(
                            fontSize: 13,
                            height: 1.38,
                            fontWeight: FontWeight.w700,
                            color: KijijiTokens.inkPrimary,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
              if (!_walletOnlyRestoreMode && isNcryptsec) ...<Widget>[
                const SizedBox(height: 12),
                Directionality(
                  textDirection: TextDirection.ltr,
                  child: TextField(
                    key: const Key('kijiji_onboard_nostr_passphrase_input'),
                    controller: _nostrPassphraseController,
                    obscureText: _obscureNostrPassphrase,
                    autocorrect: false,
                    enableSuggestions: false,
                    onChanged: (_) => setState(() {
                      _importError = null;
                    }),
                    decoration: InputDecoration(
                      labelText: 'Backup Passphrase',
                      hintText: 'Enter passphrase to decrypt ncryptsec1...',
                      filled: true,
                      fillColor: KijijiTokens.surfaceEditorialTint,
                      suffixIcon: IconButton(
                        key: const Key(
                          'kijiji_onboard_nostr_passphrase_visibility_btn',
                        ),
                        tooltip: _obscureNostrPassphrase
                            ? 'Show passphrase'
                            : 'Hide passphrase',
                        onPressed: () => setState(
                          () => _obscureNostrPassphrase =
                              !_obscureNostrPassphrase,
                        ),
                        icon: KijijiStiftIcon(
                          _obscureNostrPassphrase
                              ? StiftIconId.eye
                              : StiftIconId.eyeOff,
                          size: 19,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                      border: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(14),
                        borderSide: BorderSide.none,
                      ),
                    ),
                  ),
                ),
              ],
              if (!_walletOnlyRestoreMode) ...<Widget>[
                const SizedBox(height: 12),
                const Divider(height: 1, color: KijijiTokens.surfaceCappuccino),
                Material(
                  type: MaterialType.transparency,
                  child: SwitchListTile(
                    key: const Key('kijiji_onboard_restore_wallet_toggle'),
                    contentPadding: EdgeInsets.zero,
                    title: const Text(
                      'Also restore 12-word Bitcoin wallet',
                      style: TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w700,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                    subtitle: Text(
                      _restoreWalletMnemonic
                          ? 'Restore your existing 12-word wallet balance & history'
                          : 'Off — creates a fresh separated Kijiji Bitcoin wallet',
                      style: const TextStyle(
                        fontSize: 12,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                    value: _restoreWalletMnemonic,
                    onChanged: (bool next) => setState(() {
                      _restoreWalletMnemonic = next;
                      _importError = null;
                      if (!next) {
                        _walletMnemonicController.clear();
                      }
                    }),
                  ),
                ),
              ],
              if (_walletOnlyRestoreMode || _restoreWalletMnemonic) ...<Widget>[
                const SizedBox(height: 8),
                Directionality(
                  textDirection: TextDirection.ltr,
                  child: TextField(
                    key: const Key('kijiji_onboard_wallet_mnemonic_input'),
                    controller: _walletMnemonicController,
                    obscureText: _obscureWalletMnemonic,
                    maxLines: _obscureWalletMnemonic ? 1 : 3,
                    autocorrect: false,
                    enableSuggestions: false,
                    onChanged: (_) => setState(() {
                      _importError = null;
                    }),
                    decoration: InputDecoration(
                      labelText: '12 Recovery Words',
                      hintText: 'word1 word2 ... word12',
                      filled: true,
                      fillColor: KijijiTokens.surfaceEditorialTint,
                      suffixIcon: IconButton(
                        key: const Key(
                          'kijiji_onboard_wallet_mnemonic_visibility_btn',
                        ),
                        tooltip: _obscureWalletMnemonic
                            ? 'Show words'
                            : 'Hide words',
                        onPressed: () => setState(
                          () => _obscureWalletMnemonic = !_obscureWalletMnemonic,
                        ),
                        icon: KijijiStiftIcon(
                          _obscureWalletMnemonic
                              ? StiftIconId.eye
                              : StiftIconId.eyeOff,
                          size: 19,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                      border: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(14),
                        borderSide: BorderSide.none,
                      ),
                    ),
                  ),
                ),
              ],
              if (_importError != null && !isNpub) ...<Widget>[
                const SizedBox(height: 12),
                Container(
                  key: const Key('kijiji_onboard_import_error_banner'),
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: KijijiTokens.statusDangerTint,
                    borderRadius: BorderRadius.circular(14),
                  ),
                  child: Row(
                    children: <Widget>[
                      const KijijiStiftIcon(
                        StiftIconId.alertCircle,
                        size: 18,
                        color: KijijiTokens.statusDanger,
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          _importError!,
                          style: const TextStyle(
                            fontSize: 13,
                            fontWeight: FontWeight.w700,
                            color: KijijiTokens.inkPrimary,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ],
          ),
        ),
        const SizedBox(height: 20),
        FilledButton(
          key: const Key('kijiji_onboard_import_continue_btn'),
          style: FilledButton.styleFrom(
            backgroundColor: KijijiTokens.accentBitcoin,
            foregroundColor: KijijiTokens.inkPrimary,
            minimumSize: const Size(double.infinity, 52),
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(999),
            ),
          ),
          onPressed: (_isBusy || isNpub) ? null : _continueFromImportStep,
          child: const Text(
            'Continue to Spend PIN',
            style: TextStyle(fontSize: 15, fontWeight: FontWeight.w800),
          ),
        ),
        const SizedBox(height: 10),
        TextButton(
          key: const Key('kijiji_onboard_import_back_btn'),
          style: TextButton.styleFrom(
            foregroundColor: KijijiTokens.inkSecondary,
            minimumSize: const Size(double.infinity, 48),
          ),
          onPressed: _isBusy
              ? null
              : () {
                  _clearImportSecretControllers();
                  setState(() {
                    _isImportFlow = false;
                    _restoreWalletMnemonic = false;
                    _importError = null;
                    _step = 0;
                  });
                },
          child: const Text('Back'),
        ),
      ],
    );
  }

  Widget _buildStepSpendPin() {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        _buildFlagSecureBadge(),
        const SizedBox(height: 16),
        const Text(
          'Create your Spend PIN to unlock payments',
          style: TextStyle(
            fontSize: 20,
            fontWeight: FontWeight.w800,
            color: KijijiTokens.inkPrimary,
          ),
        ),
        const SizedBox(height: 8),
        const Text(
          'Choose 4 to 12 digits (6 digits recommended). You will enter this PIN before sending Bitcoin or unlocking your account.',
          style: TextStyle(
            fontSize: 13.5,
            height: 1.45,
            color: KijijiTokens.inkSecondary,
          ),
        ),
        const SizedBox(height: 16),
        Container(
          padding: const EdgeInsets.all(16),
          decoration: BoxDecoration(
            color: KijijiTokens.surfaceCardWhite,
            borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
            boxShadow: KijijiTokens.cardShadow,
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Directionality(
                textDirection: TextDirection.ltr,
                child: TextField(
                  key: const Key('kijiji_onboard_spend_pin_input'),
                  controller: _pinController,
                  obscureText: _obscureSpendPin,
                  keyboardType: TextInputType.number,
                  autocorrect: false,
                  enableSuggestions: false,
                  decoration: InputDecoration(
                    labelText: 'Spend PIN (4–12 digits)',
                    filled: true,
                    fillColor: KijijiTokens.surfaceEditorialTint,
                    suffixIcon: IconButton(
                      key: const Key('kijiji_onboard_spend_pin_visibility_btn'),
                      tooltip: _obscureSpendPin ? 'Show PIN' : 'Hide PIN',
                      onPressed: () => setState(
                        () => _obscureSpendPin = !_obscureSpendPin,
                      ),
                      icon: KijijiStiftIcon(
                        _obscureSpendPin ? StiftIconId.eye : StiftIconId.eyeOff,
                        size: 19,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                    border: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(14),
                      borderSide: BorderSide.none,
                    ),
                  ),
                ),
              ),
              const SizedBox(height: 12),
              Directionality(
                textDirection: TextDirection.ltr,
                child: TextField(
                  key: const Key('kijiji_onboard_spend_pin_confirm_input'),
                  controller: _pinConfirmController,
                  obscureText: _obscureSpendPinConfirm,
                  keyboardType: TextInputType.number,
                  autocorrect: false,
                  enableSuggestions: false,
                  onSubmitted: (_) => _submitSpendPin().ignore(),
                  decoration: InputDecoration(
                    labelText: 'Confirm Spend PIN',
                    filled: true,
                    fillColor: KijijiTokens.surfaceEditorialTint,
                    suffixIcon: IconButton(
                      key: const Key(
                        'kijiji_onboard_spend_pin_confirm_visibility_btn',
                      ),
                      tooltip:
                          _obscureSpendPinConfirm ? 'Show PIN' : 'Hide PIN',
                      onPressed: () => setState(
                        () => _obscureSpendPinConfirm = !_obscureSpendPinConfirm,
                      ),
                      icon: KijijiStiftIcon(
                        _obscureSpendPinConfirm
                            ? StiftIconId.eye
                            : StiftIconId.eyeOff,
                        size: 19,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                    border: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(14),
                      borderSide: BorderSide.none,
                    ),
                  ),
                ),
              ),
              if (_pinError != null) ...<Widget>[
                const SizedBox(height: 12),
                Container(
                  key: const Key('kijiji_onboard_pin_error_banner'),
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: KijijiTokens.statusDangerTint,
                    borderRadius: BorderRadius.circular(14),
                  ),
                  child: Row(
                    children: <Widget>[
                      const KijijiStiftIcon(
                        StiftIconId.alertCircle,
                        size: 18,
                        color: KijijiTokens.statusDanger,
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          _pinError!,
                          style: const TextStyle(
                            fontSize: 13,
                            fontWeight: FontWeight.w700,
                            color: KijijiTokens.inkPrimary,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ],
          ),
        ),
        const SizedBox(height: 20),
        FilledButton(
          key: const Key('kijiji_onboard_spend_pin_confirm_btn'),
          style: FilledButton.styleFrom(
            backgroundColor: KijijiTokens.accentBitcoin,
            foregroundColor: KijijiTokens.inkPrimary,
            minimumSize: const Size(double.infinity, 52),
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(999),
            ),
          ),
          onPressed: _isBusy ? null : () => _submitSpendPin().ignore(),
          child: Text(
            _isBusy
                ? (_isImportFlow ? 'Importing account...' : 'Creating account...')
                : 'Confirm Spend PIN',
            style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w800),
          ),
        ),
        const SizedBox(height: 10),
        TextButton(
          style: TextButton.styleFrom(
            foregroundColor: KijijiTokens.inkSecondary,
            minimumSize: const Size(double.infinity, 48),
          ),
          onPressed: _isBusy
              ? null
              : () => setState(() {
                    _pinError = null;
                    _step = _isImportFlow ? _stepImportAccount : 0;
                  }),
          child: const Text('Back'),
        ),
      ],
    );
  }

  Widget _buildStepJoinCommunity() {
    final AppLanguage lang = resolveAppLanguage(context);
    final Nip11CommunityPreviewDto? preview = _preview;
    final bool showQrButton = widget.onScanQrUri != null ||
        widget.enableNativeQrScanner ||
        widget.requireCommunityOnly;
    final bool showRecoveryEscapeHatch =
        (widget.requireCommunityOnly || _hasProvisionedPersonalVault) &&
            !widget.facade.isWebSurface;

    return Column(
      key: widget.requireCommunityOnly
          ? const Key('kijiji_community_gate_step')
          : null,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Text(
          widget.requireCommunityOnly
              ? AppStrings.t(lang, 'community_gate_title')
              : 'Join Your Local Community',
          style: const TextStyle(
            fontSize: 20,
            fontWeight: FontWeight.w800,
            color: KijijiTokens.inkPrimary,
          ),
        ),
        const SizedBox(height: 8),
        Text(
          widget.requireCommunityOnly
              ? AppStrings.t(lang, 'community_gate_subtitle')
              : (showQrButton
                  ? 'Scan an in-person community QR code or enter your community address and invite code.'
                  : 'Enter your community address and invite code to preview and join.'),
          style: const TextStyle(
            fontSize: 13.5,
            height: 1.45,
            color: KijijiTokens.inkSecondary,
          ),
        ),
        if (_hydrationNotice != null) ...<Widget>[
          const SizedBox(height: 12),
          Container(
            key: const Key('kijiji_onboard_profile_hydrated_banner'),
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            decoration: BoxDecoration(
              color: KijijiTokens.statusPositiveTint,
              borderRadius: BorderRadius.circular(14),
            ),
            child: Row(
              children: <Widget>[
                const KijijiStiftIcon(
                  StiftIconId.checkCircle,
                  size: 16,
                  color: KijijiTokens.statusPositiveInk,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    _hydrationNotice!,
                    style: const TextStyle(
                      fontSize: 12.5,
                      fontWeight: FontWeight.w700,
                      color: KijijiTokens.statusPositiveInk,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ],
        const SizedBox(height: 16),
        if (showQrButton) ...<Widget>[
          FilledButton.icon(
            key: const Key('kijiji_onboard_scan_qr_btn'),
            style: FilledButton.styleFrom(
              backgroundColor: KijijiTokens.accentBitcoin,
              foregroundColor: KijijiTokens.inkPrimary,
              minimumSize: const Size(double.infinity, 50),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(999),
              ),
            ),
            onPressed: _isBusy ? null : () => _handleScanQrTap().ignore(),
            icon: const KijijiStiftIcon(StiftIconId.qrScan, size: 20),
            label: const Text(
              'Scan In-Person QR',
              style: TextStyle(fontSize: 14.5, fontWeight: FontWeight.w800),
            ),
          ),
          const SizedBox(height: 10),
          FilledButton.tonalIcon(
            key: const Key('kijiji_onboard_enter_code_btn'),
            style: FilledButton.styleFrom(
              backgroundColor: KijijiTokens.surfaceCappuccino,
              foregroundColor: KijijiTokens.inkPrimary,
              minimumSize: const Size(double.infinity, 50),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(999),
              ),
            ),
            onPressed: _isBusy
                ? null
                : () => setState(() {
                      _showManualJoinFields = true;
                      _joinError = null;
                    }),
            icon: const KijijiStiftIcon(StiftIconId.key, size: 19),
            label: const Text(
              'Enter Invite Code',
              style: TextStyle(fontSize: 14.5, fontWeight: FontWeight.w800),
            ),
          ),
        ] else ...<Widget>[
          FilledButton.icon(
            key: const Key('kijiji_onboard_enter_code_btn'),
            style: FilledButton.styleFrom(
              backgroundColor: KijijiTokens.accentBitcoin,
              foregroundColor: KijijiTokens.inkPrimary,
              minimumSize: const Size(double.infinity, 50),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(999),
              ),
            ),
            onPressed: _isBusy
                ? null
                : () => setState(() {
                      _showManualJoinFields = true;
                      _joinError = null;
                    }),
            icon: const KijijiStiftIcon(StiftIconId.key, size: 19),
            label: const Text(
              'Enter Community Address & Invite Code',
              maxLines: 2,
              textAlign: TextAlign.center,
              style: TextStyle(fontSize: 14.5, fontWeight: FontWeight.w800),
            ),
          ),
        ],
        if (_showManualJoinFields) ...<Widget>[
          const SizedBox(height: 16),
          Container(
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: KijijiTokens.surfaceCardWhite,
              borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
              boxShadow: KijijiTokens.cardShadow,
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Directionality(
                  textDirection: TextDirection.ltr,
                  child: TextField(
                    key: const Key('kijiji_onboard_community_address_input'),
                    controller: _communityAddressController,
                    autocorrect: false,
                    enableSuggestions: false,
                    keyboardType: TextInputType.url,
                    decoration: InputDecoration(
                      labelText: 'Community Address',
                      hintText: 'community.example or wss://community.example',
                      filled: true,
                      fillColor: KijijiTokens.surfaceEditorialTint,
                      border: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(14),
                        borderSide: BorderSide.none,
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 12),
                Directionality(
                  textDirection: TextDirection.ltr,
                  child: TextField(
                    key: const Key('kijiji_onboard_invite_code_input'),
                    controller: _inviteCodeController,
                    autocorrect: false,
                    enableSuggestions: false,
                    decoration: InputDecoration(
                      labelText: 'Invite Code (optional if already admitted)',
                      hintText: 'Enter invite code',
                      filled: true,
                      fillColor: KijijiTokens.surfaceEditorialTint,
                      border: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(14),
                        borderSide: BorderSide.none,
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 14),
                FilledButton(
                  key: const Key('kijiji_onboard_check_community_btn'),
                  style: FilledButton.styleFrom(
                    backgroundColor: KijijiTokens.surfaceEspresso,
                    foregroundColor: const Color(0xFFFFFFFF),
                    minimumSize: const Size(double.infinity, 48),
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(999),
                    ),
                  ),
                  onPressed:
                      _isBusy ? null : () => _checkCommunityPreview().ignore(),
                  child: Text(
                    _isBusy ? 'Checking community...' : 'Preview Community',
                    style: const TextStyle(fontWeight: FontWeight.w800),
                  ),
                ),
              ],
            ),
          ),
        ],
        if (_joinError != null && preview == null) ...<Widget>[
          const SizedBox(height: 12),
          _buildJoinErrorBanner(),
        ],
        if (preview != null) ...<Widget>[
          const SizedBox(height: 16),
          _buildCommunityPreviewCard(preview),
        ],
        if (showRecoveryEscapeHatch) ...<Widget>[
          const SizedBox(height: 18),
          // Self-Custody Sovereignty Escape Hatch (`ADR-0001` / `ADR-0003`):
          // Spend-PIN-gated access to 12 recovery words so no member can ever
          // be locked out of their Bitcoin when leaving or switching communities.
          TextButton.icon(
            key: const Key('kijiji_community_gate_recovery_btn'),
            style: TextButton.styleFrom(
              foregroundColor: KijijiTokens.inkSecondary,
              minimumSize: const Size(double.infinity, 48),
            ),
            onPressed: _isBusy
                ? null
                : () => showRecoveryMnemonicRevealSheet(
                      context: context,
                      facade: widget.facade,
                      slot: ProfileSlot.personal,
                      screenSecurity: _activeScreenSecurity,
                    ).ignore(),
            icon: const KijijiStiftIcon(
              StiftIconId.key,
              size: 16,
              color: KijijiTokens.inkSecondary,
            ),
            label: Text(
              AppStrings.t(lang, 'community_gate_recovery_btn'),
              style: const TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w700,
              ),
            ),
          ),
        ],
      ],
    );
  }

  Widget _buildJoinErrorBanner() {
    return Container(
      key: const Key('kijiji_onboard_invite_error_banner'),
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: _joinErrorIsOffline
            ? KijijiTokens.statusCautionTint
            : KijijiTokens.statusDangerTint,
        borderRadius: BorderRadius.circular(14),
      ),
      child: Row(
        children: <Widget>[
          KijijiStiftIcon(
            _joinErrorIsOffline
                ? StiftIconId.wifiOff
                : StiftIconId.alertCircle,
            size: 18,
            color: _joinErrorIsOffline
                ? KijijiTokens.statusCaution
                : KijijiTokens.statusDanger,
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              _joinError!,
              style: const TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w700,
                color: KijijiTokens.inkPrimary,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildCommunityPreviewCard(Nip11CommunityPreviewDto preview) {
    final DirectoryCard7Fields card = preview.directoryCard;
    final String hostDisplay =
        preview.lnurlDomain.isNotEmpty ? preview.lnurlDomain : preview.canonicalWssUrl;

    return Container(
      key: const Key('kijiji_onboard_preview_card'),
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: KijijiTokens.surfaceCardWhite,
        borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
        boxShadow: KijijiTokens.cardShadow,
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Container(
                width: 44,
                height: 44,
                decoration: BoxDecoration(
                  color: KijijiTokens.surfaceSunGold,
                  borderRadius: BorderRadius.circular(14),
                ),
                child: const KijijiStiftIcon(
                  StiftIconId.people,
                  size: 22,
                  color: KijijiTokens.inkPrimary,
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      card.name,
                      style: const TextStyle(
                        fontSize: 16,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Directionality(
                      textDirection: TextDirection.ltr,
                      child: Text(
                        hostDisplay,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w600,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 10),
          Text(
            card.welcomeSummary,
            style: const TextStyle(
              fontSize: 13.5,
              height: 1.4,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              _PreviewMetaChip(
                icon: StiftIconId.people,
                label: '${formatGroupedInt(card.approxMemberCount)} members',
              ),
              _PreviewMetaChip(
                icon: StiftIconId.marketStall,
                label: '${formatGroupedInt(card.verifiedMerchantCount)} shops',
              ),
              _PreviewMetaChip(
                icon: StiftIconId.banknote,
                label: card.localCurrency,
              ),
              if (card.supportedLanguages.isNotEmpty)
                _PreviewMetaChip(
                  icon: StiftIconId.translate,
                  label: card.supportedLanguages.join(', ').toUpperCase(),
                ),
              if (card.hasPublicClassroomPreview ||
                  card.publicClassroomPreviewRefs.isNotEmpty)
                const _PreviewMetaChip(
                  icon: StiftIconId.graduationCap,
                  label: 'Public lessons available',
                ),
            ],
          ),
          const SizedBox(height: 16),
          if (_joinError != null) ...<Widget>[
            _buildJoinErrorBanner(),
            const SizedBox(height: 12),
          ],
          FilledButton(
            key: const Key('kijiji_onboard_join_confirm_btn'),
            style: FilledButton.styleFrom(
              backgroundColor: KijijiTokens.accentBitcoin,
              foregroundColor: KijijiTokens.inkPrimary,
              minimumSize: const Size(double.infinity, 50),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(999),
              ),
            ),
            onPressed:
                _isBusy ? null : () => _confirmJoinCommunity().ignore(),
            child: Text(
              _isBusy ? 'Joining...' : 'Join ${card.name}',
              maxLines: 2,
              textAlign: TextAlign.center,
              style: const TextStyle(fontSize: 14.5, fontWeight: FontWeight.w800),
            ),
          ),
          const SizedBox(height: 8),
          FilledButton.tonal(
            key: const Key('kijiji_onboard_choose_another_btn'),
            style: FilledButton.styleFrom(
              backgroundColor: KijijiTokens.surfaceCappuccino,
              foregroundColor: KijijiTokens.inkPrimary,
              minimumSize: const Size(double.infinity, 48),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(999),
              ),
            ),
            onPressed: _isBusy
                ? null
                : () => setState(() {
                      _preview = null;
                      _joinError = null;
                    }),
            child: const Text(
              'Choose Another',
              style: TextStyle(fontWeight: FontWeight.w700),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildStepBackupOffer() {
    final BackupWordsResult? res = _backupWords;
    final List<String> words = (res != null && res.success)
        ? res.words
        : const <String>[];

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        _buildFlagSecureBadge(),
        const SizedBox(height: 14),
        Container(
          padding: const EdgeInsets.all(16),
          decoration: BoxDecoration(
            color: KijijiTokens.surfaceSunGold,
            borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
          ),
          child: const Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                'Save Your 12 Recovery Words',
                style: TextStyle(
                  fontSize: 18,
                  fontWeight: FontWeight.w800,
                  color: KijijiTokens.inkPrimary,
                ),
              ),
              SizedBox(height: 6),
              Text(
                'Save your 12 recovery words on paper so you can always restore your wallet if this phone is lost. You can explore now and unlock payments anytime.',
                style: TextStyle(
                  fontSize: 13.5,
                  height: 1.4,
                  color: KijijiTokens.inkPrimary,
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 16),
        if (!_inQuizSubstep) ...<Widget>[
          if (words.length >= 12)
            Directionality(
              textDirection: TextDirection.ltr,
              child: Container(
                key: const Key('kijiji_backup_words_grid'),
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: KijijiTokens.surfaceCardWhite,
                  borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
                  boxShadow: KijijiTokens.cardShadow,
                ),
                child: LayoutBuilder(
                  builder: (BuildContext context, BoxConstraints constraints) {
                    const double gap = 8.0;
                    final double itemW = (constraints.maxWidth - gap) / 2;
                    return Wrap(
                      spacing: gap,
                      runSpacing: gap,
                      children: List<Widget>.generate(12, (int idx) {
                        return Container(
                          key: Key('onboard_backup_word_$idx'),
                          width: itemW,
                          padding: const EdgeInsets.symmetric(
                            horizontal: 10,
                            vertical: 9,
                          ),
                          decoration: BoxDecoration(
                            color: KijijiTokens.surfacePaper,
                            borderRadius: BorderRadius.circular(12),
                          ),
                          child: Text(
                            '${idx + 1}. ${words[idx]}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontSize: 13,
                              fontWeight: FontWeight.w800,
                              fontFamily: 'monospace',
                              color: KijijiTokens.inkPrimary,
                              fontFeatures: KijijiTokens.tabularFigures,
                            ),
                          ),
                        );
                      }),
                    );
                  },
                ),
              ),
            ),
          const SizedBox(height: 16),
          if (words.length >= 12)
            FilledButton(
              key: const Key('kijiji_onboard_start_quiz_btn'),
              style: FilledButton.styleFrom(
                backgroundColor: KijijiTokens.accentBitcoin,
                foregroundColor: KijijiTokens.inkPrimary,
                minimumSize: const Size(double.infinity, 50),
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(999),
                ),
              ),
              onPressed: _startBackupQuiz,
              child: const Text(
                'I Wrote All 12 Words · Start Check',
                maxLines: 2,
                textAlign: TextAlign.center,
                style: TextStyle(fontSize: 14, fontWeight: FontWeight.w800),
              ),
            ),
        ] else ...<Widget>[
          Container(
            key: const Key('kijiji_backup_quiz_step'),
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: KijijiTokens.surfaceCardWhite,
              borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
              boxShadow: KijijiTokens.cardShadow,
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                const Text(
                  'Confirm 3 words from your paper backup',
                  style: TextStyle(
                    fontSize: 15,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                const SizedBox(height: 12),
                for (int i = 0; i < 3; i++) ...<Widget>[
                  Directionality(
                    textDirection: TextDirection.ltr,
                    child: TextField(
                      key: Key('onboard_backup_quiz_input_$i'),
                      controller: _quizControllers[i],
                      autocorrect: false,
                      enableSuggestions: false,
                      decoration: InputDecoration(
                        labelText: 'Word #${_quizIndices[i] + 1}',
                        filled: true,
                        fillColor: KijijiTokens.surfaceEditorialTint,
                        border: OutlineInputBorder(
                          borderRadius: BorderRadius.circular(14),
                          borderSide: BorderSide.none,
                        ),
                      ),
                    ),
                  ),
                  const SizedBox(height: 10),
                ],
                if (_backupError != null) ...<Widget>[
                  Container(
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: KijijiTokens.statusDangerTint,
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: Text(
                      _backupError!,
                      style: const TextStyle(
                        fontSize: 12.5,
                        fontWeight: FontWeight.w700,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                  ),
                  const SizedBox(height: 10),
                ],
                FilledButton(
                  key: const Key('kijiji_onboard_verify_quiz_btn'),
                  style: FilledButton.styleFrom(
                    backgroundColor: KijijiTokens.accentBitcoin,
                    foregroundColor: KijijiTokens.inkPrimary,
                    minimumSize: const Size(double.infinity, 50),
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(999),
                    ),
                  ),
                  onPressed: _submitBackupQuiz,
                  child: const Text(
                    'Verify & Activate Wallet',
                    style: TextStyle(fontSize: 14.5, fontWeight: FontWeight.w800),
                  ),
                ),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('kijiji_onboard_quiz_back_btn'),
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(double.infinity, 46),
                  ),
                  onPressed: () {
                    for (final TextEditingController ctrl in _quizControllers) {
                      ctrl.clear();
                    }
                    setState(() {
                      _inQuizSubstep = false;
                      _backupError = null;
                    });
                  },
                  icon: const KijijiStiftIcon(StiftIconId.arrowLeft, size: 17),
                  label: const Text('Back to 12 Words'),
                ),
              ],
            ),
          ),
        ],
        const SizedBox(height: 10),
        FilledButton.tonal(
          key: const Key('kijiji_onboard_skip_backup_btn'),
          style: FilledButton.styleFrom(
            backgroundColor: KijijiTokens.surfaceCappuccino,
            foregroundColor: KijijiTokens.inkPrimary,
            minimumSize: const Size(double.infinity, 48),
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(999),
            ),
          ),
          onPressed: _skipBackupAndEnterApp,
          child: const Text(
            'Explore Now, Back Up Later',
            style: TextStyle(fontWeight: FontWeight.w700),
          ),
        ),
      ],
    );
  }
}

class _WelcomeFeatureRow extends StatelessWidget {
  const _WelcomeFeatureRow({required this.icon, required this.text});

  final StiftIconId icon;
  final String text;

  @override
  Widget build(BuildContext context) {
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        KijijiStiftIcon(icon, size: 20, color: KijijiTokens.accentBitcoinInk),
        const SizedBox(width: 10),
        Expanded(
          child: Text(
            text,
            style: const TextStyle(
              fontSize: 13.5,
              height: 1.35,
              color: KijijiTokens.inkPrimary,
            ),
          ),
        ),
      ],
    );
  }
}

class _PreviewMetaChip extends StatelessWidget {
  const _PreviewMetaChip({required this.icon, required this.label});

  final StiftIconId icon;
  final String label;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
      decoration: BoxDecoration(
        color: KijijiTokens.surfacePaper,
        borderRadius: BorderRadius.circular(999),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          KijijiStiftIcon(icon, size: 15, color: KijijiTokens.inkSecondary),
          const SizedBox(width: 5),
          Flexible(
            child: Text(
              label,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w700,
                color: KijijiTokens.inkPrimary,
                fontFeatures: KijijiTokens.tabularFigures,
              ),
            ),
          ),
        ],
      ),
    );
  }
}
