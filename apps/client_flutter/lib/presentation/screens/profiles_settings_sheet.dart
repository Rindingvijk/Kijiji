/// Full-Screen Master-Shell v2 Edit Profile Page (`FINETUNE_ROUND_1_UX_SPEC.md` §3).
///
/// Features:
/// - Full-screen `Scaffold(resizeToAvoidBottomInset: true)` pushed via `Navigator.push`
///   with Deep Espresso (`#1E1512`) top bar curving into Warm Paper (`#F7F1E8`, `28px` radius)
/// - Keyboard-safe `FocusNode` auto-scroll (`Scrollable.ensureVisible`) + `140px` scrollPadding
/// - Personal (`#1E1512`) vs Sun-Gold Shop (`#F9C53D` + Owner-only badge) segmented toggle
/// - Real Cover & Avatar photo uploads via `ProfileImagePicker` + client-side EXIF stripping
///   (ZERO hardcoded sticker avatar chips!)
/// - Clean plain-language Lightning Address card with collapsible external address drawer
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `lib/core/security/`, or `rust_ffi_runtime_facade.dart`.

import 'package:flutter/services.dart'
    show Clipboard, ClipboardData, SystemUiOverlayStyle;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/screen_security_controller.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/blossom_image.dart';
import '../widgets/empty_state_sticker.dart';
import '../widgets/rounded_sheet.dart' show effectiveBottomSafeInset;
import '../widgets/stift_icon.dart';

/// Opens the full-screen [EditProfilePage] via `Navigator.push`.
Future<void> openEditProfilePage({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required VoidCallback onStateChanged,
  bool initialShopTab = false,
  ScreenSecurityController? screenSecurity,
}) {
  return Navigator.of(context).push<void>(
    MaterialPageRoute<void>(
      builder: (BuildContext routeContext) => EditProfilePage(
        facade: facade,
        onStateChanged: onStateChanged,
        initialShopTab: initialShopTab,
        screenSecurity: screenSecurity,
      ),
    ),
  );
}

/// Backward-compatible route helper delegating directly to full-screen [openEditProfilePage].
Future<void> showProfilesSettingsSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required VoidCallback onStateChanged,
  bool initialShopTab = false,
  ScreenSecurityController? screenSecurity,
}) =>
    openEditProfilePage(
      context: context,
      facade: facade,
      onStateChanged: onStateChanged,
      initialShopTab: initialShopTab,
      screenSecurity: screenSecurity,
    );

/// Backward-compatible class alias pointing to [EditProfilePage].
typedef ProfilesSettingsSheet = EditProfilePage;

class EditProfilePage extends StatefulWidget {
  const EditProfilePage({
    super.key,
    required this.facade,
    required this.onStateChanged,
    this.initialShopTab = false,
    this.screenSecurity,
  });

  final AppRuntimeFacade facade;
  final VoidCallback onStateChanged;
  final bool initialShopTab;
  final ScreenSecurityController? screenSecurity;

  @override
  State<EditProfilePage> createState() => _EditProfilePageState();
}

class _EditProfilePageState extends State<EditProfilePage> {
  static const EdgeInsets _keyboardSafeScrollPadding =
      EdgeInsets.only(bottom: 140);

  late bool _isShop = widget.initialShopTab;
  late UserProfileModel _activeProfile;
  late CommunitySummaryModel _activeCommunity;

  final TextEditingController _nameController = TextEditingController();
  final TextEditingController _aboutController = TextEditingController();
  final TextEditingController _neighborhoodController = TextEditingController();
  final TextEditingController _websiteController = TextEditingController();
  final TextEditingController _handleController = TextEditingController();
  final TextEditingController _aliasHandleController = TextEditingController();
  final TextEditingController _shopPinController = TextEditingController();

  final FocusNode _nameFocus = FocusNode();
  final FocusNode _aboutFocus = FocusNode();
  final FocusNode _neighborhoodFocus = FocusNode();
  final FocusNode _websiteFocus = FocusNode();
  final FocusNode _handleFocus = FocusNode();
  final FocusNode _aliasHandleFocus = FocusNode();
  final FocusNode _shopPinFocus = FocusNode();

  bool _copiedLud16 = false;
  bool _isUploadingPhoto = false;
  bool _uploadingBanner = false;
  bool _isHydratingFromNostr = false;
  bool _isSyncingNip05 = false;
  final Set<bool> _clearedAvatarSlots = <bool>{};
  final Set<bool> _clearedCoverSlots = <bool>{};
  bool _hasShopPinSensitiveLock = false;
  ScreenSecurityController? _pinSecurityController;
  String? _statusMessage;
  String? _statusTraceId;
  bool _statusIsError = false;

  @override
  void initState() {
    super.initState();
    _loadCurrentSlot();
    for (final FocusNode node in _allFocusNodes) {
      node.addListener(() => _ensureFocusedFieldVisible(node));
    }
    _shopPinFocus.addListener(_syncShopPinSensitiveLock);
    _shopPinController.addListener(_syncShopPinSensitiveLock);
    // SEC-SA-06: Protect Shop profile immediately in initState() whenever Shop tab opens.
    if (_isShop) {
      _acquireShopPinSensitiveLock();
    }
  }

  @override
  void didUpdateWidget(covariant EditProfilePage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!identical(oldWidget.screenSecurity, widget.screenSecurity) &&
        _hasShopPinSensitiveLock) {
      final ScreenSecurityController? previous = _pinSecurityController;
      final ScreenSecurityController next = _resolveScreenSecurity();
      if (!identical(previous, next)) {
        _pinSecurityController = next;
        next.acquireSensitiveLock().ignore();
        previous?.releaseSensitiveLock().ignore();
      }
    }
  }

  ScreenSecurityController _resolveScreenSecurity() =>
      widget.screenSecurity ??
      ScreenSecurityScope.readOf(context) ??
      ScreenSecurityController.shared;

  void _acquireShopPinSensitiveLock() {
    if (_hasShopPinSensitiveLock) return;
    _pinSecurityController = _resolveScreenSecurity();
    _hasShopPinSensitiveLock = true;
    _pinSecurityController!.acquireSensitiveLock().ignore();
  }

  void _releaseShopPinSensitiveLock() {
    if (!_hasShopPinSensitiveLock) return;
    _hasShopPinSensitiveLock = false;
    final ScreenSecurityController? controller = _pinSecurityController;
    _pinSecurityController = null;
    controller?.releaseSensitiveLock().ignore();
  }

  void _syncShopPinSensitiveLock() {
    if (!mounted) return;
    if (_isShop) {
      _acquireShopPinSensitiveLock();
    } else {
      _releaseShopPinSensitiveLock();
    }
  }

  List<FocusNode> get _allFocusNodes => <FocusNode>[
        _nameFocus,
        _aboutFocus,
        _neighborhoodFocus,
        _websiteFocus,
        _handleFocus,
        _aliasHandleFocus,
        _shopPinFocus,
      ];

  void _ensureFocusedFieldVisible(FocusNode node) {
    if (!node.hasFocus || !mounted) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || !node.hasFocus) return;
      final BuildContext? fieldContext = node.context;
      if (fieldContext == null) return;
      final bool disableAnimations = MediaQuery.disableAnimationsOf(context);
      Scrollable.ensureVisible(
        fieldContext,
        alignment: 0.35,
        duration: disableAnimations
            ? Duration.zero
            : const Duration(milliseconds: 220),
      );
    });
  }

  @override
  void dispose() {
    _shopPinFocus.removeListener(_syncShopPinSensitiveLock);
    _shopPinController.removeListener(_syncShopPinSensitiveLock);
    _releaseShopPinSensitiveLock();
    _nameController.dispose();
    _aboutController.dispose();
    _neighborhoodController.dispose();
    _websiteController.dispose();
    _handleController.dispose();
    _aliasHandleController.dispose();
    _shopPinController.clear();
    _shopPinController.dispose();
    for (final FocusNode node in _allFocusNodes) {
      node.dispose();
    }
    super.dispose();
  }

  void _refreshProfileModelOnly() {
    _activeCommunity = widget.facade.loadActiveCommunity();
    _activeProfile = widget.facade.loadOwnProfile(isShop: _isShop);
  }

  void _loadCurrentSlot() {
    _refreshProfileModelOnly();
    _nameController.text = _activeProfile.displayName;
    _aboutController.text = _activeProfile.about;
    _neighborhoodController.text = _activeProfile.neighborhoodLabel ?? '';
    _websiteController.text = _activeProfile.website ?? '';
    _handleController.text = _activeProfile.handle ?? '';
    final String? aliasLud16 = _activeProfile.communityAliasLud16;
    if (aliasLud16 != null && aliasLud16.contains('@')) {
      _aliasHandleController.text = aliasLud16.split('@').first;
    } else {
      _aliasHandleController.text = '';
    }
  }

  void _switchSlot(bool isShop) {
    if (_isShop == isShop) return;
    _shopPinController.clear();
    if (isShop) {
      _acquireShopPinSensitiveLock();
    } else {
      _releaseShopPinSensitiveLock();
    }
    setState(() {
      _isShop = isShop;
      _copiedLud16 = false;
      _statusMessage = null;
      _statusTraceId = null;
      _statusIsError = false;
      _loadCurrentSlot();
    });
  }

  Future<void> _pickAndUploadImage({required bool isBanner}) async {
    if (_isUploadingPhoto) return;
    setState(() {
      _isUploadingPhoto = true;
      _uploadingBanner = isBanner;
    });
    PickedProfileImage? picked;
    try {
      picked = await ProfileImagePicker.pickImage();
      if (!mounted) return;
      if (picked == null) {
        setState(() => _isUploadingPhoto = false);
        return;
      }
      final String effectiveDisplayName = _nameController.text.trim().isNotEmpty
          ? _nameController.text
          : _activeProfile.displayName;
      final ProfileOperationResult res =
          await widget.facade.uploadAndSaveOwnProfilePhoto(
        isShop: _isShop,
        image: picked,
        isBanner: isBanner,
        displayName: effectiveDisplayName,
        about: _aboutController.text,
        website: _websiteController.text,
        neighborhoodLabel: _neighborhoodController.text,
      );
      if (!mounted) return;
      setState(() {
        _isUploadingPhoto = false;
        if (res.success) {
          if (isBanner) {
            _clearedCoverSlots.remove(_isShop);
          } else {
            _clearedAvatarSlots.remove(_isShop);
          }
          _refreshProfileModelOnly();
          _statusMessage = res.message;
          _statusTraceId = null;
          _statusIsError = false;
        } else {
          _statusMessage = res.errorCode != null
              ? '${res.message} (${res.errorCode})'
              : res.message;
          _statusTraceId = res.traceId ?? 'profile-img-error';
          _statusIsError = true;
        }
      });
      if (res.success) {
        widget.onStateChanged();
      }
    } on ImagePickerException catch (err) {
      if (!mounted) return;
      setState(() {
        _isUploadingPhoto = false;
        _statusMessage = err.message;
        _statusTraceId = 'img-picker-${err.errorCode.toLowerCase()}';
        _statusIsError = true;
      });
    } on ImageValidationException catch (err) {
      if (!mounted) return;
      setState(() {
        _isUploadingPhoto = false;
        _statusMessage = '${err.message} (${err.errorCode})';
        _statusTraceId = 'img-guard-${err.errorCode.toLowerCase()}';
        _statusIsError = true;
      });
    } on FormatException catch (err) {
      if (!mounted) return;
      setState(() {
        _isUploadingPhoto = false;
        _statusMessage = '${err.message} (IMAGE_FORMAT_UNSUPPORTED)';
        _statusTraceId = 'img-guard-format';
        _statusIsError = true;
      });
    } on Object {
      if (!mounted) return;
      setState(() {
        _isUploadingPhoto = false;
        _statusMessage = 'Unable to upload photo right now. Please try again.';
        _statusTraceId = 'profile-img-upload-error';
        _statusIsError = true;
      });
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(picked?.bytes);
      if (mounted && _isUploadingPhoto) {
        setState(() => _isUploadingPhoto = false);
      }
    }
  }

  void _clearImage({required bool isBanner}) {
    final String effectiveDisplayName = _nameController.text.trim().isNotEmpty
        ? _nameController.text
        : _activeProfile.displayName;
    final ProfileOperationResult res = widget.facade.updateOwnProfile(
      isShop: _isShop,
      displayName: effectiveDisplayName,
      about: _aboutController.text,
      website: _websiteController.text,
      neighborhoodLabel: _neighborhoodController.text,
      clearPicture: !isBanner,
      clearBanner: isBanner,
    );
    setState(() {
      if (res.success) {
        if (isBanner) {
          _clearedCoverSlots.add(_isShop);
        } else {
          _clearedAvatarSlots.add(_isShop);
        }
        _refreshProfileModelOnly();
        _statusMessage = isBanner ? 'Cover photo removed.' : 'Photo removed.';
        _statusTraceId = null;
        _statusIsError = false;
      } else {
        _statusMessage = res.errorCode != null
            ? '${res.message} (${res.errorCode})'
            : res.message;
        _statusTraceId = res.traceId;
        _statusIsError = true;
      }
    });
    if (res.success) {
      widget.onStateChanged();
    }
  }

  void _togglePublicNostrSync(bool enabled) {
    if (_isShop) return;
    final ProfileOperationResult res =
        widget.facade.setSyncProfileToPublicNostr(enabled);
    setState(() {
      if (res.success) {
        _refreshProfileModelOnly();
        _statusMessage = res.message;
        _statusTraceId = null;
        _statusIsError = false;
      } else {
        _statusMessage = res.errorCode != null
            ? '${res.message} (${res.errorCode})'
            : res.message;
        _statusTraceId = res.traceId;
        _statusIsError = true;
      }
    });
    if (res.success) {
      widget.onStateChanged();
    }
  }

  Future<void> _refreshFromPublicNostr() async {
    if (_isShop || _isHydratingFromNostr) return;
    setState(() {
      _isHydratingFromNostr = true;
      _statusMessage = null;
      _statusTraceId = null;
      _statusIsError = false;
    });
    try {
      final ProfileHydrationResult res =
          await widget.facade.hydrateOwnProfileFromPublicRelays();
      if (!mounted) return;
      setState(() {
        _isHydratingFromNostr = false;
        if (res.success) {
          if (res.hydrated) {
            _clearedAvatarSlots.remove(false);
            _clearedCoverSlots.remove(false);
            _loadCurrentSlot();
          } else {
            _refreshProfileModelOnly();
          }
          _statusMessage = res.message;
          _statusTraceId = null;
          _statusIsError = false;
        } else {
          _statusMessage = res.errorCode != null
              ? '${res.message} (${res.errorCode})'
              : res.message;
          _statusTraceId = res.traceId;
          _statusIsError = true;
        }
      });
      if (res.success && res.hydrated) {
        widget.onStateChanged();
      }
    } on Object {
      if (!mounted) return;
      setState(() {
        _isHydratingFromNostr = false;
        _statusMessage = 'Could not reach public Nostr relays right now.';
        _statusTraceId = 'profile-hydrate-error';
        _statusIsError = true;
      });
    }
  }

  void _saveProfile() {
    final ProfileOperationResult res = widget.facade.updateOwnProfile(
      isShop: _isShop,
      displayName: _nameController.text,
      about: _aboutController.text,
      website: _websiteController.text,
      neighborhoodLabel: _neighborhoodController.text,
      clearPicture: false,
      clearBanner: false,
    );
    setState(() {
      if (res.success) {
        _loadCurrentSlot();
        _statusMessage =
            _isShop ? 'Shop profile saved.' : 'Personal profile saved.';
        _statusTraceId = null;
        _statusIsError = false;
      } else {
        _statusMessage = res.errorCode != null
            ? '${res.message} (${res.errorCode})'
            : res.message;
        _statusTraceId = res.traceId;
        _statusIsError = true;
      }
    });
    if (res.success) {
      widget.onStateChanged();
    }
  }

  bool _unlockShopPinIfEntered() {
    if (!_isShop || widget.facade.supportsDemoBackupUnlock) {
      return true;
    }
    final String enteredPin = _shopPinController.text.trim();
    if (enteredPin.isEmpty) {
      return true;
    }
    final WalletOperationResult pinRes =
        widget.facade.unlockShopSpendPin(enteredPin);
    _shopPinController.clear();
    _shopPinFocus.unfocus();
    _syncShopPinSensitiveLock();
    if (!pinRes.success) {
      setState(() {
        _statusMessage = pinRes.errorCode != null
            ? '${pinRes.message} (${pinRes.errorCode})'
            : pinRes.message;
        _statusTraceId = pinRes.traceId;
        _statusIsError = true;
      });
      return false;
    }
    return true;
  }

  Future<void> _reserveHandle() async {
    if (!_unlockShopPinIfEntered()) {
      return;
    }
    ProfileOperationResult res = widget.facade.reserveLightningHandle(
      isShop: _isShop,
      handle: _handleController.text,
    );
    if (!res.success &&
        _isShop &&
        res.errorCode == 'PIN_LOCKED_COOLDOWN' &&
        mounted) {
      final bool unlocked = await _promptShopPinDialog();
      if (!mounted) return;
      if (unlocked) {
        res = widget.facade.reserveLightningHandle(
          isShop: _isShop,
          handle: _handleController.text,
        );
      }
    }
    if (!mounted) return;
    setState(() {
      if (res.success) {
        _loadCurrentSlot();
        _statusMessage = _activeProfile.isLud16Active
            ? 'Lightning Address ${_activeProfile.lud16 ?? ''} is ready to receive.'
            : 'Address ${_activeProfile.lud16 ?? ''} reserved — complete your backup to activate.';
        _statusTraceId = null;
        _statusIsError = false;
      } else {
        _statusMessage = res.errorCode != null
            ? '${res.message} (${res.errorCode})'
            : res.message;
        _statusTraceId = res.traceId;
        _statusIsError = true;
      }
    });
    if (res.success) {
      widget.onStateChanged();
    }
  }

  Future<void> _claimCommunityAlias() async {
    if (!_unlockShopPinIfEntered()) {
      return;
    }
    final ProfileSlot slot = _isShop ? ProfileSlot.shop : ProfileSlot.personal;
    ProfileOperationResult res = widget.facade.claimCommunityLnurlAlias(
      slot: slot,
      handle: _aliasHandleController.text,
      setActive: true,
    );
    if (!res.success &&
        _isShop &&
        res.errorCode == 'PIN_LOCKED_COOLDOWN' &&
        mounted) {
      final bool unlocked = await _promptShopPinDialog();
      if (!mounted) return;
      if (unlocked) {
        res = widget.facade.claimCommunityLnurlAlias(
          slot: slot,
          handle: _aliasHandleController.text,
          setActive: true,
        );
      }
    }
    if (!mounted) return;
    setState(() {
      if (res.success) {
        _loadCurrentSlot();
        _statusMessage =
            'Community alias ${_activeProfile.communityAliasLud16 ?? ''} is now active.';
        _statusTraceId = null;
        _statusIsError = false;
      } else {
        _statusMessage =
            _friendlyProfileWalletError(res.errorCode, res.message);
        _statusTraceId = res.traceId;
        _statusIsError = true;
      }
    });
    if (res.success) {
      widget.onStateChanged();
    }
  }

  String _friendlyProfileWalletError(String? errorCode, String message) {
    final String code = (errorCode ?? '').trim().toUpperCase();
    if (code.startsWith('WALLET_') ||
        code == 'PIN_LOCKED_COOLDOWN' ||
        code == 'MERCHANT_POS_PAYOUT_EDIT_FORBIDDEN' ||
        code == 'KEYSTORE_UNAVAILABLE') {
      return friendlyWalletErrorMessage(
        resolveAppLanguage(context),
        code,
        message,
      );
    }
    final String clean = message.trim();
    return clean.isNotEmpty
        ? clean
        : friendlyWalletErrorMessage(resolveAppLanguage(context), code);
  }

  Future<void> _selectActiveAddressSource(
    ActiveLightningAddressSource source,
  ) async {
    if (!_unlockShopPinIfEntered()) {
      return;
    }
    final ProfileSlot slot = _isShop ? ProfileSlot.shop : ProfileSlot.personal;
    ProfileOperationResult res = widget.facade.selectActiveLightningAddress(
      slot: slot,
      source: source,
    );
    if (!res.success &&
        _isShop &&
        res.errorCode == 'PIN_LOCKED_COOLDOWN' &&
        mounted) {
      final bool unlocked = await _promptShopPinDialog();
      if (!mounted) return;
      if (unlocked) {
        res = widget.facade.selectActiveLightningAddress(
          slot: slot,
          source: source,
        );
      }
    }
    if (!mounted) return;
    setState(() {
      if (res.success) {
        _loadCurrentSlot();
        _statusMessage =
            'Active Lightning Address set to ${_activeProfile.lud16 ?? ''}.';
        _statusTraceId = null;
        _statusIsError = false;
      } else {
        _statusMessage =
            _friendlyProfileWalletError(res.errorCode, res.message);
        _statusTraceId = res.traceId;
        _statusIsError = true;
      }
    });
    if (res.success) {
      widget.onStateChanged();
    }
  }

  String? _permanentPlatformHandle() {
    final String platformDomain =
        widget.facade.platformLnurlDomain.trim().toLowerCase();
    final String? perm = _activeProfile.permanentLud16?.trim().toLowerCase();
    if (perm != null && perm.contains('@')) {
      final List<String> parts = perm.split('@');
      if (parts.length == 2 &&
          parts[1] == platformDomain &&
          parts[0].isNotEmpty) {
        return parts[0];
      }
    }
    final String? direct = _activeProfile.handle?.trim().toLowerCase();
    if (direct != null && direct.isNotEmpty) {
      return direct;
    }
    final String? cur = _activeProfile.lud16?.trim().toLowerCase();
    if (cur != null && cur.contains('@')) {
      final List<String> parts = cur.split('@');
      if (parts.length == 2 &&
          parts[1] == platformDomain &&
          parts[0].isNotEmpty) {
        return parts[0];
      }
    }
    return null;
  }

  Future<void> _togglePlatformNip05(bool enable) async {
    if (_isSyncingNip05) return;
    if (!_unlockShopPinIfEntered()) {
      return;
    }
    final ProfileSlot slot = _isShop ? ProfileSlot.shop : ProfileSlot.personal;
    final String? handle = _permanentPlatformHandle();
    if (enable && (handle == null || handle.isEmpty)) {
      setState(() {
        _statusMessage = 'Claim your permanent address above first.';
        _statusTraceId = null;
        _statusIsError = true;
      });
      return;
    }
    setState(() {
      _isSyncingNip05 = true;
      _statusMessage = null;
      _statusTraceId = null;
      _statusIsError = false;
    });
    try {
      PlatformNip05SyncResult res = enable
          ? await widget.facade.syncPlatformNip05(
              slot: slot,
              handle: handle!,
              exposePublicNip05: true,
            )
          : await widget.facade.releasePlatformNip05(slot: slot);
      if (!res.success &&
          _isShop &&
          res.errorCode == 'PIN_LOCKED_COOLDOWN' &&
          mounted) {
        final bool unlocked = await _promptShopPinDialog();
        if (!mounted) return;
        if (unlocked) {
          res = enable
              ? await widget.facade.syncPlatformNip05(
                  slot: slot,
                  handle: handle!,
                  exposePublicNip05: true,
                )
              : await widget.facade.releasePlatformNip05(slot: slot);
        }
      }
      if (!mounted) return;
      setState(() {
        _isSyncingNip05 = false;
        if (res.success) {
          _refreshProfileModelOnly();
          _statusMessage = res.message;
          _statusTraceId = null;
          _statusIsError = false;
        } else {
          _statusMessage =
              _friendlyProfileWalletError(res.errorCode, res.message);
          _statusTraceId = res.traceId;
          _statusIsError = true;
        }
      });
      if (res.success) {
        widget.onStateChanged();
      }
    } on Object {
      if (!mounted) return;
      setState(() {
        _isSyncingNip05 = false;
        _statusMessage = 'Could not update public verification right now.';
        _statusTraceId = 'profile-nip05-error';
        _statusIsError = true;
      });
    }
  }

  Future<bool> _promptShopPinDialog() async {
    final ScreenSecurityController security = _resolveScreenSecurity();
    security.acquireSensitiveLock().ignore();
    try {
      if (!mounted) return false;
      final AppLanguage lang = resolveAppLanguage(context);
      final String? enteredPin = await showDialog<String>(
        context: context,
        builder: (BuildContext dialogContext) => _ShopPinDialog(language: lang),
      );
      if (enteredPin == null || enteredPin.isEmpty) {
        return false;
      }
      final WalletOperationResult pinRes =
          widget.facade.unlockShopSpendPin(enteredPin);
      if (!pinRes.success && mounted) {
        setState(() {
          _statusMessage =
              _friendlyProfileWalletError(pinRes.errorCode, pinRes.message);
          _statusTraceId = pinRes.traceId;
          _statusIsError = true;
        });
      }
      return pinRes.success;
    } finally {
      security.releaseSensitiveLock().ignore();
    }
  }

  ({String label, Color bg, Color fg, StiftIconId icon}) _addressStatusMeta() {
    switch (_activeProfile.lud16State) {
      case Lud16States.activeSparkBound:
      case Lud16States.activeByoOverride:
        return (
          label: 'Ready to receive',
          bg: KijijiTokens.statusPositiveTint,
          fg: KijijiTokens.statusPositiveInk,
          icon: StiftIconId.checkCircle,
        );
      case Lud16States.reservedPendingBackup:
        return (
          label: 'Complete backup to activate',
          bg: KijijiTokens.statusCautionTint,
          fg: KijijiTokens.statusCaution,
          icon: StiftIconId.lockPending,
        );
      default:
        return (
          label: 'Not set yet',
          bg: KijijiTokens.surfacePaper,
          fg: KijijiTokens.inkSecondary,
          icon: StiftIconId.atSign,
        );
    }
  }

  @override
  Widget build(BuildContext context) {
    final HomeSnapshot snapshot = widget.facade.loadHomeSnapshot();
    final bool showMerchantToggle =
        snapshot.isMerchantOrStaff || widget.initialShopTab;
    final ({String label, Color bg, Color fg, StiftIconId icon}) statusMeta =
        _addressStatusMeta();

    return AnnotatedRegion<SystemUiOverlayStyle>(
      value: KijijiTokens.darkHeaderOverlayStyle,
      child: Scaffold(
        key: const Key('edit_profile_page'),
      backgroundColor: KijijiTokens.surfaceEspresso,
      resizeToAvoidBottomInset: true,
      body: Column(
        children: <Widget>[
          // Deep Espresso Top Bar
          SafeArea(
            bottom: false,
            child: Padding(
              padding: const EdgeInsets.fromLTRB(8, 8, 14, 12),
              child: Row(
                children: <Widget>[
                  SizedBox(
                    width: 44,
                    height: 44,
                    child: IconButton(
                      key: const Key('profiles_sheet_close_btn'),
                      tooltip: 'Back',
                      icon: const KijijiStiftIcon(
                        StiftIconId.arrowLeft,
                        color: Color(0xFFFFFFFF),
                      ),
                      onPressed: () => Navigator.of(context).pop(),
                    ),
                  ),
                  const SizedBox(width: 4),
                  const Expanded(
                    child: Text(
                      'Edit Profile',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 18,
                        fontWeight: FontWeight.w800,
                        color: Color(0xFFFFFFFF),
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  FilledButton(
                    key: const Key('edit_profile_appbar_save_btn'),
                    onPressed: _saveProfile,
                    style: FilledButton.styleFrom(
                      backgroundColor: KijijiTokens.accentBitcoin,
                      foregroundColor: KijijiTokens.surfaceEspresso,
                      minimumSize: const Size(64, 38),
                      padding: const EdgeInsets.symmetric(
                        horizontal: 16,
                        vertical: 8,
                      ),
                    ),
                    child: const Text(
                      'Save',
                      style: TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),

          // Rounded 28px Warm Paper Body Sheet
          Expanded(
            child: ClipRRect(
              borderRadius: const BorderRadius.vertical(
                top: Radius.circular(KijijiTokens.sheetTopRadius),
              ),
              child: ColoredBox(
                color: KijijiTokens.surfacePaper,
                child: SingleChildScrollView(
                  key: const Key('profiles_settings_sheet'),
                  physics: const AlwaysScrollableScrollPhysics(),
                  keyboardDismissBehavior:
                      ScrollViewKeyboardDismissBehavior.onDrag,
                  padding: EdgeInsets.fromLTRB(
                    16,
                    16,
                    16,
                    effectiveBottomSafeInset(context) + 40,
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      // Personal vs Sun-Gold Shop Segmented Switcher
                      if (showMerchantToggle) ...<Widget>[
                        Container(
                          padding: const EdgeInsets.all(4),
                          decoration: BoxDecoration(
                            color: KijijiTokens.surfaceCardWhite,
                            borderRadius: BorderRadius.circular(999),
                            boxShadow: KijijiTokens.cardShadow,
                          ),
                          child: Row(
                            children: <Widget>[
                              _buildSlotSegment(
                                key: const Key('profile_tab_personal'),
                                label: 'Personal',
                                selected: !_isShop,
                                activeBg: KijijiTokens.surfaceEspresso,
                                activeFg: const Color(0xFFFFFFFF),
                                onTap: () => _switchSlot(false),
                              ),
                              _buildSlotSegment(
                                key: const Key('profile_tab_shop'),
                                label: 'Shop',
                                selected: _isShop,
                                activeBg: KijijiTokens.surfaceSunGold,
                                activeFg: KijijiTokens.surfaceEspresso,
                                onTap: () => _switchSlot(true),
                              ),
                            ],
                          ),
                        ),
                        const SizedBox(height: 12),
                      ],

                      // Sun-Gold Shop Identity Banner (when Shop selected)
                      if (_isShop) ...<Widget>[
                        Container(
                          key: const Key('profile_header_shop'),
                          width: double.infinity,
                          padding: const EdgeInsets.all(14),
                          decoration: BoxDecoration(
                            color: KijijiTokens.surfaceSunGold,
                            borderRadius: BorderRadius.circular(
                              KijijiTokens.cardRadius,
                            ),
                          ),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              Container(
                                key: const Key('shop_owner_only_badge'),
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 10,
                                  vertical: 5,
                                ),
                                decoration: BoxDecoration(
                                  color: KijijiTokens.surfaceEspresso,
                                  borderRadius: BorderRadius.circular(999),
                                ),
                                child: const Row(
                                  mainAxisSize: MainAxisSize.min,
                                  children: <Widget>[
                                    KijijiStiftIcon(
                                      StiftIconId.verified,
                                      size: 14,
                                      color: KijijiTokens.accentBitcoin,
                                    ),
                                    SizedBox(width: 5),
                                    Flexible(
                                      child: Text(
                                        'Verified Merchant · Owner Only',
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                        style: TextStyle(
                                          fontSize: 11.5,
                                          fontWeight: FontWeight.w800,
                                          color: Color(0xFFFFFFFF),
                                        ),
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                              const SizedBox(height: 8),
                              const Text(
                                'Shown on your Market stall and Shop QR. Only the shop owner can edit this page.',
                                style: TextStyle(
                                  fontSize: 12.5,
                                  height: 1.35,
                                  color: KijijiTokens.inkPrimary,
                                ),
                              ),
                            ],
                          ),
                        ),
                        const SizedBox(height: 12),
                      ],

                      // Section 1: Cover & Photo Card (ZERO hardcoded sticker chips!)
                      _buildCoverAndPhotoCard(),
                      const SizedBox(height: 12),

                      // Status / Error Banner with LTR Monospace trace_id
                      if (_statusMessage != null) ...<Widget>[
                        Container(
                          key: _statusIsError
                              ? const Key('profile_error_banner')
                              : const Key('profile_success_banner'),
                          width: double.infinity,
                          padding: const EdgeInsets.all(12),
                          decoration: BoxDecoration(
                            color: _statusIsError
                                ? KijijiTokens.statusDangerTint
                                : KijijiTokens.statusPositiveTint,
                            borderRadius: BorderRadius.circular(16),
                          ),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              Text(
                                _statusMessage!,
                                style: TextStyle(
                                  fontSize: 12.5,
                                  fontWeight: FontWeight.w700,
                                  color: _statusIsError
                                      ? KijijiTokens.statusDanger
                                      : KijijiTokens.statusPositiveInk,
                                ),
                              ),
                              if (_statusIsError &&
                                  _statusTraceId != null &&
                                  _statusTraceId!.isNotEmpty) ...<Widget>[
                                const SizedBox(height: 4),
                                Directionality(
                                  textDirection: TextDirection.ltr,
                                  child: Text(
                                    'trace_id: ${_statusTraceId!}',
                                    key: const Key('profile_error_trace_id'),
                                    style: const TextStyle(
                                      fontSize: 11,
                                      fontFamily: 'monospace',
                                      color: KijijiTokens.inkSecondary,
                                    ),
                                  ),
                                ),
                              ],
                            ],
                          ),
                        ),
                        const SizedBox(height: 12),
                      ],

                      // Section 2: About You / About Your Shop
                      _buildAboutCard(),
                      const SizedBox(height: 12),

                      // Section 2.5: Public Nostr Profile Sync & Refresh (Personal tab only; Shop stays community-only)
                      if (!_isShop) ...<Widget>[
                        _buildPublicNostrSyncCard(),
                        const SizedBox(height: 12),
                      ],

                      // Section 3: Lightning Address Card (ZERO BYO jargon!)
                      _buildLightningAddressCard(
                        snapshot: snapshot,
                        statusMeta: statusMeta,
                      ),
                      const SizedBox(height: 16),

                      // Full-width Espresso Save CTA
                      SizedBox(
                        width: double.infinity,
                        child: FilledButton(
                          key: const Key('profile_save_btn'),
                          onPressed: _saveProfile,
                          style: FilledButton.styleFrom(
                            minimumSize: const Size(double.infinity, 48),
                          ),
                          child: Text(
                            _isShop
                                ? 'Save Shop Profile'
                                : 'Save Personal Profile',
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        ],
      ),
      ),
    );
  }

  Widget _buildCoverAndPhotoCard() {
    final String? allowedBlossomOrigin = widget.facade.activeBlossomOriginUrl;
    final bool allowPublicProfileMedia = !_isShop;
    final String? resolvedCoverUrl = !_clearedCoverSlots.contains(_isShop)
        ? AppRuntimeFacade.resolveDisplayImageUrl(
            _activeProfile.bannerUrl,
            isInternational: false,
            showInternationalImages: false,
            allowedBlossomOriginUrl: allowedBlossomOrigin,
            privateCommunityHosts: widget.facade.privateCommunityHosts,
            allowPublicHttps: allowPublicProfileMedia,
          )
        : null;
    final String? resolvedAvatarUrl = !_clearedAvatarSlots.contains(_isShop)
        ? AppRuntimeFacade.resolveDisplayImageUrl(
            _activeProfile.pictureUrl,
            isInternational: false,
            showInternationalImages: false,
            allowedBlossomOriginUrl: allowedBlossomOrigin,
            privateCommunityHosts: widget.facade.privateCommunityHosts,
            allowPublicHttps: allowPublicProfileMedia,
          )
        : null;
    final bool hasCoverBytes = _activeProfile.bannerBytes != null;
    final bool hasCoverUrl = !hasCoverBytes && resolvedCoverUrl != null;
    final bool hasAvatarBytes = _activeProfile.pictureBytes != null;
    final bool hasAvatarUrl = !hasAvatarBytes && resolvedAvatarUrl != null;
    final bool hasAnyCover = hasCoverBytes || hasCoverUrl;
    final bool hasAnyAvatar = hasAvatarBytes || hasAvatarUrl;

    return BorderlessCard(
      key: _isShop ? null : const Key('profile_header_personal'),
      padding: const EdgeInsets.all(14),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          // Clean Cover Photo Preview + Overlapping Circular Avatar (ZERO overlaid pills or badges!)
          Stack(
            clipBehavior: Clip.none,
            children: <Widget>[
              Container(
                height: 116,
                width: double.infinity,
                decoration: BoxDecoration(
                  borderRadius: BorderRadius.circular(22),
                  gradient: LinearGradient(
                    begin: Alignment.topLeft,
                    end: Alignment.bottomRight,
                    colors: _isShop
                        ? const <Color>[Color(0xFFF9C53D), Color(0xFFF7B733)]
                        : const <Color>[Color(0xFF33251F), Color(0xFF5D4B43)],
                  ),
                ),
                clipBehavior: Clip.antiAlias,
                child: hasCoverBytes
                    ? Image.memory(
                        _activeProfile.bannerBytes!,
                        key: const Key('profile_cover_memory_image'),
                        fit: BoxFit.cover,
                        gaplessPlayback: true,
                      )
                    : (hasCoverUrl
                        ? KijijiBlossomImage(
                            key: const Key('profile_cover_network_image'),
                            facade: widget.facade,
                            imageUrl: resolvedCoverUrl,
                            allowPublicHttps: allowPublicProfileMedia,
                            fit: BoxFit.cover,
                            fallbackBuilder: (_) => const SizedBox.shrink(),
                          )
                        : null),
              ),
              PositionedDirectional(
                start: 16,
                bottom: -28,
                child: Container(
                  width: 76,
                  height: 76,
                  padding: const EdgeInsets.all(3),
                  decoration: const BoxDecoration(
                    color: KijijiTokens.surfaceCardWhite,
                    shape: BoxShape.circle,
                    boxShadow: KijijiTokens.cardShadow,
                  ),
                  child: ClipOval(
                    child: Container(
                      color: _isShop
                          ? KijijiTokens.surfaceSunGold
                          : KijijiTokens.surfacePaper,
                      alignment: Alignment.center,
                      child: hasAvatarBytes
                          ? Image.memory(
                              _activeProfile.pictureBytes!,
                              key: const Key(
                                'profile_avatar_memory_image',
                              ),
                              width: 70,
                              height: 70,
                              fit: BoxFit.cover,
                              gaplessPlayback: true,
                            )
                          : (hasAvatarUrl
                              ? KijijiBlossomImage(
                                  key: const Key(
                                    'profile_avatar_network_image',
                                  ),
                                  facade: widget.facade,
                                  imageUrl: resolvedAvatarUrl,
                                  allowPublicHttps: allowPublicProfileMedia,
                                  width: 70,
                                  height: 70,
                                  fit: BoxFit.cover,
                                  fallbackBuilder: (_) => Text(
                                    _activeProfile.initials,
                                    style: const TextStyle(
                                      fontSize: 22,
                                      fontWeight: FontWeight.w800,
                                      color: KijijiTokens.inkPrimary,
                                    ),
                                  ),
                                )
                              : Text(
                                  _activeProfile.initials,
                                  style: const TextStyle(
                                    fontSize: 22,
                                    fontWeight: FontWeight.w800,
                                    color: KijijiTokens.inkPrimary,
                                  ),
                                )),
                    ),
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 36),

          // Exactly 2 consistent 44dp upload buttons (`Upload Profile` + `Upload Cover`)
          Row(
            children: <Widget>[
              Expanded(
                child: OutlinedButton.icon(
                  key: const Key('profile_upload_avatar_btn'),
                  onPressed: _isUploadingPhoto
                      ? null
                      : () => _pickAndUploadImage(isBanner: false),
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(44, 44),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 10,
                      vertical: 10,
                    ),
                  ),
                  icon: (_isUploadingPhoto && !_uploadingBanner)
                      ? const SizedBox(
                          width: 15,
                          height: 15,
                          child: CircularProgressIndicator(
                            strokeWidth: 2,
                            color: KijijiTokens.accentBitcoin,
                          ),
                        )
                      : const KijijiStiftIcon(StiftIconId.person, size: 16),
                  label: const Text(
                    'Upload Profile',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 12.5,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: OutlinedButton.icon(
                  key: const Key('profile_upload_cover_btn'),
                  onPressed: _isUploadingPhoto
                      ? null
                      : () => _pickAndUploadImage(isBanner: true),
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(44, 44),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 10,
                      vertical: 10,
                    ),
                  ),
                  icon: (_isUploadingPhoto && _uploadingBanner)
                      ? const SizedBox(
                          width: 15,
                          height: 15,
                          child: CircularProgressIndicator(
                            strokeWidth: 2,
                            color: KijijiTokens.accentBitcoin,
                          ),
                        )
                      : const KijijiStiftIcon(StiftIconId.image, size: 16),
                  label: const Text(
                    'Upload Cover',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 12.5,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ),
              ),
            ],
          ),

          if (hasAnyAvatar || hasAnyCover) ...<Widget>[
            const SizedBox(height: 4),
            Wrap(
              spacing: 12,
              runSpacing: 2,
              children: <Widget>[
                if (hasAnyAvatar)
                  TextButton(
                    key: const Key('profile_remove_avatar_btn'),
                    onPressed: () => _clearImage(isBanner: false),
                    style: TextButton.styleFrom(
                      minimumSize: const Size(44, 44),
                      foregroundColor: KijijiTokens.inkMuted,
                    ),
                    child: const Text('Remove Profile'),
                  ),
                if (hasAnyCover)
                  TextButton(
                    key: const Key('profile_remove_cover_btn'),
                    onPressed: () => _clearImage(isBanner: true),
                    style: TextButton.styleFrom(
                      minimumSize: const Size(44, 44),
                      foregroundColor: KijijiTokens.inkMuted,
                    ),
                    child: const Text('Remove Cover'),
                  ),
              ],
            ),
          ],
          const SizedBox(height: 10),
          // Calm Privacy Caption
          const Row(
            key: Key('profile_exif_badge'),
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              KijijiStiftIcon(
                StiftIconId.shield,
                size: 15,
                color: KijijiTokens.statusPositive,
              ),
              SizedBox(width: 6),
              Expanded(
                child: Text(
                  'Private by default — photo location metadata is automatically removed.',
                  style: TextStyle(
                    fontSize: 12,
                    height: 1.35,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildAboutCard() {
    return BorderlessCard(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            _isShop ? 'About Your Shop' : 'About You',
            style: const TextStyle(
              fontSize: 15,
              fontWeight: FontWeight.w800,
              color: KijijiTokens.inkPrimary,
            ),
          ),
          const SizedBox(height: 14),
          TextField(
            key: const Key('profile_display_name_input'),
            controller: _nameController,
            focusNode: _nameFocus,
            scrollPadding: _keyboardSafeScrollPadding,
            decoration: _softInputDecoration(
              label: _isShop ? 'Shop Name' : 'Display Name',
            ),
          ),
          const SizedBox(height: 14),
          TextField(
            key: const Key('profile_about_input'),
            controller: _aboutController,
            focusNode: _aboutFocus,
            minLines: 3,
            maxLines: 4,
            scrollPadding: _keyboardSafeScrollPadding,
            decoration: _softInputDecoration(
              label: 'Bio',
              hint: _isShop
                  ? 'What do you sell and when is your stall open?'
                  : 'Tell neighbors a little about yourself…',
            ),
          ),
          const SizedBox(height: 14),
          TextField(
            key: const Key('profile_neighborhood_input'),
            controller: _neighborhoodController,
            focusNode: _neighborhoodFocus,
            scrollPadding: _keyboardSafeScrollPadding,
            decoration: _softInputDecoration(
              label: 'Neighborhood',
              hint: 'e.g. Main Market Square — never GPS',
              helper: 'General area or stall name only.',
            ),
          ),
          const SizedBox(height: 14),
          TextField(
            key: const Key('profile_website_input'),
            controller: _websiteController,
            focusNode: _websiteFocus,
            autocorrect: false,
            enableSuggestions: false,
            keyboardType: TextInputType.url,
            scrollPadding: _keyboardSafeScrollPadding,
            decoration: _softInputDecoration(
              label: 'Website (optional)',
              hint: 'https://…',
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildPublicNostrSyncCard() {
    return BorderlessCard(
      key: const Key('profile_public_sync_card'),
      padding: const EdgeInsets.fromLTRB(4, 6, 4, 14),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          SwitchListTile(
            key: const Key('profile_public_sync_switch'),
            contentPadding: const EdgeInsets.symmetric(horizontal: 12),
            title: const Text(
              'Sync profile to Public Nostr',
              style: TextStyle(
                fontSize: 14,
                fontWeight: FontWeight.w800,
                color: KijijiTokens.inkPrimary,
              ),
            ),
            subtitle: const Text(
              'Shares name, bio, public photo & Lightning Address with global Nostr. Neighborhood & Shop stay private.',
              style: TextStyle(
                fontSize: 12,
                height: 1.35,
                color: KijijiTokens.inkSecondary,
              ),
            ),
            value: _activeProfile.syncProfileToPublicNostr,
            onChanged: _togglePublicNostrSync,
          ),
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 4, 12, 0),
            child: OutlinedButton.icon(
              key: const Key('profile_refresh_from_nostr_btn'),
              onPressed: _isHydratingFromNostr
                  ? null
                  : () => _refreshFromPublicNostr().ignore(),
              style: OutlinedButton.styleFrom(
                minimumSize: const Size(44, 42),
                padding: const EdgeInsets.symmetric(
                  horizontal: 14,
                  vertical: 8,
                ),
              ),
              icon: _isHydratingFromNostr
                  ? const SizedBox(
                      width: 15,
                      height: 15,
                      child: CircularProgressIndicator(
                        strokeWidth: 2,
                        color: KijijiTokens.accentBitcoin,
                      ),
                    )
                  : const KijijiStiftIcon(StiftIconId.refresh, size: 16),
              label: Text(
                _isHydratingFromNostr ? 'Refreshing…' : 'Refresh from Nostr',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(
                  fontSize: 12.5,
                  fontWeight: FontWeight.w700,
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }

  String? _addressRailLabel() {
    final String? address = _activeProfile.lud16?.trim();
    if (address == null || address.isEmpty) {
      return null;
    }
    if (_activeProfile.lud16State == Lud16States.activeByoOverride) {
      return 'External Address';
    }
    if (AppRuntimeFacade.isPermanentPlatformLnurlAddress(
      address,
      platformDomain: widget.facade.platformLnurlDomain,
    )) {
      return 'Permanent Kijiji Address (always yours)';
    }
    return 'Community Alias';
  }

  Widget _buildLightningAddressCard({
    required HomeSnapshot snapshot,
    required ({String label, Color bg, Color fg, StiftIconId icon}) statusMeta,
  }) {
    final AppLanguage lang = resolveAppLanguage(context);
    final String platformDomain = widget.facade.platformLnurlDomain.trim();
    final String? aliasDomain =
        (_activeProfile.communityAliasLud16 != null &&
                _activeProfile.communityAliasLud16!.contains('@'))
            ? _activeProfile.communityAliasLud16!.split('@').last.trim()
            : widget.facade.optionalCommunityAliasDomain?.trim();
    final bool hasAddress =
        _activeProfile.lud16 != null && _activeProfile.lud16!.isNotEmpty;
    final bool isExternalAddress =
        _activeProfile.lud16State == Lud16States.activeByoOverride;
    final String? railLabel = _addressRailLabel();
    final bool slotBackupActive = _isShop
        ? widget.facade.shopBackupState == WalletBackupState.active
        : snapshot.isWalletUnlocked;
    final String? permHandle = _permanentPlatformHandle();
    final bool canTogglePlatformNip05 =
        slotBackupActive && permHandle != null && permHandle.isNotEmpty;
    final bool platformNip05Exposed =
        widget.facade.isPlatformNip05PubliclyExposed(isShop: _isShop);

    return BorderlessCard(
      key: const Key('profile_lud16_section'),
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          const Row(
            children: <Widget>[
              KijijiStiftIcon(
                StiftIconId.bolt,
                size: 18,
                color: KijijiTokens.accentBitcoinInk,
              ),
              SizedBox(width: 6),
              Expanded(
                child: Text(
                  'Lightning Address',
                  style: TextStyle(
                    fontSize: 15,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 4),
          Text(
            isExternalAddress
                ? 'Your external Lightning Address is active. Zaps and payments sent here arrive in your external wallet.'
                : 'Linked directly to your Bitcoin wallet in this app. Friends and customers can send you Bitcoin or zap your posts using this address.',
            style: const TextStyle(
              fontSize: 12.5,
              height: 1.35,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          const SizedBox(height: 12),

          // Prominent Address Pill + Copy Button
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
            decoration: BoxDecoration(
              color: KijijiTokens.surfacePaper,
              borderRadius: BorderRadius.circular(14),
            ),
            child: Row(
              children: <Widget>[
                Expanded(
                  child: Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      hasAddress ? _activeProfile.lud16! : 'Not chosen yet',
                      key: const Key('profile_current_lud16'),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w800,
                        fontFamily: 'monospace',
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                  ),
                ),
                if (hasAddress)
                  SizedBox(
                    width: 44,
                    height: 44,
                    child: IconButton(
                      key: const Key('profile_copy_lud16_btn'),
                      tooltip: 'Copy Lightning Address',
                      padding: EdgeInsets.zero,
                      icon: KijijiStiftIcon(
                        _copiedLud16 ? StiftIconId.check : StiftIconId.copy,
                        size: 18,
                        color: _copiedLud16
                            ? KijijiTokens.statusPositive
                            : KijijiTokens.inkPrimary,
                      ),
                      onPressed: () {
                        Clipboard.setData(
                          ClipboardData(text: _activeProfile.lud16!),
                        ).ignore();
                        setState(() => _copiedLud16 = true);
                      },
                    ),
                  ),
              ],
            ),
          ),
          const SizedBox(height: 8),

          // Status & Demo Domain Chips
          Wrap(
            spacing: 8,
            runSpacing: 6,
            children: <Widget>[
              Container(
                key: const Key('profile_lud16_status_badge'),
                padding:
                    const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                decoration: BoxDecoration(
                  color: statusMeta.bg,
                  borderRadius: BorderRadius.circular(999),
                ),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    KijijiStiftIcon(
                      statusMeta.icon,
                      size: 14,
                      color: statusMeta.fg,
                    ),
                    const SizedBox(width: 5),
                    Flexible(
                      child: Text(
                        statusMeta.label,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 11.5,
                          fontWeight: FontWeight.w800,
                          color: statusMeta.fg,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
              if (railLabel != null)
                Container(
                  key: const Key('profile_lud16_rail_badge'),
                  padding:
                      const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfacePaper,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: Text(
                    railLabel,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w700,
                      color: KijijiTokens.inkSecondary,
                    ),
                  ),
                ),
              if (isExternalAddress)
                Container(
                  key: const Key('profile_external_address_active_indicator'),
                  padding:
                      const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                  decoration: BoxDecoration(
                    color: KijijiTokens.statusCautionTint,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      const KijijiStiftIcon(
                        StiftIconId.externalLink,
                        size: 13,
                        color: KijijiTokens.statusCaution,
                      ),
                      const SizedBox(width: 4),
                      Flexible(
                        child: Text(
                          AppStrings.t(lang, 'external_addr_active_pill'),
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 11.5,
                            fontWeight: FontWeight.w800,
                            color: KijijiTokens.statusCaution,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              if (_activeCommunity.isMockupFallbackDomain)
                Container(
                  key: const Key('profile_domain_label'),
                  padding:
                      const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfacePaper,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: const Text(
                    'Demo domain',
                    style: TextStyle(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w700,
                      color: KijijiTokens.inkMuted,
                    ),
                  ),
                ),
            ],
          ),

          // Shop Owner-Only + 72-Hour Safety Notice
          if (_isShop) ...<Widget>[
            const SizedBox(height: 10),
            Container(
              key: const Key('shop_72h_antiswap_badge'),
              width: double.infinity,
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: KijijiTokens.statusCautionTint,
                borderRadius: BorderRadius.circular(14),
              ),
              child: const Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  KijijiStiftIcon(
                    StiftIconId.userShield,
                    size: 16,
                    color: KijijiTokens.statusCaution,
                  ),
                  SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'Owner-only setting: Changing your shop\'s payment address requires your Shop PIN and shows customers a 72-hour safety notice.',
                      style: TextStyle(
                        fontSize: 12,
                        height: 1.35,
                        fontWeight: FontWeight.w600,
                        color: KijijiTokens.statusCaution,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            if (_activeProfile.payoutTargetChangedRecently) ...<Widget>[
              const SizedBox(height: 8),
              Container(
                key: const Key('shop_payout_changed_warning'),
                width: double.infinity,
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: KijijiTokens.statusCautionTint,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: const Text(
                  '72-Hour Safety Notice active: Your shop\'s payment address changed recently. Customers see a verification notice for 72 hours.',
                  style: TextStyle(
                    fontSize: 11.5,
                    fontWeight: FontWeight.w700,
                    color: KijijiTokens.statusCaution,
                  ),
                ),
              ),
            ],
          ],
          const SizedBox(height: 12),

          // Simple Username Claim Row (clearly optional when External Address is active)
          if (isExternalAddress) ...<Widget>[
            const Text(
              'Optional: you can also claim an app wallet address anytime.',
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w600,
                color: KijijiTokens.inkSecondary,
              ),
            ),
            const SizedBox(height: 6),
          ],
          Row(
            children: <Widget>[
              Expanded(
                child: Directionality(
                  textDirection: TextDirection.ltr,
                  child: TextField(
                    key: const Key('profile_handle_input'),
                    controller: _handleController,
                    focusNode: _handleFocus,
                    autocorrect: false,
                    enableSuggestions: false,
                    scrollPadding: _keyboardSafeScrollPadding,
                    decoration: _softInputDecoration(
                      label: isExternalAddress
                          ? 'Optional app address'
                          : 'Choose your name',
                      suffixText: '@$platformDomain',
                    ),
                  ),
                ),
              ),
              const SizedBox(width: 8),
              FilledButton(
                key: const Key('profile_reserve_handle_btn'),
                onPressed: _reserveHandle,
                style: FilledButton.styleFrom(
                  minimumSize: const Size(44, 46),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 14,
                    vertical: 10,
                  ),
                ),
                child: Text(
                  snapshot.isWalletUnlocked ? 'Claim' : 'Reserve',
                  maxLines: 1,
                  softWrap: false,
                ),
              ),
            ],
          ),

          // Optional Community Alias & Active Address Selector (`ADR-0006` §8 Amendment 1, `DC-FC3-05`)
          if (widget.facade.optionalCommunityAliasDomain != null) ...<Widget>[
            const SizedBox(height: 12),
            Directionality(
              textDirection: TextDirection.ltr,
              child: Text(
                'Optional community alias (@${widget.facade.optionalCommunityAliasDomain})',
                style: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: KijijiTokens.inkSecondary,
                ),
              ),
            ),
            const SizedBox(height: 6),
            Row(
              children: <Widget>[
                Expanded(
                  child: Directionality(
                    textDirection: TextDirection.ltr,
                    child: TextField(
                      key: const Key('profile_alias_handle_input'),
                      controller: _aliasHandleController,
                      focusNode: _aliasHandleFocus,
                      autocorrect: false,
                      enableSuggestions: false,
                      scrollPadding: _keyboardSafeScrollPadding,
                      decoration: _softInputDecoration(
                        label: 'Community alias',
                        suffixText:
                            '@${widget.facade.optionalCommunityAliasDomain}',
                      ),
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                OutlinedButton(
                  key: const Key('profile_claim_alias_btn'),
                  onPressed: _claimCommunityAlias,
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(44, 46),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 10,
                    ),
                  ),
                  child: const Text(
                    'Claim Alias',
                    maxLines: 1,
                    softWrap: false,
                  ),
                ),
              ],
            ),
          ],

          if (_activeProfile.communityAliasLud16 != null &&
              _activeProfile.communityAliasLud16!.isNotEmpty) ...<Widget>[
            const SizedBox(height: 10),
            Wrap(
              key: const Key('profile_active_address_selector'),
              spacing: 8,
              runSpacing: 6,
              children: <Widget>[
                ChoiceChip(
                  key: const Key('profile_select_addr_permanent'),
                  label: Text(
                    AppStrings.t(lang, 'permanent_kijiji_addr_chip')
                        .replaceAll('{domain}', platformDomain),
                    maxLines: 2,
                    softWrap: true,
                  ),
                  selected: _activeProfile.activeAddressSource ==
                      ActiveLightningAddressSource.permanentKijiji,
                  onSelected: (_) => _selectActiveAddressSource(
                    ActiveLightningAddressSource.permanentKijiji,
                  ),
                ),
                ChoiceChip(
                  key: const Key('profile_select_addr_alias'),
                  label: Text(
                    AppStrings.t(lang, 'community_alias_chip')
                        .replaceAll('{domain}', aliasDomain ?? ''),
                    maxLines: 2,
                    softWrap: true,
                  ),
                  selected: _activeProfile.activeAddressSource ==
                      ActiveLightningAddressSource.communityAlias,
                  onSelected: (_) => _selectActiveAddressSource(
                    ActiveLightningAddressSource.communityAlias,
                  ),
                ),
              ],
            ),
          ],

          // Opt-In Public Platform Verification Badge (default OFF, gated on Decision A2 Active — `DC-FC3-05`)
          if (platformDomain.isNotEmpty) ...<Widget>[
            const SizedBox(height: 12),
            Material(
              key: const Key('profile_platform_nip05_card'),
              color: KijijiTokens.surfacePaper,
              borderRadius: BorderRadius.circular(14),
              clipBehavior: Clip.antiAlias,
              child: SwitchListTile(
                key: const Key('profile_platform_nip05_switch'),
                contentPadding:
                    const EdgeInsets.symmetric(horizontal: 12, vertical: 2),
                title: Text(
                  AppStrings.t(lang, 'public_nip05_badge_title')
                      .replaceAll('{domain}', platformDomain),
                  style: const TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                subtitle: Text(
                  !slotBackupActive
                      ? AppStrings.t(lang, 'public_nip05_backup_gate')
                      : (!canTogglePlatformNip05
                          ? AppStrings.t(lang, 'public_nip05_claim_first')
                              .replaceAll('{domain}', platformDomain)
                          : AppStrings.t(lang, 'public_nip05_badge_subtitle')
                              .replaceAll('{domain}', platformDomain)),
                  style: const TextStyle(
                    fontSize: 11.5,
                    height: 1.35,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
                value: platformNip05Exposed,
                onChanged: (canTogglePlatformNip05 && !_isSyncingNip05)
                    ? (bool next) => _togglePlatformNip05(next).ignore()
                    : null,
              ),
            ),
          ],

          if (_isShop && !widget.facade.supportsDemoBackupUnlock) ...<Widget>[
            const SizedBox(height: 10),
            TextField(
              key: const Key('profile_shop_pin_input'),
              controller: _shopPinController,
              focusNode: _shopPinFocus,
              obscureText: true,
              autocorrect: false,
              enableSuggestions: false,
              keyboardType: TextInputType.number,
              scrollPadding: _keyboardSafeScrollPadding,
              decoration: _softInputDecoration(
                label: 'Shop PIN (owner confirmation)',
              ),
            ),
          ],

          // Calm notice if an External Lightning Address is active (configured in Settings -> Wallet)
          if (isExternalAddress) ...<Widget>[
            const SizedBox(height: 12),
            Container(
              key: const Key('profile_external_address_active_notice'),
              width: double.infinity,
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: KijijiTokens.surfacePaper,
                borderRadius: BorderRadius.circular(14),
              ),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  const KijijiStiftIcon(
                    StiftIconId.externalLink,
                    size: 16,
                    color: KijijiTokens.inkSecondary,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'Active external address: ${_activeProfile.lud16 ?? ''}. Zaps and payments arrive in your external wallet. Manage anytime in Settings → Wallet.',
                      style: const TextStyle(
                        fontSize: 12,
                        height: 1.35,
                        fontWeight: FontWeight.w600,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }

  InputDecoration _softInputDecoration({
    required String label,
    String? hint,
    String? helper,
    String? suffixText,
  }) {
    return InputDecoration(
      labelText: label,
      hintText: hint,
      helperText: helper,
      suffixText: suffixText,
      isDense: true,
      filled: true,
      fillColor: KijijiTokens.surfacePaper,
      border: OutlineInputBorder(
        borderRadius: BorderRadius.circular(14),
        borderSide: BorderSide.none,
      ),
    );
  }

  Widget _buildSlotSegment({
    required Key key,
    required String label,
    required bool selected,
    required Color activeBg,
    required Color activeFg,
    required VoidCallback onTap,
  }) {
    return Expanded(
      child: Material(
        color: selected ? activeBg : Colors.transparent,
        borderRadius: BorderRadius.circular(999),
        child: InkWell(
          key: key,
          onTap: onTap,
          borderRadius: BorderRadius.circular(999),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 10),
            child: Text(
              label,
              textAlign: TextAlign.center,
              maxLines: 1,
              softWrap: false,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w800,
                color: selected ? activeFg : KijijiTokens.inkSecondary,
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _ShopPinDialog extends StatefulWidget {
  const _ShopPinDialog({this.language = AppLanguage.en});

  final AppLanguage language;

  @override
  State<_ShopPinDialog> createState() => _ShopPinDialogState();
}

class _ShopPinDialogState extends State<_ShopPinDialog> {
  final TextEditingController _pinController = TextEditingController();

  @override
  void dispose() {
    _pinController.clear();
    _pinController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      key: const Key('profile_shop_pin_dialog'),
      backgroundColor: KijijiTokens.surfaceCardWhite,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(22),
      ),
      title: const Text(
        'Enter Shop PIN',
        style: TextStyle(
          fontSize: 16,
          fontWeight: FontWeight.w800,
          color: KijijiTokens.inkPrimary,
        ),
      ),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            AppStrings.t(widget.language, 'shop_pin_dialog_72h_body'),
            key: const Key('shop_pin_dialog_72h_notice'),
            style: const TextStyle(
              fontSize: 13,
              height: 1.38,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          const SizedBox(height: 12),
          TextField(
            key: const Key('profile_shop_pin_dialog_input'),
            controller: _pinController,
            obscureText: true,
            autocorrect: false,
            enableSuggestions: false,
            keyboardType: TextInputType.number,
            autofocus: true,
            decoration: InputDecoration(
              labelText: 'Shop PIN',
              isDense: true,
              filled: true,
              fillColor: KijijiTokens.surfacePaper,
              border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(14),
                borderSide: BorderSide.none,
              ),
            ),
          ),
        ],
      ),
      actions: <Widget>[
        TextButton(
          key: const Key('profile_shop_pin_dialog_cancel_btn'),
          style: TextButton.styleFrom(minimumSize: const Size(44, 44)),
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('profile_shop_pin_dialog_confirm_btn'),
          style: FilledButton.styleFrom(
            backgroundColor: KijijiTokens.accentBitcoin,
            foregroundColor: KijijiTokens.surfaceEspresso,
            minimumSize: const Size(44, 44),
          ),
          onPressed: () =>
              Navigator.of(context).pop(_pinController.text.trim()),
          child: const Text('Unlock'),
        ),
      ],
    );
  }
}
