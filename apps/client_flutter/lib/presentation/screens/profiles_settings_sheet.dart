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

import 'package:flutter/services.dart' show Clipboard, ClipboardData;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';
import '../widgets/empty_state_sticker.dart';

/// Opens the full-screen [EditProfilePage] via `Navigator.push`.
Future<void> openEditProfilePage({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required VoidCallback onStateChanged,
  bool initialShopTab = false,
}) {
  return Navigator.of(context).push<void>(
    MaterialPageRoute<void>(
      builder: (BuildContext routeContext) => EditProfilePage(
        facade: facade,
        onStateChanged: onStateChanged,
        initialShopTab: initialShopTab,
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
}) =>
    openEditProfilePage(
      context: context,
      facade: facade,
      onStateChanged: onStateChanged,
      initialShopTab: initialShopTab,
    );

/// Backward-compatible class alias pointing to [EditProfilePage].
typedef ProfilesSettingsSheet = EditProfilePage;

class EditProfilePage extends StatefulWidget {
  const EditProfilePage({
    super.key,
    required this.facade,
    required this.onStateChanged,
    this.initialShopTab = false,
  });

  final AppRuntimeFacade facade;
  final VoidCallback onStateChanged;
  final bool initialShopTab;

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
  final TextEditingController _byoLud16Controller = TextEditingController();
  final TextEditingController _shopPinController = TextEditingController();

  final FocusNode _nameFocus = FocusNode();
  final FocusNode _aboutFocus = FocusNode();
  final FocusNode _neighborhoodFocus = FocusNode();
  final FocusNode _websiteFocus = FocusNode();
  final FocusNode _handleFocus = FocusNode();
  final FocusNode _byoFocus = FocusNode();
  final FocusNode _shopPinFocus = FocusNode();

  bool _showOwnAddressDrawer = false;
  bool _copiedLud16 = false;
  bool _isUploadingPhoto = false;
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
  }

  List<FocusNode> get _allFocusNodes => <FocusNode>[
        _nameFocus,
        _aboutFocus,
        _neighborhoodFocus,
        _websiteFocus,
        _handleFocus,
        _byoFocus,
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
    _nameController.dispose();
    _aboutController.dispose();
    _neighborhoodController.dispose();
    _websiteController.dispose();
    _handleController.dispose();
    _byoLud16Controller.dispose();
    _shopPinController.clear();
    _shopPinController.dispose();
    for (final FocusNode node in _allFocusNodes) {
      node.dispose();
    }
    super.dispose();
  }

  void _loadCurrentSlot() {
    _activeCommunity = widget.facade.loadActiveCommunity();
    _activeProfile = widget.facade.loadOwnProfile(isShop: _isShop);
    _nameController.text = _activeProfile.displayName;
    _aboutController.text = _activeProfile.about;
    _neighborhoodController.text = _activeProfile.neighborhoodLabel ?? '';
    _websiteController.text = _activeProfile.website ?? '';
    _handleController.text = _activeProfile.handle ?? '';
    final bool isCustomAddress =
        _activeProfile.lud16State == Lud16States.activeByoOverride;
    _byoLud16Controller.text =
        isCustomAddress ? (_activeProfile.lud16 ?? '') : '';
    if (isCustomAddress) {
      _showOwnAddressDrawer = true;
    }
  }

  void _switchSlot(bool isShop) {
    if (_isShop == isShop) return;
    _shopPinController.clear();
    setState(() {
      _isShop = isShop;
      _copiedLud16 = false;
      _statusMessage = null;
      _statusTraceId = null;
      _statusIsError = false;
      _showOwnAddressDrawer = false;
      _loadCurrentSlot();
    });
  }

  Future<void> _pickAndUploadImage({required bool isBanner}) async {
    if (_isUploadingPhoto) return;
    setState(() => _isUploadingPhoto = true);
    try {
      final PickedProfileImage? picked = await ProfileImagePicker.pickImage();
      if (!mounted) return;
      if (picked == null) {
        setState(() => _isUploadingPhoto = false);
        return;
      }
      final ProfileOperationResult res =
          widget.facade.updateOwnProfileImageBytes(
        isShop: _isShop,
        pictureBytes: isBanner ? null : picked.bytes,
        bannerBytes: isBanner ? picked.bytes : null,
      );
      setState(() {
        _isUploadingPhoto = false;
        if (res.success) {
          _loadCurrentSlot();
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
    } finally {
      if (mounted && _isUploadingPhoto) {
        setState(() => _isUploadingPhoto = false);
      }
    }
  }

  void _clearImage({required bool isBanner}) {
    final ProfileOperationResult res = widget.facade.updateOwnProfileImageBytes(
      isShop: _isShop,
      clearPicture: !isBanner,
      clearBanner: isBanner,
    );
    setState(() {
      if (res.success) {
        _loadCurrentSlot();
        _statusMessage = isBanner ? 'Cover photo removed.' : 'Photo removed.';
        _statusTraceId = null;
        _statusIsError = false;
      } else {
        _statusMessage = res.message;
        _statusTraceId = res.traceId;
        _statusIsError = true;
      }
    });
    if (res.success) {
      widget.onStateChanged();
    }
  }

  void _saveProfile() {
    final ProfileOperationResult res = widget.facade.updateOwnProfile(
      isShop: _isShop,
      displayName: _nameController.text,
      about: _aboutController.text,
      website: _websiteController.text,
      neighborhoodLabel: _neighborhoodController.text,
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

  void _reserveHandle() {
    if (!_unlockShopPinIfEntered()) {
      return;
    }
    final ProfileOperationResult res = widget.facade.reserveLightningHandle(
      isShop: _isShop,
      handle: _handleController.text,
    );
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

  void _setCustomAddress() {
    if (!_unlockShopPinIfEntered()) {
      return;
    }
    final ProfileOperationResult res =
        widget.facade.setCustomByoLightningAddress(
      isShop: _isShop,
      lud16: _byoLud16Controller.text,
    );
    setState(() {
      if (res.success) {
        _loadCurrentSlot();
        _statusMessage = _isShop
            ? 'Your shop\'s Lightning Address updated (72-hour safety notice active).'
            : 'Your Lightning Address ${_activeProfile.lud16 ?? ''} is ready to receive.';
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

  ({String label, Color bg, Color fg, IconData icon}) _addressStatusMeta() {
    switch (_activeProfile.lud16State) {
      case Lud16States.activeSparkBound:
      case Lud16States.activeByoOverride:
        return (
          label: 'Ready to receive',
          bg: BitcoinBabiesTokens.statusPositiveTint,
          fg: BitcoinBabiesTokens.statusPositive,
          icon: Icons.check_circle_outline,
        );
      case Lud16States.reservedPendingBackup:
        return (
          label: 'Complete backup to activate',
          bg: BitcoinBabiesTokens.statusCautionTint,
          fg: BitcoinBabiesTokens.statusCaution,
          icon: Icons.lock_clock_outlined,
        );
      default:
        return (
          label: 'Not set yet',
          bg: BitcoinBabiesTokens.surfacePaper,
          fg: BitcoinBabiesTokens.inkSecondary,
          icon: Icons.alternate_email,
        );
    }
  }

  @override
  Widget build(BuildContext context) {
    final HomeSnapshot snapshot = widget.facade.loadHomeSnapshot();
    final bool showMerchantToggle =
        snapshot.isMerchantOrStaff || widget.initialShopTab;
    final ({String label, Color bg, Color fg, IconData icon}) statusMeta =
        _addressStatusMeta();

    return Scaffold(
      key: const Key('edit_profile_page'),
      backgroundColor: BitcoinBabiesTokens.surfaceEspresso,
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
                      icon: const Icon(
                        Icons.arrow_back,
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
                      backgroundColor: BitcoinBabiesTokens.accentBitcoin,
                      foregroundColor: BitcoinBabiesTokens.surfaceEspresso,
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
                top: Radius.circular(BitcoinBabiesTokens.sheetTopRadius),
              ),
              child: ColoredBox(
                color: BitcoinBabiesTokens.surfacePaper,
                child: SingleChildScrollView(
                  key: const Key('profiles_settings_sheet'),
                  keyboardDismissBehavior:
                      ScrollViewKeyboardDismissBehavior.onDrag,
                  padding: EdgeInsets.fromLTRB(
                    16,
                    16,
                    16,
                    MediaQuery.viewPaddingOf(context).bottom + 40,
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      // Personal vs Sun-Gold Shop Segmented Switcher
                      if (showMerchantToggle) ...<Widget>[
                        Container(
                          padding: const EdgeInsets.all(4),
                          decoration: BoxDecoration(
                            color: BitcoinBabiesTokens.surfaceCardWhite,
                            borderRadius: BorderRadius.circular(999),
                            boxShadow: BitcoinBabiesTokens.cardShadow,
                          ),
                          child: Row(
                            children: <Widget>[
                              _buildSlotSegment(
                                key: const Key('profile_tab_personal'),
                                label: 'Personal',
                                selected: !_isShop,
                                activeBg: BitcoinBabiesTokens.surfaceEspresso,
                                activeFg: const Color(0xFFFFFFFF),
                                onTap: () => _switchSlot(false),
                              ),
                              _buildSlotSegment(
                                key: const Key('profile_tab_shop'),
                                label: 'Shop',
                                selected: _isShop,
                                activeBg: BitcoinBabiesTokens.surfaceSunGold,
                                activeFg: BitcoinBabiesTokens.surfaceEspresso,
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
                            color: BitcoinBabiesTokens.surfaceSunGold,
                            borderRadius: BorderRadius.circular(
                              BitcoinBabiesTokens.cardRadius,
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
                                  color: BitcoinBabiesTokens.surfaceEspresso,
                                  borderRadius: BorderRadius.circular(999),
                                ),
                                child: const Row(
                                  mainAxisSize: MainAxisSize.min,
                                  children: <Widget>[
                                    Icon(
                                      Icons.verified_outlined,
                                      size: 14,
                                      color: BitcoinBabiesTokens.accentBitcoin,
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
                                  color: BitcoinBabiesTokens.inkPrimary,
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
                                ? BitcoinBabiesTokens.statusDangerTint
                                : BitcoinBabiesTokens.statusPositiveTint,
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
                                      ? BitcoinBabiesTokens.statusDanger
                                      : BitcoinBabiesTokens.statusPositive,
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
                                      color: BitcoinBabiesTokens.inkSecondary,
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
    );
  }

  Widget _buildCoverAndPhotoCard() {
    final bool hasCoverBytes = _activeProfile.bannerBytes != null;
    final bool hasAvatarBytes = _activeProfile.pictureBytes != null;

    return BorderlessCard(
      key: _isShop ? null : const Key('profile_header_personal'),
      padding: const EdgeInsets.all(14),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          // Cover Photo Preview + Overlapping Circular Avatar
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
                child: Stack(
                  fit: StackFit.expand,
                  children: <Widget>[
                    if (hasCoverBytes)
                      Image.memory(
                        _activeProfile.bannerBytes!,
                        key: const Key('profile_cover_memory_image'),
                        fit: BoxFit.cover,
                        gaplessPlayback: true,
                      ),
                    if (hasCoverBytes)
                      DecoratedBox(
                        decoration: BoxDecoration(
                          gradient: LinearGradient(
                            begin: Alignment.topRight,
                            end: Alignment.centerLeft,
                            colors: <Color>[
                              BitcoinBabiesTokens.surfaceEspresso
                                  .withValues(alpha: 0.45),
                              Colors.transparent,
                            ],
                          ),
                        ),
                      ),
                    PositionedDirectional(
                      top: 10,
                      end: 10,
                      child: Material(
                        color: BitcoinBabiesTokens.surfaceEspresso
                            .withValues(alpha: 0.80),
                        borderRadius: BorderRadius.circular(999),
                        child: InkWell(
                          key: const Key('profile_upload_cover_btn'),
                          onTap: _isUploadingPhoto
                              ? null
                              : () => _pickAndUploadImage(isBanner: true),
                          borderRadius: BorderRadius.circular(999),
                          child: const Padding(
                            padding: EdgeInsets.symmetric(
                              horizontal: 12,
                              vertical: 8,
                            ),
                            child: Row(
                              mainAxisSize: MainAxisSize.min,
                              children: <Widget>[
                                Icon(
                                  Icons.photo_camera_outlined,
                                  size: 15,
                                  color: Color(0xFFFFFFFF),
                                ),
                                SizedBox(width: 6),
                                Text(
                                  'Change Cover',
                                  style: TextStyle(
                                    fontSize: 12,
                                    fontWeight: FontWeight.w700,
                                    color: Color(0xFFFFFFFF),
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
              // Overlapping 76px Circular Avatar + Bitcoin Orange Camera Badge
              PositionedDirectional(
                start: 16,
                bottom: -28,
                child: Semantics(
                  button: true,
                  label: 'Upload profile photo',
                  child: Material(
                    type: MaterialType.transparency,
                    child: InkWell(
                      key: const Key('profile_avatar_tap_target'),
                      onTap: _isUploadingPhoto
                          ? null
                          : () => _pickAndUploadImage(isBanner: false),
                      customBorder: const CircleBorder(),
                      child: Stack(
                        clipBehavior: Clip.none,
                        children: <Widget>[
                          Container(
                            width: 76,
                            height: 76,
                            padding: const EdgeInsets.all(3),
                            decoration: const BoxDecoration(
                              color: BitcoinBabiesTokens.surfaceCardWhite,
                              shape: BoxShape.circle,
                              boxShadow: BitcoinBabiesTokens.cardShadow,
                            ),
                            child: ClipOval(
                              child: Container(
                                color: _isShop
                                    ? BitcoinBabiesTokens.surfaceSunGold
                                    : BitcoinBabiesTokens.surfacePaper,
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
                                    : Text(
                                        _activeProfile.initials,
                                        style: const TextStyle(
                                          fontSize: 22,
                                          fontWeight: FontWeight.w800,
                                          color: BitcoinBabiesTokens.inkPrimary,
                                        ),
                                      ),
                              ),
                            ),
                          ),
                          PositionedDirectional(
                            end: -2,
                            bottom: -2,
                            child: Container(
                              width: 28,
                              height: 28,
                              decoration: BoxDecoration(
                                color: BitcoinBabiesTokens.accentBitcoin,
                                shape: BoxShape.circle,
                                border: Border.all(
                                  color: BitcoinBabiesTokens.surfaceCardWhite,
                                  width: 2,
                                ),
                              ),
                              child: const Icon(
                                Icons.camera_alt_outlined,
                                size: 14,
                                color: BitcoinBabiesTokens.surfaceEspresso,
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
          const SizedBox(height: 10),
          // Upload Photo button aligned beside overlapping avatar
          Padding(
            padding: const EdgeInsetsDirectional.only(start: 102),
            child: Wrap(
              spacing: 8,
              runSpacing: 6,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: <Widget>[
                OutlinedButton.icon(
                  key: const Key('profile_upload_avatar_btn'),
                  onPressed: _isUploadingPhoto
                      ? null
                      : () => _pickAndUploadImage(isBanner: false),
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(44, 40),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 8,
                    ),
                  ),
                  icon: const Icon(Icons.add_a_photo_outlined, size: 16),
                  label: const Text('Upload Photo'),
                ),
                if (hasAvatarBytes)
                  TextButton(
                    key: const Key('profile_remove_avatar_btn'),
                    onPressed: () => _clearImage(isBanner: false),
                    child: const Text('Remove Photo'),
                  ),
                if (hasCoverBytes)
                  TextButton(
                    key: const Key('profile_remove_cover_btn'),
                    onPressed: () => _clearImage(isBanner: true),
                    child: const Text('Remove Cover'),
                  ),
              ],
            ),
          ),
          const SizedBox(height: 14),
          // Calm Privacy Caption
          const Row(
            key: Key('profile_exif_badge'),
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Icon(
                Icons.shield_outlined,
                size: 15,
                color: BitcoinBabiesTokens.statusPositive,
              ),
              SizedBox(width: 6),
              Expanded(
                child: Text(
                  'Private by default — photo location metadata is automatically removed.',
                  style: TextStyle(
                    fontSize: 12,
                    height: 1.35,
                    color: BitcoinBabiesTokens.inkSecondary,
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
              color: BitcoinBabiesTokens.inkPrimary,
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
              hint: 'e.g. Kimbo Main Market — never GPS',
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

  Widget _buildLightningAddressCard({
    required HomeSnapshot snapshot,
    required ({String label, Color bg, Color fg, IconData icon}) statusMeta,
  }) {
    final bool hasAddress =
        _activeProfile.lud16 != null && _activeProfile.lud16!.isNotEmpty;

    return BorderlessCard(
      key: const Key('profile_lud16_section'),
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          const Row(
            children: <Widget>[
              Icon(
                Icons.bolt_outlined,
                size: 18,
                color: BitcoinBabiesTokens.accentBitcoin,
              ),
              SizedBox(width: 6),
              Expanded(
                child: Text(
                  'Lightning Address',
                  style: TextStyle(
                    fontSize: 15,
                    fontWeight: FontWeight.w800,
                    color: BitcoinBabiesTokens.inkPrimary,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 4),
          const Text(
            'Friends and customers can send you Bitcoin or zap your posts using this address.',
            style: TextStyle(
              fontSize: 12.5,
              height: 1.35,
              color: BitcoinBabiesTokens.inkSecondary,
            ),
          ),
          const SizedBox(height: 12),

          // Prominent Address Pill + Copy Button
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
            decoration: BoxDecoration(
              color: BitcoinBabiesTokens.surfacePaper,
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
                        color: BitcoinBabiesTokens.inkPrimary,
                      ),
                    ),
                  ),
                ),
                if (hasAddress)
                  SizedBox(
                    width: 40,
                    height: 36,
                    child: IconButton(
                      key: const Key('profile_copy_lud16_btn'),
                      tooltip: 'Copy Lightning Address',
                      padding: EdgeInsets.zero,
                      icon: Icon(
                        _copiedLud16 ? Icons.check : Icons.copy_outlined,
                        size: 18,
                        color: _copiedLud16
                            ? BitcoinBabiesTokens.statusPositive
                            : BitcoinBabiesTokens.inkPrimary,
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
                    Icon(statusMeta.icon, size: 14, color: statusMeta.fg),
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
              if (_activeCommunity.isMockupFallbackDomain)
                Container(
                  key: const Key('profile_domain_label'),
                  padding:
                      const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                  decoration: BoxDecoration(
                    color: BitcoinBabiesTokens.surfacePaper,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: const Text(
                    'Demo domain',
                    style: TextStyle(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w700,
                      color: BitcoinBabiesTokens.inkMuted,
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
                color: BitcoinBabiesTokens.statusCautionTint,
                borderRadius: BorderRadius.circular(14),
              ),
              child: const Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Icon(
                    Icons.verified_user_outlined,
                    size: 16,
                    color: BitcoinBabiesTokens.statusCaution,
                  ),
                  SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'Owner-only setting: Changing your shop\'s payment address requires your Shop PIN and shows customers a 72-hour safety notice.',
                      style: TextStyle(
                        fontSize: 12,
                        height: 1.35,
                        fontWeight: FontWeight.w600,
                        color: BitcoinBabiesTokens.statusCaution,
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
                  color: BitcoinBabiesTokens.statusCautionTint,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: const Text(
                  '72-Hour Safety Notice active: Your shop\'s payment address changed recently. Customers see a verification notice for 72 hours.',
                  style: TextStyle(
                    fontSize: 11.5,
                    fontWeight: FontWeight.w700,
                    color: BitcoinBabiesTokens.statusCaution,
                  ),
                ),
              ),
            ],
          ],
          const SizedBox(height: 12),

          // Simple Username Claim Row
          Row(
            children: <Widget>[
              Expanded(
                child: TextField(
                  key: const Key('profile_handle_input'),
                  controller: _handleController,
                  focusNode: _handleFocus,
                  autocorrect: false,
                  enableSuggestions: false,
                  scrollPadding: _keyboardSafeScrollPadding,
                  decoration: _softInputDecoration(
                    label: 'Choose your name',
                    suffixText: '@${_activeCommunity.lnurlDomain}',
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

          if (_isShop && !widget.facade.supportsDemoBackupUnlock) ...<Widget>[
            const SizedBox(height: 10),
            TextField(
              key: const Key('profile_shop_pin_input'),
              controller: _shopPinController,
              focusNode: _shopPinFocus,
              obscureText: true,
              keyboardType: TextInputType.number,
              scrollPadding: _keyboardSafeScrollPadding,
              decoration: _softInputDecoration(
                label: 'Shop PIN (owner confirmation)',
              ),
            ),
          ],

          // Collapsible Custom External Lightning Address Disclosure (ZERO "BYO"!)
          const Padding(
            padding: EdgeInsets.only(top: 14, bottom: 4),
            child: Divider(
              height: 1,
              thickness: 1,
              color: BitcoinBabiesTokens.hairlineWarm,
            ),
          ),
          InkWell(
            key: const Key('profile_toggle_own_address_btn'),
            onTap: () => setState(
              () => _showOwnAddressDrawer = !_showOwnAddressDrawer,
            ),
            borderRadius: BorderRadius.circular(12),
            child: Padding(
              padding: const EdgeInsets.symmetric(vertical: 10),
              child: Row(
                children: <Widget>[
                  const Expanded(
                    child: Text(
                      'Already have your own Lightning Address?',
                      style: TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w700,
                        color: BitcoinBabiesTokens.inkSecondary,
                      ),
                    ),
                  ),
                  Icon(
                    _showOwnAddressDrawer
                        ? Icons.expand_less
                        : Icons.expand_more,
                    size: 20,
                    color: BitcoinBabiesTokens.inkSecondary,
                  ),
                ],
              ),
            ),
          ),
          if (_showOwnAddressDrawer) ...<Widget>[
            const SizedBox(height: 4),
            const Text(
              'Use a Lightning Address from another Bitcoin wallet you already have.',
              style: TextStyle(
                fontSize: 12,
                color: BitcoinBabiesTokens.inkSecondary,
              ),
            ),
            const SizedBox(height: 8),
            TextField(
              key: const Key('profile_byo_lud16_input'),
              controller: _byoLud16Controller,
              focusNode: _byoFocus,
              autocorrect: false,
              enableSuggestions: false,
              scrollPadding: _keyboardSafeScrollPadding,
              decoration: _softInputDecoration(
                label: 'Your Lightning Address',
                hint: 'you@yourwallet.com',
              ),
            ),
            const SizedBox(height: 10),
            SizedBox(
              width: double.infinity,
              child: OutlinedButton(
                key: const Key('profile_set_byo_btn'),
                onPressed: _setCustomAddress,
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(double.infinity, 44),
                ),
                child: const Text('Use My Own Address'),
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
      fillColor: BitcoinBabiesTokens.surfacePaper,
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
                color: selected ? activeFg : BitcoinBabiesTokens.inkSecondary,
              ),
            ),
          ),
        ),
      ),
    );
  }
}
